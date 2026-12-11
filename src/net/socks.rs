//! Minimal SOCKS5 client and health-check probe. Target connections always pass
//! validated IPs when scanning so proxies cannot re-resolve pinned names.

use crate::config::Socks5Profile;
use anyhow::{Context, Result};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub enum Socks5Target {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone)]
pub struct Socks5ProbeOutcome {
    pub success: bool,
    pub reply_code: u8,
    pub latency_ms: u64,
    pub message: String,
}

pub fn socks5_reply_text(code: u8) -> String {
    match code {
        0x00 => "succeeded".to_string(),
        0x01 => "general SOCKS server failure".to_string(),
        0x02 => "connection not allowed by ruleset".to_string(),
        0x03 => "network unreachable".to_string(),
        0x04 => "host unreachable".to_string(),
        0x05 => "connection refused".to_string(),
        0x06 => "TTL expired".to_string(),
        0x07 => "command not supported".to_string(),
        0x08 => "address type not supported".to_string(),
        other => format!("unknown reply code {other}"),
    }
}

fn build_connect_request(target: &Socks5Target, target_port: u16) -> Result<Vec<u8>> {
    let mut request = vec![0x05, 0x01, 0x00];
    match target {
        Socks5Target::Ip(IpAddr::V4(v4)) => {
            request.push(0x01);
            request.extend_from_slice(&v4.octets());
        }
        Socks5Target::Ip(IpAddr::V6(v6)) => {
            request.push(0x04);
            request.extend_from_slice(&v6.octets());
        }
        Socks5Target::Domain(domain) => {
            let bytes = domain.as_bytes();
            anyhow::ensure!(
                !bytes.is_empty() && bytes.len() <= 255,
                "SOCKS5 target domain length must be 1..=255 bytes"
            );
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    Ok(request)
}

async fn drain_bind_address(stream: &mut TcpStream, atyp: u8) -> Result<()> {
    match atyp {
        0x01 => {
            let mut skip = [0u8; 4 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 16 + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        other => anyhow::bail!("invalid SOCKS5 address type: {other}"),
    }
    Ok(())
}

pub async fn connect_via_socks5(
    profile: &Socks5Profile,
    target: IpAddr,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let exchange = async {
        let mut stream = TcpStream::connect((profile.host.as_str(), profile.port)).await?;
        let has_auth = profile.username.is_some() || profile.password.is_some();
        if has_auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
        }
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            anyhow::bail!("proxy did not speak SOCKS5");
        }
        match choice[1] {
            0x00 => {}
            0x02 => {
                let username = profile.username.as_deref().unwrap_or("");
                let password = profile.password.as_deref().unwrap_or("");
                if username.len() > 255 || password.len() > 255 {
                    anyhow::bail!("SOCKS5 credentials are too long");
                }
                let mut auth = vec![0x01, username.len() as u8];
                auth.extend_from_slice(username.as_bytes());
                auth.push(password.len() as u8);
                auth.extend_from_slice(password.as_bytes());
                stream.write_all(&auth).await?;
                let mut reply = [0u8; 2];
                stream.read_exact(&mut reply).await?;
                if reply[1] != 0x00 {
                    anyhow::bail!("SOCKS5 authentication failed");
                }
            }
            0xff => anyhow::bail!("proxy rejected authentication methods"),
            other => anyhow::bail!("unsupported SOCKS5 auth method: {other}"),
        }
        let request = build_connect_request(&Socks5Target::Ip(target), target_port)?;
        stream.write_all(&request).await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 || head[1] != 0x00 {
            anyhow::bail!("SOCKS5 connect failed with code {}", head[1]);
        }
        drain_bind_address(&mut stream, head[3]).await?;
        Ok(stream)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 connection timed out"))?
        .with_context(|| format!("SOCKS5 proxy '{}' failed", profile.name))
}

/// Probe a no-auth SOCKS5 proxy by connecting to `target:target_port` and
/// measuring handshake + CONNECT latency.
pub async fn probe_socks5_connect(
    proxy_addr: SocketAddr,
    target: &Socks5Target,
    target_port: u16,
    timeout: Duration,
) -> Result<Socks5ProbeOutcome> {
    let started = Instant::now();
    let request = build_connect_request(target, target_port)?;
    let exchange = async {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice[0] != 0x05 {
            anyhow::bail!("invalid SOCKS5 version in greeting reply");
        }
        if choice[1] != 0x00 {
            anyhow::bail!("SOCKS5 proxy requires unsupported authentication");
        }
        stream.write_all(&request).await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        if head[0] != 0x05 {
            anyhow::bail!("invalid SOCKS5 version in connect reply");
        }
        let reply_code = head[1];
        let latency_ms = started.elapsed().as_millis() as u64;
        if reply_code != 0x00 {
            return Ok(Socks5ProbeOutcome {
                success: false,
                reply_code,
                latency_ms,
                message: socks5_reply_text(reply_code),
            });
        }
        drain_bind_address(&mut stream, head[3]).await?;
        Ok(Socks5ProbeOutcome {
            success: true,
            reply_code,
            latency_ms,
            message: "succeeded".to_string(),
        })
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 connection timed out"))?
}
