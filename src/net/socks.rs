//! SOCKS4/5 health checks and the SOCKS5 scan client.

use crate::config::Socks5Profile;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SocksProtocol {
    Socks4,
    Socks5,
}

impl SocksProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks4 => "socks4",
            Self::Socks5 => "socks5",
        }
    }
}

pub(crate) enum SocksProbeTarget {
    V4(SocketAddrV4),
    V5(SocketAddr),
}

impl SocksProbeTarget {
    pub(crate) fn new(protocol: SocksProtocol, target: SocketAddr) -> Result<Self> {
        match (protocol, target) {
            (SocksProtocol::Socks4, SocketAddr::V4(target)) => {
                anyhow::ensure!(
                    target.ip().octets()[..3] != [0, 0, 0],
                    "SOCKS4 target cannot be in 0.0.0.0/24"
                );
                Ok(Self::V4(target))
            }
            (SocksProtocol::Socks4, SocketAddr::V6(_)) => {
                anyhow::bail!("SOCKS4 requires an IPv4 destination")
            }
            (SocksProtocol::Socks5, target) => Ok(Self::V5(target)),
        }
    }

    pub(crate) async fn connect(
        self,
        proxy_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<SocksProbeOutcome> {
        match self {
            Self::V4(target) => probe_socks4_connect(proxy_addr, target, timeout).await,
            Self::V5(target) => {
                probe_socks5_connect(
                    proxy_addr,
                    &Socks5Target::Ip(target.ip()),
                    target.port(),
                    timeout,
                )
                .await
            }
        }
    }
}

#[derive(Debug, Clone)]
pub enum Socks5Target {
    Ip(IpAddr),
    Domain(String),
}

#[derive(Debug, Clone)]
pub struct SocksProbeOutcome {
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

/// Result of a scan-time CONNECT through a combined SOCKS proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyConnectOutcome {
    Open,
    /// The proxy explicitly reported that the destination refused the connection.
    Refused,
    /// The proxy failed, timed out, or cannot report a definitive target state.
    Failed(String),
}

async fn socks5_negotiate(
    stream: &mut TcpStream,
    username: Option<&str>,
    password: Option<&str>,
    target: IpAddr,
    target_port: u16,
) -> Result<u8> {
    let has_auth = username.is_some() || password.is_some();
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
            let username = username.unwrap_or("");
            let password = password.unwrap_or("");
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
    if head[0] != 0x05 {
        anyhow::bail!("proxy did not speak SOCKS5");
    }
    if head[1] == 0x00 {
        drain_bind_address(stream, head[3]).await?;
    }
    Ok(head[1])
}

pub async fn connect_via_socks5(
    profile: &Socks5Profile,
    target: IpAddr,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let exchange = async {
        let mut stream = TcpStream::connect((profile.host.as_str(), profile.port)).await?;
        let code = socks5_negotiate(
            &mut stream,
            profile.username.as_deref(),
            profile.password.as_deref(),
            target,
            target_port,
        )
        .await?;
        if code != 0x00 {
            anyhow::bail!("SOCKS5 connect failed with code {code}");
        }
        Ok(stream)
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS5 connection timed out"))?
        .with_context(|| format!("SOCKS5 proxy '{}' failed", profile.name))
}

/// One scan-time SOCKS4/5 CONNECT with no authentication. The returned value
/// distinguishes a destination refusal from a proxy failure so callers never
/// turn a dead proxy into a closed port.
pub async fn probe_via_proxy(
    protocol: SocksProtocol,
    proxy_addr: SocketAddr,
    target: IpAddr,
    target_port: u16,
    timeout: Duration,
) -> ProxyConnectOutcome {
    let exchange = async {
        match protocol {
            SocksProtocol::Socks5 => {
                let mut stream = match TcpStream::connect(proxy_addr).await {
                    Ok(stream) => stream,
                    Err(error) => return ProxyConnectOutcome::Failed(error.to_string()),
                };
                match socks5_negotiate(&mut stream, None, None, target, target_port).await {
                    Ok(0x00) => ProxyConnectOutcome::Open,
                    Ok(0x05) => ProxyConnectOutcome::Refused,
                    Ok(code) => ProxyConnectOutcome::Failed(socks5_reply_text(code)),
                    Err(error) => ProxyConnectOutcome::Failed(error.to_string()),
                }
            }
            SocksProtocol::Socks4 => {
                let IpAddr::V4(v4) = target else {
                    return ProxyConnectOutcome::Failed(
                        "SOCKS4 requires an IPv4 destination".to_string(),
                    );
                };
                let mut request = [0u8; 9];
                request[..2].copy_from_slice(&[0x04, 0x01]);
                request[2..4].copy_from_slice(&target_port.to_be_bytes());
                request[4..8].copy_from_slice(&v4.octets());
                let mut stream = match TcpStream::connect(proxy_addr).await {
                    Ok(stream) => stream,
                    Err(error) => return ProxyConnectOutcome::Failed(error.to_string()),
                };
                if let Err(error) = stream.write_all(&request).await {
                    return ProxyConnectOutcome::Failed(error.to_string());
                }
                let mut reply = [0u8; 8];
                if let Err(error) = stream.read_exact(&mut reply).await {
                    return ProxyConnectOutcome::Failed(error.to_string());
                }
                if reply[0] != 0x00 {
                    return ProxyConnectOutcome::Failed(
                        "invalid SOCKS4 version in CONNECT reply".to_string(),
                    );
                }
                match reply[1] {
                    0x5a => ProxyConnectOutcome::Open,
                    0x5b => {
                        ProxyConnectOutcome::Failed("SOCKS4 request rejected or failed".to_string())
                    }
                    0x5c => ProxyConnectOutcome::Failed(
                        "SOCKS4 proxy could not reach identd".to_string(),
                    ),
                    0x5d => ProxyConnectOutcome::Failed("SOCKS4 user ID mismatch".to_string()),
                    other => {
                        ProxyConnectOutcome::Failed(format!("unknown SOCKS4 reply code {other}"))
                    }
                }
            }
        }
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .unwrap_or_else(|_| {
            ProxyConnectOutcome::Failed(format!(
                "SOCKS connect timed out after {} seconds",
                timeout.as_secs()
            ))
        })
}

/// Probe a no-auth SOCKS5 proxy by connecting to `target:target_port` and
/// measuring handshake + CONNECT latency.
pub async fn probe_socks5_connect(
    proxy_addr: SocketAddr,
    target: &Socks5Target,
    target_port: u16,
    timeout: Duration,
) -> Result<SocksProbeOutcome> {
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
            return Ok(SocksProbeOutcome {
                success: false,
                reply_code,
                latency_ms,
                message: socks5_reply_text(reply_code),
            });
        }
        drain_bind_address(&mut stream, head[3]).await?;
        Ok(SocksProbeOutcome {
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

/// Probe a SOCKS4 CONNECT to a validated IPv4 address with an empty USERID.
async fn probe_socks4_connect(
    proxy_addr: SocketAddr,
    target: SocketAddrV4,
    timeout: Duration,
) -> Result<SocksProbeOutcome> {
    let mut request = [0u8; 9];
    request[..2].copy_from_slice(&[0x04, 0x01]);
    request[2..4].copy_from_slice(&target.port().to_be_bytes());
    request[4..8].copy_from_slice(&target.ip().octets());
    let started = Instant::now();
    let exchange = async {
        let mut stream = TcpStream::connect(proxy_addr).await?;
        stream.write_all(&request).await?;
        let mut reply = [0u8; 8];
        stream.read_exact(&mut reply).await?;
        anyhow::ensure!(reply[0] == 0x00, "invalid SOCKS4 version in CONNECT reply");
        let reply_code = reply[1];
        let message = match reply_code {
            0x5a => "succeeded".to_string(),
            0x5b => "SOCKS4 request rejected or failed".to_string(),
            0x5c => "SOCKS4 proxy could not reach identd".to_string(),
            0x5d => "SOCKS4 user ID mismatch".to_string(),
            other => anyhow::bail!("unknown SOCKS4 reply code {other}"),
        };
        Ok(SocksProbeOutcome {
            success: reply_code == 0x5a,
            reply_code,
            latency_ms: started.elapsed().as_millis() as u64,
            message,
        })
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| anyhow::anyhow!("SOCKS4 connection timed out"))?
}
