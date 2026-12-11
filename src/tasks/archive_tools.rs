//! Passive URL inventory from explicitly configured archive clients.
use super::{web_urls, TaskContext};
use crate::config::Config;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use url::Url;

pub(super) fn executable<'a>(config: &'a Config, source: &str) -> Option<&'a Path> {
    let path = match source {
        "gau" => config.gau_path.as_deref(),
        "waybackurls" => config.waybackurls_path.as_deref(),
        _ => None,
    }?;
    if !path.is_absolute() {
        return None;
    }
    let metadata = path.metadata().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o111 == 0 {
            return None;
        }
    }
    metadata.is_file().then_some(path)
}

pub(super) async fn collect(
    ctx: &TaskContext,
    source: &str,
    domain: &str,
    limit: usize,
) -> Result<(Vec<Url>, Option<String>)> {
    let executable = executable(&ctx.config, source).context("archive client is unavailable")?;
    let dir = tempfile::tempdir_in(std::path::absolute(ctx.config.tmp_dir())?)?;
    let mut command = Command::new(executable);
    command
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if source == "gau" {
        let config = dir.path().join("gau.toml");
        tokio::fs::write(
            &config,
            format!(
                "threads = 1\ntimeout = {}\nretries = 0\n",
                ctx.config.http_timeout_seconds
            ),
        )
        .await?;
        command
            .arg("--config")
            .arg(config)
            .args(["--providers", "wayback,commoncrawl,otx"]);
    } else {
        command.arg("-no-subs");
    }
    command.arg(domain);

    ctx.authorize_host(domain)?;
    let mut child = command.spawn().context("cannot start archive client")?;
    let byte_limit = ctx.config.max_artifact_bytes;
    let mut stdout = child
        .stdout
        .take()
        .context("missing archive client stdout")?
        .take(byte_limit.saturating_add(1));
    let mut output = Vec::new();
    let warning = {
        let run = async {
            stdout.read_to_end(&mut output).await?;
            if output.len() as u64 > byte_limit {
                anyhow::bail!("output exceeded the byte limit");
            }
            let status = child.wait().await?;
            anyhow::ensure!(status.success(), "exited with {status}");
            Ok::<_, anyhow::Error>(())
        };
        let deadline = Duration::from_secs(ctx.config.url_tools_timeout_seconds);
        let run = tokio::time::timeout(deadline, run);
        tokio::pin!(run);
        let mut scope_check = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                result = &mut run => break match result {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error.to_string()),
                    Err(_) => Some(format!("timed out after {} seconds", deadline.as_secs())),
                },
                _ = scope_check.tick() => ctx.authorize_host(domain)?,
            }
        }
    };
    drop(child);
    ctx.authorize_host(domain)?;
    if output.len() as u64 > byte_limit {
        output.truncate(byte_limit as usize);
    }
    if warning.is_some() && !output.ends_with(b"\n") {
        output.truncate(
            output
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map_or(0, |i| i + 1),
        );
    }
    let mut seen = HashSet::new();
    let urls = output
        .split(|&byte| byte == b'\n')
        .filter_map(|line| std::str::from_utf8(line).ok().map(str::trim))
        .filter_map(web_urls::normalize_str)
        .filter(|url| url.host_str() == Some(domain) && seen.insert(url.clone()))
        .take(limit)
        .collect();
    Ok((urls, warning))
}
