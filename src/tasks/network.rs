use crate::domain::Job;
use crate::net::socks::{connect_via_socks5, probe_via_proxy, ProxyConnectOutcome};
use crate::net::tcp::{probe_tcp, ProbeState};
use crate::scope::canonical_ip;
use crate::tasks::proxy_scan::{self, ProxyEndpoint, ProxySource};
use crate::tasks::{dedup_strings, parse_params, TaskCancelled, TaskContext, TaskOutcome};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Bounded parallel port probes for the combined SOCKS path.
const PROXY_SCAN_CONCURRENCY: usize = 32;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TcpParams {
    ips: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
    proxy_profile: Option<String>,
    #[serde(default)]
    use_combined_proxies: bool,
    #[serde(default)]
    proxy_list_id: Option<String>,
    #[serde(default)]
    proxy_attempts: Option<u8>,
    #[serde(default)]
    proxy_confirmations: Option<u8>,
    #[serde(default)]
    verify_open_directly: bool,
}

pub async fn run_tcp(job: &Job, ctx: &TaskContext) -> Result<TaskOutcome> {
    let params: TcpParams = parse_params(&job.params)?;
    let (source, attempts, confirmations) = proxy_scan::parse_config(
        params.use_combined_proxies,
        params.proxy_list_id.as_deref(),
        params.proxy_attempts,
        params.proxy_confirmations,
    )?;
    if source.is_some() && params.proxy_profile.is_some() {
        anyhow::bail!("tcp.connect accepts either a SOCKS source or proxy_profile, not both");
    }
    let ips = dedup_strings(&params.ips);
    if ips.is_empty() {
        anyhow::bail!("tcp.connect requires at least one explicit IP");
    }
    if ips.len() > 256 {
        anyhow::bail!("tcp.connect accepts at most 256 explicit addresses");
    }
    let mut ports = params.ports;
    if ports.is_empty() {
        ports = vec![80, 443, 22, 445, 3389, 8080, 8443];
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.len() > 1024 {
        anyhow::bail!("tcp.connect accepts at most 1024 ports");
    }
    if ips.len().saturating_mul(ports.len()) > ctx.config.max_queue_targets {
        anyhow::bail!("TCP probe budget exceeds configured target limit");
    }
    if let Some(source) = source {
        return run_combined_proxy(
            ctx,
            ips,
            ports,
            source,
            attempts,
            confirmations,
            params.verify_open_directly,
        )
        .await;
    }
    let profile = match &params.proxy_profile {
        Some(name) => Some(
            ctx.config
                .socks5_profiles
                .iter()
                .find(|profile| &profile.name == name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown SOCKS5 profile: {name}"))?,
        ),
        None => None,
    };
    run_direct_or_profile(ctx, ips, ports, profile).await
}

async fn run_direct_or_profile(
    ctx: &TaskContext,
    ips: Vec<String>,
    ports: Vec<u16>,
    profile: Option<crate::config::Socks5Profile>,
) -> Result<TaskOutcome> {
    let mut outcome = TaskOutcome::new();
    outcome.target(ips.len() * ports.len());
    let mut confirmed = Vec::new();
    let mut candidates = Vec::new();
    let mut closed = Vec::new();
    for raw_ip in ips {
        ctx.ensure_active()?;
        let ip = match canonical_ip(&raw_ip) {
            Ok(ip) => ip,
            Err(err) => {
                outcome.error(format!("{raw_ip}: {err}"));
                outcome.skipped();
                continue;
            }
        };
        if let Err(err) = ctx.authorize_ip(ip) {
            outcome.error(err.to_string());
            outcome.skipped();
            continue;
        }
        for port in &ports {
            ctx.ensure_active()?;
            ctx.authorize_ip(ip)?;
            let probe = if let Some(profile) = &profile {
                run_proxy_probe(profile, ip, *port, ctx.config.http_timeout_seconds).await
            } else {
                probe_tcp(
                    ip,
                    *port,
                    Duration::from_secs(ctx.config.http_timeout_seconds),
                    &ctx.config.network_policy(),
                )
                .await
            };
            match probe {
                Ok(probe) => {
                    let mut data = json!({
                        "port": probe.port,
                        "state": probe.state.as_str(),
                        "duration_ms": probe.duration_ms,
                        "via_proxy": profile.as_ref().map(|value| value.name.clone()),
                    });
                    if let Some(error) = &probe.error {
                        data["error"] = json!(error);
                    }
                    outcome.observe(
                        "tcp.connect",
                        "port",
                        "ip",
                        &ip.to_string(),
                        data,
                        "allowed",
                    );
                    match probe.state {
                        ProbeState::Open => {
                            confirmed.push(json!({
                                "ip": ip.to_string(), "port": port,
                                "proxy": profile.as_ref().map(|value| value.name.clone())
                            }));
                        }
                        ProbeState::Timeout | ProbeState::Error => {
                            candidates.push(json!({
                                "ip": ip.to_string(), "port": port,
                                "state": probe.state.as_str(),
                                "reason": probe.error
                            }));
                            outcome.error(format!(
                                "{}:{} probe ended with {}",
                                ip,
                                port,
                                probe.state.as_str()
                            ));
                        }
                        ProbeState::Closed => {
                            closed.push(json!({"ip": ip.to_string(), "port": port}))
                        }
                    }
                    outcome.processed();
                }
                Err(err) => {
                    outcome.error(format!("{ip}:{port}: {err}"));
                    outcome.skipped();
                }
            }
        }
    }
    outcome.result = json!({
        "format_version": "1",
        "confirmed_ports": confirmed,
        "candidate_ports": candidates,
        "closed_ports": closed,
        "proxy_profile": profile.as_ref().map(|value| value.name.clone()),
        "socks5_confirmation": if profile.is_some() {
            json!("SOCKS5 confirmation uses one fresh authenticated TCP connect per port; re-run the task to confirm an unknown or timeout result")
        } else {
            json!(null)
        },
    });
    let result = outcome.result.clone();
    outcome.add_artifact("tcp", &format!("{}-tcp.json", ctx.job_id), &result)?;
    Ok(outcome.finalize())
}

#[derive(Debug)]
struct PortReport {
    ip: IpAddr,
    port: u16,
    state: &'static str,
    open_votes: usize,
    closed_votes: usize,
    proxy_failures: usize,
    proxies: Vec<String>,
    errors: Vec<String>,
    attempts: Vec<Value>,
    direct_verification: Option<&'static str>,
}

async fn run_combined_proxy(
    ctx: &TaskContext,
    ips: Vec<String>,
    ports: Vec<u16>,
    source: ProxySource,
    attempts: u8,
    confirmations: u8,
    verify_open_directly: bool,
) -> Result<TaskOutcome> {
    let pool = proxy_scan::load_pool(ctx, &source).await?;
    let mut outcome = TaskOutcome::new();
    outcome.target(ips.len() * ports.len());
    let mut confirmed = Vec::new();
    let mut candidates = Vec::new();
    let mut closed = Vec::new();
    let mut proxy_failure_count = 0usize;
    let semaphore = Arc::new(Semaphore::new(PROXY_SCAN_CONCURRENCY));
    let mut pending = JoinSet::new();

    for raw_ip in &ips {
        ctx.ensure_active()?;
        let ip = match canonical_ip(raw_ip) {
            Ok(ip) => ip,
            Err(err) => {
                outcome.error(format!("{raw_ip}: {err}"));
                outcome.skipped();
                continue;
            }
        };
        if let Err(err) = ctx.authorize_ip(ip) {
            outcome.error(err.to_string());
            outcome.skipped();
            continue;
        }
        for port in &ports {
            ctx.ensure_active()?;
            ctx.authorize_ip(ip)?;
            let proxies = pool.for_target(ip, attempts);
            if proxies.is_empty() {
                outcome.error(format!(
                    "{ip}:{port}: no SOCKS proxy from the selected source supports this target address"
                ));
                outcome.skipped();
                continue;
            }
            let task_ctx = ctx.clone();
            let permit = semaphore.clone();
            let port = *port;
            pending.spawn(async move {
                let _permit = permit.acquire_owned().await.expect("semaphore closed");
                probe_port_via_pool(
                    &task_ctx,
                    ip,
                    port,
                    proxies,
                    attempts,
                    confirmations,
                    verify_open_directly,
                )
                .await
            });
        }
    }

    while let Some(joined) = pending.join_next().await {
        if ctx.ensure_active().is_err() {
            pending.abort_all();
            while pending.join_next().await.is_some() {}
            return Err(anyhow::Error::new(TaskCancelled));
        }
        let report = joined.context("SOCKS port probe panicked")??;
        proxy_failure_count += report.proxy_failures;
        let data = json!({
            "port": report.port,
            "state": report.state,
            "proxy_source": pool.source.kind(),
            "open_votes": report.open_votes,
            "closed_votes": report.closed_votes,
            "proxy_failures": report.proxy_failures,
            "proxies": report.proxies,
            "attempts": report.attempts,
            "direct_verification": report.direct_verification,
        });
        outcome.observe(
            "tcp.connect",
            "port",
            "ip",
            &report.ip.to_string(),
            data,
            "allowed",
        );
        match report.state {
            "open" => confirmed.push(json!({
                "ip": report.ip.to_string(),
                "port": report.port,
                "votes": report.open_votes,
                "attempts": report.attempts.len(),
                "proxies": report.proxies,
                "attempt_details": report.attempts,
            })),
            "closed" => closed.push(json!({
                "ip": report.ip.to_string(),
                "port": report.port,
                "refusals": report.closed_votes,
            })),
            "error" => {
                let reason = report.errors.first().cloned().unwrap_or_else(|| {
                    "no definitive response through the combined SOCKS proxies".to_string()
                });
                candidates.push(json!({
                    "ip": report.ip.to_string(),
                    "port": report.port,
                    "state": "error",
                    "reason": reason,
                    "attempts": report.attempts.len(),
                    "attempt_details": report.attempts,
                }));
                outcome.error(format!(
                    "{}:{} could not be confirmed through SOCKS: {} proxy failure(s): {}",
                    report.ip, report.port, report.proxy_failures, reason
                ));
            }
            _ => candidates.push(json!({
                "ip": report.ip.to_string(),
                "port": report.port,
                "state": "candidate",
                "votes": report.open_votes,
                "attempts": report.attempts.len(),
                "proxies": report.proxies,
                "attempt_details": report.attempts,
                "direct_verification": report.direct_verification,
            })),
        }
        outcome.processed();
    }

    ctx.ensure_active()?;
    outcome.result = json!({
        "format_version": "1",
        "connection": "socks",
        "proxy_source": pool.source.kind(),
        "proxy_list_id": pool.source.list_id(),
        "proxy_count": pool.endpoints.len(),
        "proxy_pool_skipped": pool.skipped,
        "proxy_unverified_skipped": pool.unverified_skipped,
        "proxy_attempts": attempts,
        "proxy_confirmations": confirmations,
        "verify_open_directly": verify_open_directly,
        "proxy_failures": proxy_failure_count,
        "confirmed_ports": confirmed,
        "candidate_ports": candidates,
        "closed_ports": closed,
        "proxy_profile": null,
        "proxy_confirmation": format!("A port is open only when at least {confirmations} of {attempts} distinct SOCKS proxies report a successful CONNECT. One success is a candidate; proxy failures are never treated as a closed port."),
    });
    let result = outcome.result.clone();
    outcome.add_artifact("tcp", &format!("{}-tcp.json", ctx.job_id), &result)?;
    Ok(outcome.finalize())
}

async fn probe_port_via_pool(
    ctx: &TaskContext,
    ip: IpAddr,
    port: u16,
    proxies: Vec<ProxyEndpoint>,
    attempts: u8,
    confirmations: u8,
    verify_open_directly: bool,
) -> Result<PortReport> {
    let timeout = Duration::from_secs(ctx.config.http_timeout_seconds);
    let attempts = usize::from(attempts.max(1));
    let confirmations = usize::from(confirmations.max(1)).min(attempts);
    let mut open_votes = 0usize;
    let mut closed_votes = 0usize;
    let mut proxy_failures = 0usize;
    let mut proxies_used = Vec::new();
    let mut errors = Vec::new();
    let mut attempts_log = Vec::new();

    for proxy in proxies {
        ctx.ensure_active()?;
        ctx.authorize_ip(ip)?;
        if open_votes >= confirmations || open_votes + closed_votes >= attempts {
            break;
        }
        let label = proxy.label();
        let outcome = probe_via_proxy(proxy.protocol, proxy.addr, ip, port, timeout).await;
        match outcome {
            ProxyConnectOutcome::Open => {
                open_votes += 1;
                proxies_used.push(label.clone());
                attempts_log.push(json!({"proxy": label, "outcome": "open"}));
            }
            ProxyConnectOutcome::Refused => {
                closed_votes += 1;
                attempts_log.push(json!({"proxy": label, "outcome": "refused"}));
            }
            ProxyConnectOutcome::Failed(error) => {
                proxy_failures += 1;
                errors.push(format!("{label}: {error}"));
                attempts_log
                    .push(json!({"proxy": label, "outcome": "proxy_error", "error": error}));
            }
        }
    }

    let state = if open_votes >= confirmations {
        "open"
    } else if open_votes >= 1 {
        "candidate"
    } else if closed_votes >= confirmations {
        "closed"
    } else if proxy_failures > 0 {
        "error"
    } else {
        "candidate"
    };
    let mut state = state;
    let mut direct_verification = None;
    if verify_open_directly && state == "open" {
        match probe_tcp(
            ip,
            port,
            Duration::from_secs(ctx.config.http_timeout_seconds),
            &ctx.config.network_policy(),
        )
        .await
        {
            Ok(probe) if probe.state == ProbeState::Open => {}
            Ok(probe) => {
                state = "candidate";
                direct_verification = Some(probe.state.as_str());
            }
            Err(error) => {
                state = "candidate";
                direct_verification = Some("error");
                errors.push(format!("direct verification failed: {error}"));
            }
        }
    }

    Ok(PortReport {
        ip,
        port,
        state,
        open_votes,
        closed_votes,
        proxy_failures,
        proxies: proxies_used,
        errors,
        attempts: attempts_log,
        direct_verification,
    })
}

async fn run_proxy_probe(
    profile: &crate::config::Socks5Profile,
    ip: IpAddr,
    port: u16,
    timeout_seconds: u64,
) -> Result<crate::net::TcpProbe> {
    let started = std::time::Instant::now();
    let result = connect_via_socks5(profile, ip, port, Duration::from_secs(timeout_seconds)).await;
    let duration_ms = started.elapsed().as_millis();
    match result {
        Ok(_) => Ok(crate::net::TcpProbe {
            ip,
            port,
            state: ProbeState::Open,
            duration_ms,
            error: None,
        }),
        Err(err) => {
            let state = if err.to_string().to_ascii_lowercase().contains("timed out") {
                ProbeState::Timeout
            } else {
                ProbeState::Error
            };
            Ok(crate::net::TcpProbe {
                ip,
                port,
                state,
                duration_ms,
                error: Some(err.to_string()),
            })
        }
    }
}
