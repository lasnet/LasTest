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

fn default_true() -> bool {
    true
}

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
    #[serde(default = "default_true")]
    second_pass: bool,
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
            params.second_pass,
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
    attempts: Vec<Value>,
    verification: Option<Value>,
    closed_basis: Option<&'static str>,
    reason: Option<&'static str>,
}

#[derive(Debug)]
struct RoundResult {
    open: usize,
    closed: usize,
    failures: usize,
    proxies: Vec<String>,
    attempts: Vec<Value>,
}

async fn run_combined_proxy(
    ctx: &TaskContext,
    ips: Vec<String>,
    ports: Vec<u16>,
    source: ProxySource,
    attempts: u8,
    confirmations: u8,
    second_pass: bool,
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
            let proxies = pool.for_port(ip, attempts, second_pass);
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
                    second_pass,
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
            "verification": report.verification,
            "closed_basis": report.closed_basis,
            "reason": report.reason,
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
                "verification": report.verification,
            })),
            "closed" => closed.push(json!({
                "ip": report.ip.to_string(),
                "port": report.port,
                "basis": report.closed_basis,
                "proxy_failures": report.proxy_failures,
                "attempts": report.attempts.len(),
            })),
            _ => candidates.push(json!({
                "ip": report.ip.to_string(),
                "port": report.port,
                "state": "candidate",
                "reason": report.reason,
                "votes": report.open_votes,
                "attempts": report.attempts.len(),
                "proxies": report.proxies,
                "attempt_details": report.attempts,
                "verification": report.verification,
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
        "second_pass": second_pass,
        "proxy_failures": proxy_failure_count,
        "confirmed_ports": confirmed,
        "candidate_ports": candidates,
        "closed_ports": closed,
        "proxy_profile": null,
        "proxy_confirmation": format!("A port is open only when at least {confirmations} of {attempts} distinct SOCKS proxies report a successful CONNECT. Ports that pass are checked again with fresh proxies when the second pass is enabled. Ports with no successful CONNECT are closed; proxy failures are counted separately."),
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
    second_pass: bool,
) -> Result<PortReport> {
    let timeout = Duration::from_secs(ctx.config.http_timeout_seconds);
    let attempts = usize::from(attempts.max(1));
    let confirmations = usize::from(confirmations.max(1)).min(attempts);
    let mut cursor = 0usize;
    let first = run_proxy_round(
        ctx,
        ip,
        port,
        &proxies,
        &mut cursor,
        attempts,
        confirmations,
        1,
        timeout,
    )
    .await?;

    let mut open_votes = first.open;
    let mut closed_votes = first.closed;
    let mut proxy_failures = first.failures;
    let mut proxies_used = first.proxies;
    let mut attempts_log = first.attempts;
    let mut state = if open_votes >= confirmations {
        "open"
    } else if open_votes >= 1 {
        "candidate"
    } else {
        "closed"
    };
    let mut verification = None;
    let mut reason = None;

    if state == "open" && second_pass {
        let second = run_proxy_round(
            ctx,
            ip,
            port,
            &proxies,
            &mut cursor,
            attempts,
            confirmations,
            2,
            timeout,
        )
        .await?;
        open_votes += second.open;
        closed_votes += second.closed;
        proxy_failures += second.failures;
        proxies_used.extend(second.proxies);
        verification = Some(json!({
            "attempts": attempts,
            "confirmations": confirmations,
            "open_votes": second.open,
            "attempt_details": second.attempts,
        }));
        attempts_log.extend(second.attempts);
        if second.open < confirmations {
            state = "candidate";
            reason = Some("second confirmation pass failed");
        }
    }

    let closed_basis = if state == "closed" {
        Some(if closed_votes >= confirmations {
            "refused"
        } else {
            "no_successful_connect"
        })
    } else {
        None
    };

    Ok(PortReport {
        ip,
        port,
        state,
        open_votes,
        closed_votes,
        proxy_failures,
        proxies: proxies_used,
        attempts: attempts_log,
        verification,
        closed_basis,
        reason,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_proxy_round(
    ctx: &TaskContext,
    ip: IpAddr,
    port: u16,
    proxies: &[ProxyEndpoint],
    cursor: &mut usize,
    attempts: usize,
    confirmations: usize,
    stage: u8,
    timeout: Duration,
) -> Result<RoundResult> {
    let mut result = RoundResult {
        open: 0,
        closed: 0,
        failures: 0,
        proxies: Vec::new(),
        attempts: Vec::new(),
    };
    while *cursor < proxies.len()
        && result.open < confirmations
        && result.open + result.closed < attempts
    {
        ctx.ensure_active()?;
        ctx.authorize_ip(ip)?;
        let proxy = &proxies[*cursor];
        *cursor += 1;
        let label = proxy.label();
        match probe_via_proxy(proxy.protocol, proxy.addr, ip, port, timeout).await {
            ProxyConnectOutcome::Open => {
                result.open += 1;
                result.proxies.push(label.clone());
                result.attempts.push(json!({
                    "stage": stage,
                    "proxy": label,
                    "outcome": "open",
                }));
            }
            ProxyConnectOutcome::Refused => {
                result.closed += 1;
                result.attempts.push(json!({
                    "stage": stage,
                    "proxy": label,
                    "outcome": "refused",
                }));
            }
            ProxyConnectOutcome::Failed(error) => {
                result.failures += 1;
                result.attempts.push(json!({
                    "stage": stage,
                    "proxy": label,
                    "outcome": "proxy_error",
                    "error": error,
                }));
            }
        }
    }
    Ok(result)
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
