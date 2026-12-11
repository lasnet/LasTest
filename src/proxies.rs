//! Administration SOCKS proxy list parsing and concurrent health-checking.
//!
//! Adapted from LasTest 1.x / pentest-platform `proxy_pool.py`:
//! - Accepts SOCKS4 and SOCKS5 addresses from a file or pasted text.
//! - Probes each proxy against a live TCP destination (`1.1.1.1:443` by default)
//!   and records latency.
//! - Optionally runs a negative sanity check against a closed port (`1.1.1.1:65535` by
//!   default) to reject fake/transparent proxies that report success for every port.
//! - Enforces `NetworkPolicy` on proxy hosts and target hosts before connecting.

use crate::config::Config;
use crate::db::proxies::{
    AliveProxyResult, FailedProxyResult, InvalidProxyEntry, ProxyCandidate, ProxyCheckConfig,
    ProxyCheckRun, StartProxyCheckError,
};
use crate::db::Db;
use crate::domain::now_rfc3339;
use crate::net::socks::{SocksProbeTarget, SocksProtocol};
use crate::net::DnsClient;
use crate::scope::{canonical_ip, normalize_domain, NetworkPolicy};
use anyhow::Result;
use serde_json::json;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::task::JoinSet;

pub const MAX_PROXY_LIST_BYTES: usize = 1024 * 1024;
pub const MAX_PROXY_ENTRIES: usize = 5_000;
const CHECK_CONCURRENCY: usize = 24;

struct ActiveCheck {
    check_id: String,
    cancel: watch::Sender<bool>,
}

#[derive(Default)]
pub struct ProxyCheckerState {
    active: Mutex<Option<ActiveCheck>>,
}

impl ProxyCheckerState {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn recover_orphaned_checks(&self, db: &Db) -> Result<()> {
        let active = self.active.lock().await;
        if active.is_none() {
            db.interrupt_orphaned_proxy_checks()?;
        }
        Ok(())
    }

    pub async fn cancel(&self, check_id: Option<&str>) -> Option<String> {
        let guard = self.active.lock().await;
        let active = guard.as_ref()?;
        if let Some(expected) = check_id {
            if active.check_id != expected {
                return None;
            }
        }
        let _ = active.cancel.send(true);
        Some(active.check_id.clone())
    }
}

fn parse_proxy_line(line: &str) -> Result<(SocksProtocol, String, u16)> {
    let raw = line.trim();
    if raw.is_empty() {
        anyhow::bail!("empty proxy line");
    }
    let (protocol, raw) = match raw.split_once("://") {
        Some((scheme, addr)) if scheme.eq_ignore_ascii_case("socks4") => {
            (SocksProtocol::Socks4, addr)
        }
        Some((scheme, addr)) if scheme.eq_ignore_ascii_case("socks5") => {
            (SocksProtocol::Socks5, addr)
        }
        Some(_) => anyhow::bail!("proxy scheme must be socks4:// or socks5://"),
        None => (SocksProtocol::Socks5, raw),
    };
    if raw.contains('@') {
        anyhow::bail!("proxy line must be in host:port format without credentials");
    }
    let (host, port_raw) = if let Some(rest) = raw.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            anyhow::bail!("proxy line must be in host:port format");
        };
        let ip =
            canonical_ip(host).map_err(|_| anyhow::anyhow!("invalid IPv6 proxy host: {host}"))?;
        if !matches!(ip, IpAddr::V6(_)) {
            anyhow::bail!("bracketed host must be IPv6");
        }
        (ip.to_string(), port_part)
    } else {
        let Some((host, port_raw)) = raw.rsplit_once(':') else {
            anyhow::bail!("proxy line must be in host:port format");
        };
        let host = host.trim();
        if host.is_empty() {
            anyhow::bail!("proxy host is empty");
        }
        if host.chars().any(char::is_whitespace) {
            anyhow::bail!("proxy host contains whitespace");
        }
        if host.contains(':') {
            anyhow::bail!("IPv6 proxy host must be wrapped in brackets, e.g. [::1]:1080");
        }
        let normalized = if let Ok(ip) = canonical_ip(host) {
            ip.to_string()
        } else {
            normalize_domain(host).map_err(|_| anyhow::anyhow!("invalid proxy host: {host}"))?
        };
        (normalized, port_raw)
    };
    let port: u16 = port_raw
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("proxy port must be an integer between 1 and 65535"))?;
    if port == 0 {
        anyhow::bail!("proxy port must be in range 1..65535");
    }
    Ok((protocol, host, port))
}

pub fn parse_proxy_list(
    contents: &str,
    count_duplicate_lines: bool,
) -> Result<(Vec<ProxyCandidate>, Vec<InvalidProxyEntry>)> {
    anyhow::ensure!(
        contents.len() <= MAX_PROXY_LIST_BYTES,
        "Proxy list must be at most 1 MiB"
    );
    let lines = contents
        .trim_start_matches('\u{feff}')
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'));
    if count_duplicate_lines {
        anyhow::ensure!(
            lines.clone().nth(MAX_PROXY_ENTRIES).is_none(),
            "Pasted list exceeds the {MAX_PROXY_ENTRIES} entry limit"
        );
    }
    let mut entries = Vec::new();
    let mut invalid = Vec::new();
    let mut seen = HashSet::new();
    let mut next_id = 1usize;

    for (line_no, line) in lines {
        match parse_proxy_line(line) {
            Ok((proxy_type, host, port)) => {
                if seen.insert((proxy_type, host.clone(), port)) {
                    entries.push(ProxyCandidate {
                        id: format!("pivot{next_id}"),
                        proxy_type,
                        host,
                        port,
                    });
                    next_id += 1;
                }
            }
            Err(error) => {
                invalid.push(InvalidProxyEntry {
                    id: format!("invalid_{line_no}"),
                    source_line: line.chars().take(256).collect(),
                    error: error.to_string(),
                });
            }
        }
        anyhow::ensure!(
            entries.len() + invalid.len() <= MAX_PROXY_ENTRIES,
            "Proxy list exceeds the {MAX_PROXY_ENTRIES} entry limit"
        );
    }
    anyhow::ensure!(
        !entries.is_empty() || !invalid.is_empty(),
        "Proxy list is empty"
    );
    Ok((entries, invalid))
}

fn validate_target_endpoint(
    host: &str,
    port: u16,
    label: &str,
    policy: &NetworkPolicy,
) -> Result<String> {
    let raw = host.trim();
    anyhow::ensure!(!raw.is_empty(), "{label} host must not be empty");
    anyhow::ensure!(
        !raw.contains("://") && !raw.chars().any(char::is_whitespace),
        "{label} host must be a bare IP address or DNS name"
    );
    anyhow::ensure!(port > 0, "{label} port must be between 1 and 65535");
    if let Ok(ip) = canonical_ip(raw) {
        policy.permits(ip)?;
        return Ok(ip.to_string());
    }
    let domain = normalize_domain(raw)?;
    if domain == "localhost" {
        policy.permits("127.0.0.1".parse()?)?;
    }
    Ok(domain)
}

fn normalize_and_validate_config(
    policy: &NetworkPolicy,
    mut check: ProxyCheckConfig,
) -> Result<ProxyCheckConfig> {
    anyhow::ensure!(
        (1..=30).contains(&check.timeout_seconds),
        "timeout_seconds must be between 1 and 30"
    );
    check.target_host =
        validate_target_endpoint(&check.target_host, check.target_port, "target", policy)?;
    check.closed_target_host = if check.negative_check_enabled {
        validate_target_endpoint(
            &check.closed_target_host,
            check.closed_target_port,
            "closed_target",
            policy,
        )?
    } else {
        check.closed_target_host.trim().to_string()
    };
    Ok(check)
}

enum ProbeOutcome {
    Alive(AliveProxyResult),
    Failed(FailedProxyResult),
}

pub(crate) async fn resolve_permitted_addr(
    host: &str,
    port: u16,
    dns: &DnsClient,
    policy: &NetworkPolicy,
) -> Result<SocketAddr> {
    if let Ok(ip) = canonical_ip(host) {
        policy.permits(ip)?;
        return Ok(SocketAddr::new(ip, port));
    }
    let ips = dns.resolve_ips(host).await?;
    let mut last_error = None;
    for ip in ips {
        match policy.permits(ip) {
            Ok(()) => return Ok(SocketAddr::new(ip, port)),
            Err(error) => last_error = Some(anyhow::Error::from(error)),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("no permitted address for {host}")))
}

async fn check_one_proxy(
    entry: ProxyCandidate,
    check_config: ProxyCheckConfig,
    target: SocketAddr,
    closed_target: Option<SocketAddr>,
    dns: DnsClient,
    policy: NetworkPolicy,
    mut cancel: watch::Receiver<bool>,
) -> Option<ProbeOutcome> {
    if *cancel.borrow() {
        return None;
    }
    let timeout = Duration::from_secs(check_config.timeout_seconds);
    let run = async {
        let target = SocksProbeTarget::new(entry.proxy_type, target)?;
        let closed_target = closed_target
            .map(|target| SocksProbeTarget::new(entry.proxy_type, target))
            .transpose()?;
        let addr = resolve_permitted_addr(&entry.host, entry.port, &dns, &policy).await?;
        let positive = target.connect(addr, timeout).await?;
        if !positive.success {
            anyhow::bail!("{}", positive.message);
        }
        let mut negative_note = String::new();
        if let Some(closed_target) = closed_target {
            match closed_target.connect(addr, timeout).await {
                Ok(outcome) if outcome.success => {
                    anyhow::bail!(
                        "negative check unexpectedly succeeded for {}:{}",
                        check_config.closed_target_host,
                        check_config.closed_target_port
                    );
                }
                Ok(outcome) => negative_note = outcome.message,
                Err(error) => negative_note = error.to_string(),
            }
        }
        Ok::<_, anyhow::Error>((positive.latency_ms, negative_note))
    };
    let outcome = tokio::select! {
        result = run => result,
        _ = wait_cancelled(&mut cancel) => return None,
    };
    Some(match outcome {
        Ok((latency_ms, negative_check_note)) => ProbeOutcome::Alive(AliveProxyResult {
            id: entry.id,
            proxy_type: entry.proxy_type,
            host: entry.host,
            port: entry.port,
            latency_ms,
            negative_check_enabled: check_config.negative_check_enabled,
            negative_check_note,
            checked_at: now_rfc3339(),
        }),
        Err(error) => ProbeOutcome::Failed(FailedProxyResult {
            id: entry.id,
            proxy_type: entry.proxy_type,
            host: entry.host,
            port: entry.port,
            source_line: None,
            error: error.to_string(),
            checked_at: now_rfc3339(),
        }),
    })
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub enum StartCheckError {
    InvalidConfig(String),
    NoList,
    EmptyList,
    AlreadyRunning,
    Internal(anyhow::Error),
}

pub async fn start_proxy_check(
    db: Db,
    config: Config,
    checker: Arc<ProxyCheckerState>,
    actor: String,
    list_id: Option<&str>,
    raw_check: ProxyCheckConfig,
) -> std::result::Result<ProxyCheckRun, StartCheckError> {
    let policy = config.network_policy();
    let check_config = normalize_and_validate_config(&policy, raw_check)
        .map_err(|error| StartCheckError::InvalidConfig(error.to_string()))?;
    let dns = DnsClient::new(&config).map_err(StartCheckError::Internal)?;
    let target = resolve_permitted_addr(
        &check_config.target_host,
        check_config.target_port,
        &dns,
        &policy,
    )
    .await
    .map_err(|error| StartCheckError::InvalidConfig(format!("Target host: {error}")))?;
    let closed_target = if check_config.negative_check_enabled {
        let closed = resolve_permitted_addr(
            &check_config.closed_target_host,
            check_config.closed_target_port,
            &dns,
            &policy,
        )
        .await
        .map_err(|error| StartCheckError::InvalidConfig(format!("Closed target host: {error}")))?;
        if target == closed {
            return Err(StartCheckError::InvalidConfig(
                "The positive and negative checks must use different endpoints".to_string(),
            ));
        }
        Some(closed)
    } else {
        None
    };
    let mut active = checker.active.lock().await;
    if active.is_some() {
        return Err(StartCheckError::AlreadyRunning);
    }
    db.interrupt_orphaned_proxy_checks()
        .map_err(StartCheckError::Internal)?;

    let (list, run) = match db.start_proxy_check(&actor, list_id, &check_config) {
        Ok(started) => started,
        Err(StartProxyCheckError::NoList) => return Err(StartCheckError::NoList),
        Err(StartProxyCheckError::EmptyList) => return Err(StartCheckError::EmptyList),
        Err(StartProxyCheckError::AlreadyRunning) => return Err(StartCheckError::AlreadyRunning),
        Err(StartProxyCheckError::Other(err)) => return Err(StartCheckError::Internal(err)),
    };

    let (cancel_tx, cancel_rx) = watch::channel(false);
    *active = Some(ActiveCheck {
        check_id: run.id.clone(),
        cancel: cancel_tx,
    });
    drop(active);

    let run_return = run.clone();
    tokio::spawn(async move {
        execute_proxy_check(
            db,
            checker,
            actor,
            run,
            list.entries,
            target,
            closed_target,
            cancel_rx,
            dns,
            policy,
        )
        .await;
    });

    Ok(run_return)
}

#[allow(clippy::too_many_arguments)]
async fn execute_proxy_check(
    db: Db,
    checker: Arc<ProxyCheckerState>,
    actor: String,
    run: ProxyCheckRun,
    entries: Vec<ProxyCandidate>,
    target: SocketAddr,
    closed_target: Option<SocketAddr>,
    cancel: watch::Receiver<bool>,
    dns: DnsClient,
    policy: NetworkPolicy,
) {
    let check_id = run.id.clone();
    let mut alive = Vec::new();
    let mut failed = run.failed.clone();
    let mut checked = run.checked;
    let total = run.total;

    let semaphore = Arc::new(Semaphore::new(CHECK_CONCURRENCY));
    let mut set = JoinSet::new();
    for entry in entries {
        let permit = match semaphore.clone().acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        if *cancel.borrow() {
            drop(permit);
            break;
        }
        let check_config = run.config.clone();
        let dns = dns.clone();
        let policy = policy.clone();
        let cancel = cancel.clone();
        set.spawn(async move {
            let outcome = check_one_proxy(
                entry,
                check_config,
                target,
                closed_target,
                dns,
                policy,
                cancel,
            )
            .await;
            drop(permit);
            outcome
        });
        while let Some(joined) = set.try_join_next() {
            if let Ok(Some(outcome)) = joined {
                record_outcome(outcome, &mut checked, &mut alive, &mut failed);
                if checked.is_multiple_of(10) {
                    let _ = db.update_proxy_check_progress(&check_id, checked, &alive, &failed);
                }
            }
        }
    }

    while let Some(joined) = set.join_next().await {
        if let Ok(Some(outcome)) = joined {
            record_outcome(outcome, &mut checked, &mut alive, &mut failed);
            if checked.is_multiple_of(10) {
                let _ = db.update_proxy_check_progress(&check_id, checked, &alive, &failed);
            }
        }
    }

    alive.sort_by(|a, b| {
        a.latency_ms
            .cmp(&b.latency_ms)
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.port.cmp(&b.port))
    });

    let (final_status, error) = if *cancel.borrow() {
        ("cancelled", Some("proxy check cancelled by administrator"))
    } else if checked != total {
        ("failed", Some("proxy check did not finish all entries"))
    } else {
        ("completed", None)
    };
    if let Err(error) =
        db.finish_proxy_check(&check_id, final_status, checked, &alive, &failed, error)
    {
        tracing::error!(%check_id, %error, "Could not publish SOCKS check results");
    } else {
        let _ = db.audit(
            &actor,
            "proxy_check.finish",
            "proxy_check",
            Some(&check_id),
            &json!({
                "status": final_status,
                "total": total,
                "checked": checked,
                "alive": alive.len(),
                "failed": failed.len(),
            }),
        );
    }

    let mut guard = checker.active.lock().await;
    if guard.as_ref().is_some_and(|item| item.check_id == check_id) {
        *guard = None;
    }
}

fn record_outcome(
    outcome: ProbeOutcome,
    checked: &mut usize,
    alive: &mut Vec<AliveProxyResult>,
    failed: &mut Vec<FailedProxyResult>,
) {
    *checked += 1;
    match outcome {
        ProbeOutcome::Alive(item) => alive.push(item),
        ProbeOutcome::Failed(item) => failed.push(item),
    }
}
