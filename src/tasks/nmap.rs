use crate::domain::{Job, JobStatus};
use crate::scope::canonical_ip;
use crate::tasks::proxy_scan::{self, ProxyEndpoint, ProxySource};
use crate::tasks::{dedup_strings, parse_params, registry, TaskContext, TaskOutcome};
use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NmapParams {
    ips: Vec<String>,
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    use_combined_proxies: bool,
    #[serde(default)]
    proxy_list_id: Option<String>,
    #[serde(default)]
    proxy_attempts: Option<u8>,
    #[serde(default)]
    proxy_confirmations: Option<u8>,
}

pub async fn run(job: &Job, ctx: &TaskContext) -> Result<TaskOutcome> {
    if !registry::nmap_available(&ctx.config) {
        anyhow::bail!(
            "nmap.profile is unavailable: Nmap is not installed or nmap_path is not configured"
        );
    }
    let params: NmapParams = parse_params(&job.params)?;
    let ips = dedup_strings(&params.ips);
    if ips.is_empty() {
        anyhow::bail!("nmap.profile requires at least one explicit IP");
    }
    if ips.len() > 128 {
        anyhow::bail!("nmap.profile accepts at most 128 addresses");
    }
    let mut ports = params.ports;
    if ports.is_empty() {
        ports = vec![22, 80, 443, 445, 3389, 8080, 8443];
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.len() > 1024 || ports.contains(&0) {
        anyhow::bail!("nmap.profile accepts 1-1024 non-zero TCP ports");
    }
    let mut validated = Vec::new();
    for raw in ips {
        let ip = canonical_ip(&raw)?;
        ctx.authorize_ip(ip)?;
        validated.push(ip);
    }
    if params.use_combined_proxies
        || params
            .proxy_list_id
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    {
        anyhow::ensure!(
            ctx.config.proxychains_available(),
            "Nmap through SOCKS requires proxychains_path / LASTEST_PROXYCHAINS_PATH on the worker"
        );
        let (source, attempts, confirmations) = proxy_scan::parse_config(
            params.use_combined_proxies,
            params.proxy_list_id.as_deref(),
            params.proxy_attempts,
            params.proxy_confirmations,
        )?;
        let source = source.context("SOCKS source is missing")?;
        return run_proxied(ctx, validated, ports, source, attempts, confirmations).await;
    }
    run_direct(ctx, validated, ports).await
}

async fn run_direct(
    ctx: &TaskContext,
    ips: Vec<std::net::IpAddr>,
    ports: Vec<u16>,
) -> Result<TaskOutcome> {
    let validated: Vec<String> = ips.iter().map(ToString::to_string).collect();
    let path = ctx
        .config
        .nmap_path
        .as_ref()
        .context("nmap path is missing")?;
    let port_list = ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut command = tokio::process::Command::new(path);
    command
        .args([
            "-sT",
            "-sV",
            "--version-light",
            "-Pn",
            "-n",
            "--unprivileged",
            "-oX",
            "-",
            "-p",
            &port_list,
        ])
        .args(&validated)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot start Nmap at {}", path.display()))?;
    let stdout = child.stdout.take().context("nmap stdout is unavailable")?;
    let stderr = child.stderr.take().context("nmap stderr is unavailable")?;
    let max_output = ctx.config.nmap_max_output_bytes as usize;
    let mut output = Vec::new();
    let mut limited = stdout.take(max_output as u64 + 1);
    let read_stdout = async {
        limited.read_to_end(&mut output).await?;
        Ok::<_, std::io::Error>(())
    };
    let mut err_buf = Vec::new();
    let read_stderr = async {
        let mut limited = stderr.take(64 * 1024);
        limited.read_to_end(&mut err_buf).await?;
        Ok::<_, std::io::Error>(())
    };
    let timeout = Duration::from_secs(ctx.config.nmap_timeout_seconds);
    let result = tokio::time::timeout(timeout, async {
        let (out, err, status) = tokio::join!(read_stdout, read_stderr, child.wait());
        out?;
        err?;
        status
    })
    .await;
    let status = match result {
        Ok(Ok(status)) => status,
        Ok(Err(err)) => anyhow::bail!("cannot read Nmap output: {err}"),
        Err(_) => {
            let _ = child.kill().await;
            anyhow::bail!(
                "Nmap exceeded the configured {} second timeout",
                ctx.config.nmap_timeout_seconds
            );
        }
    };
    if output.len() > max_output {
        anyhow::bail!("Nmap output exceeded the configured limit");
    }
    if !status.success() {
        let stderr = String::from_utf8_lossy(&err_buf);
        anyhow::bail!("Nmap exited with {status}: {}", stderr.trim());
    }
    let xml = String::from_utf8_lossy(&output).to_string();
    let doc = roxmltree::Document::parse(&xml).context("Nmap produced invalid XML")?;
    let mut outcome = TaskOutcome::new();
    let mut ports_found = 0usize;
    for host in doc.descendants().filter(|node| node.has_tag_name("host")) {
        let address = host
            .children()
            .find(|node| node.has_tag_name("address"))
            .and_then(|node| node.attribute("addr"))
            .unwrap_or_default()
            .to_string();
        let ip = canonical_ip(&address)?;
        ctx.authorize_ip(ip)?;
        for port in host.descendants().filter(|node| node.has_tag_name("port")) {
            ctx.ensure_active()?;
            let port_number = port.attribute("portid").unwrap_or("0");
            let protocol = port.attribute("protocol").unwrap_or("tcp");
            let state = port
                .children()
                .find(|node| node.has_tag_name("state"))
                .and_then(|node| node.attribute("state"))
                .unwrap_or("unknown");
            let service = port.children().find(|node| node.has_tag_name("service"));
            let name = service
                .and_then(|node| node.attribute("name"))
                .unwrap_or("");
            let product = service
                .and_then(|node| node.attribute("product"))
                .unwrap_or("");
            let version = service
                .and_then(|node| node.attribute("version"))
                .unwrap_or("");
            let extra = service
                .and_then(|node| node.attribute("extrainfo"))
                .unwrap_or("");
            let cpes: Vec<String> = service
                .map(|node| {
                    node.children()
                        .filter(|child| child.has_tag_name("cpe"))
                        .filter_map(|child| child.text().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if state == "open" {
                ports_found += 1;
            }
            outcome.observe(
                "nmap.profile",
                "service",
                "ip",
                &ip.to_string(),
                json!({
                    "port": port_number.parse::<u16>().unwrap_or(0),
                    "protocol": protocol,
                    "state": state,
                    "service": name,
                    "product": product,
                    "version": version,
                    "extrainfo": extra,
                    "cpe": cpes,
                    "profile": "tcp-service-connect-v1"
                }),
                "allowed",
            );
        }
        outcome.processed();
    }
    outcome.target(validated.len());
    outcome.result = json!({
        "format_version": "1",
        "open_ports": ports_found,
        "profile": "tcp-service-connect-v1",
        "nmap_args": ["-sT", "-sV", "--version-light", "-Pn", "-n", "--unprivileged", "-oX", "-"],
    });
    outcome.add_raw_artifact("nmap_xml", &format!("{}-nmap.xml", ctx.job_id), output);
    Ok(outcome.finalize())
}

#[derive(Debug)]
struct NmapAttempt {
    attempt: usize,
    proxy: String,
    status: &'static str,
    ports: BTreeMap<u16, String>,
    open_count: usize,
    error: Option<String>,
    xml: String,
}

#[derive(Debug)]
struct TargetScan {
    attempts: Vec<Value>,
    confirmed: Vec<(u16, usize, Vec<String>)>,
    candidates: Vec<(u16, usize, Vec<String>)>,
    suspicious: Vec<Value>,
    successful: usize,
    failed: usize,
    errors: Vec<String>,
    xml: Option<String>,
}

async fn run_proxied(
    ctx: &TaskContext,
    ips: Vec<std::net::IpAddr>,
    ports: Vec<u16>,
    source: ProxySource,
    attempts: u8,
    confirmations: u8,
) -> Result<TaskOutcome> {
    let pool = proxy_scan::load_pool(ctx, &source).await?;
    let mut outcome = TaskOutcome::new();
    outcome.target(ips.len());
    let mut attempts_result = Vec::new();
    let mut confirmed_result = Vec::new();
    let mut candidate_result = Vec::new();
    let mut target_result = Vec::new();
    let mut xml_artifact: Option<String> = None;
    let mut successful_targets = 0usize;

    for ip in ips {
        ctx.ensure_active()?;
        ctx.authorize_ip(ip)?;
        let candidates = pool.for_target(ip, attempts);
        if candidates.is_empty() {
            outcome.error(format!(
                "{ip}: no SOCKS proxy from the selected source supports this target address"
            ));
            continue;
        }
        let scan = scan_target(ctx, ip, &ports, candidates, attempts, confirmations).await?;
        if scan.successful == 0 {
            outcome.error(format!(
                "{ip}: every proxied Nmap attempt failed: {}",
                scan.errors.join("; ")
            ));
        } else {
            successful_targets += 1;
            outcome.processed();
        }
        if xml_artifact.is_none() {
            xml_artifact = scan.xml.clone();
        }
        target_result.push(json!({
            "ip": ip.to_string(),
            "successful_attempts": scan.successful,
            "failed_attempts": scan.failed,
            "confirmed_ports": scan.confirmed.iter().map(|(port, votes, _)| json!({"port": port, "votes": votes})).collect::<Vec<_>>(),
            "candidate_ports": scan.candidates.iter().map(|(port, votes, _)| json!({"port": port, "votes": votes})).collect::<Vec<_>>(),
            "suspicious_attempts": scan.suspicious,
            "errors": scan.errors,
        }));
        for (port, votes, proxies) in scan.confirmed {
            let data = json!({
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "profile": "nmap-proxied",
                "proxy_source": "combined",
                "votes": votes,
                "attempts": scan.successful,
                "proxies": proxies,
            });
            outcome.observe(
                "nmap.profile",
                "port",
                "ip",
                &ip.to_string(),
                data,
                "allowed",
            );
            confirmed_result.push(json!({
                "ip": ip.to_string(), "port": port, "votes": votes, "proxies": proxies
            }));
        }
        for (port, votes, proxies) in scan.candidates {
            let data = json!({
                "port": port,
                "protocol": "tcp",
                "state": "candidate",
                "profile": "nmap-proxied",
                "proxy_source": "combined",
                "votes": votes,
                "attempts": scan.successful,
                "proxies": proxies,
            });
            outcome.observe(
                "nmap.profile",
                "port",
                "ip",
                &ip.to_string(),
                data,
                "allowed",
            );
            candidate_result.push(json!({
                "ip": ip.to_string(), "port": port, "votes": votes, "proxies": proxies
            }));
        }
        attempts_result.extend(scan.attempts);
    }

    ctx.ensure_active()?;
    if successful_targets == 0 {
        outcome.status = JobStatus::Failed;
        if outcome.error.is_none() {
            outcome.error = Some("Every proxied Nmap target failed".to_string());
        }
    }
    outcome.result = json!({
        "format_version": "1",
        "mode": "nmap_proxied",
        "proxy_source": pool.source.kind(),
        "proxy_list_id": pool.source.list_id(),
        "proxy_count": pool.endpoints.len(),
        "proxy_pool_skipped": pool.skipped,
        "proxy_unverified_skipped": pool.unverified_skipped,
        "proxy_attempts": attempts,
        "proxy_confirmations": confirmations,
        "confirmed_ports": confirmed_result,
        "candidate_ports": candidate_result,
        "targets": target_result,
        "attempts": attempts_result,
        "nmap_args": ["-sT", "-n", "-T4", "-Pn", "--max-retries", "0", "--max-rtt-timeout", "2s", "-oX", "<attempt>.xml"],
        "note": "Proxied Nmap performs TCP connect port discovery only; service/version detection is disabled in this mode.",
    });
    let result = outcome.result.clone();
    outcome.add_artifact(
        "nmap_proxied",
        &format!("{}-nmap-proxied.json", ctx.job_id),
        &result,
    )?;
    if let Some(xml) = xml_artifact {
        outcome.add_raw_artifact(
            "nmap_xml",
            &format!("{}-nmap.xml", ctx.job_id),
            xml.into_bytes(),
        );
    }
    Ok(outcome.finalize())
}

async fn scan_target(
    ctx: &TaskContext,
    ip: std::net::IpAddr,
    ports: &[u16],
    candidates: Vec<ProxyEndpoint>,
    attempts: u8,
    confirmations: u8,
) -> Result<TargetScan> {
    let attempt_budget = usize::from(attempts.max(1));
    let confirmations = usize::from(confirmations.max(1)).min(attempt_budget);
    let mut attempts = Vec::new();
    let mut successful_attempts: Vec<NmapAttempt> = Vec::new();
    let mut failed = 0usize;
    let mut errors = Vec::new();
    let mut used = 0usize;
    let mut next_attempt = 0usize;
    let mut xml = None;

    while successful_attempts.len() < attempt_budget && used < candidates.len() {
        ctx.ensure_active()?;
        ctx.authorize_ip(ip)?;
        let needed = attempt_budget - successful_attempts.len();
        let batch: Vec<ProxyEndpoint> = candidates
            .iter()
            .skip(used)
            .take(needed.min(candidates.len() - used))
            .cloned()
            .collect();
        if batch.is_empty() {
            break;
        }
        used += batch.len();
        let mut set = tokio::task::JoinSet::new();
        for proxy in batch {
            next_attempt += 1;
            let attempt_no = next_attempt;
            let task_ctx = ctx.clone();
            let ports = ports.to_vec();
            set.spawn(async move {
                run_proxied_attempt(&task_ctx, ip, &ports, proxy, attempt_no).await
            });
        }
        let mut results = Vec::new();
        while let Some(joined) = set.join_next().await {
            results.push(joined.context("proxied Nmap attempt panicked")??);
        }
        results.sort_by_key(|attempt| attempt.attempt);
        for attempt in results {
            attempts.push(json!({
                "attempt": attempt.attempt,
                "proxy": attempt.proxy.clone(),
                "status": attempt.status,
                "open_ports": attempt.open_count,
                "error": attempt.error.clone(),
            }));
            if attempt.status == "ok" {
                if xml.is_none() && !attempt.xml.is_empty() {
                    xml = Some(attempt.xml.clone());
                }
                successful_attempts.push(attempt);
            } else {
                failed += 1;
                if let Some(error) = attempt.error {
                    errors.push(error);
                }
            }
        }
    }

    let total_ports = ports.len();
    let suspicious_indices = detect_suspicious(&successful_attempts, total_ports);
    let mut votes: BTreeMap<u16, usize> = BTreeMap::new();
    let mut voters: BTreeMap<u16, Vec<String>> = BTreeMap::new();
    let mut suspicious = Vec::new();
    for attempt in &successful_attempts {
        if suspicious_indices.contains(&attempt.attempt) {
            suspicious.push(json!({
                "attempt": attempt.attempt,
                "proxy": attempt.proxy.clone(),
                "open_ports": attempt.open_count,
            }));
            continue;
        }
        for (port, state) in &attempt.ports {
            if !matches!(state.as_str(), "open" | "open|filtered") {
                continue;
            }
            *votes.entry(*port).or_default() += 1;
            voters.entry(*port).or_default().push(attempt.proxy.clone());
        }
    }
    // Reflect the final suspicious flag in the already collected summaries.
    for summary in &mut attempts {
        if let Some(attempt) = summary["attempt"].as_u64() {
            summary["suspicious"] = json!(suspicious_indices.contains(&(attempt as usize)));
        }
    }

    let mut confirmed = Vec::new();
    let mut candidates_ports = Vec::new();
    for (port, count) in votes {
        let proxies = voters.remove(&port).unwrap_or_default();
        if count >= confirmations {
            confirmed.push((port, count, proxies));
        } else if count > 0 {
            candidates_ports.push((port, count, proxies));
        }
    }

    Ok(TargetScan {
        attempts,
        confirmed,
        candidates: candidates_ports,
        suspicious,
        successful: successful_attempts.len(),
        failed,
        errors,
        xml,
    })
}

fn detect_suspicious(
    attempts: &[NmapAttempt],
    total_ports: usize,
) -> std::collections::HashSet<usize> {
    let mut result = std::collections::HashSet::new();
    if attempts.is_empty() {
        return result;
    }
    let mut counts: Vec<usize> = attempts.iter().map(|attempt| attempt.open_count).collect();
    counts.sort_unstable();
    let mid = counts.len() / 2;
    let baseline = if counts.len() % 2 == 1 {
        counts[mid]
    } else {
        (counts[mid - 1] + counts[mid]) / 2
    };
    let absolute_threshold = 80.max(total_ports / 4);
    let relative_threshold = 40.max(total_ports * 15 / 100);
    for attempt in attempts {
        let count = attempt.open_count;
        let absolute = count >= absolute_threshold;
        let relative = baseline <= 20
            && count >= relative_threshold
            && count >= 20.max(baseline.saturating_mul(3));
        if absolute || relative {
            result.insert(attempt.attempt);
        }
    }
    result
}

async fn run_proxied_attempt(
    ctx: &TaskContext,
    ip: std::net::IpAddr,
    ports: &[u16],
    proxy: ProxyEndpoint,
    attempt_no: usize,
) -> Result<NmapAttempt> {
    ctx.ensure_active()?;
    let proxychains = ctx
        .config
        .proxychains_path
        .as_ref()
        .context("proxychains path is not configured")?;
    let nmap = ctx
        .config
        .nmap_path
        .as_ref()
        .context("nmap path is missing")?;
    let proxychains = std::path::absolute(proxychains)?;
    let nmap = std::path::absolute(nmap)?;
    std::fs::create_dir_all(ctx.config.tmp_dir())?;
    let dir = tempfile::tempdir_in(ctx.config.tmp_dir())?;
    let config_path = dir.path().join("proxychains.conf");
    let xml_path = dir.path().join("scan.xml");
    let port_list = ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let timeout_ms = ctx
        .config
        .http_timeout_seconds
        .saturating_mul(1000)
        .max(1000);
    let host = if proxy.host.contains(':') {
        format!("[{}]", proxy.host)
    } else {
        proxy.host.clone()
    };
    std::fs::write(
        &config_path,
        format!(
            "strict_chain\nproxy_dns\ntcp_connect_time_out {timeout_ms}\ntcp_read_time_out {timeout_ms}\n[ProxyList]\n{} {} {}\n",
            proxy.protocol.as_str(),
            host,
            proxy.port
        ),
    )?;
    let mut command = tokio::process::Command::new(&proxychains);
    command
        .arg("-f")
        .arg(&config_path)
        .arg(nmap)
        .args([
            "-sT",
            "-n",
            "-T4",
            "-Pn",
            "--max-retries",
            "0",
            "--max-rtt-timeout",
            "2s",
            "-p",
            &port_list,
            "-oX",
        ])
        .arg(&xml_path)
        .arg(ip.to_string())
        .current_dir(dir.path())
        .env_clear()
        .env("HOME", dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot start proxychains at {}", proxychains.display()))?;
    let stdout = child
        .stdout
        .take()
        .context("proxychains stdout is unavailable")?;
    let stderr = child
        .stderr
        .take()
        .context("proxychains stderr is unavailable")?;
    let max_output = ctx.config.nmap_max_output_bytes as usize;
    let mut output = Vec::new();
    let mut limited = stdout.take(max_output as u64 + 1);
    let read_stdout = async {
        limited.read_to_end(&mut output).await?;
        Ok::<_, std::io::Error>(())
    };
    let mut err_buf = Vec::new();
    let read_stderr = async {
        let mut limited = stderr.take(64 * 1024);
        limited.read_to_end(&mut err_buf).await?;
        Ok::<_, std::io::Error>(())
    };
    let timeout = Duration::from_secs(ctx.config.nmap_timeout_seconds);
    let run = tokio::time::timeout(timeout, async {
        let (out, err, status) = tokio::join!(read_stdout, read_stderr, child.wait());
        out?;
        err?;
        status
    })
    .await;
    let mut forced_error = None;
    let return_code = match run {
        Ok(Ok(status)) => status.code(),
        Ok(Err(error)) => {
            let _ = child.kill().await;
            forced_error = Some(format!("cannot read proxied Nmap output: {error}"));
            None
        }
        Err(_) => {
            let _ = child.kill().await;
            forced_error = Some(format!(
                "proxied Nmap exceeded the configured {} second timeout",
                ctx.config.nmap_timeout_seconds
            ));
            None
        }
    };
    let stdout_text = String::from_utf8_lossy(&output);
    let stderr_text = String::from_utf8_lossy(&err_buf);
    let mut parsed = BTreeMap::new();
    let mut xml_text = String::new();
    let mut xml_valid = false;
    if let Ok(text) = std::fs::read_to_string(&xml_path) {
        xml_text = text;
        if let Some(ports) = parse_nmap_xml(&xml_text) {
            parsed = ports;
            xml_valid = true;
        }
    }
    if !xml_valid {
        parsed = parse_nmap_stdout(&stdout_text);
    }
    let scan_done = stdout_text
        .to_ascii_lowercase()
        .contains("nmap scan report for")
        && stdout_text.to_ascii_lowercase().contains("nmap done:");
    let success = xml_valid || scan_done || !parsed.is_empty();
    let open_count = parsed
        .values()
        .filter(|state| matches!(state.as_str(), "open" | "open|filtered"))
        .count();
    let error = if success {
        None
    } else if let Some(error) = forced_error {
        Some(error)
    } else {
        tracing::warn!(
            proxy = %proxy.label(),
            ip = %ip,
            stderr = %stderr_text.trim(),
            "proxied Nmap attempt failed"
        );
        Some(format!(
            "proxychains/Nmap failed without a complete result (exit {})",
            return_code.map_or("signal".to_string(), |code| code.to_string())
        ))
    };
    Ok(NmapAttempt {
        attempt: attempt_no,
        proxy: proxy.label(),
        status: if success { "ok" } else { "error" },
        ports: parsed,
        open_count,
        error,
        xml: xml_text,
    })
}

// Small helper to keep the timeout branch readable without inventing a second
// result type.
fn parse_nmap_xml(xml: &str) -> Option<BTreeMap<u16, String>> {
    if xml.trim().is_empty() {
        return None;
    }
    let doc = roxmltree::Document::parse(xml).ok()?;
    if !doc.descendants().any(|node| node.has_tag_name("host")) {
        return None;
    }
    let mut ports = BTreeMap::new();
    for port in doc.descendants().filter(|node| node.has_tag_name("port")) {
        let Some(port_id) = port
            .attribute("portid")
            .and_then(|value| value.parse::<u16>().ok())
        else {
            continue;
        };
        let state = port
            .children()
            .find(|node| node.has_tag_name("state"))
            .and_then(|node| node.attribute("state"))
            .unwrap_or("unknown")
            .to_string();
        ports.insert(port_id, state);
    }
    Some(ports)
}

fn parse_nmap_stdout(stdout: &str) -> BTreeMap<u16, String> {
    let mut ports = BTreeMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let Some((port, protocol)) = first.split_once('/') else {
            continue;
        };
        if protocol != "tcp" {
            continue;
        }
        let Ok(port) = port.parse::<u16>() else {
            continue;
        };
        if let Some(state) = parts.next() {
            ports.insert(port, state.to_string());
        }
    }
    ports
}
