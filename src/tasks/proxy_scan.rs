//! Shared snapshot and selection of the installation-wide SOCKS pool.

use crate::net::socks::SocksProtocol;
use crate::tasks::TaskContext;
use anyhow::{Context, Result};
use rand::seq::IndexedRandom;
use std::net::{IpAddr, SocketAddr};

/// Default distinct proxies targeted per port/target before giving up.
pub(crate) const DEFAULT_ATTEMPTS: u8 = 3;
/// Default distinct proxies that must confirm a port before it is open.
pub(crate) const DEFAULT_CONFIRMATIONS: u8 = 2;
/// Hard upper bound accepted from task parameters.
pub(crate) const MAX_ATTEMPTS: u8 = 10;
/// Extra attempts allowed when a proxy fails before answering.
const PROXY_RETRIES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProxySource {
    Combined,
    List(String),
}

impl ProxySource {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::Combined => "combined",
            Self::List(_) => "list",
        }
    }

    pub(crate) fn list_id(&self) -> Option<&str> {
        match self {
            Self::Combined => None,
            Self::List(id) => Some(id),
        }
    }
}

pub(crate) fn parse_config(
    use_combined: bool,
    list_id: Option<&str>,
    attempts: Option<u8>,
    confirmations: Option<u8>,
) -> Result<(Option<ProxySource>, u8, u8)> {
    let list_id = list_id.map(str::trim).filter(|value| !value.is_empty());
    let source = match (use_combined, list_id) {
        (true, Some(_)) => {
            anyhow::bail!("use_combined_proxies cannot be combined with proxy_list_id")
        }
        (true, None) => Some(ProxySource::Combined),
        (false, Some(id)) => Some(ProxySource::List(id.to_string())),
        (false, None) => None,
    };
    let attempts = attempts.unwrap_or(DEFAULT_ATTEMPTS);
    anyhow::ensure!(
        (1..=MAX_ATTEMPTS).contains(&attempts),
        "proxy_attempts must be between 1 and {MAX_ATTEMPTS}"
    );
    let confirmations = confirmations.unwrap_or(DEFAULT_CONFIRMATIONS);
    anyhow::ensure!(
        confirmations >= 1 && confirmations <= attempts,
        "proxy_confirmations must be between 1 and proxy_attempts"
    );
    Ok((source, attempts, confirmations))
}

#[derive(Debug, Clone)]
pub(crate) struct ProxyEndpoint {
    /// Stable ordinal inside this task's snapshot, used in results instead of
    /// exposing proxy infrastructure addresses to project viewers.
    pub id: usize,
    pub protocol: SocksProtocol,
    pub host: String,
    pub port: u16,
    pub addr: SocketAddr,
    pub latency_ms: u64,
}

impl ProxyEndpoint {
    pub(crate) fn label(&self) -> String {
        format!("{}#{}", self.protocol.as_str(), self.id)
    }
}

#[derive(Debug)]
pub(crate) struct ProxyPool {
    pub source: ProxySource,
    pub endpoints: Vec<ProxyEndpoint>,
    /// Number of proxies from the selected source excluded for this job by DNS
    /// or network policy.
    pub skipped: usize,
    /// Proxies whose last check ran without the negative sanity check.
    pub unverified_skipped: usize,
}

impl ProxyPool {
    /// A random, duplicate-free selection for one target. SOCKS4 proxies are
    /// omitted for IPv6 destinations because the protocol cannot address them.
    pub(crate) fn for_target(&self, target: IpAddr, attempts: u8) -> Vec<ProxyEndpoint> {
        self.sample(target, usize::from(attempts.max(1)) + PROXY_RETRIES)
    }

    /// Enough distinct proxies for the first pass and, when enabled, a second
    /// confirmation pass that must not reuse the first pass proxies.
    pub(crate) fn for_port(
        &self,
        target: IpAddr,
        attempts: u8,
        second_pass: bool,
    ) -> Vec<ProxyEndpoint> {
        let per_pass = usize::from(attempts.max(1)) + PROXY_RETRIES;
        self.sample(target, per_pass * if second_pass { 2 } else { 1 })
    }

    fn sample(&self, target: IpAddr, limit: usize) -> Vec<ProxyEndpoint> {
        if target.is_ipv4() {
            return self
                .endpoints
                .choose_multiple(&mut rand::rng(), limit)
                .cloned()
                .collect();
        }
        let socks5: Vec<&ProxyEndpoint> = self
            .endpoints
            .iter()
            .filter(|proxy| proxy.protocol == SocksProtocol::Socks5)
            .collect();
        socks5
            .choose_multiple(&mut rand::rng(), limit)
            .cloned()
            .cloned()
            .collect()
    }
}

pub(crate) async fn load_pool(ctx: &TaskContext, source: &ProxySource) -> Result<ProxyPool> {
    let available = match source {
        ProxySource::Combined => ctx.db.combined_proxy_results()?.context(
            "No completed SOCKS proxy check exists. Run a check in Administration → SOCKS first.",
        )?,
        ProxySource::List(id) => {
            let list = ctx
                .db
                .proxy_list_by_id(id)?
                .context("The selected SOCKS list no longer exists")?;
            let results = ctx.db.proxy_results_for_list(id)?;
            match results {
                Some(items) if items.is_empty() => anyhow::bail!(
                    "The selected SOCKS list '{}' has no completed check with working proxies. Run a check first.",
                    list.filename
                ),
                Some(items) => items,
                None => anyhow::bail!(
                    "The selected SOCKS list '{}' has no completed check with working proxies. Run a check first.",
                    list.filename
                ),
            }
        }
    };
    anyhow::ensure!(
        !available.is_empty(),
        "The selected SOCKS source has no working proxies. Run a check in Administration → SOCKS first."
    );

    let mut unverified_skipped = 0usize;
    let available: Vec<_> = available
        .into_iter()
        .filter(|proxy| {
            if proxy.negative_check_enabled {
                true
            } else {
                unverified_skipped += 1;
                false
            }
        })
        .collect();
    anyhow::ensure!(
        !available.is_empty(),
        "The selected SOCKS source contains only proxies checked without the negative sanity check. Re-run the check with Negative check enabled."
    );
    if unverified_skipped > 0 {
        tracing::warn!(
            count = unverified_skipped,
            "SOCKS proxies checked without the negative sanity check were ignored"
        );
    }

    let dns = ctx.dns()?;
    let policy = ctx.config.network_policy();
    let mut endpoints = Vec::new();
    let mut skipped = 0usize;
    for proxy in available {
        match crate::proxies::resolve_permitted_addr(&proxy.host, proxy.port, &dns, &policy).await {
            Ok(addr) => endpoints.push(ProxyEndpoint {
                id: 0,
                protocol: proxy.proxy_type,
                host: proxy.host,
                port: proxy.port,
                addr,
                latency_ms: proxy.latency_ms,
            }),
            Err(error) => {
                skipped += 1;
                tracing::warn!(
                    proxy = %format!("{}://{}:{}", proxy.proxy_type.as_str(), proxy.host, proxy.port),
                    error = %format!("{error:#}"),
                    "SOCKS proxy skipped"
                );
            }
        }
    }
    anyhow::ensure!(
        !endpoints.is_empty(),
        "No proxy from the selected SOCKS source satisfies DNS and network policy ({skipped} skipped)"
    );
    endpoints.sort_by(|left, right| {
        left.latency_ms
            .cmp(&right.latency_ms)
            .then_with(|| left.host.cmp(&right.host))
            .then_with(|| left.port.cmp(&right.port))
    });
    for (index, endpoint) in endpoints.iter_mut().enumerate() {
        endpoint.id = index + 1;
    }
    Ok(ProxyPool {
        source: source.clone(),
        endpoints,
        skipped,
        unverified_skipped,
    })
}
