//! Passive lookup of known URLs from authenticated HTTPS providers.
use super::{provider, web_urls, TaskContext};
use anyhow::{ensure, Context, Result};
use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::Value;
use std::collections::HashSet;
use std::time::Duration;
use url::Url;

const MAX_PAGES: usize = 150;

#[derive(Clone, Copy)]
pub(super) enum Source {
    Urlscan,
    VirusTotal,
}

impl Source {
    pub(super) async fn collect(
        self,
        client: &reqwest::Client,
        ctx: &TaskContext,
        domain: &str,
        limit: usize,
    ) -> Result<(Vec<Url>, Option<String>)> {
        let (provider_id, header_name, endpoint, max_page_size) = match self {
            Self::Urlscan => ("urlscan", "api-key", &ctx.config.urlscan_search_url, 100),
            Self::VirusTotal => ("virustotal", "x-apikey", &ctx.config.virustotal_api_url, 40),
        };
        let key = crate::provider_settings::read_key(&ctx.db, &ctx.config, provider_id)?;
        if matches!(self, Self::VirusTotal) {
            ensure!(
                key.is_some(),
                "configure a VirusTotal Premium API key in Settings → API"
            );
        }
        let mut headers = HeaderMap::new();
        if let Some(key) = key {
            let mut value = HeaderValue::from_str(&key).context("invalid provider API key")?;
            value.set_sensitive(true);
            headers.insert(header_name, value);
        }
        let mut endpoint = Url::parse(endpoint).context("invalid provider endpoint")?;
        let page_size = limit.min(max_page_size);
        match self {
            Self::Urlscan => {
                endpoint
                    .query_pairs_mut()
                    .append_pair(
                        "q",
                        &format!("page.domain.keyword:\"{domain}\" AND task.visibility:public"),
                    )
                    .append_pair("size", &page_size.to_string());
            }
            Self::VirusTotal => {
                endpoint
                    .path_segments_mut()
                    .map_err(|_| anyhow::anyhow!("invalid VirusTotal endpoint path"))?
                    .pop_if_empty()
                    .extend(["domains", domain, "urls"]);
                endpoint
                    .query_pairs_mut()
                    .append_pair("limit", &page_size.to_string());
            }
        }

        let mut urls = Vec::new();
        let search = async {
            let mut seen = HashSet::new();
            let mut cursors = HashSet::new();
            let mut request_url = endpoint.clone();
            for _ in 0..MAX_PAGES {
                ctx.authorize_host(domain)?;
                let (status, body, truncated) = provider::get_json(
                    client,
                    request_url.as_str(),
                    headers.clone(),
                    ctx.config.max_body_bytes,
                )
                .await
                .map_err(|_| anyhow::anyhow!("provider request failed"))?;
                ctx.authorize_host(domain)?;
                if status == 404 && matches!(self, Self::VirusTotal) {
                    return Ok(());
                }
                if matches!(status, 401 | 403) && matches!(self, Self::VirusTotal) {
                    anyhow::bail!(
                        "VirusTotal returned HTTP {status}; check key and Premium API access"
                    );
                }
                ensure!(status == 200, "provider returned HTTP {status}");
                ensure!(
                    !truncated,
                    "provider response exceeded the configured body limit"
                );
                let body = body.context("provider returned invalid JSON")?;
                let items = body[self.items_key()]
                    .as_array()
                    .context("provider response did not contain a result list")?;
                for item in items {
                    let Some(raw) = self.result_url(item, !headers.is_empty()) else {
                        continue;
                    };
                    let Some(url) = web_urls::normalize_str(raw) else {
                        continue;
                    };
                    if url.host_str() != Some(domain) {
                        continue;
                    }
                    if seen.insert(url.clone()) {
                        urls.push(url);
                    }
                    if urls.len() >= limit {
                        return Ok(());
                    }
                }
                let Some(cursor) = self.next_cursor(&endpoint, &body, items, page_size)? else {
                    return Ok(());
                };
                ensure!(
                    cursors.insert(cursor.clone()),
                    "provider repeated a pagination cursor"
                );
                request_url = endpoint.clone();
                request_url.query_pairs_mut().append_pair(
                    match self {
                        Self::Urlscan => "search_after",
                        Self::VirusTotal => "cursor",
                    },
                    &cursor,
                );
            }
            anyhow::bail!("provider page limit reached");
        };
        let result = {
            let deadline = Duration::from_secs(ctx.config.url_tools_timeout_seconds);
            let search = tokio::time::timeout(deadline, search);
            tokio::pin!(search);
            let mut scope_check = tokio::time::interval(Duration::from_millis(200));
            loop {
                tokio::select! {
                    result = &mut search => break result.context("provider search timed out").and_then(|result| result),
                    _ = scope_check.tick() => ctx.authorize_host(domain)?,
                }
            }
        };
        ctx.authorize_host(domain)?;
        match result {
            Ok(()) => Ok((urls, None)),
            Err(error) if urls.is_empty() => Err(error),
            Err(error) => Ok((urls, Some(error.to_string()))),
        }
    }

    fn items_key(self) -> &'static str {
        match self {
            Self::Urlscan => "results",
            Self::VirusTotal => "data",
        }
    }

    fn result_url(self, item: &Value, authenticated: bool) -> Option<&str> {
        match self {
            Self::Urlscan => {
                // An installation-wide key may see private scans owned by a different project.
                match item.pointer("/task/visibility").and_then(Value::as_str) {
                    Some("public") => {}
                    None if !authenticated => {}
                    _ => return None,
                }
                item.pointer("/page/url")?.as_str()
            }
            Self::VirusTotal => item.pointer("/attributes/url")?.as_str(),
        }
    }

    fn next_cursor(
        self,
        endpoint: &Url,
        body: &Value,
        items: &[Value],
        page_size: usize,
    ) -> Result<Option<String>> {
        match self {
            Self::Urlscan if items.len() < page_size => Ok(None),
            Self::Urlscan => {
                // has_more only signals that the total count was capped.
                let sort = items
                    .last()
                    .and_then(|item| item.get("sort"))
                    .and_then(Value::as_array)
                    .context("urlscan response did not contain a pagination cursor")?;
                let mut parts = Vec::new();
                for value in sort {
                    match value {
                        Value::String(s) if !s.is_empty() && !s.contains(',') => {
                            parts.push(s.clone())
                        }
                        Value::Number(n) => parts.push(n.to_string()),
                        _ => anyhow::bail!("invalid urlscan pagination cursor"),
                    }
                }
                ensure!(!parts.is_empty(), "empty urlscan pagination cursor");
                Ok(Some(parts.join(",")))
            }
            Self::VirusTotal => {
                let Some(next) = body.pointer("/links/next").and_then(Value::as_str) else {
                    return Ok(None);
                };
                let next = endpoint
                    .join(next)
                    .context("invalid VirusTotal pagination link")?;
                ensure!(
                    endpoint.origin() == next.origin()
                        && endpoint.path() == next.path()
                        && next.username().is_empty()
                        && next.password().is_none(),
                    "VirusTotal pagination link points to an unexpected endpoint"
                );
                let cursor = next
                    .query_pairs()
                    .find_map(|(name, value)| {
                        (name == "cursor" && !value.is_empty()).then_some(value)
                    })
                    .context("VirusTotal pagination link has no cursor")?;
                Ok(Some(cursor.into_owned()))
            }
        }
    }
}
