//! Inventory metadata derived from saved IP observations and local prefixes.
use crate::scope::canonical_ip;
use anyhow::{ensure, Result};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;
use tokio::io::AsyncReadExt;

const MAX_CATALOG_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prefix {
    #[serde(deserialize_with = "parse_network")]
    network: IpNet,
    organization: String,
    provider: String,
}

fn parse_network<'de, D: Deserializer<'de>>(deserializer: D) -> Result<IpNet, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}

static BUILTIN: LazyLock<Vec<(Prefix, &str)>> = LazyLock::new(|| {
    [
        (
            "185.215.4.0/24 176.57.64.0/22 193.3.17.0/24 45.155.60.0/24",
            "Tilda Publishing JSC",
            "tilda",
            "ripe-registry",
        ),
        (
            "103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 104.16.0.0/13 104.24.0.0/14 \
             108.162.192.0/18 131.0.72.0/22 141.101.64.0/18 162.158.0.0/15 172.64.0.0/13 \
             173.245.48.0/20 188.114.96.0/20 190.93.240.0/20 197.234.240.0/22 198.41.128.0/17 \
             2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 \
             2a06:98c0::/29 2c0f:f248::/32",
            "Cloudflare",
            "cloudflare",
            "cloudflare-published-ranges",
        ),
    ]
    .into_iter()
    .flat_map(|(ranges, organization, provider, source)| {
        ranges.split_whitespace().map(move |network| {
            (
                Prefix {
                    network: network.parse().expect("valid built-in network prefix"),
                    organization: organization.to_string(),
                    provider: provider.to_string(),
                },
                source,
            )
        })
    })
    .collect()
});

#[derive(Default)]
pub(super) struct PrefixCatalog(Vec<Prefix>);

impl PrefixCatalog {
    pub(super) async fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("ip-networks.json");
        let metadata = match tokio::fs::metadata(&path).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(metadata.is_file(), "IP networks catalog is not a file");
        let file = tokio::fs::File::open(path).await?;
        let mut data = Vec::new();
        file.take(MAX_CATALOG_BYTES + 1)
            .read_to_end(&mut data)
            .await?;
        ensure!(
            data.len() as u64 <= MAX_CATALOG_BYTES,
            "IP networks catalog exceeds 1 MiB"
        );
        let prefixes: Vec<Prefix> = serde_json::from_slice(&data)?;
        let mut seen = BTreeSet::new();
        for prefix in &prefixes {
            ensure!(
                prefix.network.prefix_len() > 0
                    && prefix.network == prefix.network.trunc()
                    && seen.insert(prefix.network)
                    && !prefix.organization.trim().is_empty()
                    && prefix.organization.len() <= 160
                    && !prefix.organization.chars().any(char::is_control)
                    && !prefix.provider.is_empty()
                    && prefix.provider.len() <= 48
                    && prefix.provider.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    }),
                "invalid or duplicate IP networks catalog entry"
            );
        }
        Ok(Self(prefixes))
    }

    pub(super) fn for_addresses(&self, addresses: &[String], passive: &Value) -> Vec<Value> {
        let addresses: BTreeSet<_> = addresses
            .iter()
            .filter_map(|address| canonical_ip(address).ok())
            .collect();
        let mut result = Vec::new();
        for ip in addresses {
            let best = self
                .0
                .iter()
                .map(|entry| (entry, "local-prefix-catalog"))
                .chain(BUILTIN.iter().map(|(entry, source)| (entry, *source)))
                .filter(|(entry, _)| entry.network.contains(&ip))
                .max_by_key(|(entry, source)| {
                    (
                        entry.network.prefix_len(),
                        *source == "local-prefix-catalog",
                    )
                });
            if let Some((entry, source)) = best {
                result.push(json!({
                    "ip": ip,
                    "network": entry.network.to_string(),
                    "organization": entry.organization,
                    "provider": entry.provider,
                    "kind": "address-range",
                    "source": source,
                }));
            }
            let mut seen = BTreeSet::new();
            for report in passive["reports"].as_array().into_iter().flatten() {
                if report["ip"]
                    .as_str()
                    .and_then(|address| canonical_ip(address).ok())
                    != Some(ip)
                {
                    continue;
                }
                let data = &report["data"];
                let asn = data["asn"].as_u64();
                let organization = data["organization"]
                    .as_str()
                    .filter(|name| !name.trim().is_empty());
                let Some(source) = report["source"].as_str() else {
                    continue;
                };
                if (asn.is_some() || organization.is_some())
                    && seen.insert((source, asn, organization))
                {
                    result.push(json!({
                        "ip": ip,
                        "asn": asn,
                        "organization": organization,
                        "provider": organization.and_then(provider_for_asn),
                        "kind": "asn-operator",
                        "source": source,
                        "observed_at": report["observed_at"],
                    }));
                }
            }
        }
        result
    }
}

fn provider_for_asn(organization: &str) -> Option<&'static str> {
    let lower = organization.to_ascii_lowercase();
    let name = lower.trim();
    [
        ("amazon", "aws"),
        ("microsoft", "microsoft"),
        ("google", "google"),
        ("cloudflare", "cloudflare"),
        ("hetzner", "hetzner"),
        ("digitalocean", "digitalocean"),
        ("ovh", "ovhcloud"),
        ("yandex", "yandex"),
        ("tilda publishing", "tilda"),
        ("ddos-guard", "ddos-guard"),
    ]
    .into_iter()
    .find_map(|(prefix, provider)| {
        name.strip_prefix(prefix)
            .filter(|rest| rest.is_empty() || rest.starts_with([' ', ',', '.']))
            .map(|_| provider)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn range_holder_and_routing_operator_are_independent_per_ip() {
        let passive = json!({"reports":[
            {"ip":"185.215.4.66","source":"censys","data":{"asn":57724,"organization":"DDOS-GUARD LTD"}},
            {"ip":"203.0.113.7","source":"censys","data":{"asn":64500,"organization":"Other"}}
        ]});
        let addresses = ["185.215.4.66", "185.215.5.66", "2606:4700::1"].map(str::to_string);
        let rows = PrefixCatalog::default().for_addresses(&addresses, &passive);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["organization"], "Tilda Publishing JSC");
        assert_eq!(rows[0]["kind"], "address-range");
        assert_eq!(rows[1]["organization"], "DDOS-GUARD LTD");
        assert_eq!(rows[1]["kind"], "asn-operator");
        assert_eq!(rows[2]["provider"], "cloudflare");
    }
}
