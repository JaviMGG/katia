//! DNS observations for the audited domain (hickory-resolver). Read-only public records only.

use std::net::IpAddr;

use hickory_resolver::TokioResolver;
use hickory_resolver::proto::rr::{RData, RecordType};
use serde::{Deserialize, Serialize};

/// Public DNS data. `None` means the query failed (not the same as "no records").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DnsReport {
    pub addresses: Vec<IpAddr>,
    /// CAA records of the closest zone that publishes them, e.g. `example.com issue letsencrypt.org`.
    pub caa: Option<Vec<String>>,
    /// TXT records at the domain apex.
    pub txt: Option<Vec<String>>,
    /// TXT records at `_dmarc.<domain>`.
    pub dmarc: Option<Vec<String>>,
    /// MX records as `preference exchange`.
    pub mx: Option<Vec<String>>,
}

/// Builds the system resolver. `None` when the system configuration cannot be read.
pub fn resolver() -> Option<TokioResolver> {
    TokioResolver::builder_tokio().ok()?.build().ok()
}

/// Collects the DNS observations. Failed queries are recorded as `None`.
pub async fn collect(
    resolver: Option<&TokioResolver>,
    domain: &str,
    addresses: Vec<IpAddr>,
) -> DnsReport {
    let Some(resolver) = resolver else {
        return DnsReport {
            addresses,
            caa: None,
            txt: None,
            dmarc: None,
            mx: None,
        };
    };
    let dmarc_name = format!("_dmarc.{domain}");
    DnsReport {
        addresses,
        caa: lookup_caa(resolver, domain).await,
        txt: lookup_txt(resolver, domain).await,
        dmarc: lookup_txt(resolver, &dmarc_name).await,
        mx: lookup_mx(resolver, domain).await,
    }
}

/// CAA lookup climbing from the domain to its parents, stopping before the top-level label (RFC 8659).
async fn lookup_caa(resolver: &TokioResolver, domain: &str) -> Option<Vec<String>> {
    let labels: Vec<&str> = domain.split('.').collect();
    for start in 0..labels.len().saturating_sub(1) {
        let zone = labels[start..].join(".");
        match resolver.lookup(zone.as_str(), RecordType::CAA).await {
            Ok(lookup) => {
                let records: Vec<String> = lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::CAA(caa) => Some(format!(
                            "{zone} {} {}",
                            caa.tag,
                            String::from_utf8_lossy(&caa.value)
                        )),
                        _ => None,
                    })
                    .collect();
                if !records.is_empty() {
                    return Some(records);
                }
            }
            Err(error) if error.is_no_records_found() => continue,
            Err(_) => return None,
        }
    }
    Some(Vec::new())
}

async fn lookup_txt(resolver: &TokioResolver, name: &str) -> Option<Vec<String>> {
    match resolver.lookup(name, RecordType::TXT).await {
        Ok(lookup) => Some(
            lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
                            .collect::<String>(),
                    ),
                    _ => None,
                })
                .collect(),
        ),
        Err(error) if error.is_no_records_found() => Some(Vec::new()),
        Err(_) => None,
    }
}

async fn lookup_mx(resolver: &TokioResolver, domain: &str) -> Option<Vec<String>> {
    match resolver.lookup(domain, RecordType::MX).await {
        Ok(lookup) => Some(
            lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::MX(mx) => Some(format!("{} {}", mx.preference, mx.exchange)),
                    _ => None,
                })
                .collect(),
        ),
        Err(error) if error.is_no_records_found() => Some(Vec::new()),
        Err(_) => None,
    }
}
