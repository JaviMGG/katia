//! Controlled remote probe: follows the redirect chain of a URL reading headers only.
//!
//! SSRF rules (see docs/ARCHITECTURE.md):
//! - Only `http` and `https` are allowed.
//! - Names are resolved by this module; every resolved address is classified and the request is
//!   refused if any of them is not public (fail closed). The connection is pinned to the validated
//!   addresses, so DNS cannot change between the check and the connection (no rebinding).
//! - Proxies are disabled (`no_proxy`) so that no request bypasses the checks.
//! - Redirects are never followed by the HTTP client. Each `Location` is revalidated as a new hop.
//! - At most `MAX_REDIRECTS` hops, a per-hop timeout and a total time budget.
//! - Bodies are never read: the response is dropped after its status line and headers.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use url::Host;

use crate::host::{IpClass, classify_ip};

pub const MAX_REDIRECTS: usize = 5;
pub const HOP_TIMEOUT: Duration = Duration::from_secs(5);
pub const TOTAL_BUDGET: Duration = Duration::from_secs(20);
const DNS_TIMEOUT: Duration = Duration::from_secs(3);
const USER_AGENT: &str = "KATIA-LinkInspector/0.1";

/// One request/response exchange in the chain. The query string is never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// The chain ended with a non-redirect response.
    Completed,
    /// More than `MAX_REDIRECTS` redirects.
    TooManyRedirects,
    /// A hop targeted a non-public address or a reserved name. Nothing was contacted.
    Blocked { url: String, reason: String },
    /// The TLS session could not be verified. Shown as a heuristic indicator.
    TlsFailed { url: String, reason: String },
    /// Connection or protocol failure.
    Failed { url: String, reason: String },
    /// The total time budget was exhausted.
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectChain {
    pub hops: Vec<RedirectHop>,
    /// Last URL reached (sanitized), when there is one.
    pub final_url: Option<String>,
    pub outcome: ProbeOutcome,
}

/// Why a target cannot be contacted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockReason {
    Scheme(String),
    NoHost,
    InternalName,
    Address { ip: IpAddr, class: IpClass },
    NoAddress,
    Dns,
}

impl BlockReason {
    pub fn describe(&self) -> String {
        match self {
            Self::Scheme(s) => format!("esquema `{s}` no permitido"),
            Self::NoHost => "la URL no tiene host".into(),
            Self::InternalName => "nombre interno o reservado".into(),
            Self::Address { ip, class } => format!("dirección {} ({})", ip, class.describe()),
            Self::NoAddress => "el nombre no resuelve a ninguna dirección".into(),
            Self::Dns => "fallo de resolución DNS".into(),
        }
    }
}

/// Names that never refer to public hosts, whatever their resolution.
pub fn is_internal_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    const SUFFIXES: &[&str] = &[
        ".localhost",
        ".local",
        ".internal",
        ".lan",
        ".home.arpa",
        ".localdomain",
        ".intranet",
        ".corp",
        ".private",
    ];
    host == "localhost"
        || host == "metadata"
        || host == "instance-data"
        || !host.contains('.')
        || SUFFIXES.iter().any(|s| host.ends_with(s))
}

/// Checks a URL before any connection. Returns the addresses to pin the connection to, or `None`
/// for IP literals (which need no pinning). Public names are resolved here, within `DNS_TIMEOUT`.
pub async fn validate_target(url: &Url) -> Result<Option<(String, Vec<SocketAddr>)>, BlockReason> {
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(BlockReason::Scheme(other.to_string())),
    }
    let port = url.port_or_known_default().ok_or(BlockReason::NoHost)?;
    match url.host().ok_or(BlockReason::NoHost)? {
        Host::Ipv4(ip) => check_literal(IpAddr::V4(ip)).map(|()| None),
        Host::Ipv6(ip) => check_literal(IpAddr::V6(ip)).map(|()| None),
        Host::Domain(name) => {
            if is_internal_name(name) {
                return Err(BlockReason::InternalName);
            }
            let lookup = tokio::time::timeout(
                DNS_TIMEOUT,
                tokio::net::lookup_host((name.to_string(), port)),
            )
            .await
            .map_err(|_| BlockReason::Dns)?
            .map_err(|_| BlockReason::Dns)?;
            let addresses: Vec<SocketAddr> = lookup.collect();
            if addresses.is_empty() {
                return Err(BlockReason::NoAddress);
            }
            for address in &addresses {
                let class = classify_ip(address.ip());
                if class.is_blocked() {
                    return Err(BlockReason::Address {
                        ip: address.ip(),
                        class,
                    });
                }
            }
            Ok(Some((name.to_string(), addresses)))
        }
    }
}

fn check_literal(ip: IpAddr) -> Result<(), BlockReason> {
    let class = classify_ip(ip);
    if class.is_blocked() {
        Err(BlockReason::Address { ip, class })
    } else {
        Ok(())
    }
}

/// URL without user information, query or fragment. Safe to store and display.
pub fn sanitize(url: &Url) -> String {
    let mut clean = url.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.set_query(None);
    clean.set_fragment(None);
    clean.to_string()
}

fn build_client(
    pinned: Option<(String, Vec<SocketAddr>)>,
    timeout: Duration,
) -> reqwest::Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent(USER_AGENT);
    if let Some((host, addresses)) = pinned {
        builder = builder.resolve_to_addrs(&host, &addresses);
    }
    builder.build()
}

/// Follows redirects hop by hop, validating every target. Reads no response bodies.
pub async fn probe_redirects(start: &Url) -> RedirectChain {
    let deadline = Instant::now() + TOTAL_BUDGET;
    let mut current = start.clone();
    let mut hops: Vec<RedirectHop> = Vec::new();

    loop {
        let current_text = sanitize(&current);
        if hops.len() > MAX_REDIRECTS {
            return chain(hops, Some(current_text), ProbeOutcome::TooManyRedirects);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return chain(hops, Some(current_text), ProbeOutcome::TimedOut);
        };

        let pinned = match tokio::time::timeout(remaining, validate_target(&current)).await {
            Err(_) => return chain(hops, Some(current_text), ProbeOutcome::TimedOut),
            Ok(Err(reason)) => {
                let outcome = ProbeOutcome::Blocked {
                    url: current_text.clone(),
                    reason: reason.describe(),
                };
                return chain(hops, Some(current_text), outcome);
            }
            Ok(Ok(pinned)) => pinned,
        };

        let hop_timeout = HOP_TIMEOUT.min(remaining);
        let client = match build_client(pinned, hop_timeout) {
            Ok(client) => client,
            Err(_) => {
                let outcome = ProbeOutcome::Failed {
                    url: current_text.clone(),
                    reason: "no se pudo preparar el cliente de red".into(),
                };
                return chain(hops, Some(current_text), outcome);
            }
        };

        let response = match send_headers_only(&client, &current).await {
            Ok(response) => response,
            Err(error) => {
                let outcome = classify_failure(&error, &current, current_text.clone());
                return chain(hops, Some(current_text), outcome);
            }
        };

        let status = response.status().as_u16();
        let location = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        // The body is never read; dropping the response closes the exchange.
        drop(response);

        let next = match (&location, (300..400).contains(&status)) {
            (Some(target), true) => current.join(target).ok(),
            _ => None,
        };
        hops.push(RedirectHop {
            url: current_text.clone(),
            status,
            location: location.as_ref().map(|_| {
                next.as_ref()
                    .map_or_else(|| "no válida".to_string(), sanitize)
            }),
        });
        match next {
            Some(next_url) => current = next_url,
            None => {
                let final_url = Some(current_text);
                return chain(hops, final_url, ProbeOutcome::Completed);
            }
        }
    }
}

/// HEAD first; if the server refuses HEAD, GET is used with the body still unread.
async fn send_headers_only(
    client: &reqwest::Client,
    url: &Url,
) -> reqwest::Result<reqwest::Response> {
    let head = client.head(url.clone()).send().await?;
    if matches!(head.status().as_u16(), 405 | 501) {
        drop(head);
        return client.get(url.clone()).send().await;
    }
    Ok(head)
}

fn classify_failure(error: &reqwest::Error, url: &Url, text: String) -> ProbeOutcome {
    if error.is_timeout() {
        return ProbeOutcome::Failed {
            url: text,
            reason: "tiempo de espera agotado".into(),
        };
    }
    if url.scheme() == "https" && error.is_connect() {
        return ProbeOutcome::TlsFailed {
            url: text,
            reason: "no se pudo establecer una conexión TLS verificada".into(),
        };
    }
    ProbeOutcome::Failed {
        url: text,
        reason: "error de conexión o de protocolo".into(),
    }
}

fn chain(
    hops: Vec<RedirectHop>,
    final_url: Option<String>,
    outcome: ProbeOutcome,
) -> RedirectChain {
    RedirectChain {
        hops,
        final_url,
        outcome,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> Url {
        Url::parse(text).expect("valid test url")
    }

    #[tokio::test]
    async fn refuses_loopback_metadata_and_private_literals() {
        for text in [
            "http://127.0.0.1/admin",
            "http://[::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/",
            "http://192.168.1.1/",
            "http://0x7f000001/",
            "http://2130706433/",
            "http://[::ffff:169.254.169.254]/",
            "http://100.100.100.200/",
        ] {
            assert!(
                matches!(
                    validate_target(&url(text)).await,
                    Err(BlockReason::Address { .. })
                ),
                "debe bloquearse: {text}"
            );
        }
    }

    #[tokio::test]
    async fn refuses_internal_names_and_non_http_schemes() {
        assert!(matches!(
            validate_target(&url("http://localhost:8080/")).await,
            Err(BlockReason::InternalName)
        ));
        assert!(matches!(
            validate_target(&url("http://metadata.google.internal/computeMetadata/v1/")).await,
            Err(BlockReason::InternalName)
        ));
        assert!(matches!(
            validate_target(&url("http://intranet/")).await,
            Err(BlockReason::InternalName)
        ));
        assert!(matches!(
            validate_target(&url("file:///etc/passwd")).await,
            Err(BlockReason::Scheme(_))
        ));
    }

    #[tokio::test]
    async fn public_literal_passes_without_pinning() {
        let result = validate_target(&url("https://1.1.1.1/")).await;
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn sanitize_drops_credentials_query_and_fragment() {
        let clean = sanitize(&url("https://user:secret@example.com/a/b?token=abc#frag"));
        assert_eq!(clean, "https://example.com/a/b");
    }

    #[tokio::test]
    async fn probe_blocks_before_connecting_to_internal_start() {
        let chain = probe_redirects(&url("http://127.0.0.1:9/")).await;
        assert!(chain.hops.is_empty());
        assert!(matches!(chain.outcome, ProbeOutcome::Blocked { .. }));
    }

    #[tokio::test]
    #[ignore = "requires network access"]
    async fn probe_follows_a_live_redirect_chain_headers_only() {
        let chain = probe_redirects(&url("http://example.com/")).await;
        assert!(!chain.hops.is_empty(), "al menos una cabecera recibida");
        assert_eq!(chain.outcome, ProbeOutcome::Completed);
    }
}
