//! Controlled outbound policy: destination validation (SSRF rules), DNS resolution and limits.
//!
//! Rules enforced here and in `transport`:
//! - Every resolved address is checked; if ANY address is non-public the request is refused.
//! - The connection goes to a validated address (pinned), so DNS is not resolved twice.
//! - Only ports 80 and 443 are used; no credentials in URLs.
//! - Time limits on connect and on each request.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use url::Url;

use crate::cert::CertInfo;

/// Crypto provider for every TLS connection of the auditor (ring).
///
/// The ring provider is marked deprecated upstream only because it lacks post-quantum key
/// exchange, which a passive audit client does not need. This is the single place that uses it.
#[allow(deprecated)]
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub const HTTP_PORT: u16 = 80;
pub const HTTPS_PORT: u16 = 443;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const IO_TIMEOUT: Duration = Duration::from_secs(15);
/// Largest response body kept in memory for one request.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Largest response header block accepted.
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Redirects followed on the main site (each hop is one request, same host only).
pub const MAX_REDIRECTS: usize = 3;

/// Outcome of a TLS handshake attempt. Certificate data is kept even when verification fails.
#[derive(Debug, Clone, PartialEq)]
pub struct TlsObservation {
    pub verified: bool,
    pub protocol: Option<String>,
    pub cipher_suite: Option<String>,
    /// Certificates presented by the server, leaf first.
    pub chain: Vec<CertInfo>,
    pub error: Option<String>,
}

/// Network failure classes. Messages are user-facing and never contain response data.
#[derive(Debug, Clone, PartialEq)]
pub enum NetError {
    /// Destination refused by policy (non-public address, unsupported URL, redirect not followed).
    Blocked(String),
    Resolve,
    Connect,
    Timeout,
    Tls(TlsObservation),
    Protocol(String),
}

impl NetError {
    /// Short Spanish description for checks and results.
    pub fn describe(&self) -> String {
        match self {
            Self::Blocked(reason) => format!("destino bloqueado por la política de red: {reason}"),
            Self::Resolve => "no se pudo resolver el dominio".into(),
            Self::Connect => "no se pudo establecer la conexión".into(),
            Self::Timeout => "tiempo de espera agotado".into(),
            Self::Tls(observation) => match &observation.error {
                Some(error) => format!("verificación TLS fallida: {error}"),
                None => "verificación TLS fallida".into(),
            },
            Self::Protocol(reason) => format!("respuesta no válida: {reason}"),
        }
    }
}

/// Client configuration. Production code uses [`Egress::production`].
#[derive(Clone)]
pub struct Egress {
    http_port: u16,
    https_port: u16,
    /// Only set by the test constructor: allows loopback targets for local fixtures.
    allow_non_public: bool,
    verifier: Arc<WebPkiServerVerifier>,
    pub(crate) connect_timeout: Duration,
    pub(crate) io_timeout: Duration,
}

impl Egress {
    /// Production client: Mozilla root store (webpki-roots), ports 80/443, SSRF rules enforced.
    pub fn production() -> katia_core::KatiaResult<Self> {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::build(roots, HTTP_PORT, HTTPS_PORT, false)
    }

    #[cfg(test)]
    pub(crate) fn for_tests(
        roots: RootCertStore,
        http_port: u16,
        https_port: u16,
    ) -> katia_core::KatiaResult<Self> {
        Self::build(roots, http_port, https_port, true)
    }

    fn build(
        roots: RootCertStore,
        http_port: u16,
        https_port: u16,
        allow_non_public: bool,
    ) -> katia_core::KatiaResult<Self> {
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
                .build()
                .map_err(|_| {
                    katia_core::KatiaError::Internal("configuración de verificador TLS".into())
                })?;
        Ok(Self {
            http_port,
            https_port,
            allow_non_public,
            verifier,
            connect_timeout: CONNECT_TIMEOUT,
            io_timeout: IO_TIMEOUT,
        })
    }

    pub(crate) fn verifier(&self) -> Arc<WebPkiServerVerifier> {
        self.verifier.clone()
    }

    /// Port this client uses for a scheme (`http` or `https`).
    pub fn port_for(&self, scheme: &str) -> Option<u16> {
        match scheme {
            "http" => Some(self.http_port),
            "https" => Some(self.https_port),
            _ => None,
        }
    }

    /// Builds the URL for a host and path. The port is written only when it is not the default one.
    pub fn url(&self, scheme: &str, host: &str, path: &str) -> Option<Url> {
        let port = self.port_for(scheme)?;
        let default = if scheme == "https" {
            HTTPS_PORT
        } else {
            HTTP_PORT
        };
        let authority = if port == default {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        Url::parse(&format!("{scheme}://{authority}{path}")).ok()
    }

    /// Resolves `host` and validates every returned address before any connection.
    pub async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NetError> {
        let lookup =
            tokio::time::timeout(self.connect_timeout, tokio::net::lookup_host((host, port)))
                .await
                .map_err(|_| NetError::Timeout)?
                .map_err(|_| NetError::Resolve)?;
        let addresses: Vec<SocketAddr> = lookup.collect();
        if addresses.is_empty() {
            return Err(NetError::Resolve);
        }
        if !self.allow_non_public && addresses.iter().any(|addr| is_blocked_ip(addr.ip())) {
            return Err(NetError::Blocked(
                "el dominio resuelve a una dirección no pública".into(),
            ));
        }
        Ok(addresses)
    }
}

/// True when the address is not a public unicast address (SSRF guard).
///
/// Blocks loopback, private, link-local (includes cloud metadata 169.254.169.254), CGNAT,
/// multicast, reserved and documentation ranges. IPv4-mapped and NAT64/6to4/Teredo
/// IPv6 forms are blocked as well (fail closed).
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || a == 0                                   // 0.0.0.0/8
        || (a == 100 && (b & 0xc0) == 64)           // 100.64.0.0/10 (CGNAT)
        || (a == 192 && b == 0 && c == 0)           // 192.0.0.0/24 (IETF protocol assignments)
        || (a == 192 && b == 0 && c == 2)           // 192.0.2.0/24 (documentation)
        || (a == 198 && (b & 0xfe) == 18)           // 198.18.0.0/15 (benchmarking)
        || (a == 198 && b == 51 && c == 100)        // 198.51.100.0/24 (documentation)
        || (a == 203 && b == 0 && c == 113)         // 203.0.113.0/24 (documentation)
        || a >= 240 // 240.0.0.0/4 reserved
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_blocked_v4(mapped);
    }
    let s = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || (s[0] & 0xfe00) == 0xfc00                // fc00::/7 unique local (includes fd00:ec2::254)
        || (s[0] & 0xffc0) == 0xfe80                // fe80::/10 link-local
        || (s[0] & 0xffc0) == 0xfec0                // fec0::/10 site-local (deprecated)
        || (s[0] & 0xff00) == 0xff00                // ff00::/8 multicast
        || (s[0] == 0x2001 && s[1] == 0x0db8)       // 2001:db8::/32 documentation
        || (s[0] == 0x2001 && s[1] == 0x0000)       // 2001::/32 Teredo (embeds addresses)
        || (s[0] == 0x0064 && s[1] == 0xff9b)       // 64:ff9b::/96 NAT64 (embeds addresses)
        || s[0] == 0x2002                           // 2002::/16 6to4 (embeds addresses)
        || s.iter().take(6).all(|segment| *segment == 0) // ::/96 deprecated IPv4-compatible
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_loopback_private_link_local_and_metadata() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::808:808",
            "2002:7f00:0001::1",
            "2001:db8::1",
        ] {
            let parsed: IpAddr = ip.parse().expect("ip válida");
            assert!(is_blocked_ip(parsed), "debe bloquearse {ip}");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let parsed: IpAddr = ip.parse().expect("ip válida");
            assert!(!is_blocked_ip(parsed), "debe permitirse {ip}");
        }
    }
}
