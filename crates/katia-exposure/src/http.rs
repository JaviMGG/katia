//! Controlled HTTPS client for provider requests.
//!
//! SSRF rules applied (docs/ARCHITECTURE.md):
//! - HTTPS only; no proxy; no redirects; connect and total time limits; bounded body size.
//! - Every resolved address is validated; if any address is loopback, private, link-local,
//!   metadata-range or otherwise non-public, the request is refused.
//! - The validated addresses are pinned into the client, so the connection cannot be redirected
//!   by a second DNS answer (DNS rebinding).
//! - Errors never include the URL, which may contain the target.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use katia_core::{KatiaError, KatiaResult};
use reqwest::Url;

pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
const USER_AGENT: &str = "KATIA-desktop/0.1 (exposure-check)";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Response status and bounded body.
#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Whether an address must never be contacted by a provider request.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local() // includes 169.254.169.254 cloud metadata
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_documentation()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // shared address space (CGNAT)
        || (a == 198 && (18..=19).contains(&b)) // benchmarking
        || a >= 240 // reserved
}

fn is_forbidden_v6(ip: Ipv6Addr) -> bool {
    let segments = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (segments[0] & 0xfe00) == 0xfc00 // unique local fc00::/7
        || (segments[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (segments[0] == 0x2001 && segments[1] == 0x0db8) // documentation
        || (segments[0] == 0x0064 && segments[1] == 0xff9b) // NAT64 (may map private v4)
}

/// Performs a GET over HTTPS to `url` with the given headers.
pub async fn get(url: &str, headers: &[(&str, String)]) -> KatiaResult<HttpResponse> {
    let parsed = Url::parse(url)
        .map_err(|_| KatiaError::InvalidInput("URL de proveedor no válida".into()))?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(KatiaError::Config(
            "el proveedor debe usar HTTPS sin credenciales en la URL".into(),
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| KatiaError::Config("URL de proveedor sin host".into()))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);

    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|_| KatiaError::Unavailable("no se pudo resolver el proveedor".into()))?
            .collect()
    };
    if addrs.is_empty() || addrs.iter().any(|addr| is_forbidden_ip(addr.ip())) {
        return Err(KatiaError::PermissionDenied(
            "destino de red no permitido por las reglas de seguridad".into(),
        ));
    }

    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .user_agent(USER_AGENT)
        .resolve_to_addrs(&host, &addrs)
        .build()
        .map_err(|_| KatiaError::Internal("no se pudo crear el cliente HTTP".into()))?;

    let mut request = client.get(parsed);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let mut response = request
        .send()
        .await
        .map_err(|_| KatiaError::Unavailable("fallo de red al consultar el proveedor".into()))?;
    let status = response.status().as_u16();

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| KatiaError::Unavailable("fallo de red al leer la respuesta".into()))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(KatiaError::Unavailable(
                "respuesta del proveedor demasiado grande".into(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(HttpResponse { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbids_private_loopback_and_metadata_addresses() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.10",
            "172.16.5.5",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::5",
            "::ffff:10.0.0.1",
        ] {
            let parsed: IpAddr = ip.parse().expect("literal");
            assert!(is_forbidden_ip(parsed), "{ip} must be forbidden");
        }
    }

    #[test]
    fn allows_public_addresses() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let parsed: IpAddr = ip.parse().expect("literal");
            assert!(!is_forbidden_ip(parsed), "{ip} must be allowed");
        }
    }

    #[tokio::test]
    async fn refuses_non_https_and_loopback_targets_without_network() {
        assert!(matches!(
            get("http://haveibeenpwned.com/api/v3/x", &[]).await,
            Err(KatiaError::Config(_))
        ));
        assert!(matches!(
            get("https://127.0.0.1/x", &[]).await,
            Err(KatiaError::PermissionDenied(_))
        ));
        assert!(matches!(
            get("https://user:pw@127.0.0.1/x", &[]).await,
            Err(KatiaError::Config(_))
        ));
    }
}
