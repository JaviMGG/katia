//! SSRF-safe JSON client for source adapters.
//!
//! Rules (spec "Reglas SSRF"):
//! - HTTPS only, no credentials in the URL, no automatic redirects, no system proxy.
//! - Every resolved address is checked; if ANY address is not public, the request is refused
//!   (blocks loopback, private, link-local and cloud metadata ranges, CGNAT, multicast, reserved).
//! - The connection is pinned to the validated addresses (no second DNS lookup).
//! - Connect and total timeouts, and a hard cap on the response size.
//! - Error messages never include the URL, headers or response bodies.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use katia_core::{KatiaError, KatiaResult};
use url::Url;

/// Total time budget per request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Time budget for establishing the connection.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// Maximum response body accepted from a provider.
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
/// Client identification. Contains no user data.
pub const USER_AGENT: &str = "KATIA-threat-intel/0.1";

/// Whether an address is globally routable and therefore allowed as a provider destination.
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let blocked = o[0] == 0                                     // 0.0.0.0/8
        || o[0] == 10                                           // private
        || o[0] == 127                                          // loopback
        || (o[0] == 100 && (o[1] & 0xc0) == 64)                 // 100.64.0.0/10 CGNAT (also Alibaba metadata)
        || (o[0] == 169 && o[1] == 254)                         // link-local, cloud metadata 169.254.169.254
        || (o[0] == 172 && (o[1] & 0xf0) == 16)                 // private
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) // IETF protocol assignments, TEST-NET-1
        || (o[0] == 192 && o[1] == 168)                         // private
        || (o[0] == 198 && (o[1] & 0xfe) == 18)                 // benchmarking 198.18.0.0/15
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)           // TEST-NET-2
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)            // TEST-NET-3
        || o[0] >= 224; // multicast, reserved, broadcast
    !blocked
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    let blocked = ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00                   // unique local fc00::/7
        || (s[0] & 0xffc0) == 0xfe80                   // link-local fe80::/10
        || (s[0] == 0x2001 && s[1] == 0x0db8)          // documentation
        || s[0] == 0x2002                              // 6to4 embeds IPv4; refused outright
        || (s[0] == 0x0064 && s[1] == 0xff9b)          // NAT64 64:ff9b::/96 embeds IPv4; refused
        || s[0..6].iter().all(|segment| *segment == 0); // deprecated IPv4-compatible ::/96
    !blocked
}

/// Validates the URL shape and returns host and port. HTTPS only, no userinfo.
pub fn validate_endpoint(url: &Url) -> KatiaResult<(String, u16)> {
    if url.scheme() != "https" {
        return Err(KatiaError::InvalidInput(
            "el proveedor debe usar HTTPS".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(KatiaError::InvalidInput(
            "la URL del proveedor no puede contener credenciales".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| KatiaError::InvalidInput("la URL del proveedor no tiene servidor".into()))?
        .to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    Ok((host, port))
}

/// Resolves `host` and refuses the destination if any resolved address is not public.
pub async fn resolve_public(host: &str, port: u16) -> KatiaResult<Vec<SocketAddr>> {
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| KatiaError::Unavailable("no se pudo resolver el proveedor".to_string()))?;
    let addrs: Vec<SocketAddr> = resolved.collect();
    if addrs.is_empty() {
        return Err(KatiaError::Unavailable(
            "el proveedor no tiene direcciones resolubles".to_string(),
        ));
    }
    if addrs.iter().any(|addr| !is_public_ip(addr.ip())) {
        tracing::warn!("destino de proveedor rechazado: dirección no pública");
        return Err(KatiaError::PermissionDenied(
            "destino de red no permitido por las reglas de seguridad".to_string(),
        ));
    }
    Ok(addrs)
}

/// HTTP method and body used by [`request_json`].
pub enum Request<'a> {
    Get,
    /// Form-encoded POST body.
    PostForm(&'a [(&'a str, String)]),
}

/// Performs one request and parses the JSON body. `headers` carry credentials; they are
/// never logged or echoed in errors.
pub async fn request_json(
    url: &Url,
    request: Request<'_>,
    headers: &[(String, String)],
) -> KatiaResult<serde_json::Value> {
    let (host, port) = validate_endpoint(url)?;
    let addrs = resolve_public(&host, port).await?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(REQUEST_TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .user_agent(USER_AGENT)
        .resolve_to_addrs(&host, &addrs)
        .build()
        .map_err(|_| KatiaError::Unavailable("cliente HTTP no disponible".to_string()))?;

    let mut builder = match request {
        Request::Get => client.get(url.as_str()),
        Request::PostForm(form) => client.post(url.as_str()).form(form),
    };
    builder = builder.header(reqwest::header::ACCEPT, "application/json");
    for (name, value) in headers {
        builder = builder.header(name.as_str(), value.as_str());
    }

    let mut response = builder.send().await.map_err(|error| {
        if error.is_timeout() {
            KatiaError::Timeout {
                millis: u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX),
            }
        } else {
            KatiaError::Unavailable("fallo de conexión con el proveedor".to_string())
        }
    })?;
    let status = response.status();
    if !status.is_success() {
        return Err(KatiaError::Unavailable(format!(
            "el proveedor respondió con HTTP {}",
            status.as_u16()
        )));
    }

    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| KatiaError::Unavailable("respuesta interrumpida del proveedor".to_string()))?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(KatiaError::Unavailable(
                "la respuesta del proveedor supera el tamaño máximo".to_string(),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| {
        KatiaError::Unavailable("la respuesta del proveedor no es JSON válido".to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_non_public_ipv4() {
        for raw in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            let ip: IpAddr = raw.parse().expect("ip");
            assert!(!is_public_ip(ip), "{raw} should be blocked");
        }
        let public: IpAddr = "93.184.216.34".parse().expect("ip");
        assert!(is_public_ip(public));
    }

    #[test]
    fn blocks_non_public_ipv6_and_mapped_ipv4() {
        for raw in [
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = raw.parse().expect("ip");
            assert!(!is_public_ip(ip), "{raw} should be blocked");
        }
        let public: IpAddr = "2606:4700:4700::1111".parse().expect("ip");
        assert!(is_public_ip(public));
    }

    #[test]
    fn endpoint_must_be_https_without_credentials() {
        let ok = Url::parse("https://urlhaus-api.abuse.ch/v1/url/").expect("url");
        assert_eq!(validate_endpoint(&ok).expect("ok").1, 443);
        let http = Url::parse("http://example.com/").expect("url");
        assert!(validate_endpoint(&http).is_err());
        let creds = Url::parse("https://user:pw@example.com/").expect("url");
        assert!(validate_endpoint(&creds).is_err());
    }

    #[tokio::test]
    async fn literal_private_host_is_refused_without_network() {
        let url = Url::parse("https://127.0.0.1/api").expect("url");
        let result = request_json(&url, Request::Get, &[]).await;
        assert!(matches!(result, Err(KatiaError::PermissionDenied(_))));
    }
}
