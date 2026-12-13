//! Single-request HTTP/1.1 client over a pinned, validated connection.
//!
//! One `GET` per resource, `Connection: close`, no compression, bounded headers and body.
//! Redirects are followed only when they stay on the same host (see [`follow`]).

use std::sync::{Arc, Mutex};

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::{Position, Url};

use crate::cert::parse_certificate;
use crate::egress::{Egress, MAX_HEADER_BYTES, NetError, TlsObservation, crypto_provider};

const USER_AGENT: &str = concat!(
    "KATIA-WebAudit/",
    env!("CARGO_PKG_VERSION"),
    " (auditoria pasiva autorizada)"
);

/// Delegates verification to webpki but records the presented chain, even when verification fails.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    seen: Arc<Mutex<Vec<CertificateDer<'static>>>>,
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.clear();
            seen.push(end_entity.clone().into_owned());
            seen.extend(intermediates.iter().map(|cert| cert.clone().into_owned()));
        }
        self.inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// One completed HTTP exchange.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub url: Url,
    pub status: u16,
    /// Header names are lowercase; values are trimmed.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
    /// Present for `https` exchanges that completed a verified handshake.
    pub tls: Option<TlsObservation>,
}

impl Exchange {
    /// First value of a header (case-insensitive name).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// All values of a header (for example several `Set-Cookie` lines).
    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
            .collect()
    }
}

/// Performs one `GET` to `url`. Redirects are NOT followed here.
pub async fn get(egress: &Egress, url: &Url, max_body: usize) -> Result<Exchange, NetError> {
    let scheme = url.scheme().to_string();
    let host = url
        .host_str()
        .ok_or_else(|| NetError::Blocked("URL sin host".into()))?
        .to_string();
    if !url.username().is_empty() || url.password().is_some() {
        return Err(NetError::Blocked("URL con credenciales".into()));
    }
    let expected_port = egress
        .port_for(&scheme)
        .ok_or_else(|| NetError::Blocked("esquema no permitido".into()))?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    if url.port().unwrap_or(default_port) != expected_port {
        return Err(NetError::Blocked("puerto no permitido".into()));
    }
    let mut target = url.clone();
    target.set_fragment(None);
    let path = target[Position::BeforePath..].to_string();

    let addresses = egress.resolve(&host, expected_port).await?;
    let mut tcp = None;
    for address in addresses.iter().take(3) {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(egress.connect_timeout, TcpStream::connect(address)).await
        {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.ok_or(NetError::Connect)?;

    let exchange = tokio::time::timeout(egress.io_timeout, async {
        if scheme == "https" {
            let (mut stream, observation) = tls_connect(egress, tcp, &host).await?;
            let raw = round_trip(&mut stream, &host, &path, max_body).await?;
            Ok::<_, NetError>((raw, Some(observation)))
        } else {
            let mut stream = tcp;
            let raw = round_trip(&mut stream, &host, &path, max_body).await?;
            Ok((raw, None))
        }
    })
    .await
    .map_err(|_| NetError::Timeout)??;

    let ((status, headers, body, truncated), tls) = exchange;
    Ok(Exchange {
        url: target,
        status,
        headers,
        body,
        body_truncated: truncated,
        tls,
    })
}

/// Follows redirects for the main site. Each hop is a separate request.
///
/// Stops when: the response is not a redirect; the redirect limit is reached; the target is
/// another host, another scheme (https to http downgrade) or another port. The stop reason is
/// visible in the last exchange (its `Location` header), so no silent cross-host request is made.
pub async fn follow(
    egress: &Egress,
    start: &Url,
    max_redirects: usize,
    max_body: usize,
) -> Result<Vec<Exchange>, NetError> {
    let origin_host = start
        .host_str()
        .ok_or_else(|| NetError::Blocked("URL sin host".into()))?
        .to_string();
    let origin_scheme = start.scheme().to_string();
    let mut hops: Vec<Exchange> = Vec::new();
    let mut current = start.clone();
    loop {
        let exchange = get(egress, &current, max_body).await?;
        let redirect = (300..400).contains(&exchange.status);
        let location = exchange.header("location").map(str::to_string);
        hops.push(exchange);
        if !redirect || hops.len() > max_redirects {
            break;
        }
        let Some(location) = location else { break };
        let Ok(next) = current.join(&location) else {
            break;
        };
        let same_host = next.host_str() == Some(origin_host.as_str());
        let same_scheme = next.scheme() == origin_scheme;
        let port_ok = next.port_or_known_default() == egress.port_for(next.scheme());
        if !same_host || !same_scheme || !port_ok {
            break;
        }
        current = next;
    }
    Ok(hops)
}

type RawResponse = (u16, Vec<(String, String)>, Vec<u8>, bool);

async fn tls_connect(
    egress: &Egress,
    tcp: TcpStream,
    host: &str,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, TlsObservation), NetError> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let verifier = Arc::new(RecordingVerifier {
        inner: egress.verifier(),
        seen: seen.clone(),
    });
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| NetError::Protocol("configuración TLS".into()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| NetError::Protocol("nombre de servidor no válido".into()))?;

    let handshake =
        tokio::time::timeout(egress.connect_timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| NetError::Timeout)?;
    // The verifier records the chain during the handshake; read it only after it completed.
    let chain: Vec<crate::cert::CertInfo> = seen
        .lock()
        .map(|certs| {
            certs
                .iter()
                .filter_map(|der| parse_certificate(der.as_ref()))
                .collect()
        })
        .unwrap_or_default();
    match handshake {
        Ok(stream) => {
            let (_, connection) = stream.get_ref();
            let protocol = connection.protocol_version().map(|version| match version {
                rustls::ProtocolVersion::TLSv1_3 => "TLS 1.3".to_string(),
                rustls::ProtocolVersion::TLSv1_2 => "TLS 1.2".to_string(),
                other => format!("{other:?}"),
            });
            let cipher_suite = connection
                .negotiated_cipher_suite()
                .map(|suite| format!("{:?}", suite.suite()));
            let observation = TlsObservation {
                verified: true,
                protocol,
                cipher_suite,
                chain,
                error: None,
            };
            Ok((stream, observation))
        }
        Err(error) => Err(NetError::Tls(TlsObservation {
            verified: false,
            protocol: None,
            cipher_suite: None,
            chain,
            error: Some(error.to_string()),
        })),
    }
}

/// Sends the request and reads at most `MAX_HEADER_BYTES + max_body` bytes.
async fn round_trip<S>(
    stream: &mut S,
    host: &str,
    path: &str,
    max_body: usize,
) -> Result<RawResponse, NetError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| NetError::Connect)?;

    let limit = MAX_HEADER_BYTES + max_body;
    let mut raw = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        let read = match stream.read(&mut chunk).await {
            Ok(0) => break,
            Ok(read) => read,
            // A peer that closes without close_notify is common; keep what was received.
            Err(_) if !raw.is_empty() => break,
            Err(_) => return Err(NetError::Connect),
        };
        let room = limit - raw.len();
        if read > room {
            raw.extend_from_slice(&chunk[..room]);
            truncated = true;
            break;
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    parse_response(&raw, max_body, truncated)
}

fn parse_response(raw: &[u8], max_body: usize, truncated: bool) -> Result<RawResponse, NetError> {
    let mut header_slots = [httparse::EMPTY_HEADER; 100];
    let mut response = httparse::Response::new(&mut header_slots);
    let head_len = match response.parse(raw) {
        Ok(httparse::Status::Complete(length)) => length,
        Ok(httparse::Status::Partial) => {
            return Err(NetError::Protocol("cabeceras incompletas".into()));
        }
        Err(_) => return Err(NetError::Protocol("cabeceras HTTP no válidas".into())),
    };
    let status = response
        .code
        .ok_or_else(|| NetError::Protocol("sin código de estado".into()))?;
    let headers: Vec<(String, String)> = response
        .headers
        .iter()
        .map(|header| {
            (
                header.name.to_ascii_lowercase(),
                String::from_utf8_lossy(header.value).trim().to_string(),
            )
        })
        .collect();

    let body_raw = raw.get(head_len..).unwrap_or_default();
    let chunked = headers.iter().any(|(name, value)| {
        name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
    });
    let (body, body_truncated) = if chunked {
        dechunk(body_raw, max_body)
    } else if body_raw.len() > max_body {
        (body_raw[..max_body].to_vec(), true)
    } else {
        (body_raw.to_vec(), false)
    };
    Ok((status, headers, body, truncated || body_truncated))
}

/// Decodes a chunked body up to `limit` bytes. Malformed input ends the body early.
fn dechunk(mut input: &[u8], limit: usize) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    loop {
        let Some(line_end) = input.windows(2).position(|pair| pair == b"\r\n") else {
            return (out, false);
        };
        let size_line = String::from_utf8_lossy(&input[..line_end]).to_string();
        let size_text = size_line
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let Ok(size) = usize::from_str_radix(&size_text, 16) else {
            return (out, false);
        };
        input = &input[line_end + 2..];
        if size == 0 {
            return (out, false);
        }
        let take = size.min(input.len());
        let room = limit.saturating_sub(out.len());
        if take > room {
            out.extend_from_slice(&input[..room]);
            return (out, true);
        }
        out.extend_from_slice(&input[..take]);
        if input.len() < size + 2 {
            return (out, false);
        }
        input = &input[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dechunks_and_respects_limit() {
        let body = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\n\r\n";
        assert_eq!(dechunk(body, 1024), (b"Wikipedia".to_vec(), false));
        assert_eq!(dechunk(body, 5), (b"Wikip".to_vec(), true));
        assert_eq!(dechunk(b"zz\r\n", 10), (Vec::new(), false));
    }

    #[test]
    fn parses_status_headers_and_caps_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Test:  value \r\n\r\nabcdefgh";
        let (status, headers, body, truncated) = parse_response(raw, 4, false).expect("parsea");
        assert_eq!(status, 200);
        assert!(headers.contains(&("x-test".to_string(), "value".to_string())));
        assert_eq!(body, b"abcd");
        assert!(truncated);
    }
}
