//! Network tests against local fixture servers on 127.0.0.1. The certificate authority is
//! generated inside each test, and the test-only egress accepts loopback targets.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, SanType,
    date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::egress::{Egress, MAX_REDIRECTS, NetError};
use crate::transport::{follow, get};

type Responder = Arc<dyn Fn(&str) -> Vec<u8> + Send + Sync>;

fn responder(f: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static) -> Responder {
    Arc::new(f)
}

fn http_response(status: &str, headers: &[&str], body: &str) -> Vec<u8> {
    let mut text = format!("HTTP/1.1 {status}\r\n");
    for header in headers {
        text.push_str(header);
        text.push_str("\r\n");
    }
    text.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    text.into_bytes()
}

/// Creates a CA and a leaf certificate for 127.0.0.1 (valid, or expired in 2001).
fn make_pki(
    expired: bool,
) -> (
    RootCertStore,
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
) {
    let ca_key = KeyPair::generate().expect("clave CA");
    let mut ca_params =
        CertificateParams::new(vec!["KATIA Test CA".to_string()]).expect("params CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.not_before = date_time_ymd(2000, 1, 1);
    ca_params.not_after = date_time_ymd(2100, 1, 1);
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA");

    let leaf_key = KeyPair::generate().expect("clave hoja");
    let mut leaf_params = CertificateParams::new(Vec::<String>::new()).expect("params hoja");
    leaf_params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, "127.0.0.1");
    leaf_params.not_before = date_time_ymd(2000, 1, 1);
    leaf_params.not_after = if expired {
        date_time_ymd(2001, 1, 1)
    } else {
        date_time_ymd(2100, 1, 1)
    };
    let leaf = leaf_params.signed_by(&leaf_key, &ca).expect("hoja");

    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).expect("ancla");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    (roots, leaf.der().clone(), key)
}

async fn serve<S>(stream: &mut S, respond: &Responder) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buffer.windows(4).any(|window| window == b"\r\n\r\n") && buffer.len() < 16 * 1024 {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let head = String::from_utf8_lossy(&buffer).to_string();
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
    stream.write_all(&respond(&path)).await?;
    stream.shutdown().await.ok();
    Ok(())
}

/// Serves connections until the test ends. `tls` selects HTTPS.
async fn spawn_server(respond: Responder, tls: Option<TlsAcceptor>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let respond = respond.clone();
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => {
                        if let Ok(mut stream) = acceptor.accept(tcp).await {
                            let _ = serve(&mut stream, &respond).await;
                        }
                    }
                    None => {
                        let mut tcp = tcp;
                        let _ = serve(&mut tcp, &respond).await;
                    }
                }
            });
        }
    });
    port
}

fn acceptor(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> TlsAcceptor {
    let config = ServerConfig::builder_with_provider(crate::egress::crypto_provider())
        .with_safe_default_protocol_versions()
        .expect("versiones")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("certificado");
    TlsAcceptor::from(Arc::new(config))
}

#[tokio::test]
async fn follows_same_host_redirect_and_reads_headers() {
    let respond = responder(|path| match path {
        "/" => http_response("302 Found", &["Location: /final"], ""),
        _ => http_response(
            "200 OK",
            &["Strict-Transport-Security: max-age=31536000"],
            "ok",
        ),
    });
    let port = spawn_server(respond, None).await;
    let egress = Egress::for_tests(make_pki(false).0, port, 1).expect("egress");
    let start = egress.url("http", "127.0.0.1", "/").expect("url");

    let hops = follow(&egress, &start, MAX_REDIRECTS, 1024)
        .await
        .expect("sigue redirección");

    assert_eq!(hops.len(), 2);
    assert_eq!(hops[1].status, 200);
    assert_eq!(
        hops[1].header("strict-transport-security"),
        Some("max-age=31536000")
    );
}

#[tokio::test]
async fn stops_at_redirect_limit() {
    let respond = responder(|_| http_response("302 Found", &["Location: /loop"], ""));
    let port = spawn_server(respond, None).await;
    let egress = Egress::for_tests(make_pki(false).0, port, 1).expect("egress");
    let start = egress.url("http", "127.0.0.1", "/").expect("url");

    let hops = follow(&egress, &start, MAX_REDIRECTS, 1024)
        .await
        .expect("respuestas");

    assert_eq!(hops.len(), MAX_REDIRECTS + 1);
}

#[tokio::test]
async fn does_not_follow_redirect_to_another_host() {
    let respond = responder(|_| {
        http_response(
            "301 Moved Permanently",
            &["Location: http://other.example/"],
            "",
        )
    });
    let port = spawn_server(respond, None).await;
    let egress = Egress::for_tests(make_pki(false).0, port, 1).expect("egress");
    let start = egress.url("http", "127.0.0.1", "/").expect("url");

    let hops = follow(&egress, &start, MAX_REDIRECTS, 1024)
        .await
        .expect("respuestas");

    assert_eq!(
        hops.len(),
        1,
        "un redireccionamiento a otro host no se sigue"
    );
}

#[tokio::test]
async fn production_policy_refuses_loopback() {
    let egress = Egress::production().expect("egress");
    let url = egress.url("http", "127.0.0.1", "/").expect("url");
    let result = get(&egress, &url, 1024).await;
    assert!(
        matches!(result, Err(NetError::Blocked(_))),
        "debe bloquear loopback: {result:?}"
    );
}

#[tokio::test]
async fn verifies_tls_and_records_the_chain() {
    let (roots, cert, key) = make_pki(false);
    let tls_port = spawn_server(
        responder(|_| http_response("200 OK", &["X-Test: 1"], "hello")),
        Some(acceptor(cert, key)),
    )
    .await;
    let egress = Egress::for_tests(roots, 1, tls_port).expect("egress");
    let url = egress.url("https", "127.0.0.1", "/").expect("url");

    let exchange = get(&egress, &url, 1024)
        .await
        .expect("handshake verificado");

    let observation = exchange.tls.expect("observación TLS");
    assert!(observation.verified);
    assert_eq!(observation.protocol.as_deref(), Some("TLS 1.3"));
    assert_eq!(observation.chain.len(), 1);
    assert_eq!(exchange.status, 200);
    assert_eq!(exchange.body, b"hello");
}

#[tokio::test]
async fn keeps_certificate_data_when_verification_fails() {
    let (roots, cert, key) = make_pki(true);
    let tls_port = spawn_server(
        responder(|_| http_response("200 OK", &[], "x")),
        Some(acceptor(cert, key)),
    )
    .await;
    let egress = Egress::for_tests(roots, 1, tls_port).expect("egress");
    let url = egress.url("https", "127.0.0.1", "/").expect("url");

    match get(&egress, &url, 1024).await {
        Err(NetError::Tls(observation)) => {
            assert!(!observation.verified);
            assert_eq!(observation.chain.len(), 1);
            assert!(observation.chain[0].not_after.format("%Y").to_string() == "2001");
            assert!(observation.error.is_some());
        }
        other => panic!("se esperaba fallo TLS con datos del certificado: {other:?}"),
    }
}

#[tokio::test]
async fn caps_chunked_body_at_the_limit() {
    let respond = responder(|_| {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
            .to_vec()
    });
    let port = spawn_server(respond, None).await;
    let egress = Egress::for_tests(make_pki(false).0, port, 1).expect("egress");
    let url = egress.url("http", "127.0.0.1", "/").expect("url");

    let exchange = get(&egress, &url, 5).await.expect("respuesta");

    assert_eq!(exchange.body, b"Wikip");
    assert!(exchange.body_truncated);
}
