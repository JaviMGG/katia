//! X.509 certificate parsing (x509-parser). Only public metadata is extracted.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// Signature algorithms that are broken or deprecated: MD5 and SHA-1 (RSA and ECDSA).
const WEAK_SIGNATURE_OIDS: &[&str] = &[
    "1.2.840.113549.1.1.4", // md5WithRSAEncryption
    "1.2.840.113549.1.1.5", // sha1WithRSAEncryption
    "1.2.840.10045.4.1",    // ecdsa-with-SHA1
];

/// Parsed metadata of one certificate from the presented chain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub self_signed: bool,
    pub dns_names: Vec<String>,
    pub signature_algorithm: String,
    pub weak_signature: bool,
    pub public_key: String,
    pub weak_key: bool,
}

/// Parses a DER certificate. Returns `None` when the structure is not a valid certificate.
pub fn parse_certificate(der: &[u8]) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0)?;
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0)?;

    let dns_names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::DNSName(dns) => Some((*dns).to_string()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
    let weak_signature = WEAK_SIGNATURE_OIDS.contains(&signature_oid.as_str());

    let (public_key, weak_key) = match cert.public_key().parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa.key_size();
            (format!("RSA {bits} bits"), bits < 2048)
        }
        Ok(PublicKey::EC(ec)) => {
            let bits = ec.key_size();
            (format!("EC {bits} bits"), bits < 256)
        }
        _ => ("otro algoritmo".to_string(), false),
    };

    Some(CertInfo {
        subject: common_name(cert.subject()),
        issuer: common_name(cert.issuer()),
        not_before,
        not_after,
        self_signed: cert.issuer().as_raw() == cert.subject().as_raw(),
        dns_names,
        signature_algorithm: signature_name(&signature_oid),
        weak_signature,
        public_key,
        weak_key,
    })
}

fn common_name(name: &X509Name<'_>) -> String {
    name.iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| "(sin nombre común)".to_string())
}

fn signature_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.4" => "md5WithRSA".to_string(),
        "1.2.840.113549.1.1.5" => "sha1WithRSA".to_string(),
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1".to_string(),
        "1.2.840.113549.1.1.11" => "sha256WithRSA".to_string(),
        "1.2.840.113549.1.1.12" => "sha384WithRSA".to_string(),
        "1.2.840.113549.1.1.13" => "sha512WithRSA".to_string(),
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256".to_string(),
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384".to_string(),
        "1.3.101.112" => "Ed25519".to_string(),
        other => format!("OID {other}"),
    }
}
