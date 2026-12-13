//! Reference lists for lookalike detection: well-known brands with their official domains,
//! URL shorteners, top-level domains that are often abused, and redirect parameter names.
//!
//! These lists are heuristic references. They are not threat intelligence and they are not
//! exhaustive. A match only raises a heuristic indicator.

use crate::host::{edit_distance, skeleton};

/// Brand token (lowercase, as it appears in a label) and its official registrable domains.
/// A host equal to, or a subdomain of, an official domain is never reported as a lookalike.
pub const BRANDS: &[(&str, &[&str])] = &[
    ("paypal", &["paypal.com", "paypal.me"]),
    ("google", &["google.com", "google.es", "gmail.com"]),
    (
        "microsoft",
        &[
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "microsoftonline.com",
        ],
    ),
    ("apple", &["apple.com", "icloud.com"]),
    ("amazon", &["amazon.com", "amazon.es"]),
    ("netflix", &["netflix.com"]),
    ("facebook", &["facebook.com", "fb.com"]),
    ("instagram", &["instagram.com"]),
    ("whatsapp", &["whatsapp.com", "whatsapp.net"]),
    ("linkedin", &["linkedin.com"]),
    ("dropbox", &["dropbox.com"]),
    ("booking", &["booking.com"]),
    ("bbva", &["bbva.es", "bbva.com"]),
    (
        "santander",
        &["santander.com", "santander.es", "bancosantander.es"],
    ),
    ("caixabank", &["caixabank.es", "caixabank.com"]),
    ("bankinter", &["bankinter.com", "bankinter.es"]),
    ("sabadell", &["bancsabadell.com", "sabadell.com"]),
    ("correos", &["correos.es"]),
    (
        "agenciatributaria",
        &["agenciatributaria.gob.es", "agenciatributaria.es"],
    ),
    ("seg-social", &["seg-social.es"]),
    ("movistar", &["movistar.es", "telefonica.com"]),
    ("vodafone", &["vodafone.es", "vodafone.com"]),
    ("orange", &["orange.es", "orange.com"]),
    ("iberdrola", &["iberdrola.es"]),
    ("endesa", &["endesa.es", "endesa.com"]),
    ("renfe", &["renfe.com", "renfe.es"]),
    ("ebay", &["ebay.com", "ebay.es"]),
    ("telegram", &["telegram.org", "t.me"]),
    ("binance", &["binance.com"]),
    ("coinbase", &["coinbase.com"]),
    (
        "steam",
        &["steampowered.com", "steamcommunity.com", "steam.com"],
    ),
    ("yahoo", &["yahoo.com"]),
];

/// URL shorteners: the real destination is hidden until the link is resolved.
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "t.ly",
    "bl.ink",
    "lnkd.in",
    "v.gd",
    "soo.gd",
    "adf.ly",
    "shorte.st",
    "tr.ee",
    "s.id",
    "urlz.fr",
];

/// Top-level domains frequently abused in campaigns. Weak signal only: many legitimate sites use them.
pub const SUSPICIOUS_TLDS: &[&str] = &[
    "zip", "mov", "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "icu", "cam", "monster",
    "buzz", "rest", "sbs", "cfd", "work", "shop",
];

/// Query parameter names that usually carry a destination URL.
pub const REDIRECT_PARAMS: &[&str] = &[
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "continue",
    "return",
    "returnurl",
    "return_to",
    "dest",
    "destination",
    "goto",
    "target",
    "out",
    "link",
    "forward",
    "callback",
];

/// Whether `host` is an official domain of some brand or a subdomain of one.
pub fn is_official(host: &str, official: &[&str]) -> bool {
    official
        .iter()
        .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
}

/// Whether `host` (or a parent domain) is a known shortener.
pub fn is_shortener(host: &str) -> bool {
    SHORTENERS
        .iter()
        .any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// How a label relates to a brand token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrandMatch {
    /// Registrable label equals the brand exactly, but the domain is not official.
    ExactInRegistrable,
    /// Registrable label is a different string that normalizes to the brand (`paypa1`, Cyrillic `а`).
    ConfusableInRegistrable,
    /// Registrable label contains the brand (`paypal-secure`).
    ContainsInRegistrable,
    /// Registrable label is close to the brand by edit distance (typosquatting).
    SimilarInRegistrable { distance: usize },
    /// A subdomain label names the brand, while the registrable domain is not official.
    InSubdomain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandHit {
    pub brand: &'static str,
    /// The label as written (Unicode form).
    pub label: String,
    pub how: BrandMatch,
}

/// Finds brand lookalikes for a host.
///
/// `labels` are the host labels in Unicode form, left to right. `registrable` is the eTLD+1 when known.
/// A host that is an official domain of any listed brand produces no hits, so `accounts.google.com`
/// is not reported.
pub fn brand_hits(host: &str, labels: &[String], registrable: Option<&str>) -> Vec<BrandHit> {
    if BRANDS
        .iter()
        .any(|(_, official)| is_official(host, official))
    {
        return Vec::new();
    }
    let registrable_count = registrable.map_or(0, |r| r.split('.').count());
    // Index of the first label of the registrable domain (the SLD label).
    let sld_index = labels.len().checked_sub(registrable_count);
    let mut hits = Vec::new();
    // The last label is the TLD and never names a brand.
    let searchable = labels.len().saturating_sub(1);
    for (index, label) in labels.iter().enumerate().take(searchable) {
        let skel = skeleton(label);
        if skel.len() < 4 {
            continue;
        }
        let is_sld = sld_index == Some(index);
        for (token, _) in BRANDS {
            let how = if skel == *token {
                if !is_sld {
                    Some(BrandMatch::InSubdomain)
                } else if label.to_lowercase() == *token {
                    Some(BrandMatch::ExactInRegistrable)
                } else {
                    Some(BrandMatch::ConfusableInRegistrable)
                }
            } else if token.len() >= 5 && skel.contains(token) {
                Some(if is_sld {
                    BrandMatch::ContainsInRegistrable
                } else {
                    BrandMatch::InSubdomain
                })
            } else if token.len() >= 5 && is_sld {
                let distance = edit_distance(&skel, token);
                let limit = if token.len() <= 6 { 1 } else { 2 };
                (distance <= limit && distance > 0)
                    .then_some(BrandMatch::SimilarInRegistrable { distance })
            } else {
                None
            };
            if let Some(how) = how {
                hits.push(BrandHit {
                    brand: token,
                    label: label.clone(),
                    how,
                });
            }
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(host: &str) -> Vec<String> {
        host.split('.').map(str::to_string).collect()
    }

    #[test]
    fn official_domains_and_their_subdomains_are_never_flagged() {
        assert!(
            brand_hits(
                "accounts.google.com",
                &labels("accounts.google.com"),
                Some("google.com")
            )
            .is_empty()
        );
        assert!(brand_hits("paypal.com", &labels("paypal.com"), Some("paypal.com")).is_empty());
    }

    #[test]
    fn detects_contains_similar_and_confusable_registrable_labels() {
        let contains = brand_hits(
            "paypal-secure.example",
            &labels("paypal-secure.example"),
            Some("paypal-secure.example"),
        );
        assert_eq!(contains[0].how, BrandMatch::ContainsInRegistrable);

        let similar = brand_hits(
            "paypak.example",
            &labels("paypak.example"),
            Some("paypak.example"),
        );
        assert_eq!(
            similar[0].how,
            BrandMatch::SimilarInRegistrable { distance: 1 }
        );

        let digit = brand_hits(
            "paypa1.example",
            &labels("paypa1.example"),
            Some("paypa1.example"),
        );
        assert_eq!(digit[0].how, BrandMatch::ConfusableInRegistrable);

        let exact = brand_hits(
            "paypal.example",
            &labels("paypal.example"),
            Some("paypal.example"),
        );
        assert_eq!(exact[0].how, BrandMatch::ExactInRegistrable);
    }

    #[test]
    fn brand_in_subdomain_of_unofficial_domain_is_reported() {
        let host = "paypal.com.account-check.example";
        let hits = brand_hits(host, &labels(host), Some("account-check.example"));
        assert!(hits.iter().any(|h| h.how == BrandMatch::InSubdomain));
    }

    #[test]
    fn short_tokens_do_not_produce_fuzzy_matches() {
        let hits = brand_hits("ing.example", &labels("ing.example"), Some("ing.example"));
        assert!(hits.is_empty());
    }

    #[test]
    fn shorteners_match_parent_domains() {
        assert!(is_shortener("bit.ly"));
        assert!(is_shortener("x.tinyurl.com"));
        assert!(!is_shortener("notbit.ly.example"));
    }
}
