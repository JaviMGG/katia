//! Local reference tables: brands with their official hosts, URL shorteners and TLDs often abused.
//!
//! These lists are small, hand-written and NOT exhaustive. They drive heuristics only:
//! a lookalike match means "resembles a brand and is not its official host", not "is fraud".

/// A brand that is commonly impersonated, with the hosts it officially uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Brand {
    pub name: &'static str,
    /// Lowercase tokens that identify the brand in a host name or display name.
    pub tokens: &'static [&'static str],
    /// Official hosts (a host equal to one of them, or a subdomain of one, is official).
    pub hosts: &'static [&'static str],
}

pub const BRANDS: &[Brand] = &[
    Brand {
        name: "PayPal",
        tokens: &["paypal"],
        hosts: &["paypal.com"],
    },
    Brand {
        name: "Amazon",
        tokens: &["amazon"],
        hosts: &[
            "amazon.com",
            "amazon.es",
            "amazon.co.uk",
            "amazon.de",
            "amazon.fr",
            "amazon.it",
        ],
    },
    Brand {
        name: "Apple",
        tokens: &["apple", "icloud"],
        hosts: &["apple.com", "icloud.com"],
    },
    Brand {
        name: "Microsoft",
        tokens: &["microsoft", "outlook", "office365"],
        hosts: &[
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "microsoftonline.com",
        ],
    },
    Brand {
        name: "Google",
        tokens: &["google", "gmail"],
        hosts: &["google.com", "gmail.com", "googlemail.com"],
    },
    Brand {
        name: "Netflix",
        tokens: &["netflix"],
        hosts: &["netflix.com"],
    },
    Brand {
        name: "BBVA",
        tokens: &["bbva"],
        hosts: &["bbva.es", "bbva.com", "bbva.mx"],
    },
    Brand {
        name: "Santander",
        tokens: &["santander"],
        hosts: &["santander.com", "bancosantander.es", "santander.es"],
    },
    Brand {
        name: "CaixaBank",
        tokens: &["caixabank"],
        hosts: &["caixabank.es", "caixabank.com"],
    },
    Brand {
        name: "Banco Sabadell",
        tokens: &["sabadell"],
        hosts: &["bancsabadell.com", "bancosabadell.com", "sabadell.com"],
    },
    Brand {
        name: "Bankinter",
        tokens: &["bankinter"],
        hosts: &["bankinter.com"],
    },
    Brand {
        name: "Correos",
        tokens: &["correos"],
        hosts: &["correos.es", "correosexpress.com"],
    },
    Brand {
        name: "Movistar",
        tokens: &["movistar"],
        hosts: &["movistar.es", "movistar.com"],
    },
    Brand {
        name: "Vodafone",
        tokens: &["vodafone"],
        hosts: &["vodafone.es", "vodafone.com"],
    },
    Brand {
        name: "Agencia Tributaria",
        tokens: &["agenciatributaria"],
        hosts: &["agenciatributaria.gob.es", "agenciatributaria.es"],
    },
    Brand {
        name: "Instagram",
        tokens: &["instagram"],
        hosts: &["instagram.com"],
    },
    Brand {
        name: "Facebook",
        tokens: &["facebook"],
        hosts: &["facebook.com", "fb.com"],
    },
    Brand {
        name: "WhatsApp",
        tokens: &["whatsapp"],
        hosts: &["whatsapp.com"],
    },
];

/// Brands matched only in display names (whole words). Their words are too common to be used
/// for host matching (e.g. "hacienda" is a Spanish word), so they are not in [`BRANDS`].
pub const NAME_ONLY_BRANDS: &[Brand] = &[Brand {
    name: "Hacienda",
    tokens: &["hacienda"],
    hosts: &[
        "agenciatributaria.gob.es",
        "agenciatributaria.es",
        "hacienda.gob.es",
    ],
}];

/// URL shorteners. The final destination is hidden behind them.
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "rebrand.ly",
    "ow.ly",
    "buff.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "bl.ink",
];

/// Top-level domains frequently abused in campaigns. Heuristic; many are legitimate.
pub const RISKY_TLDS: &[&str] = &[
    "zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga", "icu", "cam",
    "rest", "monster", "buzz", "sbs", "cfd", "quest",
];

/// Attachment extensions that can run code or launch content. Never opened by KATIA.
pub const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "lnk", "msi", "msp", "dll", "jar", "cpl", "reg", "iso", "img", "appx", "msix",
];

/// Office documents that can carry macros.
pub const MACRO_EXTENSIONS: &[&str] = &["docm", "xlsm", "pptm", "dotm", "xltm", "ppam"];

/// Archives. The content is not inspected.
pub const ARCHIVE_EXTENSIONS: &[&str] = &["zip", "rar", "7z", "gz", "tar", "tgz", "cab"];

/// Whether `host` equals `official` or is a subdomain of it.
pub fn is_official_host(host: &str, official: &str) -> bool {
    if host == official {
        return true;
    }
    host.len() > official.len()
        && host.ends_with(official)
        && host.as_bytes()[host.len() - official.len() - 1] == b'.'
}

/// Whether `host` is official for `brand`.
pub fn is_official_for(host: &str, brand: &Brand) -> bool {
    brand
        .hosts
        .iter()
        .any(|official| is_official_host(host, official))
}

/// Maps common digit and symbol substitutions back to letters (`paypa1` -> `paypal`).
pub fn leet_normalize(text: &str) -> String {
    text.to_lowercase()
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            other => other,
        })
        .collect()
}

/// Brands whose token appears in the host name but whose official hosts do not match it.
pub fn lookalike_brands(host: &str) -> Vec<&'static Brand> {
    let normalized = leet_normalize(host);
    BRANDS
        .iter()
        .filter(|brand| {
            brand.tokens.iter().any(|token| normalized.contains(token))
                && !is_official_for(host, brand)
        })
        .collect()
}

/// Brands named in a display name (whole words, folded text).
pub fn brands_in_name(folded_name: &str) -> Vec<&'static Brand> {
    BRANDS
        .iter()
        .chain(NAME_ONLY_BRANDS.iter())
        .filter(|brand| {
            folded_name
                .split(|c: char| !c.is_alphanumeric())
                .any(|word| brand.tokens.contains(&word))
        })
        .collect()
}

/// Whether `host` is a known URL shortener.
pub fn is_shortener(host: &str) -> bool {
    SHORTENERS.iter().any(|short| is_official_host(host, short))
}

/// Whether the last label of `host` is a risky TLD.
pub fn has_risky_tld(host: &str) -> bool {
    host.rsplit('.')
        .next()
        .is_some_and(|tld| RISKY_TLDS.contains(&tld))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_hosts_and_subdomains() {
        assert!(is_official_host("bbva.es", "bbva.es"));
        assert!(is_official_host("www.bbva.es", "bbva.es"));
        assert!(!is_official_host("notbbva.es", "bbva.es"));
        assert!(!is_official_host("bbva.es.evil.xyz", "bbva.es"));
    }

    #[test]
    fn detects_lookalike_hosts_and_substitutions() {
        let names: Vec<&str> = lookalike_brands("paypa1-secure.xyz")
            .iter()
            .map(|b| b.name)
            .collect();
        assert_eq!(names, vec!["PayPal"]);
        assert!(lookalike_brands("www.paypal.com").is_empty());
        assert!(lookalike_brands("example.com").is_empty());
    }

    #[test]
    fn display_name_brands_match_whole_words() {
        assert_eq!(brands_in_name("soporte bbva").len(), 1);
        assert!(brands_in_name("bbvaseguridad").is_empty());
        assert_eq!(brands_in_name("hacienda devoluciones")[0].name, "Hacienda");
        // Name-only brands never produce host lookalikes.
        assert!(lookalike_brands("fincalahacienda.es").is_empty());
    }

    #[test]
    fn shorteners_and_tlds() {
        assert!(is_shortener("bit.ly"));
        assert!(has_risky_tld("login.banco.xyz"));
        assert!(!has_risky_tld("banco.es"));
    }
}
