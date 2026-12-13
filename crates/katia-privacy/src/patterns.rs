//! Heuristic pattern scanning over metadata text.
//!
//! Every match here is a HEURISTIC. Nothing in this module confirms that a value identifies a
//! person. Regexes are documented in `docs/modules/privacy.md`.
//!
//! - Local paths: `/home/<user>`, `/Users/<user>` (macOS), `C:\Users\<user>` (Windows).
//! - Email: local-part@domain.tld (ASCII).
//! - Phone: international `+CC` numbers with 9 to 15 digits, and Spanish mobile/landline numbers
//!   written in groups of three (`6xx xxx xxx`, `7xx xxx xxx`, `9xx xxx xxx`).
//! - Spain DNI (8 digits + check letter) and NIE (X/Y/Z + 7 digits + check letter): the check
//!   letter is verified with the official mod-23 table.
//! - US SSN: `ddd-dd-dddd` with the invalid ranges excluded (format only, low specificity).

use std::sync::OnceLock;

use katia_core::result::RiskLevel;
use regex::Regex;

use crate::mask::{mask_email, mask_keep_last, mask_path, mask_phone};
use crate::model::FindingGroup;

/// Kind of heuristic match.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pattern {
    LocalPath,
    Email,
    Phone,
    EsDni,
    EsNie,
    UsSsn,
}

impl Pattern {
    /// Stable name stored in `PrivacyFinding::pattern`.
    pub fn name(self) -> &'static str {
        match self {
            Self::LocalPath => "local_path",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::EsDni => "es_dni",
            Self::EsNie => "es_nie",
            Self::UsSsn => "us_ssn",
        }
    }

    pub fn group(self) -> FindingGroup {
        match self {
            Self::LocalPath => FindingGroup::Path,
            Self::Email => FindingGroup::Email,
            Self::Phone => FindingGroup::Phone,
            Self::EsDni | Self::EsNie | Self::UsSsn => FindingGroup::PersonalId,
        }
    }

    pub fn severity(self) -> RiskLevel {
        match self {
            Self::LocalPath | Self::Email | Self::Phone => RiskLevel::Medium,
            Self::EsDni | Self::EsNie | Self::UsSsn => RiskLevel::High,
        }
    }
}

/// One heuristic match inside a text value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub pattern: Pattern,
    /// Raw matched text (for paths: the path prefix that contains the username).
    pub value: String,
    pub masked: String,
}

struct Compiled {
    email: Regex,
    unix_home: Regex,
    mac_users: Regex,
    windows_users: Regex,
    phone_intl: Regex,
    phone_es: Regex,
    dni: Regex,
    nie: Regex,
    ssn: Regex,
}

fn compiled() -> Option<&'static Compiled> {
    static COMPILED: OnceLock<Option<Compiled>> = OnceLock::new();
    COMPILED
        .get_or_init(|| {
            let build = |pattern: &str| Regex::new(pattern).ok();
            Some(Compiled {
                email: build(
                    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}",
                )?,
                unix_home: build(r"/home/([A-Za-z0-9._\-]+)")?,
                mac_users: build(r"/Users/([^/\s'\x22]+)")?,
                windows_users: build(r"(?i)[A-Z]:\\Users\\([^\\\s'\x22]+)")?,
                phone_intl: build(r"\+\d{1,3}(?:[ .\-]?\(?\d{1,4}\)?)?(?:[ .\-]?\d{2,4}){2,4}")?,
                phone_es: build(r"\b[679]\d{2}[ .\-]\d{3}[ .\-]\d{3}\b")?,
                dni: build(r"\b(\d{8})-?([A-Za-z])\b")?,
                nie: build(r"\b([XYZxyz])-?(\d{7})-?([A-Za-z])\b")?,
                ssn: build(r"\b(\d{3})-(\d{2})-(\d{4})\b")?,
            })
        })
        .as_ref()
}

/// Whether the pattern engine compiled. Always true in practice; checked by tests.
#[cfg(test)]
fn engine_available() -> bool {
    compiled().is_some()
}

/// Usernames that describe shared or generic accounts rather than a person.
const GENERIC_USERS: &[&str] = &[
    "public",
    "default",
    "default user",
    "all users",
    "shared",
    "guest",
];

/// Scans `text` and returns deduplicated heuristic hits.
pub fn scan(text: &str) -> Vec<Hit> {
    let Some(engine) = compiled() else {
        return Vec::new();
    };
    let mut hits = Vec::new();

    for regex in [&engine.unix_home, &engine.mac_users, &engine.windows_users] {
        for caps in regex.captures_iter(text) {
            let (Some(whole), Some(user)) = (caps.get(0), caps.get(1)) else {
                continue;
            };
            let user = user.as_str();
            if GENERIC_USERS.iter().any(|g| g.eq_ignore_ascii_case(user)) {
                continue;
            }
            let value = whole.as_str().to_string();
            hits.push(Hit {
                pattern: Pattern::LocalPath,
                masked: mask_path(&value, user),
                value,
            });
        }
    }

    for found in engine.email.find_iter(text) {
        let value = found.as_str().to_string();
        hits.push(Hit {
            pattern: Pattern::Email,
            masked: mask_email(&value),
            value,
        });
    }

    for found in engine.phone_intl.find_iter(text) {
        let value = found.as_str().trim().to_string();
        let digits = value.chars().filter(char::is_ascii_digit).count();
        if (9..=15).contains(&digits) {
            hits.push(Hit {
                pattern: Pattern::Phone,
                masked: mask_phone(&value),
                value,
            });
        }
    }
    for found in engine.phone_es.find_iter(text) {
        let value = found.as_str().to_string();
        hits.push(Hit {
            pattern: Pattern::Phone,
            masked: mask_phone(&value),
            value,
        });
    }

    for caps in engine.dni.captures_iter(text) {
        let (Some(whole), Some(number), Some(letter)) = (caps.get(0), caps.get(1), caps.get(2))
        else {
            continue;
        };
        let Ok(n) = number.as_str().parse::<u64>() else {
            continue;
        };
        if dni_check_letter(n) == Some(letter.as_str().to_ascii_uppercase()) {
            let value = whole.as_str().to_string();
            hits.push(Hit {
                pattern: Pattern::EsDni,
                masked: mask_keep_last(&value, 1),
                value,
            });
        }
    }

    for caps in engine.nie.captures_iter(text) {
        let (Some(whole), Some(prefix), Some(number), Some(letter)) =
            (caps.get(0), caps.get(1), caps.get(2), caps.get(3))
        else {
            continue;
        };
        let prefix_digit = match prefix.as_str().to_ascii_uppercase().as_str() {
            "X" => 0u64,
            "Y" => 1,
            _ => 2,
        };
        let Ok(rest) = number.as_str().parse::<u64>() else {
            continue;
        };
        let n = prefix_digit * 10_000_000 + rest;
        if dni_check_letter(n) == Some(letter.as_str().to_ascii_uppercase()) {
            let value = whole.as_str().to_string();
            hits.push(Hit {
                pattern: Pattern::EsNie,
                masked: mask_keep_last(&value, 1),
                value,
            });
        }
    }

    for caps in engine.ssn.captures_iter(text) {
        let (Some(whole), Some(area), Some(group), Some(serial)) =
            (caps.get(0), caps.get(1), caps.get(2), caps.get(3))
        else {
            continue;
        };
        let area_n: u32 = area.as_str().parse().unwrap_or(0);
        let group_n: u32 = group.as_str().parse().unwrap_or(0);
        let serial_n: u32 = serial.as_str().parse().unwrap_or(0);
        let valid = area_n != 0 && area_n != 666 && area_n < 900 && group_n != 0 && serial_n != 0;
        if valid {
            let value = whole.as_str().to_string();
            hits.push(Hit {
                pattern: Pattern::UsSsn,
                masked: mask_keep_last(&value, 4),
                value,
            });
        }
    }

    dedupe(hits)
}

/// Check letter of a Spanish DNI number (mod-23 table).
pub fn dni_check_letter(number: u64) -> Option<String> {
    const TABLE: &[u8] = b"TRWAGMYFPDXBNJZSQVHLCKE";
    let index = usize::try_from(number % 23).ok()?;
    TABLE
        .get(index)
        .map(|&letter| char::from(letter).to_string())
}

fn dedupe(hits: Vec<Hit>) -> Vec<Hit> {
    let mut seen: Vec<Hit> = Vec::new();
    for hit in hits {
        if !seen
            .iter()
            .any(|h| h.pattern == hit.pattern && h.value == hit.value)
        {
            seen.push(hit);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<&'static str> {
        scan(text).iter().map(|h| h.pattern.name()).collect()
    }

    #[test]
    fn engine_compiles() {
        assert!(engine_available());
    }

    #[test]
    fn finds_local_paths_and_skips_generic_accounts() {
        let hits = scan("C:\\Users\\mariagomez\\Pictures\\a.jpg and /home/juanp/x");
        let paths: Vec<&str> = hits.iter().map(|h| h.value.as_str()).collect();
        assert!(paths.contains(&"C:\\Users\\mariagomez"));
        assert!(paths.contains(&"/home/juanp"));
        assert!(scan("/home/Public/readme").is_empty());
        assert!(scan("/Users/Shared/file").is_empty());
    }

    #[test]
    fn finds_emails_and_masks_them() {
        let hits = scan("Contact: juan.perez@ejemplo.com, end");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].pattern, Pattern::Email);
        assert_eq!(hits[0].masked, "j***@e***.com");
    }

    #[test]
    fn finds_international_and_spanish_phones_but_not_dates() {
        assert!(kinds("tel +34 612 345 678").contains(&"phone"));
        assert!(kinds("movil 612 345 678").contains(&"phone"));
        assert!(!kinds("2023:05:17 10:22:31").contains(&"phone"));
    }

    #[test]
    fn validates_dni_check_letter() {
        // 12345678 -> 12345678 % 23 = 14 -> 'Z'
        assert_eq!(dni_check_letter(12_345_678).as_deref(), Some("Z"));
        assert_eq!(kinds("ID 12345678Z"), vec!["es_dni"]);
        assert!(kinds("ID 12345678A").is_empty());
    }

    #[test]
    fn validates_nie_and_ssn() {
        // X1234567 -> 01234567 % 23 = 19 -> 'L'
        assert_eq!(dni_check_letter(1_234_567), Some("L".to_string()));
        assert_eq!(kinds("NIE X1234567L"), vec!["es_nie"]);
        assert_eq!(kinds("ssn 078-05-1120"), vec!["us_ssn"]);
        assert!(kinds("ssn 000-05-1120").is_empty());
    }
}
