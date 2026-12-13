//! Domain ownership procedure.
//!
//! 1. KATIA generates a random token (`start`). The challenge is stored with an expiry.
//! 2. The user publishes a TXT record `_katia-verification.<domain>` with the value
//!    `katia-verification=<token>`.
//! 3. KATIA queries that record (`check`). A match marks the domain as verified for
//!    `VERIFIED_VALIDITY_DAYS`. Ownership-restricted checks require a valid verification.

use chrono::{DateTime, Duration, Utc};
use uuid::Uuid;

pub const CHALLENGE_TTL_DAYS: i64 = 7;
pub const VERIFIED_VALIDITY_DAYS: i64 = 30;
const RECORD_PREFIX: &str = "_katia-verification";
const VALUE_PREFIX: &str = "katia-verification=";

/// 256 random bits from two UUID v4 values (UUID v4 uses the OS CSPRNG).
pub fn new_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

pub fn record_name(domain: &str) -> String {
    format!("{RECORD_PREFIX}.{domain}")
}

pub fn record_value(token: &str) -> String {
    format!("{VALUE_PREFIX}{token}")
}

pub fn challenge_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::days(CHALLENGE_TTL_DAYS)
}

pub fn verification_expiry(now: DateTime<Utc>) -> DateTime<Utc> {
    now + Duration::days(VERIFIED_VALIDITY_DAYS)
}

/// Whether any TXT string of the record set equals the expected value (surrounding spaces ignored).
pub fn txt_matches(strings: &[String], expected_value: &str) -> bool {
    strings.iter().any(|s| s.trim() == expected_value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_long_and_unique() {
        let a = new_token();
        let b = new_token();
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
        assert!(a.bytes().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn record_name_and_value_follow_the_documented_format() {
        assert_eq!(
            record_name("example.com"),
            "_katia-verification.example.com"
        );
        assert_eq!(record_value("abc"), "katia-verification=abc");
    }

    #[test]
    fn txt_match_requires_exact_value_among_records() {
        let records = vec![
            "v=spf1 -all".to_string(),
            "katia-verification=abc123 ".to_string(),
        ];
        assert!(txt_matches(&records, "katia-verification=abc123"));
        assert!(!txt_matches(&records, "katia-verification=abc"));
        assert!(!txt_matches(&[], "katia-verification=abc123"));
    }
}
