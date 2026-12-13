//! Small shared helpers: entropy, hex encoding, deadlines and indicator builders.

use std::fmt::Write as _;
use std::time::Instant;

use katia_core::result::{Confidence, Evidence, Indicator, RiskLevel};

/// Shannon entropy in bits per byte (0.0 ..= 8.0), rounded to three decimals.
/// Returns 0.0 for empty input.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[usize::from(byte)] += 1;
    }
    let total = data.len() as f64;
    let mut entropy = 0.0_f64;
    for &count in counts.iter().filter(|count| **count > 0) {
        let probability = count as f64 / total;
        entropy -= probability * probability.log2();
    }
    (entropy * 1000.0).round() / 1000.0
}

/// Lowercase hexadecimal encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether an optional deadline has already passed.
pub fn deadline_passed(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|limit| Instant::now() >= limit)
}

/// Truncates `text` to at most `max_chars` characters (not bytes), appending an ellipsis when cut.
pub fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Builds an evidence item. `source` names the local analyzer, e.g. `local:archive`.
pub fn evidence(label: &str, value: impl Into<String>, source: &str) -> Evidence {
    Evidence {
        label: label.to_string(),
        value: value.into(),
        source: source.to_string(),
    }
}

/// Builds a deterministic heuristic indicator. Local analyzers never produce `Confirmed` indicators:
/// only a verifiable engine or source result may confirm malice.
pub fn heuristic(
    id: &str,
    title: &str,
    detail: impl Into<String>,
    severity: RiskLevel,
    evidence: Vec<Evidence>,
) -> Indicator {
    Indicator {
        id: id.to_string(),
        kind: id.to_string(),
        title: title.to_string(),
        detail: detail.into(),
        severity,
        confidence: Confidence::Heuristic,
        evidence,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 1000]), 0.0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 0.001);
    }

    #[test]
    fn hex_and_truncate() {
        assert_eq!(to_hex(&[0x00, 0xAB, 0xff]), "00abff");
        assert_eq!(truncate_chars("abcdef", 3), "abc…");
        assert_eq!(truncate_chars("ab", 3), "ab");
    }
}
