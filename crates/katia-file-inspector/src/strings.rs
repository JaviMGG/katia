//! String extraction: ASCII runs and UTF-16LE runs (the way `strings -e l` reads Windows binaries).
//!
//! Bounded: at most `max_scan_bytes` are scanned, at most `max_samples` values are kept, each value
//! is cut to `max_value_chars`, and the scan stops when the deadline passes (`truncated = true`).
//! Counts are exact for the scanned region.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::util::deadline_passed;

/// Encoding of an extracted string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
}

/// One extracted string sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedString {
    pub encoding: StringEncoding,
    pub offset: u64,
    pub value: String,
}

/// Options for [`extract_strings`].
#[derive(Debug, Clone, Copy)]
pub struct StringOptions {
    pub min_length: usize,
    pub max_scan_bytes: usize,
    pub max_samples: usize,
    pub max_value_chars: usize,
    pub deadline: Option<Instant>,
}

impl Default for StringOptions {
    fn default() -> Self {
        Self {
            min_length: 6,
            max_scan_bytes: 16 * 1024 * 1024,
            max_samples: 300,
            max_value_chars: 200,
            deadline: None,
        }
    }
}

/// Result of string extraction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsReport {
    pub min_length: usize,
    pub scanned_bytes: u64,
    /// True when the scan stopped early (byte cap or deadline).
    pub truncated: bool,
    pub ascii_count: u64,
    pub utf16le_count: u64,
    pub samples: Vec<ExtractedString>,
}

/// Extracts ASCII and UTF-16LE strings from `bytes`.
pub fn extract_strings(bytes: &[u8], options: &StringOptions) -> StringsReport {
    let min_length = options.min_length.max(2);
    let limit = bytes.len().min(options.max_scan_bytes);
    let region = bytes.get(..limit).unwrap_or_default();
    let mut report = StringsReport {
        min_length,
        scanned_bytes: 0,
        truncated: limit < bytes.len(),
        ascii_count: 0,
        utf16le_count: 0,
        samples: Vec::new(),
    };

    // ASCII pass.
    let mut start: Option<usize> = None;
    for (index, &byte) in region.iter().enumerate() {
        if index % (1 << 20) == 0 && deadline_passed(options.deadline) {
            report.truncated = true;
            report.scanned_bytes = index as u64;
            return report;
        }
        if is_ascii_printable(byte) {
            start.get_or_insert(index);
        } else if let Some(begin) = start.take() {
            record(
                &mut report,
                options,
                StringEncoding::Ascii,
                region.get(begin..index),
                begin,
                min_length,
            );
        }
    }
    if let Some(begin) = start {
        record(
            &mut report,
            options,
            StringEncoding::Ascii,
            region.get(begin..),
            begin,
            min_length,
        );
    }

    // UTF-16LE pass: printable ASCII code unit followed by a zero high byte.
    let mut index = 0usize;
    while index + 1 < region.len() {
        if index % (1 << 20) < 2 && deadline_passed(options.deadline) {
            report.truncated = true;
            break;
        }
        let begin = index;
        let mut end = index;
        while end + 1 < region.len()
            && is_ascii_printable(region.get(end).copied().unwrap_or(0))
            && region.get(end + 1) == Some(&0)
        {
            end += 2;
        }
        let units = (end - begin) / 2;
        if units >= min_length {
            let text: String = (begin..end)
                .step_by(2)
                .map(|i| char::from(region.get(i).copied().unwrap_or(b'?')))
                .collect();
            report.utf16le_count += 1;
            push_sample(&mut report, options, StringEncoding::Utf16Le, begin, text);
        }
        index = if end > begin { end } else { index + 1 };
    }

    report.scanned_bytes = limit as u64;
    report
}

fn record(
    report: &mut StringsReport,
    options: &StringOptions,
    encoding: StringEncoding,
    slice: Option<&[u8]>,
    offset: usize,
    min_length: usize,
) {
    let Some(slice) = slice else {
        return;
    };
    if slice.len() < min_length {
        return;
    }
    report.ascii_count += 1;
    let text = String::from_utf8_lossy(slice).into_owned();
    push_sample(report, options, encoding, offset, text);
}

fn push_sample(
    report: &mut StringsReport,
    options: &StringOptions,
    encoding: StringEncoding,
    offset: usize,
    text: String,
) {
    if report.samples.len() >= options.max_samples {
        return;
    }
    let value: String = text.chars().take(options.max_value_chars).collect();
    report.samples.push(ExtractedString {
        encoding,
        offset: offset as u64,
        value,
    });
}

fn is_ascii_printable(byte: u8) -> bool {
    (0x20..=0x7E).contains(&byte) || byte == b'\t'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_ascii_and_utf16le() {
        let mut data = Vec::new();
        data.extend_from_slice(b"\x00\x01abc\x00");
        data.extend_from_slice(b"hello_world");
        data.extend_from_slice(&[0x00, 0x00]);
        for ch in "UTF16 text".chars() {
            data.push(ch as u8);
            data.push(0);
        }
        data.extend_from_slice(&[0x00, 0x00]);
        let report = extract_strings(&data, &StringOptions::default());
        assert!(
            report
                .samples
                .iter()
                .any(|s| s.value == "hello_world" && s.encoding == StringEncoding::Ascii)
        );
        assert!(
            report
                .samples
                .iter()
                .any(|s| s.value == "UTF16 text" && s.encoding == StringEncoding::Utf16Le)
        );
        assert!(!report.samples.iter().any(|s| s.value == "abc"));
        assert!(!report.truncated);
    }

    #[test]
    fn byte_cap_and_sample_cap_are_enforced() {
        let data = b"AAAAAAAA\x00".repeat(1000);
        let options = StringOptions {
            max_scan_bytes: 90,
            max_samples: 3,
            ..StringOptions::default()
        };
        let report = extract_strings(&data, &options);
        assert!(report.truncated);
        assert!(report.samples.len() <= 3);
        assert_eq!(report.scanned_bytes, 90);
    }

    #[test]
    fn empty_and_tiny_input_do_not_panic() {
        assert!(
            extract_strings(&[], &StringOptions::default())
                .samples
                .is_empty()
        );
        let report = extract_strings(&[0x41], &StringOptions::default());
        assert!(report.samples.is_empty());
    }
}
