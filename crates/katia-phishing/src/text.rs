//! Text helpers: accent-insensitive folding and character-safe excerpts.
//!
//! Folding maps every character to exactly one character, so indexes into the folded text
//! (in chars) are valid indexes into the original text.

/// Characters of context shown on each side of a match.
pub const SNIPPET_RADIUS: usize = 60;
/// Maximum length of one evidence value, in characters.
pub const MAX_EVIDENCE_CHARS: usize = 200;

/// Lowercases one character, removes Spanish diacritics and turns any whitespace into a space.
pub fn fold_char(c: char) -> char {
    if c.is_whitespace() {
        return ' ';
    }
    let lower = c.to_lowercase().next().unwrap_or(c);
    match lower {
        'á' | 'à' | 'â' | 'ä' | 'ã' => 'a',
        'é' | 'è' | 'ê' | 'ë' => 'e',
        'í' | 'ì' | 'î' | 'ï' => 'i',
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' => 'o',
        'ú' | 'ù' | 'û' | 'ü' => 'u',
        'ñ' => 'n',
        'ç' => 'c',
        other => other,
    }
}

/// Folds a whole string, one character at a time.
pub fn fold(text: &str) -> String {
    text.chars().map(fold_char).collect()
}

/// Collapses all whitespace runs into single spaces and trims.
pub fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Squashes and shortens a text to at most `max_chars` characters (plus an ellipsis).
pub fn clip(text: &str, max_chars: usize) -> String {
    let squashed = squash(text);
    if squashed.chars().count() <= max_chars {
        return squashed;
    }
    let mut out: String = squashed.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Excerpt of `chars` around the half-open range `[start, end)`, with context on both sides.
pub fn excerpt(chars: &[char], start: usize, end: usize) -> String {
    let from = start.saturating_sub(SNIPPET_RADIUS);
    let to = end.saturating_add(SNIPPET_RADIUS).min(chars.len());
    let end = end.min(chars.len());
    let body: String = chars[from.min(to)..to].iter().collect();
    let mut out = clip(&body, MAX_EVIDENCE_CHARS);
    if from > 0 {
        out.insert(0, '…');
    }
    if end < chars.len() && to < chars.len() {
        out.push('…');
    }
    out
}

/// Removes trailing punctuation that is usually not part of a URL or domain.
pub fn trim_trailing_punctuation(raw: &str) -> &str {
    raw.trim_end_matches(|c: char| {
        matches!(
            c,
            '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}' | '>' | '\'' | '"'
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folding_keeps_char_count_and_removes_accents() {
        let original = "Contraseña URGENTE: ¡Ñandú!";
        let folded = fold(original);
        assert_eq!(folded.chars().count(), original.chars().count());
        assert_eq!(folded, "contrasena urgente: ¡nandu!");
    }

    #[test]
    fn excerpt_is_char_safe_on_multibyte_text() {
        let chars: Vec<char> = "ñ".repeat(200).chars().collect();
        let snippet = excerpt(&chars, 100, 105);
        assert!(snippet.starts_with('…'));
        assert!(snippet.chars().count() <= MAX_EVIDENCE_CHARS + 2);
    }

    #[test]
    fn clip_squashes_whitespace() {
        assert_eq!(clip("a \n  b", 10), "a b");
        assert_eq!(clip("abcdef", 3), "abc…");
    }
}
