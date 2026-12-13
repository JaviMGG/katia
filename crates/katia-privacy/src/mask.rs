//! Masking of sensitive values for display. Masked values are shown by default and are the only
//! form persisted in history and in the analysis result.

/// Masks a generic text value: keeps the first and last character.
pub fn mask_text(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    match chars.len() {
        0 => String::new(),
        1 | 2 => "**".to_string(),
        n => {
            let stars = (n - 2).min(12);
            let mut out = String::new();
            out.push(chars[0]);
            out.extend(std::iter::repeat_n('*', stars));
            out.push(chars[n - 1]);
            out
        }
    }
}

/// `juan.perez@ejemplo.com` -> `j***@e***.com`.
pub fn mask_email(address: &str) -> String {
    match address.split_once('@') {
        Some((local, domain)) => {
            let local_first = local.chars().next().unwrap_or('*');
            let (host, tld) = match domain.rsplit_once('.') {
                Some((host, tld)) => (host, tld),
                None => (domain, ""),
            };
            let host_first = host.chars().next().unwrap_or('*');
            if tld.is_empty() {
                format!("{local_first}***@{host_first}***")
            } else {
                format!("{local_first}***@{host_first}***.{tld}")
            }
        }
        None => mask_text(address),
    }
}

/// Keeps the last three digits; every other digit becomes `*`. Separators are kept.
pub fn mask_phone(value: &str) -> String {
    let total_digits = value.chars().filter(char::is_ascii_digit).count();
    let hidden_until = total_digits.saturating_sub(3);
    let mut index = 0usize;
    value
        .chars()
        .map(|c| {
            if c.is_ascii_digit() {
                index += 1;
                if index > hidden_until { c } else { '*' }
            } else {
                c
            }
        })
        .collect()
}

/// Keeps only the last `keep` characters of an identifier.
pub fn mask_keep_last(value: &str, keep: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    let total = chars.len();
    chars
        .iter()
        .enumerate()
        .map(|(index, c)| {
            if index + keep >= total || !c.is_alphanumeric() {
                *c
            } else {
                '*'
            }
        })
        .collect()
}

/// `/home/juanperez/x` -> `/home/ju***/x`: masks the username occurrence only.
pub fn mask_path(path: &str, username: &str) -> String {
    let visible: String = username.chars().take(2).collect();
    path.replacen(username, &format!("{visible}***"), 1)
}

/// Placeholder for coordinates. Coordinates are never shown masked-but-partial.
pub fn mask_coordinates() -> String {
    "** (oculto)".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_text_and_email() {
        assert_eq!(mask_text("Javier"), "J****r");
        assert_eq!(mask_text("ab"), "**");
        assert_eq!(mask_email("juan.perez@ejemplo.com"), "j***@e***.com");
        assert_eq!(mask_path("/home/juanperez/a", "juanperez"), "/home/ju***/a");
    }

    #[test]
    fn masks_phone_keeping_last_three_digits() {
        assert_eq!(mask_phone("+34 612 345 678"), "+** *** *** 678");
    }

    #[test]
    fn keeps_last_characters_of_identifier() {
        assert_eq!(mask_keep_last("12345678Z", 1), "********Z");
    }
}
