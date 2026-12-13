//! Fixed-width UTC timestamp text. Lexicographic order equals chronological order.

use chrono::{DateTime, SecondsFormat, Utc};
use katia_core::{KatiaError, KatiaResult};

/// Formats as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn to_db(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Parses text produced by [`to_db`].
pub fn from_db(text: &str) -> KatiaResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| KatiaError::Storage("marca temporal almacenada no válida".to_string()))
}
