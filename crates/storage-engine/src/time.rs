use chrono::{DateTime, SecondsFormat, Utc};

use crate::StorageError;

pub(crate) fn format_timestamp(timestamp: DateTime<Utc>) -> String {
    timestamp.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(crate) fn parse_timestamp(
    value: &str,
    context: &'static str,
) -> Result<DateTime<Utc>, StorageError> {
    DateTime::parse_from_rfc3339(value)
        .map(|parsed| parsed.with_timezone(&Utc))
        .map_err(|error| StorageError::CorruptData {
            context,
            detail: format!("invalid timestamp {value:?}: {error}"),
        })
}
