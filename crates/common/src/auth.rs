//! Named reusable header sets (auth profiles) applied to direct sends.

use chrono::{DateTime, Utc};

use crate::{AuthProfileId, HeaderField};

pub const MAX_AUTH_PROFILE_NAME_CHARS: usize = 128;
pub const MAX_AUTH_PROFILES: usize = 64;
pub const MAX_AUTH_PROFILE_HEADERS: usize = 64;
pub const MAX_AUTH_HEADER_NAME_BYTES: usize = 256;
pub const MAX_AUTH_HEADER_VALUE_BYTES: usize = 8192;
pub const MAX_AUTH_HEADERS_BYTES: usize = 64 * 1024;

/// One saved header set such as a bearer token or session cookie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthProfile {
    pub id: AuthProfileId,
    pub name: String,
    pub headers: Vec<HeaderField>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthProfileError {
    #[error("auth profile name must not be empty")]
    EmptyName,
    #[error("auth profile name is longer than {max} characters")]
    NameTooLong { max: usize },
    #[error("auth profile name contains control characters")]
    NameControlCharacters,
    #[error("auth profile needs at least one header")]
    NoHeaders,
    #[error("auth profile has more than {max} headers")]
    TooManyHeaders { max: usize },
    #[error("header line {line} has an invalid name")]
    InvalidHeaderName { line: usize },
    #[error("header line {line} has an invalid or empty value")]
    InvalidHeaderValue { line: usize },
    #[error("header line {line} has a value longer than {max} bytes")]
    HeaderValueTooLong { line: usize, max: usize },
    #[error("header line {line} repeats header {name:?}; names must be unique")]
    DuplicateHeaderName { line: usize, name: String },
    #[error("auth profile headers exceed {max} bytes in total")]
    HeadersTooLarge { max: usize },
}

/// Trims and validates an auth profile name.
pub fn normalize_auth_profile_name(input: &str) -> Result<String, AuthProfileError> {
    let name = input.trim();
    if name.is_empty() {
        return Err(AuthProfileError::EmptyName);
    }
    if name.chars().count() > MAX_AUTH_PROFILE_NAME_CHARS {
        return Err(AuthProfileError::NameTooLong {
            max: MAX_AUTH_PROFILE_NAME_CHARS,
        });
    }
    if name.chars().any(char::is_control) {
        return Err(AuthProfileError::NameControlCharacters);
    }
    Ok(name.to_owned())
}

/// Validates headers captured from the form before they reach storage.
pub fn validate_auth_profile_headers(headers: &[HeaderField]) -> Result<(), AuthProfileError> {
    if headers.is_empty() {
        return Err(AuthProfileError::NoHeaders);
    }
    if headers.len() > MAX_AUTH_PROFILE_HEADERS {
        return Err(AuthProfileError::TooManyHeaders {
            max: MAX_AUTH_PROFILE_HEADERS,
        });
    }
    let mut seen: Vec<String> = Vec::with_capacity(headers.len());
    let mut total_bytes = 0usize;
    for (index, header) in headers.iter().enumerate() {
        let line = index + 1;
        if header.name.is_empty()
            || header.name.len() > MAX_AUTH_HEADER_NAME_BYTES
            || !header.name.bytes().all(is_tchar)
        {
            return Err(AuthProfileError::InvalidHeaderName { line });
        }
        if header.value.is_empty() {
            return Err(AuthProfileError::InvalidHeaderValue { line });
        }
        if header.value.len() > MAX_AUTH_HEADER_VALUE_BYTES {
            return Err(AuthProfileError::HeaderValueTooLong {
                line,
                max: MAX_AUTH_HEADER_VALUE_BYTES,
            });
        }
        if !header.value.iter().copied().all(is_field_value_byte) {
            return Err(AuthProfileError::InvalidHeaderValue { line });
        }
        let lower = header.name.to_ascii_lowercase();
        if seen.contains(&lower) {
            return Err(AuthProfileError::DuplicateHeaderName {
                line,
                name: header.name.clone(),
            });
        }
        seen.push(lower);
        total_bytes += header.name.len() + header.value.len();
        if total_bytes > MAX_AUTH_HEADERS_BYTES {
            return Err(AuthProfileError::HeadersTooLarge {
                max: MAX_AUTH_HEADERS_BYTES,
            });
        }
    }
    Ok(())
}

/// Replaces any request headers with the same name (case-insensitive) and
/// appends the profile headers in order.
pub fn apply_auth_headers(headers: &mut Vec<HeaderField>, profile_headers: &[HeaderField]) {
    if profile_headers.is_empty() {
        return;
    }
    let names: Vec<String> = profile_headers
        .iter()
        .map(|header| header.name.to_ascii_lowercase())
        .collect();
    headers.retain(|header| !names.contains(&header.name.to_ascii_lowercase()));
    headers.extend(profile_headers.iter().cloned());
}

fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_field_value_byte(byte: u8) -> bool {
    byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(name: &str, value: &str) -> HeaderField {
        HeaderField {
            name: name.to_owned(),
            value: value.as_bytes().to_vec(),
        }
    }

    #[test]
    fn normalizes_names_and_rejects_bad_ones() {
        assert_eq!(
            normalize_auth_profile_name("  Staging  ").unwrap(),
            "Staging"
        );
        assert_eq!(
            normalize_auth_profile_name("   "),
            Err(AuthProfileError::EmptyName)
        );
        assert_eq!(
            normalize_auth_profile_name("a\nb"),
            Err(AuthProfileError::NameControlCharacters)
        );
        let long = "a".repeat(MAX_AUTH_PROFILE_NAME_CHARS + 1);
        assert_eq!(
            normalize_auth_profile_name(&long),
            Err(AuthProfileError::NameTooLong {
                max: MAX_AUTH_PROFILE_NAME_CHARS
            })
        );
    }

    #[test]
    fn validates_headers_strictly() {
        assert!(validate_auth_profile_headers(&[header("Authorization", "Bearer t")]).is_ok());
        assert_eq!(
            validate_auth_profile_headers(&[]),
            Err(AuthProfileError::NoHeaders)
        );
        for bad_name in ["", "Bad Name", "Bad:Name", "Bad\r\n"] {
            assert_eq!(
                validate_auth_profile_headers(&[header(bad_name, "v")]),
                Err(AuthProfileError::InvalidHeaderName { line: 1 }),
                "name {bad_name:?} should be rejected"
            );
        }
        for bad_value in ["", "bad\r\nInjected: 1", "nul\0", "del\u{7f}"] {
            assert_eq!(
                validate_auth_profile_headers(&[header("X-Test", bad_value)]),
                Err(AuthProfileError::InvalidHeaderValue { line: 1 }),
                "value {bad_value:?} should be rejected"
            );
        }
        assert_eq!(
            validate_auth_profile_headers(&[
                header("Authorization", "one"),
                header("authorization", "two")
            ]),
            Err(AuthProfileError::DuplicateHeaderName {
                line: 2,
                name: "authorization".into()
            })
        );
        let long = "v".repeat(MAX_AUTH_HEADER_VALUE_BYTES + 1);
        assert_eq!(
            validate_auth_profile_headers(&[header("X-Test", &long)]),
            Err(AuthProfileError::HeaderValueTooLong {
                line: 1,
                max: MAX_AUTH_HEADER_VALUE_BYTES
            })
        );
        let many = vec![header("X-Test", "v"); MAX_AUTH_PROFILE_HEADERS + 1];
        assert_eq!(
            validate_auth_profile_headers(&many),
            Err(AuthProfileError::TooManyHeaders {
                max: MAX_AUTH_PROFILE_HEADERS
            })
        );
    }

    #[test]
    fn apply_replaces_matching_names_and_appends_profile_order() {
        let mut headers = vec![
            header("X-Keep", "1"),
            header("authorization", "old"),
            header("X-Tail", "2"),
            header("AUTHORIZATION", "older"),
        ];
        let profile = vec![
            header("Authorization", "Bearer new"),
            header("Cookie", "session=abc"),
        ];
        apply_auth_headers(&mut headers, &profile);
        assert_eq!(
            headers,
            vec![
                header("X-Keep", "1"),
                header("X-Tail", "2"),
                header("Authorization", "Bearer new"),
                header("Cookie", "session=abc"),
            ]
        );
    }

    #[test]
    fn apply_with_no_profile_headers_is_a_no_op() {
        let mut headers = vec![header("X-Keep", "1")];
        apply_auth_headers(&mut headers, &[]);
        assert_eq!(headers, vec![header("X-Keep", "1")]);
    }
}
