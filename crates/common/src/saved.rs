//! Saved Repeater requests and Intruder attack presets.

use chrono::{DateTime, Utc};

use crate::{AuthProfileId, DirectRequest, IntruderAttackId, IntruderMode, SavedRequestId};

pub const MAX_SAVED_REQUESTS: usize = 64;
pub const MAX_INTRUDER_ATTACKS: usize = 64;
pub const MAX_SAVED_ITEM_NAME_CHARS: usize = 128;
pub const MAX_SAVED_HEADERS_BYTES: usize = 64 * 1024;
pub const MAX_SAVED_BODY_BYTES: usize = 1024 * 1024;
pub const MAX_SAVED_PAYLOAD_BYTES: usize = 1024 * 1024;

/// One named Repeater request stored in a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedRequest {
    pub id: SavedRequestId,
    pub name: String,
    pub request: DirectRequest,
    pub auth_profile_id: Option<AuthProfileId>,
    pub created_at: DateTime<Utc>,
}

/// One named Intruder configuration: template, mode, payload sets, and auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntruderAttack {
    pub id: IntruderAttackId,
    pub name: String,
    pub template: DirectRequest,
    pub mode: IntruderMode,
    pub payload_sets: Vec<Vec<String>>,
    pub auth_profile_id: Option<AuthProfileId>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SavedItemError {
    #[error("name must not be empty")]
    EmptyName,
    #[error("name is longer than {max} characters")]
    NameTooLong { max: usize },
    #[error("name contains control characters")]
    NameControlCharacters,
    #[error("saved headers exceed {max} bytes in total")]
    HeadersTooLarge { max: usize },
    #[error("saved body is larger than {max} bytes")]
    BodyTooLarge { max: usize },
    #[error("saved attack payloads exceed {max} bytes in total")]
    PayloadsTooLarge { max: usize },
    #[error("intruder attack template body must be valid UTF-8 text")]
    TemplateBodyNotUtf8,
}

/// Trims and validates a saved request or attack name.
pub fn normalize_saved_item_name(input: &str) -> Result<String, SavedItemError> {
    let name = input.trim();
    if name.is_empty() {
        return Err(SavedItemError::EmptyName);
    }
    if name.chars().count() > MAX_SAVED_ITEM_NAME_CHARS {
        return Err(SavedItemError::NameTooLong {
            max: MAX_SAVED_ITEM_NAME_CHARS,
        });
    }
    if name.chars().any(char::is_control) {
        return Err(SavedItemError::NameControlCharacters);
    }
    Ok(name.to_owned())
}

/// Validates bounded size for a stored request (Repeater request or Intruder template).
pub fn validate_saved_request(request: &DirectRequest) -> Result<(), SavedItemError> {
    validate_request_size(request)
}

/// Validates bounded size and UTF-8 body for a stored Intruder attack preset.
pub fn validate_intruder_attack(
    template: &DirectRequest,
    payload_sets: &[Vec<String>],
) -> Result<(), SavedItemError> {
    validate_request_size(template)?;
    if std::str::from_utf8(&template.body).is_err() {
        return Err(SavedItemError::TemplateBodyNotUtf8);
    }
    let mut payload_bytes = 0usize;
    for payload in payload_sets.iter().flatten() {
        payload_bytes = payload_bytes
            .checked_add(payload.len())
            .and_then(|total| total.checked_add(1))
            .filter(|total| *total <= MAX_SAVED_PAYLOAD_BYTES)
            .ok_or(SavedItemError::PayloadsTooLarge {
                max: MAX_SAVED_PAYLOAD_BYTES,
            })?;
    }
    Ok(())
}

fn validate_request_size(request: &DirectRequest) -> Result<(), SavedItemError> {
    let mut header_bytes = 0usize;
    for header in &request.headers {
        header_bytes = header_bytes
            .checked_add(header.name.len())
            .and_then(|total| total.checked_add(header.value.len()))
            .filter(|total| *total <= MAX_SAVED_HEADERS_BYTES)
            .ok_or(SavedItemError::HeadersTooLarge {
                max: MAX_SAVED_HEADERS_BYTES,
            })?;
    }
    if request.body.len() > MAX_SAVED_BODY_BYTES {
        return Err(SavedItemError::BodyTooLarge {
            max: MAX_SAVED_BODY_BYTES,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HeaderField;

    fn request(body: Vec<u8>, headers: Vec<HeaderField>) -> DirectRequest {
        DirectRequest {
            scheme: "http".into(),
            host: "example.com".into(),
            port: 80,
            method: "GET".into(),
            origin_form: "/".into(),
            headers,
            body,
        }
    }

    #[test]
    fn names_are_trimmed_and_bounded() {
        assert_eq!(
            normalize_saved_item_name("  login flow  ").unwrap(),
            "login flow"
        );
        assert_eq!(
            normalize_saved_item_name("   "),
            Err(SavedItemError::EmptyName)
        );
        assert_eq!(
            normalize_saved_item_name("a\nb"),
            Err(SavedItemError::NameControlCharacters)
        );
        let long = "a".repeat(MAX_SAVED_ITEM_NAME_CHARS + 1);
        assert_eq!(
            normalize_saved_item_name(&long),
            Err(SavedItemError::NameTooLong {
                max: MAX_SAVED_ITEM_NAME_CHARS
            })
        );
    }

    #[test]
    fn saved_request_limits_headers_and_body() {
        validate_saved_request(&request(vec![1, 2, 3], Vec::new())).unwrap();
        let oversized_body = vec![0; MAX_SAVED_BODY_BYTES + 1];
        assert_eq!(
            validate_saved_request(&request(oversized_body, Vec::new())),
            Err(SavedItemError::BodyTooLarge {
                max: MAX_SAVED_BODY_BYTES
            })
        );
        let oversized_headers = vec![HeaderField {
            name: "X-Test".into(),
            value: vec![b'v'; MAX_SAVED_HEADERS_BYTES],
        }];
        assert_eq!(
            validate_saved_request(&request(Vec::new(), oversized_headers)),
            Err(SavedItemError::HeadersTooLarge {
                max: MAX_SAVED_HEADERS_BYTES
            })
        );
    }

    #[test]
    fn saved_attack_requires_utf8_body_and_bounded_payloads() {
        let valid = request(b"{{payload}}".to_vec(), Vec::new());
        validate_intruder_attack(&valid, &[vec!["a".into(), "b".into()]]).unwrap();

        let binary = request(vec![0xff, 0xfe], Vec::new());
        assert_eq!(
            validate_intruder_attack(&binary, &[vec!["a".into()]]),
            Err(SavedItemError::TemplateBodyNotUtf8)
        );

        let oversized = vec![vec!["a".repeat(MAX_SAVED_PAYLOAD_BYTES)]; 2];
        assert_eq!(
            validate_intruder_attack(&valid, &oversized),
            Err(SavedItemError::PayloadsTooLarge {
                max: MAX_SAVED_PAYLOAD_BYTES
            })
        );
    }
}
