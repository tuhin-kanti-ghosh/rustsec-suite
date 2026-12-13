use std::path::PathBuf;

use chrono::{DateTime, Utc};

use crate::ProjectId;

pub const MAX_NAME_CHARS: usize = 128;
pub const MAX_DESCRIPTION_CHARS: usize = 4096;
const MAX_SLUG_CHARS: usize = 48;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NameError {
    #[error("project name must not be empty")]
    Empty,
    #[error("project name is longer than {max} characters")]
    TooLong { max: usize },
    #[error("project name contains control characters")]
    ControlCharacters,
    #[error("description is longer than {max} characters")]
    DescriptionTooLong { max: usize },
}

/// A project registry entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectSummary {
    pub id: ProjectId,
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    pub created_at: DateTime<Utc>,
    pub last_opened_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewProject {
    pub name: String,
    pub description: String,
}

/// Trims and validates a project name.
pub fn normalize_project_name(input: &str) -> Result<String, NameError> {
    let name = input.trim();
    if name.is_empty() {
        return Err(NameError::Empty);
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(NameError::TooLong {
            max: MAX_NAME_CHARS,
        });
    }
    if name.chars().any(char::is_control) {
        return Err(NameError::ControlCharacters);
    }
    Ok(name.to_owned())
}

/// Trims and validates a description. Newlines and tabs are allowed.
pub fn normalize_description(input: &str) -> Result<String, NameError> {
    let description = input.trim();
    if description.chars().count() > MAX_DESCRIPTION_CHARS {
        return Err(NameError::DescriptionTooLong {
            max: MAX_DESCRIPTION_CHARS,
        });
    }
    if description
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return Err(NameError::ControlCharacters);
    }
    Ok(description.to_owned())
}

/// Filesystem-safe slug. Never contains a path separator or a `.` component.
#[must_use]
pub fn slugify(name: &str) -> String {
    let mut slug = String::new();
    let mut pending_dash = false;

    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_dash && !slug.is_empty() {
                slug.push('-');
            }
            pending_dash = false;
            slug.push(ch.to_ascii_lowercase());
        } else {
            pending_dash = true;
        }
    }

    slug.truncate(MAX_SLUG_CHARS);
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("project");
    }
    slug
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(normalize_project_name("  Demo  ").unwrap(), "Demo");
    }

    #[test]
    fn rejects_empty_and_control_names() {
        assert_eq!(normalize_project_name("   "), Err(NameError::Empty));
        assert_eq!(
            normalize_project_name("a\nb"),
            Err(NameError::ControlCharacters)
        );
        let long = "a".repeat(MAX_NAME_CHARS + 1);
        assert_eq!(
            normalize_project_name(&long),
            Err(NameError::TooLong {
                max: MAX_NAME_CHARS
            })
        );
    }

    #[test]
    fn description_allows_newlines_but_not_nul() {
        assert!(normalize_description("line\nline").is_ok());
        assert_eq!(
            normalize_description("a\0b"),
            Err(NameError::ControlCharacters)
        );
    }

    #[test]
    fn slug_is_filesystem_safe() {
        assert_eq!(slugify("../../My Project!"), "my-project");
        assert_eq!(slugify(".."), "project");
        assert_eq!(slugify("Über"), "ber");
        assert_eq!(slugify("A"), "a");
        assert!(!slugify("x/y").contains('/'));
    }

    #[test]
    fn slug_is_bounded() {
        let slug = slugify(&"a".repeat(200));
        assert_eq!(slug.len(), MAX_SLUG_CHARS);
    }
}
