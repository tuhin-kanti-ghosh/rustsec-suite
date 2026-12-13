use std::{fmt, str::FromStr};

use uuid::Uuid;

/// Strongly typed project identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProjectId(Uuid);

impl ProjectId {
    #[must_use]
    pub fn generate() -> Self {
        Self(Uuid::new_v4())
    }

    /// First eight hex characters, used only to make project directories unique.
    #[must_use]
    pub fn short(self) -> String {
        self.0.simple().to_string()[..8].to_string()
    }

    #[must_use]
    pub fn as_uuid(self) -> Uuid {
        self.0
    }
}

impl fmt::Display for ProjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl FromStr for ProjectId {
    type Err = IdParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self(value.parse()?))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid project id: {0}")]
pub struct IdParseError(#[from] uuid::Error);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_roundtrips_through_text() {
        let id = ProjectId::generate();
        assert_eq!(id.to_string().parse::<ProjectId>().unwrap(), id);
        assert_eq!(id.short().len(), 8);
        assert!(id.to_string().len() > id.short().len());
    }

    #[test]
    fn invalid_id_is_rejected() {
        assert!("not-a-uuid".parse::<ProjectId>().is_err());
    }
}
