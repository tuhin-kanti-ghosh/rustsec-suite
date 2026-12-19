use std::{path::Path, str::FromStr};

use chrono::{DateTime, Utc};
use rustsec_common::{ProjectId, ScopeKind, ScopeRule, ScopeRuleId, ScopeSpec};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::{
    StorageError,
    pool::connect,
    time::{format_timestamp, parse_timestamp},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectMetadata {
    pub id: ProjectId,
    pub name: String,
    pub description: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub allow_private_targets: bool,
}

#[derive(Debug, Clone)]
pub struct ProjectStore {
    pub(crate) pool: SqlitePool,
    pub(crate) root: std::path::PathBuf,
}

fn project_root(path: &Path) -> Result<std::path::PathBuf, StorageError> {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            StorageError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("{} has no parent directory", path.display()),
            ))
        })
}

impl ProjectStore {
    pub async fn create(path: &Path, metadata: &ProjectMetadata) -> Result<Self, StorageError> {
        if path.exists() {
            return Err(StorageError::AlreadyExists(path.to_path_buf()));
        }
        let root = project_root(path)?;
        let pool = connect(path).await?;
        if let Err(error) = sqlx::migrate!("./migrations/project").run(&pool).await {
            pool.close().await;
            return Err(error.into());
        }
        let store = Self { pool, root };
        if let Err(error) = store.insert(metadata).await {
            store.pool.close().await;
            return Err(error);
        }
        Ok(store)
    }

    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        let root = project_root(path)?;
        let pool = connect(path).await?;
        sqlx::migrate!("./migrations/project").run(&pool).await?;
        Ok(Self { pool, root })
    }

    async fn insert(&self, metadata: &ProjectMetadata) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO project_metadata (id, name, description, created_at, updated_at, allow_private_targets)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(metadata.id.to_string())
        .bind(&metadata.name)
        .bind(&metadata.description)
        .bind(format_timestamp(metadata.created_at))
        .bind(format_timestamp(metadata.updated_at))
        .bind(i64::from(metadata.allow_private_targets))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn metadata(&self) -> Result<ProjectMetadata, StorageError> {
        let row = sqlx::query(
            "SELECT id, name, description, created_at, updated_at, allow_private_targets
             FROM project_metadata LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let row = row.ok_or_else(|| StorageError::CorruptData {
            context: "project_metadata",
            detail: "project database has no metadata row".into(),
        })?;
        row_to_metadata(&row)
    }

    pub async fn rename(&self, name: &str, updated_at: DateTime<Utc>) -> Result<(), StorageError> {
        let result = sqlx::query("UPDATE project_metadata SET name = ?, updated_at = ?")
            .bind(name)
            .bind(format_timestamp(updated_at))
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StorageError::CorruptData {
                context: "project_metadata",
                detail: "project database has no metadata row".into(),
            });
        }
        Ok(())
    }

    pub async fn set_allow_private_targets(&self, allow: bool) -> Result<(), StorageError> {
        let result = sqlx::query("UPDATE project_metadata SET allow_private_targets = ?")
            .bind(i64::from(allow))
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(StorageError::CorruptData {
                context: "project_metadata",
                detail: "project database has no metadata row".into(),
            });
        }
        Ok(())
    }

    pub async fn list_scope_rules(&self) -> Result<Vec<ScopeRule>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, pattern, kind, host, port, wildcard, cidr_prefix, created_at
             FROM scope_rules ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_scope_rule).collect()
    }

    pub async fn add_scope_rule(&self, spec: ScopeSpec) -> Result<ScopeRule, StorageError> {
        let existing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scope_rules
             WHERE kind = ? AND host = ? AND COALESCE(port, 0) = ? AND wildcard = ? AND COALESCE(cidr_prefix, -1) = ?",
        )
        .bind(spec.kind.as_str())
        .bind(&spec.host)
        .bind(i64::from(spec.port.unwrap_or(0)))
        .bind(i64::from(spec.wildcard))
        .bind(i64::from(spec.cidr_prefix.map_or(-1, i32::from)))
        .fetch_one(&self.pool)
        .await?;
        if existing > 0 {
            return Err(StorageError::Duplicate {
                context: "scope rule",
            });
        }
        let rule = ScopeRule {
            id: ScopeRuleId::generate(),
            spec,
            created_at: DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
                .unwrap_or_else(Utc::now),
        };
        sqlx::query(
            "INSERT INTO scope_rules (id, pattern, kind, host, port, wildcard, cidr_prefix, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(rule.id.to_string())
        .bind(&rule.spec.pattern)
        .bind(rule.spec.kind.as_str())
        .bind(&rule.spec.host)
        .bind(rule.spec.port.map(i32::from))
        .bind(i64::from(rule.spec.wildcard))
        .bind(rule.spec.cidr_prefix.map(i32::from))
        .bind(format_timestamp(rule.created_at))
        .execute(&self.pool)
        .await?;
        Ok(rule)
    }

    pub async fn delete_scope_rule(&self, id: ScopeRuleId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM scope_rules WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn close(self) {
        self.pool.close().await;
    }
}

fn row_to_metadata(row: &SqliteRow) -> Result<ProjectMetadata, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<ProjectId>()
        .map_err(|error| StorageError::CorruptData {
            context: "project_metadata",
            detail: format!("invalid project id {id_text:?}: {error}"),
        })?;
    let created_text: String = row.try_get("created_at")?;
    let updated_text: String = row.try_get("updated_at")?;

    Ok(ProjectMetadata {
        id,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        created_at: parse_timestamp(&created_text, "project_metadata.created_at")?,
        updated_at: parse_timestamp(&updated_text, "project_metadata.updated_at")?,
        allow_private_targets: row.try_get::<i64, _>("allow_private_targets")? != 0,
    })
}

fn row_to_scope_rule(row: &SqliteRow) -> Result<ScopeRule, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<ScopeRuleId>()
        .map_err(|error| StorageError::CorruptData {
            context: "scope_rules",
            detail: format!("invalid scope rule id {id_text:?}: {error}"),
        })?;
    let kind_text: String = row.try_get("kind")?;
    let kind = ScopeKind::from_str(&kind_text).map_err(|error| StorageError::CorruptData {
        context: "scope_rules",
        detail: format!("invalid scope kind {kind_text:?}: {error}"),
    })?;
    let port: Option<i64> = row.try_get("port")?;
    let cidr_prefix: Option<i64> = row.try_get("cidr_prefix")?;
    Ok(ScopeRule {
        id,
        spec: ScopeSpec {
            pattern: row.try_get("pattern")?,
            kind,
            host: row.try_get("host")?,
            port: port.and_then(|value| u16::try_from(value).ok()),
            wildcard: row.try_get::<i64, _>("wildcard")? != 0,
            cidr_prefix: cidr_prefix.and_then(|value| u8::try_from(value).ok()),
        },
        created_at: {
            let created_text: String = row.try_get("created_at")?;
            parse_timestamp(&created_text, "scope_rules.created_at")?
        },
    })
}
