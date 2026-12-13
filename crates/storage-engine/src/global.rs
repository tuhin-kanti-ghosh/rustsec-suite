use std::path::Path;

use chrono::{DateTime, Utc};
use rustsec_common::{ProjectId, ProjectSummary};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::{StorageError, pool::connect, time::format_timestamp};

#[derive(Debug, Clone)]
pub struct GlobalStore {
    pool: SqlitePool,
}

impl GlobalStore {
    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        let pool = connect(path).await?;
        sqlx::migrate!("./migrations/global").run(&pool).await?;
        Ok(Self { pool })
    }

    pub async fn upsert(&self, project: &ProjectSummary) -> Result<(), StorageError> {
        let path = project
            .path
            .to_str()
            .ok_or_else(|| StorageError::NonUtf8Path(project.path.clone()))?;
        sqlx::query(
            "INSERT INTO projects (id, name, description, path, created_at, last_opened_at, archived)
             VALUES (?, ?, ?, ?, ?, ?, 0)
             ON CONFLICT(id) DO UPDATE SET
                 name = excluded.name,
                 description = excluded.description,
                 path = excluded.path",
        )
        .bind(project.id.to_string())
        .bind(&project.name)
        .bind(&project.description)
        .bind(path)
        .bind(format_timestamp(project.created_at))
        .bind(project.last_opened_at.map(format_timestamp))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn find(&self, id: ProjectId) -> Result<Option<ProjectSummary>, StorageError> {
        let row = sqlx::query(
            "SELECT id, name, description, path, created_at, last_opened_at
             FROM projects WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_summary).transpose()
    }

    pub async fn list_recent(&self, limit: u32) -> Result<Vec<ProjectSummary>, StorageError> {
        let limit = i64::from(limit.clamp(1, 1000));
        let rows = sqlx::query(
            "SELECT id, name, description, path, created_at, last_opened_at
             FROM projects
             ORDER BY COALESCE(last_opened_at, created_at) DESC, created_at DESC
             LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_summary).collect()
    }

    /// Returns false when the project id is not registered.
    pub async fn touch(&self, id: ProjectId, at: DateTime<Utc>) -> Result<bool, StorageError> {
        let result = sqlx::query("UPDATE projects SET last_opened_at = ? WHERE id = ?")
            .bind(format_timestamp(at))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Returns false when the project id is not registered.
    pub async fn rename(&self, id: ProjectId, name: &str) -> Result<bool, StorageError> {
        let result = sqlx::query("UPDATE projects SET name = ? WHERE id = ?")
            .bind(name)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn close(self) {
        self.pool.close().await;
    }
}

fn row_to_summary(row: &SqliteRow) -> Result<ProjectSummary, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<ProjectId>()
        .map_err(|error| StorageError::CorruptData {
            context: "projects",
            detail: format!("invalid project id {id_text:?}: {error}"),
        })?;
    let created_text: String = row.try_get("created_at")?;
    let created_at = crate::time::parse_timestamp(&created_text, "projects.created_at")?;
    let last_opened_text: Option<String> = row.try_get("last_opened_at")?;
    let last_opened_at = last_opened_text
        .as_deref()
        .map(|value| crate::time::parse_timestamp(value, "projects.last_opened_at"))
        .transpose()?;
    let path_text: String = row.try_get("path")?;

    Ok(ProjectSummary {
        id,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        path: path_text.into(),
        created_at,
        last_opened_at,
    })
}
