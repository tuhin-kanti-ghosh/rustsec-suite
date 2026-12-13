use std::path::Path;

use chrono::{DateTime, Utc};
use rustsec_common::ProjectId;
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
}

#[derive(Debug)]
pub struct ProjectStore {
    pool: SqlitePool,
}

impl ProjectStore {
    pub async fn create(path: &Path, metadata: &ProjectMetadata) -> Result<Self, StorageError> {
        if path.exists() {
            return Err(StorageError::AlreadyExists(path.to_path_buf()));
        }
        let pool = connect(path).await?;
        if let Err(error) = sqlx::migrate!("./migrations/project").run(&pool).await {
            pool.close().await;
            return Err(error.into());
        }
        let store = Self { pool };
        if let Err(error) = store.insert(metadata).await {
            store.pool.close().await;
            return Err(error);
        }
        Ok(store)
    }

    pub async fn open(path: &Path) -> Result<Self, StorageError> {
        let pool = connect(path).await?;
        sqlx::migrate!("./migrations/project").run(&pool).await?;
        Ok(Self { pool })
    }

    async fn insert(&self, metadata: &ProjectMetadata) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO project_metadata (id, name, description, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(metadata.id.to_string())
        .bind(&metadata.name)
        .bind(&metadata.description)
        .bind(format_timestamp(metadata.created_at))
        .bind(format_timestamp(metadata.updated_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn metadata(&self) -> Result<ProjectMetadata, StorageError> {
        let row = sqlx::query(
            "SELECT id, name, description, created_at, updated_at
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
    })
}
