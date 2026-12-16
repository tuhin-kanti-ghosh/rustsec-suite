use rustsec_common::{AuthProfile, AuthProfileId, HeaderField};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

impl ProjectStore {
    pub async fn insert_auth_profile(&self, profile: &AuthProfile) -> Result<(), StorageError> {
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_profiles WHERE name = ?")
            .bind(&profile.name)
            .fetch_one(&self.pool)
            .await?;
        if exists > 0 {
            return Err(StorageError::Duplicate {
                context: "auth profile",
            });
        }
        let headers_json =
            serde_json::to_string(&profile.headers).map_err(|error| StorageError::CorruptData {
                context: "auth_profiles",
                detail: format!("cannot encode headers: {error}"),
            })?;
        sqlx::query(
            "INSERT INTO auth_profiles (id, name, headers_json, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(profile.id.to_string())
        .bind(&profile.name)
        .bind(headers_json)
        .bind(format_timestamp(profile.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_auth_profiles(&self) -> Result<Vec<AuthProfile>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, name, headers_json, created_at FROM auth_profiles
             ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_auth_profile).collect()
    }

    pub async fn auth_profile(
        &self,
        id: AuthProfileId,
    ) -> Result<Option<AuthProfile>, StorageError> {
        let row = sqlx::query(
            "SELECT id, name, headers_json, created_at FROM auth_profiles WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_auth_profile).transpose()
    }

    pub async fn delete_auth_profile(&self, id: AuthProfileId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM auth_profiles WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn row_to_auth_profile(row: &sqlx::sqlite::SqliteRow) -> Result<AuthProfile, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<AuthProfileId>()
        .map_err(|error| corrupt("auth_profiles", format!("invalid id {id_text:?}: {error}")))?;
    let headers_json: String = row.try_get("headers_json")?;
    let headers: Vec<HeaderField> = serde_json::from_str(&headers_json)
        .map_err(|error| corrupt("auth_profiles", format!("invalid headers: {error}")))?;
    let created_text: String = row.try_get("created_at")?;
    Ok(AuthProfile {
        id,
        name: row.try_get("name")?,
        headers,
        created_at: parse_timestamp(&created_text, "auth_profiles.created_at")?,
    })
}
