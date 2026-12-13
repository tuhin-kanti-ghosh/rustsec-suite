use std::str::FromStr;

use rustsec_common::{PluginHook, PluginId, PluginInfo};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

impl ProjectStore {
    pub async fn insert_plugin(&self, plugin: &PluginInfo) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO plugins (id, name, hook, filename, enabled, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(plugin.id.to_string())
        .bind(&plugin.name)
        .bind(plugin.hook.as_str())
        .bind(&plugin.filename)
        .bind(i64::from(plugin.enabled))
        .bind(format_timestamp(plugin.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_plugins(&self) -> Result<Vec<PluginInfo>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, name, hook, filename, enabled, created_at FROM plugins ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_plugin).collect()
    }

    pub async fn set_plugin_enabled(
        &self,
        id: PluginId,
        enabled: bool,
    ) -> Result<Option<PluginInfo>, StorageError> {
        sqlx::query("UPDATE plugins SET enabled = ? WHERE id = ?")
            .bind(i64::from(enabled))
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        let row = sqlx::query(
            "SELECT id, name, hook, filename, enabled, created_at FROM plugins WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_plugin).transpose()
    }

    pub async fn delete_plugin(&self, id: PluginId) -> Result<Option<PluginInfo>, StorageError> {
        let existing = sqlx::query(
            "SELECT id, name, hook, filename, enabled, created_at FROM plugins WHERE id = ?",
        )
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = existing else {
            return Ok(None);
        };
        let info = row_to_plugin(&row)?;
        sqlx::query("DELETE FROM plugins WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(Some(info))
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn row_to_plugin(row: &sqlx::sqlite::SqliteRow) -> Result<PluginInfo, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<PluginId>()
        .map_err(|e| corrupt("plugins", format!("invalid plugin id {id_text:?}: {e}")))?;
    let hook_text: String = row.try_get("hook")?;
    let hook = PluginHook::from_str(&hook_text)
        .map_err(|e| corrupt("plugins", format!("invalid hook {hook_text:?}: {e}")))?;
    let created_text: String = row.try_get("created_at")?;
    Ok(PluginInfo {
        id,
        name: row.try_get("name")?,
        hook,
        filename: row.try_get("filename")?,
        enabled: row.try_get::<i64, _>("enabled")? != 0,
        created_at: parse_timestamp(&created_text, "plugins.created_at")?,
    })
}
