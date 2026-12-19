use rustsec_common::{ReportTemplate, ReportTemplateId};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

impl ProjectStore {
    pub async fn insert_report_template(
        &self,
        template: &ReportTemplate,
    ) -> Result<(), StorageError> {
        let exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM report_templates WHERE name = ?")
                .bind(&template.name)
                .fetch_one(&self.pool)
                .await?;
        if exists > 0 {
            return Err(StorageError::Duplicate {
                context: "report template",
            });
        }
        sqlx::query(
            "INSERT INTO report_templates (id, name, body, created_at)
             VALUES (?, ?, ?, ?)",
        )
        .bind(template.id.to_string())
        .bind(&template.name)
        .bind(&template.body)
        .bind(format_timestamp(template.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_report_templates(&self) -> Result<Vec<ReportTemplate>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, name, body, created_at FROM report_templates
             ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_report_template).collect()
    }

    pub async fn report_template(
        &self,
        id: ReportTemplateId,
    ) -> Result<Option<ReportTemplate>, StorageError> {
        let row =
            sqlx::query("SELECT id, name, body, created_at FROM report_templates WHERE id = ?")
                .bind(id.to_string())
                .fetch_optional(&self.pool)
                .await?;
        row.as_ref().map(row_to_report_template).transpose()
    }

    pub async fn delete_report_template(&self, id: ReportTemplateId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM report_templates WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn row_to_report_template(row: &sqlx::sqlite::SqliteRow) -> Result<ReportTemplate, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<ReportTemplateId>()
        .map_err(|error| StorageError::CorruptData {
            context: "report_templates",
            detail: format!("invalid id {id_text:?}: {error}"),
        })?;
    let created_text: String = row.try_get("created_at")?;
    Ok(ReportTemplate {
        id,
        name: row.try_get("name")?,
        body: row.try_get("body")?,
        created_at: parse_timestamp(&created_text, "report_templates.created_at")?,
    })
}
