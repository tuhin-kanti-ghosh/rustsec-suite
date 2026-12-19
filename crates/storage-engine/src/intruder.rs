use chrono::Utc;
use rustsec_common::{IntruderResultSummary, IntruderRun, IntruderRunId, RequestId};
use sqlx::Row;

use crate::{StorageError, project::ProjectStore, time::format_timestamp};

impl ProjectStore {
    pub async fn insert_intruder_run(&self, run: &IntruderRun) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO intruder_runs (id, started_at, status, total, completed, template_scheme, template_host, template_port, mode)
             VALUES (?, ?, 'running', ?, 0, ?, ?, ?, ?)",
        )
        .bind(run.id.to_string())
        .bind(format_timestamp(run.started_at))
        .bind(i64::from(run.total))
        .bind(&run.template_scheme)
        .bind(&run.template_host)
        .bind(i64::from(run.template_port))
        .bind(run.mode.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn finish_intruder_run(
        &self,
        id: IntruderRunId,
        status: &str,
        completed: u32,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE intruder_runs SET status = ?, completed = ?, finished_at = ? WHERE id = ?",
        )
        .bind(status)
        .bind(i64::from(completed))
        .bind(format_timestamp(Utc::now()))
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn insert_intruder_result(
        &self,
        run_id: IntruderRunId,
        result: &IntruderResultSummary,
    ) -> Result<(), StorageError> {
        let payloads =
            serde_json::to_string(&result.payloads).map_err(|error| StorageError::CorruptData {
                context: "intruder_results",
                detail: format!("failed to serialize payloads: {error}"),
            })?;
        let display = result.payloads.join(" | ");
        sqlx::query(
            "INSERT INTO intruder_results (run_id, exchange_id, payload, payloads, status_code, response_length, duration_ms, error)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(run_id.to_string())
        .bind(result.exchange_id.map(|id| id.to_string()))
        .bind(display)
        .bind(payloads)
        .bind(result.status.map(i32::from))
        .bind(i64::try_from(result.response_length).unwrap_or(i64::MAX))
        .bind(i64::try_from(result.duration_ms).unwrap_or(i64::MAX))
        .bind(&result.error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_intruder_results(
        &self,
        run_id: IntruderRunId,
    ) -> Result<Vec<IntruderResultSummary>, StorageError> {
        let rows = sqlx::query(
            "SELECT exchange_id, payload, payloads, status_code, response_length, duration_ms, error
             FROM intruder_results WHERE run_id = ? ORDER BY id ASC",
        )
        .bind(run_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_result).collect()
    }
}

fn row_to_result(row: &sqlx::sqlite::SqliteRow) -> Result<IntruderResultSummary, StorageError> {
    let exchange_id: Option<String> = row.try_get("exchange_id")?;
    let exchange_id = match exchange_id {
        Some(text) => {
            Some(
                text.parse::<RequestId>()
                    .map_err(|error| StorageError::CorruptData {
                        context: "intruder_results",
                        detail: format!("invalid exchange id {text:?}: {error}"),
                    })?,
            )
        }
        None => None,
    };
    let status: Option<i64> = row.try_get("status_code")?;
    let payloads_text: Option<String> = row.try_get("payloads")?;
    let payloads = match payloads_text {
        Some(text) if !text.trim().is_empty() => serde_json::from_str::<Vec<String>>(&text)
            .map_err(|error| StorageError::CorruptData {
                context: "intruder_results",
                detail: format!("invalid payloads JSON: {error}"),
            })?,
        _ => vec![row.try_get("payload")?],
    };
    Ok(IntruderResultSummary {
        exchange_id,
        payloads,
        status: status.and_then(|value| u16::try_from(value).ok()),
        response_length: nonneg(row.try_get::<i64, _>("response_length")?),
        duration_ms: nonneg(row.try_get::<i64, _>("duration_ms")?),
        error: row.try_get("error")?,
    })
}

fn nonneg(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}
