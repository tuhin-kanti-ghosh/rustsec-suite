use std::str::FromStr;

use chrono::Utc;
use rustsec_common::{Finding, FindingId, FindingStatus, RequestId, ScanRun, ScanRunId, Severity};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

const MAX_EVIDENCE_CHARS: usize = 512;

impl ProjectStore {
    pub async fn insert_scan_run(&self, run: &ScanRun) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO scan_runs (id, started_at, mode, status, targets_checked, findings_created)
             VALUES (?, ?, ?, 'running', 0, 0)",
        )
        .bind(run.id.to_string())
        .bind(format_timestamp(run.started_at))
        .bind(run.mode.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn finish_scan_run(
        &self,
        id: ScanRunId,
        status: &str,
        targets_checked: u32,
        findings_created: u32,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE scan_runs SET status = ?, targets_checked = ?, findings_created = ?, finished_at = ?, error = ? WHERE id = ?",
        )
        .bind(status)
        .bind(i64::from(targets_checked))
        .bind(i64::from(findings_created))
        .bind(format_timestamp(Utc::now()))
        .bind(error)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Inserts a finding unless an open/acknowledged finding already exists
    /// for the same check and target. Returns whether a row was inserted.
    pub async fn insert_finding(&self, finding: &Finding) -> Result<bool, StorageError> {
        let existing: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM findings
             WHERE check_id = ? AND scheme = ? AND host = ? AND port = ? AND path = ?
               AND status IN ('open', 'acknowledged')",
        )
        .bind(&finding.check_id)
        .bind(&finding.scheme)
        .bind(&finding.host)
        .bind(i64::from(finding.port))
        .bind(&finding.path)
        .fetch_one(&self.pool)
        .await?;
        if existing > 0 {
            return Ok(false);
        }
        let evidence: String = finding.evidence.chars().take(MAX_EVIDENCE_CHARS).collect();
        sqlx::query(
            "INSERT INTO findings (id, check_id, title, severity, status, scheme, host, port, path, exchange_id, evidence, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(finding.id.to_string())
        .bind(&finding.check_id)
        .bind(&finding.title)
        .bind(finding.severity.as_str())
        .bind(finding.status.as_str())
        .bind(&finding.scheme)
        .bind(&finding.host)
        .bind(i64::from(finding.port))
        .bind(&finding.path)
        .bind(finding.exchange_id.map(|id| id.to_string()))
        .bind(&evidence)
        .bind(format_timestamp(finding.created_at))
        .execute(&self.pool)
        .await?;
        Ok(true)
    }

    pub async fn list_findings(
        &self,
        severity: Option<Severity>,
        status: Option<FindingStatus>,
    ) -> Result<Vec<Finding>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, check_id, title, severity, status, scheme, host, port, path, exchange_id, evidence, created_at FROM findings
             WHERE (? IS NULL OR severity = ?) AND (? IS NULL OR status = ?)
             ORDER BY created_at DESC, id DESC LIMIT 500",
        )
        .bind(severity.map(Severity::as_str))
        .bind(severity.map(Severity::as_str))
        .bind(status.map(FindingStatus::as_str))
        .bind(status.map(FindingStatus::as_str))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_finding).collect()
    }

    pub async fn set_finding_status(
        &self,
        id: FindingId,
        status: FindingStatus,
    ) -> Result<Option<Finding>, StorageError> {
        sqlx::query("UPDATE findings SET status = ? WHERE id = ?")
            .bind(status.as_str())
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        let row = sqlx::query("SELECT id, check_id, title, severity, status, scheme, host, port, path, exchange_id, evidence, created_at FROM findings WHERE id = ?")
        .bind(id.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(row_to_finding).transpose()
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn row_to_finding(row: &sqlx::sqlite::SqliteRow) -> Result<Finding, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<FindingId>()
        .map_err(|e| corrupt("findings", format!("invalid finding id {id_text:?}: {e}")))?;
    let severity_text: String = row.try_get("severity")?;
    let severity = Severity::from_str(&severity_text).map_err(|e| {
        corrupt(
            "findings",
            format!("invalid severity {severity_text:?}: {e}"),
        )
    })?;
    let status_text: String = row.try_get("status")?;
    let status = FindingStatus::from_str(&status_text)
        .map_err(|e| corrupt("findings", format!("invalid status {status_text:?}: {e}")))?;
    let exchange_id: Option<String> = row.try_get("exchange_id")?;
    let exchange_id = match exchange_id {
        Some(text) => Some(
            text.parse::<RequestId>()
                .map_err(|e| corrupt("findings", format!("invalid exchange id {text:?}: {e}")))?,
        ),
        None => None,
    };
    let created_text: String = row.try_get("created_at")?;
    let port_value: i64 = row.try_get("port")?;
    Ok(Finding {
        id,
        check_id: row.try_get("check_id")?,
        title: row.try_get("title")?,
        severity,
        status,
        scheme: row.try_get("scheme")?,
        host: row.try_get("host")?,
        port: u16::try_from(port_value)
            .map_err(|_| corrupt("findings", format!("invalid port {port_value}")))?,
        path: row.try_get("path")?,
        exchange_id,
        evidence: row.try_get("evidence")?,
        created_at: parse_timestamp(&created_text, "findings.created_at")?,
    })
}
