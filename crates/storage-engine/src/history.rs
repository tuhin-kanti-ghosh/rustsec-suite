use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeSummary, ExchangeTiming,
    HeaderField, HistoryFilter, HttpVersion, RequestId, ScopeStatus, TrafficSource,
};
use sha2::{Digest, Sha256};
use sqlx::{Row, sqlite::SqliteRow};

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

const EMPTY_SHA256: [u8; 32] = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Captured bodies larger than this many bytes are written to files under
/// `<project>/bodies/` and referenced from `http_bodies` instead of stored inline.
pub const BODY_SPILL_THRESHOLD: usize = 1024 * 1024;

fn spill_path(root: &Path, id: RequestId, direction: &str) -> PathBuf {
    root.join("bodies").join(format!("{id}-{direction}.bin"))
}

fn remove_spill_files(paths: &[PathBuf]) {
    for path in paths {
        let _ = std::fs::remove_file(path);
    }
}

impl ProjectStore {
    pub async fn insert_exchange(&self, exchange: &CapturedExchange) -> Result<(), StorageError> {
        let mut tx = self.pool.begin().await?;
        let (status_code, response_version, response_head) = match &exchange.response {
            // CONNECT tunnels store no origin head; a cleanly finished tunnel is a 200.
            None if exchange.request.method == "CONNECT" && exchange.error.is_none() => {
                (Some(200), None, None)
            }
            None => (None, None, None),
            Some(response) => (
                response.status.map(i32::from),
                response.version.map(version_str),
                Some(response.raw_head.as_slice()),
            ),
        };
        sqlx::query(
            "INSERT INTO http_exchanges (id, started_at, source, scope_status, scheme, host, port, method, target, http_version, status_code, response_version, request_head, response_head, duration_ms, connect_ms, ttfb_ms, bytes_sent, bytes_received, error)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(exchange.id.to_string())
        .bind(format_timestamp(exchange.started_at))
        .bind(match exchange.source {
            TrafficSource::Proxy => "proxy",
            TrafficSource::Repeater => "repeater",
            TrafficSource::Intruder => "intruder",
            TrafficSource::Scanner => "scanner",
        })
        .bind(scope_status_str(exchange.scope))
        .bind(&exchange.scheme)
        .bind(&exchange.host)
        .bind(i32::from(exchange.port))
        .bind(&exchange.request.method)
        .bind(&exchange.request.target)
        .bind(version_str(exchange.request.version))
        .bind(status_code)
        .bind(response_version)
        .bind(exchange.request.raw_head.as_slice())
        .bind(response_head)
        .bind(duration_ms(exchange.timing.duration))
        .bind(exchange.timing.connect.map(duration_ms))
        .bind(exchange.timing.ttfb.map(duration_ms))
        .bind(i64::try_from(exchange.bytes_sent).unwrap_or(i64::MAX))
        .bind(i64::try_from(exchange.bytes_received).unwrap_or(i64::MAX))
        .bind(&exchange.error)
        .execute(&mut *tx)
        .await?;

        match self.insert_bodies(&mut tx, exchange).await {
            Ok(spilled_paths) => match tx.commit().await {
                Ok(()) => Ok(()),
                Err(error) => {
                    remove_spill_files(&spilled_paths);
                    Err(error.into())
                }
            },
            Err(error) => {
                let _ = tx.rollback().await;
                Err(error)
            }
        }
    }

    async fn insert_bodies(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        exchange: &CapturedExchange,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let empty = empty_body();
        let bodies: [(&str, &BodyRef); 2] = [
            ("request", &exchange.request.body),
            (
                "response",
                exchange
                    .response
                    .as_ref()
                    .map_or(&empty, |response| &response.body),
            ),
        ];
        let mut spilled_paths = Vec::new();
        let result: Result<(), StorageError> = async {
            for (direction, body) in bodies {
                if direction == "response" && exchange.response.is_none() {
                    continue;
                }
                if body.observed_len == 0 && body.captured.is_empty() {
                    continue;
                }
                let spilled = body.captured.len() > BODY_SPILL_THRESHOLD;
                if spilled {
                    let dir = self.root.join("bodies");
                    rustsec_common::ensure_private_dir(&dir)?;
                    let path = spill_path(&self.root, exchange.id, direction);
                    rustsec_common::write_private_file_atomic(&path, &body.captured)?;
                    spilled_paths.push(path);
                }
                let captured: &[u8] = if spilled { &[] } else { &body.captured };
                sqlx::query(
                    "INSERT INTO http_bodies (exchange_id, direction, captured, observed_len, truncated, sha256, spilled)
                     VALUES (?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(exchange.id.to_string())
                .bind(direction)
                .bind(captured)
                .bind(i64::try_from(body.observed_len).unwrap_or(i64::MAX))
                .bind(i64::from(body.truncated))
                .bind(body.sha256.as_slice())
                .bind(i64::from(spilled))
                .execute(&mut **tx)
                .await?;
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => Ok(spilled_paths),
            Err(error) => {
                remove_spill_files(&spilled_paths);
                Err(error)
            }
        }
    }

    pub async fn list_exchanges(
        &self,
        filter: &HistoryFilter,
        limit: u32,
        offset: u32,
    ) -> Result<Vec<ExchangeSummary>, StorageError> {
        let host = filter.host.clone();
        let method = filter.method.clone();
        let status = filter.status.map(i32::from);
        let rows = sqlx::query(
            "SELECT e.*, EXISTS(SELECT 1 FROM http_bodies b WHERE b.exchange_id = e.id AND b.truncated = 1) AS truncated_flag
             FROM http_exchanges e
             WHERE (? IS NULL OR instr(lower(e.host), lower(?)) > 0)
               AND (? IS NULL OR upper(e.method) = upper(?))
               AND (? IS NULL OR e.status_code = ?)
             ORDER BY e.started_at DESC, e.id DESC
             LIMIT ? OFFSET ?",
        )
        .bind(host.clone())
        .bind(host)
        .bind(method.clone())
        .bind(method)
        .bind(status)
        .bind(status)
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_summary).collect()
    }

    pub async fn exchange(&self, id: RequestId) -> Result<Option<CapturedExchange>, StorageError> {
        let row = sqlx::query("SELECT * FROM http_exchanges WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else { return Ok(None) };

        let (request_body, response_body) = self.load_bodies(id).await?;

        let id_text: String = row.try_get("id")?;
        let parsed_id =
            id_text
                .parse::<RequestId>()
                .map_err(|error| StorageError::CorruptData {
                    context: "http_exchanges",
                    detail: format!("invalid exchange id {id_text:?}: {error}"),
                })?;
        let started_text: String = row.try_get("started_at")?;
        let request_head: Vec<u8> = row.try_get("request_head")?;
        let http_version_text: String = row.try_get("http_version")?;
        let request = CapturedRequest {
            headers: parse_head_headers(&request_head),
            raw_head: request_head,
            method: row.try_get("method")?,
            target: row.try_get("target")?,
            version: parse_version(&http_version_text).ok_or_else(|| {
                StorageError::CorruptData {
                    context: "http_exchanges",
                    detail: format!("invalid http version {http_version_text:?}"),
                }
            })?,
            body: request_body,
        };

        let response_head: Option<Vec<u8>> = row.try_get("response_head")?;
        let status_code: Option<i64> = row.try_get("status_code")?;
        let response = response_head.map(|raw_head| CapturedResponse {
            headers: if status_code.is_some() {
                parse_head_headers(&raw_head)
            } else {
                Vec::new()
            },
            status: status_code.and_then(|value| u16::try_from(value).ok()),
            version: {
                let text: Option<String> = row.try_get("response_version").unwrap_or(None);
                text.and_then(|value| parse_version(&value))
            },
            raw_head,
            body: response_body,
        });

        Ok(Some(CapturedExchange {
            id: parsed_id,
            started_at: parse_timestamp(&started_text, "http_exchanges.started_at")?,
            source: parse_source(&row)?,
            scope: {
                let text: String = row.try_get("scope_status")?;
                parse_scope_status(&text).ok_or_else(|| StorageError::CorruptData {
                    context: "http_exchanges",
                    detail: format!("invalid scope_status {text:?}"),
                })?
            },
            scheme: row.try_get("scheme")?,
            host: row.try_get("host")?,
            port: {
                let value: i64 = row.try_get("port")?;
                u16::try_from(value).map_err(|_| StorageError::CorruptData {
                    context: "http_exchanges",
                    detail: format!("invalid port {value}"),
                })?
            },
            request,
            response,
            timing: ExchangeTiming {
                duration: ms_duration(row.try_get::<i64, _>("duration_ms")?),
                connect: row
                    .try_get::<Option<i64>, _>("connect_ms")?
                    .map(ms_duration),
                ttfb: row.try_get::<Option<i64>, _>("ttfb_ms")?.map(ms_duration),
            },
            bytes_sent: nonneg(row.try_get::<i64, _>("bytes_sent")?),
            bytes_received: nonneg(row.try_get::<i64, _>("bytes_received")?),
            error: row.try_get("error")?,
        }))
    }

    /// Updates the completion trailer of an exchange inserted at handshake
    /// time (WebSocket sessions): duration, byte counts, and final error.
    pub async fn update_exchange_completion(
        &self,
        id: RequestId,
        duration: std::time::Duration,
        bytes_sent: u64,
        bytes_received: u64,
        error: Option<&str>,
    ) -> Result<(), StorageError> {
        sqlx::query(
            "UPDATE http_exchanges SET duration_ms = ?, bytes_sent = ?, bytes_received = ?, error = ? WHERE id = ?",
        )
        .bind(duration_ms(duration))
        .bind(i64::try_from(bytes_sent).unwrap_or(i64::MAX))
        .bind(i64::try_from(bytes_received).unwrap_or(i64::MAX))
        .bind(error)
        .bind(id.to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_history(&self) -> Result<u64, StorageError> {
        let mut tx = self.pool.begin().await?;
        let keys = self.spilled_body_keys(&mut tx, None).await?;
        let result = sqlx::query("DELETE FROM http_exchanges")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.remove_spilled_bodies(&keys)?;
        Ok(result.rows_affected())
    }

    pub async fn purge_history_before(&self, cutoff: DateTime<Utc>) -> Result<u64, StorageError> {
        let cutoff_text = format_timestamp(cutoff);
        let mut tx = self.pool.begin().await?;
        let keys = self.spilled_body_keys(&mut tx, Some(&cutoff_text)).await?;
        let result = sqlx::query("DELETE FROM http_exchanges WHERE started_at < ?")
            .bind(cutoff_text)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.remove_spilled_bodies(&keys)?;
        Ok(result.rows_affected())
    }

    async fn load_bodies(&self, id: RequestId) -> Result<(BodyRef, BodyRef), StorageError> {
        let body_rows = sqlx::query(
            "SELECT direction, captured, observed_len, truncated, sha256, spilled FROM http_bodies WHERE exchange_id = ?",
        )
        .bind(id.to_string())
        .fetch_all(&self.pool)
        .await?;
        let mut request_body = empty_body();
        let mut response_body = empty_body();
        for body_row in &body_rows {
            let direction: String = body_row.try_get("direction")?;
            let (mut body, spilled) = row_to_body(body_row)?;
            match direction.as_str() {
                "request" => {
                    if spilled {
                        self.load_spilled_body(&mut body, id, "request")?;
                    }
                    request_body = body;
                }
                "response" => {
                    if spilled {
                        self.load_spilled_body(&mut body, id, "response")?;
                    }
                    response_body = body;
                }
                other => {
                    return Err(StorageError::CorruptData {
                        context: "http_bodies",
                        detail: format!("invalid direction {other:?}"),
                    });
                }
            }
        }
        Ok((request_body, response_body))
    }

    fn load_spilled_body(
        &self,
        body: &mut BodyRef,
        id: RequestId,
        direction: &str,
    ) -> Result<(), StorageError> {
        let path = spill_path(&self.root, id, direction);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StorageError::CorruptData {
                    context: "http_bodies",
                    detail: format!("spilled body file missing: {}", path.display()),
                });
            }
            Err(error) => return Err(StorageError::Io(error)),
        };
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        if digest != body.sha256 {
            return Err(StorageError::CorruptData {
                context: "http_bodies",
                detail: format!("spilled body digest mismatch for {direction}"),
            });
        }
        let len = bytes.len() as u64;
        let consistent = if body.truncated {
            len < body.observed_len
        } else {
            len == body.observed_len
        };
        if !consistent {
            return Err(StorageError::CorruptData {
                context: "http_bodies",
                detail: format!(
                    "spilled {direction} body length {len} is inconsistent with observed length {} and truncated={}",
                    body.observed_len, body.truncated
                ),
            });
        }
        body.captured = bytes;
        Ok(())
    }

    async fn spilled_body_keys(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
        cutoff: Option<&str>,
    ) -> Result<Vec<(RequestId, String)>, StorageError> {
        let rows = match cutoff {
            Some(cutoff) => {
                sqlx::query(
                    "SELECT b.exchange_id, b.direction FROM http_bodies b
                 JOIN http_exchanges e ON e.id = b.exchange_id
                 WHERE b.spilled = 1 AND e.started_at < ?",
                )
                .bind(cutoff)
                .fetch_all(&mut **tx)
                .await?
            }
            None => {
                sqlx::query("SELECT exchange_id, direction FROM http_bodies WHERE spilled = 1")
                    .fetch_all(&mut **tx)
                    .await?
            }
        };
        rows.iter().map(row_to_spill_key).collect()
    }

    fn remove_spilled_bodies(&self, keys: &[(RequestId, String)]) -> Result<(), StorageError> {
        let mut first_error = None;
        for (id, direction) in keys {
            let path = spill_path(&self.root, *id, direction);
            if let Err(error) = std::fs::remove_file(&path)
                && error.kind() != std::io::ErrorKind::NotFound
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => Err(StorageError::Io(error)),
            None => Ok(()),
        }
    }
}

fn empty_body() -> BodyRef {
    BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: EMPTY_SHA256,
    }
}

fn parse_source(row: &SqliteRow) -> Result<TrafficSource, StorageError> {
    let text: String = row.try_get("source")?;
    match text.as_str() {
        "proxy" => Ok(TrafficSource::Proxy),
        "repeater" => Ok(TrafficSource::Repeater),
        "intruder" => Ok(TrafficSource::Intruder),
        "scanner" => Ok(TrafficSource::Scanner),
        other => Err(StorageError::CorruptData {
            context: "http_exchanges",
            detail: format!("invalid source {other:?}"),
        }),
    }
}

fn row_to_body(row: &SqliteRow) -> Result<(BodyRef, bool), StorageError> {
    let sha: Vec<u8> = row.try_get("sha256")?;
    let sha256: [u8; 32] = sha.try_into().map_err(|_| StorageError::CorruptData {
        context: "http_bodies",
        detail: "sha256 must be 32 bytes".into(),
    })?;
    let spilled = row.try_get::<i64, _>("spilled")? != 0;
    Ok((
        BodyRef {
            captured: row.try_get("captured")?,
            observed_len: nonneg(row.try_get::<i64, _>("observed_len")?),
            truncated: row.try_get::<i64, _>("truncated")? != 0,
            sha256,
        },
        spilled,
    ))
}

fn row_to_spill_key(row: &SqliteRow) -> Result<(RequestId, String), StorageError> {
    let id_text: String = row.try_get("exchange_id")?;
    let id = id_text
        .parse::<RequestId>()
        .map_err(|error| StorageError::CorruptData {
            context: "http_bodies",
            detail: format!("invalid exchange_id {id_text:?}: {error}"),
        })?;
    let direction: String = row.try_get("direction")?;
    if direction != "request" && direction != "response" {
        return Err(StorageError::CorruptData {
            context: "http_bodies",
            detail: format!("invalid direction {direction:?}"),
        });
    }
    Ok((id, direction))
}

fn row_to_summary(row: &SqliteRow) -> Result<ExchangeSummary, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<RequestId>()
        .map_err(|error| StorageError::CorruptData {
            context: "http_exchanges",
            detail: format!("invalid exchange id {id_text:?}: {error}"),
        })?;
    let started_text: String = row.try_get("started_at")?;
    let scope_text: String = row.try_get("scope_status")?;
    Ok(ExchangeSummary {
        id,
        started_at: parse_timestamp(&started_text, "http_exchanges.started_at")?,
        method: row.try_get("method")?,
        scheme: row.try_get("scheme")?,
        host: row.try_get("host")?,
        port: {
            let value: i64 = row.try_get("port")?;
            u16::try_from(value).map_err(|_| StorageError::CorruptData {
                context: "http_exchanges",
                detail: format!("invalid port {value}"),
            })?
        },
        target: row.try_get("target")?,
        status: {
            let value: Option<i64> = row.try_get("status_code")?;
            value.and_then(|value| u16::try_from(value).ok())
        },
        duration: ms_duration(row.try_get::<i64, _>("duration_ms")?),
        bytes_sent: nonneg(row.try_get::<i64, _>("bytes_sent")?),
        bytes_received: nonneg(row.try_get::<i64, _>("bytes_received")?),
        scope: parse_scope_status(&scope_text).ok_or_else(|| StorageError::CorruptData {
            context: "http_exchanges",
            detail: format!("invalid scope_status {scope_text:?}"),
        })?,
        truncated: row.try_get::<i64, _>("truncated_flag")? != 0,
        error: row.try_get("error")?,
    })
}

fn parse_head_headers(raw_head: &[u8]) -> Vec<HeaderField> {
    let text = String::from_utf8_lossy(raw_head);
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some(HeaderField {
                name: name.to_owned(),
                value: value.trim().as_bytes().to_vec(),
            })
        })
        .collect()
}

fn version_str(version: HttpVersion) -> &'static str {
    match version {
        HttpVersion::Http10 => "HTTP/1.0",
        HttpVersion::Http11 => "HTTP/1.1",
    }
}

fn parse_version(text: &str) -> Option<HttpVersion> {
    match text {
        "HTTP/1.0" | "1.0" => Some(HttpVersion::Http10),
        "HTTP/1.1" | "1.1" => Some(HttpVersion::Http11),
        _ => None,
    }
}

fn scope_status_str(status: ScopeStatus) -> &'static str {
    match status {
        ScopeStatus::InScope => "in_scope",
        ScopeStatus::OutOfScope => "out_of_scope",
        ScopeStatus::Unknown => "unknown",
    }
}

fn parse_scope_status(text: &str) -> Option<ScopeStatus> {
    match text {
        "in_scope" => Some(ScopeStatus::InScope),
        "out_of_scope" => Some(ScopeStatus::OutOfScope),
        "unknown" => Some(ScopeStatus::Unknown),
        _ => None,
    }
}

fn duration_ms(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn ms_duration(value: i64) -> Duration {
    Duration::from_millis(nonneg(value))
}

fn nonneg(value: i64) -> u64 {
    u64::try_from(value.max(0)).unwrap_or(0)
}
