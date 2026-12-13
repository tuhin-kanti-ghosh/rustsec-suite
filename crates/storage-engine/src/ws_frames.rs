use std::str::FromStr;

use chrono::Utc;
use rustsec_common::{NewWsFrame, RequestId, WsDirection, WsFrameSummary};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

impl ProjectStore {
    pub async fn insert_ws_frame(&self, frame: &NewWsFrame) -> Result<(), StorageError> {
        sqlx::query(
            "INSERT INTO ws_frames (exchange_id, direction, opcode, payload_len, masked, fin, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(frame.exchange_id.to_string())
        .bind(frame.direction.as_str())
        .bind(i64::from(frame.opcode))
        .bind(i64::try_from(frame.payload_len).unwrap_or(i64::MAX))
        .bind(i64::from(frame.masked))
        .bind(i64::from(frame.fin))
        .bind(format_timestamp(Utc::now()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_ws_frames(
        &self,
        exchange_id: RequestId,
    ) -> Result<Vec<WsFrameSummary>, StorageError> {
        let rows = sqlx::query(
            "SELECT direction, opcode, payload_len, masked, fin, created_at FROM ws_frames
             WHERE exchange_id = ? ORDER BY id ASC",
        )
        .bind(exchange_id.to_string())
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_frame).collect()
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn row_to_frame(row: &sqlx::sqlite::SqliteRow) -> Result<WsFrameSummary, StorageError> {
    let direction_text: String = row.try_get("direction")?;
    let direction = WsDirection::from_str(&direction_text).map_err(|e| {
        corrupt(
            "ws_frames",
            format!("invalid direction {direction_text:?}: {e}"),
        )
    })?;
    let created_text: String = row.try_get("created_at")?;
    Ok(WsFrameSummary {
        direction,
        opcode: u8::try_from(row.try_get::<i64, _>("opcode")?).unwrap_or(0),
        payload_len: u64::try_from(row.try_get::<i64, _>("payload_len")?.max(0)).unwrap_or(0),
        masked: row.try_get::<i64, _>("masked")? != 0,
        fin: row.try_get::<i64, _>("fin")? != 0,
        created_at: parse_timestamp(&created_text, "ws_frames.created_at")?,
    })
}
