use std::str::FromStr;

use rustsec_common::{
    AuthProfileId, DirectRequest, HeaderField, IntruderAttack, IntruderAttackId, IntruderMode,
    SavedRequest, SavedRequestId,
};
use sqlx::{Row, sqlite::SqliteRow};

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

impl ProjectStore {
    pub async fn insert_saved_request(&self, saved: &SavedRequest) -> Result<(), StorageError> {
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM saved_requests WHERE name = ?")
            .bind(&saved.name)
            .fetch_one(&self.pool)
            .await?;
        if exists > 0 {
            return Err(StorageError::Duplicate {
                context: "saved request",
            });
        }
        let headers_json = serde_json::to_string(&saved.request.headers).map_err(|error| {
            corrupt("saved_requests", format!("cannot encode headers: {error}"))
        })?;
        sqlx::query(
            "INSERT INTO saved_requests
             (id, name, scheme, host, port, method, origin_form, headers_json, body, auth_profile_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(saved.id.to_string())
        .bind(&saved.name)
        .bind(&saved.request.scheme)
        .bind(&saved.request.host)
        .bind(i64::from(saved.request.port))
        .bind(&saved.request.method)
        .bind(&saved.request.origin_form)
        .bind(headers_json)
        .bind(&saved.request.body)
        .bind(saved.auth_profile_id.map(|id| id.to_string()))
        .bind(format_timestamp(saved.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_saved_requests(&self) -> Result<Vec<SavedRequest>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, name, scheme, host, port, method, origin_form, headers_json, body,
                    auth_profile_id, created_at
             FROM saved_requests ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_saved_request).collect()
    }

    pub async fn delete_saved_request(&self, id: SavedRequestId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM saved_requests WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn insert_intruder_attack(
        &self,
        attack: &IntruderAttack,
    ) -> Result<(), StorageError> {
        let exists: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM intruder_attacks WHERE name = ?")
                .bind(&attack.name)
                .fetch_one(&self.pool)
                .await?;
        if exists > 0 {
            return Err(StorageError::Duplicate {
                context: "intruder attack",
            });
        }
        let headers_json = serde_json::to_string(&attack.template.headers).map_err(|error| {
            corrupt(
                "intruder_attacks",
                format!("cannot encode headers: {error}"),
            )
        })?;
        let payload_sets_json = serde_json::to_string(&attack.payload_sets).map_err(|error| {
            corrupt(
                "intruder_attacks",
                format!("cannot encode payload sets: {error}"),
            )
        })?;
        sqlx::query(
            "INSERT INTO intruder_attacks
             (id, name, scheme, host, port, method, origin_form, headers_json, body, mode,
              payload_sets_json, auth_profile_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(attack.id.to_string())
        .bind(&attack.name)
        .bind(&attack.template.scheme)
        .bind(&attack.template.host)
        .bind(i64::from(attack.template.port))
        .bind(&attack.template.method)
        .bind(&attack.template.origin_form)
        .bind(headers_json)
        .bind(&attack.template.body)
        .bind(attack.mode.as_str())
        .bind(payload_sets_json)
        .bind(attack.auth_profile_id.map(|id| id.to_string()))
        .bind(format_timestamp(attack.created_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_intruder_attacks(&self) -> Result<Vec<IntruderAttack>, StorageError> {
        let rows = sqlx::query(
            "SELECT id, name, scheme, host, port, method, origin_form, headers_json, body, mode,
                    payload_sets_json, auth_profile_id, created_at
             FROM intruder_attacks ORDER BY created_at ASC, id ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_intruder_attack).collect()
    }

    pub async fn delete_intruder_attack(&self, id: IntruderAttackId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM intruder_attacks WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn parse_auth_profile_id(
    value: Option<String>,
    context: &'static str,
) -> Result<Option<AuthProfileId>, StorageError> {
    value
        .map(|text| {
            text.parse::<AuthProfileId>().map_err(|error| {
                corrupt(
                    context,
                    format!("invalid auth_profile_id {text:?}: {error}"),
                )
            })
        })
        .transpose()
}

fn request_from_row(row: &SqliteRow, context: &'static str) -> Result<DirectRequest, StorageError> {
    let headers_json: String = row.try_get("headers_json")?;
    let headers: Vec<HeaderField> = serde_json::from_str(&headers_json)
        .map_err(|error| corrupt(context, format!("invalid headers_json: {error}")))?;
    let port_value: i64 = row.try_get("port")?;
    let port = u16::try_from(port_value)
        .ok()
        .filter(|port| *port > 0)
        .ok_or_else(|| corrupt(context, format!("invalid port {port_value}")))?;
    Ok(DirectRequest {
        scheme: row.try_get("scheme")?,
        host: row.try_get("host")?,
        port,
        method: row.try_get("method")?,
        origin_form: row.try_get("origin_form")?,
        headers,
        body: row.try_get("body")?,
    })
}

fn row_to_saved_request(row: &SqliteRow) -> Result<SavedRequest, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<SavedRequestId>()
        .map_err(|error| corrupt("saved_requests", format!("invalid id {id_text:?}: {error}")))?;
    let auth_profile_id = parse_auth_profile_id(row.try_get("auth_profile_id")?, "saved_requests")?;
    let created_text: String = row.try_get("created_at")?;
    Ok(SavedRequest {
        id,
        name: row.try_get("name")?,
        request: request_from_row(row, "saved_requests")?,
        auth_profile_id,
        created_at: parse_timestamp(&created_text, "saved_requests.created_at")?,
    })
}

fn row_to_intruder_attack(row: &SqliteRow) -> Result<IntruderAttack, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text.parse::<IntruderAttackId>().map_err(|error| {
        corrupt(
            "intruder_attacks",
            format!("invalid id {id_text:?}: {error}"),
        )
    })?;
    let mode_text: String = row.try_get("mode")?;
    let mode = IntruderMode::from_str(&mode_text).map_err(|error| {
        corrupt(
            "intruder_attacks",
            format!("invalid mode {mode_text:?}: {error}"),
        )
    })?;
    let payload_sets_json: String = row.try_get("payload_sets_json")?;
    let payload_sets: Vec<Vec<String>> =
        serde_json::from_str(&payload_sets_json).map_err(|error| {
            corrupt(
                "intruder_attacks",
                format!("invalid payload_sets_json: {error}"),
            )
        })?;
    let auth_profile_id =
        parse_auth_profile_id(row.try_get("auth_profile_id")?, "intruder_attacks")?;
    let created_text: String = row.try_get("created_at")?;
    Ok(IntruderAttack {
        id,
        name: row.try_get("name")?,
        template: request_from_row(row, "intruder_attacks")?,
        mode,
        payload_sets,
        auth_profile_id,
        created_at: parse_timestamp(&created_text, "intruder_attacks.created_at")?,
    })
}
