use rustsec_common::{FindingId, Note, NoteId, NoteParent, RequestId};
use sqlx::Row;

use crate::{
    StorageError,
    project::ProjectStore,
    time::{format_timestamp, parse_timestamp},
};

fn parent_ids(parent: NoteParent) -> (Option<RequestId>, Option<FindingId>) {
    match parent {
        NoteParent::Exchange(id) => (Some(id), None),
        NoteParent::Finding(id) => (None, Some(id)),
    }
}

impl ProjectStore {
    pub async fn insert_note(&self, note: &Note) -> Result<(), StorageError> {
        let (exchange_id, finding_id) = parent_ids(note.parent);
        sqlx::query(
            "INSERT INTO notes (id, exchange_id, finding_id, body, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(note.id.to_string())
        .bind(exchange_id.map(|id| id.to_string()))
        .bind(finding_id.map(|id| id.to_string()))
        .bind(&note.body)
        .bind(format_timestamp(note.created_at))
        .bind(format_timestamp(note.updated_at))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_notes(&self, parent: NoteParent) -> Result<Vec<Note>, StorageError> {
        let (exchange_id, finding_id) = parent_ids(parent);
        let rows = sqlx::query(
            "SELECT id, exchange_id, finding_id, body, created_at, updated_at FROM notes
             WHERE exchange_id IS ? AND finding_id IS ?
             ORDER BY created_at DESC, id DESC",
        )
        .bind(exchange_id.map(|id| id.to_string()))
        .bind(finding_id.map(|id| id.to_string()))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_note).collect()
    }

    pub async fn delete_note(&self, id: NoteId) -> Result<bool, StorageError> {
        let result = sqlx::query("DELETE FROM notes WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }
}

fn corrupt(context: &'static str, detail: String) -> StorageError {
    StorageError::CorruptData { context, detail }
}

fn row_to_note(row: &sqlx::sqlite::SqliteRow) -> Result<Note, StorageError> {
    let id_text: String = row.try_get("id")?;
    let id = id_text
        .parse::<NoteId>()
        .map_err(|e| corrupt("notes", format!("invalid note id {id_text:?}: {e}")))?;
    let exchange_id: Option<String> = row.try_get("exchange_id")?;
    let finding_id: Option<String> = row.try_get("finding_id")?;
    let parent = match (exchange_id, finding_id) {
        (Some(text), None) => NoteParent::Exchange(
            text.parse::<RequestId>()
                .map_err(|e| corrupt("notes", format!("invalid exchange id {text:?}: {e}")))?,
        ),
        (None, Some(text)) => NoteParent::Finding(
            text.parse::<FindingId>()
                .map_err(|e| corrupt("notes", format!("invalid finding id {text:?}: {e}")))?,
        ),
        _ => {
            return Err(corrupt("notes", "note must have exactly one parent".into()));
        }
    };
    let created_text: String = row.try_get("created_at")?;
    let updated_text: String = row.try_get("updated_at")?;
    Ok(Note {
        id,
        parent,
        body: row.try_get("body")?,
        created_at: parse_timestamp(&created_text, "notes.created_at")?,
        updated_at: parse_timestamp(&updated_text, "notes.updated_at")?,
    })
}
