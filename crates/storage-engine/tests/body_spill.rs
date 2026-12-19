use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HeaderField,
    HttpVersion, ProjectId, RequestId, ScopeStatus, TrafficSource,
};
use rustsec_storage::{BODY_SPILL_THRESHOLD, ProjectMetadata, ProjectStore, StorageError};
use sha2::{Digest, Sha256};
use sqlx::Row;

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

async fn open_store() -> (tempfile::TempDir, PathBuf, ProjectStore) {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    let now = now_ms();
    let meta = ProjectMetadata {
        id: ProjectId::generate(),
        name: "demo".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    };
    let store = ProjectStore::create(&path, &meta).await.unwrap();
    (dir, path, store)
}

fn now_ms() -> DateTime<Utc> {
    DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap()
}

fn body_of(captured: Vec<u8>) -> BodyRef {
    let sha256: [u8; 32] = Sha256::digest(&captured).into();
    BodyRef {
        observed_len: captured.len() as u64,
        captured,
        truncated: false,
        sha256,
    }
}

fn large_body(prefix: &[u8]) -> Vec<u8> {
    let mut bytes = prefix.to_vec();
    bytes.resize(BODY_SPILL_THRESHOLD + 64, b'q');
    bytes
}

fn exchange_at(
    started_at: DateTime<Utc>,
    request_body: BodyRef,
    response_body: Option<BodyRef>,
) -> CapturedExchange {
    CapturedExchange {
        id: RequestId::generate(),
        started_at,
        source: TrafficSource::Proxy,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        request: CapturedRequest {
            raw_head: b"POST /upload HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "POST".into(),
            target: "/upload".into(),
            version: HttpVersion::Http11,
            headers: vec![HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            }],
            body: request_body,
        },
        response: response_body.map(|body| CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: Vec::new(),
            body,
        }),
        timing: ExchangeTiming {
            duration: Duration::from_millis(12),
            connect: Some(Duration::from_millis(3)),
            ttfb: Some(Duration::from_millis(9)),
        },
        bytes_sent: 100,
        bytes_received: 200,
        error: None,
    }
}

fn spill_path(dir: &Path, id: RequestId, direction: &str) -> PathBuf {
    dir.join("bodies").join(format!("{id}-{direction}.bin"))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

async fn body_rows(db_path: &Path, id: RequestId) -> Vec<(String, Vec<u8>, i64)> {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(db_path)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    let rows = sqlx::query(
        "SELECT direction, captured, spilled FROM http_bodies WHERE exchange_id = ? ORDER BY direction",
    )
    .bind(id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    let out = rows
        .iter()
        .map(|row| {
            (
                row.try_get("direction").unwrap(),
                row.try_get("captured").unwrap(),
                row.try_get("spilled").unwrap(),
            )
        })
        .collect();
    pool.close().await;
    out
}

#[tokio::test]
async fn large_bodies_spill_to_project_files_and_roundtrip() {
    let (dir, db_path, store) = open_store().await;
    let request_bytes = large_body(b"SPILL-REQUEST-MARKER-");
    let response_body = body_of(b"small response".to_vec());
    let exchange = exchange_at(
        now_ms(),
        body_of(request_bytes.clone()),
        Some(response_body),
    );
    store.insert_exchange(&exchange).await.unwrap();

    let request_file = spill_path(dir.path(), exchange.id, "request");
    let response_file = spill_path(dir.path(), exchange.id, "response");
    assert!(
        request_file.is_file(),
        "large request body should spill to {}",
        request_file.display()
    );
    assert!(
        !response_file.exists(),
        "small response body should stay inline"
    );
    assert_eq!(std::fs::read(&request_file).unwrap(), request_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&request_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(dir.path().join("bodies"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    let mut database_blob = std::fs::read(&db_path).unwrap();
    let mut wal_path = db_path.as_os_str().to_owned();
    wal_path.push("-wal");
    if let Ok(wal) = std::fs::read(PathBuf::from(wal_path)) {
        database_blob.extend_from_slice(&wal);
    }
    assert!(
        !contains(&database_blob, b"SPILL-REQUEST-MARKER-"),
        "spilled body bytes must not be stored in SQLite"
    );

    let rows = body_rows(&db_path, exchange.id).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].0, "request");
    assert_eq!(rows[0].1, Vec::<u8>::new());
    assert_eq!(rows[0].2, 1);
    assert_eq!(rows[1].0, "response");
    assert_eq!(rows[1].1, b"small response");
    assert_eq!(rows[1].2, 0);

    assert_eq!(
        store.exchange(exchange.id).await.unwrap().unwrap(),
        exchange
    );

    store.close().await;
    let reopened = ProjectStore::open(&db_path).await.unwrap();
    assert_eq!(
        reopened.exchange(exchange.id).await.unwrap().unwrap(),
        exchange
    );
}

#[tokio::test]
async fn bodies_at_the_threshold_stay_inline() {
    let (dir, db_path, store) = open_store().await;
    let bytes = vec![b'a'; BODY_SPILL_THRESHOLD];
    let exchange = exchange_at(
        now_ms(),
        body_of(bytes.clone()),
        Some(body_of(b"ok".to_vec())),
    );
    store.insert_exchange(&exchange).await.unwrap();

    assert!(
        !spill_path(dir.path(), exchange.id, "request").exists(),
        "body at the threshold should remain inline"
    );
    let rows = body_rows(&db_path, exchange.id).await;
    assert_eq!(rows[0].0, "request");
    assert_eq!(rows[0].1.len(), BODY_SPILL_THRESHOLD);
    assert_eq!(rows[0].2, 0);
    assert_eq!(
        store.exchange(exchange.id).await.unwrap().unwrap(),
        exchange
    );
}

#[tokio::test]
async fn truncated_large_captured_body_spills_and_preserves_metadata() {
    let (dir, _db_path, store) = open_store().await;
    let mut captured = vec![b't'; BODY_SPILL_THRESHOLD + 7];
    captured[0] = b'T';
    let sha256: [u8; 32] = Sha256::digest(&captured).into();
    let request_body = BodyRef {
        observed_len: captured.len() as u64 + 4096,
        captured: captured.clone(),
        truncated: true,
        sha256,
    };
    let exchange = exchange_at(now_ms(), request_body, None);
    store.insert_exchange(&exchange).await.unwrap();

    let request_file = spill_path(dir.path(), exchange.id, "request");
    assert!(request_file.is_file());
    assert_eq!(std::fs::read(&request_file).unwrap(), captured);
    assert_eq!(
        store.exchange(exchange.id).await.unwrap().unwrap(),
        exchange
    );
}

#[tokio::test]
async fn clear_and_purge_remove_spill_files() {
    let (dir, _db_path, store) = open_store().await;
    let now = now_ms();
    let old = exchange_at(
        now - chrono::Duration::days(10),
        body_of(large_body(b"OLD-REQUEST-")),
        Some(body_of(large_body(b"OLD-RESPONSE-"))),
    );
    let new = exchange_at(
        now,
        body_of(large_body(b"NEW-REQUEST-")),
        Some(body_of(b"small".to_vec())),
    );
    store.insert_exchange(&old).await.unwrap();
    store.insert_exchange(&new).await.unwrap();
    let old_request = spill_path(dir.path(), old.id, "request");
    let old_response = spill_path(dir.path(), old.id, "response");
    let new_request = spill_path(dir.path(), new.id, "request");
    assert!(old_request.is_file());
    assert!(old_response.is_file());
    assert!(new_request.is_file());

    let removed = store
        .purge_history_before(now - chrono::Duration::days(5))
        .await
        .unwrap();
    assert_eq!(removed, 1);
    assert!(!old_request.exists());
    assert!(!old_response.exists());
    assert!(new_request.is_file());
    assert!(store.exchange(old.id).await.unwrap().is_none());
    assert_eq!(store.exchange(new.id).await.unwrap().unwrap(), new);

    assert_eq!(store.clear_history().await.unwrap(), 1);
    assert!(!new_request.exists());
    assert!(store.exchange(new.id).await.unwrap().is_none());
}

#[tokio::test]
async fn missing_or_tampered_spill_file_is_reported() {
    let (dir, _db_path, store) = open_store().await;
    let first = exchange_at(
        now_ms(),
        body_of(large_body(b"FIRST-MARKER-")),
        Some(body_of(b"ok".to_vec())),
    );
    store.insert_exchange(&first).await.unwrap();
    std::fs::remove_file(spill_path(dir.path(), first.id, "request")).unwrap();
    match store.exchange(first.id).await {
        Err(StorageError::CorruptData { context, detail }) => {
            assert_eq!(context, "http_bodies");
            assert!(detail.contains("missing"), "{detail}");
        }
        other => panic!("expected corrupt data error, got {other:?}"),
    }

    let second = exchange_at(
        now_ms(),
        body_of(large_body(b"SECOND-MARKER-")),
        Some(body_of(b"ok".to_vec())),
    );
    store.insert_exchange(&second).await.unwrap();
    let path = spill_path(dir.path(), second.id, "request");
    let mut tampered = std::fs::read(&path).unwrap();
    let last = tampered.len() - 1;
    tampered[last] = b'z';
    std::fs::write(&path, tampered).unwrap();
    match store.exchange(second.id).await {
        Err(StorageError::CorruptData { context, detail }) => {
            assert_eq!(context, "http_bodies");
            assert!(detail.contains("digest"), "{detail}");
        }
        other => panic!("expected corrupt data error, got {other:?}"),
    }
}

#[tokio::test]
async fn failed_insert_cleans_up_newly_written_spill_files() {
    let (dir, _db_path, store) = open_store().await;
    let exchange = exchange_at(
        now_ms(),
        body_of(large_body(b"REQ-MARKER-")),
        Some(body_of(large_body(b"RESP-MARKER-"))),
    );
    let bodies_dir = dir.path().join("bodies");
    rustsec_common::ensure_private_dir(&bodies_dir).unwrap();
    let response_path = spill_path(dir.path(), exchange.id, "response");
    std::fs::create_dir(&response_path).unwrap();
    let mut tmp_path = response_path.as_os_str().to_owned();
    tmp_path.push(".tmp");

    assert!(store.insert_exchange(&exchange).await.is_err());
    assert!(
        !spill_path(dir.path(), exchange.id, "request").exists(),
        "request spill written before the failure should be removed"
    );
    assert!(!PathBuf::from(tmp_path).exists());
    assert!(store.exchange(exchange.id).await.unwrap().is_none());
}

#[tokio::test]
async fn failed_duplicate_insert_keeps_existing_spill_file() {
    let (dir, _db_path, store) = open_store().await;
    let bytes = large_body(b"ORIGINAL-MARKER-");
    let exchange = exchange_at(
        now_ms(),
        body_of(bytes.clone()),
        Some(body_of(b"ok".to_vec())),
    );
    store.insert_exchange(&exchange).await.unwrap();
    let path = spill_path(dir.path(), exchange.id, "request");

    let mut duplicate = exchange.clone();
    duplicate.request.body = body_of(large_body(b"REPLACEMENT-MARKER-"));
    assert!(store.insert_exchange(&duplicate).await.is_err());
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        store.exchange(exchange.id).await.unwrap().unwrap(),
        exchange
    );
}
