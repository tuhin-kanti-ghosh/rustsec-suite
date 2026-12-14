use std::{path::PathBuf, time::Duration};

use chrono::{DateTime, Utc};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HeaderField,
    HistoryFilter, HttpVersion, ProjectId, RequestId, ScopeStatus, TrafficSource,
};
use rustsec_storage::{ProjectMetadata, ProjectStore};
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
    let now = Utc::now();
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

fn body(captured: &[u8], sha: u8) -> BodyRef {
    BodyRef {
        captured: captured.to_vec(),
        observed_len: captured.len() as u64,
        truncated: false,
        sha256: [sha; 32],
    }
}

fn exchange_fixture(method: &str, host: &str, target: &str, status: u16) -> CapturedExchange {
    exchange_fixture_at(method, host, target, status, Utc::now())
}

fn exchange_fixture_at(
    method: &str,
    host: &str,
    target: &str,
    status: u16,
    started_at: DateTime<Utc>,
) -> CapturedExchange {
    CapturedExchange {
        id: RequestId::generate(),
        started_at,
        source: TrafficSource::Proxy,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: host.into(),
        port: 80,
        request: CapturedRequest {
            raw_head: format!("{method} http://{host}{target} HTTP/1.1\r\nHost: {host}\r\n\r\n")
                .into_bytes(),
            method: method.into(),
            target: target.into(),
            version: HttpVersion::Http11,
            headers: vec![HeaderField {
                name: "Host".into(),
                value: host.as_bytes().to_vec(),
            }],
            body: body(b"ping", 1),
        },
        response: Some(CapturedResponse {
            raw_head: format!("HTTP/1.1 {status} OK\r\nContent-Length: 5\r\n\r\n").into_bytes(),
            status: Some(status),
            version: Some(HttpVersion::Http11),
            headers: vec![HeaderField {
                name: "Content-Length".into(),
                value: b"5".to_vec(),
            }],
            body: body(b"hello", 2),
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

async fn count_body_rows(path: &std::path::Path) -> i64 {
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    let row = sqlx::query("SELECT COUNT(*) AS n FROM http_bodies")
        .fetch_one(&pool)
        .await
        .unwrap();
    let count: i64 = row.try_get("n").unwrap();
    pool.close().await;
    count
}

#[tokio::test]
async fn exchanges_roundtrip_with_bodies_and_filters() {
    let (_dir, _path, store) = open_store().await;
    let first = exchange_fixture_at(
        "GET",
        "example.com",
        "/a",
        200,
        Utc::now() - Duration::from_secs(2),
    );
    let second = exchange_fixture("POST", "api.example.com", "/b", 201);
    store.insert_exchange(&first).await.unwrap();
    store.insert_exchange(&second).await.unwrap();

    let all = store
        .list_exchanges(&HistoryFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].id, second.id);

    let filter = HistoryFilter {
        host: Some("api.".into()),
        method: Some("POST".into()),
        status: Some(201),
    };
    let filtered = store.list_exchanges(&filter, 10, 0).await.unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].id, second.id);

    let loaded = store.exchange(first.id).await.unwrap().unwrap();
    assert_eq!(loaded.request.body.captured, first.request.body.captured);
    assert_eq!(loaded.host, "example.com");
    assert_eq!(
        loaded.response.as_ref().unwrap().body.sha256,
        first.response.as_ref().unwrap().body.sha256
    );
    assert_eq!(loaded.timing.connect, first.timing.connect);
}

#[tokio::test]
async fn clearing_history_cascades_bodies() {
    let (_dir, path, store) = open_store().await;
    store
        .insert_exchange(&exchange_fixture("GET", "example.com", "/", 200))
        .await
        .unwrap();
    assert_eq!(store.clear_history().await.unwrap(), 1);
    assert!(
        store
            .list_exchanges(&HistoryFilter::default(), 10, 0)
            .await
            .unwrap()
            .is_empty(),
        "cleared history should return no exchanges"
    );
    assert_eq!(count_body_rows(&path).await, 0);
}

#[tokio::test]
async fn generated_and_unknown_exchanges_roundtrip_without_origin_head() {
    let (_dir, _path, store) = open_store().await;
    let mut blocked = exchange_fixture("GET", "blocked.test", "/", 403);
    blocked.response = None;
    blocked.scope = ScopeStatus::Unknown;
    store.insert_exchange(&blocked).await.unwrap();
    let loaded = store.exchange(blocked.id).await.unwrap().unwrap();
    assert!(loaded.response.is_none());
    assert_eq!(loaded.scope, ScopeStatus::Unknown);

    let mut malformed = exchange_fixture("GET", "broken.test", "/", 200);
    malformed.response.as_mut().unwrap().status = None;
    malformed.response.as_mut().unwrap().version = None;
    malformed.response.as_mut().unwrap().body = BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [9; 32],
    };
    store.insert_exchange(&malformed).await.unwrap();
    let loaded = store.exchange(malformed.id).await.unwrap().unwrap();
    let partial = loaded.response.expect("partial head preserved");
    assert_eq!(partial.status, None);
    assert_eq!(partial.version, None);
    assert!(partial.raw_head.starts_with(b"HTTP/1.1 200 OK"));
}

#[tokio::test]
async fn purge_removes_only_expired_rows() {
    let (_dir, _path, store) = open_store().await;
    store
        .insert_exchange(&exchange_fixture_at(
            "GET",
            "old.test",
            "/",
            200,
            Utc::now() - chrono::Duration::days(31),
        ))
        .await
        .unwrap();
    store
        .insert_exchange(&exchange_fixture("GET", "new.test", "/", 200))
        .await
        .unwrap();
    assert_eq!(
        store
            .purge_history_before(Utc::now() - chrono::Duration::days(30))
            .await
            .unwrap(),
        1
    );
    let rows = store
        .list_exchanges(&HistoryFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].host, "new.test");
}

#[tokio::test]
async fn repeater_source_roundtrips() {
    let (_dir, _path, store) = open_store().await;
    let mut exchange = exchange_fixture("GET", "example.com", "/", 200);
    exchange.source = TrafficSource::Repeater;
    store.insert_exchange(&exchange).await.unwrap();
    let loaded = store.exchange(exchange.id).await.unwrap().unwrap();
    assert_eq!(loaded.source, TrafficSource::Repeater);
}
