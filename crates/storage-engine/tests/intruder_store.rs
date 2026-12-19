use std::{path::PathBuf, time::Duration};

use chrono::Utc;
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HeaderField,
    HttpVersion, IntruderMode, IntruderResultSummary, IntruderRun, IntruderRunId, ProjectId,
    RequestId, ScopeStatus, TrafficSource,
};
use rustsec_storage::{ProjectMetadata, ProjectStore};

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

fn empty_body() -> BodyRef {
    BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [0; 32],
    }
}

fn exchange_fixture() -> CapturedExchange {
    CapturedExchange {
        id: RequestId::generate(),
        started_at: Utc::now(),
        source: TrafficSource::Intruder,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        request: CapturedRequest {
            raw_head: b"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "GET".into(),
            target: "/a".into(),
            version: HttpVersion::Http11,
            headers: vec![HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            }],
            body: empty_body(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: Vec::new(),
            body: empty_body(),
        }),
        timing: ExchangeTiming {
            duration: Duration::from_millis(5),
            connect: None,
            ttfb: None,
        },
        bytes_sent: 10,
        bytes_received: 20,
        error: None,
    }
}

fn run_fixture() -> IntruderRun {
    IntruderRun {
        id: IntruderRunId::generate(),
        started_at: Utc::now(),
        total: 2,
        mode: IntruderMode::Sniper,
        template_scheme: "http".into(),
        template_host: "example.com".into(),
        template_port: 80,
    }
}

#[tokio::test]
async fn runs_and_results_roundtrip_in_order() {
    let (_dir, _path, store) = open_store().await;
    let run = run_fixture();
    store.insert_intruder_run(&run).await.unwrap();

    let exchange = exchange_fixture();
    store.insert_exchange(&exchange).await.unwrap();

    let first = IntruderResultSummary {
        exchange_id: Some(exchange.id),
        payloads: vec!["one".into()],
        status: Some(200),
        response_length: 42,
        duration_ms: 7,
        error: None,
    };
    let second = IntruderResultSummary {
        exchange_id: None,
        payloads: vec!["two".into()],
        status: None,
        response_length: 0,
        duration_ms: 0,
        error: Some("invalid request: bad path".into()),
    };
    store.insert_intruder_result(run.id, &first).await.unwrap();
    store.insert_intruder_result(run.id, &second).await.unwrap();

    let rows = store.list_intruder_results(run.id).await.unwrap();
    assert_eq!(rows, vec![first, second]);

    // Source round-trips through the exchange row too.
    let loaded = store.exchange(exchange.id).await.unwrap().unwrap();
    assert_eq!(loaded.source, TrafficSource::Intruder);

    store
        .finish_intruder_run(run.id, "complete", 2)
        .await
        .unwrap();
}

#[tokio::test]
async fn clearing_history_cascades_linked_results_only() {
    let (_dir, _path, store) = open_store().await;
    let run = run_fixture();
    store.insert_intruder_run(&run).await.unwrap();
    let exchange = exchange_fixture();
    store.insert_exchange(&exchange).await.unwrap();
    store
        .insert_intruder_result(
            run.id,
            &IntruderResultSummary {
                exchange_id: Some(exchange.id),
                payloads: vec!["linked".into()],
                status: Some(200),
                response_length: 1,
                duration_ms: 1,
                error: None,
            },
        )
        .await
        .unwrap();
    store
        .insert_intruder_result(
            run.id,
            &IntruderResultSummary {
                exchange_id: None,
                payloads: vec!["unlinked".into()],
                status: None,
                response_length: 0,
                duration_ms: 0,
                error: Some("validation failed".into()),
            },
        )
        .await
        .unwrap();

    assert_eq!(store.clear_history().await.unwrap(), 1);
    let rows = store.list_intruder_results(run.id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payloads, ["unlinked"]);
}

#[tokio::test]
async fn multi_payload_results_and_mode_roundtrip() {
    let (_dir, path, store) = open_store().await;
    let mut run = run_fixture();
    run.mode = IntruderMode::ClusterBomb;
    run.total = 3;
    store.insert_intruder_run(&run).await.unwrap();

    let first = IntruderResultSummary {
        exchange_id: None,
        payloads: vec!["alpha".into(), "one".into()],
        status: Some(200),
        response_length: 12,
        duration_ms: 4,
        error: None,
    };
    store.insert_intruder_result(run.id, &first).await.unwrap();

    let rows = store.list_intruder_results(run.id).await.unwrap();
    assert_eq!(rows, vec![first]);

    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    let mode: String = {
        use sqlx::Row;
        sqlx::query("SELECT mode FROM intruder_runs WHERE id = ?")
            .bind(run.id.to_string())
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get("mode")
            .unwrap()
    };
    assert_eq!(mode, "cluster_bomb");
    store.close().await;
    pool.close().await;
}

#[tokio::test]
async fn legacy_rows_without_payloads_json_read_as_one_payload() {
    let (_dir, path, store) = open_store().await;
    let run = run_fixture();
    store.insert_intruder_run(&run).await.unwrap();
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    sqlx::query(
        "INSERT INTO intruder_results (run_id, payload, status_code) VALUES (?, 'legacy', 200)",
    )
    .bind(run.id.to_string())
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let rows = store.list_intruder_results(run.id).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].payloads, ["legacy"]);
    assert_eq!(rows[0].status, Some(200));
}
