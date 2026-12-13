#[allow(dead_code)]
mod support;

use std::{path::PathBuf, time::Duration};

use rustsec_common::{DirectRequest, HeaderField, ProjectId, TrafficSource};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_proxy::{DirectSettings, IntruderHandle, IntruderSpec};
use rustsec_storage::{ProjectMetadata, ProjectStore};
use support::{policy_include, private_tempdir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

fn settings() -> DirectSettings {
    DirectSettings {
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        capture_limit: 1024 * 1024,
        tls_client_config: None,
    }
}

async fn project_db() -> (tempfile::TempDir, PathBuf, ProjectId) {
    let dir = private_tempdir();
    let db = dir.path().join("project.db");
    let now = chrono::Utc::now();
    let meta = ProjectMetadata {
        id: ProjectId::generate(),
        name: "test".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    };
    let id = meta.id;
    ProjectStore::create(&db, &meta)
        .await
        .unwrap()
        .close()
        .await;
    (dir, db, id)
}

async fn spawn_multi_origin(response: &[u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let response = response.to_vec();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let response = response.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    match timeout(Duration::from_millis(200), stream.read(&mut buf)).await {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                        Ok(Ok(_)) => {}
                    }
                }
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

fn template(port: u16) -> DirectRequest {
    DirectRequest {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        method: "GET".into(),
        origin_form: "/item/{{payload}}".into(),
        headers: vec![HeaderField {
            name: "X-Test".into(),
            value: b"1".to_vec(),
        }],
        body: Vec::new(),
    }
}

async fn wait_finished(handle: &IntruderHandle) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while handle.status().running {
        assert!(tokio::time::Instant::now() < deadline, "run did not finish");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn payloads_round_trip_and_are_recorded() {
    let port = spawn_multi_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let policy = policy_include("127.0.0.1");
    let spec = IntruderSpec {
        template: template(port),
        payloads: vec!["a".into(), "b".into(), "c".into()],
        policy: policy.read().unwrap().clone(),
        settings: settings(),
    };
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    assert_eq!(handle.status().total, 3);
    wait_finished(&handle).await;
    assert_eq!(handle.status().completed, 3);

    let store = ProjectStore::open(&db).await.unwrap();
    let results = store.list_intruder_results(run_id).await.unwrap();
    assert_eq!(results.len(), 3);
    let mut payloads: Vec<&str> = results.iter().map(|r| r.payload.as_str()).collect();
    payloads.sort();
    assert_eq!(payloads, vec!["a", "b", "c"]);
    for result in &results {
        assert_eq!(result.status, Some(200));
        assert_eq!(result.response_length, 5);
        assert!(result.exchange_id.is_some());
    }
    let exchanges = store
        .list_exchanges(&rustsec_common::HistoryFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!(exchanges.len(), 3);
    assert!(exchanges.iter().all(|e| e.method == "GET"));
    let one = store
        .exchange(results[0].exchange_id.unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(one.source, TrafficSource::Intruder);
    assert!(one.request.target.contains("{{payload}}") == false);
}

#[tokio::test]
async fn invalid_payload_records_error_result_and_run_completes() {
    let port = spawn_multi_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let policy = policy_include("127.0.0.1");
    let mut tmpl = template(port);
    tmpl.origin_form = "{{payload}}".into();
    let spec = IntruderSpec {
        template: tmpl,
        payloads: vec!["/ok".into(), "no-slash".into()],
        policy: policy.read().unwrap().clone(),
        settings: settings(),
    };
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let results = store.list_intruder_results(run_id).await.unwrap();
    assert_eq!(results.len(), 2);
    let ok = results.iter().find(|r| r.payload == "/ok").unwrap();
    assert!(ok.exchange_id.is_some());
    let bad = results.iter().find(|r| r.payload == "no-slash").unwrap();
    assert!(bad.exchange_id.is_none());
    assert!(bad.error.as_deref().unwrap_or_default().contains("path"));
}

#[tokio::test]
async fn cancel_finishes_the_run() {
    // Silent origin: accepts and never responds.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            });
        }
    });
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut sub = events.subscription();
    let policy = policy_include("127.0.0.1");
    let mut s = settings();
    s.request_timeout = Duration::from_secs(30);
    let spec = IntruderSpec {
        template: template(port),
        payloads: (0..5).map(|i| i.to_string()).collect(),
        policy: policy.read().unwrap().clone(),
        settings: s,
    };
    let (handle, _run_id) = IntruderHandle::start(spec, project_id, db, &events).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(handle.status().running);
    handle.cancel();
    wait_finished(&handle).await;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_finished = false;
    while tokio::time::Instant::now() < deadline {
        match sub.try_recv() {
            Ok(AppEvent::IntruderFinished { .. }) => {
                saw_finished = true;
                break;
            }
            Ok(_) => {}
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    assert!(saw_finished);
}
