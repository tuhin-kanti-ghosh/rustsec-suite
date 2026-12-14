#[allow(dead_code)]
mod support;

use std::{path::PathBuf, time::Duration};

use rustsec_common::{DirectRequest, ProjectId, ScanRunId};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_proxy::{DirectSettings, ScannerHandle, ScannerSpec};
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

fn canned_response(request: &[u8], reflect: bool) -> Vec<u8> {
    let text = String::from_utf8_lossy(request);
    let mut headers = String::from("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n");
    let mut body = b"ok".to_vec();
    if reflect {
        if let Some(start) = text.find("rsecprobe=") {
            let rest = &text[start + "rsecprobe=".len()..];
            let token: String = rest
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            body = format!("you said {token}").into_bytes();
        }
        if text.contains("Origin: https://probe.invalid") {
            headers.push_str("Access-Control-Allow-Origin: https://probe.invalid\r\n");
        }
        if text.starts_with("TRACE")
            && let Some(line) = text.lines().find(|l| l.starts_with("X-Rsec-Probe:"))
        {
            body = line.as_bytes().to_vec();
            headers.push_str("X-Rsec-Probe: ");
            headers.push_str(line.trim_start_matches("X-Rsec-Probe:").trim());
            headers.push_str("\r\n");
        }
    }
    format!("{headers}Content-Length: {}\r\n\r\n", body.len())
        .into_bytes()
        .into_iter()
        .chain(body)
        .collect()
}

async fn spawn_origin(reflect: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match timeout(Duration::from_millis(200), stream.read(&mut chunk)).await {
                        Ok(Ok(0) | Err(_)) | Err(_) => break,
                        Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let response = canned_response(&buf, reflect);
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
        origin_form: "/a?x=1".into(),
        headers: vec![],
        body: Vec::new(),
    }
}

async fn wait_finished(handle: &ScannerHandle) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while handle.status().running {
        assert!(
            tokio::time::Instant::now() < deadline,
            "scan did not finish"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn reflecting_origin_yields_all_active_findings() {
    let port = spawn_origin(true).await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut sub = events.subscription();
    let policy = policy_include("127.0.0.1");
    let run_id = ScanRunId::generate();
    let spec = ScannerSpec {
        templates: vec![template(port)],
        token: "tok12345".into(),
        policy: policy.read().unwrap().clone(),
        settings: settings(),
    };
    let handle = ScannerHandle::start(spec, project_id, db.clone(), run_id, &events).unwrap();
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let findings = store.list_findings(None, None).await.unwrap();
    let ids: Vec<&str> = findings.iter().map(|f| f.check_id.as_str()).collect();
    assert!(ids.contains(&"reflected-probe"), "{ids:?}");
    assert!(ids.contains(&"cors-reflection"), "{ids:?}");
    assert!(ids.contains(&"trace-enabled"), "{ids:?}");
    assert!(findings.iter().all(|f| f.exchange_id.is_some()));

    // Finished event observed.
    let mut saw_finished = false;
    while let Ok(event) = sub.try_recv() {
        if matches!(event, AppEvent::ScanFinished { .. }) {
            saw_finished = true;
        }
    }
    assert!(saw_finished);
}

#[tokio::test]
async fn non_reflecting_origin_yields_no_active_findings() {
    let port = spawn_origin(false).await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let policy = policy_include("127.0.0.1");
    let spec = ScannerSpec {
        templates: vec![template(port)],
        token: "tok12345".into(),
        policy: policy.read().unwrap().clone(),
        settings: settings(),
    };
    let handle =
        ScannerHandle::start(spec, project_id, db.clone(), ScanRunId::generate(), &events).unwrap();
    wait_finished(&handle).await;
    let store = ProjectStore::open(&db).await.unwrap();
    assert!(
        store.list_findings(None, None).await.unwrap().is_empty(),
        "cancelled scan should not store findings"
    );
}

#[tokio::test]
async fn cancel_finishes_scan() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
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
    let policy = policy_include("127.0.0.1");
    let mut s = settings();
    s.request_timeout = Duration::from_secs(30);
    let spec = ScannerSpec {
        templates: vec![template(port), template(port)],
        token: "tok12345".into(),
        policy: policy.read().unwrap().clone(),
        settings: s,
    };
    let handle =
        ScannerHandle::start(spec, project_id, db, ScanRunId::generate(), &events).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(handle.status().running);
    handle.cancel();
    wait_finished(&handle).await;
}
