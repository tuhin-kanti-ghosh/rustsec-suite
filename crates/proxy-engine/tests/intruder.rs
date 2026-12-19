#[allow(dead_code)]
mod support;

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use rustsec_common::{DirectRequest, HeaderField, IntruderMode, ProjectId, TrafficSource};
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
                        Ok(Ok(0) | Err(_)) | Err(_) => break,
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

async fn spawn_recording_origin(response: &[u8]) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let response = response.to_vec();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let response = response.clone();
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut bytes = Vec::new();
                let mut buf = vec![0u8; 8192];
                loop {
                    match timeout(Duration::from_millis(200), stream.read(&mut buf)).await {
                        Ok(Ok(0) | Err(_)) | Err(_) => break,
                        Ok(Ok(read)) => bytes.extend_from_slice(&buf[..read]),
                    }
                }
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&bytes).into_owned());
                let _ = stream.write_all(&response).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, recorded)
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

fn spec(
    template: DirectRequest,
    mode: IntruderMode,
    payload_sets: Vec<Vec<String>>,
) -> IntruderSpec {
    IntruderSpec {
        template,
        mode,
        payload_sets,
        policy: policy_include("127.0.0.1").read().unwrap().clone(),
        settings: settings(),
    }
}

async fn wait_finished(handle: &IntruderHandle) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while handle.status().running {
        assert!(tokio::time::Instant::now() < deadline, "run did not finish");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn payload_list(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[tokio::test]
async fn payloads_round_trip_and_are_recorded() {
    let port = spawn_multi_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let spec = spec(
        template(port),
        IntruderMode::Sniper,
        vec![payload_list(&["a", "b", "c"])],
    );
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    assert_eq!(handle.status().total, 3);
    wait_finished(&handle).await;
    assert_eq!(handle.status().completed, 3);

    let store = ProjectStore::open(&db).await.unwrap();
    let results = store.list_intruder_results(run_id).await.unwrap();
    assert_eq!(results.len(), 3);
    let mut payloads: Vec<&str> = results.iter().map(|r| r.payloads[0].as_str()).collect();
    payloads.sort_unstable();
    assert_eq!(payloads, vec!["a", "b", "c"]);
    for result in &results {
        assert_eq!(result.payloads.len(), 1);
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
    assert!(!one.request.target.contains("{{payload}}"));
}

#[tokio::test]
async fn invalid_payload_records_error_result_and_run_completes() {
    let port = spawn_multi_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut tmpl = template(port);
    tmpl.origin_form = "{{payload}}".into();
    let spec = spec(
        tmpl,
        IntruderMode::Sniper,
        vec![payload_list(&["/ok", "no-slash"])],
    );
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let results = store.list_intruder_results(run_id).await.unwrap();
    assert_eq!(results.len(), 2);
    let ok = results.iter().find(|r| r.payloads == ["/ok"]).unwrap();
    assert!(ok.exchange_id.is_some());
    let bad = results.iter().find(|r| r.payloads == ["no-slash"]).unwrap();
    assert!(bad.exchange_id.is_none());
    assert!(bad.error.as_deref().unwrap_or_default().contains("path"));
}

#[tokio::test]
async fn battering_ram_replaces_every_marker_with_each_payload() {
    let (port, recorded) =
        spawn_recording_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut tmpl = template(port);
    tmpl.origin_form = "/item/{{payload}}/{{payload}}".into();
    tmpl.headers = vec![HeaderField {
        name: "X-Test".into(),
        value: b"v={{payload}}".to_vec(),
    }];
    let spec = spec(
        tmpl,
        IntruderMode::BatteringRam,
        vec![payload_list(&["a", "b"])],
    );
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    assert_eq!(handle.status().total, 2);
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let mut results = store.list_intruder_results(run_id).await.unwrap();
    results.sort_by(|left, right| left.payloads.cmp(&right.payloads));
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].payloads, ["a"]);
    assert_eq!(results[1].payloads, ["b"]);

    let mut wire = recorded.lock().unwrap().clone();
    wire.sort();
    assert_eq!(wire.len(), 2);
    assert!(wire[0].starts_with("GET /item/a/a HTTP/1.1\r\n"));
    assert!(wire[0].contains("X-Test: v=a\r\n"));
    assert!(wire[1].starts_with("GET /item/b/b HTTP/1.1\r\n"));
    assert!(wire[1].contains("X-Test: v=b\r\n"));
}

#[tokio::test]
async fn pitchfork_pairs_sets_in_marker_order_and_stops_at_shortest() {
    let (port, recorded) =
        spawn_recording_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut tmpl = template(port);
    tmpl.origin_form = "/p/{{payload}}/q/{{payload}}".into();
    let spec = spec(
        tmpl,
        IntruderMode::Pitchfork,
        vec![payload_list(&["a", "b", "c"]), payload_list(&["1", "2"])],
    );
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    assert_eq!(handle.status().total, 2);
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let mut results = store.list_intruder_results(run_id).await.unwrap();
    results.sort_by(|left, right| left.payloads.cmp(&right.payloads));
    let combos: Vec<Vec<String>> = results.iter().map(|r| r.payloads.clone()).collect();
    assert_eq!(
        combos,
        vec![payload_list(&["a", "1"]), payload_list(&["b", "2"])]
    );

    let mut wire = recorded.lock().unwrap().clone();
    wire.sort();
    assert_eq!(wire.len(), 2);
    assert!(wire[0].starts_with("GET /p/a/q/1 HTTP/1.1\r\n"));
    assert!(wire[1].starts_with("GET /p/b/q/2 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn cluster_bomb_sends_every_combination() {
    let (port, recorded) =
        spawn_recording_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let mut tmpl = template(port);
    tmpl.origin_form = "/p/{{payload}}/q/{{payload}}".into();
    let spec = spec(
        tmpl,
        IntruderMode::ClusterBomb,
        vec![payload_list(&["a", "b"]), payload_list(&["1", "2"])],
    );
    let (handle, run_id) = IntruderHandle::start(spec, project_id, db.clone(), &events).unwrap();
    assert_eq!(handle.status().total, 4);
    wait_finished(&handle).await;

    let store = ProjectStore::open(&db).await.unwrap();
    let results = store.list_intruder_results(run_id).await.unwrap();
    assert_eq!(results.len(), 4);
    let mut combos: Vec<Vec<String>> = results.iter().map(|r| r.payloads.clone()).collect();
    combos.sort();
    assert_eq!(
        combos,
        vec![
            payload_list(&["a", "1"]),
            payload_list(&["a", "2"]),
            payload_list(&["b", "1"]),
            payload_list(&["b", "2"]),
        ]
    );
    assert!(results.iter().all(|r| r.status == Some(200)));

    let mut wire = recorded.lock().unwrap().clone();
    wire.sort();
    assert_eq!(wire.len(), 4);
    assert!(wire[0].starts_with("GET /p/a/q/1 HTTP/1.1\r\n"));
    assert!(wire[1].starts_with("GET /p/a/q/2 HTTP/1.1\r\n"));
    assert!(wire[2].starts_with("GET /p/b/q/1 HTTP/1.1\r\n"));
    assert!(wire[3].starts_with("GET /p/b/q/2 HTTP/1.1\r\n"));
}

#[tokio::test]
async fn invalid_mode_shapes_and_limits_are_rejected_before_sending() {
    let (_dir, db, project_id) = project_db().await;
    let events = EventBus::new(256);
    let port = 9;
    let started = |spec: IntruderSpec| {
        IntruderHandle::start(spec, project_id, db.clone(), &events)
            .err()
            .map(|error| error.to_string())
    };

    let mut no_marker = template(port);
    no_marker.origin_form = "/plain".into();
    let error = started(spec(
        no_marker,
        IntruderMode::Sniper,
        vec![payload_list(&["a"])],
    ))
    .expect("no marker must fail");
    assert!(error.contains("no {{payload}} marker"), "{error}");

    let mut multi = template(port);
    multi.origin_form = "/{{payload}}/{{payload}}".into();
    let error = started(spec(
        multi.clone(),
        IntruderMode::Sniper,
        vec![payload_list(&["a"])],
    ))
    .expect("sniper with two markers must fail");
    assert!(error.contains("exactly one"), "{error}");

    let error = started(spec(
        multi.clone(),
        IntruderMode::BatteringRam,
        vec![payload_list(&["a"]), payload_list(&["b"])],
    ))
    .expect("battering ram with two sets must fail");
    assert!(error.contains("requires 1 payload set"), "{error}");

    let error = started(spec(
        multi.clone(),
        IntruderMode::Pitchfork,
        vec![payload_list(&["a"])],
    ))
    .expect("pitchfork with one set for two markers must fail");
    assert!(error.contains("requires 2 payload sets"), "{error}");

    let error = started(spec(
        multi.clone(),
        IntruderMode::Pitchfork,
        vec![payload_list(&[]), payload_list(&["b"])],
    ))
    .expect("empty set must fail");
    assert!(error.contains("payload set 1 is empty"), "{error}");

    let many = (0..71).map(|i| format!("p{i}")).collect::<Vec<_>>();
    let error = started(spec(
        multi.clone(),
        IntruderMode::ClusterBomb,
        vec![many.clone(), many],
    ))
    .expect("cluster bomb above total cap must fail");
    assert!(error.contains("maximum of 5000"), "{error}");

    let mut too_many_markers = template(port);
    too_many_markers.origin_form = "{{payload}}".repeat(17);
    let sets = vec![payload_list(&["a"]); 17];
    let error = started(spec(too_many_markers, IntruderMode::Pitchfork, sets))
        .expect("too many markers must fail");
    assert!(error.contains("maximum is 16"), "{error}");

    let too_many_payloads = (0..5001).map(|i| i.to_string()).collect();
    let error = started(spec(
        template(port),
        IntruderMode::Sniper,
        vec![too_many_payloads],
    ))
    .expect("oversized payload set must fail");
    assert!(error.contains("maximum of 5000"), "{error}");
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
    let mut s = settings();
    s.request_timeout = Duration::from_secs(30);
    let spec = IntruderSpec {
        template: template(port),
        mode: IntruderMode::Sniper,
        payload_sets: vec![(0..5).map(|i| i.to_string()).collect()],
        policy: policy_include("127.0.0.1").read().unwrap().clone(),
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
