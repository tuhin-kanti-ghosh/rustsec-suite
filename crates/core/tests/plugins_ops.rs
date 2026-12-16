mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{DirectRequest, PluginHook};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn fixture_path(name: &str) -> String {
    format!(
        "{}/../plugin-engine/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn spawn_recording_origin() -> (u16, Arc<Mutex<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(String::new()));
    let sink = Arc::clone(&received);
    std::thread::spawn(move || {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let mut buf = [0u8; 8192];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            sink.lock()
                                .unwrap()
                                .push_str(&String::from_utf8_lossy(&buf[..n]));
                        }
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
        }
    });
    (port, received)
}

fn setup(ops: &CoreOps, project_id: rustsec_common::ProjectId) {
    ops.submit(OpRequest::AddScopeRule {
        project_id,
        pattern: "127.0.0.1".into(),
        kind: rustsec_common::ScopeKind::Include,
    })
    .unwrap();
    wait_for(ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    ops.submit(OpRequest::SetAllowPrivateTargets {
        project_id,
        allow: true,
    })
    .unwrap();
    wait_for(ops, |o| {
        matches!(o, OpOutcome::PrivateTargetsChanged { allow: true, .. })
    });
}

fn send_get(ops: &CoreOps, project_id: rustsec_common::ProjectId, port: u16) {
    ops.submit(OpRequest::SendRepeater {
        project_id,
        request: DirectRequest {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port,
            method: "GET".into(),
            origin_form: "/".into(),
            headers: vec![],
            body: vec![],
        },
        auth_profile_id: None,
    })
    .unwrap();
    wait_for(ops, |o| matches!(o, OpOutcome::RepeaterSent { .. }));
}

#[test]
fn plugin_transform_applies_at_send_and_disable_removes_it() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    setup(&ops, project.id);
    let (port, received) = spawn_recording_origin();

    // Garbage import refused.
    let garbage = env.paths.data_dir().join("garbage.wasm");
    std::fs::write(&garbage, b"not wasm").unwrap();
    ops.submit(OpRequest::ImportPlugin {
        project_id: project.id,
        source_path: garbage.to_string_lossy().into_owned(),
        hook: PluginHook::TransformRequestHeaders,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { .. }
    ));

    ops.submit(OpRequest::ImportPlugin {
        project_id: project.id,
        source_path: fixture_path("header_transform.wasm"),
        hook: PluginHook::TransformRequestHeaders,
    })
    .unwrap();
    let imported = wait_for(&ops, |o| matches!(o, OpOutcome::PluginImported { .. }));
    let plugin_id = match imported {
        OpOutcome::PluginImported { info, .. } => info.id,
        other => panic!("unexpected outcome: {other:?}"),
    };

    send_get(&ops, project.id, port);
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        received.lock().unwrap().contains("X-Plugin: ran"),
        "origin should see plugin header: {}",
        received.lock().unwrap()
    );

    ops.submit(OpRequest::SetPluginEnabled {
        project_id: project.id,
        plugin_id,
        enabled: false,
    })
    .unwrap();
    wait_for(&ops, |o| {
        matches!(o, OpOutcome::PluginEnabledChanged { .. })
    });
    let before = received.lock().unwrap().matches("X-Plugin: ran").count();
    send_get(&ops, project.id, port);
    std::thread::sleep(Duration::from_millis(200));
    let after = received.lock().unwrap().matches("X-Plugin: ran").count();
    assert_eq!(after, before, "disabled plugin must not run");

    // Delete removes row and file.
    ops.submit(OpRequest::DeletePlugin {
        project_id: project.id,
        plugin_id,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::PluginDeleted { .. }));
    ops.submit(OpRequest::ListPlugins {
        project_id: project.id,
    })
    .unwrap();
    let listed = wait_for(&ops, |o| matches!(o, OpOutcome::Plugins { .. }));
    assert!(matches!(listed, OpOutcome::Plugins { rows, .. } if rows.is_empty()));
}
