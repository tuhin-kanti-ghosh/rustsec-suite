mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{AuthProfileId, DirectRequest, HeaderField, ScopeKind};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn spawn_recording_origin(accepts: usize) -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&received);
    std::thread::spawn(move || {
        for _ in 0..accepts {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let sink = Arc::clone(&sink);
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                sink.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).into_owned());
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    (port, received)
}

fn setup_scope(ops: &CoreOps, project_id: rustsec_common::ProjectId) {
    ops.submit(OpRequest::AddScopeRule {
        project_id,
        pattern: "127.0.0.1".into(),
        kind: ScopeKind::Include,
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

fn headers_pairs(headers: &[(&str, &str)]) -> Vec<HeaderField> {
    headers
        .iter()
        .map(|(name, value)| HeaderField {
            name: (*name).into(),
            value: (*value).as_bytes().to_vec(),
        })
        .collect()
}

fn start_ops() -> (TestEnv, CoreOps, rustsec_common::ProjectSummary) {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    (env, ops, project)
}

#[test]
fn auth_profiles_crud_and_validation() {
    let (_env, ops, project) = start_ops();

    ops.submit(OpRequest::ListAuthProfiles {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfiles { .. })),
        OpOutcome::AuthProfiles { rows, .. } if rows.is_empty()
    ));

    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "  staging  ".into(),
        headers: headers_pairs(&[("Authorization", "Bearer t")]),
    })
    .unwrap();
    let added = wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileAdded { .. }));
    let profile = match added {
        OpOutcome::AuthProfileAdded { profile, .. } => profile,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(profile.name, "staging");
    assert_eq!(
        profile.headers,
        headers_pairs(&[("Authorization", "Bearer t")])
    );

    // Duplicate name.
    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "staging".into(),
        headers: headers_pairs(&[("Cookie", "sid=1")]),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("already exists")
    ));

    // Header values may not smuggle CRLF.
    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "bad".into(),
        headers: vec![HeaderField {
            name: "X-Test".into(),
            value: b"one\r\nInjected: two".to_vec(),
        }],
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("header line 1")
    ));

    ops.submit(OpRequest::ListAuthProfiles {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfiles { .. })),
        OpOutcome::AuthProfiles { rows, .. } if rows == vec![profile.clone()]
    ));

    ops.submit(OpRequest::DeleteAuthProfile {
        project_id: project.id,
        profile_id: profile.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileDeleted { .. })),
        OpOutcome::AuthProfileDeleted { profile_id, .. } if profile_id == profile.id
    ));

    ops.submit(OpRequest::DeleteAuthProfile {
        project_id: project.id,
        profile_id: profile.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("not found")
    ));

    // Unknown profile id on send is rejected before any traffic.
    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request: DirectRequest {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 9,
            method: "GET".into(),
            origin_form: "/".into(),
            headers: Vec::new(),
            body: Vec::new(),
        },
        auth_profile_id: Some(AuthProfileId::generate()),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("auth profile not found")
    ));
}

#[test]
fn repeater_applies_selected_auth_profile_and_overrides_same_named_headers() {
    let (_env, ops, project) = start_ops();
    setup_scope(&ops, project.id);
    let (port, received) = spawn_recording_origin(4);

    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "staging".into(),
        headers: headers_pairs(&[
            ("Authorization", "Bearer profile-token"),
            ("Cookie", "sid=profile"),
        ]),
    })
    .unwrap();
    let profile = match wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileAdded { .. })) {
        OpOutcome::AuthProfileAdded { profile, .. } => profile,
        other => panic!("unexpected outcome: {other:?}"),
    };

    let request = DirectRequest {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        method: "GET".into(),
        origin_form: "/with-profile".into(),
        headers: headers_pairs(&[
            ("X-Keep", "1"),
            ("authorization", "Bearer stale"),
            ("Cookie", "old=1"),
        ]),
        body: Vec::new(),
    };

    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request: request.clone(),
        auth_profile_id: Some(profile.id),
    })
    .unwrap();
    let sent = match wait_for(&ops, |o| matches!(o, OpOutcome::RepeaterSent { .. })) {
        OpOutcome::RepeaterSent { exchange, .. } => exchange,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(
        without_host(&sent.request.headers),
        headers_pairs(&[
            ("X-Keep", "1"),
            ("Authorization", "Bearer profile-token"),
            ("Cookie", "sid=profile"),
        ])
    );
    {
        let wire = received.lock().unwrap();
        assert_eq!(wire.len(), 1);
        assert!(wire[0].starts_with("GET /with-profile HTTP/1.1\r\n"));
        assert!(wire[0].contains("X-Keep: 1\r\n"));
        assert!(wire[0].contains("Authorization: Bearer profile-token\r\n"));
        assert!(wire[0].contains("Cookie: sid=profile\r\n"));
        assert!(!wire[0].contains("Bearer stale"));
        assert!(!wire[0].contains("old=1"));
    }

    // Sending without a selected profile leaves request headers untouched.
    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request,
        auth_profile_id: None,
    })
    .unwrap();
    let sent = match wait_for(&ops, |o| matches!(o, OpOutcome::RepeaterSent { .. })) {
        OpOutcome::RepeaterSent { exchange, .. } => exchange,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(
        without_host(&sent.request.headers),
        headers_pairs(&[
            ("X-Keep", "1"),
            ("authorization", "Bearer stale"),
            ("Cookie", "old=1"),
        ])
    );
}

fn without_host(headers: &[HeaderField]) -> Vec<HeaderField> {
    headers
        .iter()
        .filter(|header| !header.name.eq_ignore_ascii_case("host"))
        .cloned()
        .collect()
}

#[test]
fn intruder_applies_selected_auth_profile_to_every_attempt() {
    let (_env, ops, project) = start_ops();
    setup_scope(&ops, project.id);
    let (port, received) = spawn_recording_origin(8);

    ops.submit(OpRequest::AddAuthProfile {
        project_id: project.id,
        name: "intruder-auth".into(),
        headers: headers_pairs(&[
            ("Authorization", "Bearer intruder-token"),
            ("X-Test", "overridden"),
        ]),
    })
    .unwrap();
    let profile = match wait_for(&ops, |o| matches!(o, OpOutcome::AuthProfileAdded { .. })) {
        OpOutcome::AuthProfileAdded { profile, .. } => profile,
        other => panic!("unexpected outcome: {other:?}"),
    };

    let template = DirectRequest {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        method: "GET".into(),
        origin_form: "/item/{{payload}}".into(),
        headers: headers_pairs(&[("X-Test", "1")]),
        body: Vec::new(),
    };
    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template,
        mode: rustsec_common::IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into(), "b".into()]],
        auth_profile_id: Some(profile.id),
    })
    .unwrap();
    let run_id = match wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStarted { .. })) {
        OpOutcome::IntruderStarted { run_id, total, .. } => {
            assert_eq!(total, 2);
            run_id
        }
        other => panic!("unexpected outcome: {other:?}"),
    };

    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        ops.submit(OpRequest::IntruderStatus).unwrap();
        let status = wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStatus { .. }));
        let running = match &status {
            OpOutcome::IntruderStatus { status: Some(s) } => s.running,
            OpOutcome::IntruderStatus { status: None } => false,
            other => panic!("unexpected outcome: {other:?}"),
        };
        if !running {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "run did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }

    ops.submit(OpRequest::ListIntruderResults {
        project_id: project.id,
        run_id,
    })
    .unwrap();
    match wait_for(&ops, |o| matches!(o, OpOutcome::IntruderResults { .. })) {
        OpOutcome::IntruderResults { rows, .. } => {
            assert_eq!(rows.len(), 2);
            assert!(rows.iter().all(|row| row.status == Some(200)));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    let mut wire = received.lock().unwrap().clone();
    wire.sort();
    assert_eq!(wire.len(), 2);
    assert!(wire[0].starts_with("GET /item/a HTTP/1.1\r\n"));
    assert!(wire[1].starts_with("GET /item/b HTTP/1.1\r\n"));
    for request in &wire {
        assert!(request.contains("Authorization: Bearer intruder-token\r\n"));
        assert!(request.contains("X-Test: overridden\r\n"));
        assert!(!request.contains("X-Test: 1\r\n"));
    }
}
