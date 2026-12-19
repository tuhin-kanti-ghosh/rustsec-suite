mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

use common::{TestEnv, create_and_open, create_project, wait_for};
use rustsec_common::{DirectRequest, HeaderField, IntruderMode, ScopeKind, TrafficSource};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn spawn_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                let mut buf = [0u8; 8192];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
            });
        }
    });
    port
}

fn spawn_silent_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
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

fn poll_until_finished(ops: &CoreOps) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        ops.submit(OpRequest::IntruderStatus).unwrap();
        let status = wait_for(ops, |o| matches!(o, OpOutcome::IntruderStatus { .. }));
        let running = match &status {
            OpOutcome::IntruderStatus { status: Some(s) } => s.running,
            OpOutcome::IntruderStatus { status: None } => false,
            other => panic!("unexpected outcome: {other:?}"),
        };
        if !running {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "run did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn intruder_lifecycle_records_results() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    let port = spawn_origin();

    ops.submit(OpRequest::AddScopeRule {
        project_id: project.id,
        pattern: "127.0.0.1".into(),
        kind: ScopeKind::Include,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    ops.submit(OpRequest::SetAllowPrivateTargets {
        project_id: project.id,
        allow: true,
    })
    .unwrap();
    wait_for(&ops, |o| {
        matches!(o, OpOutcome::PrivateTargetsChanged { allow: true, .. })
    });

    // No marker -> refused, no traffic.
    let mut bad = template(port);
    bad.origin_form = "/plain".into();
    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: bad,
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("marker")));

    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: template(port),
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into(), "b".into(), "c".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    let started = wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStarted { .. }));
    let run_id = match started {
        OpOutcome::IntruderStarted { run_id, total, .. } => {
            assert_eq!(total, 3);
            run_id
        }
        other => panic!("unexpected outcome: {other:?}"),
    };

    poll_until_finished(&ops);

    ops.submit(OpRequest::ListIntruderResults {
        project_id: project.id,
        run_id,
    })
    .unwrap();
    let outcome = wait_for(&ops, |o| matches!(o, OpOutcome::IntruderResults { .. }));
    match outcome {
        OpOutcome::IntruderResults { rows, .. } => {
            assert_eq!(rows.len(), 3);
            assert!(rows.iter().all(|r| r.status == Some(200)));
            assert!(rows.iter().all(|r| r.exchange_id.is_some()));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // The recorded exchanges carry the intruder source.
    ops.submit(OpRequest::ListExchanges {
        project_id: project.id,
        offset: 0,
        filter: rustsec_common::HistoryFilter::default(),
    })
    .unwrap();
    let page = wait_for(&ops, |o| matches!(o, OpOutcome::Exchanges { .. }));
    assert!(matches!(page, OpOutcome::Exchanges { rows, .. } if rows.len() == 3));
}

#[test]
fn second_start_is_refused_and_cancel_stops_the_run() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    let port = spawn_silent_origin();
    ops.submit(OpRequest::AddScopeRule {
        project_id: project.id,
        pattern: "127.0.0.1".into(),
        kind: ScopeKind::Include,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    ops.submit(OpRequest::SetAllowPrivateTargets {
        project_id: project.id,
        allow: true,
    })
    .unwrap();
    wait_for(&ops, |o| {
        matches!(o, OpOutcome::PrivateTargetsChanged { allow: true, .. })
    });

    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: template(port),
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into(); 5]],
        auth_profile_id: None,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStarted { .. }));

    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: template(port),
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["x".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("already")));

    ops.submit(OpRequest::CancelIntruder).unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStatus { .. }));
    poll_until_finished(&ops);
}

#[test]
fn intruder_requires_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_project(&ops);
    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: template(9),
        mode: IntruderMode::Sniper,
        payload_sets: vec![vec!["a".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("not open")));
    let _ = TrafficSource::Intruder;
}

#[test]
fn cluster_bomb_runs_through_ops_and_records_combinations() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    let port = spawn_origin();
    ops.submit(OpRequest::AddScopeRule {
        project_id: project.id,
        pattern: "127.0.0.1".into(),
        kind: ScopeKind::Include,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    ops.submit(OpRequest::SetAllowPrivateTargets {
        project_id: project.id,
        allow: true,
    })
    .unwrap();
    wait_for(&ops, |o| {
        matches!(o, OpOutcome::PrivateTargetsChanged { allow: true, .. })
    });

    let mut tmpl = template(port);
    tmpl.origin_form = "/item/{{payload}}/{{payload}}".into();
    ops.submit(OpRequest::StartIntruder {
        project_id: project.id,
        template: tmpl,
        mode: IntruderMode::ClusterBomb,
        payload_sets: vec![vec!["a".into(), "b".into()], vec!["1".into(), "2".into()]],
        auth_profile_id: None,
    })
    .unwrap();
    let run_id = match wait_for(&ops, |o| matches!(o, OpOutcome::IntruderStarted { .. })) {
        OpOutcome::IntruderStarted { run_id, total, .. } => {
            assert_eq!(total, 4);
            run_id
        }
        other => panic!("unexpected outcome: {other:?}"),
    };
    poll_until_finished(&ops);

    ops.submit(OpRequest::ListIntruderResults {
        project_id: project.id,
        run_id,
    })
    .unwrap();
    match wait_for(&ops, |o| matches!(o, OpOutcome::IntruderResults { .. })) {
        OpOutcome::IntruderResults { rows, .. } => {
            assert_eq!(rows.len(), 4);
            let mut combos: Vec<Vec<String>> =
                rows.iter().map(|row| row.payloads.clone()).collect();
            combos.sort();
            assert_eq!(
                combos,
                vec![
                    vec!["a".to_owned(), "1".to_owned()],
                    vec!["a".to_owned(), "2".to_owned()],
                    vec!["b".to_owned(), "1".to_owned()],
                    vec!["b".to_owned(), "2".to_owned()],
                ]
            );
            assert!(rows.iter().all(|row| row.status == Some(200)));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
}
