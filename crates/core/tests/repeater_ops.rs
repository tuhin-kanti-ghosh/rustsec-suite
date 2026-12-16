mod common;

use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

use common::{TestEnv, create_and_open, create_project, wait_for};
use rustsec_common::{DirectRequest, HeaderField, HistoryFilter, ScopeKind, TrafficSource};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

fn spawn_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
            let mut buf = [0u8; 8192];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
            );
        }
    });
    port
}

fn direct_request(port: u16) -> DirectRequest {
    DirectRequest {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        method: "GET".into(),
        origin_form: "/hello".into(),
        headers: vec![HeaderField {
            name: "X-Test".into(),
            value: b"1".to_vec(),
        }],
        body: Vec::new(),
    }
}

#[test]
fn repeater_send_records_exchange_and_validates() {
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

    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request: direct_request(port),
        auth_profile_id: None,
    })
    .unwrap();
    let sent = wait_for(&ops, |o| matches!(o, OpOutcome::RepeaterSent { .. }));
    match sent {
        OpOutcome::RepeaterSent { exchange, .. } => {
            assert_eq!(exchange.source, TrafficSource::Repeater);
            assert_eq!(exchange.response.as_ref().unwrap().status, Some(200));
            assert_eq!(exchange.response.as_ref().unwrap().body.captured, b"hello");
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    ops.submit(OpRequest::ListExchanges {
        project_id: project.id,
        offset: 0,
        filter: HistoryFilter::default(),
    })
    .unwrap();
    let page = wait_for(&ops, |o| matches!(o, OpOutcome::Exchanges { .. }));
    assert!(matches!(page, OpOutcome::Exchanges { rows, .. } if rows.len() == 1));

    // Validation failure: no new row.
    let mut bad = direct_request(port);
    bad.origin_form = "no-leading-slash".into();
    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request: bad,
        auth_profile_id: None,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { .. }
    ));
    ops.submit(OpRequest::ListExchanges {
        project_id: project.id,
        offset: 0,
        filter: HistoryFilter::default(),
    })
    .unwrap();
    let page = wait_for(&ops, |o| matches!(o, OpOutcome::Exchanges { .. }));
    assert!(matches!(page, OpOutcome::Exchanges { rows, .. } if rows.len() == 1));
}

#[test]
fn repeater_send_requires_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_project(&ops);
    ops.submit(OpRequest::SendRepeater {
        project_id: project.id,
        request: direct_request(9),
        auth_profile_id: None,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("not open")));
}
