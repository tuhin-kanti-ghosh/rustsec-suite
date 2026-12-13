mod common;

use common::{TestEnv, create_and_open, create_project, wait_for};
use rustsec_common::ProxyState;
use rustsec_core::{CoreOps, OpOutcome, OpRequest};

#[test]
fn starts_and_stops_proxy_for_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::StartProxy {
        project_id: project.id,
    })
    .unwrap();
    let started = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. }));
    assert!(matches!(started, OpOutcome::ProxyStarted { .. }));

    ops.submit(OpRequest::ProxyStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStatus { .. }));
    assert!(matches!(
        status,
        OpOutcome::ProxyStatus {
            state: ProxyState::Running { .. },
            ..
        }
    ));

    ops.submit(OpRequest::StopProxy).unwrap();
    let stopped = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStopped { .. }));
    assert!(matches!(stopped, OpOutcome::ProxyStopped { .. }));
}

#[test]
fn start_requires_the_open_project() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_project(&ops);
    ops.submit(OpRequest::StartProxy {
        project_id: project.id,
    })
    .unwrap();
    let failed = wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("not open")));
}

#[test]
fn switching_projects_stops_the_proxy() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let first = create_and_open(&ops);
    let second = create_project(&ops);
    ops.submit(OpRequest::StartProxy {
        project_id: first.id,
    })
    .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. }));

    ops.submit(OpRequest::OpenProject { id: second.id })
        .unwrap();
    wait_for(&ops, |o| matches!(o, OpOutcome::Opened { .. }));
    ops.submit(OpRequest::ProxyStatus).unwrap();
    let status = wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStatus { .. }));
    assert!(matches!(
        status,
        OpOutcome::ProxyStatus {
            state: ProxyState::Stopped,
            ..
        }
    ));
}

#[test]
fn dropping_ops_stops_the_proxy() {
    let env = TestEnv::new();
    let ops = CoreOps::start(
        env.paths.clone(),
        env.config_with_free_port(),
        env.events.clone(),
    )
    .unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::StartProxy {
        project_id: project.id,
    })
    .unwrap();
    let addr = match wait_for(&ops, |o| matches!(o, OpOutcome::ProxyStarted { .. })) {
        OpOutcome::ProxyStarted { addr, .. } => addr,
        other => panic!("unexpected outcome: {other:?}"),
    };
    drop(ops);
    assert!(std::net::TcpListener::bind(addr).is_ok());
}
