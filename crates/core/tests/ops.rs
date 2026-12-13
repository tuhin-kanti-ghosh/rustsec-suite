mod common;

use std::time::{Duration, Instant};

use common::TestEnv;
use rustsec_configuration::{AppConfig, AppPaths};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};
use rustsec_event_system::EventBus;

fn wait_for(ops: &CoreOps, predicate: impl Fn(&OpOutcome) -> bool) -> OpOutcome {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        for outcome in ops.drain() {
            if predicate(&outcome) {
                return outcome;
            }
            seen.push(format!("{outcome:?}"));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for outcome; saw: {seen:?}");
}

#[test]
fn worker_initializes_creates_and_lists() {
    let env = TestEnv::new();
    let mut events = env.events.subscribe();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();

    let ready = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Ready { .. }));
    assert!(matches!(ready, OpOutcome::Ready { projects } if projects.is_empty()));

    ops.submit(OpRequest::CreateProject {
        name: "Demo".into(),
        description: "worker test".into(),
    })
    .unwrap();
    let created = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Created { .. }));
    assert!(matches!(created, OpOutcome::Created { project } if project.name == "Demo"));

    ops.submit(OpRequest::ListProjects).unwrap();
    let listed = wait_for(
        &ops,
        |outcome| matches!(outcome, OpOutcome::Projects { projects } if projects.len() == 1),
    );
    assert!(matches!(listed, OpOutcome::Projects { projects } if projects[0].name == "Demo"));

    let event = events.try_recv().expect("project event missing");
    assert!(matches!(
        event,
        rustsec_event_system::AppEvent::ProjectCreated { .. }
    ));
}

#[test]
fn worker_handles_open_rename_config_and_close() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Ready { .. }));
    ops.submit(OpRequest::CreateProject {
        name: "Demo".into(),
        description: String::new(),
    })
    .unwrap();
    let created = match wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Created { .. })) {
        OpOutcome::Created { project } => project,
        other => panic!("unexpected outcome: {other:?}"),
    };

    ops.submit(OpRequest::OpenProject { id: created.id })
        .unwrap();
    let opened = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Opened { .. }));
    assert!(matches!(opened, OpOutcome::Opened { project } if project.last_opened_at.is_some()));

    ops.submit(OpRequest::RenameProject {
        id: created.id,
        name: "Renamed".into(),
    })
    .unwrap();
    let renamed = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Renamed { .. }));
    assert!(matches!(renamed, OpOutcome::Renamed { project } if project.name == "Renamed"));

    let mut config = AppConfig::default();
    config.ui.theme = rustsec_configuration::Theme::Light;
    ops.submit(OpRequest::SaveConfig {
        config: config.clone(),
    })
    .unwrap();
    let saved = wait_for(&ops, |outcome| {
        matches!(outcome, OpOutcome::ConfigSaved { .. })
    });
    assert!(matches!(saved, OpOutcome::ConfigSaved { config: saved } if saved == config));

    ops.submit(OpRequest::CloseProject { id: created.id })
        .unwrap();
    wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Closed { .. }));
}

#[test]
fn invalid_create_reports_failure_not_panic() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Ready { .. }));
    ops.submit(OpRequest::CreateProject {
        name: "  ".into(),
        description: String::new(),
    })
    .unwrap();
    let failed = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Failed { .. }));
    assert!(matches!(failed, OpOutcome::Failed { message } if message.contains("empty")));
}

#[test]
fn fatal_init_is_reported() {
    let dir = tempfile::tempdir().unwrap();
    let data_file = dir.path().join("data-is-a-file");
    std::fs::write(&data_file, b"x").unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("config"), &data_file);
    let ops = CoreOps::start(paths, AppConfig::default(), EventBus::new(8)).unwrap();
    let fatal = wait_for(&ops, |outcome| matches!(outcome, OpOutcome::Fatal { .. }));
    assert!(matches!(fatal, OpOutcome::Fatal { message } if !message.is_empty()));
}
