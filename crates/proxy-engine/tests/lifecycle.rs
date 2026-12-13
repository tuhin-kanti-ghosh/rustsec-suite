#[allow(dead_code)]
mod support;

use std::net::TcpListener;

use rustsec_common::ProjectId;
use rustsec_event_system::EventBus;
use rustsec_proxy::{ProxyError, ProxyHandle};
use rustsec_storage::{ProjectMetadata, ProjectStore};
use support::{policy_include, private_tempdir, settings};

struct Env {
    project_id: ProjectId,
    db: std::path::PathBuf,
    events: EventBus,
    _dir: tempfile::TempDir,
}

fn test_env() -> Env {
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
    let project_id = meta.id;
    // Create synchronously via a throwaway runtime (the store is file-backed).
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        ProjectStore::create(&db, &meta)
            .await
            .unwrap()
            .close()
            .await;
    });
    Env {
        project_id,
        db,
        events: EventBus::new(64),
        _dir: dir,
    }
}

#[test]
fn starts_on_ephemeral_port_and_stops() {
    let env = test_env();
    let handle = ProxyHandle::start(
        settings("127.0.0.1:0"),
        env.project_id,
        env.db.clone(),
        policy_include("127.0.0.1"),
        std::sync::Arc::new(std::sync::RwLock::new(None)),
        &env.events,
    )
    .unwrap();
    let addr = handle.addr();
    assert_ne!(addr.port(), 0);
    let stats = handle.counters().snapshot();
    assert_eq!(stats.active_connections, 0);
    handle.stop();
    assert!(TcpListener::bind(addr).is_ok());
}

#[test]
fn drop_stops_the_listener() {
    let env = test_env();
    let addr = {
        let handle = ProxyHandle::start(
            settings("127.0.0.1:0"),
            env.project_id,
            env.db.clone(),
            policy_include("127.0.0.1"),
            std::sync::Arc::new(std::sync::RwLock::new(None)),
            &env.events,
        )
        .unwrap();
        handle.addr()
    };
    assert!(TcpListener::bind(addr).is_ok());
}

#[test]
fn occupied_port_reports_bind_failure() {
    let env = test_env();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = occupied.local_addr().unwrap();
    let error = ProxyHandle::start(
        settings(&addr.to_string()),
        env.project_id,
        env.db.clone(),
        policy_include("127.0.0.1"),
        std::sync::Arc::new(std::sync::RwLock::new(None)),
        &env.events,
    )
    .unwrap_err();
    assert!(matches!(error, ProxyError::Bind { .. }));
}
