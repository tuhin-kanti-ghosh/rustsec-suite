mod common;

use std::path::Component;

use chrono::Utc;
use common::TestEnv;
use rustsec_common::{NameError, NewProject, ProjectId, ProjectSummary, create_private_dir};
use rustsec_configuration::{LogLevel, Theme, load};
use rustsec_core::{CoreError, PROJECT_DB_FILE};
use rustsec_event_system::AppEvent;
use rustsec_storage::{GlobalStore, ProjectMetadata, ProjectStore};
use tokio::sync::broadcast::error::TryRecvError;

fn drain_events(receiver: &mut tokio::sync::broadcast::Receiver<AppEvent>) -> Vec<AppEvent> {
    let mut events = Vec::new();
    loop {
        match receiver.try_recv() {
            Ok(event) => events.push(event),
            Err(TryRecvError::Lagged(count)) => panic!("test lagged {count} events"),
            Err(TryRecvError::Empty | TryRecvError::Closed) => break,
        }
    }
    events
}

#[tokio::test]
async fn full_lifecycle_persists_and_emits() {
    let env = TestEnv::new();
    let core = env.core().await;
    let mut events = env.events.subscribe();

    let created = core
        .create_project(NewProject {
            name: " Demo ".into(),
            description: "a project".into(),
        })
        .await
        .unwrap();
    assert_eq!(created.name, "Demo");
    assert!(created.path.starts_with(env.paths.projects_dir()));
    assert_eq!(created.path.file_name().unwrap(), PROJECT_DB_FILE);
    assert!(created.path.exists());

    let opened = core.open_project(created.id).await.unwrap();
    assert!(opened.last_opened_at.is_some());
    assert_eq!(opened.name, "Demo");

    let renamed = core.rename_project(created.id, "Renamed").await.unwrap();
    assert_eq!(renamed.name, "Renamed");

    let projects = core.list_projects().await.unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].name, "Renamed");

    core.close_project(created.id).await;
    let seen = drain_events(&mut events);
    assert!(matches!(seen[0], AppEvent::ProjectCreated { .. }));
    assert!(matches!(seen[1], AppEvent::ProjectOpened { .. }));
    assert!(matches!(seen[2], AppEvent::ProjectRenamed { .. }));
    assert!(matches!(seen[3], AppEvent::ProjectClosed { .. }));
}

#[tokio::test]
async fn path_traversal_names_stay_in_projects_root() {
    let env = TestEnv::new();
    let core = env.core().await;

    for name in ["..", "../../etc", "a/b\\c"] {
        let project = core
            .create_project(NewProject {
                name: name.into(),
                description: String::new(),
            })
            .await
            .unwrap();
        let relative = project
            .path
            .strip_prefix(env.paths.projects_dir())
            .expect("project escapes the projects root");
        assert!(
            relative
                .components()
                .all(|part| !matches!(part, Component::ParentDir | Component::RootDir)),
            "path {relative:?} contains an escape component"
        );
    }
}

#[tokio::test]
async fn empty_name_is_rejected_before_touching_disk() {
    let env = TestEnv::new();
    let core = env.core().await;
    let error = core
        .create_project(NewProject {
            name: "   ".into(),
            description: String::new(),
        })
        .await
        .unwrap_err();
    assert!(matches!(error, CoreError::InvalidName(NameError::Empty)));
    assert!(!env.paths.projects_dir().exists());
}

#[tokio::test]
async fn missing_project_is_not_found() {
    let env = TestEnv::new();
    let core = env.core().await;
    let error = core.open_project(ProjectId::generate()).await.unwrap_err();
    assert!(matches!(error, CoreError::ProjectNotFound(_)));
}

#[tokio::test]
async fn registry_and_database_id_mismatch_is_an_error() {
    let env = TestEnv::new();
    let core = env.core().await;
    let project = core
        .create_project(NewProject {
            name: "alpha".into(),
            description: String::new(),
        })
        .await
        .unwrap();

    let other_id = ProjectId::generate();
    let directory = env
        .paths
        .projects_dir()
        .join(format!("other-{}", other_id.short()));
    create_private_dir(&directory).unwrap();
    let now = Utc::now();
    let other_metadata = ProjectMetadata {
        id: other_id,
        name: "other".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    };
    let store = ProjectStore::create(&directory.join(PROJECT_DB_FILE), &other_metadata)
        .await
        .unwrap();
    store.close().await;

    let mut ghost: ProjectSummary = project.clone();
    ghost.path = directory.join(PROJECT_DB_FILE);
    let registry = GlobalStore::open(&env.paths.global_db()).await.unwrap();
    registry.upsert(&ghost).await.unwrap();
    registry.close().await;

    let error = core.open_project(project.id).await.unwrap_err();
    assert!(matches!(
        error,
        CoreError::ProjectMismatch { expected, actual }
            if expected == project.id && actual == other_id
    ));
}

#[tokio::test]
async fn saves_and_reloads_configuration_with_event() {
    let env = TestEnv::new();
    let core = env.core().await;
    let mut events = env.events.subscribe();
    let mut config = core.config();
    config.ui.theme = Theme::Light;
    config.logging.level = LogLevel::Debug;

    core.save_config(config.clone()).unwrap();
    assert_eq!(core.config(), config);
    assert_eq!(load(&env.paths.config_file()).unwrap(), config);
    let seen = drain_events(&mut events);
    assert!(matches!(seen[0], AppEvent::ConfigurationSaved));
}

#[cfg(unix)]
#[tokio::test]
async fn project_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let env = TestEnv::new();
    let core = env.core().await;
    let project = core
        .create_project(NewProject {
            name: "private".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    let directory = project.path.parent().unwrap();
    assert_eq!(
        std::fs::metadata(directory).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(&project.path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}

fn exchange_fixture_dated(started_at: chrono::DateTime<Utc>) -> rustsec_common::CapturedExchange {
    use rustsec_common::{
        BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HttpVersion,
        RequestId, ScopeStatus, TrafficSource,
    };
    let empty = || BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [0; 32],
    };
    CapturedExchange {
        id: RequestId::generate(),
        started_at,
        source: TrafficSource::Proxy,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        request: CapturedRequest {
            raw_head: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "GET".into(),
            target: "/".into(),
            version: HttpVersion::Http11,
            headers: Vec::new(),
            body: empty(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: Vec::new(),
            body: empty(),
        }),
        timing: ExchangeTiming {
            duration: std::time::Duration::from_millis(1),
            connect: None,
            ttfb: None,
        },
        bytes_sent: 0,
        bytes_received: 0,
        error: None,
    }
}

#[tokio::test]
async fn opening_a_project_purges_expired_history() {
    use rustsec_common::HistoryFilter;

    let env = TestEnv::new();
    let core = env.core().await;
    let project = core
        .create_project(NewProject {
            name: "retention".into(),
            description: String::new(),
        })
        .await
        .unwrap();
    let store = ProjectStore::open(&project.path).await.unwrap();
    store
        .insert_exchange(&exchange_fixture_dated(
            Utc::now() - chrono::Duration::days(31),
        ))
        .await
        .unwrap();
    store
        .insert_exchange(&exchange_fixture_dated(Utc::now()))
        .await
        .unwrap();
    store.close().await;
    core.open_project(project.id).await.unwrap();
    let store = ProjectStore::open(&project.path).await.unwrap();
    let rows = store
        .list_exchanges(&HistoryFilter::default(), 10, 0)
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    store.close().await;
}
