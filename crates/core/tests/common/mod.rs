use rustsec_configuration::{AppConfig, AppPaths};
use rustsec_core::SuiteCore;
use rustsec_event_system::EventBus;
use tempfile::TempDir;

pub struct TestEnv {
    _dir: TempDir,
    pub paths: AppPaths,
    pub config: AppConfig,
    pub events: EventBus,
}

impl TestEnv {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_dirs(dir.path().join("config"), dir.path().join("data"));
        Self {
            _dir: dir,
            paths,
            config: AppConfig::default(),
            events: EventBus::new(64),
        }
    }

    #[allow(dead_code)]
    pub async fn core(&self) -> SuiteCore {
        SuiteCore::initialize(self.paths.clone(), self.config.clone(), self.events.clone())
            .await
            .unwrap()
    }
}

#[allow(dead_code)]
impl TestEnv {
    pub fn config_with_free_port(&self) -> AppConfig {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut config = self.config.clone();
        config.proxy.listen_port = port;
        config
    }
}

#[allow(dead_code)]
pub fn wait_for(
    ops: &rustsec_core::CoreOps,
    predicate: impl Fn(&rustsec_core::OpOutcome) -> bool,
) -> rustsec_core::OpOutcome {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        for outcome in ops.drain() {
            if predicate(&outcome) {
                return outcome;
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for outcome"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[allow(dead_code)]
pub fn create_project(ops: &rustsec_core::CoreOps) -> rustsec_common::ProjectSummary {
    ops.submit(rustsec_core::OpRequest::CreateProject {
        name: "demo".into(),
        description: String::new(),
    })
    .unwrap();
    match wait_for(ops, |o| {
        matches!(o, rustsec_core::OpOutcome::Created { .. })
    }) {
        rustsec_core::OpOutcome::Created { project } => project,
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[allow(dead_code)]
pub fn create_and_open(ops: &rustsec_core::CoreOps) -> rustsec_common::ProjectSummary {
    let project = create_project(ops);
    ops.submit(rustsec_core::OpRequest::OpenProject { id: project.id })
        .unwrap();
    match wait_for(ops, |o| matches!(o, rustsec_core::OpOutcome::Opened { .. })) {
        rustsec_core::OpOutcome::Opened { project } => project,
        other => panic!("unexpected outcome: {other:?}"),
    }
}
