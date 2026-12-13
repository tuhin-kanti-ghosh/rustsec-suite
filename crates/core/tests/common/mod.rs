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
