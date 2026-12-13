use std::{
    fs,
    sync::{PoisonError, RwLock},
};

use chrono::Utc;
use rustsec_common::{
    NewProject, ProjectId, ProjectSummary, create_private_dir, ensure_private_dir,
    normalize_description, normalize_project_name, slugify,
};
use rustsec_configuration::{AppConfig, AppPaths};
use rustsec_event_system::{AppEvent, EventBus};
use rustsec_storage::{GlobalStore, ProjectMetadata, ProjectStore};

use crate::CoreError;

pub const PROJECT_DB_FILE: &str = "project.db";

/// Owns the project registry and the in-memory configuration. All methods are
/// safe to call from a worker thread; none of them touch the UI.
#[derive(Debug)]
pub struct SuiteCore {
    paths: AppPaths,
    config: RwLock<AppConfig>,
    global: GlobalStore,
    events: EventBus,
}

impl SuiteCore {
    pub async fn initialize(
        paths: AppPaths,
        config: AppConfig,
        events: EventBus,
    ) -> Result<Self, CoreError> {
        config.validate()?;
        paths.ensure()?;
        let global = GlobalStore::open(&paths.global_db()).await?;
        Ok(Self {
            paths,
            config: RwLock::new(config),
            global,
            events,
        })
    }

    #[must_use]
    pub fn config(&self) -> AppConfig {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn config_path(&self) -> std::path::PathBuf {
        self.paths.config_file()
    }

    pub fn save_config(&self, config: AppConfig) -> Result<(), CoreError> {
        config.validate()?;
        rustsec_configuration::save(&self.paths.config_file(), &config)?;
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = config;
        self.events.emit(AppEvent::ConfigurationSaved);
        Ok(())
    }

    pub async fn list_projects(&self) -> Result<Vec<ProjectSummary>, CoreError> {
        let limit = self.config().ui.projects_list_limit;
        Ok(self.global.list_recent(limit).await?)
    }

    pub async fn create_project(&self, new: NewProject) -> Result<ProjectSummary, CoreError> {
        let name = normalize_project_name(&new.name)?;
        let description = normalize_description(&new.description)?;
        ensure_private_dir(&self.paths.projects_dir())?;

        let id = ProjectId::generate();
        let directory =
            self.paths
                .projects_dir()
                .join(format!("{}-{}", slugify(&name), id.short()));
        create_private_dir(&directory)?;
        let path = directory.join(PROJECT_DB_FILE);

        let now = Utc::now();
        let metadata = ProjectMetadata {
            id,
            name: name.clone(),
            description: description.clone(),
            created_at: now,
            updated_at: now,
            allow_private_targets: false,
        };
        let store = match ProjectStore::create(&path, &metadata).await {
            Ok(store) => store,
            Err(error) => {
                let _ = fs::remove_dir_all(&directory);
                return Err(error.into());
            }
        };
        store.close().await;

        let summary = ProjectSummary {
            id,
            name,
            description,
            path,
            created_at: now,
            last_opened_at: None,
        };
        if let Err(error) = self.global.upsert(&summary).await {
            let _ = fs::remove_dir_all(&directory);
            return Err(error.into());
        }

        self.events.emit(AppEvent::ProjectCreated {
            project_id: id,
            name: summary.name.clone(),
        });
        Ok(summary)
    }

    pub async fn open_project(&self, id: ProjectId) -> Result<ProjectSummary, CoreError> {
        let summary = self
            .global
            .find(id)
            .await?
            .ok_or(CoreError::ProjectNotFound(id))?;
        let (store, metadata) = self.open_verified(id, &summary).await?;
        store.close().await;

        let now = Utc::now();
        if !self.global.touch(id, now).await? {
            return Err(CoreError::ProjectNotFound(id));
        }

        let opened = ProjectSummary {
            name: metadata.name,
            description: metadata.description,
            last_opened_at: Some(now),
            ..summary
        };
        self.events.emit(AppEvent::ProjectOpened {
            project_id: id,
            name: opened.name.clone(),
        });
        Ok(opened)
    }

    pub async fn rename_project(
        &self,
        id: ProjectId,
        new_name: &str,
    ) -> Result<ProjectSummary, CoreError> {
        let name = normalize_project_name(new_name)?;
        let summary = self
            .global
            .find(id)
            .await?
            .ok_or(CoreError::ProjectNotFound(id))?;
        let (store, _metadata) = self.open_verified(id, &summary).await?;

        if let Err(error) = store.rename(&name, Utc::now()).await {
            store.close().await;
            return Err(error.into());
        }
        store.close().await;

        if !self.global.rename(id, &name).await? {
            return Err(CoreError::ProjectNotFound(id));
        }

        let renamed = ProjectSummary { name, ..summary };
        self.events.emit(AppEvent::ProjectRenamed {
            project_id: id,
            name: renamed.name.clone(),
        });
        Ok(renamed)
    }

    pub fn close_project(&self, id: ProjectId) {
        self.events.emit(AppEvent::ProjectClosed { project_id: id });
    }

    async fn open_verified(
        &self,
        id: ProjectId,
        summary: &ProjectSummary,
    ) -> Result<(ProjectStore, ProjectMetadata), CoreError> {
        let store = ProjectStore::open(&summary.path).await?;
        match store.metadata().await {
            Ok(metadata) if metadata.id == id => Ok((store, metadata)),
            Ok(metadata) => {
                store.close().await;
                Err(CoreError::ProjectMismatch {
                    expected: id,
                    actual: metadata.id,
                })
            }
            Err(error) => {
                store.close().await;
                Err(error.into())
            }
        }
    }
}
