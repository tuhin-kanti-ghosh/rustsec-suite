use std::{env, path::PathBuf};

use directories::BaseDirs;
use rustsec_common::ensure_private_dir;

use crate::config::{AppConfig, ConfigError, load, save};

const APP_DIR_NAME: &str = "rustsec-suite";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    config_dir: PathBuf,
    data_dir: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Result<Self, ConfigError> {
        let base = BaseDirs::new().ok_or(ConfigError::PathsUnavailable)?;
        let config_dir =
            env_path("RUSTSEC_CONFIG_DIR").unwrap_or_else(|| base.config_dir().join(APP_DIR_NAME));
        let data_dir =
            env_path("RUSTSEC_DATA_DIR").unwrap_or_else(|| base.data_dir().join(APP_DIR_NAME));
        Ok(Self {
            config_dir,
            data_dir,
        })
    }

    #[must_use]
    pub fn from_dirs(config_dir: impl Into<PathBuf>, data_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
            data_dir: data_dir.into(),
        }
    }

    pub fn ensure(&self) -> Result<(), ConfigError> {
        for dir in [&self.config_dir, &self.data_dir] {
            ensure_private_dir(dir).map_err(|source| ConfigError::CreateDir {
                path: dir.clone(),
                source,
            })?;
        }
        Ok(())
    }

    #[must_use]
    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    #[must_use]
    pub fn global_db(&self) -> PathBuf {
        self.data_dir.join("app.db")
    }

    #[must_use]
    pub fn projects_dir(&self) -> PathBuf {
        self.data_dir.join("projects")
    }

    #[must_use]
    pub fn logs_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    #[must_use]
    pub fn config_dir(&self) -> &std::path::Path {
        &self.config_dir
    }

    #[must_use]
    pub fn data_dir(&self) -> &std::path::Path {
        &self.data_dir
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub fn load_or_create(paths: &AppPaths) -> Result<AppConfig, ConfigError> {
    paths.ensure()?;
    let path = paths.config_file();
    if path.exists() {
        load(&path)
    } else {
        let config = AppConfig::default();
        save(&path, &config)?;
        Ok(config)
    }
}
