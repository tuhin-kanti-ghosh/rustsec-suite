use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};

use rustsec_common::{InterceptConfig, write_private_file_atomic};
use serde::{Deserialize, Serialize};

const MIN_BODY_LIMIT: u64 = 1024;
const MAX_BODY_LIMIT: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub proxy: ProxyConfig,
    pub storage: StorageConfig,
    pub ui: UiConfig,
    pub logging: LoggingConfig,
    pub security: SecurityConfig,
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.proxy.listen_port == 0 {
            return Err(ConfigError::Invalid(
                "proxy.listen_port must be between 1 and 65535".into(),
            ));
        }
        if !self.proxy.listen_host.is_loopback() && !self.security.allow_remote_bind {
            return Err(ConfigError::Invalid(
                "proxy.listen_host must be a loopback address unless security.allow_remote_bind is true"
                    .into(),
            ));
        }
        if !(1..=65_536).contains(&self.proxy.max_connections) {
            return Err(ConfigError::Invalid(
                "proxy.max_connections must be between 1 and 65536".into(),
            ));
        }
        if !(1..=3600).contains(&self.proxy.connection_timeout_secs) {
            return Err(ConfigError::Invalid(
                "proxy.connection_timeout_secs must be between 1 and 3600".into(),
            ));
        }
        if !(1..=3600).contains(&self.proxy.request_timeout_secs) {
            return Err(ConfigError::Invalid(
                "proxy.request_timeout_secs must be between 1 and 3600".into(),
            ));
        }
        self.proxy
            .intercept
            .validate()
            .map_err(ConfigError::Invalid)?;
        if !(1..=3650).contains(&self.storage.retention_days) {
            return Err(ConfigError::Invalid(
                "storage.retention_days must be between 1 and 3650".into(),
            ));
        }
        if !(MIN_BODY_LIMIT..=MAX_BODY_LIMIT).contains(&self.storage.max_body_bytes) {
            return Err(ConfigError::Invalid(format!(
                "storage.max_body_bytes must be between {MIN_BODY_LIMIT} and {MAX_BODY_LIMIT}"
            )));
        }
        if !(1..=1000).contains(&self.ui.projects_list_limit) {
            return Err(ConfigError::Invalid(
                "ui.projects_list_limit must be between 1 and 1000".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    pub listen_host: IpAddr,
    pub listen_port: u16,
    pub max_connections: usize,
    pub connection_timeout_secs: u64,
    pub request_timeout_secs: u64,
    pub intercept: InterceptConfig,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            listen_host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            listen_port: 8080,
            max_connections: 512,
            connection_timeout_secs: 30,
            request_timeout_secs: 60,
            intercept: InterceptConfig::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StorageConfig {
    pub retention_days: u32,
    pub max_body_bytes: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            retention_days: 30,
            max_body_bytes: 16 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UiConfig {
    pub theme: Theme,
    pub projects_list_limit: u32,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            projects_list_limit: 50,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    Dark,
    Light,
}

impl Theme {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Dark => "Dark",
            Self::Light => "Light",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub level: LogLevel,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    #[must_use]
    pub fn as_filter(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::Warn => "Warn",
            Self::Info => "Info",
            Self::Debug => "Debug",
            Self::Trace => "Trace",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecurityConfig {
    pub allow_remote_bind: bool,
    pub tls_interception_enabled: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not determine a user directory; set RUSTSEC_CONFIG_DIR and RUSTSEC_DATA_DIR")]
    PathsUnavailable,
    #[error("failed to create directory {path}: {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to serialize configuration: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("failed to write {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

pub fn load(path: &Path) -> Result<AppConfig, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    let config: AppConfig = toml::from_str(&text).map_err(|source| ConfigError::Parse {
        path: path.to_path_buf(),
        source,
    })?;
    config.validate()?;
    Ok(config)
}

pub fn save(path: &Path, config: &AppConfig) -> Result<(), ConfigError> {
    config.validate()?;
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Invalid("path has no parent".into()))?;
    rustsec_common::ensure_private_dir(parent).map_err(|source| ConfigError::CreateDir {
        path: parent.to_path_buf(),
        source,
    })?;
    let text = toml::to_string_pretty(config)?;
    write_private_file_atomic(path, text.as_bytes()).map_err(|source| ConfigError::Write {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        AppConfig::default().validate().unwrap();
    }

    #[test]
    fn remote_bind_requires_opt_in() {
        let mut config = AppConfig::default();
        config.proxy.listen_host = "0.0.0.0".parse().unwrap();
        assert!(config.validate().is_err());
        config.security.allow_remote_bind = true;
        config.validate().unwrap();
    }

    #[test]
    fn invalid_limits_are_rejected() {
        let mut config = AppConfig::default();
        config.proxy.listen_port = 0;
        assert!(config.validate().is_err());

        let mut config = AppConfig::default();
        config.storage.retention_days = 0;
        assert!(config.validate().is_err());

        let mut config = AppConfig::default();
        config.ui.projects_list_limit = 0;
        assert!(config.validate().is_err());

        let mut config = AppConfig::default();
        config.storage.max_body_bytes = 10;
        assert!(config.validate().is_err());
    }
}
