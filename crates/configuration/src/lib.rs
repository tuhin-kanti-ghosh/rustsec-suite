//! Persistent application configuration and filesystem layout.

mod config;
mod paths;

pub use config::{
    AppConfig, ConfigError, LogLevel, LoggingConfig, ProxyConfig, SecurityConfig, StorageConfig,
    Theme, UiConfig, load, save,
};
pub use paths::{AppPaths, load_or_create};
