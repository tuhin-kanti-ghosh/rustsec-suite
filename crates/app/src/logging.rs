//! Logging setup: one private file, no network sinks.

use anyhow::Context;
use rustsec_common::ensure_private_dir;
use rustsec_configuration::{AppPaths, LogLevel};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

pub fn init(paths: &AppPaths, level: LogLevel) -> anyhow::Result<WorkerGuard> {
    ensure_private_dir(&paths.logs_dir()).context("create the log directory")?;

    let log_path = paths.logs_dir().join("rustsec.log");
    create_private_log(&log_path).context("create the log file")?;

    let appender = tracing_appender::rolling::never(paths.logs_dir(), "rustsec.log");
    let (writer, guard) = tracing_appender::non_blocking(appender);

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level.as_filter()));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_writer(writer)
        .with_target(true)
        .try_init()
        .map_err(|error| anyhow::anyhow!("install the tracing subscriber: {error}"))?;

    Ok(guard)
}

fn create_private_log(path: &std::path::Path) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
