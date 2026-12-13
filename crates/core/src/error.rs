use rustsec_common::{NameError, ProjectId, RequestId, ScopeError};
use rustsec_configuration::ConfigError;
use rustsec_storage::StorageError;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("invalid project metadata: {0}")]
    InvalidName(#[from] NameError),
    #[error("project not found: {0}")]
    ProjectNotFound(ProjectId),
    #[error("project id mismatch: registry has {expected}, database has {actual}")]
    ProjectMismatch {
        expected: ProjectId,
        actual: ProjectId,
    },
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("project is not open")]
    ProjectNotOpen,
    #[error("invalid scope pattern: {0}")]
    InvalidScope(#[from] ScopeError),
    #[error("proxy error: {0}")]
    Proxy(#[from] rustsec_proxy::ProxyError),
    #[error("exchange not found: {0}")]
    ExchangeNotFound(RequestId),
    #[error("invalid repeater request: {0}")]
    InvalidRequest(String),
}
