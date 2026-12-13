use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("migration error: {0}")]
    Migration(#[from] sqlx::migrate::MigrateError),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt data in {context}: {detail}")]
    CorruptData {
        context: &'static str,
        detail: String,
    },
    #[error("database already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("path is not valid UTF-8: {0}")]
    NonUtf8Path(PathBuf),
    #[error("duplicate {context}")]
    Duplicate { context: &'static str },
}
