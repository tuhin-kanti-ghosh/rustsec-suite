/// Errors from local CA management and TLS configuration.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("local CA already exists")]
    AlreadyExists,
    #[error("local CA has not been generated")]
    NotGenerated,
    #[error("invalid CA data: {0}")]
    InvalidData(String),
    #[error("crypto error: {0}")]
    Crypto(String),
}
