use std::{io, net::SocketAddr};

/// Errors from starting or running the proxy.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("proxy i/o error: {0}")]
    Io(#[from] io::Error),
    #[error("proxy storage error: {0}")]
    Storage(#[from] rustsec_storage::StorageError),
    #[error("cannot bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("proxy runtime error: {0}")]
    Runtime(String),
}
