use std::net::SocketAddr;

use chrono::{DateTime, Utc};

/// Current state of the local proxy listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyState {
    Stopped,
    Running { addr: SocketAddr },
    Failed { message: String },
}

/// Cumulative proxy counters since the listener last started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProxyMetrics {
    pub active_connections: u64,
    pub accepted_connections: u64,
    pub completed_exchanges: u64,
    pub blocked_requests: u64,
    pub rejected_malformed: u64,
    pub storage_errors: u64,
    pub errors: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;

    #[test]
    fn metrics_default_to_zero() {
        let metrics = ProxyMetrics::default();
        assert_eq!(metrics.active_connections, 0);
        assert_eq!(metrics.accepted_connections, 0);
        assert_eq!(metrics.completed_exchanges, 0);
        assert_eq!(metrics.blocked_requests, 0);
        assert_eq!(metrics.rejected_malformed, 0);
        assert_eq!(metrics.storage_errors, 0);
        assert_eq!(metrics.errors, 0);
        assert_eq!(metrics.bytes_up, 0);
        assert_eq!(metrics.bytes_down, 0);
        assert_eq!(metrics, ProxyMetrics::default());
    }

    #[test]
    fn state_keeps_running_address() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(ProxyState::Running { addr }, ProxyState::Running { addr });
        assert_ne!(ProxyState::Stopped, ProxyState::Running { addr });
        assert_eq!(
            ProxyState::Failed {
                message: "bind failed".to_owned()
            },
            ProxyState::Failed {
                message: "bind failed".to_owned()
            }
        );
    }
}

/// Identity and creation time of the local TLS interception CA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaInfo {
    /// Lowercase hex SHA-256 of the DER certificate.
    pub fingerprint: String,
    pub created_at: DateTime<Utc>,
}
