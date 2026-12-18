//! Idle upstream connections for plain HTTP, keyed by origin.

use std::{
    collections::VecDeque,
    io::ErrorKind,
    net::IpAddr,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

use rustsec_common::ScopePolicy;
use tokio::net::TcpStream;

const MAX_IDLE: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

struct IdleConnection {
    host: String,
    port: u16,
    ip: IpAddr,
    since: Instant,
    stream: TcpStream,
}

pub(crate) struct UpstreamPool {
    idle: Mutex<VecDeque<IdleConnection>>,
    max_idle: usize,
    idle_timeout: Duration,
}

impl Default for UpstreamPool {
    fn default() -> Self {
        Self {
            idle: Mutex::new(VecDeque::new()),
            max_idle: MAX_IDLE,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

impl UpstreamPool {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Takes the most recently used live connection for this origin, if any.
    /// Connections to addresses the current policy blocks are discarded.
    pub(crate) fn checkout(
        &self,
        host: &str,
        port: u16,
        policy: &ScopePolicy,
    ) -> Option<TcpStream> {
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        idle.retain(|entry| now.saturating_duration_since(entry.since) <= self.idle_timeout);
        loop {
            let position = idle
                .iter()
                .rposition(|entry| entry.port == port && entry.host.eq_ignore_ascii_case(host))?;
            let entry = idle.remove(position)?;
            if policy.check_resolved(&[entry.ip]).is_ok() && is_alive(&entry.stream) {
                return Some(entry.stream);
            }
        }
    }

    pub(crate) fn release(&self, host: &str, port: u16, stream: TcpStream) {
        if self.max_idle == 0 {
            return;
        }
        let Ok(peer) = stream.peer_addr() else {
            return;
        };
        let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        idle.retain(|entry| now.saturating_duration_since(entry.since) <= self.idle_timeout);
        while idle.len() >= self.max_idle {
            idle.pop_front();
        }
        idle.push_back(IdleConnection {
            host: host.to_ascii_lowercase(),
            port,
            ip: peer.ip(),
            since: Instant::now(),
            stream,
        });
    }
}

/// A readable socket means EOF or unsolicited bytes, so the connection is gone.
fn is_alive(stream: &TcpStream) -> bool {
    let mut byte = [0u8; 1];
    matches!(
        stream.try_read(&mut byte),
        Err(error) if error.kind() == ErrorKind::WouldBlock
    )
}

#[cfg(test)]
mod tests {
    use rustsec_common::ScopePolicy;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    fn permissive_policy() -> ScopePolicy {
        ScopePolicy {
            rules: Vec::new(),
            allow_private_targets: true,
        }
    }

    fn test_pool(max_idle: usize, idle_timeout: Duration) -> UpstreamPool {
        UpstreamPool {
            idle: Mutex::new(VecDeque::new()),
            max_idle,
            idle_timeout,
        }
    }

    async fn connected_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn release_evicts_oldest_at_the_total_cap() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = test_pool(2, Duration::from_secs(60));
        let mut peers = Vec::new();
        for _ in 0..3 {
            let (client, peer) = connected_pair(&listener).await;
            peers.push(peer);
            pool.release("example.test", 80, client);
        }
        assert_eq!(pool.idle.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn checkout_discards_expired_connections() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pool = test_pool(8, Duration::from_millis(1));
        let (client, _peer) = connected_pair(&listener).await;
        pool.release("example.test", 80, client);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            pool.checkout("example.test", 80, &permissive_policy())
                .is_none()
        );
        assert_eq!(pool.idle.lock().unwrap().len(), 0);
    }
}
