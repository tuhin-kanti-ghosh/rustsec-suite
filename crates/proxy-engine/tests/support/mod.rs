use std::{
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, RwLock},
    time::Duration,
};

use chrono::Utc;
use rustsec_common::{
    ExchangeSummary, HistoryFilter, InterceptConfig, ProjectId, ScopeKind, ScopePolicy, ScopeRule,
    ScopeSpec,
};
use rustsec_event_system::EventBus;
use rustsec_proxy::{ProxyHandle, ProxySettings};
use rustsec_storage::{ProjectMetadata, ProjectStore};
use rustsec_tls::InterceptionAuthority;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

pub fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

pub fn rule(pattern: &str, kind: ScopeKind) -> ScopeRule {
    ScopeRule {
        id: rustsec_common::ScopeRuleId::generate(),
        spec: ScopeSpec::parse(pattern, kind).unwrap(),
        created_at: Utc::now(),
    }
}

pub fn policy_include(pattern: &str) -> Arc<RwLock<ScopePolicy>> {
    Arc::new(RwLock::new(ScopePolicy {
        rules: vec![rule(pattern, ScopeKind::Include)],
        allow_private_targets: true,
    }))
}

pub fn settings(listen: &str) -> ProxySettings {
    ProxySettings {
        listen: listen.parse().unwrap(),
        max_connections: 64,
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        capture_limit: 1024 * 1024,
        capture_slots: 16,
        writer_queue: 64,
        intercept: InterceptConfig::default(),
    }
}

pub struct TestEnv {
    pub addr: SocketAddr,
    pub store: ProjectStore,
    pub policy: Arc<RwLock<ScopePolicy>>,
    pub events: EventBus,
    pub project_id: ProjectId,
    handle: Option<ProxyHandle>,
    _dir: tempfile::TempDir,
    _db: PathBuf,
}

impl TestEnv {
    pub fn stop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }

    pub fn intercept(&self) -> std::sync::Arc<rustsec_proxy::InterceptControl> {
        self.handle
            .as_ref()
            .expect("proxy handle is available")
            .intercept()
    }
}

pub async fn started_proxy() -> TestEnv {
    started_proxy_with_policy(policy_include("127.0.0.1")).await
}

pub async fn started_proxy_with_policy(policy: Arc<RwLock<ScopePolicy>>) -> TestEnv {
    started_with(policy, None, InterceptConfig::default()).await
}

pub async fn started_proxy_with_interception(
    policy: Arc<RwLock<ScopePolicy>>,
    authority: Arc<InterceptionAuthority>,
) -> TestEnv {
    started_with(policy, Some(authority), InterceptConfig::default()).await
}

pub async fn started_with_intercept(policy_pattern: &str, intercept: InterceptConfig) -> TestEnv {
    started_with(policy_include(policy_pattern), None, intercept).await
}

async fn started_with(
    policy: Arc<RwLock<ScopePolicy>>,
    authority: Option<Arc<InterceptionAuthority>>,
    intercept: InterceptConfig,
) -> TestEnv {
    let dir = private_tempdir();
    let db = dir.path().join("project.db");
    let now = Utc::now();
    let meta = ProjectMetadata {
        id: ProjectId::generate(),
        name: "test".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    };
    let project_id = meta.id;
    ProjectStore::create(&db, &meta)
        .await
        .unwrap()
        .close()
        .await;

    let events = EventBus::new(256);
    let mut proxy_settings = settings("127.0.0.1:0");
    proxy_settings.intercept = intercept;
    let handle = ProxyHandle::start(
        proxy_settings,
        project_id,
        db.clone(),
        Arc::clone(&policy),
        Arc::new(RwLock::new(authority)),
        &events,
    )
    .unwrap();
    let addr = handle.addr();
    let store = ProjectStore::open(&db).await.unwrap();
    TestEnv {
        addr,
        store,
        policy,
        events,
        project_id,
        handle: Some(handle),
        _dir: dir,
        _db: db,
    }
}

pub async fn wait_for_exchange(store: &ProjectStore, count: usize) -> Vec<ExchangeSummary> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let rows = store
            .list_exchanges(&HistoryFilter::default(), 10, 0)
            .await
            .unwrap();
        if rows.len() >= count {
            return rows;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {count} exchanges, saw {}",
            rows.len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn send_raw(addr: &SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(bytes).await.unwrap();
    read_to_end(&mut client).await
}

pub async fn read_to_end(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut out)).await;
    out
}

pub async fn read_head_from(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    while !out.ends_with(b"\r\n\r\n") && out.len() < 64 * 1024 {
        let n = timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        if n == 0 {
            break;
        }
        out.push(byte[0]);
    }
    out
}

pub struct Origin {
    addr: SocketAddr,
}

impl Origin {
    pub fn port(&self) -> u16 {
        self.addr.port()
    }
}

pub async fn spawn_origin(response: &[u8]) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let response = response.to_vec();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            loop {
                match timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(_)) => {}
                }
            }
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    Origin { addr }
}

pub async fn spawn_echo_server() -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 8192];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
    Origin { addr }
}

/// Reads exactly one HTTP/1.x response (head plus framed body) without
/// buffering past the response boundary, so persistent connections can be
/// exercised by calling this repeatedly on the same stream.
pub async fn read_response<S>(stream: &mut S) -> Vec<u8>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        let n = timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            n,
            0,
            "connection closed before response head: {:?}",
            String::from_utf8_lossy(&response)
        );
        response.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&response).to_ascii_lowercase();
    let content_length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok());
    let chunked = head
        .lines()
        .any(|line| line.starts_with("transfer-encoding:") && line.contains("chunked"));
    if chunked {
        loop {
            let mut line = Vec::new();
            while !line.ends_with(b"\n") {
                let n = timeout(Duration::from_secs(5), stream.read(&mut byte))
                    .await
                    .unwrap()
                    .unwrap();
                assert_ne!(n, 0, "connection closed in chunk framing");
                line.push(byte[0]);
            }
            response.extend_from_slice(&line);
            let size = usize::from_str_radix(
                std::str::from_utf8(&line)
                    .unwrap_or("\r\n")
                    .trim()
                    .split(';')
                    .next()
                    .unwrap_or(""),
                16,
            )
            .unwrap();
            if size == 0 {
                loop {
                    let mut trailer = Vec::new();
                    while !trailer.ends_with(b"\n") {
                        let n = timeout(Duration::from_secs(5), stream.read(&mut byte))
                            .await
                            .unwrap()
                            .unwrap();
                        assert_ne!(n, 0, "connection closed in chunk trailers");
                        trailer.push(byte[0]);
                    }
                    response.extend_from_slice(&trailer);
                    if trailer == b"\r\n" || trailer == b"\n" {
                        break;
                    }
                }
                break;
            }
            let mut data = vec![0u8; size + 2];
            timeout(Duration::from_secs(5), stream.read_exact(&mut data))
                .await
                .unwrap()
                .unwrap();
            response.extend_from_slice(&data);
        }
    } else if let Some(length) = content_length {
        let mut body = vec![0u8; length];
        timeout(Duration::from_secs(5), stream.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        response.extend_from_slice(&body);
    }
    response
}
