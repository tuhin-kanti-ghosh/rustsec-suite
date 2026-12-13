#[allow(dead_code)]
mod support;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustsec_common::{DirectRequest, HeaderField, ScopeStatus, TrafficSource};
use rustsec_proxy::{DirectSettings, send_direct};
use rustsec_tls::{InterceptionAuthority, generate_ca};
use support::{policy_include, private_tempdir};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

fn settings() -> DirectSettings {
    DirectSettings {
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(5),
        capture_limit: 1024 * 1024,
        tls_client_config: None,
    }
}

fn request_to(port: u16) -> DirectRequest {
    DirectRequest {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        method: "GET".into(),
        origin_form: "/hello".into(),
        headers: vec![HeaderField {
            name: "X-Test".into(),
            value: b"1".to_vec(),
        }],
        body: Vec::new(),
    }
}

/// Origin that records the request bytes it received.
async fn spawn_recording_origin(response: &[u8]) -> (u16, Arc<Mutex<Vec<u8>>>, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = Arc::new(Mutex::new(Vec::new()));
    let accepted = Arc::new(AtomicUsize::new(0));
    let response = response.to_vec();
    let sink = Arc::clone(&received);
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::Relaxed);
            let mut buf = vec![0u8; 8192];
            loop {
                match timeout(Duration::from_millis(300), stream.read(&mut buf)).await {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(n)) => sink.lock().unwrap().extend_from_slice(&buf[..n]),
                }
            }
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    (port, received, accepted)
}

#[tokio::test]
async fn plain_get_round_trips_and_captures() {
    let (port, received, _) =
        spawn_recording_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let policy = policy_include("127.0.0.1");
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(port), &snapshot, &settings())
        .await
        .unwrap();
    assert_eq!(exchange.source, TrafficSource::Repeater);
    assert_eq!(exchange.scheme, "http");
    assert_eq!(exchange.scope, ScopeStatus::InScope);
    let response = exchange.response.expect("origin response");
    assert_eq!(response.status, Some(200));
    assert_eq!(response.body.captured, b"hello");
    assert!(
        exchange
            .request
            .raw_head
            .starts_with(b"GET /hello HTTP/1.1\r\n")
    );
    let wire = received.lock().unwrap().clone();
    assert!(wire.starts_with(b"GET /hello HTTP/1.1\r\n"), "{wire:?}");
    assert!(
        wire.windows(17).any(|w| w == b"Connection: close"),
        "{wire:?}"
    );
}

#[tokio::test]
async fn post_body_and_stale_framing_are_normalized() {
    let (port, received, _) =
        spawn_recording_origin(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok").await;
    let mut req = request_to(port);
    req.method = "POST".into();
    req.body = b"ping".to_vec();
    req.headers.push(HeaderField {
        name: "Content-Length".into(),
        value: b"999".to_vec(),
    });
    req.headers.push(HeaderField {
        name: "Transfer-Encoding".into(),
        value: b"chunked".to_vec(),
    });
    let policy = policy_include("127.0.0.1");
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&req, &snapshot, &settings()).await.unwrap();
    assert_eq!(exchange.response.unwrap().status, Some(201));
    let wire = received.lock().unwrap().clone();
    let text = String::from_utf8_lossy(&wire);
    assert!(text.contains("Content-Length: 4\r\n"), "{text}");
    assert!(
        !text.to_ascii_lowercase().contains("transfer-encoding"),
        "{text}"
    );
    assert!(wire.ends_with(b"ping"), "{wire:?}");
    assert_eq!(exchange.bytes_sent, 4);
}

#[tokio::test]
async fn out_of_scope_records_and_sends_nothing() {
    let (port, _received, accepted) =
        spawn_recording_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let policy = policy_include("example.com");
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(port), &snapshot, &settings())
        .await
        .unwrap();
    assert_eq!(exchange.scope, ScopeStatus::OutOfScope);
    assert!(exchange.response.is_none());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(accepted.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn private_block_is_in_scope_without_opt_in() {
    let policy = policy_include("127.0.0.1");
    policy.write().unwrap().allow_private_targets = false;
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(9), &snapshot, &settings())
        .await
        .unwrap();
    assert_eq!(exchange.scope, ScopeStatus::InScope);
    assert!(
        exchange
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("private")
    );
}

#[tokio::test]
async fn connect_refused_is_recorded() {
    let policy = policy_include("127.0.0.1");
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(1), &snapshot, &settings())
        .await
        .unwrap();
    assert!(
        exchange
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("connect"),
        "{:?}",
        exchange.error
    );
    assert!(exchange.response.is_none());
}

#[tokio::test]
async fn malformed_origin_head_is_retained() {
    let (port, _, _) = spawn_recording_origin(b"HTTP/1.1 200 OK\r\nBroken-Header\r\n\r\n").await;
    let policy = policy_include("127.0.0.1");
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(port), &snapshot, &settings())
        .await
        .unwrap();
    let partial = exchange.response.expect("partial head retained");
    assert_eq!(partial.status, None);
    assert!(
        partial
            .raw_head
            .starts_with(b"HTTP/1.1 200 OK\r\nBroken-Header")
    );
}

#[tokio::test]
async fn validation_errors_record_nothing() {
    let policy = policy_include("127.0.0.1");
    let mut req = request_to(8080);
    req.origin_form = "no-leading-slash".into();
    let snapshot = policy.read().unwrap().clone();
    assert!(send_direct(&req, &snapshot, &settings()).await.is_err());
}

#[tokio::test]
async fn silent_origin_times_out_and_is_recorded() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    });
    let policy = policy_include("127.0.0.1");
    let mut s = settings();
    s.request_timeout = Duration::from_millis(300);
    let started = std::time::Instant::now();
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&request_to(port), &snapshot, &s).await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(
        exchange
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("timed out"),
        "{:?}",
        exchange.error
    );
}

async fn spawn_tls_origin_for_repeater() -> (u16, Vec<u8>) {
    let dir = private_tempdir();
    let material = generate_ca(dir.path(), false).unwrap();
    let ca_der = material.cert_der().to_vec();
    let authority = InterceptionAuthority::new(&material).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = authority.server_config_for("127.0.0.1");
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let acceptor = TlsAcceptor::from(config);
            if let Ok(mut tls) = acceptor.accept(stream).await {
                let mut buf = vec![0u8; 8192];
                loop {
                    match timeout(Duration::from_millis(300), tls.read(&mut buf)).await {
                        Ok(Ok(0) | Err(_)) | Err(_) => break,
                        Ok(Ok(_)) => {}
                    }
                }
                let _ = tls
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = tls.shutdown().await;
            }
        }
        std::mem::forget(dir);
    });
    (port, ca_der)
}

fn client_config_trusting(ca_der: &[u8]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(ca_der.to_vec()))
        .unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn https_round_trip_with_test_config() {
    let (port, ca_der) = spawn_tls_origin_for_repeater().await;
    let mut req = request_to(port);
    req.scheme = "https".into();
    let policy = policy_include("127.0.0.1");
    let mut s = settings();
    s.tls_client_config = Some(client_config_trusting(&ca_der));
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&req, &snapshot, &s).await.unwrap();
    assert_eq!(exchange.scheme, "https");
    assert_eq!(exchange.response.unwrap().status, Some(200));
}

#[tokio::test]
async fn https_untrusted_origin_is_recorded() {
    let (port, _ca_der) = spawn_tls_origin_for_repeater().await;
    let mut req = request_to(port);
    req.scheme = "https".into();
    let policy = policy_include("127.0.0.1");
    // No override: native roots must reject the test CA.
    let snapshot = policy.read().unwrap().clone();
    let exchange = send_direct(&req, &snapshot, &settings()).await.unwrap();
    assert!(exchange.response.is_none());
    assert!(
        exchange
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("upstream TLS"),
        "{:?}",
        exchange.error
    );
}
