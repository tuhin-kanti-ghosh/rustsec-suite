#[allow(dead_code)]
mod support;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use rustls::pki_types::{CertificateDer, ServerName};
use rustsec_tls::{InterceptionAuthority, generate_ca};
use support::{
    policy_include, private_tempdir, read_head_from, read_response,
    started_proxy_with_interception, wait_for_exchange,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct TlsOrigin {
    port: u16,
    ca_der: Vec<u8>,
}

async fn spawn_tls_origin(response: &[u8]) -> TlsOrigin {
    let dir = private_tempdir();
    let material = generate_ca(dir.path(), false).unwrap();
    let ca_der = material.cert_der().to_vec();
    let authority = InterceptionAuthority::new(&material).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let response = response.to_vec();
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
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            }
        }
        // Keep the tempdir alive for the authority's cached configs' lifetime
        // is unnecessary (material already loaded); leaked intentionally in test.
        std::mem::forget(dir);
    });
    TlsOrigin { port, ca_der }
}

fn mitm_authority(extra_root: Option<&[u8]>) -> (Arc<InterceptionAuthority>, Vec<u8>) {
    let dir = private_tempdir();
    let material = generate_ca(dir.path(), false).unwrap();
    let ca_der = material.cert_der().to_vec();
    let authority = match extra_root {
        Some(root) => InterceptionAuthority::with_extra_roots(
            &material,
            &[CertificateDer::from(root.to_vec())],
        )
        .unwrap(),
        None => InterceptionAuthority::new(&material).unwrap(),
    };
    std::mem::forget(dir);
    (Arc::new(authority), ca_der)
}

fn trusting_client(ca_der: &[u8], alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca_der.to_vec())).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(config)
}

struct ScriptedTlsOrigin {
    port: u16,
    ca_der: Vec<u8>,
    seen: tokio::sync::mpsc::UnboundedReceiver<String>,
    accepted: Arc<AtomicUsize>,
}

/// TLS origin that serves scripted responses one per request on a single
/// accepted TLS connection, keeping the connection open in between.
async fn spawn_scripted_tls_origin(responses: Vec<&'static [u8]>) -> ScriptedTlsOrigin {
    let dir = private_tempdir();
    let material = generate_ca(dir.path(), false).unwrap();
    let ca_der = material.cert_der().to_vec();
    let authority = InterceptionAuthority::new(&material).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = authority.server_config_for("127.0.0.1");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_count = Arc::clone(&accepted);
    let (tx, seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let _dir = dir;
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        accepted_count.fetch_add(1, Ordering::SeqCst);
        let acceptor = TlsAcceptor::from(config);
        let Ok(mut tls) = acceptor.accept(stream).await else {
            return;
        };
        for response in responses {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match timeout(Duration::from_secs(5), tls.read(&mut byte)).await {
                    Ok(Ok(1)) => {
                        head.push(byte[0]);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    _ => return,
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
            if tls.write_all(response).await.is_err() {
                return;
            }
        }
        let mut sink = [0u8; 64];
        let _ = timeout(Duration::from_secs(2), tls.read(&mut sink)).await;
    });
    ScriptedTlsOrigin {
        port,
        ca_der,
        seen,
        accepted,
    }
}

fn connect_intercepted(
    proxy_addr: std::net::SocketAddr,
    origin_port: u16,
    mitm_ca: &[u8],
) -> impl std::future::Future<Output = tokio_rustls::client::TlsStream<TcpStream>> {
    let mitm_ca = mitm_ca.to_vec();
    async move {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!(
                    "CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        assert!(
            read_head_from(&mut client)
                .await
                .starts_with(b"HTTP/1.1 200")
        );
        let connector = TlsConnector::from(trusting_client(&mitm_ca, &[b"http/1.1"]));
        let name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
        connector.connect(name, client).await.unwrap()
    }
}

#[tokio::test]
async fn intercepted_https_is_captured() {
    let origin = spawn_tls_origin(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
    )
    .await;
    let (authority, mitm_ca) = mitm_authority(Some(&origin.ca_der));
    let env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;

    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port, origin.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(
        read_head_from(&mut client)
            .await
            .starts_with(b"HTTP/1.1 200")
    );

    let connector = TlsConnector::from(trusting_client(&mitm_ca, &[b"http/1.1"]));
    let name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
    let mut tls = connector.connect(name, client).await.unwrap();
    tls.write_all(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut received = Vec::new();
    let _ = timeout(Duration::from_secs(5), tls.read_to_end(&mut received)).await;
    assert!(received.starts_with(b"HTTP/1.1 200 OK\r\n"), "{received:?}");
    assert!(received.ends_with(b"hello"));

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].method, "GET");
    assert_eq!(rows[0].scheme, "https");
    assert_eq!(rows[0].status, Some(200));
    let detail = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    let response = detail.response.expect("origin response captured");
    assert_eq!(response.body.captured, b"hello");
    assert!(response.raw_head.starts_with(b"HTTP/1.1 200 OK"));
}

#[tokio::test]
async fn untrusted_upstream_is_502_and_recorded() {
    let origin = spawn_tls_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let (authority, _mitm_ca) = mitm_authority(None);
    let env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;

    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port, origin.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_head_from(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 502"), "{head:?}");

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].method, "CONNECT");
    assert!(
        rows[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("upstream TLS")
    );
}

#[tokio::test]
async fn garbage_after_connect_is_recorded() {
    // Plain TCP origin: interception upstream TLS handshake will fail first
    // (502), so use a TLS origin trusted via extra roots for this path.
    let origin = spawn_tls_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let (authority, _mitm_ca) = mitm_authority(Some(&origin.ca_der));
    let env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;

    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port, origin.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(
        read_head_from(&mut client)
            .await
            .starts_with(b"HTTP/1.1 200")
    );
    client.write_all(b"this is not TLS at all").await.unwrap();
    let mut sink = Vec::new();
    let _ = timeout(Duration::from_secs(3), client.read_to_end(&mut sink)).await;

    let rows = wait_for_exchange(&env.store, 1).await;
    assert!(
        rows[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("client TLS handshake failed"),
        "{rows:?}"
    );
}

#[tokio::test]
async fn h2_only_client_fails_handshake_and_is_recorded() {
    let origin = spawn_tls_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let (authority, mitm_ca) = mitm_authority(Some(&origin.ca_der));
    let env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;

    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port, origin.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    assert!(
        read_head_from(&mut client)
            .await
            .starts_with(b"HTTP/1.1 200")
    );

    let connector = TlsConnector::from(trusting_client(&mitm_ca, &[b"h2"]));
    let name = ServerName::try_from("127.0.0.1".to_owned()).unwrap();
    assert!(connector.connect(name, client).await.is_err());

    let rows = wait_for_exchange(&env.store, 1).await;
    assert!(
        rows[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("client TLS handshake failed"),
        "{rows:?}"
    );
}

#[tokio::test]
async fn intercepted_https_tunnel_serves_multiple_requests_on_one_connection() {
    let mut origin = spawn_scripted_tls_origin(vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond",
    ])
    .await;
    let (authority, mitm_ca) = mitm_authority(Some(&origin.ca_der));
    let mut env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;
    let mut tls = connect_intercepted(env.addr, origin.port, &mitm_ca).await;

    tls.write_all(b"GET /one HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let first = String::from_utf8_lossy(&read_response(&mut tls).await).into_owned();
    assert!(
        first
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "{first}"
    );
    assert!(first.contains("first"), "{first}");

    tls.write_all(b"GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let second = String::from_utf8_lossy(&read_response(&mut tls).await).into_owned();
    assert!(second.ends_with("second"), "{second}");

    let seen_one = origin.seen.recv().await.unwrap();
    let seen_two = origin.seen.recv().await.unwrap();
    assert!(seen_one.starts_with("GET /one HTTP/1.1\r\n"), "{seen_one}");
    assert!(seen_two.starts_with("GET /two HTTP/1.1\r\n"), "{seen_two}");
    assert!(
        seen_one
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "{seen_one}"
    );
    assert_eq!(
        origin.accepted.load(Ordering::SeqCst),
        1,
        "upstream TLS connection should be reused"
    );
    let rows = wait_for_exchange(&env.store, 2).await;
    let gets = rows.iter().filter(|row| row.method == "GET").count();
    assert_eq!(gets, 2, "{rows:?}");
    env.stop();
}

#[tokio::test]
async fn intercepted_https_closes_client_when_upstream_says_close() {
    let origin = spawn_scripted_tls_origin(vec![
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
    ])
    .await;
    let (authority, mitm_ca) = mitm_authority(Some(&origin.ca_der));
    let mut env = started_proxy_with_interception(policy_include("127.0.0.1"), authority).await;
    let mut tls = connect_intercepted(env.addr, origin.port, &mitm_ca).await;

    tls.write_all(b"GET /close HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let response = String::from_utf8_lossy(&read_response(&mut tls).await).into_owned();
    assert!(
        response.to_ascii_lowercase().contains("connection: close"),
        "{response}"
    );
    assert!(response.ends_with("ok"), "{response}");
    let mut sink = [0u8; 8];
    let n = timeout(Duration::from_secs(2), tls.read(&mut sink))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "proxy should close the tunnel after upstream close");
    env.stop();
}
