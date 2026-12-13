#[allow(dead_code)]
mod support;

use std::{sync::Arc, time::Duration};

use rustls::pki_types::{CertificateDer, ServerName};
use rustsec_tls::{InterceptionAuthority, generate_ca};
use support::{
    policy_include, private_tempdir, read_head_from, started_proxy_with_interception,
    wait_for_exchange,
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
    tls.write_all(b"GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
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
