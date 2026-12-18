#[allow(dead_code)]
mod support;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use support::started_proxy;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
    time::timeout,
};

struct KeepAliveOrigin {
    port: u16,
    connections: Arc<AtomicUsize>,
}

/// Serves any number of requests per connection and keeps each connection open.
async fn spawn_keep_alive_origin() -> KeepAliveOrigin {
    spawn_origin(false).await
}

async fn spawn_origin(announce_close: bool) -> KeepAliveOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                while let Some(head) = read_head(&mut stream).await {
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let connection = if announce_close {
                        "Connection: close\r\n"
                    } else {
                        ""
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\n{connection}Content-Length: {}\r\n\r\n{path}",
                        path.len()
                    );
                    if stream.write_all(response.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    KeepAliveOrigin { port, connections }
}

async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&head).into_owned());
        }
        if head.len() > 64 * 1024 {
            return None;
        }
    }
}

async fn send_with_close(addr: &SocketAddr, port: u16, path: &str) -> Vec<u8> {
    let mut client = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    client.write_all(request.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await;
    out
}

#[tokio::test]
async fn plain_http_reuses_upstream_connection_across_client_connections() {
    let origin = spawn_keep_alive_origin().await;
    let mut env = started_proxy().await;

    let first = send_with_close(&env.addr, origin.port, "/one").await;
    let first = String::from_utf8_lossy(&first);
    assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
    assert!(first.ends_with("/one"), "{first}");

    let second = send_with_close(&env.addr, origin.port, "/two").await;
    let second = String::from_utf8_lossy(&second);
    assert!(second.starts_with("HTTP/1.1 200 OK\r\n"), "{second}");
    assert!(second.ends_with("/two"), "{second}");

    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "proxy should reuse one upstream connection for the same origin"
    );
    env.stop();
}

struct ClosingOrigin {
    port: u16,
    connections: Arc<AtomicUsize>,
    closed: oneshot::Receiver<()>,
}

/// Serves one keep-alive response per connection, then closes it.
async fn spawn_closing_origin() -> ClosingOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    let (closed_tx, closed) = oneshot::channel();
    tokio::spawn(async move {
        let mut closed_tx = Some(closed_tx);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            if read_head(&mut stream).await.is_some() {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = stream.shutdown().await;
            }
            if let Some(tx) = closed_tx.take() {
                let _ = tx.send(());
            }
        }
    });
    ClosingOrigin {
        port,
        connections,
        closed,
    }
}

#[tokio::test]
async fn closed_pooled_connection_is_not_reused() {
    let origin = spawn_closing_origin().await;
    let mut env = started_proxy().await;

    let first = send_with_close(&env.addr, origin.port, "/one").await;
    assert!(String::from_utf8_lossy(&first).ends_with("ok"));
    origin.closed.await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let second = send_with_close(&env.addr, origin.port, "/two").await;
    let second = String::from_utf8_lossy(&second);
    assert!(second.starts_with("HTTP/1.1 200 OK\r\n"), "{second}");
    assert!(second.ends_with("ok"), "{second}");
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        2,
        "a closed pooled connection must be replaced, not reused"
    );
    env.stop();
}

#[tokio::test]
async fn pooled_connection_is_rechecked_against_scope_policy() {
    let origin = spawn_keep_alive_origin().await;
    let mut env = started_proxy().await;

    let first = send_with_close(&env.addr, origin.port, "/one").await;
    assert!(String::from_utf8_lossy(&first).ends_with("/one"));

    env.policy.write().unwrap().allow_private_targets = false;

    let second = send_with_close(&env.addr, origin.port, "/two").await;
    let second = String::from_utf8_lossy(&second);
    assert!(
        second.starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "pooled connections must not bypass a tightened scope policy: {second}"
    );
    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        1,
        "no new upstream connection should be opened to a blocked target"
    );
    env.stop();
}

#[tokio::test]
async fn connection_close_response_is_not_pooled() {
    let origin = spawn_origin(true).await;
    let mut env = started_proxy().await;

    for path in ["/one", "/two"] {
        let response = send_with_close(&env.addr, origin.port, path).await;
        let response = String::from_utf8_lossy(&response);
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        assert!(response.ends_with(path), "{response}");
    }

    assert_eq!(
        origin.connections.load(Ordering::SeqCst),
        2,
        "a response announcing Connection: close must not be pooled"
    );
    env.stop();
}

#[tokio::test]
async fn pool_is_keyed_by_origin() {
    let first_origin = spawn_keep_alive_origin().await;
    let second_origin = spawn_keep_alive_origin().await;
    let mut env = started_proxy().await;

    for (origin, path) in [
        (&first_origin, "/first-one"),
        (&second_origin, "/second-one"),
        (&first_origin, "/first-two"),
    ] {
        let response = send_with_close(&env.addr, origin.port, path).await;
        assert!(String::from_utf8_lossy(&response).ends_with(path));
    }

    assert_eq!(first_origin.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second_origin.connections.load(Ordering::SeqCst), 1);
    env.stop();
}
