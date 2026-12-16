#[allow(dead_code)]
mod support;

use support::{read_to_end, send_raw, spawn_origin, started_proxy, wait_for_exchange};
use tokio::{io::AsyncWriteExt, net::TcpStream};

#[tokio::test]
async fn captures_a_get_exchange() {
    let origin = spawn_origin(
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello",
    )
    .await;
    let env = started_proxy().await; // policy includes 127.0.0.1, private targets allowed
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{}/a HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                origin.port(),
                origin.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();

    let response = read_to_end(&mut client).await;
    assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(response.ends_with(b"hello"));

    let rows = wait_for_exchange(&env.store, 1).await;
    let summary = &rows[0];
    assert_eq!(summary.method, "GET");
    assert_eq!(summary.host, "127.0.0.1");
    assert_eq!(summary.status, Some(200));
    let detail = env.store.exchange(summary.id).await.unwrap().unwrap();
    assert!(detail.request.raw_head.starts_with(b"GET http://"));
    assert_eq!(detail.response.unwrap().body.captured, b"hello");
}

#[tokio::test]
async fn captures_a_post_with_body() {
    let origin = spawn_origin(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok").await;
    let env = started_proxy().await;
    let response = send_raw(
        &env.addr,
        format!(
            "POST http://127.0.0.1:{}/submit HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\nContent-Length: 4\r\n\r\nping",
            origin.port(),
            origin.port()
        )
        .as_bytes(),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 201"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].method, "POST");
    assert_eq!(rows[0].bytes_sent, 4);
    let detail = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    assert_eq!(detail.request.body.captured, b"ping");
}

#[tokio::test]
async fn upstream_failure_is_502_and_recorded() {
    let env = started_proxy().await;
    let response = send_raw(
        &env.addr,
        b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert!(
        rows[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("connect"),
        "error was: {:?}",
        rows[0].error
    );
    assert!(
        env.store
            .exchange(rows[0].id)
            .await
            .unwrap()
            .unwrap()
            .response
            .is_none()
    );
}

#[tokio::test]
async fn malformed_upstream_keeps_partial_head_bytes() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nBroken-Header\r\n\r\n").await;
    let env = started_proxy().await;
    let response = send_raw(
        &env.addr,
        format!(
            "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            origin.port(),
            origin.port()
        )
        .as_bytes(),
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 502"));
    let rows = wait_for_exchange(&env.store, 1).await;
    let stored = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    let partial = stored.response.expect("partial origin head is evidence");
    assert_eq!(partial.status, None);
    assert!(
        partial
            .raw_head
            .starts_with(b"HTTP/1.1 200 OK\r\nBroken-Header")
    );
}
