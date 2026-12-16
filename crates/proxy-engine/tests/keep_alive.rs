#[allow(dead_code)]
mod support;

use std::time::Duration;

use rustsec_common::{InterceptAction, InterceptConfig, InterceptStage};
use support::{read_response, started_proxy, started_with_intercept, wait_for_exchange};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};

struct PlainOrigin {
    port: u16,
    seen: mpsc::UnboundedReceiver<String>,
}

/// Serves one request per connection in order, then closes that connection.
async fn spawn_plain_origin(responses: Vec<Vec<u8>>) -> PlainOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        for response in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                let Ok(Ok(n)) = timeout(Duration::from_secs(5), stream.read(&mut byte)).await
                else {
                    break;
                };
                if n == 0 {
                    break;
                }
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&head).into_owned());
            let _ = stream.write_all(&response).await;
            let _ = stream.shutdown().await;
        }
    });
    PlainOrigin { port, seen }
}

fn response(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn request(port: u16, path: &str) -> String {
    format!("GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")
}

#[tokio::test]
async fn reuses_client_connection_for_plain_http_requests() {
    let origin =
        spawn_plain_origin(vec![response("one"), response("two"), response("three")]).await;
    let mut env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();

    client
        .write_all(request(origin.port, "/one").as_bytes())
        .await
        .unwrap();
    let first = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
    assert!(
        first
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "{first}"
    );
    assert!(first.ends_with("one"), "{first}");

    client
        .write_all(request(origin.port, "/two").as_bytes())
        .await
        .unwrap();
    let second = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(second.ends_with("two"), "{second}");

    let closing = format!(
        "GET http://127.0.0.1:{}/three HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        origin.port, origin.port
    );
    client.write_all(closing.as_bytes()).await.unwrap();
    let third = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(third.ends_with("three"), "{third}");
    assert!(
        third.to_ascii_lowercase().contains("connection: close"),
        "{third}"
    );
    let mut eof = [0u8; 1];
    let n = timeout(Duration::from_secs(2), client.read(&mut eof))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(n, 0, "proxy should close after Connection: close");

    let mut seen = origin.seen;
    assert!(seen.recv().await.unwrap().starts_with("GET /one HTTP/1.1"));
    assert!(seen.recv().await.unwrap().starts_with("GET /two HTTP/1.1"));
    assert!(
        seen.recv()
            .await
            .unwrap()
            .starts_with("GET /three HTTP/1.1")
    );
    assert_eq!(wait_for_exchange(&env.store, 3).await.len(), 3);
    env.stop();
}

#[tokio::test]
async fn keeps_connection_alive_after_chunked_response() {
    let chunked =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".to_vec();
    let origin = spawn_plain_origin(vec![chunked, response("world")]).await;
    let mut env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();

    client
        .write_all(request(origin.port, "/chunked").as_bytes())
        .await
        .unwrap();
    let first = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(
        first
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "{first}"
    );
    assert!(first.contains("hello"), "{first}");
    assert!(first.ends_with("0\r\n\r\n"), "{first}");

    client
        .write_all(request(origin.port, "/next").as_bytes())
        .await
        .unwrap();
    let second = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(second.ends_with("world"), "{second}");
    env.stop();
}

#[tokio::test]
async fn pipelined_requests_are_served_in_order() {
    let origin = spawn_plain_origin(vec![response("first"), response("second")]).await;
    let mut env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    let pipelined = format!(
        "{}{}",
        request(origin.port, "/a"),
        request(origin.port, "/b")
    );
    client.write_all(pipelined.as_bytes()).await.unwrap();

    let first = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    let second = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(first.ends_with("first"), "{first}");
    assert!(second.ends_with("second"), "{second}");
    env.stop();
}

#[tokio::test]
async fn close_delimited_response_closes_client_connection() {
    let origin = spawn_plain_origin(vec![b"HTTP/1.1 200 OK\r\n\r\nuntil-eof".to_vec()]).await;
    let mut env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(request(origin.port, "/eof").as_bytes())
        .await
        .unwrap();
    let response = String::from_utf8_lossy(&support::read_to_end(&mut client).await).into_owned();
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("connection: close"),
        "{response}"
    );
    assert!(response.ends_with("until-eof"), "{response}");
    env.stop();
}

#[tokio::test]
async fn http_10_request_closes_connection() {
    let origin = spawn_plain_origin(vec![response("ok")]).await;
    let mut env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{}/old HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n\r\n",
                origin.port, origin.port
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let response = String::from_utf8_lossy(&support::read_to_end(&mut client).await).into_owned();
    assert!(
        response.to_ascii_lowercase().contains("connection: close"),
        "{response}"
    );
    assert!(response.ends_with("ok"), "{response}");
    env.stop();
}

async fn wait_pending(
    control: &rustsec_proxy::InterceptControl,
) -> rustsec_common::PendingIntercept {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(row) = control
            .list()
            .into_iter()
            .find(|row| row.stage == InterceptStage::Request)
        {
            return row;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for a Request intercept"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn intercepted_request_keeps_connection_alive() {
    let origin = spawn_plain_origin(vec![response("one"), response("two")]).await;
    let mut env = started_with_intercept(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            ..InterceptConfig::default()
        },
    )
    .await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    let control = env.intercept();

    for (path, body) in [("/first", "one"), ("/second", "two")] {
        client
            .write_all(request(origin.port, path).as_bytes())
            .await
            .unwrap();
        let row = wait_pending(&control).await;
        assert_eq!(row.target, path);
        assert!(
            control
                .resolve(row.id, InterceptAction::Forward(row.unchanged_edit()))
                .unwrap()
        );
        let response = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
        assert!(response.ends_with(body), "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("connection: keep-alive"),
            "{response}"
        );
    }
    env.stop();
}

#[tokio::test]
async fn intercepted_edited_response_keeps_connection_alive() {
    let origin = spawn_plain_origin(vec![response("original"), response("second")]).await;
    let mut env = started_with_intercept(
        "127.0.0.1",
        InterceptConfig {
            responses: true,
            ..InterceptConfig::default()
        },
    )
    .await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    let control = env.intercept();

    client
        .write_all(request(origin.port, "/first").as_bytes())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let row = loop {
        if let Some(row) = control
            .list()
            .into_iter()
            .find(|row| row.stage == InterceptStage::Response)
        {
            break row;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for a Response intercept"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let mut edit = row.unchanged_edit();
    edit.body = b"edited".to_vec();
    assert!(
        control
            .resolve(row.id, InterceptAction::Forward(edit))
            .unwrap()
    );
    let first = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(first.ends_with("edited"), "{first}");
    assert!(
        first
            .to_ascii_lowercase()
            .contains("connection: keep-alive"),
        "{first}"
    );

    client
        .write_all(request(origin.port, "/second").as_bytes())
        .await
        .unwrap();
    let row = loop {
        if let Some(row) = control
            .list()
            .into_iter()
            .find(|row| row.stage == InterceptStage::Response)
        {
            break row;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for a Response intercept"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        control
            .resolve(row.id, InterceptAction::Forward(row.unchanged_edit()))
            .unwrap()
    );
    let second = String::from_utf8_lossy(&read_response(&mut client).await).into_owned();
    assert!(second.ends_with("second"), "{second}");
    env.stop();
}
