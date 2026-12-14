use std::{net::SocketAddr, time::Duration};

use rustsec_common::{
    HeaderField, InterceptAction, InterceptConfig, InterceptDirection, InterceptEdit,
    InterceptPart, InterceptStage, MatchReplaceRule,
};
use rustsec_proxy::InterceptControl;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
    time::timeout,
};

use support::{TestEnv, started_with_intercept, wait_for_exchange};

#[allow(dead_code)]
mod support;

struct Origin {
    addr: SocketAddr,
    received: JoinHandle<Vec<u8>>,
}

async fn spawn_origin(response: &'static [u8]) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let response = response.to_vec();
    let received = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        let mut byte = [0u8; 1];
        while !bytes.ends_with(b"\r\n\r\n") {
            match timeout(Duration::from_secs(5), stream.read(&mut byte)).await {
                Ok(Ok(0) | Err(_)) | Err(_) => break,
                Ok(Ok(_)) => bytes.push(byte[0]),
            }
        }
        let head = String::from_utf8_lossy(&bytes).to_ascii_lowercase();
        if let Some(position) = head.find("content-length:") {
            let rest = &head[position + "content-length:".len()..];
            let length = rest
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .parse::<usize>()
                .unwrap_or(0);
            let mut body = vec![0u8; length];
            stream.read_exact(&mut body).await.unwrap();
            bytes.extend_from_slice(&body);
        }
        let _ = stream.write_all(&response).await;
        let _ = stream.shutdown().await;
        bytes
    });
    Origin { addr, received }
}

fn authority(origin: &Origin) -> String {
    format!("127.0.0.1:{}", origin.addr.port())
}

async fn wait_pending(
    control: &InterceptControl,
    stage: InterceptStage,
) -> rustsec_common::RequestId {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(row) = control.list().into_iter().find(|row| row.stage == stage) {
            return row.id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for a {stage:?} intercept"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn start(policy_pattern: &str, intercept: InterceptConfig) -> TestEnv {
    started_with_intercept(policy_pattern, intercept).await
}

#[tokio::test]
async fn pauses_a_request_and_forwards_the_edit() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            ..InterceptConfig::default()
        },
    )
    .await;

    let request = format!(
        "GET http://{}/original HTTP/1.1\r\nHost: {}\r\nX-Keep: yes\r\n\r\n",
        authority(&origin),
        authority(&origin)
    );
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    });

    let control = env.intercept();
    let id = wait_pending(&control, InterceptStage::Request).await;
    let row = control.list().into_iter().find(|row| row.id == id).unwrap();
    assert_eq!(row.target, "/original");
    assert_eq!(row.method, "GET");

    let edit = InterceptEdit {
        method: "POST".into(),
        target: "/edited".into(),
        status: None,
        headers: vec![
            HeaderField {
                name: "Host".into(),
                value: authority(&origin).into_bytes(),
            },
            HeaderField {
                name: "X-Added".into(),
                value: b"1".to_vec(),
            },
        ],
        body: b"abc".to_vec(),
    };
    assert!(control.resolve(id, InterceptAction::Forward(edit)).unwrap());

    let received = String::from_utf8_lossy(&origin.received.await.unwrap()).into_owned();
    assert!(
        received.starts_with("POST /edited HTTP/1.1\r\n"),
        "{received}"
    );
    assert!(received.contains("X-Added: 1"), "{received}");
    assert!(received.contains("Content-Length: 3"), "{received}");
    assert!(received.ends_with("abc"), "{received}");

    let response = client.await.unwrap();
    assert!(String::from_utf8_lossy(&response).contains("hello"));

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].target, "/edited");
    assert_eq!(rows[0].method, "POST");
    env.stop();
}

#[tokio::test]
async fn dropping_a_request_answers_403_and_forwards_nothing() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            ..InterceptConfig::default()
        },
    )
    .await;

    let request = format!(
        "GET http://{}/drop HTTP/1.1\r\nHost: {}\r\n\r\n",
        authority(&origin),
        authority(&origin)
    );
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    });

    let control = env.intercept();
    let id = wait_pending(&control, InterceptStage::Request).await;
    assert!(control.resolve(id, InterceptAction::Drop).unwrap());

    let response = client.await.unwrap();
    assert!(
        String::from_utf8_lossy(&response).starts_with("HTTP/1.1 403 Forbidden\r\n"),
        "{}",
        String::from_utf8_lossy(&response)
    );
    let received = origin.received.await.unwrap();
    assert!(received.is_empty(), "upstream saw {} bytes", received.len());

    let rows = wait_for_exchange(&env.store, 1).await;
    assert!(
        rows[0]
            .error
            .as_deref()
            .is_some_and(|error| error.contains("dropped"))
    );
    env.stop();
}

#[tokio::test]
async fn pauses_a_response_and_forwards_the_edit() {
    let origin =
        spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Upstream: 1\r\n\r\nhello").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            responses: true,
            ..InterceptConfig::default()
        },
    )
    .await;

    let request = format!(
        "GET http://{}/page HTTP/1.1\r\nHost: {}\r\n\r\n",
        authority(&origin),
        authority(&origin)
    );
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    });

    let control = env.intercept();
    let id = wait_pending(&control, InterceptStage::Response).await;
    let row = control.list().into_iter().find(|row| row.id == id).unwrap();
    assert_eq!(row.status, Some(200));
    assert_eq!(row.body, b"hello");

    let edit = InterceptEdit {
        method: "GET".into(),
        target: "/page".into(),
        status: Some(201),
        headers: vec![
            HeaderField {
                name: "X-Edited".into(),
                value: b"yes".to_vec(),
            },
            HeaderField {
                name: "Content-Type".into(),
                value: b"text/plain".to_vec(),
            },
        ],
        body: b"world".to_vec(),
    };
    assert!(control.resolve(id, InterceptAction::Forward(edit)).unwrap());

    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    assert!(
        response.starts_with("HTTP/1.1 201 Created\r\n"),
        "{response}"
    );
    assert!(response.contains("X-Edited: yes"), "{response}");
    assert!(response.contains("Content-Length: 5"), "{response}");
    assert!(response.ends_with("world"), "{response}");
    env.stop();
}

#[tokio::test]
async fn match_and_replace_rewrites_without_pausing() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let config = InterceptConfig {
        rules: vec![
            MatchReplaceRule {
                direction: InterceptDirection::Request,
                part: InterceptPart::Headers,
                search: "secret".into(),
                replacement: "redacted".into(),
                ..MatchReplaceRule::default()
            },
            MatchReplaceRule {
                direction: InterceptDirection::Response,
                part: InterceptPart::Body,
                search: "hello".into(),
                replacement: "goodbye".into(),
                ..MatchReplaceRule::default()
            },
        ],
        ..InterceptConfig::default()
    };
    let mut env = start("127.0.0.1", config).await;

    let request = format!(
        "GET http://{}/token HTTP/1.1\r\nHost: {}\r\nX-Token: secret\r\n\r\n",
        authority(&origin),
        authority(&origin)
    );
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    });

    let received = String::from_utf8_lossy(&origin.received.await.unwrap()).into_owned();
    assert!(received.contains("X-Token: redacted"), "{received}");
    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    assert!(response.contains("Content-Length: 7"), "{response}");
    assert!(response.ends_with("goodbye"), "{response}");
    env.stop();
}

#[tokio::test]
async fn stopped_proxy_releases_paused_requests() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            ..InterceptConfig::default()
        },
    )
    .await;
    let request = format!(
        "GET http://{}/stop HTTP/1.1\r\nHost: {}\r\n\r\n",
        authority(&origin),
        authority(&origin)
    );
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut response)).await;
        response
    });
    let control = env.intercept();
    wait_pending(&control, InterceptStage::Request).await;
    env.stop();
    // The paused handler must release instead of hanging the client forever.
    let response = client.await.unwrap();
    assert_eq!(response.len(), 0);
    assert_eq!(control.list().len(), 0);
}
