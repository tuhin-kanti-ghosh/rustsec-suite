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

async fn spawn_origin(response: impl Into<Vec<u8>>) -> Origin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let response: Vec<u8> = response.into();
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
        } else if head.contains("transfer-encoding: chunked") {
            while !bytes.ends_with(b"\r\n0\r\n\r\n") {
                match timeout(Duration::from_secs(5), stream.read(&mut byte)).await {
                    Ok(Ok(0) | Err(_)) | Err(_) => break,
                    Ok(Ok(_)) => bytes.push(byte[0]),
                }
            }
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
        "GET http://{}/original HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nX-Keep: yes\r\n\r\n",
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
        "GET http://{}/page HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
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
        "GET http://{}/token HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nX-Token: secret\r\n\r\n",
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

#[tokio::test]
async fn pauses_a_chunked_request_and_forwards_a_fixed_length_edit() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            ..InterceptConfig::default()
        },
    )
    .await;
    let request = format!(
        "POST http://{}/upload HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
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
    assert_eq!(row.body, b"hello world");

    let edit = InterceptEdit {
        method: "POST".into(),
        target: "/upload".into(),
        status: None,
        headers: vec![HeaderField {
            name: "Host".into(),
            value: authority(&origin).into_bytes(),
        }],
        body: b"edited".to_vec(),
    };
    assert!(control.resolve(id, InterceptAction::Forward(edit)).unwrap());

    let received = String::from_utf8_lossy(&origin.received.await.unwrap()).into_owned();
    let lowered = received.to_ascii_lowercase();
    assert!(received.contains("Content-Length: 6"), "{received}");
    assert!(!lowered.contains("transfer-encoding"), "{received}");
    assert!(received.ends_with("edited"), "{received}");
    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    assert!(response.ends_with("ok"), "{response}");
    env.stop();
}

#[tokio::test]
async fn pauses_a_chunked_response_and_forwards_a_fixed_length_edit() {
    let origin = spawn_origin(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            responses: true,
            ..InterceptConfig::default()
        },
    )
    .await;
    let request = format!(
        "GET http://{}/chunked HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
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
    assert_eq!(row.body, b"hello");

    let edit = InterceptEdit {
        method: "GET".into(),
        target: "/chunked".into(),
        status: Some(200),
        headers: vec![HeaderField {
            name: "Content-Type".into(),
            value: b"text/plain".to_vec(),
        }],
        body: b"rewritten".to_vec(),
    };
    assert!(control.resolve(id, InterceptAction::Forward(edit)).unwrap());

    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    let head = response
        .split("\r\n\r\n")
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    assert!(!head.contains("transfer-encoding"), "{response}");
    assert!(response.contains("Content-Length: 9"), "{response}");
    assert!(response.ends_with("rewritten"), "{response}");
    env.stop();
}

#[tokio::test]
async fn chunked_body_rules_rewrite_without_pausing() {
    let origin = spawn_origin(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await;
    let config = InterceptConfig {
        rules: vec![MatchReplaceRule {
            direction: InterceptDirection::Response,
            part: InterceptPart::Body,
            search: "hello".into(),
            replacement: "goodbye".into(),
            ..MatchReplaceRule::default()
        }],
        ..InterceptConfig::default()
    };
    let mut env = start("127.0.0.1", config).await;
    let request = format!(
        "GET http://{}/chunked HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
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
    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    assert!(response.contains("Content-Length: 7"), "{response}");
    assert!(response.ends_with("goodbye"), "{response}");
    assert_eq!(env.intercept().list().len(), 0);
    env.stop();
}

fn oversized_chunked_body() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"400\r\n");
    body.extend_from_slice(&vec![b'a'; 1024]);
    body.extend_from_slice(b"\r\n3e8\r\n");
    body.extend_from_slice(&vec![b'b'; 1000]);
    body.extend_from_slice(b"\r\n0\r\n\r\n");
    body
}

fn decode_chunked_body(wire: &[u8]) -> Vec<u8> {
    let body_start = wire
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .unwrap();
    let mut rest = &wire[body_start..];
    let mut decoded = Vec::new();
    while !rest.is_empty() {
        let line_end = rest.windows(2).position(|w| w == b"\r\n").unwrap();
        let size =
            usize::from_str_radix(std::str::from_utf8(&rest[..line_end]).unwrap().trim(), 16)
                .unwrap();
        rest = &rest[line_end + 2..];
        if size == 0 {
            break;
        }
        decoded.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    decoded
}

fn oversized_payload() -> Vec<u8> {
    let mut payload = vec![b'a'; 1024];
    payload.extend_from_slice(&vec![b'b'; 1000]);
    payload
}

#[tokio::test]
async fn oversized_chunked_request_streams_through_without_pausing() {
    let origin = spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            requests: true,
            max_body_bytes: 1024,
            ..InterceptConfig::default()
        },
    )
    .await;
    let mut request = format!(
        "POST http://{}/big HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n",
        authority(&origin),
        authority(&origin)
    )
    .into_bytes();
    request.extend_from_slice(&oversized_chunked_body());
    let proxy = env.addr;
    let client = tokio::spawn(async move {
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(&request).await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        response
    });
    let response = String::from_utf8_lossy(&client.await.unwrap()).into_owned();
    assert!(response.ends_with("ok"), "{response}");
    let received = origin.received.await.unwrap();
    let lowered = String::from_utf8_lossy(&received).to_ascii_lowercase();
    assert!(lowered.contains("transfer-encoding: chunked"), "{lowered}");
    assert_eq!(decode_chunked_body(&received), oversized_payload());
    assert_eq!(env.intercept().list().len(), 0);
    env.stop();
}

#[tokio::test]
async fn oversized_chunked_response_streams_through_without_pausing() {
    let mut origin_response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    origin_response.extend_from_slice(&oversized_chunked_body());
    let origin = spawn_origin(origin_response).await;
    let mut env = start(
        "127.0.0.1",
        InterceptConfig {
            responses: true,
            max_body_bytes: 1024,
            ..InterceptConfig::default()
        },
    )
    .await;
    let request = format!(
        "GET http://{}/big HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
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
    let response = client.await.unwrap();
    let lowered = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(lowered.contains("transfer-encoding: chunked"), "{lowered}");
    assert_eq!(decode_chunked_body(&response), oversized_payload());
    assert_eq!(env.intercept().list().len(), 0);
    env.stop();
}
