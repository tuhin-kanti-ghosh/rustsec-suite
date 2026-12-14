use std::time::Duration;

use chrono::Utc;
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HttpVersion,
    NewWsFrame, ProjectId, RequestId, ScopeStatus, TrafficSource, WsDirection,
};
use rustsec_storage::{ProjectMetadata, ProjectStore};

fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

async fn open_store() -> (tempfile::TempDir, ProjectStore) {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    let now = Utc::now();
    let meta = ProjectMetadata {
        id: ProjectId::generate(),
        name: "demo".into(),
        description: String::new(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    };
    (dir, ProjectStore::create(&path, &meta).await.unwrap())
}

fn exchange() -> CapturedExchange {
    let empty = || BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [0; 32],
    };
    CapturedExchange {
        id: RequestId::generate(),
        started_at: Utc::now(),
        source: TrafficSource::Proxy,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        request: CapturedRequest {
            raw_head: b"GET /chat HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "GET".into(),
            target: "/chat".into(),
            version: HttpVersion::Http11,
            headers: vec![],
            body: empty(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 101 Switching Protocols\r\n\r\n".to_vec(),
            status: Some(101),
            version: Some(HttpVersion::Http11),
            headers: vec![],
            body: empty(),
        }),
        timing: ExchangeTiming {
            duration: Duration::from_millis(1),
            connect: None,
            ttfb: None,
        },
        bytes_sent: 0,
        bytes_received: 0,
        error: None,
    }
}

#[tokio::test]
async fn frames_roundtrip_in_order_and_cascade() {
    let (_dir, store) = open_store().await;
    let exchange = exchange();
    store.insert_exchange(&exchange).await.unwrap();

    store
        .insert_ws_frame(&NewWsFrame {
            exchange_id: exchange.id,
            direction: WsDirection::Client,
            opcode: 1,
            payload_len: 5,
            masked: true,
            fin: true,
        })
        .await
        .unwrap();
    store
        .insert_ws_frame(&NewWsFrame {
            exchange_id: exchange.id,
            direction: WsDirection::Server,
            opcode: 1,
            payload_len: 5,
            masked: false,
            fin: true,
        })
        .await
        .unwrap();

    let frames = store.list_ws_frames(exchange.id).await.unwrap();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].direction, WsDirection::Client);
    assert!(frames[0].masked);
    assert_eq!(frames[0].payload_len, 5);
    assert_eq!(frames[1].direction, WsDirection::Server);
    assert!(!frames[1].masked);

    assert_eq!(store.clear_history().await.unwrap(), 1);
    assert!(
        store.list_ws_frames(exchange.id).await.unwrap().is_empty(),
        "history clear should drop WebSocket frames"
    );
}
