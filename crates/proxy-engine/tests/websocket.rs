#[allow(dead_code)]
mod support;

use std::time::Duration;

use rustsec_common::{HistoryFilter, WsDirection};
use support::{read_head_from, started_proxy, wait_for_exchange};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

/// Minimal WS origin: handshake then echo every frame back unmasked.
#[allow(clippy::too_many_lines)]
async fn spawn_ws_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Read handshake head.
                let mut buf = vec![0u8; 8192];
                let mut received = Vec::new();
                let mut head_end = None;
                while head_end.is_none() {
                    match timeout(Duration::from_secs(3), stream.read(&mut buf)).await {
                        Ok(Ok(0) | Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => {
                            received.extend_from_slice(&buf[..n]);
                            head_end = received
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|p| p + 4);
                        }
                    }
                }
                let head_end = head_end.unwrap();
                let request = String::from_utf8_lossy(&received[..head_end]).into_owned();
                if !request.contains("Sec-WebSocket-Key") {
                    return;
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                    )
                    .await;
                let mut pending: Vec<u8> = received[head_end..].to_vec();
                loop {
                    // Need at least 2 header bytes.
                    while pending.len() < 2 {
                        match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                            Ok(Ok(0) | Err(_)) | Err(_) => return,
                            Ok(Ok(n)) => pending.extend_from_slice(&buf[..n]),
                        }
                    }
                    let b0 = pending[0];
                    let b1 = pending[1];
                    let masked = b1 & 0x80 != 0;
                    let mut len = u64::from(b1 & 0x7f);
                    let mut offset = 2usize;
                    if len == 126 {
                        while pending.len() < offset + 2 {
                            match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                                Ok(Ok(0) | Err(_)) | Err(_) => return,
                                Ok(Ok(n)) => pending.extend_from_slice(&buf[..n]),
                            }
                        }
                        len = u64::from(u16::from_be_bytes([pending[2], pending[3]]));
                        offset += 2;
                    }
                    let mask_len = if masked { 4 } else { 0 };
                    let total_needed =
                        offset + mask_len + usize::try_from(len).unwrap_or(usize::MAX);
                    while pending.len() < total_needed {
                        match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
                            Ok(Ok(0) | Err(_)) | Err(_) => return,
                            Ok(Ok(n)) => pending.extend_from_slice(&buf[..n]),
                        }
                    }
                    let mask = if masked {
                        [
                            pending[offset],
                            pending[offset + 1],
                            pending[offset + 2],
                            pending[offset + 3],
                        ]
                    } else {
                        [0u8; 4]
                    };
                    let mut payload = pending[offset + mask_len..total_needed].to_vec();
                    if masked {
                        for (i, byte) in payload.iter_mut().enumerate() {
                            *byte ^= mask[i % 4];
                        }
                    }
                    pending.drain(..total_needed);
                    // Echo unmasked with same first byte (fin/opcode), short len form.
                    let mut frame = vec![b0];
                    if payload.len() < 126 {
                        frame.push(u8::try_from(payload.len()).unwrap_or(0));
                    } else {
                        frame.push(126u8);
                        frame.extend_from_slice(
                            &u16::try_from(payload.len()).unwrap_or(0).to_be_bytes(),
                        );
                    }
                    frame.extend_from_slice(&payload);
                    if stream.write_all(&frame).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

fn masked_frame(fin_opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mask = [0x37, 0xfa, 0x21, 0x3d];
    let mut frame = vec![fin_opcode];
    if payload.len() < 126 {
        frame.push(0x80 | u8::try_from(payload.len()).unwrap_or(0));
    } else {
        frame.push(0x80 | 0x7e);
        frame.extend_from_slice(&u16::try_from(payload.len()).unwrap_or(0).to_be_bytes());
    }
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    frame
}

async fn read_exact_timeout(stream: &mut TcpStream, buf: &mut [u8]) {
    timeout(Duration::from_secs(5), stream.read_exact(buf))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn websocket_session_is_relayed_and_frames_recorded() {
    let origin_port = spawn_ws_origin().await;
    let env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{origin_port}/chat HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_head_from(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 101"), "{head:?}");
    assert!(
        head.windows(b"Sec-WebSocket-Accept: s3".len())
            .any(|w| w == b"Sec-WebSocket-Accept: s3"),
        "{head:?}"
    );

    client
        .write_all(&masked_frame(0x81, b"hello"))
        .await
        .unwrap();
    let mut echo_header = [0u8; 2];
    read_exact_timeout(&mut client, &mut echo_header).await;
    assert_eq!(echo_header[0] & 0x0f, 1);
    assert_eq!(echo_header[1] & 0x7f, 5);
    let mut payload = [0u8; 5];
    read_exact_timeout(&mut client, &mut payload).await;
    assert_eq!(&payload, b"hello");

    // Fragmented message: text fin=0, then continuation fin=1.
    client.write_all(&masked_frame(0x01, b"he")).await.unwrap();
    client.write_all(&masked_frame(0x80, b"llo")).await.unwrap();
    let mut frag = [0u8; 2];
    read_exact_timeout(&mut client, &mut frag).await;
    assert_eq!(frag[0] & 0x80, 0);
    let mut frag_body = vec![0u8; (frag[1] & 0x7f) as usize];
    read_exact_timeout(&mut client, &mut frag_body).await;
    let mut cont = [0u8; 2];
    read_exact_timeout(&mut client, &mut cont).await;
    assert_eq!(cont[0] & 0x0f, 0);
    let mut cont_body = vec![0u8; (cont[1] & 0x7f) as usize];
    read_exact_timeout(&mut client, &mut cont_body).await;

    drop(client);

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].status, Some(101));
    let frames = env.store.list_ws_frames(rows[0].id).await.unwrap();
    assert!(frames.len() >= 4, "frames: {frames:?}");
    assert_eq!(frames[0].direction, WsDirection::Client);
    assert_eq!(frames[0].opcode, 1);
    assert_eq!(frames[0].payload_len, 5);
    assert!(frames[0].masked);
    assert!(frames[0].fin);
    assert_eq!(frames[1].direction, WsDirection::Server);
    assert!(!frames[1].masked);
    let _ = HistoryFilter::default();
}

#[tokio::test]
async fn non_101_reply_is_a_normal_exchange_without_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 8192];
            let _ = timeout(Duration::from_millis(300), stream.read(&mut buf)).await;
            let _ = stream
                .write_all(b"HTTP/1.1 426 Upgrade Required\r\nContent-Length: 2\r\n\r\nno")
                .await;
            let _ = stream.shutdown().await;
        }
    });
    let env = started_proxy().await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "GET http://127.0.0.1:{port}/chat HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = read_head_from(&mut client).await;
    assert!(head.starts_with(b"HTTP/1.1 426"), "{head:?}");
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].status, Some(426));
    assert!(
        env.store
            .list_ws_frames(rows[0].id)
            .await
            .unwrap()
            .is_empty(),
        "rejected upgrade should not store WebSocket frames"
    );
}
