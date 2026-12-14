#[allow(dead_code)]
mod support;

use rustsec_common::{ScopeKind, ScopeStatus};
use support::{
    policy_include, read_head_from, rule, send_raw, spawn_echo_server, started_proxy,
    started_proxy_with_policy, wait_for_exchange,
};
use tokio::{io::AsyncReadExt, io::AsyncWriteExt, net::TcpStream};

#[tokio::test]
async fn out_of_scope_is_403_and_recorded() {
    let env = started_proxy_with_policy(policy_include("example.com")).await;
    let response = send_raw(
        &env.addr,
        b"GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 403"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::OutOfScope);
    assert!(rows[0].error.as_deref().unwrap().contains("scope"));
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
async fn private_block_is_in_scope_and_explained() {
    // policy_include enables the private opt-in; this test needs it off.
    let policy = policy_include("127.0.0.1");
    policy.write().unwrap().allow_private_targets = false;
    let env = started_proxy_with_policy(policy).await;
    let response = send_raw(
        &env.addr,
        b"GET http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 403"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::InScope);
    assert!(
        rows[0]
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("private")
    );
}

#[tokio::test]
async fn unsupported_scheme_is_unknown_scope() {
    let env = started_proxy().await;
    let response = send_raw(
        &env.addr,
        b"GET https://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n",
    )
    .await;
    assert!(response.starts_with(b"HTTP/1.1 400"));
    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].scope, ScopeStatus::Unknown);
}

#[tokio::test]
async fn policy_updates_apply_without_restart() {
    let env = started_proxy_with_policy(policy_include("example.com")).await;
    env.policy
        .write()
        .unwrap()
        .rules
        .push(rule("allowed.test", ScopeKind::Include));
    let response = send_raw(
        &env.addr,
        b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
    )
    .await;
    assert!(!response.starts_with(b"HTTP/1.1 403"));
}

#[tokio::test]
async fn connect_tunnel_is_opaque_and_recorded() {
    let origin = spawn_echo_server().await;
    let env = started_proxy_with_policy(policy_include("127.0.0.1")).await;
    let mut client = TcpStream::connect(env.addr).await.unwrap();
    client
        .write_all(
            format!(
                "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                origin.port()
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
    client.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    client.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
    drop(client);

    let rows = wait_for_exchange(&env.store, 1).await;
    assert_eq!(rows[0].method, "CONNECT");
    assert_eq!(rows[0].status, Some(200));
    assert_eq!(rows[0].bytes_sent, 4);
    assert_eq!(rows[0].bytes_received, 4);
    let detail = env.store.exchange(rows[0].id).await.unwrap().unwrap();
    assert!(
        detail.request.body.captured.is_empty(),
        "4-byte body should be captured"
    );
    assert!(detail.response.is_none());
}
