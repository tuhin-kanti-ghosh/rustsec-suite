mod common;

use std::time::Duration as StdDuration;

use chrono::Utc;
use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HttpVersion,
    RequestId, ScopeStatus, TrafficSource,
};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};
use rustsec_storage::{BODY_SPILL_THRESHOLD, ProjectStore};
use sha2::{Digest, Sha256};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn spilled_bodies_flow_through_exchange_preview_and_clear_history() -> TestResult {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone())?;
    let project = create_and_open(&ops);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let response_bytes = {
        let mut bytes = b"SPILLED-OPS-MARKER-".to_vec();
        bytes.resize(BODY_SPILL_THRESHOLD + 2048, b'r');
        bytes
    };
    let empty = BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [0; 32],
    };
    let sha256: [u8; 32] = Sha256::digest(&response_bytes).into();
    let exchange = CapturedExchange {
        id: RequestId::generate(),
        started_at: Utc::now(),
        source: TrafficSource::Proxy,
        scope: ScopeStatus::InScope,
        scheme: "http".into(),
        host: "example.com".into(),
        port: 80,
        request: CapturedRequest {
            raw_head: b"GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "GET".into(),
            target: "/big".into(),
            version: HttpVersion::Http11,
            headers: Vec::new(),
            body: empty,
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: Vec::new(),
            body: BodyRef {
                captured: response_bytes,
                observed_len: (BODY_SPILL_THRESHOLD + 2048) as u64,
                truncated: false,
                sha256,
            },
        }),
        timing: ExchangeTiming {
            duration: StdDuration::from_millis(1),
            connect: None,
            ttfb: None,
        },
        bytes_sent: 0,
        bytes_received: (BODY_SPILL_THRESHOLD + 2048) as u64,
        error: None,
    };
    let request_id = exchange.id;
    runtime.block_on(async {
        let store = ProjectStore::open(&project.path).await?;
        store.insert_exchange(&exchange).await?;
        store.close().await;
        Ok::<(), rustsec_storage::StorageError>(())
    })?;

    let spill_file = project
        .path
        .parent()
        .unwrap()
        .join("bodies")
        .join(format!("{request_id}-response.bin"));
    assert!(spill_file.is_file(), "spilled body file should exist");

    ops.submit(OpRequest::GetExchange {
        project_id: project.id,
        request_id,
    })?;
    match wait_for(&ops, |o| matches!(o, OpOutcome::Exchange { .. })) {
        OpOutcome::Exchange { detail, .. } => {
            let body = &detail
                .exchange
                .response
                .as_ref()
                .ok_or("response missing")?
                .body;
            assert_eq!(body.captured.len(), 256 * 1024);
            assert_eq!(body.observed_len, (BODY_SPILL_THRESHOLD + 2048) as u64);
            assert!(detail.response_preview_truncated);
        }
        other => return Err(format!("unexpected outcome: {other:?}").into()),
    }

    ops.submit(OpRequest::ClearHistory {
        project_id: project.id,
    })?;
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::HistoryCleared { .. })),
        OpOutcome::HistoryCleared { removed: 1, .. }
    ));
    assert!(
        !spill_file.exists(),
        "clearing history should delete spilled body files"
    );
    Ok(())
}
