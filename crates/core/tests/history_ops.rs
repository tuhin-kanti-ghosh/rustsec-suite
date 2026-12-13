mod common;

use std::time::Duration as StdDuration;

use chrono::Utc;
use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, HistoryFilter,
    HttpVersion, ProjectSummary, RequestId, ScopeKind, ScopeStatus, TrafficSource,
};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};
use rustsec_storage::ProjectStore;

#[test]
fn scope_rules_crud_and_bad_patterns_fail_cleanly() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    ops.submit(OpRequest::AddScopeRule {
        project_id: project.id,
        pattern: "example.com".into(),
        kind: ScopeKind::Include,
    })
    .unwrap();
    let added = wait_for(&ops, |o| matches!(o, OpOutcome::ScopeRuleAdded { .. }));
    assert!(matches!(added, OpOutcome::ScopeRuleAdded { rules, .. } if rules.len() == 1));
    ops.submit(OpRequest::AddScopeRule {
        project_id: project.id,
        pattern: "**.bad".into(),
        kind: ScopeKind::Include,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { .. }
    ));
}

fn exchange_fixture(body_len: usize) -> CapturedExchange {
    let empty = BodyRef {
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
            raw_head: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            method: "GET".into(),
            target: "/".into(),
            version: HttpVersion::Http11,
            headers: Vec::new(),
            body: empty.clone(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: Vec::new(),
            body: BodyRef {
                captured: vec![b'x'; body_len],
                observed_len: body_len as u64,
                truncated: false,
                sha256: [7; 32],
            },
        }),
        timing: ExchangeTiming {
            duration: StdDuration::from_millis(1),
            connect: None,
            ttfb: None,
        },
        bytes_sent: 0,
        bytes_received: body_len as u64,
        error: None,
    }
}

async fn seed_exchanges(_env: &TestEnv, project: &ProjectSummary, count: usize, body_len: usize) {
    let store = ProjectStore::open(&project.path).await.unwrap();
    for _ in 0..count {
        store
            .insert_exchange(&exchange_fixture(body_len))
            .await
            .unwrap();
    }
    store.close().await;
}

#[test]
fn history_pages_and_previews_are_capped() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(seed_exchanges(&env, &project, 3, 300 * 1024));

    ops.submit(OpRequest::ListExchanges {
        project_id: project.id,
        offset: 0,
        filter: HistoryFilter::default(),
    })
    .unwrap();
    let page = wait_for(&ops, |o| matches!(o, OpOutcome::Exchanges { .. }));
    let rows = match page {
        OpOutcome::Exchanges { rows, has_more, .. } => {
            assert!(!has_more);
            assert_eq!(rows.len(), 3);
            rows
        }
        other => panic!("unexpected outcome: {other:?}"),
    };

    ops.submit(OpRequest::GetExchange {
        project_id: project.id,
        request_id: rows[0].id,
    })
    .unwrap();
    let detail = wait_for(&ops, |o| matches!(o, OpOutcome::Exchange { .. }));
    assert!(matches!(detail, OpOutcome::Exchange { detail, .. }
        if detail.exchange.response.as_ref().unwrap().body.captured.len() == 256 * 1024
        && detail.response_preview_truncated));
}
