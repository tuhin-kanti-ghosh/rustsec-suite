mod common;

use std::time::Duration;

use chrono::Utc;
use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, FindingStatus,
    HeaderField, HistoryFilter, HttpVersion, RequestId, ScanMode, ScopeStatus, Severity,
    TrafficSource,
};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};
use rustsec_storage::ProjectStore;

fn exchange(path: &str, headers: Vec<(&str, &str)>) -> CapturedExchange {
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
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        request: CapturedRequest {
            raw_head: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes(),
            method: "GET".into(),
            target: path.into(),
            version: HttpVersion::Http11,
            headers: vec![HeaderField {
                name: "Host".into(),
                value: b"example.com".to_vec(),
            }],
            body: empty(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: headers
                .into_iter()
                .map(|(name, value)| HeaderField {
                    name: name.into(),
                    value: value.as_bytes().to_vec(),
                })
                .collect(),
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

fn compliant() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "Content-Security-Policy",
            "default-src 'self'; frame-ancestors 'none'",
        ),
        ("Strict-Transport-Security", "max-age=63072000"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
    ]
}

#[test]
fn site_map_groups_and_passive_scan_dedupes() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let store = ProjectStore::open(&project.path).await.unwrap();
        store
            .insert_exchange(&exchange("/login?a=1", vec![]))
            .await
            .unwrap();
        store
            .insert_exchange(&exchange("/login?a=2", vec![]))
            .await
            .unwrap();
        store
            .insert_exchange(&exchange("/ok", compliant()))
            .await
            .unwrap();
        store.close().await;
    });

    ops.submit(OpRequest::SiteMap {
        project_id: project.id,
    })
    .unwrap();
    let map = wait_for(&ops, |o| matches!(o, OpOutcome::SiteMapNodes { .. }));
    match map {
        OpOutcome::SiteMapNodes { rows, .. } => {
            assert_eq!(rows.len(), 2);
            let login = rows.iter().find(|n| n.path == "/login").unwrap();
            assert_eq!(login.exchange_count, 2);
            assert_eq!(login.last_status, Some(200));
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    ops.submit(OpRequest::StartScan {
        project_id: project.id,
        mode: ScanMode::Passive,
    })
    .unwrap();
    let done = wait_for(&ops, |o| matches!(o, OpOutcome::ScanComplete { .. }));
    let created = match done {
        OpOutcome::ScanComplete {
            findings_created, ..
        } => findings_created,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert!(created >= 4, "created {created}");

    // Second run: dedupe -> zero new findings.
    ops.submit(OpRequest::StartScan {
        project_id: project.id,
        mode: ScanMode::Passive,
    })
    .unwrap();
    let done = wait_for(&ops, |o| matches!(o, OpOutcome::ScanComplete { .. }));
    assert!(matches!(
        done,
        OpOutcome::ScanComplete {
            findings_created: 0,
            ..
        }
    ));

    ops.submit(OpRequest::ListFindings {
        project_id: project.id,
        severity: Some(Severity::Medium),
        status: None,
    })
    .unwrap();
    let list = wait_for(&ops, |o| matches!(o, OpOutcome::Findings { .. }));
    let finding_id = match list {
        OpOutcome::Findings { rows, .. } => {
            assert!(!rows.is_empty());
            assert!(rows.iter().all(|r| r.severity == Severity::Medium));
            rows[0].id
        }
        other => panic!("unexpected outcome: {other:?}"),
    };

    ops.submit(OpRequest::SetFindingStatus {
        project_id: project.id,
        finding_id,
        status: FindingStatus::Acknowledged,
    })
    .unwrap();
    let updated = wait_for(&ops, |o| matches!(o, OpOutcome::FindingUpdated { .. }));
    assert!(matches!(
        updated,
        OpOutcome::FindingUpdated { finding, .. } if finding.status == FindingStatus::Acknowledged
    ));
    let _ = HistoryFilter::default();
}
