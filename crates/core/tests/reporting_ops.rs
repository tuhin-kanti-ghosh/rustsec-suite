mod common;

use chrono::Utc;
use common::{TestEnv, create_and_open, wait_for};
use rustsec_common::{
    Finding, FindingId, FindingStatus, HistoryFilter, MAX_REPORT_TEMPLATES, NoteParent,
    ReportTemplateId, RequestId, Severity,
};
use rustsec_core::{CoreOps, OpOutcome, OpRequest};
use rustsec_storage::ProjectStore;

fn finding(check: &str, status: FindingStatus, evidence: &str) -> Finding {
    Finding {
        id: FindingId::generate(),
        check_id: check.into(),
        title: format!("Title {check}"),
        severity: Severity::Medium,
        status,
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        path: "/login".into(),
        exchange_id: None,
        evidence: evidence.into(),
        created_at: Utc::now(),
    }
}

async fn seed(project_path: &std::path::Path) {
    let store = ProjectStore::open(project_path).await.unwrap();
    store
        .insert_finding(&finding(
            "missing-hsts",
            FindingStatus::Open,
            "<script>alert(1)</script>",
        ))
        .await
        .unwrap();
    let fp = finding(
        "server-disclosure",
        FindingStatus::FalsePositive,
        "fp-marker-evidence",
    );
    store.insert_finding(&fp).await.unwrap();
    store.close().await;
}

#[test]
fn report_generation_escapes_and_filters_false_positives() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(seed(&project.path));

    ops.submit(OpRequest::GenerateReport {
        project_id: project.id,
        include_false_positives: false,
        template_id: None,
    })
    .unwrap();
    let outcome = wait_for(&ops, |o| matches!(o, OpOutcome::ReportGenerated { .. }));
    let (path, included) = match outcome {
        OpOutcome::ReportGenerated {
            path,
            findings_included,
            ..
        } => (path, findings_included),
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(included, 1);
    assert!(path.starts_with(project.path.parent().unwrap()));
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(html.contains("&lt;script&gt;"), "{html}");
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(!html.contains("fp-marker-evidence"), "{html}");
    assert!(
        html.contains("Missing HSTS") || html.contains("missing-hsts"),
        "{html}"
    );

    ops.submit(OpRequest::GenerateReport {
        project_id: project.id,
        include_false_positives: true,
        template_id: None,
    })
    .unwrap();
    let outcome = wait_for(&ops, |o| matches!(o, OpOutcome::ReportGenerated { .. }));
    match outcome {
        OpOutcome::ReportGenerated {
            findings_included, ..
        } => assert_eq!(findings_included, 2),
        other => panic!("unexpected outcome: {other:?}"),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn report_templates_crud_and_custom_generation() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(seed(&project.path));

    ops.submit(OpRequest::ListReportTemplates {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::ReportTemplates { .. })),
        OpOutcome::ReportTemplates { rows, .. } if rows.is_empty()
    ));

    let body = "<!DOCTYPE html><html><head><title>{{project_name}}</title></head>\
        <body><p>custom-marker</p>{{findings}}{{scan_runs}}</body></html>";
    ops.submit(OpRequest::AddReportTemplate {
        project_id: project.id,
        name: "  Client audit  ".into(),
        body: body.into(),
    })
    .unwrap();
    let template = match wait_for(&ops, |o| matches!(o, OpOutcome::ReportTemplateAdded { .. })) {
        OpOutcome::ReportTemplateAdded { template, .. } => template,
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(template.name, "Client audit");
    assert_eq!(template.body, body);

    ops.submit(OpRequest::AddReportTemplate {
        project_id: project.id,
        name: "Client audit".into(),
        body: "<p>{{findings}}</p>".into(),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("already exists")
    ));

    ops.submit(OpRequest::AddReportTemplate {
        project_id: project.id,
        name: "Bad placeholder".into(),
        body: "{{findings}} {{secret}}".into(),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("unknown placeholder")
    ));

    ops.submit(OpRequest::AddReportTemplate {
        project_id: project.id,
        name: "No findings".into(),
        body: "<p>static</p>".into(),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("findings")
    ));

    ops.submit(OpRequest::ListReportTemplates {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::ReportTemplates { .. })),
        OpOutcome::ReportTemplates { rows, .. } if rows == vec![template.clone()]
    ));

    ops.submit(OpRequest::GenerateReport {
        project_id: project.id,
        include_false_positives: false,
        template_id: Some(template.id),
    })
    .unwrap();
    let (path, included) = match wait_for(&ops, |o| matches!(o, OpOutcome::ReportGenerated { .. }))
    {
        OpOutcome::ReportGenerated {
            path,
            findings_included,
            ..
        } => (path, findings_included),
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(included, 1);
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(html.contains("custom-marker"), "{html}");
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    assert!(!html.contains("Scan runs"), "{html}");
    assert!(!html.contains("fp-marker-evidence"), "{html}");

    ops.submit(OpRequest::GenerateReport {
        project_id: project.id,
        include_false_positives: true,
        template_id: Some(template.id),
    })
    .unwrap();
    let (path, included) = match wait_for(&ops, |o| matches!(o, OpOutcome::ReportGenerated { .. }))
    {
        OpOutcome::ReportGenerated {
            path,
            findings_included,
            ..
        } => (path, findings_included),
        other => panic!("unexpected outcome: {other:?}"),
    };
    assert_eq!(included, 2);
    let html = std::fs::read_to_string(&path).unwrap();
    assert!(html.contains("fp-marker-evidence"), "{html}");
    assert!(html.contains("False positives (1)"), "{html}");

    let missing = ReportTemplateId::generate();
    ops.submit(OpRequest::GenerateReport {
        project_id: project.id,
        include_false_positives: false,
        template_id: Some(missing),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { message } if message.contains("not found")
    ));

    ops.submit(OpRequest::DeleteReportTemplate {
        project_id: project.id,
        template_id: template.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::ReportTemplateDeleted { .. })),
        OpOutcome::ReportTemplateDeleted { template_id, .. } if template_id == template.id
    ));
    ops.submit(OpRequest::ListReportTemplates {
        project_id: project.id,
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::ReportTemplates { .. })),
        OpOutcome::ReportTemplates { rows, .. } if rows.is_empty()
    ));
}

#[test]
fn report_template_limit_is_enforced() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    for index in 0..MAX_REPORT_TEMPLATES {
        ops.submit(OpRequest::AddReportTemplate {
            project_id: project.id,
            name: format!("template-{index}"),
            body: "<p>{{findings}}</p>".into(),
        })
        .unwrap();
        assert!(matches!(
            wait_for(&ops, |o| matches!(
                o,
                OpOutcome::ReportTemplateAdded { .. } | OpOutcome::Failed { .. }
            )),
            OpOutcome::ReportTemplateAdded { .. }
        ));
    }
    ops.submit(OpRequest::AddReportTemplate {
        project_id: project.id,
        name: "one-too-many".into(),
        body: "<p>{{findings}}</p>".into(),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(
            o,
            OpOutcome::ReportTemplateAdded { .. } | OpOutcome::Failed { .. }
        )),
        OpOutcome::Failed { message } if message.contains("limit reached")
    ));
}

#[test]
fn notes_crud_through_ops() {
    let env = TestEnv::new();
    let ops = CoreOps::start(env.paths.clone(), env.config.clone(), env.events.clone()).unwrap();
    let project = create_and_open(&ops);
    let exchange_id = RequestId::generate();

    // Empty body refused.
    ops.submit(OpRequest::AddNote {
        project_id: project.id,
        parent: NoteParent::Exchange(exchange_id),
        body: "   ".into(),
    })
    .unwrap();
    assert!(matches!(
        wait_for(&ops, |o| matches!(o, OpOutcome::Failed { .. })),
        OpOutcome::Failed { .. }
    ));

    // Notes for a not-yet-existing exchange cannot be added (FK). Seed first
    // via a real exchange.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let seeded_id = exchange_id;
    runtime.block_on(async move {
        let store = ProjectStore::open(&project.path).await.unwrap();
        let now = Utc::now();
        let empty = rustsec_common::BodyRef {
            captured: Vec::new(),
            observed_len: 0,
            truncated: false,
            sha256: [0; 32],
        };
        store
            .insert_exchange(&rustsec_common::CapturedExchange {
                id: seeded_id,
                started_at: now,
                source: rustsec_common::TrafficSource::Proxy,
                scope: rustsec_common::ScopeStatus::InScope,
                scheme: "http".into(),
                host: "example.com".into(),
                port: 80,
                request: rustsec_common::CapturedRequest {
                    raw_head: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
                    method: "GET".into(),
                    target: "/".into(),
                    version: rustsec_common::HttpVersion::Http11,
                    headers: vec![],
                    body: empty.clone(),
                },
                response: None,
                timing: rustsec_common::ExchangeTiming {
                    duration: std::time::Duration::from_millis(1),
                    connect: None,
                    ttfb: None,
                },
                bytes_sent: 0,
                bytes_received: 0,
                error: None,
            })
            .await
            .unwrap();
        store.close().await;
    });

    ops.submit(OpRequest::AddNote {
        project_id: project.id,
        parent: NoteParent::Exchange(exchange_id),
        body: "looks fine".into(),
    })
    .unwrap();
    let added = wait_for(&ops, |o| matches!(o, OpOutcome::NoteAdded { .. }));
    let note_id = match added {
        OpOutcome::NoteAdded { note, .. } => note.id,
        other => panic!("unexpected outcome: {other:?}"),
    };

    ops.submit(OpRequest::ListNotes {
        project_id: project.id,
        parent: NoteParent::Exchange(exchange_id),
    })
    .unwrap();
    let listed = wait_for(&ops, |o| matches!(o, OpOutcome::Notes { .. }));
    assert!(matches!(listed, OpOutcome::Notes { notes, .. } if notes.len() == 1));

    ops.submit(OpRequest::DeleteNote {
        project_id: project.id,
        note_id,
    })
    .unwrap();
    let deleted = wait_for(&ops, |o| matches!(o, OpOutcome::NoteDeleted { .. }));
    assert!(
        matches!(deleted, OpOutcome::NoteDeleted { note_id: deleted_id, .. } if deleted_id == note_id)
    );

    ops.submit(OpRequest::ListNotes {
        project_id: project.id,
        parent: NoteParent::Exchange(exchange_id),
    })
    .unwrap();
    let listed = wait_for(&ops, |o| matches!(o, OpOutcome::Notes { .. }));
    assert!(matches!(listed, OpOutcome::Notes { notes, .. } if notes.is_empty()));
    let _ = HistoryFilter::default();
}
