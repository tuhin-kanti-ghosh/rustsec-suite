use std::time::Duration;

use chrono::Utc;
use rustsec_common::{
    BodyRef, CapturedExchange, CapturedRequest, CapturedResponse, ExchangeTiming, Finding,
    FindingId, FindingStatus, HttpVersion, Note, NoteId, NoteParent, ProjectId, RequestId,
    ScopeStatus, Severity, TrafficSource,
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

fn empty_body() -> BodyRef {
    BodyRef {
        captured: Vec::new(),
        observed_len: 0,
        truncated: false,
        sha256: [0; 32],
    }
}

fn exchange() -> CapturedExchange {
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
            headers: vec![],
            body: empty_body(),
        },
        response: Some(CapturedResponse {
            raw_head: b"HTTP/1.1 200 OK\r\n\r\n".to_vec(),
            status: Some(200),
            version: Some(HttpVersion::Http11),
            headers: vec![],
            body: empty_body(),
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

fn finding() -> Finding {
    Finding {
        id: FindingId::generate(),
        check_id: "missing-hsts".into(),
        title: "Missing HSTS".into(),
        severity: Severity::Medium,
        status: FindingStatus::Open,
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        path: "/".into(),
        exchange_id: None,
        evidence: "absent".into(),
        created_at: Utc::now(),
    }
}

fn note(parent: NoteParent, body: &str) -> Note {
    // Storage keeps millisecond precision (RFC3339 millis timestamps).
    let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
    Note {
        id: NoteId::generate(),
        parent,
        body: body.into(),
        created_at: now,
        updated_at: now,
    }
}

#[tokio::test]
async fn notes_are_scoped_per_parent_and_cascade_with_exchange() {
    let (_dir, store) = open_store().await;
    let exchange = exchange();
    let finding = finding();
    store.insert_exchange(&exchange).await.unwrap();
    assert!(store.insert_finding(&finding).await.unwrap());

    let ex_note = note(NoteParent::Exchange(exchange.id), "check the redirect");
    let fi_note = note(NoteParent::Finding(finding.id), "accepted risk");
    store.insert_note(&ex_note).await.unwrap();
    store.insert_note(&fi_note).await.unwrap();

    let ex_notes = store
        .list_notes(NoteParent::Exchange(exchange.id))
        .await
        .unwrap();
    assert_eq!(ex_notes, vec![ex_note.clone()]);
    let fi_notes = store
        .list_notes(NoteParent::Finding(finding.id))
        .await
        .unwrap();
    assert_eq!(fi_notes, vec![fi_note.clone()]);

    assert!(store.delete_note(fi_note.id).await.unwrap());
    assert!(!store.delete_note(fi_note.id).await.unwrap());
    assert!(
        store
            .list_notes(NoteParent::Finding(finding.id))
            .await
            .unwrap()
            .is_empty(),
        "deleted finding note should be gone"
    );

    // Clearing history cascades exchange notes; finding notes survive.
    store.insert_note(&fi_note).await.unwrap();
    assert_eq!(store.clear_history().await.unwrap(), 1);
    assert!(
        store
            .list_notes(NoteParent::Exchange(exchange.id))
            .await
            .unwrap()
            .is_empty(),
        "history clear should drop exchange notes"
    );
    assert_eq!(
        store
            .list_notes(NoteParent::Finding(finding.id))
            .await
            .unwrap()
            .len(),
        1
    );
    let _ = ex_note;
}
