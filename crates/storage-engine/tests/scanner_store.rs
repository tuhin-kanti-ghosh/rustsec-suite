use chrono::Utc;
use rustsec_common::{
    Finding, FindingId, FindingStatus, ProjectId, ScanMode, ScanRun, ScanRunId, Severity,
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
    let store = ProjectStore::create(&path, &meta).await.unwrap();
    (dir, store)
}

fn finding(check: &str, severity: Severity) -> Finding {
    Finding {
        id: FindingId::generate(),
        check_id: check.into(),
        title: format!("check {check}"),
        severity,
        status: FindingStatus::Open,
        scheme: "https".into(),
        host: "example.com".into(),
        port: 443,
        path: "/login".into(),
        exchange_id: None,
        evidence: "header absent".into(),
        created_at: Utc::now(),
    }
}

#[tokio::test]
async fn findings_insert_dedupe_list_and_update() {
    let (_dir, store) = open_store().await;
    let first = finding("missing-hsts", Severity::Medium);
    assert!(store.insert_finding(&first).await.unwrap());
    // Same check/target while open -> deduped.
    let duplicate = finding("missing-hsts", Severity::Medium);
    assert!(!store.insert_finding(&duplicate).await.unwrap());

    let other = finding("server-disclosure", Severity::Info);
    assert!(store.insert_finding(&other).await.unwrap());

    let all = store.list_findings(None, None).await.unwrap();
    assert_eq!(all.len(), 2);
    let medium = store
        .list_findings(Some(Severity::Medium), None)
        .await
        .unwrap();
    assert_eq!(medium.len(), 1);
    assert_eq!(medium[0].id, first.id);

    let updated = store
        .set_finding_status(first.id, FindingStatus::Acknowledged)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated.status, FindingStatus::Acknowledged);

    // Acknowledged still dedupes; false-positive frees the slot.
    assert!(!store.insert_finding(&duplicate).await.unwrap());
    store
        .set_finding_status(first.id, FindingStatus::FalsePositive)
        .await
        .unwrap();
    let third = finding("missing-hsts", Severity::Medium);
    assert!(store.insert_finding(&third).await.unwrap());
}

#[tokio::test]
async fn scan_run_lifecycle() {
    let (_dir, store) = open_store().await;
    let run = ScanRun {
        id: ScanRunId::generate(),
        started_at: Utc::now(),
        mode: ScanMode::Passive,
    };
    store.insert_scan_run(&run).await.unwrap();
    store
        .finish_scan_run(run.id, "complete", 3, 2, None)
        .await
        .unwrap();
}
