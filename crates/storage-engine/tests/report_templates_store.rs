use chrono::Utc;
use rustsec_common::{ProjectId, ReportTemplate, ReportTemplateId};
use rustsec_storage::{ProjectMetadata, ProjectStore, StorageError};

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

fn template(name: &str) -> ReportTemplate {
    ReportTemplate {
        id: ReportTemplateId::generate(),
        name: name.into(),
        body: format!("<h1>{{{{project_name}}}}</h1>{{{{findings}}}} {name}"),
        created_at: chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now),
    }
}

#[tokio::test]
async fn report_templates_roundtrip_and_reject_duplicate_names() {
    let (_dir, store) = open_store().await;
    let first = template("client-a");
    store.insert_report_template(&first).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let second = template("client-b");
    store.insert_report_template(&second).await.unwrap();

    let listed = store.list_report_templates().await.unwrap();
    assert_eq!(listed, vec![first.clone(), second.clone()]);

    let found = store
        .report_template(first.id)
        .await
        .unwrap()
        .expect("inserted template should be found");
    assert_eq!(found, first);
    assert!(
        store
            .report_template(ReportTemplateId::generate())
            .await
            .unwrap()
            .is_none()
    );

    let duplicate = template("client-a");
    assert!(matches!(
        store.insert_report_template(&duplicate).await,
        Err(StorageError::Duplicate {
            context: "report template"
        })
    ));

    assert!(store.delete_report_template(first.id).await.unwrap());
    assert!(!store.delete_report_template(first.id).await.unwrap());
    assert_eq!(store.list_report_templates().await.unwrap(), vec![second]);
}
