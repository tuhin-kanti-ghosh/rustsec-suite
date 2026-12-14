use chrono::Utc;
use rustsec_common::ProjectId;
use rustsec_storage::{ProjectMetadata, ProjectStore, StorageError};

// tempfile 3.27 creates 0777 & !umask directories; the store requires a private parent.
fn private_tempdir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn metadata() -> ProjectMetadata {
    let now = Utc::now();
    ProjectMetadata {
        id: ProjectId::generate(),
        name: "demo".into(),
        description: "a project".into(),
        created_at: now,
        updated_at: now,
        allow_private_targets: false,
    }
}

#[tokio::test]
async fn create_open_and_rename() {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    let meta = metadata();

    let store = ProjectStore::create(&path, &meta).await.unwrap();
    let loaded = store.metadata().await.unwrap();
    assert_eq!(loaded.id, meta.id);
    assert_eq!(loaded.name, meta.name);
    assert_eq!(loaded.description, meta.description);
    assert_eq!(
        loaded.created_at.timestamp_millis(),
        meta.created_at.timestamp_millis()
    );
    store.close().await;

    let store = ProjectStore::open(&path).await.unwrap();
    let renamed_at = Utc::now();
    store.rename("renamed", renamed_at).await.unwrap();
    let loaded = store.metadata().await.unwrap();
    assert_eq!(loaded.name, "renamed");
    assert_eq!(
        loaded.updated_at.timestamp_millis(),
        renamed_at.timestamp_millis()
    );
    store.close().await;

    let store = ProjectStore::open(&path).await.unwrap();
    assert_eq!(store.metadata().await.unwrap().name, "renamed");
}

#[tokio::test]
async fn duplicate_create_is_rejected() {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    let meta = metadata();
    let first = ProjectStore::create(&path, &meta).await.unwrap();
    first.close().await;

    let error = ProjectStore::create(&path, &meta).await.unwrap_err();
    assert!(matches!(error, StorageError::AlreadyExists(_)));
}

#[tokio::test]
async fn corrupt_file_is_an_error() {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    std::fs::write(&path, b"not sqlite").unwrap();
    assert!(ProjectStore::open(&path).await.is_err());
}

#[tokio::test]
async fn rename_without_metadata_is_corrupt() {
    let dir = private_tempdir();
    let path = dir.path().join("empty.db");
    let empty = ProjectStore::create(&path, &metadata()).await.unwrap();
    empty.close().await;

    // Delete the row to simulate truncation; WAL mode keeps data in the DB.
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(false);
    let pool = sqlx::SqlitePool::connect_with(options).await.unwrap();
    sqlx::query("DELETE FROM project_metadata")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let store = ProjectStore::open(&path).await.unwrap();
    let error = store.rename("new", Utc::now()).await.unwrap_err();
    assert!(matches!(error, StorageError::CorruptData { .. }));
    let error = store.metadata().await.unwrap_err();
    assert!(matches!(error, StorageError::CorruptData { .. }));
}

async fn open_store() -> (tempfile::TempDir, ProjectStore, ProjectMetadata) {
    let dir = private_tempdir();
    let path = dir.path().join("project.db");
    let meta = metadata();
    let store = ProjectStore::create(&path, &meta).await.unwrap();
    (dir, store, meta)
}

#[tokio::test]
async fn scope_rules_persist_and_reject_duplicates() {
    use rustsec_common::{ScopeKind, ScopeSpec};

    let (_dir, store, _meta) = open_store().await;
    let spec = ScopeSpec::parse("*.example.com:443", ScopeKind::Include).unwrap();
    let rule = store.add_scope_rule(spec.clone()).await.unwrap();
    assert_eq!(store.list_scope_rules().await.unwrap(), vec![rule.clone()]);
    assert!(matches!(
        store.add_scope_rule(spec).await,
        Err(StorageError::Duplicate { .. })
    ));
    assert!(store.delete_scope_rule(rule.id).await.unwrap());
    assert!(
        store.list_scope_rules().await.unwrap().is_empty(),
        "deleted scope rule should be gone"
    );
}

#[tokio::test]
async fn private_target_flag_roundtrips() {
    let (_dir, store, _meta) = open_store().await;
    assert!(!store.metadata().await.unwrap().allow_private_targets);
    store.set_allow_private_targets(true).await.unwrap();
    assert!(store.metadata().await.unwrap().allow_private_targets);
}
