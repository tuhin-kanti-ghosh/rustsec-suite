use chrono::{Duration, Utc};
use rustsec_common::{ProjectId, ProjectSummary};
use rustsec_storage::GlobalStore;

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

fn summary(name: &str, path: &std::path::Path) -> ProjectSummary {
    ProjectSummary {
        id: ProjectId::generate(),
        name: name.into(),
        description: String::new(),
        path: path.to_path_buf(),
        created_at: Utc::now(),
        last_opened_at: None,
    }
}

#[tokio::test]
async fn registry_roundtrip_and_ordering() {
    let dir = private_tempdir();
    let store = GlobalStore::open(&dir.path().join("app.db")).await.unwrap();
    let a = summary("alpha", &dir.path().join("a.db"));
    let mut b = summary("beta", &dir.path().join("b.db"));
    b.created_at = a.created_at + Duration::seconds(1);

    store.upsert(&a).await.unwrap();
    store.upsert(&b).await.unwrap();

    let rows = store.list_recent(10).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, b.id);
    let found = store.find(a.id).await.unwrap().unwrap();
    assert_eq!(found.name, "alpha");

    store
        .touch(b.id, Utc::now() + Duration::seconds(1))
        .await
        .unwrap();
    let rows = store.list_recent(10).await.unwrap();
    assert_eq!(rows[0].id, b.id);
    assert!(rows[0].last_opened_at.is_some());
    store.close().await;
}

#[tokio::test]
async fn upsert_does_not_erase_last_opened() {
    let dir = private_tempdir();
    let store = GlobalStore::open(&dir.path().join("app.db")).await.unwrap();
    let project = summary("alpha", &dir.path().join("a.db"));
    store.upsert(&project).await.unwrap();
    let opened_at = Utc::now();
    assert!(store.touch(project.id, opened_at).await.unwrap());

    store.upsert(&project).await.unwrap();
    let found = store.find(project.id).await.unwrap().unwrap();
    assert_eq!(
        found.last_opened_at.map(|at| at.timestamp_millis()),
        Some(opened_at.timestamp_millis())
    );
}

#[tokio::test]
async fn rename_and_missing_touch_are_reported() {
    let dir = private_tempdir();
    let store = GlobalStore::open(&dir.path().join("app.db")).await.unwrap();
    let project = summary("alpha", &dir.path().join("a.db"));
    store.upsert(&project).await.unwrap();

    assert!(store.rename(project.id, "renamed").await.unwrap());
    assert_eq!(
        store.find(project.id).await.unwrap().unwrap().name,
        "renamed"
    );
    let missing = ProjectId::generate();
    assert!(!store.rename(missing, "nope").await.unwrap());
    assert!(!store.touch(missing, Utc::now()).await.unwrap());
    assert!(store.find(missing).await.unwrap().is_none());
}

#[tokio::test]
async fn corrupt_file_is_an_error() {
    let dir = private_tempdir();
    let path = dir.path().join("app.db");
    std::fs::write(&path, b"not sqlite at all").unwrap();
    assert!(GlobalStore::open(&path).await.is_err());
    // The file must not be overwritten by a failed open.
    assert_eq!(std::fs::read(&path).unwrap(), b"not sqlite at all");
}

#[tokio::test]
async fn disabled_open_limit_still_returns_rows() {
    let dir = private_tempdir();
    let store = GlobalStore::open(&dir.path().join("app.db")).await.unwrap();
    store
        .upsert(&summary("alpha", &dir.path().join("a.db")))
        .await
        .unwrap();
    assert_eq!(store.list_recent(0).await.unwrap().len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn database_file_is_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = private_tempdir();
    let path = dir.path().join("app.db");
    let store = GlobalStore::open(&path).await.unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    store.close().await;
}
