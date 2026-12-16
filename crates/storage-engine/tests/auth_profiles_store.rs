use chrono::Utc;
use rustsec_common::{AuthProfile, AuthProfileId, HeaderField, ProjectId};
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

fn profile(name: &str) -> AuthProfile {
    AuthProfile {
        id: AuthProfileId::generate(),
        name: name.into(),
        headers: vec![
            HeaderField {
                name: "Authorization".into(),
                value: format!("Bearer {name}-token").into_bytes(),
            },
            HeaderField {
                name: "X-Obs-Text".into(),
                value: b"caf\xc3\xa9".to_vec(),
            },
        ],
        created_at: chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .unwrap_or_else(Utc::now),
    }
}

#[tokio::test]
async fn auth_profiles_roundtrip_and_reject_duplicate_names() {
    let (_dir, store) = open_store().await;
    let first = profile("staging");
    store.insert_auth_profile(&first).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let second = profile("prod");
    store.insert_auth_profile(&second).await.unwrap();

    let listed = store.list_auth_profiles().await.unwrap();
    assert_eq!(listed, vec![first.clone(), second.clone()]);

    let found = store.auth_profile(first.id).await.unwrap().unwrap();
    assert_eq!(found, first);
    assert!(
        store
            .auth_profile(AuthProfileId::generate())
            .await
            .unwrap()
            .is_none()
    );

    let duplicate = profile("staging");
    assert!(matches!(
        store.insert_auth_profile(&duplicate).await,
        Err(StorageError::Duplicate {
            context: "auth profile"
        })
    ));

    assert!(store.delete_auth_profile(first.id).await.unwrap());
    assert!(!store.delete_auth_profile(first.id).await.unwrap());
    assert_eq!(store.list_auth_profiles().await.unwrap(), vec![second]);
}
