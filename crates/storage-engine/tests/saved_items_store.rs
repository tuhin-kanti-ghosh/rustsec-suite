use chrono::Utc;
use rustsec_common::{
    AuthProfile, AuthProfileId, DirectRequest, HeaderField, IntruderAttack, IntruderAttackId,
    IntruderMode, ProjectId, SavedRequest, SavedRequestId,
};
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

fn timestamp() -> chrono::DateTime<Utc> {
    chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap_or_else(Utc::now)
}

fn header(name: &str, value: &[u8]) -> HeaderField {
    HeaderField {
        name: name.into(),
        value: value.to_vec(),
    }
}

fn request(body: Vec<u8>) -> DirectRequest {
    DirectRequest {
        scheme: "https".into(),
        host: "example.com".into(),
        port: 8443,
        method: "POST".into(),
        origin_form: "/api/{{payload}}".into(),
        headers: vec![
            header("Authorization", b"Bearer secret"),
            header("X-Raw", b"caf\xc3\xa9"),
        ],
        body,
    }
}

fn saved(name: &str, auth_profile_id: Option<AuthProfileId>) -> SavedRequest {
    SavedRequest {
        id: SavedRequestId::generate(),
        name: name.into(),
        request: request(vec![0x00, 0xff, b'o', b'k']),
        auth_profile_id,
        created_at: timestamp(),
    }
}

fn attack(name: &str, auth_profile_id: Option<AuthProfileId>) -> IntruderAttack {
    IntruderAttack {
        id: IntruderAttackId::generate(),
        name: name.into(),
        template: request(b"user={{payload}}&role={{payload}}".to_vec()),
        mode: IntruderMode::Pitchfork,
        payload_sets: vec![vec!["alice".into(), "bob".into()], vec!["user".into()]],
        auth_profile_id,
        created_at: timestamp(),
    }
}

#[tokio::test]
async fn saved_requests_roundtrip_binary_body_and_reject_duplicates() {
    let (_dir, store) = open_store().await;
    let first = saved("login", None);
    store.insert_saved_request(&first).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let second = saved("search", None);
    store.insert_saved_request(&second).await.unwrap();

    let listed = store.list_saved_requests().await.unwrap();
    assert_eq!(listed, vec![first.clone(), second.clone()]);
    assert_eq!(listed[0].request.body, vec![0x00, 0xff, b'o', b'k']);
    assert_eq!(
        listed[0].request.headers,
        vec![
            header("Authorization", b"Bearer secret"),
            header("X-Raw", b"caf\xc3\xa9")
        ]
    );

    let duplicate = saved("login", None);
    assert!(matches!(
        store.insert_saved_request(&duplicate).await,
        Err(StorageError::Duplicate {
            context: "saved request"
        })
    ));

    assert!(store.delete_saved_request(first.id).await.unwrap());
    assert!(!store.delete_saved_request(first.id).await.unwrap());
    assert_eq!(store.list_saved_requests().await.unwrap(), vec![second]);
}

#[tokio::test]
async fn intruder_attacks_roundtrip_mode_and_payload_sets() {
    let (_dir, store) = open_store().await;
    let first = attack("login-fuzz", None);
    store.insert_intruder_attack(&first).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let mut second = attack("cors", None);
    second.mode = IntruderMode::ClusterBomb;
    second.payload_sets = vec![vec!["a".into(), "b".into()], vec!["1".into(), "2".into()]];
    store.insert_intruder_attack(&second).await.unwrap();

    let listed = store.list_intruder_attacks().await.unwrap();
    assert_eq!(listed, vec![first.clone(), second.clone()]);
    assert_eq!(listed[0].mode, IntruderMode::Pitchfork);
    assert_eq!(
        listed[0].payload_sets,
        vec![
            vec!["alice".to_owned(), "bob".to_owned()],
            vec!["user".to_owned()]
        ]
    );
    assert_eq!(listed[1].mode, IntruderMode::ClusterBomb);

    let duplicate = attack("login-fuzz", None);
    assert!(matches!(
        store.insert_intruder_attack(&duplicate).await,
        Err(StorageError::Duplicate {
            context: "intruder attack"
        })
    ));

    assert!(store.delete_intruder_attack(first.id).await.unwrap());
    assert!(!store.delete_intruder_attack(first.id).await.unwrap());
    assert_eq!(store.list_intruder_attacks().await.unwrap(), vec![second]);
}

#[tokio::test]
async fn deleting_an_auth_profile_clears_saved_references() {
    let (_dir, store) = open_store().await;
    let profile = AuthProfile {
        id: AuthProfileId::generate(),
        name: "staging".into(),
        headers: vec![header("Authorization", b"Bearer staging")],
        created_at: timestamp(),
    };
    store.insert_auth_profile(&profile).await.unwrap();

    let request = saved("with-auth", Some(profile.id));
    store.insert_saved_request(&request).await.unwrap();
    let attack = attack("with-auth", Some(profile.id));
    store.insert_intruder_attack(&attack).await.unwrap();

    assert!(store.delete_auth_profile(profile.id).await.unwrap());
    assert_eq!(
        store.list_saved_requests().await.unwrap()[0].auth_profile_id,
        None
    );
    assert_eq!(
        store.list_intruder_attacks().await.unwrap()[0].auth_profile_id,
        None
    );
}
