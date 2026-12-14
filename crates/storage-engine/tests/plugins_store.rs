use chrono::Utc;
use rustsec_common::{PluginHook, PluginId, PluginInfo, ProjectId};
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

fn info(name: &str) -> PluginInfo {
    PluginInfo {
        id: PluginId::generate(),
        name: name.into(),
        hook: PluginHook::TransformRequestHeaders,
        filename: format!("{name}.wasm"),
        enabled: true,
        created_at: Utc::now(),
    }
}

#[tokio::test]
async fn plugins_roundtrip_enable_and_delete() {
    let (_dir, store) = open_store().await;
    let plugin = info("headers");
    store.insert_plugin(&plugin).await.unwrap();

    let listed = store.list_plugins().await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, "headers");
    assert_eq!(listed[0].hook, PluginHook::TransformRequestHeaders);
    assert!(listed[0].enabled);

    let disabled = store
        .set_plugin_enabled(plugin.id, false)
        .await
        .unwrap()
        .unwrap();
    assert!(!disabled.enabled);

    let deleted = store.delete_plugin(plugin.id).await.unwrap().unwrap();
    assert_eq!(deleted.id, plugin.id);
    assert!(
        store.list_plugins().await.unwrap().is_empty(),
        "deleted plugin should be gone"
    );
    assert!(store.delete_plugin(plugin.id).await.unwrap().is_none());
}
