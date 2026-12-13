use std::path::Path;

use rustsec_configuration::{
    AppConfig, AppPaths, ConfigError, LogLevel, Theme, load, load_or_create, save,
};

#[test]
fn layout_is_derived_from_the_two_roots() {
    let paths = AppPaths::from_dirs("/tmp/cfg", "/tmp/data");
    assert_eq!(paths.config_file(), Path::new("/tmp/cfg/config.toml"));
    assert_eq!(paths.global_db(), Path::new("/tmp/data/app.db"));
    assert_eq!(paths.projects_dir(), Path::new("/tmp/data/projects"));
    assert_eq!(paths.logs_dir(), Path::new("/tmp/data/logs"));
}

#[test]
fn missing_config_is_created_and_reloaded() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("data"));
    let config = load_or_create(&paths).unwrap();
    assert!(paths.config_file().exists());
    assert_eq!(load(&paths.config_file()).unwrap(), config);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(paths.config_file())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn unknown_fields_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("data"));
    paths.ensure().unwrap();
    std::fs::write(
        paths.config_file(),
        "[proxy]\nlisten_port = 8080\n\n[unexpected]\nvalue = 1\n",
    )
    .unwrap();
    let error = load(&paths.config_file()).unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }));
}

#[test]
fn saves_and_reloads_theme() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("data"));
    let mut config = AppConfig::default();
    config.ui.theme = Theme::Light;
    config.logging.level = LogLevel::Debug;
    save(&paths.config_file(), &config).unwrap();
    assert_eq!(load(&paths.config_file()).unwrap(), config);
}

#[test]
fn invalid_config_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[proxy]\nlisten_host = \"0.0.0.0\"\nlisten_port = 8080\n",
    )
    .unwrap();
    assert!(load(&path).is_err());
}
