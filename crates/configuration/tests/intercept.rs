use rustsec_common::{InterceptDirection, InterceptPart, MatchReplaceRule};
use rustsec_configuration::{AppConfig, AppPaths, load, save};

#[test]
fn intercept_settings_default_to_off_and_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_dirs(dir.path().join("cfg"), dir.path().join("data"));
    let mut config = AppConfig::default();
    assert!(!config.proxy.intercept.requests);
    assert!(!config.proxy.intercept.responses);

    config.proxy.intercept.requests = true;
    config.proxy.intercept.rules.push(MatchReplaceRule {
        enabled: true,
        direction: InterceptDirection::Response,
        part: InterceptPart::Body,
        search: "secret".into(),
        replacement: "redacted".into(),
    });
    save(&paths.config_file(), &config).unwrap();
    let loaded = load(&paths.config_file()).unwrap();
    assert_eq!(loaded, config);
}

#[test]
fn intercept_rule_without_search_text_is_rejected() {
    let mut config = AppConfig::default();
    config.proxy.intercept.rules.push(MatchReplaceRule {
        search: String::new(),
        ..MatchReplaceRule::default()
    });
    assert!(config.validate().is_err());
}
