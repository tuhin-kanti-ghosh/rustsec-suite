use rustsec_common::{InterceptConfig, InterceptDirection, InterceptPart, MatchReplaceRule};

#[test]
fn defaults_are_off_and_valid() {
    let config = InterceptConfig::default();
    assert!(!config.requests);
    assert!(!config.responses);
    assert_eq!(config.rules.len(), 0);
    config.validate().unwrap();
}

#[test]
fn empty_search_and_oversized_rules_are_rejected() {
    let mut config = InterceptConfig::default();
    config.rules.push(MatchReplaceRule {
        direction: InterceptDirection::Request,
        part: InterceptPart::Body,
        search: String::new(),
        replacement: "x".into(),
        ..MatchReplaceRule::default()
    });
    assert!(config.validate().is_err());

    let mut config = InterceptConfig::default();
    config.rules.push(MatchReplaceRule {
        search: "x".repeat(5000),
        ..MatchReplaceRule::default()
    });
    assert!(config.validate().is_err());

    let config = InterceptConfig {
        max_body_bytes: 0,
        ..InterceptConfig::default()
    };
    assert!(config.validate().is_err());
}

#[test]
fn enabled_rules_are_filtered_by_direction() {
    let config = InterceptConfig {
        rules: vec![
            MatchReplaceRule {
                direction: InterceptDirection::Request,
                search: "a".into(),
                ..MatchReplaceRule::default()
            },
            MatchReplaceRule {
                direction: InterceptDirection::Response,
                enabled: false,
                search: "b".into(),
                ..MatchReplaceRule::default()
            },
        ],
        ..InterceptConfig::default()
    };
    let request: Vec<_> = config
        .enabled_rules(InterceptDirection::Request)
        .map(|rule| rule.search.as_str())
        .collect();
    assert_eq!(request, ["a"]);
    assert_eq!(
        config.enabled_rules(InterceptDirection::Response).count(),
        0
    );
}
