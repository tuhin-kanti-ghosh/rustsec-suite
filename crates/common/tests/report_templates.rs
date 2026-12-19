use rustsec_common::{
    DEFAULT_REPORT_TEMPLATE, MAX_REPORT_TEMPLATE_BYTES, MAX_REPORT_TEMPLATE_NAME_CHARS,
    REPORT_TEMPLATE_PLACEHOLDERS, ReportTemplateError, normalize_report_template_name,
    validate_report_template_body,
};

#[test]
fn template_names_are_trimmed_and_bounded() {
    assert_eq!(
        normalize_report_template_name("  Client audit  ").unwrap(),
        "Client audit"
    );
    assert_eq!(
        normalize_report_template_name("").unwrap_err(),
        ReportTemplateError::EmptyName
    );
    assert_eq!(
        normalize_report_template_name(&"x".repeat(MAX_REPORT_TEMPLATE_NAME_CHARS + 1))
            .unwrap_err(),
        ReportTemplateError::NameTooLong {
            max: MAX_REPORT_TEMPLATE_NAME_CHARS
        }
    );
    assert_eq!(
        normalize_report_template_name("bad\nname").unwrap_err(),
        ReportTemplateError::NameControlCharacters
    );
}

#[test]
fn template_bodies_require_findings_and_known_placeholders() {
    assert_eq!(
        validate_report_template_body("   \n").unwrap_err(),
        ReportTemplateError::EmptyBody
    );
    assert_eq!(
        validate_report_template_body(&"x".repeat(MAX_REPORT_TEMPLATE_BYTES + 1)).unwrap_err(),
        ReportTemplateError::BodyTooLarge {
            max: MAX_REPORT_TEMPLATE_BYTES
        }
    );
    assert_eq!(
        validate_report_template_body("<p>{{findings</p>").unwrap_err(),
        ReportTemplateError::UnclosedPlaceholder { offset: 3 }
    );
    assert_eq!(
        validate_report_template_body("{{}} {{findings}}").unwrap_err(),
        ReportTemplateError::InvalidPlaceholder { offset: 0 }
    );
    assert_eq!(
        validate_report_template_body("{{Project}} {{findings}}").unwrap_err(),
        ReportTemplateError::InvalidPlaceholder { offset: 0 }
    );
    assert_eq!(
        validate_report_template_body("{{findings}} {{secret}}").unwrap_err(),
        ReportTemplateError::UnknownPlaceholder {
            name: "secret".into()
        }
    );
    assert_eq!(
        validate_report_template_body("<p>No placeholders</p>").unwrap_err(),
        ReportTemplateError::MissingFindingsPlaceholder
    );

    let valid = "<style>@media{.a{color:red}}</style>{{ project_name }} {{ findings }}";
    assert!(validate_report_template_body(valid).is_ok());
}

#[test]
fn built_in_template_is_valid_and_documents_every_placeholder() {
    validate_report_template_body(DEFAULT_REPORT_TEMPLATE).unwrap();
    for placeholder in REPORT_TEMPLATE_PLACEHOLDERS {
        assert!(
            DEFAULT_REPORT_TEMPLATE.contains(&format!("{{{{{placeholder}}}}}")),
            "built-in template is missing {placeholder}"
        );
    }
}
