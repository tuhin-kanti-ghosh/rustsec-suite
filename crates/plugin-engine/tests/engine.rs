use rustsec_plugins::{PluginError, run_transform_headers};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(path).unwrap()
}

#[test]
fn transform_plugin_appends_header() {
    let wasm = fixture("header_transform.wasm");
    let input =
        r#"{"hook":"transform_request_headers","method":"GET","headers":[["Host","example.com"]]}"#;
    let output = run_transform_headers(&wasm, input).unwrap();
    let value: serde_json::Value = serde_json::from_str(&output).unwrap();
    let headers = value["headers"].as_array().unwrap();
    assert!(
        headers.iter().any(|h| h[0] == "X-Plugin" && h[1] == "ran"),
        "{output}"
    );
}

#[test]
fn garbage_bytes_are_invalid_wasm() {
    let error = run_transform_headers(b"not wasm at all", "{}").unwrap_err();
    assert!(matches!(error, PluginError::InvalidWasm(_)));
}

#[test]
fn infinite_loop_traps_on_fuel() {
    let wasm = fixture("loop_forever.wasm");
    let error = run_transform_headers(&wasm, "{}").unwrap_err();
    assert!(matches!(error, PluginError::Trap(_)), "{error}");
}
