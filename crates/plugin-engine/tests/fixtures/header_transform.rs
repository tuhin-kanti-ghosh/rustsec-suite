use std::io::{Read, Write};

fn main() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&input).unwrap();
    if let Some(headers) = value.get_mut("headers").and_then(|h| h.as_array_mut()) {
        headers.push(serde_json::json!(["X-Plugin", "ran"]));
    }
    print!("{}", serde_json::to_string(&value).unwrap());
    let _ = std::io::stdout().flush();
}
