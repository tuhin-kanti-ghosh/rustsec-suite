#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("invalid plugin wasm: {0}")]
    InvalidWasm(String),
    #[error("plugin trapped: {0}")]
    Trap(String),
    #[error("invalid plugin output: {0}")]
    InvalidOutput(String),
    #[error("plugin engine error: {0}")]
    Engine(String),
}
