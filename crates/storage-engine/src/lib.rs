//! SQLite persistence for the global project registry and per-project data.

mod error;
mod global;
mod history;
mod intruder;
mod notes;
mod pool;
mod project;
mod scanner_store;
mod time;

pub use error::StorageError;
pub use global::GlobalStore;
pub use project::{ProjectMetadata, ProjectStore};
