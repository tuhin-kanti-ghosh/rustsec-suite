//! SQLite persistence for the global project registry and per-project data.

mod auth_profiles;
mod error;
mod global;
mod history;
mod intruder;
mod notes;
mod plugins;
mod pool;
mod project;
mod report_templates;
mod saved;
mod scanner_store;
mod time;
mod ws_frames;

pub use error::StorageError;
pub use global::GlobalStore;
pub use history::BODY_SPILL_THRESHOLD;
pub use project::{ProjectMetadata, ProjectStore};
