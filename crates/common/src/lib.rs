//! Domain types shared by every crate. This crate has no workspace dependencies.

pub mod fs;
pub mod ids;
pub mod project;

pub use fs::{create_private_dir, ensure_private_dir, write_private_file_atomic};
pub use ids::{IdParseError, ProjectId};
pub use project::{
    MAX_DESCRIPTION_CHARS, MAX_NAME_CHARS, NameError, NewProject, ProjectSummary,
    normalize_description, normalize_project_name, slugify,
};
