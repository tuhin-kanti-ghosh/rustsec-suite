//! Desktop UI for `RustSec` Suite.
//!
//! The UI is a pure view over `CoreOps` outcomes and `EventBus` events. It never
//! opens a database or blocks on storage work.

mod app;
mod screens;
mod theme;
mod widgets;

pub use app::SuiteApp;
pub use theme::apply_theme;
