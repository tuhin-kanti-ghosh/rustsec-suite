//! Scope-enforced HTTP/1.1 forward proxy with captured evidence.
//!
//! The listener runs on its own thread and Tokio runtime; see `server`.

mod body;
mod client;
mod error;
mod forward;
mod http;
mod server;

pub use client::{DirectSettings, send_direct};
pub use error::ProxyError;
pub use server::{ProxyCounters, ProxyHandle, ProxySettings};
