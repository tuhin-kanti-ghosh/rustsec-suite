//! Local CA management and TLS interception configuration.
//!
//! The CA key never leaves this crate: callers receive rustls configs and
//! minted certificates, never raw key bytes beyond load/generate.

mod authority;
mod ca;
mod error;

pub use authority::{InterceptionAuthority, upstream_client_config};
pub use ca::{CaMaterial, ca_status, certificate_pem, generate_ca, load_ca};
pub use error::TlsError;
