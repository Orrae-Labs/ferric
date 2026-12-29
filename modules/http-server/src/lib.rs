//! HTTP server module for Ferric.
//!
//! Provides the core HTTP serving functionality including:
//! - TCP/TLS listener management
//! - Request handling with pipeline execution
//! - Configuration resolution via three-stage resolver
//! - Pipeline stages: `ClientIpFromHeaderStage`, `HttpsRedirectStage`

mod client_auth;
mod config;

mod handler;
mod loader;
mod server;
mod stages;
mod tls_auto;
mod util;
mod validator;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::config::resolver::ThreeStageResolver;
    pub use crate::config::trace::HttpTraceSettings;
    pub use crate::handler::{ConnectionSecurity, RequestHandlerInput, Upload, request_handler};
    pub use crate::stages::{ClientIpFromHeaderStage, HttpsRedirectStage};
    pub use crate::util::canonicalize_url::canonicalize_path;
}

pub use loader::BasicHttpModuleLoader;
