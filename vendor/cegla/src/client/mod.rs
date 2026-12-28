//! Client-side utilities for parsing for CGI and CGI-like protocols.

mod error_output;
mod request;
mod response;

pub use error_output::read_error_output;
pub use request::*;
pub use response::*;
