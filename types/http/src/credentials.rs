//! Which credentials of a request were meant for Ferric.

use http::header::HeaderName;
use typemap_rev::TypeMapKey;

/// `TypeMap` key of the header whose credentials Ferric accepted for this request.
///
/// It belongs in [`HttpContext::extensions`](crate::HttpContext::extensions). A module that sends
/// the request on can tell by it that the header is not for the recipient.
pub struct AcceptedCredentials;

impl TypeMapKey for AcceptedCredentials {
    type Value = HeaderName;
}
