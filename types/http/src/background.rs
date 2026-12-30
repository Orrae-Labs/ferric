//! Requests that run after the client has its answer.
//!
//! A stage can answer a client at once and still have work for the stages after
//! it, such as the refresh of a stored response. It sets [`HttpContext::background`],
//! and the HTTP server runs that request without a client.

use http_body_util::{BodyExt, Empty};

use crate::HttpContext;
use crate::connection::remove_body_framing;
use crate::credentials::AcceptedCredentials;
use crate::trace_context::TraceContextKey;

/// A request for the HTTP server to run in the background.
///
/// The run begins with the stage that asked for it, and ends when the inverse pass
/// is back there. The response is then dropped. The stages before it don't run again:
/// they have already let the request pass, and changed it.
pub struct BackgroundRequest {
    /// The [name](ferric_core::pipeline::Stage::name) of the stage that asks.
    pub stage: &'static str,
    pub context: HttpContext,
}

impl HttpContext {
    /// The context for a `GET` of the page that this request is for, on behalf of
    /// the same client. `None` when there is no request.
    ///
    /// The body stays with this request, because content has no meaning in a `GET`
    /// (RFC 9110 section 9.3.1). Of the extensions it has only what stages later in
    /// the pipeline read.
    #[must_use]
    pub fn background_get(&self) -> Option<Self> {
        let request = self.req.as_ref()?;
        let body = Empty::new().map_err(|error| match error {}).boxed_unsync();
        let mut get = http::Request::new(body);
        *get.uri_mut() = request.uri().clone();
        *get.version_mut() = request.version();
        get.headers_mut().clone_from(request.headers());
        remove_body_framing(get.headers_mut());

        let mut context = Self {
            req: Some(get),
            res: None,
            events: self.events.clone(),
            configuration: self.configuration.clone(),
            configuration_id: self.configuration_id,
            hostname: self.hostname.clone(),
            matched_host: self.matched_host.clone(),
            variables: self.variables.clone(),
            previous_error: self.previous_error,
            original_uri: self.original_uri.clone(),
            routing_uri: self.routing_uri.clone(),
            encrypted: self.encrypted,
            local_address: self.local_address,
            listener_port: self.listener_port,
            remote_address: self.remote_address,
            peer_address: self.peer_address,
            auth_user: self.auth_user.clone(),
            https_port: self.https_port,
            hide_server: self.hide_server,
            waits_for_backend: false,
            background: None,
            extensions: typemap_rev::TypeMap::new(),
        };
        if let Some(trace_context) = self.get::<TraceContextKey>() {
            context.insert::<TraceContextKey>(trace_context.clone());
        }
        // Without it, a proxy would hand the credentials on.
        if let Some(header) = self.get::<AcceptedCredentials>() {
            context.insert::<AcceptedCredentials>(header.clone());
        }
        #[cfg(feature = "mtls")]
        if let Some(certificates) = self.get::<crate::mtls::MtlsCertificates>() {
            context.insert::<crate::mtls::MtlsCertificates>(crate::mtls::MtlsCertificates(
                certificates.0.clone(),
            ));
        }
        Some(context)
    }
}

#[cfg(test)]
mod tests {
    use http::{Method, header};

    use super::*;

    // Requirement: the background request is for the same page and client. A proxy
    // removes the credentials that Ferric checked itself, so it has to know them,
    // and the request has no body.
    #[test]
    fn a_background_get_keeps_the_identity_of_the_request() {
        let body = Empty::new().map_err(|error| match error {}).boxed_unsync();
        let request = http::Request::builder()
            .method(Method::HEAD)
            .uri("/page")
            .header(header::AUTHORIZATION, "Basic eDp5")
            .header(header::CONTENT_LENGTH, "4")
            .body(body)
            .unwrap();
        let mut ctx = HttpContext {
            req: Some(request),
            auth_user: Some("x".to_owned()),
            ..HttpContext::default()
        };
        ctx.insert::<AcceptedCredentials>(header::AUTHORIZATION);

        let background = ctx.background_get().unwrap();
        assert_eq!(background.auth_user.as_deref(), Some("x"));
        assert_eq!(
            background.get::<AcceptedCredentials>(),
            Some(&header::AUTHORIZATION)
        );
        let get = background.req.unwrap();
        assert_eq!((get.method(), get.uri().path()), (&Method::GET, "/page"));
        assert_eq!(get.headers()[header::AUTHORIZATION], "Basic eDp5");
        assert!(!get.headers().contains_key(header::CONTENT_LENGTH));
        assert!(HttpContext::default().background_get().is_none());
    }
}
