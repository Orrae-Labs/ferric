//! Forwarded authentication pipeline stage.

use std::net::IpAddr;
use std::sync::Arc;

use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::HttpContext;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::cgi::reads_as;
use ferric_http::client_ip::{CLIENT_ADDRESS_HEADERS, ClientIpFromHeaderConfig};
use ferric_http::field_list::append_list_element;
use ferric_http::span::HttpContextSpanExt;
use ferric_observability::{Event, LogAttributeValue, LogEvent, LogLevel, TraceAttributeValue};
use http::Request;
use http_body_util::{BodyExt, Empty};
use typemap_rev::TypeMapKey;

use crate::client::{ConnectionError, ForwardedAuthClient, TrackedBody};
use crate::config::{
    ForwardedAuthConfig, copy_headers_in_scope, parse_forwarded_auth_from_context,
};
use crate::{ConnpoolItem, ConnpoolKey, ProxyBody};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ForwardedAuthenticationStage {
    client: Arc<ForwardedAuthClient>,
}

/// Headers that describe the original request. Ferric sets the first four itself. Some auth
/// backends prefer the others, which `request_header` can set.
const ORIGINAL_REQUEST_HEADERS: &[&str] = &[
    "x-forwarded-host",
    "x-forwarded-proto",
    "x-forwarded-uri",
    "x-forwarded-method",
    "x-original-url",
    "x-original-uri",
    "x-original-method",
    "x-rewrite-url",
];

impl ForwardedAuthenticationStage {
    pub(crate) const fn new(client: Arc<ForwardedAuthClient>) -> Self {
        Self { client }
    }

    fn client_ip_from_header_enabled(ctx: &HttpContext) -> bool {
        ClientIpFromHeaderConfig::resolve_from_context(ctx).is_some_and(|s| {
            ctx.remote_address
                .is_some_and(|a| s.is_trusted_proxy(a.ip()))
        })
    }

    fn set_x_forwarded_for(headers: &mut http::HeaderMap, client_ip_str: &str) {
        if let Ok(hv) = http::HeaderValue::from_str(client_ip_str) {
            headers.insert("x-forwarded-for", hv);
        }
    }

    fn append_x_forwarded_for(headers: &mut http::HeaderMap, client_ip_str: &str) {
        append_list_element(
            headers,
            http::HeaderName::from_static("x-forwarded-for"),
            client_ip_str,
        );
    }

    /// Copies the client's headers that describe the request, not its body, with every line of
    /// a repeated header, so that the backend decides on the same values as the upstream sees.
    fn copy_client_headers(client_headers: &http::HeaderMap, headers: &mut http::HeaderMap) {
        for (name, value) in client_headers {
            // The auth request has no body, and goes to another host.
            if name.as_str().starts_with("content-") || name == http::header::HOST {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }

        // HTTP/2 can split `Cookie`, but HTTP/1 allows only one line (RFC 9113 section 8.2.3).
        let cookies: Vec<&[u8]> = headers
            .get_all(http::header::COOKIE)
            .iter()
            .map(http::HeaderValue::as_bytes)
            .collect();
        if cookies.len() > 1
            && let Ok(joined) = http::HeaderValue::from_bytes(&cookies.join(&b"; "[..]))
        {
            headers.insert(http::header::COOKIE, joined);
        }
    }

    /// Removes the headers in `names`, and headers such as `X_Forwarded_Uri` that the auth
    /// backend can read as one of them.
    fn remove_client_headers(headers: &mut http::HeaderMap, names: &[&str]) {
        let from_client: Vec<http::HeaderName> = headers
            .keys()
            .filter(|name| names.iter().any(|other| reads_as(name, other)))
            .cloned()
            .collect();
        for name in from_client {
            headers.remove(name);
        }
    }

    fn set_forwarded(
        headers: &mut http::HeaderMap,
        client_ip: IpAddr,
        proto: &'static str,
        local_ip: IpAddr,
    ) {
        let element = Self::build_forwarded_element(client_ip, proto, local_ip);
        if let Ok(hv) = http::HeaderValue::from_str(&element) {
            headers.insert("forwarded", hv);
        }
    }

    fn append_forwarded(
        headers: &mut http::HeaderMap,
        client_ip: IpAddr,
        proto: &'static str,
        local_ip: IpAddr,
    ) {
        let element = Self::build_forwarded_element(client_ip, proto, local_ip);
        append_list_element(
            headers,
            http::HeaderName::from_static("forwarded"),
            &element,
        );
    }

    fn build_forwarded_element(client_ip: IpAddr, proto: &str, local_ip: IpAddr) -> String {
        format!(
            "for={};proto={proto};by={}",
            forwarded_node(client_ip),
            forwarded_node(local_ip)
        )
    }

    fn build_auth_request(
        ctx: &HttpContext,
        config: &ForwardedAuthConfig,
    ) -> Result<Request<ProxyBody>, Box<dyn std::error::Error>> {
        let original_request = ctx.req.as_ref().ok_or("No request in context")?;

        // A `location` strips its prefix from the request URI, and a rewrite can
        // change it. The backend decides about the URI that the client asked for.
        let original_uri = ctx
            .original_uri
            .as_ref()
            .unwrap_or_else(|| original_request.uri());
        let path = original_uri.path();
        let query = original_uri.query().map_or_default(|q| format!("?{q}"));
        let auth_uri = if config.append_uri {
            format!("{}{}{}", config.backend_url, path, query)
        } else {
            config.backend_url.clone()
        };
        let auth_uri: http::Uri = auth_uri
            .parse()
            .map_err(|error| format!("invalid backend URL '{auth_uri}': {error}"))?;

        let body = Empty::<bytes::Bytes>::new().map_err(|e| match e {});
        let mut auth_request = Request::new(body.boxed_unsync());
        *auth_request.uri_mut() = auth_uri;
        auth_request.method_mut().clone_from(&config.method);
        let headers = auth_request.headers_mut();
        Self::copy_client_headers(original_request.headers(), headers);
        let from_trusted_proxy = Self::client_ip_from_header_enabled(ctx);
        // The backend trusts these headers, and Ferric has no value of its own
        // for some of them on every listener (a Unix socket has no addresses).
        Self::remove_client_headers(headers, ORIGINAL_REQUEST_HEADERS);
        if !from_trusted_proxy {
            Self::remove_client_headers(headers, &CLIENT_ADDRESS_HEADERS);
        }
        if let Some(host) = original_request.headers().get(http::header::HOST) {
            headers.insert("x-forwarded-host", host.clone());
        }

        // `request_header` comes after `X-Forwarded-Host`, so that it can change
        // it. The forwarding headers below replace what it sets.
        for name in &config.headers_to_remove {
            headers.remove(name);
        }
        for (name, value) in &config.headers_to_replace {
            headers.insert(name.clone(), http::HeaderValue::from_str(value)?);
        }
        for action in &config.headers_to_add {
            let (name, value) = action;
            headers.append(name.clone(), http::HeaderValue::from_str(value)?);
        }
        if !headers.contains_key(http::header::HOST) {
            headers.insert(http::header::HOST, backend_host(&config.backend_url)?);
        }

        let client_ip = ctx.remote_address.map(|a| a.ip());
        let local_ip = ctx.local_address.map(|a| a.ip());
        let proto = if ctx.encrypted { "https" } else { "http" };
        // Only inject forwarded headers when both local and remote addresses
        // are known (not the case for Unix socket listeners).
        if let (Some(client_ip), Some(local_ip)) = (client_ip, local_ip) {
            let client_ip_str = client_ip.to_string();
            if from_trusted_proxy {
                Self::append_x_forwarded_for(headers, &client_ip_str);
                Self::append_forwarded(headers, client_ip, proto, local_ip);
            } else {
                Self::set_x_forwarded_for(headers, &client_ip_str);
                Self::set_forwarded(headers, client_ip, proto, local_ip);
            }
            headers.insert(
                http::HeaderName::from_static("x-real-ip"),
                http::HeaderValue::from_str(&client_ip_str)?,
            );
        }
        headers.insert(
            http::header::HeaderName::from_static("x-forwarded-proto"),
            http::header::HeaderValue::from_static(proto),
        );
        headers.insert(
            http::header::HeaderName::from_static("x-forwarded-uri"),
            http::header::HeaderValue::from_str(&format!("{path}{query}"))?,
        );
        headers.insert(
            http::header::HeaderName::from_static("x-forwarded-method"),
            http::header::HeaderValue::from_str(original_request.method().as_str())?,
        );

        ferric_http::connection::remove_connection_headers(headers);
        headers.insert(
            http::header::CONNECTION,
            http::header::HeaderValue::from_static("keep-alive"),
        );

        ferric_http::connection::remove_body_framing(headers);

        Ok(auth_request)
    }

    /// Send the authentication request and handle the response.
    ///
    /// # Errors
    ///
    /// Returns an error when the pooled item holds no connection, or the original request is
    /// gone when copying headers after a successful authentication.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    #[expect(
        clippy::significant_drop_tightening,
        reason = "`conn_item` goes back to the pool after the auth response, or moves into its body; before that, the connection is still busy"
    )]
    async fn send_auth_request(
        &self,
        ctx: &mut HttpContext,
        config: &ForwardedAuthConfig,
        copied: &mut Vec<http::HeaderName>,
    ) -> Result<StageOutcome, PipelineError> {
        let auth_request = match Self::build_auth_request(ctx, config) {
            Ok(req) => req,
            Err(e) => {
                respond_internal_error(
                    ctx,
                    format!("fauth: failed to build auth request: {e}"),
                    "Forwarded auth failed to build request",
                    e.to_string(),
                );
                return Ok(StageOutcome::Stop);
            }
        };

        let pool_key = ConnpoolKey::new(config);

        let mut conn_item = match self
            .client
            .get_connection(&pool_key, config.connection_limit, config.idle_timeout)
            .await
        {
            Ok(conn) => conn,
            Err(error @ ConnectionError::Busy) => {
                respond_error(
                    ctx,
                    503,
                    format!("fauth: failed to get connection: {error}"),
                    "Forwarded auth has no free connection",
                    error.to_string(),
                );
                return Ok(StageOutcome::Stop);
            }
            Err(e @ (ConnectionError::TimedOut | ConnectionError::Failed(_))) => {
                respond_internal_error(
                    ctx,
                    format!("fauth: failed to get connection: {e}"),
                    "Forwarded auth failed to get connection",
                    e.to_string(),
                );
                return Ok(StageOutcome::Stop);
            }
        };

        let send_result = conn_item
            .inner_mut()
            .as_mut()
            .ok_or_else(|| PipelineError::custom("Forwarded auth connection is not available"))?
            .client
            .send_request(auth_request)
            .await;
        match send_result {
            Ok(auth_response) if auth_response.status().is_success() => {
                on_auth_success(ctx, config, &auth_response, copied)?;
                Ok(StageOutcome::Continue)
            }
            Ok(auth_response) => {
                on_auth_failure(ctx, config, auth_response, conn_item);
                Ok(StageOutcome::Stop)
            }
            Err(e) => {
                respond_internal_error(
                    ctx,
                    format!("fauth: auth request failed: {e}"),
                    "Forwarded auth request failed",
                    e.to_string(),
                );
                Ok(StageOutcome::Stop)
            }
        }
    }
}

/// The `Host` for the auth backend: the host and the port of its URL, without user information
/// (RFC 9112 section 3.2).
///
/// # Errors
///
/// Returns an error when the URL is invalid or has no host.
fn backend_host(backend_url: &str) -> Result<http::HeaderValue, Box<dyn std::error::Error>> {
    let uri: http::Uri = backend_url.parse()?;
    let authority = uri.authority().ok_or("the URL has no host")?.as_str();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    Ok(http::HeaderValue::from_str(host)?)
}

/// A `Forwarded` node (RFC 7239, section 6): an IPv6 address is bracketed and quoted.
fn forwarded_node(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("\"[{ip}]\""),
    }
}

/// Logs an error and answers with a 500.
fn respond_internal_error(
    ctx: &mut HttpContext,
    message: String,
    summary: &'static str,
    error_message: String,
) {
    respond_error(ctx, 500, message, summary, error_message);
}

/// Logs an error and answers with `status`.
fn respond_error(
    ctx: &mut HttpContext,
    status: u16,
    message: String,
    summary: &'static str,
    error_message: String,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Error,
        message,
        summary: summary.into(),
        target: "ferric-http-fauth",
        attributes: vec![("error.message", LogAttributeValue::String(error_message))],
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    ctx.res = Some(ferric_http::HttpResponse::BuiltinError(status, None));
}

/// Copies the configured headers from the auth response into the request and records success.
/// `copied` lists the headers that the backends of this chain have set so far.
///
/// # Errors
///
/// Returns an error when headers must be copied but the context holds no request.
fn on_auth_success<B>(
    ctx: &mut HttpContext,
    config: &ForwardedAuthConfig,
    auth_response: &http::Response<B>,
    copied: &mut Vec<http::HeaderName>,
) -> Result<(), PipelineError> {
    if !config.copy_headers.is_empty() {
        let original_request = ctx
            .req
            .as_mut()
            .ok_or_else(|| PipelineError::custom("No request in context"))?;
        let auth_headers = auth_response.headers();
        let request_headers = original_request.headers_mut();

        for header_name in &config.copy_headers {
            let from_auth = auth_headers.get_all(header_name);
            let has_value = from_auth.iter().next().is_some();
            // The upstream trusts a copied header, so the client's own value must
            // go even when this backend sends none. A value that an earlier
            // backend of the chain sent stays.
            if has_value || !copied.contains(header_name) {
                request_headers.remove(header_name);
            }
            if has_value {
                for header_value in from_auth {
                    request_headers.append(header_name.clone(), header_value.clone());
                }
                copied.push(header_name.clone());
            }
        }
    }

    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Debug,
        message: "fauth: authentication successful".to_string(),
        summary: "Forwarded auth succeeded".into(),
        target: "ferric-http-fauth",
        attributes: Vec::new(),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));

    ctx.get_span_attributes().insert(
        "ferric.fauth.result",
        TraceAttributeValue::StaticStr("success"),
    );
    ctx.get_span_attributes().insert(
        "ferric.fauth.backend_url",
        TraceAttributeValue::String(config.backend_url.clone()),
    );
    let log_fields = custom_access_log_fields(ctx);
    log_fields.insert(
        "ferric.fauth.result".into(),
        CustomAccessLogField::String("success".into()),
    );
    log_fields.insert(
        "ferric.fauth.backend_url".into(),
        CustomAccessLogField::String(config.backend_url.clone()),
    );
    Ok(())
}

/// Removes the client's values of the headers in `copy_headers` that no auth backend has set,
/// and of headers such as `X_Auth_User` that an upstream can read as one of them.
///
/// The same upstream often serves places without authentication, and trusts these headers there
/// as well. This runs after the backends, which may need the client's values.
fn remove_uncopied_headers(
    headers: &mut http::HeaderMap,
    copy_headers: &[http::HeaderName],
    copied: &[http::HeaderName],
) {
    let from_client: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| {
            let is_copied_name = copy_headers
                .iter()
                .any(|copy| reads_as(name, copy.as_str()));
            is_copied_name && !copied.contains(name)
        })
        .cloned()
        .collect();
    for name in from_client {
        headers.remove(name);
    }
}

/// The backend that refused this request, and its answer. The pipeline runs again for
/// `handle_error`, and the backend can count each request as a failed login.
struct RefusedByBackend {
    config: ForwardedAuthConfig,
    status: u16,
    headers: http::HeaderMap,
}

impl TypeMapKey for RefusedByBackend {
    type Value = Self;
}

/// The headers of a refusal that an error page keeps. They tell the client how or when to try
/// again, and a 401 and a 407 need their challenge (RFC 9110 sections 15.5.2 and 15.5.8).
fn headers_for_error_page(refusal: &http::HeaderMap) -> http::HeaderMap {
    let mut kept = http::HeaderMap::new();
    for name in [
        http::header::WWW_AUTHENTICATE,
        http::header::PROXY_AUTHENTICATE,
        http::header::RETRY_AFTER,
    ] {
        for value in refusal.get_all(&name) {
            kept.append(name.clone(), value.clone());
        }
    }
    kept
}

/// Removes the header fields for the connection to the auth backend. The length of the body in
/// front of a transfer coding does not count (RFC 9112 section 6.3), so it goes as well.
fn remove_connection_headers_of_response(headers: &mut http::HeaderMap) {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        headers.remove(http::header::CONTENT_LENGTH);
    }
    ferric_http::connection::remove_connection_fields(headers);
    ferric_http::connection::remove_connection_headers(headers);
}

/// Answers with the auth backend's response (or its status as a built-in error page) and
/// records the failure.
fn on_auth_failure(
    ctx: &mut HttpContext,
    config: &ForwardedAuthConfig,
    mut auth_response: http::Response<hyper::body::Incoming>,
    connection: ConnpoolItem,
) {
    let auth_status = auth_response.status();
    remove_connection_headers_of_response(auth_response.headers_mut());
    if config.intercept_errors {
        let status = auth_status.as_u16();
        let headers = headers_for_error_page(auth_response.headers());
        ctx.res = Some(ferric_http::HttpResponse::BuiltinError(
            status,
            Some(headers.clone()),
        ));
        ctx.insert::<RefusedByBackend>(RefusedByBackend {
            config: config.clone(),
            status,
            headers,
        });
    } else {
        ctx.res = Some(ferric_http::HttpResponse::Custom(auth_response.map(
            |body| {
                TrackedBody::new(body, connection)
                    .map_err(std::io::Error::other)
                    .boxed_unsync()
            },
        )));
    }

    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Info,
        message: format!("fauth: authentication failed with status {auth_status}"),
        summary: "Forwarded auth failed".into(),
        target: "ferric-http-fauth",
        attributes: vec![(
            "http.response.status_code",
            LogAttributeValue::I64(i64::from(auth_status.as_u16())),
        )],
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));

    ctx.get_span_attributes().insert(
        "ferric.fauth.result",
        TraceAttributeValue::StaticStr("failure"),
    );
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(auth_status.as_u16())),
    );
    ctx.get_span_attributes()
        .insert("error.type", TraceAttributeValue::StaticStr("auth_failed"));
    custom_access_log_fields(ctx).insert(
        "ferric.fauth.result".into(),
        CustomAccessLogField::String("failure".into()),
    );
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for ForwardedAuthenticationStage {
    fn name(&self) -> &'static str {
        "forwarded_auth"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::Before("reverse_proxy".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
            // A cache hit ends the pipeline, so a cache in front would answer
            // requests that were never authenticated.
            StageConstraint::Before("cache".to_string()),
            StageConstraint::After("basicauth".to_string()),
            // These answer or limit requests that should not reach the auth
            // backend, or change what it is told about the request.
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::After("https_redirect".to_string()),
            StageConstraint::After("rewrite".to_string()),
            StageConstraint::After("http_response".to_string()),
            StageConstraint::After("abuse_protection".to_string()),
            StageConstraint::After("rate_limit".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("auth_to"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let parsed = parse_forwarded_auth_from_context(ctx)
            .and_then(|configs| Ok((configs, copy_headers_in_scope(ctx)?)));
        let (configs, copy_headers) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                respond_internal_error(
                    ctx,
                    format!("fauth: configuration error: {e}"),
                    "Forwarded auth configuration error",
                    e.to_string(),
                );
                return Ok(StageOutcome::Stop);
            }
        };

        let mut copied = Vec::new();
        for config in &configs {
            if let Some(refusal) = ctx.get::<RefusedByBackend>()
                && refusal.config == *config
            {
                ctx.res = Some(ferric_http::HttpResponse::BuiltinError(
                    refusal.status,
                    Some(refusal.headers.clone()),
                ));
                return Ok(StageOutcome::Stop);
            }
            ctx.waits_for_backend = true;
            let outcome = self.send_auth_request(ctx, config, &mut copied).await;
            ctx.waits_for_backend = false;
            match outcome? {
                StageOutcome::Continue => {}
                StageOutcome::Stop => return Ok(StageOutcome::Stop),
            }
        }
        if let Some(request) = &mut ctx.req {
            remove_uncopied_headers(request.headers_mut(), &copy_headers, &copied);
        }
        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ferric_core::registry::StageRegistry;

    use super::*;

    struct NamedStage(&'static str);

    #[async_trait::async_trait(?Send)]
    impl Stage<HttpContext> for NamedStage {
        fn name(&self) -> &str {
            self.0
        }

        async fn run(&self, _ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    #[test]
    fn authentication_runs_before_the_cache() {
        let registry = StageRegistry::<HttpContext>::new();
        registry.register(|| Arc::new(NamedStage("cache")));
        registry.register(|| {
            Arc::new(ForwardedAuthenticationStage::new(Arc::new(
                ForwardedAuthClient::new(Some(1)),
            )))
        });
        let order: Vec<String> = registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect();
        let position = |name: &str| order.iter().position(|stage| stage == name);
        assert!(position("forwarded_auth") < position("cache"), "{order:?}");
    }

    #[test]
    fn bans_and_rate_limits_run_before_authentication() {
        let registry = StageRegistry::<HttpContext>::new();
        registry.register(|| {
            Arc::new(ForwardedAuthenticationStage::new(Arc::new(
                ForwardedAuthClient::new(Some(1)),
            )))
        });
        registry.register(|| Arc::new(NamedStage("client_ip_from_header")));
        registry.register(|| Arc::new(NamedStage("https_redirect")));
        registry.register(|| Arc::new(NamedStage("rewrite")));
        registry.register(|| Arc::new(NamedStage("http_response")));
        registry.register(|| Arc::new(NamedStage("abuse_protection")));
        registry.register(|| Arc::new(NamedStage("rate_limit")));
        let order: Vec<String> = registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect();
        assert_eq!(order.len(), 7);
        assert_eq!(order.last().unwrap(), "forwarded_auth", "{order:?}");
    }

    #[test]
    fn forwarded_element_quotes_and_brackets_ipv6_nodes_only() {
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        assert_eq!(
            ForwardedAuthenticationStage::build_forwarded_element(v4, "https", v6),
            "for=192.0.2.1;proto=https;by=\"[2001:db8::1]\""
        );
        assert_eq!(
            ForwardedAuthenticationStage::build_forwarded_element(v6, "http", v4),
            "for=\"[2001:db8::1]\";proto=http;by=192.0.2.1"
        );
    }

    fn context(headers: &[(&'static str, &'static str)]) -> HttpContext {
        let mut request = Request::builder().uri("/page?q=1");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut ctx = HttpContext::default();
        ctx.req = Some(
            request
                .body(
                    Empty::<bytes::Bytes>::new()
                        .map_err(|e| match e {})
                        .boxed_unsync(),
                )
                .unwrap(),
        );
        ctx
    }

    fn values(headers: &http::HeaderMap, name: &str) -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    fn auth_config(copy: &[&'static str]) -> ForwardedAuthConfig {
        ForwardedAuthConfig {
            backend_url: "http://auth.example.com/check".to_string(),
            unix_socket: None,
            connection_limit: None,
            idle_timeout: crate::DEFAULT_IDLE_TIMEOUT,
            no_verification: false,
            copy_headers: copy
                .iter()
                .map(|name| http::HeaderName::from_static(name))
                .collect(),
            intercept_errors: false,
            headers_to_add: Vec::new(),
            headers_to_replace: Vec::new(),
            headers_to_remove: Vec::new(),
            append_uri: false,
            method: http::Method::GET,
        }
    }

    fn auth_response(headers: &[(&'static str, &'static str)]) -> http::Response<()> {
        let mut response = http::Response::builder();
        for (name, value) in headers {
            response = response.header(*name, *value);
        }
        response.body(()).unwrap()
    }

    #[test]
    fn an_invalid_url_is_named_in_the_error() {
        let mut config = auth_config(&[]);
        config.backend_url = "http://auth example/".to_string();
        let error =
            ForwardedAuthenticationStage::build_auth_request(&context(&[]), &config).unwrap_err();
        let message = error.to_string();
        assert!(
            message.contains("invalid backend URL 'http://auth example/'"),
            "{message}"
        );
    }

    #[test]
    fn a_client_cannot_set_a_copied_header() {
        let mut ctx = context(&[("remote-user", "admin"), ("remote-groups", "admins")]);
        let config = auth_config(&["remote-user", "remote-groups"]);
        let mut copied = Vec::new();
        on_auth_success(
            &mut ctx,
            &config,
            &auth_response(&[("remote-user", "alice")]),
            &mut copied,
        )
        .unwrap();

        let headers = ctx.req.as_ref().unwrap().headers();
        assert_eq!(values(headers, "remote-user"), ["alice"]);
        assert!(!headers.contains_key("remote-groups"));
    }

    #[test]
    fn a_later_backend_keeps_the_header_of_an_earlier_one() {
        let mut ctx = context(&[("remote-user", "admin")]);
        let config = auth_config(&["remote-user"]);
        let mut copied = Vec::new();
        for response in [
            auth_response(&[("remote-user", "alice")]),
            auth_response(&[]),
        ] {
            on_auth_success(&mut ctx, &config, &response, &mut copied).unwrap();
        }
        let headers = ctx.req.as_ref().unwrap().headers();
        assert_eq!(values(headers, "remote-user"), ["alice"]);
    }

    /// A layer with one `auth_to` directive.
    fn auth_to_layer(
        value: ferric_core::config::ServerConfigurationValue,
        copy: &str,
    ) -> Arc<ferric_core::config::ServerConfigurationBlock> {
        use ferric_core::config::{
            ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
        };

        let block = |name: &str, arg, children| ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    name.to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: vec![arg],
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..Default::default()
        };
        let names = ServerConfigurationValue::String(copy.to_string(), None);
        Arc::new(block("auth_to", value, Some(block("copy", names, None))))
    }

    // Requirement: a client can never set a header that some `auth_to` in scope copies, because
    // the upstream trusts it also where authentication is off.
    #[test]
    fn auth_to_false_still_removes_the_copied_headers() {
        use ferric_core::config::ServerConfigurationValue;

        let mut ctx = context(&[("x-auth-user", "admin"), ("x-other", "kept")]);
        let url = "http://auth.example.com".to_string();
        ctx.configuration.add_layer(auth_to_layer(
            ServerConfigurationValue::String(url, None),
            "X-Auth-User",
        ));
        ctx.configuration.mark_current_skip_noinherit();
        ctx.configuration.add_layer(auth_to_layer(
            ServerConfigurationValue::Boolean(false, None),
            "X-Unused",
        ));
        let stage = ForwardedAuthenticationStage::new(Arc::new(ForwardedAuthClient::new(Some(1))));
        let runtime = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .build()
            .unwrap();
        let ctx = runtime.block_on(async move {
            assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
            ctx
        });
        let headers = ctx.req.as_ref().unwrap().headers();
        assert!(!headers.contains_key("x-auth-user"));
        assert_eq!(values(headers, "x-other"), ["kept"]);
    }

    /// Refuses every request with a 1 MB page, and returns its URL and the
    /// number of connections it got.
    fn refusing_backend() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{BufRead, BufReader, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::clone(&connections);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                accepted.fetch_add(1, Ordering::Relaxed);
                let mut reader = BufReader::new(stream.unwrap());
                std::thread::spawn(move || {
                    let mut line = String::new();
                    while reader.read_line(&mut line).is_ok_and(|length| length > 0) {
                        if line == "\r\n" {
                            let head = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 1000000\r\n\
                                        WWW-Authenticate: Basic realm=\"a\"\r\n\
                                        WWW-Authenticate: Bearer\r\nRetry-After: 7\r\n\
                                        Keep-Alive: timeout=5\r\n\r\n";
                            let page = [head.as_bytes(), &vec![b'x'; 1_000_000]].concat();
                            if reader.get_mut().write_all(&page).is_err() {
                                break;
                            }
                        }
                        line.clear();
                    }
                });
            }
        });
        (url, connections)
    }

    /// Runs the stage for a request and returns the response of the stage.
    #[expect(
        clippy::future_not_send,
        reason = "zincio futures belong to one thread-per-core runtime and never move between threads"
    )]
    async fn respond(client: &Arc<ForwardedAuthClient>, url: &str) -> ferric_http::HttpResponse {
        let mut ctx = context(&[]);
        ctx.configuration.add_layer(auth_to_layer(
            ferric_core::config::ServerConfigurationValue::String(url.to_owned(), None),
            "X-Auth-User",
        ));
        let stage = ForwardedAuthenticationStage::new(Arc::clone(client));
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert!(!ctx.waits_for_backend);
        ctx.res.take().unwrap()
    }

    // Requirement: the timeout of a request can tell that Ferric waits for the auth backend.
    #[test]
    fn a_silent_backend_is_waited_for() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let mut ctx = context(&[]);
                ctx.configuration.add_layer(auth_to_layer(
                    ferric_core::config::ServerConfigurationValue::String(url, None),
                    "X-Auth-User",
                ));
                let client = Arc::new(ForwardedAuthClient::new(None));
                let stage = ForwardedAuthenticationStage::new(client);
                let time = std::time::Duration::from_millis(200);
                let result = zincio::time::timeout(time, stage.run(&mut ctx)).await;
                assert!(result.is_err());
                assert!(ctx.waits_for_backend);
            });
        drop(listener);
    }

    // Requirement: a client that does not read a refusal delays nobody else as
    // long as the limit allows another connection. At the limit, a request
    // waits for a short time only.
    #[test]
    fn a_slow_client_does_not_block_authentication() {
        use ferric_http::HttpResponse;
        use std::sync::atomic::Ordering;

        let (url, connections) = refusing_backend();
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let client = Arc::new(ForwardedAuthClient::new(Some(2)));
                let mut unread = Vec::new();
                for opened in 1..=2 {
                    let response = zincio::time::timeout(
                        std::time::Duration::from_secs(5),
                        respond(&client, &url),
                    )
                    .await
                    .expect("the request waits for the response of another one");
                    assert!(matches!(&response, HttpResponse::Custom(r) if r.status() == 401));
                    assert_eq!(connections.load(Ordering::Relaxed), opened);
                    unread.push(response);
                }

                let response = zincio::time::timeout(
                    std::time::Duration::from_secs(20),
                    respond(&client, &url),
                )
                .await
                .expect("the wait for a connection has no end");
                assert!(matches!(response, HttpResponse::BuiltinError(503, _)));

                // A response that was read frees its connection for the next.
                let Some(HttpResponse::Custom(response)) = unread.pop() else {
                    panic!("no response");
                };
                assert!(!response.headers().contains_key("keep-alive"));
                assert_eq!(
                    response
                        .into_body()
                        .collect()
                        .await
                        .unwrap()
                        .to_bytes()
                        .len(),
                    1_000_000
                );
                let response = respond(&client, &url).await;
                assert!(matches!(&response, HttpResponse::Custom(r) if r.status() == 401));
                assert_eq!(connections.load(Ordering::Relaxed), 2);
            });
    }

    // Requirement: the run for `handle_error` gives the refusal again without a second request to
    // the backend, but asks another backend. Both answers have the challenge of the backend, which
    // a 401 must have (RFC 9110 section 15.5.2), and `Retry-After`.
    #[test]
    fn a_second_run_does_not_ask_the_backend_again() {
        use ferric_core::config::ServerConfigurationValue;
        use ferric_http::HttpResponse;
        use std::sync::atomic::Ordering;

        let intercepting = |url: &str| {
            let mut layer = (*auth_to_layer(
                ServerConfigurationValue::String(url.to_owned(), None),
                "X-A",
            ))
            .clone();
            for entry in Arc::make_mut(&mut layer.directives).values_mut().flatten() {
                if let Some(block) = &mut entry.children {
                    Arc::make_mut(&mut block.directives).insert(
                        "intercept_errors".to_owned(),
                        vec![ferric_core::config::ServerConfigurationDirectiveEntry {
                            args: Vec::new(),
                            children: None,
                            span: None,
                        }],
                    );
                }
            }
            let mut configuration = ferric_core::config::layer::LayeredConfiguration::new();
            configuration.add_layer(Arc::new(layer));
            configuration
        };
        let (url, connections) = refusing_backend();
        let (other_url, other_connections) = refusing_backend();
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                // The unread refusal takes its connection out of use, so each request opens one.
                let client = Arc::new(ForwardedAuthClient::new(None));
                let stage = ForwardedAuthenticationStage::new(client);
                let mut ctx = context(&[]);
                for url in [&url, &url, &other_url] {
                    ctx.configuration = intercepting(url);
                    ctx.res = None;
                    assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
                    let Some(HttpResponse::BuiltinError(401, Some(headers))) = &ctx.res else {
                        panic!("expected a 401 with headers");
                    };
                    assert_eq!(
                        values(headers, "www-authenticate"),
                        ["Basic realm=\"a\"", "Bearer"]
                    );
                    assert_eq!(values(headers, "retry-after"), ["7"]);
                    assert_eq!(headers.len(), 3);
                }
            });
        assert_eq!(connections.load(Ordering::Relaxed), 1);
        assert_eq!(other_connections.load(Ordering::Relaxed), 1);
    }

    // Requirement: a response of the auth backend comes in pieces of at most
    // 64 KiB, so that a client that does not read it holds little memory.
    #[test]
    fn a_refusal_comes_in_pieces_of_64_kib() {
        let (url, _) = refusing_backend();
        zincio::RuntimeBuilder::new()
            .enable_timer(true)
            .build()
            .unwrap()
            .block_on(async move {
                let client = Arc::new(ForwardedAuthClient::new(None));
                let response = respond(&client, &url).await;
                let ferric_http::HttpResponse::Custom(response) = response else {
                    panic!("no response");
                };
                let mut body = response.into_body();
                let (mut received, mut longest) = (0, 0);
                while let Some(frame) = body.frame().await {
                    let length = frame.unwrap().into_data().unwrap().len();
                    received += length;
                    longest = longest.max(length);
                    // The backend fills the socket again.
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                assert_eq!(received, 1_000_000);
                assert!(longest <= 64 * 1024, "{longest}");
            });
    }

    #[test]
    fn only_headers_from_a_backend_stay() {
        let mut ctx = context(&[
            ("remote-user", "alice"),
            ("remote-groups", "admins"),
            // WSGI and similar servers read these as the headers above.
            ("remote_user", "admin"),
            ("remote.groups", "admins"),
            ("remote-users", "kept"),
        ]);
        let headers = ctx.req.as_mut().unwrap().headers_mut();
        let [user, groups] = ["remote-user", "remote-groups"].map(http::HeaderName::from_static);
        remove_uncopied_headers(headers, &[user.clone(), groups], &[user]);
        assert_eq!(values(headers, "remote-user"), ["alice"]);
        assert_eq!(values(headers, "remote-users"), ["kept"]);
        assert_eq!(headers.len(), 2);
    }

    // Requirement: RFC 9110 section 7.6.1, the client gets no field that is only for the connection
    // to the auth backend, neither a well-known one nor one that `Connection` names.
    #[test]
    fn a_refusal_has_no_connection_headers() {
        let mut headers = auth_response(&[
            ("connection", "close, X-Hop"),
            ("connection", "x-other"),
            ("x-hop", "internal"),
            ("x-other", "internal"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "close"),
            ("transfer-encoding", "chunked"),
            ("content-length", "5"),
            ("upgrade", "h2c"),
            ("www-authenticate", "Basic"),
        ])
        .headers()
        .clone();
        remove_connection_headers_of_response(&mut headers);
        let names: Vec<&str> = headers.keys().map(http::HeaderName::as_str).collect();
        assert_eq!(names, ["www-authenticate"]);

        let mut headers = auth_response(&[("content-length", "5")]).headers().clone();
        remove_connection_headers_of_response(&mut headers);
        assert_eq!(values(&headers, "content-length"), ["5"]);
    }

    fn auth_request_headers(ctx: &HttpContext, config: &ForwardedAuthConfig) -> http::HeaderMap {
        ForwardedAuthenticationStage::build_auth_request(ctx, config)
            .unwrap()
            .headers()
            .clone()
    }

    #[test]
    fn the_auth_backend_gets_the_uri_before_prefix_stripping() {
        let mut ctx = context(&[]);
        let mut config = auth_config(&[]);
        config.append_uri = true;
        for (original_uri, sent) in [
            (None, "/page?q=1"),
            (Some("/admin/page?q=1"), "/admin/page?q=1"),
        ] {
            ctx.original_uri = original_uri.map(|uri| uri.parse().unwrap());
            let request = ForwardedAuthenticationStage::build_auth_request(&ctx, &config).unwrap();
            assert_eq!(values(request.headers(), "x-forwarded-uri"), [sent]);
            assert_eq!(
                request.uri().to_string(),
                format!("http://auth.example.com/check{sent}")
            );
        }
    }

    // Requirement: RFC 9112 sections 3.2 and 3.2.1, an HTTP/1 backend gets the path and the query
    // as the request target, and the host of its own URL in `Host`. The host of the client is in
    // `X-Forwarded-Host`. `request_header` can set another `Host`.
    #[test]
    fn an_http1_backend_gets_its_own_host_and_a_path() {
        use std::io::{BufRead, BufReader, Write};

        for (path, configured_host, target) in [
            ("/check", None, "/check?q=1"),
            ("", None, "/?q=1"),
            ("/check", Some("vhost.example"), "/check?q=1"),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap().to_string();
            let backend = std::thread::spawn(move || {
                let mut reader = BufReader::new(listener.accept().unwrap().0);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut head).unwrap() > 0, "{head}");
                }
                let answer = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                reader.get_mut().write_all(answer.as_bytes()).unwrap();
                head
            });

            let mut config = auth_config(&[]);
            config.backend_url = format!("http://user:password@{address}{path}?q=1");
            if let Some(host) = configured_host {
                config
                    .headers_to_replace
                    .push((http::header::HOST, host.to_owned()));
            }
            zincio::RuntimeBuilder::new()
                .enable_timer(true)
                .build()
                .unwrap()
                .block_on(async move {
                    let client = Arc::new(ForwardedAuthClient::new(None));
                    let mut ctx = context(&[("host", "app.example")]);
                    ForwardedAuthenticationStage::new(client)
                        .send_auth_request(&mut ctx, &config, &mut Vec::new())
                        .await
                        .unwrap();
                });

            let head = backend.join().unwrap();
            let mut lines = head.lines();
            assert_eq!(lines.next(), Some(&*format!("GET {target} HTTP/1.1")));
            let hosts: Vec<&str> = lines
                .filter(|line| line.to_ascii_lowercase().contains("host:"))
                .collect();
            let host = configured_host.unwrap_or(&address);
            assert_eq!(hosts.len(), 2, "{head}");
            assert!(hosts.contains(&&*format!("host: {host}")), "{head}");
            assert!(hosts.contains(&"x-forwarded-host: app.example"), "{head}");
        }
    }

    #[test]
    fn repeated_headers_reach_the_auth_backend() {
        let ctx = context(&[
            ("x-role", "admin"),
            ("x-role", "user"),
            ("cookie", "a=1"),
            ("cookie", "session=x"),
        ]);
        let headers = auth_request_headers(&ctx, &auth_config(&[]));
        assert_eq!(values(&headers, "x-role"), ["admin", "user"]);
        assert_eq!(values(&headers, "cookie"), ["a=1; session=x"]);
    }

    // Requirement: the auth request has no body, so it announces none.
    #[test]
    fn the_auth_backend_waits_for_no_body() {
        let ctx = context(&[
            ("content-length", "80"),
            ("transfer-encoding", "chunked"),
            ("trailer", "a"),
            ("expect", "100-continue"),
        ]);
        let headers = auth_request_headers(&ctx, &auth_config(&[]));
        for name in ["content-length", "transfer-encoding", "trailer", "expect"] {
            assert!(values(&headers, name).is_empty(), "{name}");
        }
    }

    // Requirement: RFC 9110 section 7.6.1, the auth backend gets no header that is for the
    // connection of the client.
    #[test]
    fn the_auth_backend_gets_no_connection_headers() {
        let ctx = context(&[
            ("connection", "upgrade"),
            ("keep-alive", "timeout=5"),
            ("proxy-connection", "keep-alive"),
            ("te", "trailers"),
            ("upgrade", "websocket"),
            ("upgrade-insecure-requests", "1"),
        ]);
        let headers = auth_request_headers(&ctx, &auth_config(&[]));
        assert_eq!(values(&headers, "connection"), ["keep-alive"]);
        assert_eq!(values(&headers, "upgrade-insecure-requests"), ["1"]);
        for name in ["keep-alive", "proxy-connection", "te", "upgrade"] {
            assert!(values(&headers, name).is_empty(), "{name}");
        }
    }

    #[test]
    fn a_trusted_chain_keeps_every_forwarded_line() {
        let mut headers = http::HeaderMap::new();
        for value in ["192.0.2.1", "192.0.2.2"] {
            headers.append("x-forwarded-for", http::HeaderValue::from_static(value));
        }
        ForwardedAuthenticationStage::append_x_forwarded_for(&mut headers, "192.0.2.3");
        assert_eq!(
            values(&headers, "x-forwarded-for"),
            ["192.0.2.1, 192.0.2.2, 192.0.2.3"]
        );
    }

    #[test]
    fn client_forwarding_headers_do_not_reach_the_auth_backend() {
        // As on a Unix socket listener, which knows no addresses.
        let ctx = context(&[
            ("host", "shop.example.com"),
            ("x-forwarded-host", "admin.example.com"),
            ("x-forwarded-for", "10.0.0.1"),
            ("x-real-ip", "10.0.0.1"),
            ("forwarded", "for=10.0.0.1"),
            ("true-client-ip", "10.0.0.1"),
            ("x-original-url", "https://shop.example.com/public"),
            ("x-original-uri", "/public"),
            ("x-original-method", "GET"),
            ("x-rewrite-url", "/public"),
            ("x_forwarded_uri", "/public"),
            ("x_real_ip", "10.0.0.1"),
            ("x-other", "kept"),
        ]);
        let headers = auth_request_headers(&ctx, &auth_config(&[]));
        assert_eq!(values(&headers, "x-forwarded-host"), ["shop.example.com"]);
        for name in [
            "x-forwarded-for",
            "x-real-ip",
            "forwarded",
            "true-client-ip",
            "x-original-url",
            "x-original-uri",
            "x-original-method",
            "x-rewrite-url",
            "x_forwarded_uri",
            "x_real_ip",
        ] {
            assert_eq!(values(&headers, name), Vec::<String>::new(), "{name}");
        }
        assert_eq!(values(&headers, "x-other"), ["kept"]);
    }

    #[test]
    fn without_a_host_no_client_value_is_sent() {
        let ctx = context(&[("x-forwarded-host", "admin.example.com")]);
        let headers = auth_request_headers(&ctx, &auth_config(&[]));
        assert!(!headers.contains_key("x-forwarded-host"));
    }

    #[test]
    fn request_header_can_set_forwarding_headers() {
        let ctx = context(&[("host", "a.example.com"), ("x-real-ip", "10.0.0.1")]);
        let mut config = auth_config(&[]);
        for (name, value) in [
            ("x-forwarded-host", "b.example.com"),
            ("x-real-ip", "192.0.2.7"),
            ("x-original-uri", "/page"),
        ] {
            config
                .headers_to_replace
                .push((http::HeaderName::from_static(name), value.to_string()));
        }
        let headers = auth_request_headers(&ctx, &config);
        assert_eq!(values(&headers, "x-forwarded-host"), ["b.example.com"]);
        assert_eq!(values(&headers, "x-real-ip"), ["192.0.2.7"]);
        assert_eq!(values(&headers, "x-original-uri"), ["/page"]);
    }

    #[test]
    fn only_a_trusted_proxy_extends_the_forwarded_chain() {
        use ferric_core::config::{
            ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
        };

        let block = |name: &str, value: &str, children| ServerConfigurationBlock {
            directives: Arc::new(
                std::iter::once((
                    name.to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: vec![ServerConfigurationValue::String(value.to_string(), None)],
                        children,
                        span: None,
                    }],
                ))
                .collect(),
            ),
            ..Default::default()
        };
        for (peer, chain) in [
            ("192.0.2.1:1000", "10.0.0.1, 192.0.2.1"),
            ("198.51.100.1:1000", "198.51.100.1"),
        ] {
            let mut ctx = context(&[("x-forwarded-for", "10.0.0.1")]);
            ctx.remote_address = Some(peer.parse().unwrap());
            ctx.local_address = Some("192.0.2.2:80".parse().unwrap());
            ctx.configuration.add_layer(Arc::new(block(
                "client_ip_from_header",
                "x-forwarded-for",
                Some(block("trusted_proxy", "192.0.2.1", None)),
            )));
            let headers = auth_request_headers(&ctx, &auth_config(&[]));
            assert_eq!(values(&headers, "x-forwarded-for"), [chain]);
        }
    }

    #[test]
    fn an_unverified_connection_is_not_reused_for_a_verified_backend() {
        let verified = auth_config(&[]);
        let unverified = ForwardedAuthConfig {
            no_verification: true,
            ..verified.clone()
        };
        assert_ne!(ConnpoolKey::new(&verified), ConnpoolKey::new(&unverified));
        assert_eq!(ConnpoolKey::new(&verified), ConnpoolKey::new(&verified));
    }
}
