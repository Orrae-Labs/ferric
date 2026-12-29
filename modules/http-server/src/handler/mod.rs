mod bad_request;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod file_pipeline;
mod framing;
mod observability;
mod pipeline;
mod request_utils;
#[cfg(test)]
mod tests;
mod upload;

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::Bytes;
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::pipeline::Pipeline;
use ferric_http::access_log::{CustomAccessLogField, CustomAccessLogFields};
use ferric_http::connection::OpensTunnel;
use ferric_http::mtls::MtlsCertificates;
use ferric_http::variables::canonicalize_ip;
use ferric_http::{
    HttpContext, HttpErrorContext, HttpFileContext, HttpRequest, HttpResponse, trace_context,
};
use ferric_observability::{
    CompositeEventSink, Event, LogEvent, LogLevel, Measurement, MetricAttributeValue, MetricEvent,
    TraceAttributeValue, TraceEvent, UnsignedOrFloat,
};
use http::{HeaderValue, Response};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};
use rustc_hash::FxHashMap;

use crate::client_auth::{ClientAuthPolicy, RequestPolicy};
use crate::config::ThreeStageResolver;
use crate::server::host_label;
use crate::stages::resolve_client_ip;
use crate::util::canonicalize_url::canonicalize_path;

use self::framing::check_framing;
use self::observability::{
    Endpoint, HttpAccessLog, TraceContextPolicy, build_metric_attributes, get_error_log_attributes,
    http_version_access_string, next_span_key, resolve_request_trace_context, route_template,
    to_event_trace_context,
};
use self::pipeline::{PipelineRun, execute_pipeline_stages};
use self::request_utils::{
    ActiveRequestGuard, ErrorPipelineInput, add_http3_alt_svc_header, builtin_error_response,
    check_backslash_in_path, convert_control_plane_span_links, emit_error_with_trace,
    execute_error_pipeline, get_http_nested_boolean, is_extended_connect, is_http3_tunnel,
    is_options_star_request, normalize_host_header, normalize_http2_http3_request,
    remove_connection_fields, sanitize_request_url,
};
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub use self::upload::Upload;

const LOG_TARGET: &str = "ferric-http-server";

/// Methods advertised in the `Allow` header for `OPTIONS *` when
/// `http { options_allowed_methods }` is not set.
const DEFAULT_OPTIONS_ALLOWED_METHODS: &str = "GET, HEAD, POST, OPTIONS";

static REQUEST_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1.0, 2.5, 5.0, 7.5, 10.0,
];

type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use bad_request::{RejectedConnection, bad_request_handler};
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use framing::is_last_of_connection;

/// Host-level control plane metadata attached to request events.
type ControlPlaneMetadata = Option<Arc<BTreeMap<String, String>>>;

/// Request data captured before the request is handed to the pipelines, for
/// metrics, the access log and the request span. Built only when some event
/// sink is configured.
struct RequestMetadata {
    metric_attrs: Vec<(&'static str, MetricAttributeValue)>,
    scheme: &'static str,
    method: http::Method,
    path: String,
    path_and_query: String,
    version: &'static str,
    server: Option<Endpoint>,
    initial_client_ip_canonical: Option<String>,
}

impl RequestMetadata {
    fn capture(
        request: &HttpRequest,
        encrypted: bool,
        local_address: Option<SocketAddr>,
        remote_address: Option<SocketAddr>,
    ) -> Self {
        Self {
            metric_attrs: build_metric_attributes(request, encrypted, None),
            scheme: if encrypted { "https" } else { "http" },
            method: request.method().clone(),
            path: request.uri().path().to_string(),
            path_and_query: path_and_query_string(request),
            version: http_version_access_string(request.version()),
            server: local_address.map(Endpoint::from),
            initial_client_ip_canonical: remote_address.map(|a| canonicalize_ip(a.ip())),
        }
    }

    /// Attributes set when the request span is built, so sampling can see them.
    fn span_builder_attributes(
        &self,
        tls_params: Option<&ferric_tls::TlsConnectionParams>,
        hostname: Option<&str>,
    ) -> Vec<(Cow<'static, str>, TraceAttributeValue)> {
        let mut builder_attributes = vec![
            (
                Cow::Borrowed("http.request.method"),
                TraceAttributeValue::String(self.method.as_str().to_string()),
            ),
            (
                Cow::Borrowed("url.path"),
                TraceAttributeValue::String(self.path.clone()),
            ),
            (
                Cow::Borrowed("url.scheme"),
                TraceAttributeValue::StaticStr(self.scheme),
            ),
        ];
        if let Some(server) = &self.server {
            builder_attributes.push((
                Cow::Borrowed("server.address"),
                TraceAttributeValue::String(server.ip_canonical.clone()),
            ));
            builder_attributes.push((
                Cow::Borrowed("server.port"),
                TraceAttributeValue::I64(i64::from(server.port)),
            ));
        }
        if let Some(initial_client_ip_canonical) = &self.initial_client_ip_canonical {
            builder_attributes.push((
                Cow::Borrowed("client.address"),
                TraceAttributeValue::String(initial_client_ip_canonical.clone()),
            ));
        }
        if let Some(tls) = tls_params {
            builder_attributes.push((
                Cow::Borrowed("tls.protocol.version"),
                TraceAttributeValue::String(tls.protocol_version.clone()),
            ));
            builder_attributes.push((
                Cow::Borrowed("tls.cipher_suite"),
                TraceAttributeValue::String(tls.cipher_suite.clone()),
            ));
        }
        // The requested hostname is known before routing, so it is available to
        // attribute-based sampling. `server.address` stays the bound socket
        // address; this attribute names the virtual host the request targets.
        if let Some(host) = hostname {
            builder_attributes.push((
                Cow::Borrowed("ferric.host"),
                TraceAttributeValue::String(host.to_string()),
            ));
        }
        builder_attributes
    }
}

const fn trace_context_policy(
    settings: &crate::config::HttpTraceSettings,
) -> TraceContextPolicy<'_> {
    TraceContextPolicy {
        generate: settings.generate,
        sampling: &settings.sampling.mode,
        trust_request: settings.trust_request,
    }
}

fn path_and_query_string(request: &HttpRequest) -> String {
    request.uri().path_and_query().map_or_else(
        || request.uri().path().to_string(),
        std::string::ToString::to_string,
    )
}

/// Request header pairs for the access log. Headers that are not visible
/// ASCII are left out.
fn collect_header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|v| (name.to_string(), v.to_string()))
        })
        .collect()
}

/// What the inner handler learned about the request, reported in the access
/// log and the request span after the response is built.
#[derive(Default)]
struct RequestReport {
    auth_user: Option<String>,
    /// The remote address after stages such as `client_ip_from_header`.
    final_remote_address: Option<SocketAddr>,
    custom_fields: Option<FxHashMap<String, CustomAccessLogField>>,
    resolved_control_plane_metadata: ControlPlaneMetadata,
    /// Route template of the matched location blocks.
    route: Option<String>,
}

impl RequestReport {
    /// Collects what the stages found out about the request.
    fn take_from(
        ctx: &mut HttpContext,
        resolved_control_plane_metadata: ControlPlaneMetadata,
        route: Option<String>,
    ) -> Self {
        Self {
            auth_user: ctx.auth_user.take(),
            final_remote_address: ctx.remote_address,
            custom_fields: ctx.extensions.remove::<CustomAccessLogFields>(),
            resolved_control_plane_metadata,
            route,
        }
    }
}

/// The inner handler's result: the response, whether to hide the `Server`
/// header, and the data reported after the response.
struct InnerOutcome {
    response: Result<Response<ResponseBody>, io::Error>,
    hide_server: bool,
    /// Whether a module took over the connection of a CONNECT.
    opens_tunnel: bool,
    report: RequestReport,
}

impl InnerOutcome {
    /// A response produced before the request reached the pipelines.
    fn early(
        response: Result<Response<ResponseBody>, io::Error>,
        hide_server: bool,
        route: Option<String>,
    ) -> Self {
        Self {
            response,
            hide_server,
            opens_tunnel: false,
            report: RequestReport {
                route,
                ..RequestReport::default()
            },
        }
    }
}

/// The status in the access log and the metrics for a request that ended before
/// it had a response, as in nginx. It is never sent.
const CLIENT_CLOSED_REQUEST: u16 = 499;

/// Lends the context to a pipeline. When the request goes away in the meantime,
/// what the context knows about it is saved for the access log.
struct PipelineContext<'a> {
    ctx: &'a mut HttpContext,
    pipeline: &'a Pipeline<HttpContext>,
    saved: &'a RefCell<RequestReport>,
    control_plane_metadata: ControlPlaneMetadata,
    route: Option<String>,
    phase: PipelinePhase,
}

/// Whether the pipeline that a [`PipelineContext`] was lent to has ended.
enum PipelinePhase {
    Running,
    Ended,
}

impl PipelineContext<'_> {
    fn end(mut self) {
        self.phase = PipelinePhase::Ended;
    }
}

impl Drop for PipelineContext<'_> {
    fn drop(&mut self) {
        match self.phase {
            PipelinePhase::Running => {}
            PipelinePhase::Ended => return,
        }
        self.ctx.res = Some(HttpResponse::BuiltinError(CLIENT_CLOSED_REQUEST, None));
        self.pipeline.cancelled(self.ctx);
        *self.saved.borrow_mut() = RequestReport::take_from(
            self.ctx,
            self.control_plane_metadata.take(),
            self.route.take(),
        );
    }
}

/// Values of one request that the inner handler and its helpers share.
struct RequestScope<'a> {
    input: &'a RequestHandlerInput<'a>,
    /// What is known about the request if it ends without a response.
    saved_report: &'a RefCell<RequestReport>,
    request_trace_context: Option<&'a trace_context::TraceContext>,
    request_span_key: Option<&'a str>,
}

impl RequestScope<'_> {
    /// Logs a request error with the request's trace context and connection
    /// attributes.
    fn log_error(&self, message: String, error_type: &'static str, detail: Option<String>) {
        emit_error_with_trace(
            &self.input.events,
            message,
            self.request_trace_context
                .map(trace_context::to_event_trace_context),
            get_error_log_attributes(
                error_type,
                detail,
                self.input.local_address,
                self.input.remote_address,
                self.input.unix_socket_path.clone(),
            ),
        );
    }

    /// Logs a CONNECT that is refused. Any client can send one, so it is no error of the server.
    fn log_refused_connect(&self, message: &'static str, error_type: &'static str) {
        self.input.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: message.into(),
            summary: "Refused CONNECT".into(),
            target: LOG_TARGET,
            attributes: get_error_log_attributes(
                error_type,
                None,
                self.input.local_address,
                self.input.remote_address,
                self.input.unix_socket_path.clone(),
            ),
            trace_context: self
                .request_trace_context
                .map(trace_context::to_event_trace_context),
        }));
    }

    /// The built-in error page for `status`, using the global `admin_email`.
    fn builtin_error(&self, status: u16) -> Response<ResponseBody> {
        let admin_email = self.input.config_resolver.global().and_then(|g| {
            g.get_value("admin_email")
                .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
        });
        builtin_error_response(
            status,
            None,
            admin_email,
            self.request_trace_context.map(|tc| tc.trace_id),
        )
    }

    /// The response for a request rejected before routing: the error
    /// pipeline's response if it produces one, else the built-in page.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn reject_before_routing(&self, status: u16) -> InnerOutcome {
        let response = execute_error_pipeline(
            self.input.error_pipeline,
            &self.input.events,
            ErrorPipelineInput {
                error_code: status,
                headers: None,
                configuration: LayeredConfiguration::default(),
                trace_context: None,
                parent_span_key: self.request_span_key,
                control_plane_metadata: self.input.host_control_plane_metadata.clone(),
                variables: HashMap::default(),
            },
        )
        .await
        .unwrap_or_else(|| self.builtin_error(status));
        InnerOutcome::early(Ok(response), false, None)
    }

    /// Completes the response to an extended CONNECT. The client takes every
    /// 2xx for an open tunnel, so only a 101 of the module that opened one
    /// becomes a 200. A page of another module, such as a static file, does not.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn answer_extended_connect(
        &self,
        response: Result<Response<ResponseBody>, io::Error>,
    ) -> Result<Response<ResponseBody>, io::Error> {
        let mut response = response?;
        if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            *response.status_mut() = http::StatusCode::OK;
            return Ok(response);
        }
        self.refuse_success(Ok(response)).await
    }

    /// Replaces a success, which a client takes for an open tunnel, by 501. Other
    /// responses to a CONNECT stay as they are.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn refuse_success(
        &self,
        response: Result<Response<ResponseBody>, io::Error>,
    ) -> Result<Response<ResponseBody>, io::Error> {
        if !response
            .as_ref()
            .is_ok_and(|response| response.status().is_success())
        {
            return response;
        }
        self.log_refused_connect(
            "refused CONNECT to a resource that opens no tunnel",
            "connect_error",
        );
        self.reject_before_routing(501).await.response
    }

    /// The 421 response for a connection that did not do the client
    /// authentication of the host. The log says what differs, as the client
    /// and the operator see nothing else of the reason.
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
    )]
    async fn misdirected(
        &self,
        request_policy: Option<&RequestPolicy>,
        refusal: &Refusal<'_>,
    ) -> InnerOutcome {
        let host = self.input.hostname.as_deref().unwrap_or("");
        let answering = request_policy
            .and_then(RequestPolicy::answering_block)
            .map_or_else(String::new, |filters| {
                format!(" (answered by the block for {})", host_label(filters))
            });
        let connection = match (refusal.mismatch, self.input.security) {
            (ClientAuthMismatch::NoTls, _) | (_, ConnectionSecurity::Cleartext) => {
                "the connection has no TLS".to_owned()
            }
            (ClientAuthMismatch::NoCertificate, ConnectionSecurity::Tls { .. }) => {
                "the client sent none".to_owned()
            }
            (
                ClientAuthMismatch::OtherPolicy,
                ConnectionSecurity::Tls {
                    server_name,
                    client_auth,
                    ..
                },
            ) => {
                let server_name = server_name.as_ref().map_or_else(
                    || "without a server name".to_owned(),
                    |name| format!("for server name {name:?}"),
                );
                format!(
                    "the TLS handshake {server_name} asked for {}",
                    with_origin(client_auth)
                )
            }
        };
        self.log_error(
            format!(
                "Refused a request with 421: host {host:?}{answering} asks for {}, but {connection}",
                with_origin(refusal.policy)
            ),
            "client_auth_mismatch",
            None,
        );
        self.reject_before_routing(421).await
    }
}

/// The policy with the block that states it, for log messages.
fn with_origin(policy: &ClientAuthPolicy) -> String {
    policy.origin().map_or_else(
        || policy.to_string(),
        |origin| format!("{policy} ({origin})"),
    )
}

/// How a connection is protected, and what its TLS handshake established.
#[derive(Clone, Debug)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub enum ConnectionSecurity {
    Cleartext,
    Tls {
        /// The SNI hostname, for log messages.
        server_name: Option<String>,
        /// The policy that the handshake was done with.
        client_auth: Arc<ClientAuthPolicy>,
        /// The client certificate chain, when the client sent one.
        peer_identity: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
        /// `None` for QUIC, whose handshake parameters are not read.
        params: Option<ferric_tls::TlsConnectionParams>,
    },
}

impl ConnectionSecurity {
    const fn is_encrypted(&self) -> bool {
        match self {
            Self::Cleartext => false,
            Self::Tls { .. } => true,
        }
    }

    /// The client certificate chain, as far as a host with `policy` may see it.
    ///
    /// A host that asks for no certificate gets none, and neither does a block
    /// that answers for another host and asks for none itself. The certificate
    /// on the connection was checked against the CA of another host then, so it
    /// says nothing about who the client is for this one.
    fn identity_for(
        &self,
        policy: Option<&RequestPolicy>,
    ) -> Option<&Vec<rustls::pki_types::CertificateDer<'static>>> {
        match self {
            Self::Tls { peer_identity, .. }
                if policy.is_some_and(RequestPolicy::may_see_identity) =>
            {
                peer_identity.as_ref()
            }
            Self::Tls { .. } | Self::Cleartext => None,
        }
    }

    const fn tls_params(&self) -> Option<&ferric_tls::TlsConnectionParams> {
        match self {
            Self::Cleartext => None,
            Self::Tls { params, .. } => params.as_ref(),
        }
    }

    /// Whether the connection satisfies every policy that a request has to.
    fn check_client_auth<'p>(&self, policy: Option<&'p RequestPolicy>) -> Result<(), Refusal<'p>> {
        let check = |policy: Option<&'p ClientAuthPolicy>| {
            self.check_policy(policy).map_err(|mismatch| Refusal {
                policy: policy.unwrap_or(&ClientAuthPolicy::Disabled),
                mismatch,
            })
        };
        policy.map_or_else(
            || check(None),
            |request| {
                request
                    .policies()
                    .try_for_each(|policy| check(Some(policy)))
            },
        )
    }

    /// Whether the connection may carry requests for a host with `policy`.
    ///
    /// A host that asks for no certificate accepts every connection, so that a
    /// load balancer can reuse the one that it authenticated for another host.
    /// Every other policy has to be the one of the handshake. `None` is a host
    /// without a known policy, for which a client certificate never counts.
    fn check_policy(&self, policy: Option<&ClientAuthPolicy>) -> Result<(), ClientAuthMismatch> {
        match (self, policy) {
            (Self::Cleartext, Some(ClientAuthPolicy::Enabled(_))) => Err(ClientAuthMismatch::NoTls),
            (Self::Cleartext, Some(ClientAuthPolicy::Disabled) | None)
            | (Self::Tls { .. }, Some(ClientAuthPolicy::Disabled)) => Ok(()),
            (Self::Tls { client_auth, .. }, None) => {
                if client_auth.is_enabled() {
                    Err(ClientAuthMismatch::OtherPolicy)
                } else {
                    Ok(())
                }
            }
            (
                Self::Tls {
                    client_auth,
                    peer_identity,
                    ..
                },
                Some(policy @ ClientAuthPolicy::Enabled(_)),
            ) => {
                if **client_auth != *policy {
                    Err(ClientAuthMismatch::OtherPolicy)
                } else if policy.requires_certificate() && peer_identity.is_none() {
                    Err(ClientAuthMismatch::NoCertificate)
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// The policy that a connection does not satisfy, and why.
struct Refusal<'p> {
    policy: &'p ClientAuthPolicy,
    mismatch: ClientAuthMismatch,
}

/// Why a connection did not do the client authentication of a host.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClientAuthMismatch {
    NoTls,
    OtherPolicy,
    /// The handshake has to refuse such a client, so this is a second check.
    NoCertificate,
}

/// What [`request_handler`] needs to know besides the request itself.
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct RequestHandlerInput<'a> {
    pub pipeline: &'a Pipeline<HttpContext>,
    pub file_pipeline: &'a Pipeline<HttpFileContext>,
    pub error_pipeline: &'a Pipeline<HttpErrorContext>,
    pub config_resolver: &'a ThreeStageResolver,
    pub local_address: Option<SocketAddr>,
    pub remote_address: Option<SocketAddr>,
    pub unix_socket_path: Option<PathBuf>,
    pub hostname: Option<String>,
    pub security: &'a ConnectionSecurity,
    /// The only stages that may answer a request without TLS to a host with
    /// `client_auth`.
    pub before_tls_pipeline: &'a Pipeline<HttpContext>,
    /// Whether responses on encrypted connections advertise HTTP/3. Those of
    /// hosts with `client_auth` never do, as an HTTP/3 handshake does not ask
    /// for a client certificate.
    /// Whether the port serves the host over HTTP/3.
    pub http3_alt_svc: bool,
    /// The port that plain HTTP requests are redirected to.
    pub https_port: Option<u16>,
    /// The port that the connection was accepted on, whatever a PROXY header
    /// says. `None` for Unix sockets.
    pub listener_port: Option<u16>,
    pub events: CompositeEventSink,
    pub timeout_duration: Option<std::time::Duration>,
    /// Watches the body of the request, if it has one.
    pub upload: Option<Upload>,
    pub host_control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    pub host_control_plane_span_links:
        Option<Arc<Vec<ferric_observability::control_plane::SpanLinkConfig>>>,
    pub trace_settings: Arc<crate::config::HttpTraceSettings>,
}

impl RequestHandlerInput<'_> {
    fn request_policy(&self) -> Option<RequestPolicy> {
        self.config_resolver.request_policy(
            self.local_address.map(|address| address.ip()),
            self.hostname.as_deref().unwrap_or(""),
        )
    }

    /// The port that responses advertise for HTTP/3.
    fn http3_alt_port(&self, request_policy: Option<&RequestPolicy>) -> Option<u16> {
        if !self.http3_alt_svc
            || !self.security.is_encrypted()
            || request_policy.is_some_and(RequestPolicy::is_enabled)
        {
            return None;
        }
        self.listener_port
    }
}

/// Handles one HTTP request: normalizes it, resolves its configuration, runs
/// the pipelines, and reports metrics, the access log and the request span.
///
/// # Errors
///
/// Returns an error when a pipeline stage aborts the request
/// ([`HttpResponse::Abort`]); the connection handler then drops the
/// connection instead of sending a response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub async fn request_handler(
    mut request: HttpRequest,
    input: RequestHandlerInput<'_>,
) -> Result<Response<ResponseBody>, io::Error> {
    // First, so that a client cannot name a field that a stage adds, such as the
    // user from forwarded authentication.
    remove_connection_fields(&mut request);
    if matches!(
        request.version(),
        http::Version::HTTP_2 | http::Version::HTTP_3
    ) {
        normalize_http2_http3_request(&mut request);
    }

    let events = &input.events;
    let has_traces = events.has_trace_sinks();
    let metadata = (!events.is_empty()).then(|| {
        RequestMetadata::capture(
            &request,
            input.security.is_encrypted(),
            input.local_address,
            input.remote_address,
        )
    });

    // `trace` and `trace_sampling` are resolved from the global block plus the
    // matched host block before routing, so per-host settings apply here.
    let (mut request_trace_context, external_parent) = resolve_request_trace_context(
        &request,
        trace_context_policy(&input.trace_settings),
        has_traces,
    );
    // Only whoever changes the parent id of an incoming context may change its
    // sampled flag (W3C Trace Context, section 3.2.2.5.1).
    let owns_flag = has_traces || external_parent.is_none();
    let request_span_key = metadata
        .as_ref()
        .filter(|_| has_traces)
        .and_then(|metadata| {
            start_request_span(
                events,
                &request,
                metadata.span_builder_attributes(
                    input.security.tls_params(),
                    input.hostname.as_deref(),
                ),
                external_parent,
                request_trace_context.as_ref().map(to_event_trace_context),
                convert_control_plane_span_links(input.host_control_plane_span_links.as_ref()),
                input.host_control_plane_metadata.clone(),
            )
        });

    // Maybe trace is sampled away...
    if let (None, true, Some(ctx)) = (&request_span_key, owns_flag, &mut request_trace_context) {
        ctx.sampled = false;
    }
    let event_trace_context = request_trace_context.as_ref().map(to_event_trace_context);

    ferric_core::admin::ADMIN_METRICS
        .requests_total
        .fetch_add(1, Ordering::Relaxed);

    let active_request_guard = metadata.as_ref().map(|metadata| {
        ActiveRequestGuard::new(
            metadata.metric_attrs.clone(),
            event_trace_context.clone(),
            events,
        )
    });

    // Before `request` moves into `request_handler_inner`.
    let request_headers = access_log_headers(events, &request);

    let saved_report = RefCell::new(RequestReport::default());
    let pending = PendingCompletion {
        completion: metadata.map(|metadata| Completion {
            events,
            metadata,
            request_headers,
            remote_address: input.remote_address,
            request_span_key: request_span_key.clone(),
            trace_context: event_trace_context,
            started: std::time::Instant::now(),
        }),
        active_request_guard,
        saved_report: &saved_report,
    };

    let request_policy = input.request_policy();
    let scope = RequestScope {
        input: &input,
        saved_report: &saved_report,
        request_trace_context: request_trace_context.as_ref(),
        request_span_key: request_span_key.as_deref(),
    };
    let is_connect = request.method() == http::Method::CONNECT;
    let is_extended = is_extended_connect(&request);
    let InnerOutcome {
        mut response,
        hide_server,
        opens_tunnel,
        report,
    } = request_handler_inner(request, &scope, request_policy.as_ref()).await;
    saved_report.replace(report);
    if is_extended {
        response = scope.answer_extended_connect(response).await;
    } else if is_connect && !opens_tunnel {
        response = scope.refuse_success(response).await;
    }
    pending.finish(&response);

    if let Ok(response) = &mut response {
        let http3_alt_port = input.http3_alt_port(request_policy.as_ref());
        add_response_headers(response, http3_alt_port, hide_server);
    }
    response
}

/// The headers of `request` for the access log. Empty if nothing writes one.
fn access_log_headers(events: &CompositeEventSink, request: &HttpRequest) -> Vec<(String, String)> {
    if events.has_access_sinks() {
        collect_header_pairs(request.headers())
    } else {
        Vec::new()
    }
}

/// Starts the `ferric.request` span. Returns its key, or `None` when the
/// sinks sampled it away.
fn start_request_span(
    events: &CompositeEventSink,
    request: &HttpRequest,
    builder_attributes: Vec<(Cow<'static, str>, TraceAttributeValue)>,
    parent: Option<ferric_observability::Parent>,
    trace_context: Option<ferric_observability::EventTraceContext>,
    links: Vec<ferric_observability::SpanLink>,
    control_plane_metadata: ControlPlaneMetadata,
) -> Option<String> {
    let request_span_key = next_span_key("request");
    let emitted = events.emit(Event::Trace(TraceEvent::StartSpan {
        key: Cow::Owned(request_span_key.clone()),
        name: Cow::Borrowed("ferric.request"),
        parent,
        trace_context,
        builder_attributes,
        attributes: vec![(
            "url.full",
            TraceAttributeValue::String(path_and_query_string(request)),
        )],
        links,
        control_plane_metadata,
    }));
    emitted.then_some(request_span_key)
}

fn add_response_headers(
    response: &mut Response<ResponseBody>,
    http3_alt_port: Option<u16>,
    hide_server: bool,
) {
    if let Some(port) = http3_alt_port {
        add_http3_alt_svc_header(response.headers_mut(), port);
    }
    if !hide_server {
        response
            .headers_mut()
            .insert(http::header::SERVER, HeaderValue::from_static("Ferric"));
    }
}

/// Reports a request when it has a response, or when it is dropped without one
/// because the client is gone. Every request that got here is thus counted and
/// logged.
struct PendingCompletion<'a> {
    /// `None` without event sinks, and once it is reported.
    completion: Option<Completion<'a>>,
    active_request_guard: Option<ActiveRequestGuard<'a>>,
    saved_report: &'a RefCell<RequestReport>,
}

impl PendingCompletion<'_> {
    fn finish(mut self, response: &Result<Response<ResponseBody>, io::Error>) {
        self.emit(&ResponseSummary::new(response));
    }

    fn emit(&mut self, response: &ResponseSummary) {
        // Decrement active requests before the request metrics are emitted.
        // It would happen even when the pipeline timed out...
        drop(self.active_request_guard.take());
        if let Some(completion) = self.completion.take() {
            emit_request_completion(completion, self.saved_report.take(), response);
        }
    }
}

impl Drop for PendingCompletion<'_> {
    fn drop(&mut self) {
        if self.completion.is_some() {
            self.emit(&ResponseSummary::cancelled());
        }
    }
}

/// What is known about a request from its start, to report its end.
struct Completion<'a> {
    events: &'a CompositeEventSink,
    metadata: RequestMetadata,
    request_headers: Vec<(String, String)>,
    /// The remote address of the connection, used when no stage changed it.
    remote_address: Option<SocketAddr>,
    request_span_key: Option<String>,
    trace_context: Option<ferric_observability::EventTraceContext>,
    started: std::time::Instant,
}

/// Status, `Content-Length` and headers of a response, for metrics and the
/// access log.
struct ResponseSummary {
    status: u16,
    content_length: Option<u64>,
    headers: Vec<(String, String)>,
    /// Why there is no response, for the request span.
    error: Option<String>,
}

impl ResponseSummary {
    /// A failed request is reported as status 500.
    fn new(response: &Result<Response<ResponseBody>, io::Error>) -> Self {
        match response {
            Ok(response) => Self {
                status: response.status().as_u16(),
                content_length: response
                    .headers()
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse().ok()),
                headers: collect_header_pairs(response.headers()),
                error: None,
            },
            Err(error) => Self::without_response(500, error.to_string()),
        }
    }

    /// The request ended before it had a response.
    fn cancelled() -> Self {
        Self::without_response(
            CLIENT_CLOSED_REQUEST,
            "the client closed the request".to_owned(),
        )
    }

    const fn without_response(status: u16, error: String) -> Self {
        Self {
            status,
            content_length: None,
            headers: Vec::new(),
            error: Some(error),
        }
    }
}

/// Emits the request duration and count metrics, the access log and the end
/// of the request span.
fn emit_request_completion(
    completion: Completion<'_>,
    report: RequestReport,
    response: &ResponseSummary,
) {
    let Completion {
        events,
        metadata,
        request_headers,
        remote_address,
        request_span_key,
        trace_context,
        started,
    } = completion;
    let status_code = response.status;
    let duration_secs = started.elapsed().as_secs_f64();

    emit_request_metrics(
        events,
        metadata.metric_attrs,
        status_code,
        duration_secs,
        trace_context.as_ref(),
    );

    // Use the potentially modified remote_address (e.g. from X-Forwarded-For stage)
    // for access log fields, falling back to the original if not provided.
    let effective_remote = report.final_remote_address.or(remote_address);
    events.emit(Event::Access(Arc::new(HttpAccessLog {
        path: metadata.path,
        path_and_query: metadata.path_and_query,
        method: metadata.method.as_str().to_string(),
        version: Cow::Borrowed(metadata.version),
        scheme: Cow::Borrowed(metadata.scheme),
        client: effective_remote.map(Endpoint::from),
        server: metadata.server,
        auth_user: report.auth_user,
        status: status_code,
        content_length: response.content_length,
        duration_secs,
        request_headers,
        response_headers: response.headers.clone(),
        timestamp: chrono::Local::now(),
        trace_context,
        custom_fields: report.custom_fields,
        control_plane_metadata: report.resolved_control_plane_metadata.clone(),
    })));

    if let Some(request_span_key) = request_span_key {
        let mut end_attrs = Vec::with_capacity(3);
        end_attrs.push((
            "http.response.status_code",
            TraceAttributeValue::I64(i64::from(status_code)),
        ));
        // The OpenTelemetry `http.route` attribute is the matched route template.
        // Omit it when no `location` block matched, rather than reporting a
        // placeholder that reads like a real route.
        if let Some(route) = report.route {
            end_attrs.push(("http.route", TraceAttributeValue::String(route)));
        }
        if status_code >= 400 {
            end_attrs.push((
                "error.type",
                TraceAttributeValue::String(status_code.to_string()),
            ));
        }
        events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(request_span_key),
            name: Cow::Borrowed("ferric.request"),
            error: response.error.clone(),
            attributes: end_attrs,
            control_plane_metadata: report.resolved_control_plane_metadata,
        }));
    }
}

/// UCUM annotation unit of the request count metric.
const REQUEST_COUNT_UNIT: &str = "{request}";

fn emit_request_metrics(
    events: &CompositeEventSink,
    metric_attrs: Vec<(&'static str, MetricAttributeValue)>,
    status_code: u16,
    duration_secs: f64,
    trace_context: Option<&ferric_observability::EventTraceContext>,
) {
    let status_code_attr = (
        "http.response.status_code",
        MetricAttributeValue::I64(i64::from(status_code)),
    );
    let error_type_attr = (status_code >= 400).then(|| {
        (
            "error.type",
            MetricAttributeValue::String(status_code.to_string()),
        )
    });

    let extra_capacity = if error_type_attr.is_some() { 2 } else { 1 };
    let base_len = metric_attrs.len();
    let mut request_count_attrs = Vec::with_capacity(base_len + extra_capacity);
    request_count_attrs.extend(metric_attrs.iter().cloned());
    request_count_attrs.push(status_code_attr.clone());
    if let Some(ref attr) = error_type_attr {
        request_count_attrs.push(attr.clone());
    }

    let mut duration_attrs = Vec::with_capacity(base_len + extra_capacity);
    duration_attrs.extend(metric_attrs);
    duration_attrs.push(status_code_attr);
    if let Some(attr) = error_type_attr {
        duration_attrs.push(attr);
    }

    events.emit(Event::Metric(MetricEvent {
        name: "http.server.request.duration",
        attributes: duration_attrs,
        measurement: Measurement::Histogram {
            buckets: Some(Cow::Borrowed(REQUEST_DURATION_BUCKETS)),
            sample: UnsignedOrFloat::F64(duration_secs),
        },
        unit: Some("s"),
        description: Some("Duration of HTTP server requests."),
        trace_context: trace_context.cloned(),
    }));

    events.emit(Event::Metric(MetricEvent {
        name: "ferric.http.server.request_count",
        attributes: request_count_attrs,
        measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
        unit: Some(REQUEST_COUNT_UNIT),
        description: Some("Number of HTTP server requests."),
        trace_context: trace_context.cloned(),
    }));
}

/// Normalizes the `Host` header, validates and canonicalizes the request
/// path, and returns the path used for configuration resolution.
///
/// # Errors
///
/// Returns the 400 response to send when the `Host` header, a CONNECT
/// target or the request path is invalid.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn prepare_routing_path(
    request: &mut HttpRequest,
    scope: &RequestScope<'_>,
) -> Result<String, Box<InnerOutcome>> {
    if let Err(e) = normalize_host_header(request) {
        scope.log_error(
            format!("Host header normalization error: {e}"),
            "host_header_error",
            Some(e.to_string()),
        );
        return Err(Box::new(scope.reject_before_routing(400).await));
    }

    // CONNECT requests use authority-form URI (RFC 9110 section 9.3.6, RFC 9112 section 3.2.3).
    // Skip path-based canonicalization; the forward proxy stage will handle
    // CONNECT, and the routing path "/" lets the config resolver find the
    // applicable configuration.
    if request.method() == http::Method::CONNECT {
        // Deny CONNECT requests with path (CONNECT requests are authority-form only)
        if !request.uri().path().is_empty() {
            scope.log_error(
                "CONNECT requests must use authority-form URI".to_string(),
                "connect_path_error",
                None,
            );
            return Err(Box::new(InnerOutcome::early(
                Ok(scope.builtin_error(400)),
                false,
                None,
            )));
        }
        return Ok("/".into());
    }

    let global_config = scope.input.config_resolver.global();
    let reject_backslash = global_config
        .as_ref()
        .and_then(|g| get_http_nested_boolean(g, "url_reject_backslash"))
        .unwrap_or(true);
    if let Err(e) = check_backslash_in_path(request.uri().path(), reject_backslash) {
        scope.log_error(
            format!("Invalid request URL: {e}"),
            "url_backslash_error",
            Some(e.to_string()),
        );
        return Err(Box::new(scope.reject_before_routing(400).await));
    }

    // Decode location for configuration resolution (routing-only, compute forwarding lazily).
    let url_sanitize_enabled = global_config
        .as_ref()
        .and_then(|g| get_http_nested_boolean(g, "url_sanitize"))
        .unwrap_or(true);
    let routing = match canonicalize_path(request.uri().path()) {
        Ok(canonicalized) => {
            let routing = canonicalized.routing.into_owned();
            if url_sanitize_enabled && canonicalized.forwarding != request.uri().path() {
                let forwarding = canonicalized.forwarding.into_owned();
                if let Err(e) = sanitize_request_url(request, &forwarding) {
                    scope.log_error(
                        format!("URL sanitization error: {e}"),
                        "url_sanitize_error",
                        Some(e.to_string()),
                    );
                    return Err(Box::new(scope.reject_before_routing(400).await));
                }
            }
            routing
        }
        Err(e) => {
            scope.log_error(
                format!("Invalid request URL pathname: {e}"),
                "url_path_error",
                Some(e.to_string()),
            );
            return Err(Box::new(scope.reject_before_routing(400).await));
        }
    };
    Ok(routing)
}

/// Builds the context used for configuration resolution and the pipelines.
/// All interpolation variables (request.*, server.*, remote.*) are resolved
/// from this context rather than pre-populated in a map.
fn build_request_context(
    request: HttpRequest,
    scope: &RequestScope<'_>,
    request_policy: Option<&RequestPolicy>,
    routing_path: &str,
) -> HttpContext {
    let mut ctx = HttpContext::default();
    ctx.events = scope.input.events.clone();
    ctx.configuration = LayeredConfiguration::default();
    ctx.hostname.clone_from(&scope.input.hostname);
    ctx.routing_uri = routing_path.parse().ok();
    ctx.encrypted = scope.input.security.is_encrypted();
    ctx.local_address = scope.input.local_address;
    ctx.listener_port = scope.input.listener_port;
    ctx.remote_address = scope.input.remote_address;
    ctx.peer_address = scope.input.remote_address;
    ctx.https_port = scope.input.https_port;
    ctx.req = Some(request);

    // Attach parsed or generated trace context to the HttpContext extensions so stages/modules can access it.
    if let Some(tc) = scope.request_trace_context {
        ctx.insert::<trace_context::TraceContextKey>(tc.clone());
    }

    // Attach mTLS certificates so stages/modules can access them.
    if let Some(peer_identity) = scope.input.security.identity_for(request_policy) {
        ctx.insert::<MtlsCertificates>(MtlsCertificates(peer_identity.clone()));
    }
    ctx
}

/// The response when no configuration matches the request: the error
/// pipeline's 404 response if it produces one, else the built-in page.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn not_found_response(scope: &RequestScope<'_>, ctx: &HttpContext) -> InnerOutcome {
    if let Some(response) = execute_error_pipeline(
        scope.input.error_pipeline,
        &scope.input.events,
        ErrorPipelineInput {
            error_code: 404,
            headers: None,
            configuration: LayeredConfiguration::default(),
            trace_context: None,
            parent_span_key: scope.request_span_key,
            control_plane_metadata: scope.input.host_control_plane_metadata.clone(),
            variables: ctx.variables.clone(),
        },
    )
    .await
    {
        return InnerOutcome::early(Ok(response), ctx.hide_server, None);
    }
    let admin_email = scope.input.config_resolver.global().and_then(|g| {
        g.get_value("admin_email")
            .and_then(|v| v.as_string_with_interpolations(ctx))
    });
    InnerOutcome::early(
        Ok(builtin_error_response(
            404,
            None,
            admin_email,
            scope.request_trace_context.map(|tc| tc.trace_id),
        )),
        ctx.hide_server,
        None,
    )
}

fn options_star_response(
    configuration: &LayeredConfiguration,
    ctx: &HttpContext,
) -> Result<Response<ResponseBody>, io::Error> {
    // `options_allowed_methods` lives inside the `http` block, so it needs the
    // nested lookup; a flat lookup would always miss it and silently fall back
    // to the default list.
    // The value can be interpolated from request data, so it is not
    // guaranteed to be usable as a header even though `ferric validate`
    // rejects an unusable configured value. Fall back to the default list
    // instead of failing the response.
    let allow_header = configuration
        .get_nested_value("http", "options_allowed_methods", false)
        .and_then(|v| v.as_string_with_interpolations(ctx))
        .and_then(|value| HeaderValue::from_str(&value).ok())
        .unwrap_or(HeaderValue::from_static(DEFAULT_OPTIONS_ALLOWED_METHODS));

    Response::builder()
        .status(200)
        .header(http::header::ALLOW, allow_header)
        .header(http::header::CONTENT_LENGTH, "0")
        .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
        .map_err(io::Error::other)
}

#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn request_handler_inner(
    mut request: HttpRequest,
    scope: &RequestScope<'_>,
    request_policy: Option<&RequestPolicy>,
) -> InnerOutcome {
    if let Err(error) = check_framing(request.version(), request.headers()) {
        scope.log_error(
            format!("Invalid request framing: {error}"),
            "request_framing_error",
            Some(error.to_string()),
        );
        return scope.reject_before_routing(error.status().as_u16()).await;
    }
    if is_http3_tunnel(&request) {
        scope.log_refused_connect(
            "refused CONNECT over HTTP/3, which Ferric does not support",
            "http3_connect_error",
        );
        return scope.reject_before_routing(501).await;
    }

    // The one place that decides whether the content of the host is reachable
    // on this connection. It runs for every request, as HTTP/2 and keep-alive
    // connections carry requests for several hosts.
    let needs_tls = match scope.input.security.check_client_auth(request_policy) {
        Ok(()) => None,
        Err(refusal) => match refusal.mismatch {
            ClientAuthMismatch::NoTls => Some(refusal),
            ClientAuthMismatch::OtherPolicy | ClientAuthMismatch::NoCertificate => {
                return scope.misdirected(request_policy, &refusal).await;
            }
        },
    };

    let routing_path = match prepare_routing_path(&mut request, scope).await {
        Ok(routing_path) => routing_path,
        Err(outcome) => return *outcome,
    };

    let is_options_star = is_options_star_request(&request);
    let mut ctx = build_request_context(request, scope, request_policy, &routing_path);

    let local_ip = scope.input.local_address.map(|la| la.ip());
    let hostname = scope.input.hostname.as_deref().unwrap_or("");
    // `if` and `if_not` can test the client IP, so it is known before them.
    if let Some(configuration) =
        scope
            .input
            .config_resolver
            .client_ip_configuration(local_ip, hostname, &routing_path)
    {
        ctx.configuration = configuration;
        resolve_client_ip(&mut ctx);
    }
    let resolution = scope
        .input
        .config_resolver
        .resolve(local_ip, hostname, &routing_path, &ctx);
    let Some(resolution) = resolution else {
        return not_found_response(scope, &ctx).await;
    };

    ctx.configuration = resolution.configuration.clone();
    ctx.configuration_id = Some(resolution.configuration_id);
    ctx.hostname = (!resolution.location_path.hostname_segments.is_empty())
        .then_some(resolution.location_path.hostname_segments.join("."));

    // Route template for observability, built from the configured `location` block
    // names, so it stays low-cardinality (for example `/api/users/:id`).
    let route = route_template(&resolution.location_path.path_segments);

    let resolved_control_plane_metadata =
        ferric_observability::control_plane::ControlPlaneConfig::from_layered(
            &ctx.configuration,
            &ctx,
        )
        .map(|cp| cp.metadata);

    if let Some(refusal) = needs_tls {
        return answer_without_tls(ctx, scope, request_policy, &refusal, route).await;
    }

    if is_options_star {
        let response = options_star_response(&resolution.configuration, &ctx);
        return InnerOutcome::early(response, ctx.hide_server, route);
    }

    // `admin_email` is interpolated while the request is out of the context,
    // so request variables do not resolve in it.
    let request = ctx.req.take();
    let admin_email = resolution
        .configuration
        .get_value("admin_email", false)
        .and_then(|v| v.as_string_with_interpolations(&ctx));
    ctx.req = request;

    serve_from_pipelines(
        ctx,
        scope,
        &resolution,
        &routing_path,
        RequestReport {
            resolved_control_plane_metadata,
            route,
            ..RequestReport::default()
        },
        admin_email,
    )
    .await
}

/// Runs the pipelines of the host and turns what they left into the response.
/// `routed` is what the routing found out about the request.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve_from_pipelines(
    mut ctx: HttpContext,
    scope: &RequestScope<'_>,
    resolution: &crate::config::resolver::ResolutionResult,
    routing_path: &str,
    routed: RequestReport,
    admin_email: Option<String>,
) -> InnerOutcome {
    let RequestReport {
        resolved_control_plane_metadata,
        route,
        ..
    } = routed;
    let lent = PipelineContext {
        ctx: &mut ctx,
        pipeline: scope.input.pipeline,
        saved: scope.saved_report,
        control_plane_metadata: resolved_control_plane_metadata.clone(),
        route: route.clone(),
        phase: PipelinePhase::Running,
    };
    run_request_pipelines(
        lent.ctx,
        scope,
        resolution,
        routing_path,
        resolved_control_plane_metadata.clone(),
    )
    .await;
    lent.end();

    let hide_server = ctx.hide_server;
    let opens_tunnel = ctx.extensions.contains_key::<OpensTunnel>();
    // The error pages may take a while, too.
    *scope.saved_report.borrow_mut() =
        RequestReport::take_from(&mut ctx, resolved_control_plane_metadata.clone(), route);
    let response = final_response(ctx, scope, admin_email, resolved_control_plane_metadata).await;
    let report = scope.saved_report.take();
    InnerOutcome {
        response,
        hide_server,
        opens_tunnel,
        report,
    }
}

/// Answers a cleartext request to a host that authenticates its clients in the
/// TLS handshake: with what the stages before TLS answer, else with 421.
/// Nothing else of the host is reachable, whatever its other stages would do
/// before the redirect to HTTPS.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn answer_without_tls(
    mut ctx: HttpContext,
    scope: &RequestScope<'_>,
    request_policy: Option<&RequestPolicy>,
    refusal: &Refusal<'_>,
    route: Option<String>,
) -> InnerOutcome {
    let lent = PipelineContext {
        ctx: &mut ctx,
        pipeline: scope.input.before_tls_pipeline,
        saved: scope.saved_report,
        control_plane_metadata: None,
        route: route.clone(),
        phase: PipelinePhase::Running,
    };
    let result = scope.input.before_tls_pipeline.execute(lent.ctx).await;
    lent.end();
    if let Err(error) = result {
        scope.log_error(
            format!("Pipeline execution error: {error}"),
            "pipeline_error",
            Some(error.to_string()),
        );
    }
    let Some(HttpResponse::Custom(response)) = ctx.res else {
        return scope.misdirected(request_policy, refusal).await;
    };
    InnerOutcome {
        response: Ok(response),
        hide_server: ctx.hide_server,
        opens_tunnel: false,
        report: RequestReport {
            final_remote_address: ctx.remote_address,
            route,
            ..RequestReport::default()
        },
    }
}

/// Runs the main pipelines, then, if they produced an error status and an
/// error-scoped configuration applies to it, runs them again under that
/// configuration.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn run_request_pipelines(
    ctx: &mut HttpContext,
    scope: &RequestScope<'_>,
    resolution: &crate::config::resolver::ResolutionResult,
    routing_path: &str,
    control_plane_metadata: ControlPlaneMetadata,
) {
    let Some(request) = ctx.req.take() else {
        return;
    };
    let request_uri = request.uri().clone();
    let (request_parts, body) = request.into_parts();
    let cloned_request = resolution.has_error_config.then(|| {
        let mut request_parts = request_parts.clone();
        ferric_http::connection::remove_body_framing(&mut request_parts.headers);
        http::Request::from_parts(
            request_parts,
            Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync(),
        )
    });
    ctx.req = Some(http::Request::from_parts(request_parts, body));
    ctx.original_uri = Some(request_uri.clone());

    execute_pipeline_stages(
        ctx,
        PipelineRun {
            pipeline: scope.input.pipeline,
            file_pipeline: scope.input.file_pipeline,
            events: &scope.input.events,
            log_prefix: "",
            path_segments: &resolution.location_path.path_segments,
            request_span_key: scope.request_span_key,
            timeout_duration: scope.input.timeout_duration,
            upload: scope.input.upload.as_ref(),
            control_plane_metadata: control_plane_metadata.clone(),
        },
    )
    .await;

    let status = match ctx.res {
        None => 404,
        Some(HttpResponse::BuiltinError(status, _)) => status,
        Some(HttpResponse::Custom(_) | HttpResponse::Abort) => return,
    };
    if status < 400 {
        return;
    }
    ctx.previous_error = Some(status);
    if ctx.req.is_none() {
        ctx.req = cloned_request;
    }
    let Some(request) = &mut ctx.req else {
        return;
    };
    // The first run stripped the location prefix and may have rewritten the
    // path. The rerun does both again, so it has to start from the same URI.
    *request.uri_mut() = request_uri;
    let Some(error_resolution) = scope.input.config_resolver.resolve_error_scoped(
        scope.input.local_address.map(|la| la.ip()),
        scope.input.hostname.as_deref().unwrap_or(""),
        routing_path,
        status,
        ctx,
    ) else {
        return;
    };
    let execute_error_config = matches!(
        (
            error_resolution.configuration.layers.last(),
            resolution.configuration.layers.last(),
        ),
        (Some(config1), Some(config2)) if !Arc::ptr_eq(config1, config2)
    );
    if execute_error_config {
        ctx.configuration = error_resolution.configuration;
        ctx.configuration_id = Some(error_resolution.configuration_id);
        ctx.res = None;

        execute_pipeline_stages(
            ctx,
            PipelineRun {
                pipeline: scope.input.pipeline,
                file_pipeline: scope.input.file_pipeline,
                events: &scope.input.events,
                log_prefix: "Error ",
                path_segments: &resolution.location_path.path_segments,
                request_span_key: scope.request_span_key,
                timeout_duration: scope.input.timeout_duration,
                upload: scope.input.upload.as_ref(),
                control_plane_metadata,
            },
        )
        .await;
    }
}

/// Turns the pipelines' result into the response: a custom response as is,
/// a built-in error through the error pipeline (or the built-in page).
///
/// # Errors
///
/// Returns an error when a stage aborted the request.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn final_response(
    ctx: HttpContext,
    scope: &RequestScope<'_>,
    admin_email: Option<String>,
    control_plane_metadata: ControlPlaneMetadata,
) -> Result<Response<ResponseBody>, io::Error> {
    let trace_context = ctx
        .extensions
        .get::<trace_context::TraceContextKey>()
        .cloned();
    let fallback_trace_id = trace_context.as_ref().map(|tc| tc.trace_id);
    match ctx.res.unwrap_or(HttpResponse::BuiltinError(404, None)) {
        HttpResponse::Custom(response) => Ok(response),
        HttpResponse::BuiltinError(status, headers) => Ok(execute_error_pipeline(
            scope.input.error_pipeline,
            &scope.input.events,
            ErrorPipelineInput {
                error_code: status,
                headers: headers.clone(),
                configuration: ctx.configuration,
                trace_context,
                parent_span_key: scope.request_span_key,
                control_plane_metadata,
                variables: ctx.variables,
            },
        )
        .await
        .unwrap_or_else(|| {
            builtin_error_response(status, headers.as_ref(), admin_email, fallback_trace_id)
        })),
        HttpResponse::Abort => Err(io::Error::other("Aborted")),
    }
}
