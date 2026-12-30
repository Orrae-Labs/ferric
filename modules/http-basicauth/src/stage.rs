//! HTTP Basic Authentication pipeline stage.
//!
//! Validates the credentials of a request against the configured users. For an origin request
//! they are in `Authorization`, and a failed login gets a 401. For a request to the forward proxy
//! they are in `Proxy-Authorization`, and a failed login gets a 407 (RFC 9110 section 11).

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use ferric_core::config::ServerConfigurationValue;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::abuse::{AbuseEvent, AbuseEventType, get_global_abuse_recorder};
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::credentials::AcceptedCredentials;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpRequest, HttpResponse};
use ferric_observability::{Event, LogAttributeValue, LogEvent, LogLevel, TraceAttributeValue};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use rustc_hash::FxBuildHasher;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use typemap_rev::TypeMapKey;

use crate::brute_force::{BruteForceEngine, BruteForceLimits};
use crate::config::parse_basicauth_config;

/// Verified for unknown users, so that their response time is that of a hash
/// check too, which makes usernames harder to guess. It is the hash of the password `fake`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const FAKE_HASH: &str = "$pbkdf2-sha256$600000$\
    qeYaak0VoUEgPTiMip6vZw$n5YRg40xhu3Pl3FQ2lZ1GfhG9YSPVZM0b7iODMzWtM0";

/// Bounds concurrent password verifications. `None` means no limit. The slot is replaced
/// when the configuration is loaded, so it is shared between the loader and its stages.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) type VerificationLimiter = tokio::sync::RwLock<Option<Arc<VerificationSlots>>>;

/// How many requests can wait for a password verification. Without a limit, a flood of logins
/// keeps every request in memory and makes all users wait until it is worked off.
const MAX_WAITING_VERIFICATIONS: usize = 1024;

/// When a client may try again after too many requests wait.
const OVERLOAD_RETRY_AFTER_SECS: u64 = 5;

/// The password verifications that can run, and those that can wait for that.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct VerificationSlots {
    pub(crate) running: Arc<Semaphore>,
    waiting: Semaphore,
}

impl VerificationSlots {
    pub(crate) fn new(concurrency: usize) -> Self {
        Self::with_waiting(concurrency, MAX_WAITING_VERIFICATIONS)
    }

    fn with_waiting(concurrency: usize, waiting: usize) -> Self {
        Self {
            running: Arc::new(Semaphore::new(concurrency)),
            waiting: Semaphore::new(waiting),
        }
    }

    /// Waits for a slot. Returns `None` at once when too many requests already wait.
    async fn acquire(&self) -> Option<OwnedSemaphorePermit> {
        // Freed slots go to waiting requests first, so this does not overtake them.
        if let Ok(permit) = Arc::clone(&self.running).try_acquire_owned() {
            return Some(permit);
        }
        let _place = self.waiting.try_acquire().ok()?;
        Arc::clone(&self.running).acquire_owned().await.ok()
    }
}

/// The failed login of this request. The pipeline runs again for `handle_error`, and each limit
/// counts one attempt once.
struct FailedLogin {
    /// The hash that the password does not match, or `None` if the configuration did not have
    /// the user.
    stored_hash: Option<String>,
    /// The limits that counted it, if brute-force protection was on.
    counted_by: Option<BruteForceLimits>,
}

impl TypeMapKey for FailedLogin {
    type Value = Self;
}

/// Pipeline stage that enforces HTTP Basic Authentication.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BasicAuthStage {
    /// Requests with equal brute-force limits share an engine.
    engines: DashMap<BruteForceLimits, Arc<BruteForceEngine>, FxBuildHasher>,
    verification_limiter: Arc<VerificationLimiter>,
}

impl BasicAuthStage {
    pub(crate) fn new(verification_limiter: Arc<VerificationLimiter>) -> Self {
        Self {
            engines: DashMap::with_hasher(FxBuildHasher),
            verification_limiter,
        }
    }

    /// Returns an owned handle, so that callers hold no `DashMap` shard guard across an `.await`.
    fn brute_force_engine(&self, limits: &BruteForceLimits) -> Arc<BruteForceEngine> {
        self.engines.get(limits).map_or_else(
            || {
                Arc::clone(
                    &self
                        .engines
                        .entry(limits.clone())
                        .or_insert_with(|| Arc::new(BruteForceEngine::new(limits.clone()))),
                )
            },
            |engine| Arc::clone(&engine),
        )
    }

    /// Returns the username and the password from `Basic <base64(username:password)>`.
    fn parse_basic_auth_header(value: &str) -> Option<(String, String)> {
        if value.len() < 6 {
            return None;
        }

        let (scheme, rest) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Basic") {
            return None;
        }

        let decoded =
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, rest.trim()).ok()?;
        let credentials = String::from_utf8(decoded).ok()?;

        let (username, password) = credentials.split_once(':')?;
        Some((username.to_string(), password.to_string()))
    }

    #[expect(
        clippy::future_not_send,
        reason = "zincio tasks belong to one thread-per-core runtime and never move between threads"
    )]
    async fn verify_password(
        &self,
        plain: &str,
        hash: &str,
        is_locked: impl Fn() -> bool,
    ) -> Verification {
        let plain = plain.to_string();
        let hash = hash.to_string();
        let slots = self.verification_limiter.read().await.clone();
        // Held until verification ends, to bound concurrent hash computations.
        let permit = if let Some(slots) = slots {
            let Some(permit) = slots.acquire().await else {
                return Verification::Overloaded;
            };
            Some(permit)
        } else {
            None
        };
        // Requests that came at the same time may have locked the client while this one waited.
        if is_locked() {
            return Verification::LockedOut;
        }
        let checked =
            zincio::spawn_blocking(move || crate::password_hash::verify_password(&plain, &hash))
                .await;
        drop(permit);
        // Checked for a mismatch too: a 401 instead of a 429 would tell the client that the
        // password was wrong.
        if is_locked() {
            return Verification::LockedOut;
        }
        match checked {
            Ok(true) => Verification::Match,
            Ok(false) => Verification::Mismatch,
            Err(_) => Verification::Failed,
        }
    }

    /// Asks for credentials: with a 407 for the forward proxy, with a 401 otherwise.
    fn make_auth_challenge_response(ctx: &HttpContext, realm: &str) -> HttpResponse {
        let (status, header_name) = if ctx
            .req
            .as_ref()
            .is_some_and(|request| is_proxy_request(ctx, request))
        {
            (407, http::header::PROXY_AUTHENTICATE)
        } else {
            (401, http::header::WWW_AUTHENTICATE)
        };

        // A quoted-string (RFC 9110 section 5.6.4).
        let realm = realm.replace('\\', "\\\\").replace('"', "\\\"");
        let challenge = format!("Basic realm=\"{realm}\", charset=\"UTF-8\"");
        let mut headers = HeaderMap::new();
        // The realm is operator supplied and is embedded in the challenge, so it
        // can make the challenge unusable as a header even though `ferric
        // validate` rejects an unusable configured value. Answer without a
        // challenge rather than failing the response.
        if let Ok(value) = HeaderValue::from_str(&challenge) {
            headers.insert(header_name, value);
        }

        HttpResponse::BuiltinError(status, Some(headers))
    }

    fn make_lockout_response(retry_after: Option<std::time::Duration>) -> HttpResponse {
        let mut header_map = HeaderMap::new();
        if let Some(duration) = retry_after {
            header_map.insert(
                http::header::RETRY_AFTER,
                HeaderValue::from(duration.as_secs()),
            );
        }

        HttpResponse::BuiltinError(429, Some(header_map))
    }

    /// Answers a request whose password was not checked with a 503. Not logged as a warning,
    /// because a flood of logins would then also flood the log.
    fn reject_overload(ctx: &mut HttpContext) {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            message: "basicauth: too many requests wait for a password check".to_string(),
            summary: "Basic auth overloaded".into(),
            target: "ferric-http-basicauth",
            attributes: Vec::new(),
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        let headers = HeaderMap::from_iter([(
            http::header::RETRY_AFTER,
            HeaderValue::from(OVERLOAD_RETRY_AFTER_SECS),
        )]);
        ctx.res = Some(HttpResponse::BuiltinError(503, Some(headers)));
        record_auth_result(ctx, AuthResult::Overloaded);
    }

    /// Answers a request whose password check was lost with a 500. The password may be right,
    /// so this counts as no failed login.
    fn reject_failed_verification(ctx: &mut HttpContext) {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Error,
            message: "basicauth: the password check did not finish".to_string(),
            summary: "Basic auth password check failed".into(),
            target: "ferric-http-basicauth",
            attributes: Vec::new(),
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        ctx.res = Some(HttpResponse::BuiltinError(500, None));
        record_auth_result(ctx, AuthResult::Error);
    }

    /// Logs a request of a locked out client and answers it with a 429.
    fn reject_locked_client(
        ctx: &mut HttpContext,
        engine: Option<&BruteForceEngine>,
        ip: Option<std::net::IpAddr>,
    ) {
        let client_ip_str = ip.map_or_default(|ip| ip.to_string());
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: format!("basicauth: IP '{client_ip_str}' locked (brute-force protection)"),
            summary: "Basic auth client locked".into(),
            target: "ferric-http-basicauth",
            attributes: vec![("client.address", LogAttributeValue::String(client_ip_str))],
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        let retry_after = ip
            .zip(engine)
            .and_then(|(ip, engine)| engine.retry_after(ip, Instant::now()));
        ctx.res = Some(Self::make_lockout_response(retry_after));
        record_auth_result(ctx, AuthResult::Failure);
    }

    /// Counts the attempt for a user that does not exist and asks for credentials again.
    fn reject_unknown_user(
        ctx: &mut HttpContext,
        engine: Option<&BruteForceEngine>,
        ip: Option<std::net::IpAddr>,
        username: &str,
        realm: &str,
    ) {
        if let Some(ip) = ip {
            if let Some(engine) = engine {
                engine.record_failure(ip, Instant::now());
            }
            record_brute_force_abuse(
                ctx,
                ip,
                format!("Brute-force failure for unknown user '{username}'"),
            );
        }
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: format!("basicauth: authentication failed for unknown user '{username}'"),
            summary: "Basic auth failed for unknown user".into(),
            target: "ferric-http-basicauth",
            attributes: vec![("user.name", LogAttributeValue::String(username.to_string()))],
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        ctx.res = Some(Self::make_auth_challenge_response(ctx, realm));
        record_auth_result(ctx, AuthResult::Failure);
    }

    /// Handles a known user whose password did not match: records the failure for brute-force
    /// protection and abuse tracking, logs it, and answers with an authentication challenge.
    fn reject_wrong_password(
        ctx: &mut HttpContext,
        engine: Option<&BruteForceEngine>,
        ip: Option<std::net::IpAddr>,
        username: &str,
        realm: &str,
    ) {
        let locked = ip
            .zip(engine)
            .is_some_and(|(ip, engine)| engine.record_failure(ip, Instant::now()));
        if let Some(ip) = ip {
            record_brute_force_abuse(
                ctx,
                ip,
                format!("Brute-force failure for user '{username}'"),
            );
        }
        let client_ip_str = ip.map_or_default(|ip| ip.to_string());
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Warn,
            message: format!(
                "basicauth: authentication failed for user '{}'{}",
                username,
                if locked {
                    format!(" (client {client_ip_str} now locked)")
                } else {
                    String::new()
                }
            ),
            summary: "Basic auth failed".into(),
            target: "ferric-http-basicauth",
            attributes: vec![
                ("user.name", LogAttributeValue::String(username.to_string())),
                ("client.address", LogAttributeValue::String(client_ip_str)),
                ("ferric.basicauth.locked", LogAttributeValue::Bool(locked)),
            ],
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
        ctx.res = Some(Self::make_auth_challenge_response(ctx, realm));
        record_auth_result(ctx, AuthResult::Failure);
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for BasicAuthStage {
    fn name(&self) -> &'static str {
        "basicauth"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            // These redirect or refuse a request before it needs a login, so
            // that no password crosses a plain HTTP connection.
            StageConstraint::After("https_redirect".to_string()),
            StageConstraint::After("http_response".to_string()),
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("basic_auth"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        // `config` borrows from this handle, so that `ctx` stays free to be changed.
        let configuration = ctx.configuration.clone();
        let Some(config) = parse_basicauth_config(&configuration, ctx) else {
            return Ok(StageOutcome::Continue);
        };

        let engine = config
            .brute_force
            .as_ref()
            .map(|limits| self.brute_force_engine(limits));

        let credentials = ctx.req.as_ref().and_then(|request| {
            let header = credentials_header(ctx, request);
            let value = request.headers().get(&header)?;
            Some((header, value))
        });

        let Some((header, credentials)) = credentials else {
            ctx.res = Some(Self::make_auth_challenge_response(ctx, &config.realm));
            record_auth_result(ctx, AuthResult::Skip);
            return Ok(StageOutcome::Stop);
        };

        let credentials = credentials
            .to_str()
            .ok()
            .and_then(Self::parse_basic_auth_header);
        let Some((username, password)) = credentials else {
            ctx.res = Some(Self::make_auth_challenge_response(ctx, &config.realm));
            record_auth_result(ctx, AuthResult::Failure);
            return Ok(StageOutcome::Stop);
        };
        let stored_hash = config.password_hash(&username, ctx);
        let earlier = ctx.get::<FailedLogin>();
        let is_checked = earlier.is_some_and(|login| login.stored_hash == stored_hash);
        let is_counted = earlier.is_some_and(|login| login.counted_by == config.brute_force);
        let counting = engine.as_deref().filter(|_| !is_counted);
        let ip = ctx.remote_address.map(|a| a.ip().to_canonical());

        // Only apply IP-based brute-force protection when a client IP is known
        // (e.g. not for Unix socket listeners, which have no remote address).
        let is_locked = || {
            ip.zip(engine.as_deref())
                .is_some_and(|(ip, engine)| engine.is_locked(ip, Instant::now()))
        };
        // This request itself can have locked the client.
        if !(is_checked && is_counted) && is_locked() {
            Self::reject_locked_client(ctx, engine.as_deref(), ip);
            return Ok(StageOutcome::Stop);
        }

        // An unknown user costs a check as well, so that the time tells no user names.
        let checked = match &stored_hash {
            _ if is_checked => Verification::Mismatch,
            Some(stored_hash) => {
                self.verify_password(&password, stored_hash, is_locked)
                    .await
            }
            None => match self.verify_password("test", FAKE_HASH, is_locked).await {
                Verification::Match => Verification::Mismatch,
                other @ (Verification::Mismatch
                | Verification::LockedOut
                | Verification::Overloaded
                | Verification::Failed) => other,
            },
        };
        match checked {
            Verification::Match => {
                ctx.events.emit(Event::Log(LogEvent {
                    level: LogLevel::Debug,
                    message: format!("basicauth: user '{username}' authenticated successfully"),
                    summary: "Basic auth succeeded".into(),
                    target: "ferric-http-basicauth",
                    attributes: vec![("user.name", LogAttributeValue::String(username.clone()))],
                    trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
                }));
                ctx.auth_user = Some(username.clone());
                ctx.insert::<AcceptedCredentials>(header);
                record_auth_result(ctx, AuthResult::Success);
                ctx.get_span_attributes()
                    .insert("user.name", TraceAttributeValue::String(username));
                Ok(StageOutcome::Continue)
            }
            Verification::Mismatch => {
                let reject = if stored_hash.is_some() {
                    Self::reject_wrong_password
                } else {
                    Self::reject_unknown_user
                };
                reject(ctx, counting, ip, &username, &config.realm);
                ctx.insert::<FailedLogin>(FailedLogin {
                    stored_hash,
                    counted_by: config.brute_force,
                });
                Ok(StageOutcome::Stop)
            }
            Verification::LockedOut => {
                Self::reject_locked_client(ctx, engine.as_deref(), ip);
                Ok(StageOutcome::Stop)
            }
            Verification::Overloaded => {
                Self::reject_overload(ctx);
                Ok(StageOutcome::Stop)
            }
            Verification::Failed => {
                Self::reject_failed_verification(ctx);
                Ok(StageOutcome::Stop)
            }
        }
    }
}

/// Whether the forward proxy answers the request, so that the login is for the proxy.
///
/// Without `forward_proxy`, a request with a full URL is for this server (RFC 9112 section 3.2.2)
/// and needs the same login as one with a path.
fn is_proxy_request(ctx: &HttpContext, request: &HttpRequest) -> bool {
    if request.method() == Method::CONNECT {
        return true;
    }
    request.uri().host().is_some()
        && ctx
            .configuration
            .get_entry("forward_proxy", false)
            .is_some_and(|entry| {
                entry
                    .args
                    .first()
                    .and_then(ServerConfigurationValue::as_boolean)
                    != Some(false)
            })
}

/// The header that has the credentials for this server.
fn credentials_header(ctx: &HttpContext, request: &HttpRequest) -> HeaderName {
    // A CONNECT request reaches no origin with its headers, so `Authorization` can only be for the
    // proxy. In any other proxy request, it is for the origin.
    let is_in_authorization = request.method() == Method::CONNECT
        && !request
            .headers()
            .contains_key(http::header::PROXY_AUTHORIZATION);
    if is_proxy_request(ctx, request) && !is_in_authorization {
        http::header::PROXY_AUTHORIZATION
    } else {
        http::header::AUTHORIZATION
    }
}

/// What a password check found.
enum Verification {
    Match,
    Mismatch,
    /// The client is locked out, so the password says nothing.
    LockedOut,
    /// Too many requests wait, so the password was not checked.
    Overloaded,
    /// The check did not finish, so the password can be right or wrong.
    Failed,
}

/// Outcome of a basic authentication check, as recorded in traces and access logs.
#[derive(Clone, Copy)]
enum AuthResult {
    /// No credentials were sent.
    Skip,
    /// Credentials were malformed or wrong, or the client is locked out.
    Failure,
    /// Too many requests waited, so the credentials were not checked.
    Overloaded,
    /// The password check did not finish.
    Error,
    /// Credentials matched a configured user.
    Success,
}

impl AuthResult {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Failure => "failure",
            Self::Overloaded => "overloaded",
            Self::Error => "error",
            Self::Success => "success",
        }
    }
}

/// Records `result` in the span attributes and the access log. A failure also sets the
/// `error.type` span attribute to `auth_failed`.
fn record_auth_result(ctx: &mut HttpContext, result: AuthResult) {
    ctx.get_span_attributes().insert(
        "ferric.basicauth.result",
        TraceAttributeValue::StaticStr(result.as_str()),
    );
    if matches!(result, AuthResult::Failure) {
        ctx.get_span_attributes()
            .insert("error.type", TraceAttributeValue::StaticStr("auth_failed"));
    }
    custom_access_log_fields(ctx).insert(
        "ferric.basicauth.result".into(),
        CustomAccessLogField::String(result.as_str().into()),
    );
}

/// Reports a brute-force failure from `ip` to the global abuse recorder, if one is set.
fn record_brute_force_abuse(ctx: &HttpContext, ip: std::net::IpAddr, description: String) {
    if let Some(recorder) = get_global_abuse_recorder() {
        let abuse_event = AbuseEvent::new(AbuseEventType::BruteForceFailure, ip, description, 60);
        recorder.record_event(&abuse_event, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use bytes::Bytes;
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_http::HttpRequest;
    use ferric_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    struct NamedStage {
        name: &'static str,
        after: &'static str,
    }

    #[async_trait::async_trait(?Send)]
    impl Stage<HttpContext> for NamedStage {
        fn name(&self) -> &str {
            self.name
        }

        fn constraints(&self) -> Vec<StageConstraint> {
            vec![StageConstraint::After(self.after.to_string())]
        }

        async fn run(&self, _ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
            Ok(StageOutcome::Continue)
        }
    }

    // Requirement: a client that is redirected to HTTPS or refused is not asked for a password.
    #[test]
    fn redirects_and_denials_run_before_the_login() {
        let registry = ferric_core::registry::StageRegistry::<HttpContext>::new();
        registry.register(|| Arc::new(BasicAuthStage::new(Arc::default())));
        // Stages without an order between them run in reverse order of their names, so
        // these two become ready after `basicauth`.
        for (name, after) in [
            ("a", ""),
            ("https_redirect", "a"),
            ("http_response", "https_redirect"),
        ] {
            registry.register(move || Arc::new(NamedStage { name, after }));
        }
        let order: Vec<String> = registry
            .get_ordered_factories()
            .unwrap()
            .iter()
            .map(|factory| factory().name().to_string())
            .collect();
        assert_eq!(order.last().unwrap(), "basicauth", "{order:?}");
    }

    fn make_test_context_with_auth_header(
        auth_header: Option<&str>,
        config: Option<LayeredConfiguration>,
    ) -> HttpContext {
        let mut builder = Request::builder().uri("/path");
        if let Some(auth) = auth_header {
            builder = builder.header(http::header::AUTHORIZATION, auth);
        }
        let req: HttpRequest = builder
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = config.unwrap_or_default();
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("192.0.2.1:12345".parse().unwrap());
        ctx
    }

    fn make_basicauth_config(users: Vec<(&str, &str)>) -> LayeredConfiguration {
        make_basicauth_config_with(users, FxHashMap::default())
    }

    fn make_basicauth_config_with(
        users: Vec<(&str, &str)>,
        mut inner_directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> LayeredConfiguration {
        let mut users_block_directives = FxHashMap::default();
        for (username, hash) in users {
            users_block_directives.insert(
                username.to_string(),
                vec![ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::String(hash.to_string(), None)],
                    children: None,
                    span: None,
                }],
            );
        }

        inner_directives.insert(
            "users".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(ServerConfigurationBlock {
                    directives: Arc::new(users_block_directives),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
                span: None,
            }],
        );

        let mut directives = FxHashMap::default();
        directives.insert(
            "basic_auth".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(ServerConfigurationBlock {
                    directives: Arc::new(inner_directives),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
                span: None,
            }],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    fn make_basic_auth_header(username: &str, password: &str) -> String {
        let credentials = format!("{username}:{password}");
        let encoded = base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes());
        format!("Basic {encoded}")
    }

    fn assert_auth_challenge(ctx: &HttpContext) {
        let Some(HttpResponse::BuiltinError(401, Some(headers))) = &ctx.res else {
            panic!("expected a 401 response with headers");
        };
        assert_eq!(
            headers.get(http::header::WWW_AUTHENTICATE).unwrap(),
            "Basic realm=\"Restricted Access\", charset=\"UTF-8\""
        );
    }

    #[tokio::test]
    async fn rejects_missing_auth_header() {
        let stage = BasicAuthStage::new(Arc::default());
        let config = make_basicauth_config(vec![("alice", "$argon2id$v=19$m=19456,t=2,p=1$abc")]);

        let mut ctx = make_test_context_with_auth_header(None, Some(config));
        let result = stage.run(&mut ctx).await.unwrap();

        assert_eq!(result, StageOutcome::Stop, "should stop pipeline");
        assert_auth_challenge(&ctx);
    }

    // Requirement: only a request without credentials counts as `skip`.
    #[tokio::test]
    async fn unreadable_credentials_are_a_failure() {
        let results = |header: Option<&[u8]>| {
            let config = make_basicauth_config(vec![("alice", FAKE_HASH)]);
            let mut ctx = make_test_context_with_auth_header(None, Some(config));
            if let (Some(header), Some(request)) = (header, &mut ctx.req) {
                let value = HeaderValue::from_bytes(header).unwrap();
                request
                    .headers_mut()
                    .insert(http::header::AUTHORIZATION, value);
            }
            async move {
                BasicAuthStage::new(Arc::default())
                    .run(&mut ctx)
                    .await
                    .unwrap();
                assert_auth_challenge(&ctx);
                let result = ctx.get_span_attributes().get("ferric.basicauth.result");
                match result {
                    Some(TraceAttributeValue::StaticStr(result)) => Some(*result),
                    _ => None,
                }
            }
        };
        assert_eq!(results(None).await, Some("skip"));
        assert_eq!(results(Some(b"Basic \xe9")).await, Some("failure"));
        assert_eq!(results(Some(b"Bearer token")).await, Some("failure"));
    }

    // `ferric validate` rejects these; a request must not get through either.
    #[tokio::test]
    async fn basic_auth_without_a_usable_user_rejects_requests() {
        let bare = ServerConfigurationDirectiveEntry {
            args: vec![],
            children: None,
            span: None,
        };
        let without_users = ServerConfigurationDirectiveEntry {
            children: Some(ServerConfigurationBlock::default()),
            ..bare.clone()
        };
        for basic_auth in [bare, without_users] {
            let mut config = LayeredConfiguration::new();
            config.add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(FxHashMap::from_iter([(
                    "basic_auth".to_string(),
                    vec![basic_auth],
                )])),
                matchers: FxHashMap::default(),
                span: None,
            }));
            let stage = BasicAuthStage::new(Arc::default());
            let mut ctx = make_test_context_with_auth_header(None, Some(config));
            assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
            assert_auth_challenge(&ctx);
        }
    }

    #[test]
    fn rejects_unknown_user() {
        // Had to use `zincio`, since this test uses zincio::spawn_blocking,
        // which would fail on Tokio.
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async move {
            let stage = BasicAuthStage::new(Arc::default());
            let config =
                make_basicauth_config(vec![("alice", "$argon2id$v=19$m=19456,t=2,p=1$abc")]);

            let auth_header = make_basic_auth_header("bob", "somepassword");
            let mut ctx = make_test_context_with_auth_header(Some(&auth_header), Some(config));
            let result = stage.run(&mut ctx).await.unwrap();

            assert_eq!(result, StageOutcome::Stop, "should stop pipeline");
            assert_auth_challenge(&ctx);
        });
    }

    /// Sends `count` requests with a wrong password and returns the response statuses.
    fn wrong_password_statuses(
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
        count: usize,
    ) -> Vec<Option<u16>> {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async move {
            let stage = BasicAuthStage::new(Arc::default());
            let config = make_basicauth_config_with(
                vec![("alice", "$pbkdf2-sha256$1$c2FsdA$aGFzaA")],
                directives,
            );
            let auth_header = make_basic_auth_header("alice", "wrong");
            let mut statuses = Vec::new();
            for _ in 0..count {
                let mut ctx =
                    make_test_context_with_auth_header(Some(&auth_header), Some(config.clone()));
                stage.run(&mut ctx).await.unwrap();
                statuses.push(ctx.res.and_then(|response| match response {
                    HttpResponse::BuiltinError(status, _) => Some(status),
                    HttpResponse::Custom(_) | HttpResponse::Abort => None,
                }));
            }
            statuses
        })
    }

    /// Runs one request per password at the same time and returns the response statuses, with
    /// `None` for an accepted request.
    fn parallel_statuses(
        slots: VerificationSlots,
        passwords: Vec<&'static str>,
    ) -> Vec<Option<u16>> {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async move {
            let limiter = VerificationLimiter::new(Some(Arc::new(slots)));
            let stage = Arc::new(BasicAuthStage::new(Arc::new(limiter)));
            // The hash of the password `right`.
            let hash = "$pbkdf2-sha256$1$c2FsdHNhbHQ$VOXPETF6Rd9XkFFDfSCLc5Dvz8sP5fAnraBdWuFL7Vk";
            let config = make_basicauth_config(vec![("alice", hash)]);
            let requests: Vec<_> = passwords
                .into_iter()
                .map(|password| {
                    let auth_header = make_basic_auth_header("alice", password);
                    let config = config.clone();
                    let stage = Arc::clone(&stage);
                    zincio::spawn(async move {
                        let mut ctx =
                            make_test_context_with_auth_header(Some(&auth_header), Some(config));
                        stage.run(&mut ctx).await.unwrap();
                        ctx.res.and_then(|response| match response {
                            HttpResponse::BuiltinError(status, _) => Some(status),
                            HttpResponse::Custom(_) | HttpResponse::Abort => None,
                        })
                    })
                })
                .collect();
            let mut statuses = Vec::new();
            for request in requests {
                statuses.push(request.await);
            }
            statuses
        })
    }

    // Requirement: only a limited number of requests wait. The others are told to come back, and
    // that is not a failed login.
    #[test]
    fn requests_over_the_queue_limit_get_503() {
        let statuses = parallel_statuses(VerificationSlots::with_waiting(1, 3), vec!["right"; 20]);
        let count = |status| statuses.iter().filter(|it| **it == status).count();
        assert_eq!((count(None), count(Some(503))), (4, 16));

        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            let limiter =
                VerificationLimiter::new(Some(Arc::new(VerificationSlots::with_waiting(0, 0))));
            let stage = BasicAuthStage::new(Arc::new(limiter));
            // An unknown user gets the same answer.
            for user in ["alice", "mallory"] {
                let mut ctx = make_test_context_with_auth_header(
                    Some(&make_basic_auth_header(user, "guess")),
                    Some(make_basicauth_config(vec![(
                        "alice",
                        "$pbkdf2-sha256$1$c2FsdA$aGFzaA",
                    )])),
                );
                stage.run(&mut ctx).await.unwrap();
                let Some(HttpResponse::BuiltinError(503, Some(headers))) = ctx.res else {
                    panic!("expected a 503");
                };
                assert_eq!(headers[http::header::RETRY_AFTER], "5");
            }
        });
    }

    /// Loses every task, as a pool does that shuts down or whose task panics.
    struct LosingPool;

    impl zincio::blocking::BlockingThreadPool for LosingPool {
        fn spawn(&self, _task: Box<dyn FnOnce() + Send + 'static>) {}
    }

    // Requirement: a password that Ferric could not check is a server error. It does not
    // count as a failed login.
    #[test]
    fn a_lost_verification_is_not_a_wrong_password() {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .blocking_pool(Box::new(LosingPool))
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            let stage = BasicAuthStage::new(Arc::default());
            let config = make_basicauth_config(vec![("alice", "$pbkdf2-sha256$1$c2FsdA$aGFzaA")]);
            // More than `max_attempts`, also for an unknown user.
            for user in ["alice", "mallory"].repeat(5) {
                let mut ctx = make_test_context_with_auth_header(
                    Some(&make_basic_auth_header(user, "password")),
                    Some(config.clone()),
                );
                assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
                assert!(matches!(
                    ctx.res,
                    Some(HttpResponse::BuiltinError(500, None))
                ));
                assert_eq!(ctx.auth_user, None);
            }
        });
    }

    // Requirement: requests that wait for a verification cannot test more passwords than
    // `max_attempts`, and their responses do not tell a right password from a wrong one.
    #[test]
    fn parallel_guesses_do_not_get_past_the_lockout() {
        let mut passwords = vec!["wrong"; 20];
        passwords[10] = "right";
        let mut expected = vec![Some(401); 5];
        expected.resize(20, Some(429));
        assert_eq!(
            parallel_statuses(VerificationSlots::new(1), passwords),
            expected
        );

        let statuses = parallel_statuses(VerificationSlots::new(64), vec!["wrong"; 60]);
        let count = |status| statuses.iter().filter(|it| **it == Some(status)).count();
        assert_eq!((count(401), count(429)), (5, 55));

        assert_eq!(
            parallel_statuses(VerificationSlots::new(64), vec!["right"; 20]),
            vec![None; 20]
        );
    }

    #[test]
    fn locks_client_out_after_too_many_failures() {
        let mut expected = vec![Some(401); 5];
        expected.push(Some(429));
        assert_eq!(wrong_password_statuses(FxHashMap::default(), 6), expected);
    }

    // Requirement: a wrong password counts once when the pipeline runs again for
    // `handle_error`. Another password for the user is still checked in that run.
    #[test]
    fn a_second_run_does_not_count_the_login_again() {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            for user in ["alice", "mallory"] {
                let stage = BasicAuthStage::new(Arc::default());
                let config =
                    make_basicauth_config(vec![("alice", "$pbkdf2-sha256$1$c2FsdA$aGFzaA")]);
                let auth_header = make_basic_auth_header(user, "right");
                for _ in 0..5 {
                    let mut ctx = make_test_context_with_auth_header(
                        Some(&auth_header),
                        Some(config.clone()),
                    );
                    for _ in 0..2 {
                        ctx.res = None;
                        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
                        assert_auth_challenge(&ctx);
                    }
                }
                let mut ctx =
                    make_test_context_with_auth_header(Some(&auth_header), Some(config.clone()));
                stage.run(&mut ctx).await.unwrap();
                assert!(matches!(ctx.res, Some(HttpResponse::BuiltinError(429, _))));
            }

            let stage = BasicAuthStage::new(Arc::default());
            let mut ctx = make_test_context_with_auth_header(
                Some(&make_basic_auth_header("alice", "right")),
                Some(make_basicauth_config(vec![(
                    "alice",
                    "$pbkdf2-sha256$1$c2FsdA$aGFzaA",
                )])),
            );
            stage.run(&mut ctx).await.unwrap();
            assert_auth_challenge(&ctx);
            ctx.configuration = make_basicauth_config(vec![(
                "alice",
                "$pbkdf2-sha256$1$c2FsdHNhbHQ$VOXPETF6Rd9XkFFDfSCLc5Dvz8sP5fAnraBdWuFL7Vk",
            )]);
            assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        });
    }

    // Requirement: a second password of a `handle_error` block does not count the request again
    // for the same limits, but a limit that only this block has counts it.
    #[test]
    fn each_limit_counts_a_request_once() {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            let config = |hash, protection| {
                let arguments = vec![ServerConfigurationValue::Boolean(protection, None)];
                let entry = ServerConfigurationDirectiveEntry {
                    args: arguments,
                    children: None,
                    span: None,
                };
                make_basicauth_config_with(
                    vec![("alice", hash)],
                    FxHashMap::from_iter([("brute_force_protection".to_owned(), vec![entry])]),
                )
            };
            let [hash, other_hash] = [
                "$pbkdf2-sha256$1$c2FsdA$aGFzaA",
                "$pbkdf2-sha256$1$c2FsdA$b3RoZXI",
            ];
            for (first, second) in [
                (config(hash, true), config(other_hash, true)),
                (config(hash, false), config(hash, true)),
            ] {
                let stage = BasicAuthStage::new(Arc::default());
                let auth_header = make_basic_auth_header("alice", "wrong");
                let mut statuses = Vec::new();
                for _ in 0..6 {
                    let mut ctx =
                        make_test_context_with_auth_header(Some(&auth_header), Some(first.clone()));
                    stage.run(&mut ctx).await.unwrap();
                    ctx.res = None;
                    ctx.configuration = second.clone();
                    stage.run(&mut ctx).await.unwrap();
                    let Some(HttpResponse::BuiltinError(status, _)) = ctx.res else {
                        panic!("expected a refusal");
                    };
                    statuses.push(status);
                }
                assert_eq!(statuses[..4], [401; 4]);
                assert_eq!(statuses[5], 429);
            }
        });
    }

    // Requirement: RFC 9110 sections 5.6.4 and 11.5, the realm is a quoted-string, in which a quote
    // and a backslash are escaped.
    #[test]
    fn the_challenge_quotes_the_realm() {
        for (realm, quoted) in [
            ("Admin", r#""Admin""#),
            (r#"Bob "Admin" area"#, r#""Bob \"Admin\" area""#),
            (r"DOMAIN\users", r#""DOMAIN\\users""#),
        ] {
            let ctx = make_test_context_with_auth_header(None, None);
            let HttpResponse::BuiltinError(401, Some(headers)) =
                BasicAuthStage::make_auth_challenge_response(&ctx, realm)
            else {
                panic!("expected a 401 with a challenge");
            };
            assert_eq!(
                headers["www-authenticate"],
                format!(r#"Basic realm={quoted}, charset="UTF-8""#)
            );
        }
    }

    // Requirement: RFC 9110 section 11.7, a login for the forward proxy is in `Proxy-Authorization`
    // and the challenge for it is a 407. `Authorization` of a forwarded request is for the origin,
    // and neither header stands in for the other. CONNECT also takes `Authorization`.
    #[test]
    fn the_forward_proxy_has_its_own_credentials() {
        const PROXY: &str = "proxy-authorization";
        const ORIGIN: &str = "authorization";
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            for (method, uri, forward_proxy, sent, expected) in [
                ("GET", "http://a.example/", Some(true), PROXY, Ok(PROXY)),
                ("GET", "http://a.example/", Some(true), ORIGIN, Err(407)),
                ("CONNECT", "a.example:443", Some(true), PROXY, Ok(PROXY)),
                ("CONNECT", "a.example:443", Some(true), ORIGIN, Ok(ORIGIN)),
                ("CONNECT", "a.example:443", Some(true), "x-none", Err(407)),
                ("GET", "http://a.example/", Some(false), PROXY, Err(401)),
                ("GET", "http://a.example/", Some(false), ORIGIN, Ok(ORIGIN)),
                ("GET", "http://a.example/", None, PROXY, Err(401)),
                ("GET", "http://a.example/", None, ORIGIN, Ok(ORIGIN)),
                ("GET", "/", Some(true), PROXY, Err(401)),
                ("GET", "/", Some(true), ORIGIN, Ok(ORIGIN)),
            ] {
                let mut configuration = make_basicauth_config(vec![(
                    "alice",
                    "$pbkdf2-sha256$1$c2FsdHNhbHQ$VOXPETF6Rd9XkFFDfSCLc5Dvz8sP5fAnraBdWuFL7Vk",
                )]);
                if let Some(is_on) = forward_proxy {
                    let entry = ServerConfigurationDirectiveEntry {
                        args: vec![ServerConfigurationValue::Boolean(is_on, None)],
                        children: None,
                        span: None,
                    };
                    configuration.mark_current_skip_noinherit();
                    configuration.add_layer(Arc::new(ServerConfigurationBlock {
                        directives: Arc::new(FxHashMap::from_iter([(
                            "forward_proxy".to_string(),
                            vec![entry],
                        )])),
                        matchers: FxHashMap::default(),
                        span: None,
                    }));
                }
                let mut ctx = make_test_context_with_auth_header(None, Some(configuration));
                let request = ctx.req.as_mut().unwrap();
                *request.method_mut() = method.parse().unwrap();
                *request.uri_mut() = uri.parse().unwrap();
                request.headers_mut().insert(
                    sent,
                    make_basic_auth_header("alice", "right").parse().unwrap(),
                );

                BasicAuthStage::new(Arc::default())
                    .run(&mut ctx)
                    .await
                    .unwrap();

                let case = format!("{method} {uri} {forward_proxy:?} {sent}");
                let accepted = ctx.get::<AcceptedCredentials>().map(HeaderName::as_str);
                match expected {
                    Ok(header) => {
                        assert!(ctx.res.is_none(), "{case}");
                        assert_eq!(accepted, Some(header), "{case}");
                    }
                    Err(expected) => {
                        let Some(HttpResponse::BuiltinError(status, Some(headers))) = &ctx.res
                        else {
                            panic!("expected a challenge: {case}");
                        };
                        assert_eq!(*status, expected, "{case}");
                        assert_eq!(accepted, None, "{case}");
                        let is_proxy = expected == 407;
                        assert_eq!(headers.contains_key("proxy-authenticate"), is_proxy);
                        assert_eq!(headers.contains_key("www-authenticate"), !is_proxy);
                    }
                }
            }
        });
    }

    // Requirement: other modules can tell that the header held credentials for Ferric.
    #[test]
    fn an_accepted_login_names_its_header() {
        let rt = zincio::RuntimeBuilder::new()
            .driver(zincio::DriverKind::Mock)
            .default_blocking_pool(64)
            .build()
            .expect("failed to build runtime");
        rt.block_on(async {
            for (password, expected) in [
                ("right", Some(&http::header::AUTHORIZATION)),
                ("wrong", None),
            ] {
                let stage = BasicAuthStage::new(Arc::default());
                let mut ctx = make_test_context_with_auth_header(
                    Some(&make_basic_auth_header("alice", password)),
                    Some(make_basicauth_config(vec![(
                        "alice",
                        "$pbkdf2-sha256$1$c2FsdHNhbHQ$VOXPETF6Rd9XkFFDfSCLc5Dvz8sP5fAnraBdWuFL7Vk",
                    )])),
                );
                stage.run(&mut ctx).await.unwrap();
                assert_eq!(ctx.get::<AcceptedCredentials>(), expected, "{password}");
            }
        });
    }

    #[test]
    fn disabled_brute_force_protection_never_locks() {
        let directives = FxHashMap::from_iter([(
            "brute_force_protection".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        )]);
        assert_eq!(
            wrong_password_statuses(directives, 100),
            vec![Some(401); 100]
        );
    }

    #[test]
    fn parses_basic_auth_header_correctly() {
        let header = make_basic_auth_header("alice", "secret123");
        let (user, pass) = BasicAuthStage::parse_basic_auth_header(&header).unwrap();
        assert_eq!(user, "alice");
        assert_eq!(pass, "secret123");
    }

    #[test]
    fn rejects_malformed_auth_header() {
        assert!(BasicAuthStage::parse_basic_auth_header("InvalidFormat").is_none());
        assert!(BasicAuthStage::parse_basic_auth_header("Basic not-base64!!!").is_none());
        assert!(BasicAuthStage::parse_basic_auth_header("Basic bm9jb2xvbg==").is_none());
    }
}
