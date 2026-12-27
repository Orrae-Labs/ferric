//! HTTP Basic Authentication pipeline stage.
//!
//! Intercepts requests and validates the `Authorization: Basic` header against
//! configured users. Returns 401 for regular requests and 407 for CONNECT
//! requests when authentication fails.

use std::sync::Arc;
use std::time::Instant;

use dashmap::DashMap;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::abuse::{AbuseEvent, AbuseEventType, get_global_abuse_recorder};
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{Event, LogAttributeValue, LogEvent, LogLevel, TraceAttributeValue};
use http::{HeaderMap, HeaderValue, Method};
use rustc_hash::FxBuildHasher;
use tokio::sync::Semaphore;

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
pub(crate) type VerificationLimiter = tokio::sync::RwLock<Option<Arc<Semaphore>>>;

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
    async fn verify_password(&self, plain: &str, hash: &str) -> bool {
        let plain = plain.to_string();
        let hash = hash.to_string();
        let sem = self.verification_limiter.read().await.clone();
        // Held until verification ends, to bound concurrent hash computations.
        let permit = if let Some(sem) = sem {
            sem.acquire_owned().await.ok()
        } else {
            None
        };
        let result =
            zincio::spawn_blocking(move || crate::password_hash::verify_password(&plain, &hash))
                .await
                .unwrap_or(false);
        drop(permit);
        result
    }

    /// Build an authentication challenge response.
    ///
    /// For CONNECT requests, returns 407 Proxy Authentication Required.
    /// For all other requests, returns 401 Unauthorized.
    fn make_auth_challenge_response(ctx: &HttpContext, realm: &str) -> HttpResponse {
        let is_connect = ctx
            .req
            .as_ref()
            .is_some_and(|r| r.method() == Method::CONNECT);

        let status = if is_connect { 407 } else { 401 };
        let header_name = if is_connect {
            http::header::PROXY_AUTHENTICATE
        } else {
            http::header::WWW_AUTHENTICATE
        };

        let challenge = format!("Basic realm=\"{realm}\", charset=\"UTF-8\"");
        let mut headers = HeaderMap::new();
        // The realm is operator supplied and is embedded in the challenge, so it
        // can make the challenge unusable as a header even though `ferron
        // validate` rejects an unusable configured value. Answer without a
        // challenge rather than failing the response.
        if let Ok(value) = HeaderValue::from_str(&challenge) {
            headers.insert(header_name, value);
        }

        HttpResponse::BuiltinError(status, Some(headers))
    }

    fn make_lockout_response(
        ctx: &HttpContext,
        engine: &BruteForceEngine,
        now: Instant,
    ) -> HttpResponse {
        let retry_after = ctx
            .remote_address
            .and_then(|a| engine.retry_after(a.ip(), now));
        let mut header_map = HeaderMap::new();
        if let Some(duration) = retry_after {
            header_map.insert(
                http::header::RETRY_AFTER,
                HeaderValue::from(duration.as_secs()),
            );
        }

        HttpResponse::BuiltinError(429, Some(header_map))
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
            target: "ferron-http-basicauth",
            attributes: vec![
                ("user.name", LogAttributeValue::String(username.to_string())),
                ("client.address", LogAttributeValue::String(client_ip_str)),
                ("ferron.basicauth.locked", LogAttributeValue::Bool(locked)),
            ],
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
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
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("basic_auth"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        // `config` borrows from this handle, so that `ctx` stays free to be changed.
        let configuration = ctx.configuration.clone();
        let Some(config) = parse_basicauth_config(&configuration) else {
            return Ok(StageOutcome::Continue);
        };

        let engine = config
            .brute_force
            .as_ref()
            .map(|limits| self.brute_force_engine(limits));

        let auth_header = ctx
            .req
            .as_ref()
            .and_then(|req| req.headers().get(http::header::AUTHORIZATION))
            .and_then(|v| v.to_str().ok());

        let Some(auth_header) = auth_header else {
            ctx.res = Some(Self::make_auth_challenge_response(ctx, config.realm));
            record_auth_result(ctx, AuthResult::Skip);
            return Ok(StageOutcome::Stop);
        };

        let Some((username, password)) = Self::parse_basic_auth_header(auth_header) else {
            ctx.res = Some(Self::make_auth_challenge_response(ctx, config.realm));
            record_auth_result(ctx, AuthResult::Failure);
            return Ok(StageOutcome::Stop);
        };
        let ip = ctx.remote_address.map(|a| a.ip().to_canonical());

        // Only apply IP-based brute-force protection when a client IP is known
        // (e.g. not for Unix socket listeners, which have no remote address).
        let now = Instant::now();
        if let Some(ip) = ip
            && let Some(engine) = &engine
            && engine.is_locked(ip, now)
        {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Warn,
                message: format!("basicauth: IP '{ip}' locked (brute-force protection)"),
                summary: "Basic auth client locked".into(),
                target: "ferron-http-basicauth",
                attributes: vec![("client.address", LogAttributeValue::String(ip.to_string()))],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
            ctx.res = Some(Self::make_lockout_response(ctx, engine, now));
            record_auth_result(ctx, AuthResult::Failure);
            return Ok(StageOutcome::Stop);
        }

        let Some(stored_hash) = config.password_hash(&username, ctx) else {
            let _fake_hash_matched = self.verify_password("test", FAKE_HASH).await;

            if let Some(ip) = ip {
                if let Some(engine) = &engine {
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
                target: "ferron-http-basicauth",
                attributes: vec![("user.name", LogAttributeValue::String(username.clone()))],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
            ctx.res = Some(Self::make_auth_challenge_response(ctx, config.realm));
            record_auth_result(ctx, AuthResult::Failure);
            return Ok(StageOutcome::Stop);
        };

        if self.verify_password(&password, &stored_hash).await {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Debug,
                message: format!("basicauth: user '{username}' authenticated successfully"),
                summary: "Basic auth succeeded".into(),
                target: "ferron-http-basicauth",
                attributes: vec![("user.name", LogAttributeValue::String(username.clone()))],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
            ctx.auth_user = Some(username.clone());
            record_auth_result(ctx, AuthResult::Success);
            ctx.get_span_attributes()
                .insert("user.name", TraceAttributeValue::String(username));
            Ok(StageOutcome::Continue)
        } else {
            Self::reject_wrong_password(ctx, engine.as_deref(), ip, &username, config.realm);
            Ok(StageOutcome::Stop)
        }
    }
}

/// Outcome of a basic authentication check, as recorded in traces and access logs.
#[derive(Clone, Copy)]
enum AuthResult {
    /// No credentials were sent.
    Skip,
    /// Credentials were malformed or wrong, or the client is locked out.
    Failure,
    /// Credentials matched a configured user.
    Success,
}

impl AuthResult {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Skip => "skip",
            Self::Failure => "failure",
            Self::Success => "success",
        }
    }
}

/// Records `result` in the span attributes and the access log. A failure also sets the
/// `error.type` span attribute to `auth_failed`.
fn record_auth_result(ctx: &mut HttpContext, result: AuthResult) {
    ctx.get_span_attributes().insert(
        "ferron.basicauth.result",
        TraceAttributeValue::StaticStr(result.as_str()),
    );
    if matches!(result, AuthResult::Failure) {
        ctx.get_span_attributes()
            .insert("error.type", TraceAttributeValue::StaticStr("auth_failed"));
    }
    custom_access_log_fields(ctx).insert(
        "ferron.basicauth.result".into(),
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
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferron_http::HttpRequest;
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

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

    // `ferron validate` rejects these; a request must not get through either.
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

    #[test]
    fn locks_client_out_after_too_many_failures() {
        let mut expected = vec![Some(401); 5];
        expected.push(Some(429));
        assert_eq!(wrong_password_statuses(FxHashMap::default(), 6), expected);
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
