use bytes::Bytes;
use ferric_observability::{Event, LogEvent, LogLevel};
use http::header;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full};
use rustc_hash::FxHashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use ahash::AHashMap;
use ferric_core::pipeline::{PipelineError, StageOutcome};
use ferric_http::background::BackgroundRequest;
use ferric_http::{HttpContext, HttpResponse};

use crate::config::{CacheConfig, CacheZoneId};
use crate::lscache::{
    LiteSpeedCacheControl, PurgeMode, PurgeOperation, PurgeSelector, ScopedTag,
    collect_lsc_cookies, parse_litespeed_cache_control, parse_litespeed_purge,
    parse_litespeed_tags, parse_litespeed_vary,
};
use crate::policy::{
    CacheScope, RejectReason, RequestCachePolicy, RequestReason, ResponseCacheDecision, STORABLE,
    StoreTerms, evaluate_response_policy, parse_request_policy, satisfies_freshness_constraints,
    upstream_age,
};
use crate::store::{
    AnsweredRequest, CacheStore, Fetch, HeadMatch, HeaderUpdate, LookupEntry, LookupHit,
    LookupMiss, LookupOutcome, NotStored, PrivatePurge, PurgeId, StoreOutcome, StoreStats,
    StoredEntry, Validators, VaryRule, merge_revalidation_headers,
};

use super::helpers::{propagation_secret_verified, purge_allowed, resolve_zone_id};
use super::key::{
    CertificateDigest, KeyContext, RequestHost, build_base_key, build_private_cache_key,
    build_vary_rule, has_vary_cookie_alias, parse_cookies,
};
use super::outcome::{
    CacheOutcome, CacheResult, emit_eviction_metrics, emit_request_metric,
    emit_singleflight_metrics, report,
};
use super::purge::{PURGE_SOURCE_HEADER, invalidate_groups, invalidate_url, purge};
use super::response_helpers::{
    BufferedBody, CacheHeaderState, CollectBodyOutcome, ForwardReason, annotate_response_headers,
    append_lsc_cookies_as_set_cookie, collect_body_with_limit, response_from_parts,
    response_from_streaming_parts, strip_internal_headers,
};
use super::revalidation::{Candidate, Confirmation, Nominated, validators_of};
use super::served::{ClientRequest, ServedState, answer, is_not_modified_for, not_modified};
use super::{
    BackgroundStateKey, HttpCacheStage, InflightGuard, LookupResult, Recipient, RequestState,
    RequestStateKey, STAGE_NAME,
};

const LOG_TARGET: &str = "ferric-http-cache";

/// Body type of the responses this stage builds and forwards.
type Body = UnsyncBoxBody<Bytes, std::io::Error>;

/// The upstream response as the inverse pass sees it; `None` body for a
/// builtin error page.
type UpstreamResponse = Response<Option<Body>>;

/// What the forward pass reads from the request before it is handed on.
#[derive(Clone)]
struct ForwardRequest {
    method: Method,
    path: String,
    /// The path before `location` and `rewrite` changed it.
    requested_path: String,
    purge_url: String,
    request_headers: HeaderMap,
    request_cookies: AHashMap<String, String>,
    request_policy: RequestCachePolicy,
    has_authorization: bool,
    host: RequestHost,
    base_key: String,
    private_key: Option<String>,
}

impl ForwardRequest {
    /// Reads the request from `ctx`.
    ///
    /// Returns `None` when there is no request, or when it is not known which
    /// configuration it matched: the key could then not tell it from a request
    /// that has other rules.
    fn read(ctx: &HttpContext, config: &CacheConfig) -> Option<Self> {
        let request = ctx.req.as_ref()?;
        let configuration = ctx.configuration_id?;
        let request_headers = request.headers().clone();
        let request_cookies = parse_cookies(&request_headers);
        let host = RequestHost::of(
            &request_headers,
            ctx.original_uri.as_ref().unwrap_or_else(|| request.uri()),
        );
        let request_policy = if ctx.previous_error.is_some() {
            // A `handle_error` block runs under other rules than the page it
            // replaces, such as `auth_to false`, but for the same URL. It must
            // neither get the entry of the page nor replace it.
            RequestCachePolicy {
                allow_store: false,
                requires_revalidation: false,
                max_age: None,
                min_fresh: None,
                only_if_cached: false,
                reason: RequestReason::ErrorHandling,
            }
        } else if config.ignore_request_cache_control {
            RequestCachePolicy {
                allow_store: true,
                requires_revalidation: false,
                max_age: None,
                min_fresh: None,
                only_if_cached: false,
                reason: RequestReason::Eligible,
            }
        } else {
            parse_request_policy(&request_headers)
        };
        let request_policy = match host {
            RequestHost::Missing | RequestHost::Conflicting
                if !is_error_handling(&request_policy) =>
            {
                RequestCachePolicy {
                    allow_store: false,
                    reason: RequestReason::AmbiguousHost,
                    ..request_policy
                }
            }
            RequestHost::Named(_) | RequestHost::Missing | RequestHost::Conflicting => {
                request_policy
            }
        };
        let purge_url = request.uri().path_and_query().map_or_else(
            || request.uri().path().to_owned(),
            |value| value.as_str().to_owned(),
        );
        let base_key = build_base_key(
            KeyContext {
                encrypted: ctx.encrypted,
                listener_port: ctx.listener_port,
                configuration,
                version: request.version(),
                forward_proxy: !ctx
                    .configuration
                    .get_entries("forward_proxy", true)
                    .is_empty(),
                client_certificate: CertificateDigest::of_client(ctx),
            },
            &request_headers,
            ctx.original_uri.as_ref(),
            request.uri(),
        );
        let private_key = build_private_cache_key(&request_cookies, ctx.auth_user.as_deref());
        Some(Self {
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            requested_path: ctx
                .original_uri
                .as_ref()
                .unwrap_or_else(|| request.uri())
                .path()
                .to_owned(),
            purge_url,
            has_authorization: request_headers.contains_key(header::AUTHORIZATION),
            request_headers,
            request_cookies,
            request_policy,
            host,
            base_key,
            private_key,
        })
    }

    const fn client(&self) -> ClientRequest<'_> {
        ClientRequest {
            method: &self.method,
            headers: &self.request_headers,
        }
    }

    /// Why the request can't be answered from the cache at all, or `None` when it
    /// can.
    fn bypass_reason(&self) -> Option<RequestReason> {
        if self.request_policy.reason.excludes_cache() {
            Some(self.request_policy.reason)
        } else if !matches!(&self.method, &Method::GET | &Method::HEAD) {
            Some(RequestReason::Method)
        } else if self.request_headers.contains_key(header::RANGE) {
            Some(RequestReason::Range)
        } else if self.request_headers.contains_key(header::UPGRADE) {
            Some(RequestReason::Upgrade)
        } else {
            None
        }
    }
}

/// Whether the request runs again in a `handle_error` block.
const fn is_error_handling(policy: &RequestCachePolicy) -> bool {
    matches!(policy.reason, RequestReason::ErrorHandling)
}

/// The per-request values every forward-pass helper needs.
#[derive(Clone, Copy)]
struct Forward<'a> {
    config: &'a Arc<CacheConfig>,
    zone_id: &'a CacheZoneId,
    store: &'a Arc<CacheStore>,
    request: &'a ForwardRequest,
}

impl<'a> Forward<'a> {
    fn lookup(self, variables: &FxHashMap<String, String>) -> LookupOutcome {
        self.store.lookup(
            &self.request.base_key,
            &self.request.request_headers,
            &self.request.request_cookies,
            self.request.private_key.as_deref(),
            variables,
        )
    }

    /// The entries that can be chosen for the request, see [`CacheStore::candidates`].
    fn candidates(self, variables: &FxHashMap<String, String>) -> Vec<(String, LookupEntry)> {
        self.store.candidates(
            &self.request.base_key,
            &self.request.request_headers,
            &self.request.request_cookies,
            self.request.private_key.as_deref(),
            variables,
        )
    }

    /// The key of the fetch that requests like this one share.
    fn inflight_key(self, variables: &FxHashMap<String, String>) -> String {
        self.store
            .primary_candidate_key(
                &self.request.base_key,
                &self.request.request_headers,
                &self.request.request_cookies,
                self.request.private_key.as_deref(),
                variables,
            )
            .unwrap_or_else(|| self.request.base_key.clone())
    }

    /// When the latest entry for the request was created.
    fn latest_created_at(self, variables: &FxHashMap<String, String>) -> Option<Instant> {
        self.candidates(variables)
            .iter()
            .map(|(_, entry)| entry.created_at)
            .max()
    }

    /// The preferred entry that is fresh, or that `is_usable` accepts although it
    /// has expired, and that has the freshness the request asks for.
    fn usable_entry(
        self,
        variables: &FxHashMap<String, String>,
        is_usable: impl Fn(&LookupEntry) -> bool,
    ) -> Option<LookupEntry> {
        let policy = &self.request.request_policy;
        self.candidates(variables)
            .into_iter()
            .map(|(_, entry)| entry)
            .find(|entry| {
                (entry.age <= entry.ttl || is_usable(entry))
                    && satisfies_freshness_constraints(policy, entry.age, entry.ttl)
            })
    }

    /// Sends the request on. It leads the fetch for `inflight_key`, if there is one.
    fn fetch(
        self,
        variables: &FxHashMap<String, String>,
        stats: StoreStats,
        forward: ForwardReason,
        inflight_key: Option<String>,
    ) -> LookupResult {
        let candidates = self.candidates(variables);
        if candidates.is_empty() {
            LookupResult::Miss {
                stats,
                forward,
                inflight_key,
            }
        } else {
            LookupResult::Revalidate {
                nominated: Nominated::choose(candidates),
                stats,
                forward,
                inflight_key,
            }
        }
    }

    fn outcome(self, result: CacheResult) -> CacheOutcome<'a> {
        CacheOutcome::new(result, self.zone_id, &self.request.base_key)
    }
}

#[inline]
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn run_forward(
    stage: &HttpCacheStage,
    ctx: &mut HttpContext,
) -> Result<StageOutcome, PipelineError> {
    let config = stage.get_config(ctx);

    if !config.enabled {
        return Ok(StageOutcome::Continue);
    }

    let zone_id = resolve_zone_id(ctx.matched_host.as_deref(), &config, &ctx.configuration);
    let store = stage.get_or_create_zone(&zone_id, &ctx.configuration).await;

    let Some(request) = ForwardRequest::read(ctx, &config) else {
        return Ok(StageOutcome::Continue);
    };
    let fwd = Forward {
        config: &config,
        zone_id: &zone_id,
        store: &store,
        request: &request,
    };

    // With PURGE disabled the request falls through to a 405 from the
    // downstream stages. A refused PURGE must not run in error handling.
    if request.method == "PURGE"
        && config.purge_method
        && !is_error_handling(&request.request_policy)
    {
        handle_purge_request(stage, ctx, fwd)?;
        return Ok(StageOutcome::Stop);
    }

    let Some(lookup_result) = look_up(ctx, fwd).await else {
        return Ok(StageOutcome::Stop);
    };

    // Created before any return, so a request that leads a fetch always
    // releases its in-flight key.
    let inflight_guard = inflight_guard(&lookup_result, &store);

    if request.request_policy.only_if_cached && !matches!(lookup_result, LookupResult::Hit) {
        reject_only_if_cached(ctx, fwd);
        return Ok(StageOutcome::Stop);
    }

    let outcome = match &lookup_result {
        LookupResult::Hit => StageOutcome::Stop,
        LookupResult::Revalidate { .. }
        | LookupResult::Miss { .. }
        | LookupResult::Bypass { .. } => StageOutcome::Continue,
    };

    if let LookupResult::Revalidate { nominated, .. } = &lookup_result
        && let Some(request) = ctx.req.as_mut()
    {
        nominated.replace_conditions(request.headers_mut());
    }

    match outcome {
        StageOutcome::Continue => report_forward_outcome(ctx, fwd, &lookup_result),
        StageOutcome::Stop => {}
    }

    ctx.extensions.insert::<RequestStateKey>(RequestState {
        recipient: Recipient::Client,
        config,
        zone_id,
        base_key: request.base_key,
        host: request.host,
        request_headers: request.request_headers,
        request_cookies: request.request_cookies,
        request_variables: ctx.variables.clone(),
        private_key: request.private_key,
        purge_url: request.purge_url,
        request_policy: request.request_policy,
        has_authorization: request.has_authorization,
        method: request.method,
        request_time: Instant::now(),
        lookup_result,
        store,
        _inflight_guard: inflight_guard,
    });

    Ok(outcome)
}

/// Answers a `PURGE` request (purging is enabled): rejects it with 403 or
/// purges the request path and answers 200.
fn handle_purge_request(
    stage: &HttpCacheStage,
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
) -> Result<(), PipelineError> {
    let request = fwd.request;
    let purge_url = request.purge_url.as_str();
    let is_propagated = request
        .request_headers
        .get(&PURGE_SOURCE_HEADER)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("propagation"));

    // A propagation claim must prove knowledge of the shared
    // secret. Without this, any client could tag a PURGE as
    // propagated and bypass the normal authorization.
    if is_propagated
        && !propagation_secret_verified(
            &request.request_headers,
            fwd.config.purge_propagation.shared_secret.as_deref(),
        )
    {
        ctx.res = Some(HttpResponse::BuiltinError(403, None));
        report(
            ctx,
            &CacheOutcome {
                detail: Some("propagation-secret-mismatch"),
                ..CacheOutcome::new(CacheResult::PurgeRejected, fwd.zone_id, purge_url)
            },
        );
        return Ok(());
    }

    if !is_propagated && !local_purge_permitted(ctx, fwd.config) {
        ctx.res = Some(HttpResponse::BuiltinError(403, None));
        report(
            ctx,
            &CacheOutcome::new(CacheResult::PurgeRejected, fwd.zone_id, purge_url),
        );
        return Ok(());
    }

    let requesting_host = match &request.host {
        RequestHost::Named(name) => Some(name.clone()),
        RequestHost::Missing => ctx.hostname.clone(),
        RequestHost::Conflicting => {
            ctx.res = Some(HttpResponse::BuiltinError(400, None));
            report(
                ctx,
                &CacheOutcome {
                    detail: Some(RequestReason::AmbiguousHost.as_str()),
                    ..CacheOutcome::new(CacheResult::PurgeRejected, fwd.zone_id, purge_url)
                },
            );
            return Ok(());
        }
    };

    let mut selectors = vec![PurgeSelector::UrlPath(request.requested_path.clone())];
    if request.path != request.requested_path {
        selectors.push(PurgeSelector::UrlPath(request.path.clone()));
    }
    let purge_ops: Vec<PurgeOperation> = [CacheScope::Public, CacheScope::Private]
        .iter()
        .map(|scope| PurgeOperation {
            scope: *scope,
            selectors: selectors.clone(),
            mode: PurgeMode::Delete,
        })
        .collect();
    purge(
        ctx,
        fwd.zone_id,
        fwd.store,
        &purge_ops,
        PrivatePurge::AllClients,
        requesting_host.as_deref(),
        (!is_propagated).then(|| stage.purge_propagation(&fwd.config.purge_propagation)),
    );

    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(
            Full::new(Bytes::from_static(b"Purged"))
                .map_err(|never: std::convert::Infallible| match never {})
                .boxed_unsync(),
        )
        .map_err(|error| PipelineError::custom(error.to_string()))?;
    ctx.res = Some(HttpResponse::Custom(response));
    report(
        ctx,
        &CacheOutcome::new(CacheResult::Purge, fwd.zone_id, purge_url),
    );
    Ok(())
}

/// Whether a non-propagated purge may run.
///
/// Non-propagated purges require an allow-listed IP or an authenticated user
/// with a `basic_auth` block in scope. A `basic_auth` block must be in scope
/// for this request: an authenticated user from a foreign host's
/// `basic_auth` must not be able to purge this host's cache.
fn local_purge_permitted(ctx: &HttpContext, config: &CacheConfig) -> bool {
    let has_basic_auth_in_scope = !ctx
        .configuration
        .get_entries("basic_auth", false)
        .is_empty();
    // Without a client IP (e.g. Unix socket listeners) a non-propagated
    // purge cannot be allow-listed; deny it.
    ctx.remote_address.is_some_and(|address| {
        purge_allowed(
            address.ip().to_canonical(),
            &config.purge_allowed_ips,
            has_basic_auth_in_scope,
            ctx.auth_user.as_deref(),
        )
    })
}

/// Looks the request up in the store.
///
/// Returns `None` when a coalesced follower was answered from the entry its
/// leader stored, so the response is already set.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn look_up(ctx: &mut HttpContext, fwd: Forward<'_>) -> Option<LookupResult> {
    if let Some(reason) = fwd.request.bypass_reason() {
        return Some(LookupResult::Bypass { reason });
    }
    let LookupOutcome {
        entry,
        stats,
        items,
    } = fwd.lookup(&ctx.variables);
    let forward = match entry {
        Ok(found) => return found_entry(ctx, fwd, found, stats, items).await,
        // Without any entry for the URL it is not known whether others can use the
        // response, so they don't wait for it.
        Err(LookupMiss::UnknownBaseKey) => {
            return Some(LookupResult::Miss {
                stats,
                forward: ForwardReason::UriMiss,
                inflight_key: None,
            });
        }
        Err(LookupMiss::NoMatchingVariant) => ForwardReason::VaryMiss,
        Err(LookupMiss::NoMatchingEntry) => ForwardReason::Miss,
        Err(LookupMiss::NotForAuthorized) => ForwardReason::Request,
        Err(LookupMiss::Expired) => ForwardReason::Stale,
    };
    coalesce(ctx, fwd, stats, forward).await
}

/// Decides what to do with an entry the lookup found, and serves it when the
/// request allows it. The result is the one of [`look_up`].
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn found_entry(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    (entry, _cache_key, hit_kind): (LookupEntry, String, LookupHit),
    stats: StoreStats,
    items: usize,
) -> Option<LookupResult> {
    let policy = &fwd.request.request_policy;
    let forward = match hit_kind {
        LookupHit::Fresh => ForwardReason::Request,
        LookupHit::StaleWhileRevalidate => ForwardReason::Stale,
    };
    if policy.requires_revalidation
        || !satisfies_freshness_constraints(policy, entry.age, entry.ttl)
    {
        return Some(fwd.fetch(&ctx.variables, stats, forward, None));
    }
    match hit_kind {
        LookupHit::Fresh => Some(serve_hit(ctx, fwd, entry, ServedState::Hit, stats, items)),
        LookupHit::StaleWhileRevalidate if fwd.config.enable_stale_while_revalidate => {
            // With `no-store` nothing could be stored, and with `only-if-cached` the
            // client wants no request to the upstream.
            if policy.allow_store && !policy.only_if_cached {
                refresh_in_background(ctx, fwd);
            }
            Some(serve_hit(
                ctx,
                fwd,
                entry,
                ServedState::StaleWhileRevalidate,
                stats,
                items,
            ))
        }
        LookupHit::StaleWhileRevalidate => coalesce(ctx, fwd, stats, forward).await,
    }
}

/// Has the HTTP server ask the upstream about a stale response after the client got
/// it, unless another request already does.
fn refresh_in_background(ctx: &mut HttpContext, fwd: Forward<'_>) {
    let inflight_key = fwd.inflight_key(&ctx.variables);
    match fwd.store.begin_fetch(&inflight_key) {
        Fetch::Leader => {}
        Fetch::Follower(_completion) => return,
    }
    // Releases the key when nobody runs the request.
    let inflight_guard = InflightGuard {
        store: Arc::clone(fwd.store),
        cache_key: inflight_key,
    };
    let Some(mut context) = ctx.background_get() else {
        return;
    };
    let nominated = Nominated::choose(fwd.candidates(&ctx.variables));
    if let Some(get) = context.req.as_mut() {
        let headers = get.headers_mut();
        nominated.replace_conditions(headers);
        // These are about the copy of the client.
        headers.remove(header::IF_MATCH);
        headers.remove(header::IF_UNMODIFIED_SINCE);
    }
    let request = fwd.request.clone();
    context
        .extensions
        .insert::<BackgroundStateKey>(RequestState {
            recipient: Recipient::Cache,
            config: Arc::clone(fwd.config),
            zone_id: fwd.zone_id.clone(),
            base_key: request.base_key,
            host: request.host,
            request_headers: request.request_headers,
            request_cookies: request.request_cookies,
            request_variables: ctx.variables.clone(),
            private_key: request.private_key,
            purge_url: request.purge_url,
            request_policy: request.request_policy,
            has_authorization: request.has_authorization,
            method: Method::GET,
            request_time: Instant::now(),
            lookup_result: LookupResult::Revalidate {
                nominated,
                stats: StoreStats::default(),
                forward: ForwardReason::Stale,
                inflight_key: None,
            },
            store: Arc::clone(fwd.store),
            _inflight_guard: Some(inflight_guard),
        });
    ctx.background = Some(Box::new(BackgroundRequest {
        stage: STAGE_NAME,
        context,
    }));
}

/// Answers the request from an entry without asking the upstream.
fn serve_hit(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    entry: LookupEntry,
    served_state: ServedState,
    stats: StoreStats,
    items: usize,
) -> LookupResult {
    let result = match served_state {
        ServedState::StaleWhileRevalidate => CacheResult::Stale,
        ServedState::Hit | ServedState::Revalidated { .. } | ServedState::StaleIfError { .. } => {
            CacheResult::Hit
        }
    };
    report(
        ctx,
        &CacheOutcome {
            scope: Some(entry.scope),
            items: Some(items),
            evictions: Some(stats),
            ..fwd.outcome(result)
        },
    );
    ctx.res = Some(answer(
        entry,
        served_state,
        fwd.request.client(),
        fwd.config.emit_litespeed_headers,
    ));
    LookupResult::Hit
}

/// Sends the request on as the leader of the fetch for `inflight_key`, unless the
/// leader before it has stored a fresh response since the lookup.
fn lead(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    stats: StoreStats,
    forward: ForwardReason,
    inflight_key: String,
) -> LookupResult {
    if let Some(entry) = fwd.usable_entry(&ctx.variables, |_| false) {
        fwd.store.complete_fetch(&inflight_key);
        return serve_hit(ctx, fwd, entry, ServedState::Hit, stats, fwd.store.len());
    }
    fwd.fetch(&ctx.variables, stats, forward, Some(inflight_key))
}

/// Sends a request on for a URL that has entries, such as an expired one: the
/// first request becomes the leader that asks the upstream; the others wait for
/// it and serve what it stored or confirmed.
///
/// They use that response even if it expired before the leader had it: one
/// response can answer the requests that waited for it (RFC 9111 section 4), and
/// otherwise all of them would go to a slow upstream at once.
///
/// Returns `None` when a follower was answered from the leader's entry.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn coalesce(
    ctx: &mut HttpContext,
    fwd: Forward<'_>,
    stats: StoreStats,
    forward: ForwardReason,
) -> Option<LookupResult> {
    let policy = &fwd.request.request_policy;
    if policy.requires_revalidation || !policy.allow_store {
        // It can't use what another request fetches, or fetches nothing for others.
        return Some(fwd.fetch(&ctx.variables, stats, forward, None));
    }
    let coalesce_start = Instant::now();
    let inflight_key = fwd.inflight_key(&ctx.variables);
    // Before the leader can store its response.
    let previous = fwd.latest_created_at(&ctx.variables);
    let completion = match fwd.store.begin_fetch(&inflight_key) {
        Fetch::Leader => {
            return Some(lead(ctx, fwd, stats, forward, inflight_key));
        }
        Fetch::Follower(completion) => completion,
    };

    let coalesced = zincio::time::timeout(fwd.config.coalesce_timeout, completion)
        .await
        .is_ok();
    let wait_ms = coalesce_start.elapsed().as_secs_f64() * 1000.0;
    emit_singleflight_metrics(ctx, fwd.store);

    // After the timeout the leader may still not have a response. The request then
    // fetches one itself. The response may have expired while it was fetched, and
    // then answers unless it must be revalidated.
    let found = coalesced
        .then(|| {
            fwd.usable_entry(&ctx.variables, |entry| {
                Some(entry.created_at) > previous && !entry.must_revalidate
            })
        })
        .flatten();
    let Some(entry) = found else {
        return Some(fwd.fetch(&ctx.variables, stats, forward, None));
    };
    report(
        ctx,
        &CacheOutcome {
            scope: Some(entry.scope),
            items: Some(fwd.store.len()),
            evictions: Some(stats),
            coalesced_wait_ms: Some(wait_ms),
            ..fwd.outcome(CacheResult::Hit)
        },
    );
    ctx.res = Some(answer(
        entry,
        ServedState::Hit,
        fwd.request.client(),
        fwd.config.emit_litespeed_headers,
    ));
    None
}

/// Answers an `only-if-cached` request that the cache cannot serve with 504.
fn reject_only_if_cached(ctx: &mut HttpContext, fwd: Forward<'_>) {
    report(
        ctx,
        &CacheOutcome {
            detail: Some("only-if-cached"),
            bypass_reason: Some("request-only-if-cached"),
            mark_uncoalesced: true,
            ..fwd.outcome(CacheResult::Bypass)
        },
    );
    // RFC 9211 section 2: a response that the proxy itself generates gets no
    // `Cache-Status` member.
    ctx.res = Some(HttpResponse::BuiltinError(
        StatusCode::GATEWAY_TIMEOUT.as_u16(),
        None,
    ));
}

/// The guard that wakes coalesced waiters once this request's upstream
/// fetch completes, when this request leads one.
fn inflight_guard(lookup_result: &LookupResult, store: &Arc<CacheStore>) -> Option<InflightGuard> {
    let led_key = match lookup_result {
        LookupResult::Miss { inflight_key, .. } | LookupResult::Revalidate { inflight_key, .. } => {
            inflight_key.as_ref()
        }
        LookupResult::Hit | LookupResult::Bypass { .. } => None,
    };
    led_key.map(|key| InflightGuard {
        store: Arc::clone(store),
        cache_key: key.clone(),
    })
}

/// Reports the outcome of a request the forward pass hands on downstream.
fn report_forward_outcome(ctx: &mut HttpContext, fwd: Forward<'_>, lookup_result: &LookupResult) {
    let result = match lookup_result {
        LookupResult::Hit => CacheResult::Hit,
        LookupResult::Revalidate { .. } => CacheResult::Revalidate,
        LookupResult::Miss { .. } => CacheResult::Miss,
        LookupResult::Bypass { .. } => CacheResult::Bypass,
    };
    let req_method = ctx
        .req
        .as_ref()
        .map(|request| request.method().as_str().to_owned());
    let req_uri = ctx.req.as_ref().map(|request| request.uri().to_string());
    let bypass_reason = match lookup_result {
        LookupResult::Bypass { reason } => Some(reason.as_str()),
        LookupResult::Hit | LookupResult::Revalidate { .. } | LookupResult::Miss { .. } => None,
    };
    report(
        ctx,
        &CacheOutcome {
            key_uri: req_uri.as_deref(),
            key_method: req_method.as_deref(),
            bypass_reason,
            mark_uncoalesced: true,
            ..fwd.outcome(result)
        },
    );
}

#[inline]
pub(super) async fn run_inverse_handler(
    cache_stage: &HttpCacheStage,
    ctx: &mut HttpContext,
) -> Result<(), PipelineError> {
    let Some(state) = ctx.extensions.remove::<RequestStateKey>() else {
        return Ok(());
    };

    let Some(forward) = forward_reason(ctx, &state) else {
        return Ok(());
    };

    let Some(mut response) = take_response(ctx)? else {
        return Ok(());
    };
    add_missing_date(response.headers_mut());

    // Also for a response that a stored one replaces below.
    let own_purge = apply_litespeed_purge(cache_stage, ctx, &state, response.headers());
    let own_purge_id = own_purge.map(|purge| purge.id);
    let purge_scope = own_purge.map(|purge| purge.scope);

    if serve_revalidated(ctx, &state, &response, forward, own_purge_id) {
        return Ok(());
    }

    if state.may_use_stale_on_error(response.status())
        && serve_stale_if_error(ctx, &state, response.status(), forward)
    {
        return Ok(());
    }

    update_from_head(&state, forward, &response, own_purge_id);

    if let Some(host) = state.invalidated_host(response.status()) {
        invalidate_url(ctx, &state.zone_id, &state.store, host, &state.base_key);
    }
    // Whatever the status is: a write that failed can have changed something before.
    if let Some(host) = state.written_host() {
        let groups = crate::groups::invalidated_groups(response.headers());
        if !groups.is_empty() {
            invalidate_groups(
                ctx,
                &state.zone_id,
                &state.store,
                host,
                &state.base_key,
                groups,
            );
        }
    }

    let ls_control = parse_litespeed_cache_control(response.headers());
    // `no-vary` suppresses both the `X-LiteSpeed-Vary` cookies and the
    // automatic `_lscache_vary*` cookies (recorded on the vary rule so the
    // stored entry's key stays free of them).
    //
    // Also, don't vary if LSCache compatibility is disabled.
    let no_vary = !state.config.litespeed_override_cache_control
        || ls_control.as_ref().is_some_and(|control| control.no_vary);
    let ls_vary = if no_vary {
        crate::lscache::LiteSpeedVary::default()
    } else {
        parse_litespeed_vary(response.headers())
    };
    let decision = response_decision(&state, &response, ls_control.as_ref());
    let vary_rule = build_vary_rule(response.headers(), &state.config, &ls_vary, no_vary);
    let lsc_cookies = collect_lsc_cookies(response.headers());
    let answers_authorized = crate::policy::permits_authorized_reuse(
        response.headers(),
        ls_control.as_ref(),
        state.config.litespeed_override_cache_control,
    );

    let storable = match decision {
        ResponseCacheDecision::Reject(reason) => Err(reason),
        ResponseCacheDecision::Store(terms) => match vary_rule {
            Ok(rule) if has_vary_cookie_alias(&state.request_cookies, &rule) => {
                Err(RejectReason::VaryCookieAlias)
            }
            Ok(rule) => Ok((terms, rule)),
            Err(reason) => Err(reason),
        },
    };

    match storable {
        Ok((terms, vary_rule)) => {
            store_response(
                ctx,
                &state,
                response,
                StorePlan {
                    terms,
                    vary_rule,
                    lsc_cookies,
                    answers_authorized,
                    forward,
                    own_purge: own_purge_id,
                },
            )
            .await
        }
        Err(reason) => {
            pass_through(
                ctx,
                &state,
                response,
                forward,
                reason.as_str(),
                &lsc_cookies,
                purge_scope,
            );
            Ok(())
        }
    }
}

impl RequestState {
    const fn result_if_stored(&self) -> CacheResult {
        match self.recipient {
            Recipient::Client => CacheResult::Miss,
            Recipient::Cache => CacheResult::Revalidated,
        }
    }

    const fn result_if_not_stored(&self) -> CacheResult {
        match (self.recipient, &self.lookup_result) {
            (Recipient::Cache, _) => CacheResult::Revalidate,
            (Recipient::Client, LookupResult::Bypass { .. }) => CacheResult::Bypass,
            (
                Recipient::Client,
                LookupResult::Hit | LookupResult::Revalidate { .. } | LookupResult::Miss { .. },
            ) => CacheResult::Miss,
        }
    }

    /// Removes the stale responses that a background request asked about, when the
    /// upstream answered with another one that can't be stored.
    ///
    /// Otherwise the clients would get the stale one until its window is over,
    /// since none of them waits for the upstream.
    fn drop_outdated(&self, status: StatusCode) {
        if let (Recipient::Cache, LookupResult::Revalidate { nominated, .. }) =
            (self.recipient, &self.lookup_result)
        {
            let outdated = nominated
                .iter()
                .filter(|(_, entry)| makes_outdated(status, entry.scope));
            for (cache_key, entry) in outdated {
                self.store
                    .remove_with_validators(cache_key, validators_of(entry));
            }
        }
    }
}

/// Whether an answer of the upstream says that a stored response is no longer right.
///
/// An overloaded or failing upstream says nothing about the page. A refusal can be
/// about the client that asked, for example its cookies or address, so it must not
/// take a public page away from the others.
pub(super) fn makes_outdated(status: StatusCode, scope: CacheScope) -> bool {
    if !status.is_client_error() {
        return !status.is_server_error();
    }
    match scope {
        CacheScope::Public => matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE),
        CacheScope::Private => !matches!(
            status,
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
        ),
    }
}

/// Why the request went on to the upstream, or `None` when the forward pass
/// answered it. Emits the eviction metrics for the requests that went on.
fn forward_reason(ctx: &HttpContext, state: &RequestState) -> Option<ForwardReason> {
    match &state.lookup_result {
        LookupResult::Hit => None,
        LookupResult::Bypass { reason } => Some(ForwardReason::of_bypass(*reason)),
        LookupResult::Revalidate { stats, forward, .. }
        | LookupResult::Miss { stats, forward, .. } => {
            emit_eviction_metrics(ctx, &state.zone_id, *stats);
            Some(*forward)
        }
    }
}

/// Takes the downstream response out of `ctx` as a plain response.
///
/// Returns `None`, leaving `ctx.res` in place, when the connection is to be
/// aborted.
fn take_response(ctx: &mut HttpContext) -> Result<Option<UpstreamResponse>, PipelineError> {
    match ctx.res.take() {
        Some(HttpResponse::Custom(response)) => Ok(Some(response.map(Some))),
        Some(HttpResponse::BuiltinError(status, headers)) => {
            let mut response = Response::new(None);
            *response.status_mut() = StatusCode::from_u16(status)
                .map_err(|error| PipelineError::custom(error.to_string()))?;
            *response.headers_mut() = headers.unwrap_or_default();
            Ok(Some(response))
        }
        None => {
            let mut response = Response::new(None);
            *response.status_mut() = StatusCode::NOT_FOUND;
            Ok(Some(response))
        }
        Some(HttpResponse::Abort) => {
            ctx.res = Some(HttpResponse::Abort);
            Ok(None)
        }
    }
}

/// Adds the time when a response without `Date` was received, before it is cached or
/// sent on (RFC 9110 section 6.6.1). Otherwise a stored response would seem to be
/// as new as each answer that has it.
fn add_missing_date(headers: &mut HeaderMap) {
    if !headers.contains_key(header::DATE)
        && let Ok(now) = HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))
    {
        headers.insert(header::DATE, now);
    }
}

/// Answers an upstream 304 to a revalidation from the refreshed entry. Returns
/// whether it did.
fn serve_revalidated(
    ctx: &mut HttpContext,
    state: &RequestState,
    response: &UpstreamResponse,
    forward: ForwardReason,
    own_purge: Option<PurgeId>,
) -> bool {
    let LookupResult::Revalidate { nominated, .. } = &state.lookup_result else {
        return false;
    };
    if response.status() != StatusCode::NOT_MODIFIED {
        return false;
    }
    let Some(confirmation) = nominated.confirmed_by(response.headers()) else {
        return false;
    };

    let entry = confirmed_entry(
        state,
        nominated,
        confirmation,
        response.headers(),
        own_purge,
    );
    let scope = entry.scope;
    let mut answer = answer(
        entry,
        ServedState::Revalidated {
            age: upstream_age(response.headers()),
            forward,
        },
        state.client(),
        state.config.emit_litespeed_headers,
    );

    // The cookies of the 304 are for this client, and are not stored.
    if let Some(headers) = headers_of(&mut answer) {
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            headers.append(header::SET_COOKIE, cookie.clone());
        }
        append_lsc_cookies_as_set_cookie(headers, &collect_lsc_cookies(response.headers()));
    }

    emit_request_metric(
        ctx,
        &state.zone_id,
        CacheResult::Revalidated,
        Some(scope),
        state.store.len(),
        None,
    );

    ctx.res = Some(answer);
    true
}

fn headers_of(response: &mut HttpResponse) -> Option<&mut HeaderMap> {
    match response {
        HttpResponse::Custom(response) => Some(response.headers_mut()),
        HttpResponse::BuiltinError(_, headers) => headers.as_mut(),
        HttpResponse::Abort => None,
    }
}

/// Updates the stored responses that a 304 is about, and returns the one to answer
/// with.
///
/// A 304 must not update a response that it does not select (RFC 9111 section
/// 4.3.4), so this request gets that one as it was: it can't be sent a second
/// time. If the response is expired, or the 304 is about another version, it is
/// also removed, and the next request fetches the whole new one.
fn confirmed_entry(
    state: &RequestState,
    nominated: &Nominated,
    confirmation: Confirmation<'_>,
    not_modified: &HeaderMap,
    own_purge: Option<PurgeId>,
) -> LookupEntry {
    let remove = |(cache_key, entry): &Candidate| {
        state
            .store
            .remove_with_validators(cache_key, validators_of(entry));
    };
    let (first, others) = match confirmation {
        Confirmation::Updates { first, others } => (first, others),
        Confirmation::Unchanged(candidate) => {
            let (_, entry) = candidate;
            if entry.age > entry.ttl {
                remove(candidate);
            }
            return entry.clone();
        }
        Confirmation::Unknown((_, entry)) => {
            nominated.iter().for_each(remove);
            return entry.clone();
        }
    };

    let updated = UpdateTerms::read(state, not_modified, own_purge);
    // A response to a request with `no-store` must not be stored, not even its
    // header fields (RFC 9111 section 5.2.1.5).
    let update = |(cache_key, entry): &Candidate| {
        if !state.request_policy.allow_store {
            return None;
        }
        state
            .store
            .update_entry_headers_by_key(cache_key, updated.for_entry(state, validators_of(entry)))
    };
    for other in others {
        update(other);
    }
    let stored_headers = update(first);
    let (_, entry) = first;
    let mut entry = entry.clone();
    entry.headers = stored_headers.unwrap_or_else(|| {
        let mut merged_headers = (*entry.headers).clone();
        merge_revalidation_headers(&mut merged_headers, updated.headers);
        Arc::new(merged_headers)
    });
    entry.etag = entry.headers.get(header::ETAG).cloned();
    entry.last_modified = entry.headers.get(header::LAST_MODIFIED).cloned();
    entry
}

/// The entries that can be chosen for the request, see [`CacheStore::candidates`].
fn request_candidates(state: &RequestState) -> Vec<(String, LookupEntry)> {
    state.store.candidates(
        &state.base_key,
        &state.request_headers,
        &state.request_cookies,
        state.private_key.as_deref(),
        &state.request_variables,
    )
}

/// Updates the stored `GET` responses from a `200` answer to `HEAD`, or makes
/// them stale when the upstream has another representation now (RFC 9111 section
/// 4.3.5).
fn update_from_head(
    state: &RequestState,
    forward: ForwardReason,
    response: &UpstreamResponse,
    own_purge: Option<PurgeId>,
) {
    if !state.head_only() || response.status() != StatusCode::OK || forward == ForwardReason::Bypass
    {
        return;
    }
    let updated = UpdateTerms::read(state, response.headers(), own_purge);
    for (cache_key, entry) in request_candidates(state) {
        // A `HEAD` answer of 200 says nothing about a stored error or redirect,
        // except that it is out of date.
        let body_len = entry.body.as_ref().map(Bytes::len);
        let validators = validators_of(&entry);
        let comparison = match body_len {
            Some(body_len) if entry.status == StatusCode::OK => {
                validators.compare_head(response.headers(), body_len)
            }
            Some(_) | None => HeadMatch::Different,
        };
        match comparison {
            HeadMatch::Same
                if state.request_policy.allow_store
                    && (entry.scope == CacheScope::Private || updated.is_shareable(state)) =>
            {
                state
                    .store
                    .update_entry_headers_by_key(&cache_key, updated.for_entry(state, validators));
            }
            HeadMatch::Different => state.store.expire(&cache_key),
            HeadMatch::Same | HeadMatch::Unknown => {}
        }
    }
}

/// What a response without content says about an entry.
struct UpdateTerms {
    headers: HeaderMap,
    vary_rule: Option<VaryRule>,
    ls_control: Option<LiteSpeedCacheControl>,
    own_purge: Option<PurgeId>,
}

impl UpdateTerms {
    fn read(state: &RequestState, headers: &HeaderMap, own_purge: Option<PurgeId>) -> Self {
        let ls_control = parse_litespeed_cache_control(headers);
        // Without `X-LiteSpeed-Cache-Control`, `no-vary` stays as it was.
        let no_vary = !state.config.litespeed_override_cache_control
            || ls_control.as_ref().is_none_or(|control| control.no_vary);
        let ignores_ls_vary = !state.config.litespeed_override_cache_control
            || ls_control.as_ref().is_some_and(|control| control.no_vary);
        let ls_vary = if ignores_ls_vary {
            crate::lscache::LiteSpeedVary::default()
        } else {
            parse_litespeed_vary(headers)
        };
        let vary_rule = build_vary_rule(headers, &state.config, &ls_vary, no_vary).ok();
        let mut headers = headers.clone();
        strip_internal_headers(&mut headers);
        Self {
            headers,
            vary_rule,
            ls_control,
            own_purge,
        }
    }

    /// Whether a shared cache may store the header fields of a complete answer:
    /// the same conditions as for the answer to a `GET`.
    fn is_shareable(&self, state: &RequestState) -> bool {
        let is_permitted = !state.has_authorization
            || crate::policy::permits_authorized_reuse(
                &self.headers,
                self.ls_control.as_ref(),
                state.config.litespeed_override_cache_control,
            );
        is_permitted && !self.headers.contains_key(header::SET_COOKIE)
    }

    fn for_entry<'a>(
        &'a self,
        state: &RequestState,
        validators: Validators<'a>,
    ) -> HeaderUpdate<'a> {
        HeaderUpdate {
            headers: self.headers.clone(),
            vary: self.vary_rule.as_ref(),
            ls_control: self.ls_control.as_ref(),
            litespeed_override_cache_control: state.config.litespeed_override_cache_control,
            enable_stale_if_error: state.config.enable_stale_if_error,
            has_authorization: state.has_authorization,
            request_time: state.request_time,
            own_purge: self.own_purge,
            validators,
        }
    }
}

/// Serves a stored entry within its `stale-if-error` window in place of an
/// upstream server error. Returns whether it did.
fn serve_stale_if_error(
    ctx: &mut HttpContext,
    state: &RequestState,
    status: StatusCode,
    forward: ForwardReason,
) -> bool {
    let within_window = |entry: &LookupEntry| {
        !entry.must_revalidate
            && entry
                .stale_if_error
                .is_some_and(|window| entry.age <= entry.ttl + window)
    };
    let Some(stale_entry) = request_candidates(state)
        .into_iter()
        .map(|(_, entry)| entry)
        .find(within_window)
    else {
        return false;
    };

    let scope = stale_entry.scope;
    let stale_answer = answer(
        stale_entry,
        ServedState::StaleIfError { forward, status },
        state.client(),
        state.config.emit_litespeed_headers,
    );

    report(
        ctx,
        &CacheOutcome {
            scope: Some(scope),
            items: Some(state.store.len()),
            ..CacheOutcome::new(CacheResult::Stale, &state.zone_id, &state.base_key)
        },
    );

    ctx.res = Some(stale_answer);
    true
}

/// The purge that a response asked for.
#[derive(Clone, Copy)]
struct OwnPurge {
    id: PurgeId,
    /// The scope of its last operation.
    scope: CacheScope,
}

/// Runs the purges an `X-LiteSpeed-Purge` response header asks for.
fn apply_litespeed_purge(
    cache_stage: &HttpCacheStage,
    ctx: &HttpContext,
    state: &RequestState,
    headers: &HeaderMap,
) -> Option<OwnPurge> {
    let requesting_host = match &state.host {
        RequestHost::Named(name) => Some(name.as_str()),
        RequestHost::Missing => ctx.hostname.as_deref(),
        // The response can come from another host than the one named by the
        // client, which must not make it purge the entries of that host.
        RequestHost::Conflicting => return None,
    };
    let purge_ops = parse_litespeed_purge(headers);
    let stale_purge_ops = purge_ops.iter().filter(|op| op.mode.keeps_entry()).count();
    if stale_purge_ops > 0 {
        ctx.events.emit(Event::Log(LogEvent {
            level: LogLevel::Debug,
            target: LOG_TARGET,
            message: format!(
                "Performing stale purge for {stale_purge_ops} operation(s); matching entries \
                 stay stored and serve stale until revalidated"
            ),
            summary: "LSCache stale purge".into(),
            attributes: Vec::new(),
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));
    }
    let scope = purge_ops.last()?.scope;
    let purged = purge(
        ctx,
        &state.zone_id,
        &state.store,
        &purge_ops,
        PrivatePurge::Client(state.private_key.as_deref()),
        requesting_host,
        Some(cache_stage.purge_propagation(&state.config.purge_propagation)),
    );
    Some(OwnPurge {
        id: purged.id,
        scope,
    })
}

/// Decides whether and how to store the response.
fn response_decision(
    state: &RequestState,
    response: &UpstreamResponse,
    ls_control: Option<&LiteSpeedCacheControl>,
) -> ResponseCacheDecision {
    if let LookupResult::Bypass { reason } = state.lookup_result {
        return ResponseCacheDecision::Reject(RejectReason::Request(reason));
    }
    if state.head_only() {
        return ResponseCacheDecision::Reject(RejectReason::HeadNoStore);
    }
    if !state.request_policy.allow_store {
        return ResponseCacheDecision::Reject(RejectReason::Request(state.request_policy.reason));
    }
    let decision = evaluate_response_policy(
        response.status(),
        response.headers(),
        state.has_authorization,
        response.headers().contains_key(header::SET_COOKIE),
        ls_control,
        state.config.litespeed_override_cache_control,
    );
    // Private scope must never be keyed on the client IP alone: behind
    // CGNAT one user's private response would be served to another user on
    // the same public address. Without an identifying component the
    // response cannot be partitioned per client, so serve it uncached.
    match decision {
        ResponseCacheDecision::Store(terms) => {
            let is_partitioned = match terms.scope {
                CacheScope::Public => true,
                CacheScope::Private => state.private_key.is_some(),
            };
            if is_partitioned {
                ResponseCacheDecision::Store(terms)
            } else {
                ResponseCacheDecision::Reject(RejectReason::PrivateNoIdentity)
            }
        }
        ResponseCacheDecision::Reject(reason) => ResponseCacheDecision::Reject(reason),
    }
}

/// Everything needed to store a response the policy allows to be stored.
struct StorePlan {
    terms: StoreTerms,
    vary_rule: VaryRule,
    lsc_cookies: Vec<HeaderValue>,
    answers_authorized: bool,
    forward: ForwardReason,
    own_purge: Option<PurgeId>,
}

/// Buffers the response body and stores the response, or streams it on
/// uncached when the body is over `cache.max_response_size`.
///
/// # Errors
///
/// Returns an error when reading the upstream body fails.
async fn store_response(
    ctx: &mut HttpContext,
    state: &RequestState,
    response: UpstreamResponse,
    plan: StorePlan,
) -> Result<(), PipelineError> {
    let tags = parse_litespeed_tags(response.headers(), plan.terms.scope);
    let (mut parts, mut body) = response.into_parts();
    parts.extensions.clear();
    strip_internal_headers(&mut parts.headers);
    append_lsc_cookies_as_set_cookie(&mut parts.headers, &plan.lsc_cookies);

    match collect_body_with_limit(body.as_mut(), state.config.max_response_size).await? {
        CollectBodyOutcome::Complete(body) => {
            store_complete(ctx, state, plan, parts, body, tags);
        }
        CollectBodyOutcome::Overflow { prefix, remainder } => {
            serve_overflow(ctx, state, plan.forward, parts, prefix, remainder);
        }
    }
    Ok(())
}

/// The entry for a fully buffered response.
fn entry_to_store(
    state: &RequestState,
    plan: StorePlan,
    parts: &http::response::Parts,
    body: Option<Bytes>,
    tags: Vec<ScopedTag>,
) -> StoredEntry {
    let age = upstream_age(&parts.headers).unwrap_or_default();
    let (created_at, freshness) = plan
        .terms
        .freshness
        .with_stale_if_error(state.config.enable_stale_if_error)
        .counted_from(state.request_time, age);
    let mut headers = parts.headers.clone();
    for header_name in &state.config.ignored_store_headers {
        headers.remove(header_name);
    }
    crate::policy::strip_no_cache_fields(&mut headers, &plan.terms.no_cache_field_names);
    crate::store::strip_store_headers(&mut headers);
    StoredEntry {
        scope: plan.terms.scope,
        base_key: state.base_key.clone(),
        vary: plan.vary_rule,
        status: parts.status,
        etag: headers.get(header::ETAG).cloned(),
        last_modified: headers.get(header::LAST_MODIFIED).cloned(),
        headers: Arc::new(headers),
        body,
        lsc_cookies: Arc::new(plan.lsc_cookies),
        created_at,
        ttl: freshness.ttl,
        private_key: None,
        tags,
        purge_url: state.purge_url.clone(),
        // Without a name the response is not stored, see `RequestReason::AmbiguousHost`.
        purge_host: state.host.name().unwrap_or_default().to_owned(),
        stale_while_revalidate: freshness.stale_while_revalidate,
        stale_if_error: freshness.stale_if_error,
        must_revalidate: freshness.must_revalidate,
        answers_authorized: plan.answers_authorized,
    }
}

/// Stores a fully buffered response and answers the request with it.
fn store_complete(
    ctx: &mut HttpContext,
    state: &RequestState,
    plan: StorePlan,
    parts: http::response::Parts,
    body: Option<BufferedBody>,
    tags: Vec<ScopedTag>,
) {
    let (forward, own_purge) = (plan.forward, plan.own_purge);
    let stored_entry = entry_to_store(
        state,
        plan,
        &parts,
        body.as_ref().map(|body| body.bytes.clone()),
        tags,
    );
    let (scope, status) = (stored_entry.scope, stored_entry.status);
    let cookie_names = &stored_entry.vary.cookie_names;
    let evaluated_cookies = (!cookie_names.is_empty()).then(|| cookie_names.clone());
    let StoreOutcome {
        stats: evictions,
        items,
        not_stored,
    } = state.store.store_response(
        stored_entry,
        AnsweredRequest {
            headers: &state.request_headers,
            cookies: &state.request_cookies,
            variables: &state.request_variables,
            private_key: state.private_key.as_deref(),
            time: state.request_time,
            own_purge,
        },
    );
    if let Some(not_stored) = not_stored {
        emit_eviction_metrics(ctx, &state.zone_id, evictions);
        answer_unstored(ctx, state, forward, parts, body, not_stored);
        return;
    }
    let header_state = CacheHeaderState::Forwarded {
        forward,
        stored: true,
        detail: STORABLE,
    };
    let outgoing_response = buffered_response(state, parts, body, header_state);

    report(
        ctx,
        &CacheOutcome {
            scope: Some(scope),
            items: Some(items),
            stored: Some((scope, status.as_u16())),
            evictions: Some(evictions),
            evaluated_cookies: evaluated_cookies.as_deref(),
            ..CacheOutcome::new(state.result_if_stored(), &state.zone_id, &state.base_key)
        },
    );
    ctx.res = Some(outgoing_response);
}

/// Answers the request with a response that a write or a purge overtook, which is
/// not stored.
fn answer_unstored(
    ctx: &mut HttpContext,
    state: &RequestState,
    forward: ForwardReason,
    parts: http::response::Parts,
    body: Option<BufferedBody>,
    not_stored: NotStored,
) {
    report(
        ctx,
        &CacheOutcome {
            items: Some(state.store.len()),
            detail: Some(not_stored.as_str()),
            ..CacheOutcome::new(
                state.result_if_not_stored(),
                &state.zone_id,
                &state.base_key,
            )
        },
    );
    let header_state = CacheHeaderState::Forwarded {
        forward,
        stored: false,
        detail: not_stored.as_str(),
    };
    ctx.res = Some(buffered_response(state, parts, body, header_state));
}

/// The answer to the request from the buffered upstream response.
fn buffered_response(
    state: &RequestState,
    mut parts: http::response::Parts,
    body: Option<BufferedBody>,
    header_state: CacheHeaderState,
) -> HttpResponse {
    annotate_response_headers(
        &mut parts.headers,
        header_state,
        state.config.emit_litespeed_headers,
    );
    let conditions_were_replaced = matches!(state.lookup_result, LookupResult::Revalidate { .. });
    if conditions_were_replaced && is_not_modified_for(state.client(), parts.status, &parts.headers)
    {
        return HttpResponse::Custom(not_modified(parts.headers));
    }
    match body {
        Some(body) => HttpResponse::Custom(response_from_parts(parts, body, state.head_only())),
        None => HttpResponse::BuiltinError(parts.status.as_u16(), Some(parts.headers)),
    }
}

/// Streams a response whose body is over `cache.max_response_size` on
/// without storing it.
fn serve_overflow(
    ctx: &mut HttpContext,
    state: &RequestState,
    forward: ForwardReason,
    parts: http::response::Parts,
    prefix: Bytes,
    remainder: Body,
) {
    ctx.events.emit(Event::Log(LogEvent {
        level: LogLevel::Debug,
        target: LOG_TARGET,
        message: "Skipping cache store because the response body exceeded cache.max_response_size"
            .to_owned(),
        summary: "Skipping cache store because response body exceeded maximum size".into(),
        attributes: Vec::new(),
        trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
    }));
    state.drop_outdated(parts.status);
    let mut response = response_from_streaming_parts(parts, prefix, remainder);
    annotate_response_headers(
        response.headers_mut(),
        CacheHeaderState::Forwarded {
            forward,
            stored: false,
            detail: "response-too-large",
        },
        state.config.emit_litespeed_headers,
    );
    report(
        ctx,
        &CacheOutcome {
            items: Some(state.store.len()),
            detail: Some("response-too-large"),
            ..CacheOutcome::new(
                state.result_if_not_stored(),
                &state.zone_id,
                &state.base_key,
            )
        },
    );
    ctx.res = Some(HttpResponse::Custom(response));
}

/// Hands on a response that is not stored, annotated with why.
fn pass_through(
    ctx: &mut HttpContext,
    state: &RequestState,
    mut response: UpstreamResponse,
    forward: ForwardReason,
    detail: &'static str,
    lsc_cookies: &[HeaderValue],
    scope: Option<CacheScope>,
) {
    state.drop_outdated(response.status());
    strip_internal_headers(response.headers_mut());
    append_lsc_cookies_as_set_cookie(response.headers_mut(), lsc_cookies);
    annotate_response_headers(
        response.headers_mut(),
        CacheHeaderState::Forwarded {
            forward,
            stored: false,
            detail,
        },
        state.config.emit_litespeed_headers,
    );
    report(
        ctx,
        &CacheOutcome {
            scope,
            items: Some(state.store.len()),
            // Reported for a miss as well as a bypass: the access log and
            // span need the reason too, not only the Cache-Status header.
            detail: Some(detail),
            ..CacheOutcome::new(
                state.result_if_not_stored(),
                &state.zone_id,
                &state.base_key,
            )
        },
    );
    let (parts, body) = response.into_parts();
    ctx.res = Some(if let Some(body) = body {
        HttpResponse::Custom(Response::from_parts(parts, body))
    } else {
        HttpResponse::BuiltinError(parts.status.as_u16(), Some(parts.headers))
    });
}
