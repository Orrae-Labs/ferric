use std::time::{Duration, Instant, SystemTime};

use ferric_http::cache_control;
use http::header::HeaderName;
use http::{HeaderMap, StatusCode, header};

use crate::lscache::LiteSpeedCacheControl;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CacheScope {
    Public,
    Private,
}

impl CacheScope {
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RequestReason {
    Eligible,
    NoStore,
    /// The request runs again in a `handle_error` block.
    ErrorHandling,
    /// The request does not say clearly which host it is for.
    AmbiguousHost,
    /// Only `GET` and `HEAD` use the cache.
    Method,
    Range,
    Upgrade,
}

impl RequestReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::NoStore => "request-no-store",
            Self::ErrorHandling => "error-handling",
            Self::AmbiguousHost => "ambiguous-host",
            Self::Method => "request-method",
            Self::Range => "request-range",
            Self::Upgrade => "request-upgrade",
        }
    }

    /// Whether the key of the request can't be used, not even to read a stale
    /// entry.
    pub(crate) const fn excludes_cache(self) -> bool {
        match self {
            Self::ErrorHandling | Self::AmbiguousHost => true,
            Self::Eligible | Self::NoStore | Self::Method | Self::Range | Self::Upgrade => false,
        }
    }
}

#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RequestCachePolicy {
    pub allow_store: bool,
    /// Whether the upstream has to confirm a stored response first. This is
    /// independent of `allow_store`.
    pub requires_revalidation: bool,
    /// `max-age` request directive: the stored response must be at most this
    /// old to be served without revalidation.
    pub max_age: Option<Duration>,
    /// `min-fresh` request directive: at least this much freshness must remain.
    pub min_fresh: Option<Duration>,
    /// `only-if-cached` request directive: do not contact the origin.
    pub only_if_cached: bool,
    pub reason: RequestReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum RejectReason {
    /// The request rules out storing, or bypasses the cache.
    Request(RequestReason),
    HeadNoStore,
    ResponseNoStore,
    ResponseNoCache,
    NotCacheable,
    AuthorizationPublic,
    PublicSetCookie,
    /// No freshness lifetime could be derived. An explicit lifetime of zero
    /// is stored.
    ZeroTtl,
    PrivateNoIdentity,
    /// A request cookie has a name that PHP reads as the one of a vary cookie.
    VaryCookieAlias,
    /// `Vary: *`.
    VaryAny,
    /// `Vary` has a member that is not a field name.
    VaryInvalid,
}

impl RejectReason {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Request(reason) => reason.as_str(),
            Self::HeadNoStore => "head-no-store",
            Self::ResponseNoStore => "response-no-store",
            Self::ResponseNoCache => "response-no-cache",
            Self::NotCacheable => "not-cacheable",
            Self::AuthorizationPublic => "authorization-public",
            Self::PublicSetCookie => "public-set-cookie",
            Self::ZeroTtl => "zero-ttl",
            Self::PrivateNoIdentity => "private-no-identity",
            Self::VaryCookieAlias => "vary-cookie-alias",
            Self::VaryAny => "vary-any",
            Self::VaryInvalid => "vary-invalid",
        }
    }
}

/// The reason code reported for a response the policy lets the cache store.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const STORABLE: &str = "storable";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Freshness {
    pub ttl: Duration,
    pub stale_while_revalidate: Option<Duration>,
    pub stale_if_error: Option<Duration>,
    pub must_revalidate: bool,
}

impl Freshness {
    /// Leaves out the `stale-if-error` window when it is not enabled, so that it
    /// does not keep an entry that nothing can use.
    pub(crate) const fn with_stale_if_error(mut self, enabled: bool) -> Self {
        if !enabled {
            self.stale_if_error = None;
        }
        self
    }

    /// The time from which the age of a response counts, and its freshness from
    /// then on. `age` is the one that the upstream reported.
    ///
    /// The upstream's age counts from the time of the request, so the time that
    /// the response took is part of the age (RFC 9111 section 4.2.3). A response
    /// that is older than the earliest `Instant` is expired.
    pub(crate) fn counted_from(self, request_time: Instant, age: Duration) -> (Instant, Self) {
        request_time.checked_sub(age).map_or(
            (
                request_time,
                Self {
                    ttl: Duration::ZERO,
                    stale_while_revalidate: None,
                    stale_if_error: None,
                    must_revalidate: self.must_revalidate,
                },
            ),
            |created_at| (created_at, self),
        )
    }
}

/// The age in the `Age` field of a response. Only the first member counts, and
/// an invalid value is ignored (RFC 9111 section 5.1).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn upstream_age(headers: &HeaderMap) -> Option<Duration> {
    let value = headers.get(header::AGE)?.as_bytes();
    let first = value.split(|&byte| byte == b',').next()?;
    cache_control::delta_seconds(first.trim_ascii()).map(Duration::from_secs)
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StoreTerms {
    pub scope: CacheScope,
    pub freshness: Freshness,
    /// Field names listed in a `no-cache="field-names"` directive. The response
    /// may be stored, but the stored entry must not include these fields.
    pub no_cache_field_names: Vec<HeaderName>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ResponseCacheDecision {
    Store(StoreTerms),
    Reject(RejectReason),
}

#[derive(Clone, Copy, Debug)]
enum MustRevalidate {
    Absent,
    /// Present only with an argument, which the directive does not take.
    Malformed,
    WellFormed,
}

impl MustRevalidate {
    fn parse(directives: &[cache_control::Directive<'_>]) -> Self {
        if has_bare_directive(directives, "must-revalidate") {
            Self::WellFormed
        } else if has_directive(directives, "must-revalidate") {
            Self::Malformed
        } else {
            Self::Absent
        }
    }
}

/// The first `s-maxage` directive (RFC 9111 section 4.2.1).
#[derive(Clone, Copy, Debug)]
enum SMaxAge {
    Absent,
    /// The argument is missing or is not `delta-seconds`. The response is
    /// stale, but the directive does not make it public.
    Invalid,
    Valid(Duration),
}

impl SMaxAge {
    fn parse(directives: &[cache_control::Directive<'_>]) -> Self {
        directives
            .iter()
            .find(|directive| directive.is("s-maxage"))
            .map_or(Self::Absent, |directive| {
                directive.delta_seconds().map_or(Self::Invalid, |seconds| {
                    Self::Valid(Duration::from_secs(seconds))
                })
            })
    }

    const fn lifetime(self) -> Option<Duration> {
        match self {
            Self::Absent => None,
            Self::Invalid => Some(Duration::ZERO),
            Self::Valid(lifetime) => Some(lifetime),
        }
    }

    const fn is_valid(self) -> bool {
        match self {
            Self::Absent | Self::Invalid => false,
            Self::Valid(_) => true,
        }
    }
}

#[derive(Clone, Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is one permission or restriction the response states; they combine freely, so there is no state to model as an enum"
)]
struct StandardCacheControl {
    public: bool,
    private: bool,
    no_cache: bool,
    no_store: bool,
    must_understand: bool,
    max_age: Option<Duration>,
    s_maxage: SMaxAge,
    stale_while_revalidate: Option<Duration>,
    stale_if_error: Option<Duration>,
    must_revalidate: MustRevalidate,
    proxy_revalidate: bool,
    no_cache_field_names: Vec<HeaderName>,
}

impl StandardCacheControl {
    /// `s-maxage` counts because it implies `proxy-revalidate` (RFC 9111
    /// section 5.2.2.10).
    const fn requires_revalidation(&self) -> bool {
        match self.must_revalidate {
            MustRevalidate::Malformed | MustRevalidate::WellFormed => true,
            MustRevalidate::Absent => self.proxy_revalidate || self.s_maxage.lifetime().is_some(),
        }
    }

    const fn freshness(&self, ttl: Duration) -> Freshness {
        Freshness {
            ttl,
            stale_while_revalidate: self.stale_while_revalidate,
            stale_if_error: self.stale_if_error,
            must_revalidate: self.requires_revalidation(),
        }
    }

    /// Whether the response explicitly allows a shared cache to store it
    /// for a request with `Authorization` and reuse it for later requests
    /// (RFC 9111 section 3.5):
    /// a well-formed `must-revalidate`, `public` or `s-maxage`, the only
    /// directives that section lists. `proxy-revalidate` is not one: it
    /// only restricts reuse once the response is stale (section 5.2.2.8).
    /// Malformed forms still restrict caching, but never grant this
    /// permission.
    const fn permits_shared_authorized_use(&self) -> bool {
        match self.must_revalidate {
            MustRevalidate::WellFormed => true,
            MustRevalidate::Absent | MustRevalidate::Malformed => {
                self.public || self.s_maxage.is_valid()
            }
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_request_policy(headers: &HeaderMap) -> RequestCachePolicy {
    let cache_control =
        cache_control::CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    let directives = cache_control.directives();

    // With more than one value for a directive, the first occurrence is
    // used, as RFC 9111 section 4.2.1 does for response lifetimes. An invalid
    // `max-age` asks for nothing older than zero seconds, the restrictive
    // reading.
    let max_age = first_lifetime(directives, "max-age");
    let min_fresh = first_delta_seconds(directives, "min-fresh");
    let only_if_cached = has_directive(directives, "only-if-cached");
    // `no-transform` is accepted and has no effect: Ferric never transforms
    // stored responses. `max-stale` is not supported; without it, stale
    // responses are not served to the request, which RFC 9111 allows.

    // `Pragma: no-cache` asks for revalidation, even next to
    // `Cache-Control`: revalidating is always allowed. RFC 9111 section 5.4
    // deprecates Pragma and no longer gives it a grammar or any rule;
    // `no-cache` has the form of a cache directive, so the `Cache-Control`
    // parser reads it, on every line.
    let pragma = cache_control::CacheControl::parse_lines(headers.get_all(header::PRAGMA));
    let pragma_no_cache = has_directive(pragma.directives(), "no-cache");

    // An unclosed quoted string hides the rest of a line, which may have held
    // `no-store` or `no-cache`: revalidate, and store nothing.
    let has_unread_rest = cache_control.has_unread_rest();

    // RFC 9111 section 5.2.1.5: request `no-store` forbids storing the request and
    // its response, but does not forbid serving a stored response. `no-cache` does,
    // also next to it.
    let allow_store = !has_unread_rest && !has_directive(directives, "no-store");
    RequestCachePolicy {
        allow_store,
        requires_revalidation: has_unread_rest
            || has_directive(directives, "no-cache")
            || max_age == Some(Duration::ZERO)
            || pragma_no_cache,
        max_age,
        min_fresh,
        only_if_cached,
        reason: if allow_store {
            RequestReason::Eligible
        } else {
            RequestReason::NoStore
        },
    }
}

/// RFC 9111 sections 5.2.1.3 and 5.2.1.7: the cache must not use the stored
/// response unless its age is at most `max-age` and at least `min-fresh`
/// seconds of freshness remain.
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn satisfies_freshness_constraints(
    policy: &RequestCachePolicy,
    age: Duration,
    ttl: Duration,
) -> bool {
    if let Some(max_age) = policy.max_age
        && age > max_age
    {
        return false;
    }
    if let Some(min_fresh) = policy.min_fresh {
        let remaining = ttl.saturating_sub(age);
        if remaining < min_fresh {
            return false;
        }
    }
    true
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_response_policy(
    status: StatusCode,
    headers: &HeaderMap,
    has_authorization: bool,
    has_set_cookie: bool,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> ResponseCacheDecision {
    if answers_only_its_request(status) {
        return ResponseCacheDecision::Reject(RejectReason::NotCacheable);
    }
    let standard = parse_standard_cache_control(headers);
    let overriding = overriding_control(ls_control, litespeed_override_cache_control);

    if (overriding.is_none() && standard.no_store)
        || ls_control.is_some_and(|control| control.no_store)
    {
        return ResponseCacheDecision::Reject(RejectReason::ResponseNoStore);
    }

    if overriding.is_none() && standard.must_understand && !understands(status) {
        return ResponseCacheDecision::Reject(RejectReason::NotCacheable);
    }

    if (overriding.is_none() && standard.no_cache)
        || ls_control.is_some_and(|control| control.no_cache)
    {
        return ResponseCacheDecision::Reject(RejectReason::ResponseNoCache);
    }

    // LiteSpeed headers drive the scope only when they override the policy.
    // Without the override flag, they may still reject storage (no-store /
    // no-cache), but they must not decide scope or TTL.
    let explicit_public = overriding.map_or_else(
        || standard.public || standard.s_maxage.is_valid(),
        |control| control.public || control.shared,
    );

    let scope = if is_private(&standard, overriding) {
        CacheScope::Private
    } else if explicit_public || cacheable_by_default(status) {
        CacheScope::Public
    } else {
        return ResponseCacheDecision::Reject(RejectReason::NotCacheable);
    };

    // RFC 9111 section 3.5: a shared cache may store a response to an
    // authorized request only when the response explicitly authorizes it.
    if has_authorization
        && scope == CacheScope::Public
        && !shared_cache_authorized(&standard, overriding)
    {
        return ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic);
    }

    if scope == CacheScope::Public && has_set_cookie {
        return ResponseCacheDecision::Reject(RejectReason::PublicSetCookie);
    }

    let Some(ttl) = choose_ttl(scope, headers, &standard, overriding) else {
        return ResponseCacheDecision::Reject(RejectReason::ZeroTtl);
    };

    ResponseCacheDecision::Store(StoreTerms {
        scope,
        freshness: standard.freshness(ttl),
        no_cache_field_names: standard.no_cache_field_names,
    })
}

fn is_private(standard: &StandardCacheControl, overriding: Option<&LiteSpeedCacheControl>) -> bool {
    overriding.map_or(standard.private, |control| control.private)
}

/// The response directives of RFC 9111 section 5.2.2 that Ferric uses.
///
/// Directives are used in two ways, and malformed forms only count for one:
///
/// - As restrictions (`no-store`, `no-cache`, `private`, `must-revalidate`,
///   `proxy-revalidate`, `s-maxage`), a directive counts even with an
///   argument it does not define or an invalid value, since ignoring it
///   could store or serve what the origin forbade.
/// - As permissions (`public`, and the RFC 9111 section 3.5 permission to
///   store a response to an authorized request), only the well-formed
///   directive counts: `public` and `must-revalidate` take no argument
///   (sections 5.2.2.2 and 5.2.2.9), and `s-maxage` takes `delta-seconds`
///   (section 5.2.2.10). A malformed one is an
///   unrecognized directive for this purpose (section 5.2.3).
fn parse_standard_cache_control(headers: &HeaderMap) -> StandardCacheControl {
    let field = cache_control::CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    let directives = field.directives();
    let (no_cache, no_cache_field_names) = parse_no_cache(directives);
    StandardCacheControl {
        public: has_bare_directive(directives, "public"),
        // RFC 9111 section 5.2.2.7: the qualified form, `private="field"`,
        // lets a shared cache store the rest of the response. Ferric treats
        // it as unqualified, which is always allowed and never leaks the
        // listed fields.
        private: has_directive(directives, "private"),
        // An unclosed quoted string hid the rest of a line, which may have
        // held `private` or `no-store`. A shared cache must not store a
        // `private` response (RFC 9111 section 5.2.2.7), so the response is
        // not stored at all.
        no_store: has_directive(directives, "no-store") || field.has_unread_rest(),
        must_understand: has_directive(directives, "must-understand"),
        must_revalidate: MustRevalidate::parse(directives),
        proxy_revalidate: has_directive(directives, "proxy-revalidate"),
        max_age: first_lifetime(directives, "max-age"),
        s_maxage: SMaxAge::parse(directives),
        stale_while_revalidate: first_delta_seconds(directives, "stale-while-revalidate"),
        stale_if_error: first_delta_seconds(directives, "stale-if-error"),
        no_cache,
        no_cache_field_names,
    }
}

/// Whether the response has an unqualified `no-cache`, and the field names
/// its qualified `no-cache` directives list.
fn parse_no_cache(directives: &[cache_control::Directive<'_>]) -> (bool, Vec<HeaderName>) {
    let mut unqualified = false;
    let mut field_names = Vec::new();
    // RFC 9111 section 5.2.2.4: `no-cache` with a list of field names lets
    // the response be stored without those fields. The argument is usually a
    // quoted string, but the token form is valid for one name. An argument
    // that names no field (`no-cache=""`) means unqualified `no-cache`.
    for directive in directives
        .iter()
        .filter(|directive| directive.is("no-cache"))
    {
        let names = directive
            .argument()
            .map_or_else(Vec::new, cache_control::field_names);
        // Omitting a field the stored body can't be read without would
        // serve a different representation: compressed bytes labeled as
        // identity, or content with no media type. Section 5.2.2.4 notes
        // caches often treat the qualified form as unqualified, which is
        // always allowed, so do that here.
        if names.is_empty()
            || names.iter().any(|name| {
                CONTENT_DEFINING_FIELDS
                    .iter()
                    .any(|field| name.eq_ignore_ascii_case(field.as_bytes()))
            })
        {
            unqualified = true;
        } else {
            // `HeaderName` refuses a token only for being too long, and no
            // header of the response can have such a name.
            field_names.extend(
                names
                    .into_iter()
                    .filter_map(|name| HeaderName::from_bytes(name).ok()),
            );
        }
    }
    (unqualified, field_names)
}

/// Fields that `no-cache="..."` can't remove from a stored response
/// without changing what its body means: `Content-Encoding` and
/// `Content-Type` (RFC 9110 sections 8.4 and 8.3), `Content-Range` (a
/// `206` must carry it, section 15.3.7) and `Vary` (a downstream cache
/// would key the response on too few fields, section 12.5.5).
const CONTENT_DEFINING_FIELDS: [&str; 4] =
    ["content-encoding", "content-type", "content-range", "vary"];

fn has_directive(directives: &[cache_control::Directive<'_>], name: &str) -> bool {
    directives.iter().any(|directive| directive.is(name))
}

fn has_bare_directive(directives: &[cache_control::Directive<'_>], name: &str) -> bool {
    directives
        .iter()
        .any(|directive| directive.is(name) && directive.argument().is_none())
}

/// The value of the first `name` directive, a freshness lifetime such as
/// `max-age` (RFC 9111 section 4.2.1). A first occurrence with a
/// missing or invalid argument, such as `max-age=1.5`, gives zero, so the
/// response is stale, as that section encourages; it does not fall back to
/// a later occurrence, `Expires` or the heuristic.
fn first_lifetime(directives: &[cache_control::Directive<'_>], name: &str) -> Option<Duration> {
    let directive = directives.iter().find(|directive| directive.is(name))?;
    Some(Duration::from_secs(directive.delta_seconds().unwrap_or(0)))
}

/// The `delta-seconds` value of the first `name` directive. A first
/// occurrence whose argument is missing or not `delta-seconds` gives `None`
/// rather than falling back to a later one. Used for directives whose
/// absence is the restrictive reading: `stale-while-revalidate` and
/// `stale-if-error` grant leeway, and `min-fresh` cannot be guessed.
fn first_delta_seconds(
    directives: &[cache_control::Directive<'_>],
    name: &str,
) -> Option<Duration> {
    directives
        .iter()
        .find(|directive| directive.is(name))?
        .delta_seconds()
        .map(Duration::from_secs)
}

fn choose_ttl(
    scope: CacheScope,
    headers: &HeaderMap,
    standard: &StandardCacheControl,
    overriding: Option<&LiteSpeedCacheControl>,
) -> Option<Duration> {
    // RFC 9111 section 4.2.1: freshness lifetime is the FIRST applicable directive,
    // not the minimum of all candidates. A shared cache uses, in order:
    // s-maxage, max-age, Expires-Date, then the heuristic.
    // `None` signals that no freshness lifetime can be derived (not storable).
    if let Some(control) = overriding {
        // LiteSpeed headers fully replace standard Cache-Control.
        if scope == CacheScope::Public
            && let Some(ttl) = control.s_maxage
        {
            return Some(ttl);
        }

        if let Some(ttl) = control.max_age {
            return Some(ttl);
        }
    }

    // Standard Cache-Control is the authority. LiteSpeed headers act only as
    // a fallback when they override the policy; otherwise they never drive TTL.
    if scope == CacheScope::Public
        && let Some(ttl) = standard.s_maxage.lifetime()
    {
        return Some(ttl);
    }

    if let Some(ttl) = standard.max_age {
        return Some(ttl);
    }

    if let Some(ttl) = expires_delta(headers) {
        return Some(ttl);
    }

    // Ferric's choice, not an RFC requirement: with must-revalidate,
    // proxy-revalidate or s-maxage and no explicit lifetime, no heuristic
    // lifetime is generated (RFC 9111 section 4.2.2 would allow one), so the
    // response is not stored. The origin asked for revalidation but gave no
    // freshness, so a guessed lifetime is not used. This also suppresses the
    // LiteSpeed fallback, which would otherwise generate a lifetime the
    // origin did not authorize.
    if standard.requires_revalidation() {
        return None;
    }

    if overriding.is_some() {
        // LSCache (as originally implemented by LiteSpeed) does NOT cache the
        // response unless cache headers are set. So do the same for the LSCache
        // compatiblility layer.
        None
    } else {
        last_modified_delta(headers)
    }
}

/// Whether a stored response may answer a request with `Authorization`
/// (RFC 9111 section 3.5). A shared cache must not use a stored response
/// for such a request unless the response has `must-revalidate`, `public`
/// or `s-maxage`, the same directives that let it store one.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn permits_authorized_reuse(
    headers: &HeaderMap,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> bool {
    shared_cache_authorized(
        &parse_standard_cache_control(headers),
        overriding_control(ls_control, litespeed_override_cache_control),
    )
}

/// RFC 9111 section 3.5 names `must-revalidate`, `public` and `s-maxage`.
/// `proxy-revalidate` is not one of them: it only forbids reusing a stale
/// response without validation (section 5.2.2.8). When
/// `X-LiteSpeed-Cache-Control` overrides the policy, only its scope
/// directives count; standard directives are ignored.
fn shared_cache_authorized(
    standard: &StandardCacheControl,
    overriding: Option<&LiteSpeedCacheControl>,
) -> bool {
    overriding.map_or_else(
        || standard.permits_shared_authorized_use(),
        |control| control.public || control.shared,
    )
}

/// The `X-LiteSpeed-Cache-Control` field that replaces the standard rules,
/// if any. A field that decides nothing does not, so the origin's
/// `private`, `no-store` and lifetimes stay.
fn overriding_control(
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> Option<&LiteSpeedCacheControl> {
    ls_control.filter(|control| litespeed_override_cache_control && control.decides_policy())
}

/// What a stored entry may be used for after a `304` updated its headers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RevalidatedReuse {
    pub freshness: Freshness,
    /// See [`StoreTerms::no_cache_field_names`].
    pub no_cache_field_names: Vec<HeaderName>,
}

/// Decides whether an entry of `scope` stays stored once a `304` updated its
/// headers, where `headers` is the merged set (RFC 9111 section 4.3.4).
///
/// Returns `None` when the merged headers no longer allow storing it, for
/// example because the origin now says `no-store`, or `private` for an entry
/// that every client shares.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn reuse_after_revalidation(
    scope: CacheScope,
    status: StatusCode,
    headers: &HeaderMap,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> Option<RevalidatedReuse> {
    let decision = evaluate_response_policy(
        status,
        headers,
        // Whether the entry may answer a request with `Authorization` is
        // recorded on the entry, and `Set-Cookie` is never stored.
        false,
        false,
        ls_control,
        litespeed_override_cache_control,
    );
    let no_cache_field_names = match decision {
        ResponseCacheDecision::Store(terms) => match (scope, terms.scope) {
            (CacheScope::Public, CacheScope::Private) => return None,
            (CacheScope::Public, CacheScope::Public) | (CacheScope::Private, _) => {
                terms.no_cache_field_names
            }
        },
        // Without a lifetime the entry stays, and is revalidated on each use.
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl) => {
            let standard = parse_standard_cache_control(headers);
            let overriding = overriding_control(ls_control, litespeed_override_cache_control);
            if scope == CacheScope::Public && is_private(&standard, overriding) {
                return None;
            }
            standard.no_cache_field_names
        }
        ResponseCacheDecision::Reject(
            RejectReason::Request(_)
            | RejectReason::HeadNoStore
            | RejectReason::ResponseNoStore
            | RejectReason::ResponseNoCache
            | RejectReason::NotCacheable
            | RejectReason::AuthorizationPublic
            | RejectReason::PublicSetCookie
            | RejectReason::PrivateNoIdentity
            | RejectReason::VaryCookieAlias
            | RejectReason::VaryAny
            | RejectReason::VaryInvalid,
        ) => return None,
    };
    Some(RevalidatedReuse {
        freshness: recalculate_freshness(
            scope,
            headers,
            ls_control,
            litespeed_override_cache_control,
        ),
        no_cache_field_names,
    })
}

/// RFC 9111 section 4.3.4: the stored response's freshness must be updated
/// from the 304 response's headers, so `headers` is the merged set.
fn recalculate_freshness(
    scope: CacheScope,
    headers: &HeaderMap,
    ls_control: Option<&LiteSpeedCacheControl>,
    litespeed_override_cache_control: bool,
) -> Freshness {
    let standard = parse_standard_cache_control(headers);
    let overriding = overriding_control(ls_control, litespeed_override_cache_control);

    // A stored entry whose merged headers carry no explicit freshness (for
    // example must-revalidate without a lifetime) becomes perpetually stale:
    // it stays stored but must revalidate on every request.
    let ttl = choose_ttl(scope, headers, &standard, overriding).unwrap_or(Duration::ZERO);

    standard.freshness(ttl)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn strip_no_cache_fields(headers: &mut HeaderMap, field_names: &[HeaderName]) {
    for field_name in field_names {
        headers.remove(field_name);
    }
}

fn response_date(headers: &HeaderMap) -> SystemTime {
    headers
        .get(header::DATE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| httpdate::parse_http_date(value).ok())
        .unwrap_or_else(SystemTime::now)
}

/// The freshness lifetime from `Expires`. An invalid date, such as `0`, means
/// already expired (RFC 9111 section 5.3).
#[inline]
fn expires_delta(headers: &HeaderMap) -> Option<Duration> {
    let expires = headers.get(header::EXPIRES)?;
    let expires_at = expires
        .to_str()
        .ok()
        .and_then(|value| httpdate::parse_http_date(value).ok());

    Some(
        expires_at
            .and_then(|expires_at| expires_at.duration_since(response_date(headers)).ok())
            .unwrap_or(Duration::ZERO),
    )
}

fn last_modified_delta(headers: &HeaderMap) -> Option<Duration> {
    // RFC 9111 permits caches to use heuristic freshness to estimate how long the content
    // is valid. This is typically calculated as 10% of the time since the resource was
    // last modified (if a `Last-Modified` date is present).
    // A date that can't be read says nothing, like an absent one.
    let last_modified = headers.get(header::LAST_MODIFIED)?.to_str().ok()?;
    let last_modified = httpdate::parse_http_date(last_modified).ok()?;

    Some(
        response_date(headers)
            .duration_since(last_modified)
            .map_or(Duration::ZERO, |delta| delta / 10),
    )
}

/// Whether the response is about the client or the request that got it, so it
/// answers no other request. No directive makes such a response storable here.
///
/// `206`, `304`, `412` and `416` answer the request's own precondition or
/// range. The cache does not combine partial responses, and a `304` only
/// updates a stored response (RFC 9111 sections 3.3 and 4.3.4). `428`, `429`,
/// `431` and `511` must not be stored by a cache (RFC 6585 sections 3 to 6).
const fn answers_only_its_request(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        206 | 304 | 412 | 416 | 428 | 429 | 431 | 511
    )
}

/// Whether the cache knows the caching rules of the status, which a response with
/// `must-understand` requires (RFC 9111 section 5.2.2.3). These are the final
/// statuses of RFC 9110 section 15 without those of [`answers_only_its_request`].
const fn understands(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200..=205
            | 300..=303
            | 307
            | 308
            | 400..=411
            | 413..=415
            | 417
            | 421
            | 422
            | 426
            | 500..=505
    )
}

#[inline]
const fn cacheable_by_default(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 300 | 301 | 308 | 404 | 405 | 410 | 414 | 501
    )
}

#[cfg(test)]
mod tests;
