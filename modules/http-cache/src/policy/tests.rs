use super::*;
use http::HeaderValue;
use std::assert_matches;

fn store_terms(decision: ResponseCacheDecision) -> StoreTerms {
    match decision {
        ResponseCacheDecision::Store(terms) => terms,
        ResponseCacheDecision::Reject(reason) => panic!("rejected: {}", reason.as_str()),
    }
}

#[test]
fn reason_codes_are_stable() {
    // The codes reach clients in `Cache-Status`, and logs, spans and metrics.
    assert_eq!(STORABLE, "storable");
    for (reason, code) in [
        (RejectReason::Request(RequestReason::Eligible), "eligible"),
        (
            RejectReason::Request(RequestReason::ErrorHandling),
            "error-handling",
        ),
        (
            RejectReason::Request(RequestReason::AmbiguousHost),
            "ambiguous-host",
        ),
        (
            RejectReason::Request(RequestReason::NoStore),
            "request-no-store",
        ),
        (RejectReason::HeadNoStore, "head-no-store"),
        (RejectReason::ResponseNoStore, "response-no-store"),
        (RejectReason::ResponseNoCache, "response-no-cache"),
        (RejectReason::NotCacheable, "not-cacheable"),
        (RejectReason::AuthorizationPublic, "authorization-public"),
        (RejectReason::PublicSetCookie, "public-set-cookie"),
        (RejectReason::ZeroTtl, "zero-ttl"),
        (RejectReason::PrivateNoIdentity, "private-no-identity"),
        (RejectReason::VaryCookieAlias, "vary-cookie-alias"),
        (RejectReason::VaryAny, "vary-any"),
        (RejectReason::VaryInvalid, "vary-invalid"),
        (
            RejectReason::Request(RequestReason::Method),
            "request-method",
        ),
        (RejectReason::Request(RequestReason::Range), "request-range"),
        (
            RejectReason::Request(RequestReason::Upgrade),
            "request-upgrade",
        ),
    ] {
        assert_eq!(reason.as_str(), code);
    }
}

#[test]
fn request_no_store_forbids_storing() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let policy = parse_request_policy(&headers);
    // RFC 9111 section 5.2.1.5: no-store forbids storing, not serving.
    assert!(!policy.allow_store);
    assert_eq!(policy.reason, RequestReason::NoStore);
}

// Requirement: RFC 9111 section 5.2.1.4: with `no-cache` the client "prefers stored
// response not be used to satisfy the request without successful validation".
// `no-store` next to it only forbids storing the answer.
#[test]
fn request_no_store_does_not_hide_no_cache() {
    for (cache_control, requires_revalidation) in [
        ("no-store", false),
        ("no-store, max-age=60", false),
        ("no-cache, no-store", true),
        ("no-store, max-age=0", true),
    ] {
        let policy = request_with(&[cache_control], None);
        assert!(!policy.allow_store, "{cache_control}");
        assert_eq!(
            policy.requires_revalidation, requires_revalidation,
            "{cache_control}"
        );
    }
    let policy = request_with(&["no-store"], Some("no-cache"));
    assert!(!policy.allow_store && policy.requires_revalidation);
}

#[test]
fn request_no_cache_enables_revalidation() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
    assert!(policy.requires_revalidation);
}

#[test]
fn response_public_is_cacheable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Public);
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn public_set_cookie_is_rejected() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, true, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::PublicSetCookie)
    );
}

#[test]
fn standard_no_store_wins_without_litespeed_override() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(120)),
        ..LiteSpeedCacheControl::default()
    };

    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoStore)
    );
}

#[test]
fn litespeed_override_prefers_litespeed_ttl() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=5"),
    );
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(120)),
        ..LiteSpeedCacheControl::default()
    };

    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        true,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn no_store_wins_over_no_cache() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoStore)
    );
}

#[test]
fn max_age_zero_equals_no_cache() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=0"));
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
    assert!(policy.requires_revalidation);
}

#[test]
fn authorization_without_explicit_public_is_not_cacheable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=3600"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, true, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic)
    );
}

#[test]
fn authorization_with_explicit_public_is_cacheable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, true, false, None, false);
    assert_matches!(decision, ResponseCacheDecision::Store(_));
}

#[test]
fn authorization_with_must_revalidate_is_cacheable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("must-revalidate, max-age=3600"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        true,
        false,
        None,
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Public);
}

#[test]
fn authorization_with_only_proxy_revalidate_is_not_cacheable() {
    // RFC 9111 section 3.5 lists must-revalidate, public and s-maxage.
    // proxy-revalidate only restricts reuse of a stale response (section
    // 5.2.2.8); it does not permit shared reuse for authorized requests.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("proxy-revalidate, max-age=3600"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, true, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic)
    );
}

#[test]
fn authorization_with_s_maxage_is_cacheable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("s-maxage=3600"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        true,
        false,
        None,
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Public);
}

#[test]
fn authorization_rejected_when_litespeed_overrides_and_standard_must_revalidate() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("must-revalidate, max-age=3600"),
    );
    // Under override, the standard directives are ignored; the LS control
    // decides the lifetime but does not authorize shared caching, so the
    // authorized response is rejected. (An LS control that decides nothing
    // does not override at all; see
    // `an_unusable_litespeed_field_keeps_the_standard_restrictions`.)
    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        true,
        false,
        Some(&LiteSpeedCacheControl {
            max_age: Some(Duration::from_secs(60)),
            ..LiteSpeedCacheControl::default()
        }),
        true,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic)
    );
}

#[test]
fn private_set_cookie_is_allowed() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        true,
        None,
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Private);
}

#[test]
fn not_cacheable_status_code() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=3600"),
    );
    // 201 Created is not cacheable by default and has no explicit public/private
    let decision =
        evaluate_response_policy(StatusCode::CREATED, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::NotCacheable)
    );
}

#[test]
fn cacheable_by_default_status_without_explicit_directive() {
    let mut headers = HeaderMap::new();
    // Insert Date and Last-Modified headers to simulate a cached response
    // Since without these headers, the response won't be cacheable (default TTL heurisitcs)...
    headers.insert(
        header::DATE,
        HeaderValue::from_static("Fri, 03 Jun 2022 09:00:00 GMT"),
    );
    headers.insert(
        header::LAST_MODIFIED,
        HeaderValue::from_static("Wed, 01 Jun 2022 08:00:00 GMT"),
    );
    // 200 OK is cacheable by default even without explicit Cache-Control
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Public);
    // The heuristic lifetime is 10% of Date minus Last-Modified, the typical
    // fraction of RFC 9111 section 4.2.2: a tenth of 49 hours.
    assert_eq!(terms.freshness.ttl, Duration::from_mins(294));
}

#[test]
fn pragma_no_cache_triggers_revalidation() {
    let mut headers = HeaderMap::new();
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
    assert!(policy.requires_revalidation);
}

#[test]
fn empty_cache_control_is_eligible() {
    let headers = HeaderMap::new();
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
    assert_eq!(policy.reason, RequestReason::Eligible);
}

#[test]
fn litespeed_override_bypasses_standard_no_cache() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(120)),
        ..LiteSpeedCacheControl::default()
    };
    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        true,
    );
    assert_matches!(decision, ResponseCacheDecision::Store(_));
}

#[test]
fn s_maxage_precedence_over_max_age() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600, s-maxage=120"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    // RFC 9111 section 4.2.1: s-maxage is the first applicable directive for a shared cache
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn s_maxage_beats_smaller_max_age() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, s-maxage=3600"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    // s-maxage is first-match, not the minimum of all candidates
    assert_eq!(terms.freshness.ttl, Duration::from_secs(3600));
}

#[test]
fn max_age_beats_expires() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    headers.insert(
        header::DATE,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
    );
    headers.insert(
        header::EXPIRES,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    // max-age precedes Expires even when Expires-Date would be shorter
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn expires_used_when_no_max_age() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::DATE,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
    );
    headers.insert(
        header::EXPIRES,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(60));
}

#[test]
fn litespeed_ttl_ignored_without_override() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public"));
    let ls_control = LiteSpeedCacheControl {
        public: true,
        s_maxage: Some(Duration::from_secs(600)),
        max_age: Some(Duration::from_secs(120)),
        ..LiteSpeedCacheControl::default()
    };
    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    );
    // Standard directives are silent, so the LS TTL must not apply
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
}

#[test]
fn litespeed_headers_do_not_drive_scope_without_override() {
    // No standard directives at all: only the LS header marks the
    // response public with a long TTL.
    let headers = HeaderMap::new();
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(3600)),
        ..LiteSpeedCacheControl::default()
    };
    // 201 Created is not cacheable by default, so only a `public` taken from
    // the LS header could make it storable.
    let decision = evaluate_response_policy(
        StatusCode::CREATED,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::NotCacheable)
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::CREATED,
        &headers,
        false,
        false,
        Some(&ls_control),
        true,
    ));
    assert_eq!(terms.scope, CacheScope::Public);
    // 200 OK is public by default, but the LS header must not give it a
    // lifetime.
    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
}

#[test]
fn litespeed_private_ignored_without_override() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120"),
    );
    let ls_control = LiteSpeedCacheControl {
        private: true,
        ..LiteSpeedCacheControl::default()
    };
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    ));
    // Without the override, the LS `private` directive does not turn the
    // standard public response into a private one.
    assert_eq!(terms.scope, CacheScope::Public);
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn request_no_store_in_pragma_ignored() {
    // Pragma no-store is not standard; only no-cache is defined for Pragma
    let mut headers = HeaderMap::new();
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-store"));
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
    assert_eq!(policy.reason, RequestReason::Eligible);
}

#[test]
fn recalculate_freshness_updates_ttl_and_directives() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120, stale-while-revalidate=30"),
    );

    let freshness = recalculate_freshness(CacheScope::Public, &headers, None, false);
    assert_eq!(freshness.ttl, Duration::from_secs(120));
    assert_eq!(
        freshness.stale_while_revalidate,
        Some(Duration::from_secs(30))
    );
    assert!(!freshness.must_revalidate);
    // stale_if_error is not set in this header
    assert_eq!(freshness.stale_if_error, None);
}

#[test]
fn recalculate_freshness_with_s_maxage_sets_must_revalidate() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, s-maxage=60"),
    );

    let freshness = recalculate_freshness(CacheScope::Public, &headers, None, false);
    assert_eq!(freshness.ttl, Duration::from_secs(60));
    assert!(freshness.must_revalidate); // s-maxage implies must-revalidate
}

#[test]
fn recalculate_freshness_litespeed_override() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=5"),
    );
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(300)),
        ..LiteSpeedCacheControl::default()
    };

    let freshness = recalculate_freshness(CacheScope::Public, &headers, Some(&ls_control), true);
    // LiteSpeed override: LS max_age (300) takes precedence
    assert_eq!(freshness.ttl, Duration::from_secs(300));
}

#[test]
fn must_revalidate_without_lifetime_is_not_storable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, must-revalidate"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
}

#[test]
fn proxy_revalidate_without_lifetime_is_not_storable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, proxy-revalidate"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
}

#[test]
fn must_revalidate_suppresses_litespeed_fallback() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, must-revalidate"),
    );
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(120)),
        ..LiteSpeedCacheControl::default()
    };
    let decision = evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        Some(&ls_control),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
}

#[test]
fn must_revalidate_with_expires_uses_expires() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, must-revalidate"),
    );
    headers.insert(
        header::DATE,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
    );
    headers.insert(
        header::EXPIRES,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    // Expires is an explicit lifetime, not a heuristic, so it still applies
    assert_eq!(terms.freshness.ttl, Duration::from_secs(60));
}

#[test]
fn explicit_zero_s_maxage_is_stored_with_zero_ttl() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, s-maxage=0"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::ZERO);
}

#[test]
fn explicit_zero_max_age_is_stored_with_zero_ttl() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=0"),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::ZERO);
}

#[test]
fn no_cache_with_field_names_is_storable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120, no-cache=\"Set-Cookie, X-Origin-Data\""),
    );
    let terms = store_terms(evaluate_response_policy(
        StatusCode::OK,
        &headers,
        false,
        false,
        None,
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
    assert_eq!(terms.no_cache_field_names, ["set-cookie", "x-origin-data"]);
}

#[test]
fn bare_no_cache_is_not_storable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120, no-cache"),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoCache)
    );
}

#[test]
fn no_cache_naming_a_content_defining_field_is_bare_no_cache() {
    for value in [
        "public, max-age=120, no-cache=\"Content-Encoding\"",
        "public, max-age=120, no-cache=content-encoding",
        "public, max-age=120, no-cache=\"Set-Cookie, CONTENT-TYPE\"",
        "public, max-age=120, no-cache=\"Content-Range\"",
        "public, max-age=120, no-cache=Vary",
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(value));
        let decision =
            evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
        assert_eq!(
            decision,
            ResponseCacheDecision::Reject(RejectReason::ResponseNoCache),
            "{value}"
        );
    }
}

#[test]
fn empty_no_cache_field_list_is_bare_no_cache() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=120, no-cache=\"\""),
    );
    let decision = evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoCache)
    );
}

#[test]
fn strip_no_cache_fields_removes_named_headers() {
    let mut headers = HeaderMap::new();
    headers.insert(header::SET_COOKIE, HeaderValue::from_static("a=1"));
    headers.insert(
        HeaderName::from_static("x-origin-data"),
        HeaderValue::from_static("secret"),
    );
    headers.insert(header::ETAG, HeaderValue::from_static("\"v1\""));
    strip_no_cache_fields(
        &mut headers,
        &[header::SET_COOKIE, HeaderName::from_static("x-origin-data")],
    );
    assert!(!headers.contains_key(header::SET_COOKIE));
    assert!(!headers.contains_key("x-origin-data"));
    assert!(headers.contains_key(header::ETAG));
}

// Requirement: RFC 9111 sections 3.3 and 4.3.4 for `206` and `304`, and
// RFC 6585 sections 3 to 6: "Responses with the 429 status code MUST NOT be
// stored by a cache", and the same for `428`, `431` and `511`.
#[test]
fn responses_that_answer_only_their_request_are_never_storable() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, s-maxage=600"),
    );
    let ls_control = LiteSpeedCacheControl {
        public: true,
        max_age: Some(Duration::from_secs(300)),
        ..LiteSpeedCacheControl::default()
    };
    for status in [
        StatusCode::PARTIAL_CONTENT,
        StatusCode::NOT_MODIFIED,
        StatusCode::PRECONDITION_FAILED,
        StatusCode::RANGE_NOT_SATISFIABLE,
        StatusCode::PRECONDITION_REQUIRED,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        StatusCode::NETWORK_AUTHENTICATION_REQUIRED,
    ] {
        for (ls_control, is_override) in [(None, false), (Some(&ls_control), true)] {
            assert_eq!(
                evaluate_response_policy(status, &headers, false, false, ls_control, is_override),
                ResponseCacheDecision::Reject(RejectReason::NotCacheable),
                "{status}"
            );
        }
    }
    // Control: `public` lets another error status be stored.
    let decision =
        evaluate_response_policy(StatusCode::FORBIDDEN, &headers, false, false, None, false);
    assert_matches!(decision, ResponseCacheDecision::Store(_));
}

#[test]
fn request_parses_max_age_and_min_fresh() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=30, min-fresh=10"),
    );
    let policy = parse_request_policy(&headers);
    assert_eq!(policy.max_age, Some(Duration::from_secs(30)));
    assert_eq!(policy.min_fresh, Some(Duration::from_secs(10)));
    assert!(!policy.only_if_cached);
    assert_eq!(policy.reason, RequestReason::Eligible);
}

#[test]
fn request_parses_only_if_cached() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("only-if-cached"),
    );
    let policy = parse_request_policy(&headers);
    assert!(policy.only_if_cached);
}

#[test]
fn request_no_transform_is_accepted() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-transform"),
    );
    let policy = parse_request_policy(&headers);
    assert!(policy.allow_store);
}

#[test]
fn satisfies_freshness_constraints_respects_max_age_and_min_fresh() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("max-age=30, min-fresh=10"),
    );
    let policy = parse_request_policy(&headers);
    // age 20, ttl 60 -> remaining 40 >= 10 and age <= 30
    assert!(satisfies_freshness_constraints(
        &policy,
        Duration::from_secs(20),
        Duration::from_secs(60),
    ));
    // age 40 exceeds max-age=30
    assert!(!satisfies_freshness_constraints(
        &policy,
        Duration::from_secs(40),
        Duration::from_secs(60),
    ));
    // remaining 5 < min-fresh=10
    assert!(!satisfies_freshness_constraints(
        &policy,
        Duration::from_secs(55),
        Duration::from_secs(60),
    ));
}

#[test]
fn satisfies_freshness_constraints_unconstrained_policy() {
    let headers = HeaderMap::new();
    let policy = parse_request_policy(&headers);
    assert!(satisfies_freshness_constraints(
        &policy,
        Duration::from_secs(500),
        Duration::from_secs(60),
    ));
}

#[test]
fn max_age_zero_triggers_revalidation_reason() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("max-age=0"));
    let policy = parse_request_policy(&headers);
    assert!(policy.requires_revalidation);
}

#[test]
fn recalculate_freshness_must_revalidate_without_lifetime_keeps_zero_ttl() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, must-revalidate"),
    );

    let freshness = recalculate_freshness(CacheScope::Public, &headers, None, false);
    assert_eq!(freshness.ttl, Duration::ZERO);
    assert!(freshness.must_revalidate);
}

#[test]
fn an_unusable_litespeed_field_keeps_the_standard_restrictions() {
    // With the override enabled, a LiteSpeed field that decides nothing must
    // not replace the origin's `private` or `no-store`.
    for ls_line in [&b"\xff\xfe"[..], b"esi=on", b"no-vary", b"max-age=soon"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=60"),
        );
        headers.insert(
            crate::lscache::LS_CACHE_CONTROL,
            HeaderValue::from_bytes(ls_line).unwrap(),
        );
        let ls_control = crate::lscache::parse_litespeed_cache_control(&headers);
        let terms = store_terms(evaluate_response_policy(
            StatusCode::OK,
            &headers,
            false,
            false,
            ls_control.as_ref(),
            true,
        ));
        assert_eq!(terms.scope, CacheScope::Private, "{ls_line:?}");

        let mut headers = HeaderMap::new();
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            crate::lscache::LS_CACHE_CONTROL,
            HeaderValue::from_bytes(ls_line).unwrap(),
        );
        let ls_control = crate::lscache::parse_litespeed_cache_control(&headers);
        let decision = evaluate_response_policy(
            StatusCode::OK,
            &headers,
            false,
            false,
            ls_control.as_ref(),
            true,
        );
        assert_eq!(
            decision,
            ResponseCacheDecision::Reject(RejectReason::ResponseNoStore),
            "{ls_line:?}"
        );
    }
}
// Cache-Control parsing (RFC 9111 section 5.2, RFC 9110 section 5.6).

fn response_with(lines: &[&[u8]]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for line in lines {
        headers.append(
            header::CACHE_CONTROL,
            HeaderValue::from_bytes(line).unwrap(),
        );
    }
    headers
}

fn decide(headers: &HeaderMap, has_authorization: bool) -> ResponseCacheDecision {
    evaluate_response_policy(
        StatusCode::OK,
        headers,
        has_authorization,
        false,
        None,
        false,
    )
}

#[test]
fn a_directive_inside_a_quoted_string_is_not_a_directive() {
    let terms = store_terms(decide(
        &response_with(&[br#"public, max-age=120, ext="a, no-store, b""#]),
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(120));
}

#[test]
fn obs_text_elsewhere_on_the_line_does_not_hide_no_store() {
    let decision = decide(
        &response_with(&[b"public, max-age=120, ext=\"caf\xe9\", no-store"]),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoStore)
    );
}

#[test]
fn every_response_line_is_read() {
    let decision = decide(
        &response_with(&[b"public, max-age=120", b"no-store"]),
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ResponseNoStore)
    );
}

#[test]
fn no_cache_with_a_token_field_name_is_storable_without_it() {
    let terms = store_terms(decide(
        &response_with(&[b"public, max-age=120, no-cache=Set-Cookie"]),
        false,
    ));
    assert_eq!(terms.no_cache_field_names, ["set-cookie"]);
}

#[test]
fn no_cache_field_names_keep_escapes_and_skip_empty_elements() {
    let terms = store_terms(decide(
        &response_with(&[br#"public, max-age=120, no-cache=" Set-Cookie,, X-\Data ""#]),
        false,
    ));
    assert_eq!(terms.no_cache_field_names, ["set-cookie", "x-data"]);
}

#[test]
fn qualified_private_is_treated_as_private() {
    let terms = store_terms(decide(
        &response_with(&[br#"max-age=120, private="Set-Cookie""#]),
        false,
    ));
    assert_eq!(terms.scope, CacheScope::Private);
}

#[test]
fn public_with_an_argument_does_not_authorize_shared_caching() {
    let decision = decide(&response_with(&[b"public=yes, max-age=120"]), true);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic)
    );
}

#[test]
fn the_first_max_age_wins() {
    // RFC 9111 section 4.2.1.
    let terms = store_terms(decide(
        &response_with(&[b"public, max-age=60", b"max-age=10"]),
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(60));
}

#[test]
fn a_quoted_max_age_is_accepted() {
    let terms = store_terms(decide(&response_with(&[br#"public, max-age="60""#]), false));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(60));
}

#[test]
fn an_invalid_max_age_makes_the_response_stale() {
    // RFC 9111 section 4.2.1 encourages treating invalid freshness
    // information as stale, rather than falling back to `Expires`.
    for value in [
        &b"public, max-age=1.5"[..],
        b"public, max-age=+60",
        b"public, max-age",
    ] {
        let mut headers = response_with(&[value]);
        headers.insert(
            header::DATE,
            HeaderValue::from_static("Thu, 10 Dec 2026 00:00:00 GMT"),
        );
        headers.insert(
            header::EXPIRES,
            HeaderValue::from_static("Fri, 11 Dec 2026 00:00:00 GMT"),
        );
        let terms = store_terms(decide(&headers, false));
        assert_eq!(
            terms.freshness.ttl,
            Duration::ZERO,
            "{}",
            String::from_utf8_lossy(value)
        );
    }
}

#[test]
fn an_overflowing_max_age_is_capped_at_2_pow_31() {
    // RFC 9111 section 1.2.2.
    let terms = store_terms(decide(
        &response_with(&[b"public, max-age=99999999999999999999"]),
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(2_147_483_648));
}

#[test]
fn an_invalid_stale_if_error_grants_nothing() {
    let terms = store_terms(decide(
        &response_with(&[b"public, max-age=60, stale-if-error=soon"]),
        false,
    ));
    assert_eq!(terms.freshness.stale_if_error, None);
}

#[test]
fn whitespace_around_equals_makes_the_element_invalid() {
    // `cache-directive = token [ "=" ( token / quoted-string ) ]` allows no
    // whitespace around "=". The element is skipped, so it gives no
    // lifetime, and the rest of the line is still read.
    let decision = decide(&response_with(&[b"public, max-age = 60"]), false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
    let terms = store_terms(decide(
        &response_with(&[b"max-age = 60, public, max-age=30"]),
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::from_secs(30));
}

fn request_with(cache_control: &[&str], pragma: Option<&str>) -> RequestCachePolicy {
    let mut headers = HeaderMap::new();
    for line in cache_control {
        headers.append(header::CACHE_CONTROL, HeaderValue::from_str(line).unwrap());
    }
    if let Some(pragma) = pragma {
        headers.insert(header::PRAGMA, HeaderValue::from_str(pragma).unwrap());
    }
    parse_request_policy(&headers)
}

#[test]
fn every_request_line_is_read() {
    let policy = request_with(&["max-age=60", "no-store"], None);
    assert!(!policy.allow_store);
    assert_eq!(policy.max_age, Some(Duration::from_secs(60)));
}

#[test]
fn request_max_age_zero_in_any_form_revalidates() {
    for value in ["max-age=0", "max-age=00", r#"max-age="0""#, "MAX-AGE=0"] {
        assert!(
            request_with(&[value], None).requires_revalidation,
            "{value}"
        );
    }
}

#[test]
fn request_no_cache_inside_a_quoted_string_is_not_a_directive() {
    assert!(!request_with(&[r#"ext="x, no-cache""#], None).requires_revalidation);
}

#[test]
fn pragma_no_cache_is_read_as_a_list_and_honored_next_to_cache_control() {
    // RFC 9111 section 5.4 deprecates Pragma and sets no rule that
    // Cache-Control overrides it; revalidating is always allowed.
    assert!(request_with(&["max-age=60"], Some("no-cache")).requires_revalidation);
    assert!(request_with(&[], Some("x-ext=\"a, b\", no-cache")).requires_revalidation);
}

#[test]
fn malformed_directives_restrict_but_never_authorize_shared_caching() {
    // RFC 9111 section 3.5: only a well-formed must-revalidate, public or
    // s-maxage lets a shared cache store a response to an authorized
    // request. proxy-revalidate never does, well-formed or not.
    for value in [
        &b"max-age=60, must-revalidate=1"[..],
        b"max-age=60, proxy-revalidate",
        b"max-age=60, proxy-revalidate=\"x\"",
        b"max-age=60, public=yes",
        b"max-age=60, s-maxage=soon",
        b"max-age=60, s-maxage=+60",
        b"max-age=60, s-maxage",
    ] {
        let decision = decide(&response_with(&[value]), true);
        assert_eq!(
            decision,
            ResponseCacheDecision::Reject(RejectReason::AuthorizationPublic),
            "{}",
            String::from_utf8_lossy(value)
        );
    }
    // The well-formed directives do authorize it.
    for value in [
        &b"max-age=60, must-revalidate"[..],
        b"max-age=60, public",
        b"s-maxage=60",
        b"s-maxage=\"60\"",
    ] {
        let decision = decide(&response_with(&[value]), true);
        assert_matches!(
            decision,
            ResponseCacheDecision::Store(_),
            "{}",
            String::from_utf8_lossy(value)
        );
    }
}

#[test]
fn malformed_revalidation_directives_still_restrict() {
    // `must-revalidate=1` without a lifetime: no heuristic freshness
    // (RFC 9111 section 4.2.2), so not storable, and must revalidate.
    let mut headers = response_with(&[b"public, must-revalidate=1"]);
    headers.insert(
        header::LAST_MODIFIED,
        HeaderValue::from_static("Thu, 01 Jan 2015 00:00:00 GMT"),
    );
    let decision = decide(&headers, false);
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::ZeroTtl)
    );
    let terms = store_terms(decide(
        &response_with(&[b"public, max-age=60, proxy-revalidate=x"]),
        false,
    ));
    assert!(terms.freshness.must_revalidate);
}

#[test]
fn an_invalid_s_maxage_does_not_make_a_response_public() {
    // Status 299 is not cacheable by default, so only an explicit
    // permission could store it.
    let decision = evaluate_response_policy(
        StatusCode::from_u16(299).unwrap(),
        &response_with(&[b"s-maxage=soon"]),
        false,
        false,
        None,
        false,
    );
    assert_eq!(
        decision,
        ResponseCacheDecision::Reject(RejectReason::NotCacheable)
    );
    // A valid one does, and an invalid one on a default-cacheable status
    // is stale for the shared cache.
    let decision = evaluate_response_policy(
        StatusCode::from_u16(299).unwrap(),
        &response_with(&[b"s-maxage=60"]),
        false,
        false,
        None,
        false,
    );
    assert_matches!(decision, ResponseCacheDecision::Store(_));
    let terms = store_terms(decide(
        &response_with(&[b"max-age=60, s-maxage=soon"]),
        false,
    ));
    assert_eq!(terms.freshness.ttl, Duration::ZERO);
}

#[test]
fn an_unclosed_quote_hiding_the_rest_of_the_line_prevents_storing() {
    // An unclosed quoted string may hide `private` or `no-store`, so the
    // response must not be stored at all.
    for value in [
        &br#"max-age=600, ext="x, private"#[..],
        br#"public, max-age=600, ext="x, no-store"#,
    ] {
        let decision = decide(&response_with(&[value]), false);
        assert_eq!(
            decision,
            ResponseCacheDecision::Reject(RejectReason::ResponseNoStore),
            "{}",
            String::from_utf8_lossy(value)
        );
    }
    // A malformed element that does not hide the rest is only skipped.
    let decision = decide(&response_with(&[b"public, max-age=600, ext = 1"]), false);
    assert_matches!(decision, ResponseCacheDecision::Store(_));
}

#[test]
fn an_unclosed_quote_in_a_request_revalidates_and_stores_nothing() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(r#"ext="x, no-store, no-cache"#),
    );
    let policy = parse_request_policy(&headers);
    assert!(!policy.allow_store);
    assert!(policy.requires_revalidation);
}

#[test]
fn only_section_3_5_directives_permit_answering_an_authorized_request() {
    for (value, permitted) in [
        (&b"public, max-age=60"[..], true),
        (b"max-age=60, must-revalidate", true),
        (b"s-maxage=60", true),
        (b"max-age=60", false),
        (b"max-age=60, proxy-revalidate", false),
        (b"public=yes, max-age=60", false),
    ] {
        assert_eq!(
            permits_authorized_reuse(&response_with(&[value]), None, false),
            permitted,
            "{}",
            String::from_utf8_lossy(value)
        );
    }
}

// Requirement: RFC 9111 section 5.3: an invalid date, especially `0`, means
// already expired, so an old `Last-Modified` gives no heuristic lifetime.
#[test]
fn an_invalid_expires_means_already_expired() {
    for expires in [&b"0"[..], b"-1", b"", b"tomorrow", b"\xff"] {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::LAST_MODIFIED,
            HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
        );
        headers.insert(header::EXPIRES, HeaderValue::from_bytes(expires).unwrap());
        let terms = store_terms(evaluate_response_policy(
            StatusCode::OK,
            &headers,
            false,
            false,
            None,
            false,
        ));
        assert_eq!(terms.freshness.ttl, Duration::ZERO, "{expires:?}");
    }
}

// Requirement: RFC 9111 section 4.2.2: the heuristic lifetime comes from
// `Last-Modified`. A value that is not a date gives none, as if it was absent.
#[test]
fn a_last_modified_that_is_not_a_date_gives_no_lifetime() {
    let decide = |last_modified: Option<&'static str>| {
        let mut headers = HeaderMap::new();
        headers.extend(
            last_modified.map(|value| (header::LAST_MODIFIED, HeaderValue::from_static(value))),
        );
        evaluate_response_policy(StatusCode::OK, &headers, false, false, None, false)
    };
    for unusable in [None, Some("yesterday"), Some("")] {
        std::assert_matches!(
            decide(unusable),
            ResponseCacheDecision::Reject(RejectReason::ZeroTtl),
            "{unusable:?}"
        );
    }
    let terms = store_terms(decide(Some("Wed, 21 Oct 2015 07:28:00 GMT")));
    assert!(terms.freshness.ttl > Duration::ZERO);
}

// Requirement: RFC 9111 section 3: a response with `must-understand` is stored
// only if "the cache understands the response status code".
#[test]
fn must_understand_limits_storing_to_known_statuses() {
    let decide = |status: u16, cache_control: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static(cache_control),
        );
        let status = StatusCode::from_u16(status).unwrap();
        evaluate_response_policy(status, &headers, false, false, None, false)
    };
    for status in [299, 399, 418, 499, 599] {
        let decision = decide(status, "public, max-age=60, must-understand");
        assert_eq!(
            decision,
            ResponseCacheDecision::Reject(RejectReason::NotCacheable),
            "{status}"
        );
        // Control: without the directive, `public` is enough.
        assert_matches!(
            decide(status, "public, max-age=60"),
            ResponseCacheDecision::Store(_)
        );
    }
    for status in [200, 302, 404, 503] {
        assert_matches!(
            decide(status, "public, max-age=60, must-understand"),
            ResponseCacheDecision::Store(_)
        );
    }
    assert_eq!(
        decide(200, "public, max-age=60, must-understand, no-store"),
        ResponseCacheDecision::Reject(RejectReason::ResponseNoStore)
    );
}
