//! The revalidation of expired entries (RFC 9111 sections 4.3.1 to 4.3.4).

use std::time::Duration;

use http::StatusCode;

use super::run_helpers::makes_outdated;
use super::*;

const EARLIER: &str = "Wed, 21 Oct 2015 07:28:00 GMT";

/// The headers of a page that is expired when it is stored.
fn expired<'a>(more: &[(&'static str, &'a str)]) -> Vec<(&'static str, &'a str)> {
    let mut headers = vec![("cache-control", "public, max-age=60"), ("age", "90")];
    headers.extend(more);
    headers
}

/// Stores `body` for `/page` with `headers`.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn store(stage: &HttpCacheStage, headers: &[(&'static str, &str)], body: &str) {
    let page = upstream_response(StatusCode::OK, headers, body);
    exchange(stage, &mut cached_context("/page", &[]), page).await;
}

fn not_modified(headers: &[(&'static str, &str)]) -> HttpResponse {
    upstream_response(StatusCode::NOT_MODIFIED, headers, "")
}

/// A header field of the request that went on to the upstream.
fn sent(ctx: &HttpContext, name: &str) -> Option<String> {
    let value = ctx.req.as_ref()?.headers().get(name)?;
    Some(value.to_str().unwrap().to_owned())
}

/// The body that a request gets without asking the upstream.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn hit(stage: &HttpCacheStage) -> Option<String> {
    let unused = upstream_response(StatusCode::OK, &[], "unused");
    let mut ctx = cached_context("/page", &[]);
    let (asked_upstream, _, body) = exchange(stage, &mut ctx, unused).await;
    (!asked_upstream).then_some(body)
}

// Requirement: RFC 9111 section 4.3.1: a cache "MUST send the relevant entity tags"
// and "SHOULD send the Last-Modified value"; section 4.3.4: a 304 updates the
// stored response, which then answers.
#[test]
fn an_expired_page_is_confirmed_by_its_validators() {
    for (validators, etag, last_modified) in [
        (&[("etag", "\"v1\"")][..], Some("\"v1\""), None),
        (&[("last-modified", EARLIER)], None, Some(EARLIER)),
        (
            &[("etag", "W/\"v1\""), ("last-modified", EARLIER)],
            Some("W/\"v1\""),
            Some(EARLIER),
        ),
        // Not an entity tag, but the upstream may compare it as a string.
        (&[("etag", "v1")], Some("v1"), None),
    ] {
        for method in [http::Method::GET, http::Method::HEAD] {
            block_on(async move {
                let stage = test_stage();
                store(&stage, &expired(validators), "page").await;

                let mut ctx = method_context(method.clone(), "/page", &[]);
                let update = [("x-updated", "yes")];
                let (asked_upstream, response) =
                    exchange_response(&stage, &mut ctx, not_modified(&update)).await;
                assert!(asked_upstream);
                assert_eq!(sent(&ctx, "if-none-match").as_deref(), etag);
                assert_eq!(sent(&ctx, "if-modified-since").as_deref(), last_modified);
                assert_eq!(response.status(), StatusCode::OK);
                assert_eq!(response.headers()["x-updated"], "yes");
                let status = response.headers()["cache-status"].to_str().unwrap();
                assert_eq!(
                    status,
                    "FerricCache; fwd=stale; fwd-status=304; detail=revalidated"
                );
                if method == http::Method::GET {
                    assert_eq!(response.body(), "page");
                } else {
                    assert_eq!(response.headers()["content-length"], "4");
                }

                // Confirmed for another lifetime.
                assert_eq!(hit(&stage).await.as_deref(), Some("page"));
            });
        }
    }
}

// Requirement: RFC 9111 section 4.3.2: the client gets a 304 if its own condition
// holds for the stored response "as updated by the 304 response metadata". RFC
// 9110 section 15.4.5: a 304 answers only a conditional request.
#[test]
fn the_client_gets_a_304_only_for_its_own_condition() {
    let confirmed = || not_modified(&[]);
    let replaced = || {
        let headers = [("cache-control", "public, max-age=60"), ("etag", "\"v2\"")];
        upstream_response(StatusCode::OK, &headers, "new")
    };
    for (client, upstream, expected) in [
        (&[][..], confirmed(), (200, "page")),
        (&[("if-none-match", "\"v1\"")], confirmed(), (304, "")),
        (&[("if-none-match", "\"v0\"")], confirmed(), (200, "page")),
        (
            &[("if-modified-since", EARLIER)],
            confirmed(),
            (200, "page"),
        ),
        (&[], replaced(), (200, "new")),
        (&[("if-none-match", "\"v1\"")], replaced(), (200, "new")),
        (&[("if-none-match", "\"v2\"")], replaced(), (304, "")),
    ] {
        block_on(async move {
            let stage = test_stage();
            store(&stage, &expired(&[("etag", "\"v1\"")]), "page").await;
            let mut ctx = cached_context("/page", client);
            let (_, status, body) = exchange(&stage, &mut ctx, upstream).await;
            assert_eq!(sent(&ctx, "if-none-match").as_deref(), Some("\"v1\""));
            assert_eq!(sent(&ctx, "if-modified-since"), None);
            assert_eq!((status.as_u16(), body.as_str()), expected, "{client:?}");
        });
    }
}

// Requirement: RFC 9110 section 13.2.1: a server ignores preconditions when the
// answer without them is not a success, so a 304 can't confirm a stored error.
// Section 13.1.2: `*` matches any representation, also a new one.
#[test]
fn a_page_without_a_usable_validator_is_fetched_in_full() {
    for (status, headers) in [
        (StatusCode::NOT_FOUND, &[("etag", "\"v1\"")][..]),
        (StatusCode::OK, &[("etag", "*")]),
        (StatusCode::OK, &[]),
    ] {
        block_on(async move {
            let stage = test_stage();
            let page = upstream_response(status, &expired(headers), "page");
            exchange(&stage, &mut cached_context("/page", &[]), page).await;
            // The condition is about the copy of the client.
            let mut ctx = cached_context("/page", &[("if-none-match", "\"v0\"")]);
            let (asked, _, body) = exchange(&stage, &mut ctx, public_page("new")).await;
            assert!(asked);
            assert_eq!(body, "new");
            assert_eq!(sent(&ctx, "if-none-match"), None, "{status} {headers:?}");
            assert_eq!(hit(&stage).await.as_deref(), Some("new"));
        });
    }
}

/// Stores one page without `Vary` and one with it. A request without `X-V` can use
/// both, and the second one is preferred.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn store_two_variants(stage: &HttpCacheStage) {
    let first = [
        ("etag", "\"a\""),
        ("last-modified", EARLIER),
        ("date", "Mon, 01 Jan 2024 00:00:00 GMT"),
    ];
    let second = [
        ("etag", "\"b\""),
        ("vary", "X-V"),
        ("last-modified", "Thu, 22 Oct 2015 07:28:00 GMT"),
        ("date", "Tue, 02 Jan 2024 00:00:00 GMT"),
    ];
    store(stage, &expired(&first), "a").await;
    store(stage, &expired(&second), "b").await;
}

// Requirement: RFC 9111 section 4.3.1: "One or more entity tags, indicating one or
// more stored responses, can be used in an If-None-Match", and `Last-Modified` only
// for a single one. Section 4.3.4: the validator of the 304 selects the response.
#[test]
fn a_304_selects_among_all_that_match_the_request() {
    for (update, expected) in [
        (&[("etag", "\"a\"")][..], "a"),
        (&[("etag", "\"b\"")], "b"),
        (&[("last-modified", EARLIER)], "a"),
    ] {
        block_on(async move {
            let stage = test_stage();
            store_two_variants(&stage).await;
            let mut ctx = cached_context("/page", &[]);
            let (_, status, body) = exchange(&stage, &mut ctx, not_modified(update)).await;
            assert_eq!(sent(&ctx, "if-none-match").as_deref(), Some("\"b\", \"a\""));
            assert_eq!(sent(&ctx, "if-modified-since"), None);
            assert_eq!((status, body.as_str()), (StatusCode::OK, expected));
            assert_eq!(hit(&stage).await.as_deref(), Some(expected));
        });
    }
}

// Requirement: RFC 9111 section 4.3.4: without a match "the cache MUST NOT use the
// new response to update any stored responses".
#[test]
fn a_304_that_selects_nothing_ends_the_use_of_the_entries() {
    for update in [&[][..], &[("etag", "\"c\"")]] {
        block_on(async move {
            let stage = test_stage();
            store_two_variants(&stage).await;
            let mut ctx = cached_context("/page", &[]);
            let (_, status, body) = exchange(&stage, &mut ctx, not_modified(update)).await;
            assert_eq!((status, body.as_str()), (StatusCode::OK, "b"));

            // The next request asks for the whole page.
            let mut ctx = cached_context("/page", &[]);
            exchange(&stage, &mut ctx, public_page("new")).await;
            assert_eq!(sent(&ctx, "if-none-match"), None);
            assert_eq!(hit(&stage).await.as_deref(), Some("new"));
        });
    }
}

// Requirement: the same section: a strong validator selects only a response with
// that strong validator. nginx sends `W/"v1"` with a compressed 200, and `"v1"` with
// the 304. An expired page must not be asked for again and again then.
#[test]
fn an_expired_page_that_a_304_cannot_update_is_fetched_next_time() {
    block_on(async {
        let stage = test_stage();
        store(&stage, &expired(&[("etag", "W/\"v1\"")]), "page").await;
        let mut ctx = cached_context("/page", &[]);
        let update = not_modified(&[("etag", "\"v1\"")]);
        let (_, status, body) = exchange(&stage, &mut ctx, update).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "page"));

        let mut ctx = cached_context("/page", &[]);
        exchange(&stage, &mut ctx, public_page("new")).await;
        assert_eq!(sent(&ctx, "if-none-match"), None);
        assert_eq!(hit(&stage).await.as_deref(), Some("new"));
    });
}

// Requirement: RFC 9111 section 4: one response can answer all requests that waited
// for it. The request directives `no-cache` and `no-store` rule that out (sections
// 5.2.1.4 and 5.2.1.5).
#[test]
fn waiting_clients_share_one_conditional_request() {
    for (request, waits) in [
        (&[][..], true),
        (&[("cache-control", "no-cache")], false),
        (&[("cache-control", "no-store")], false),
    ] {
        block_on(async move {
            let context = |headers: &[(&'static str, &str)]| {
                let mut ctx = cached_context("/page", headers);
                ctx.configuration = config_with_coalesce_timeout(Some(5));
                ctx
            };
            let stage = test_stage();
            store(&stage, &expired(&[("etag", "\"v1\"")]), "page").await;
            let mut leader = context(&[]);
            assert_eq!(
                stage.run(&mut leader).await.unwrap(),
                StageOutcome::Continue
            );
            assert_eq!(sent(&leader, "if-none-match").as_deref(), Some("\"v1\""));

            let mut followers = [context(request), context(request), context(request)];
            let waiting =
                futures_util::future::join_all(followers.iter_mut().map(|ctx| stage.run(ctx)));
            let answer = async {
                // The followers wait by the time this runs.
                zincio::time::sleep(Duration::from_millis(20)).await;
                leader.res = Some(not_modified(&[]));
                stage.run_inverse(&mut leader).await.unwrap();
            };
            let (outcomes, ()) = futures_util::join!(waiting, answer);
            for outcome in outcomes {
                let answered = outcome.unwrap() == StageOutcome::Stop;
                assert_eq!(answered, waits, "{request:?}");
            }
        });
    }
}

// Requirement: a purge means that the stored page must not be used any more, so a
// 304 to a request from before the purge must not bring it back.
#[test]
fn a_purge_during_a_revalidation_wins() {
    use crate::lscache::PurgeMode;
    use crate::store::PrivatePurge;

    for mode in [PurgeMode::Delete, PurgeMode::Expire] {
        block_on(async move {
            let stage = test_stage();
            store(&stage, &expired(&[("etag", "\"v1\"")]), "page").await;
            let mut ctx = cached_context("/page", &[]);
            stage.run(&mut ctx).await.unwrap();
            let request = ctx.extensions.get::<super::super::RequestStateKey>();
            request.unwrap().store.purge(
                &[PurgeOperation {
                    scope: CacheScope::Public,
                    selectors: vec![PurgeSelector::All],
                    mode,
                }],
                PrivatePurge::AllClients,
                Some("example.com"),
            );
            ctx.res = Some(not_modified(&[]));
            stage.run_inverse(&mut ctx).await.unwrap();
            assert_eq!(hit(&stage).await, None);
        });
    }
}

// Requirement: RFC 9111 section 4.3.3: on a 5xx the cache sends the stored response
// "subject to its constraints on doing so", which `stale-if-error` gives.
#[test]
fn an_error_during_a_revalidation_follows_stale_if_error() {
    for (cache_control, expected) in [
        ("public, max-age=60, stale-if-error=60", (200, "page")),
        ("public, max-age=60", (503, "down")),
        (
            "public, max-age=60, stale-if-error=60, must-revalidate",
            (503, "down"),
        ),
    ] {
        block_on(async move {
            let stage = test_stage();
            let headers = [
                ("cache-control", cache_control),
                ("age", "90"),
                ("etag", "\"v1\""),
            ];
            store(&stage, &headers, "page").await;
            let down = || upstream_response(StatusCode::SERVICE_UNAVAILABLE, &[], "down");
            let mut ctx = cached_context("/page", &[]);
            let (_, status, body) = exchange(&stage, &mut ctx, down()).await;
            assert_eq!((status.as_u16(), body.as_str()), expected);

            // The page is still there for the next request to confirm.
            let mut ctx = cached_context("/page", &[]);
            let (_, status, body) = exchange(&stage, &mut ctx, not_modified(&[])).await;
            assert_eq!((status.as_u16(), body.as_str()), (200, "page"));
        });
    }
}

// Requirement: a private response is only for the client that caused it (RFC 9111
// section 5.2.2.7), and its entity tag can tell another client about it.
#[test]
fn an_expired_private_page_is_confirmed_only_for_its_client() {
    block_on(async {
        let stage = test_stage();
        let request = |session: &str| {
            let cookie = format!("PHPSESSID={session}-0123456789abcdef");
            cached_context("/page", &[("cookie", &cookie)])
        };
        let page = |tag: &str, body: &str| {
            let headers = [
                ("cache-control", "private, max-age=60"),
                ("age", "90"),
                ("etag", tag),
            ];
            upstream_response(StatusCode::OK, &headers, body)
        };
        exchange(&stage, &mut request("alice"), page("\"alice\"", "alice")).await;

        let mut bob = request("bob");
        let (_, _, body) = exchange(&stage, &mut bob, page("\"bob\"", "bob")).await;
        assert_eq!(sent(&bob, "if-none-match"), None);
        assert_eq!(body, "bob");

        let mut alice = request("alice");
        let (_, status, body) = exchange(&stage, &mut alice, not_modified(&[])).await;
        assert_eq!(sent(&alice, "if-none-match").as_deref(), Some("\"alice\""));
        assert_eq!((status, body.as_str()), (StatusCode::OK, "alice"));
    });
}

const STALE_WHILE_REVALIDATE: [(&str, &str); 3] = [
    (
        "cache-control",
        "public, max-age=60, stale-while-revalidate=60",
    ),
    ("age", "90"),
    ("etag", "\"v1\""),
];

/// Requests `/page`, and returns the body and the request that is left to do in the
/// background.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; the test runs on one thread"
)]
async fn stale_answer(
    stage: &HttpCacheStage,
    method: http::Method,
    headers: &[(&'static str, &str)],
) -> (String, Option<HttpContext>) {
    let unused = upstream_response(StatusCode::OK, &[], "unused");
    let mut ctx = method_context(method, "/page", headers);
    let (asked_upstream, _, body) = exchange(stage, &mut ctx, unused).await;
    assert!(!asked_upstream);
    (body, ctx.background.map(|background| background.context))
}

// Requirement: RFC 5861 section 3: the cache may serve the stale response "while it
// attempts to revalidate it", without delay for the client. One request is enough
// for all clients.
#[test]
fn a_stale_page_is_revalidated_in_the_background() {
    let page = |body| {
        let headers = [("cache-control", "public, max-age=60")];
        upstream_response(StatusCode::OK, &headers, body)
    };
    for (method, upstream, expected) in [
        (http::Method::GET, not_modified(&[]), "page"),
        (http::Method::HEAD, not_modified(&[]), "page"),
        (http::Method::GET, page("new"), "new"),
        (http::Method::HEAD, page("new"), "new"),
    ] {
        block_on(async move {
            let stage = test_stage();
            store(&stage, &STALE_WHILE_REVALIDATE, "page").await;
            // The conditions are about the copy of the client.
            let conditions = [("if-none-match", "\"v0\""), ("if-match", "\"v0\"")];
            let (_, background) = stale_answer(&stage, method, &conditions).await;
            let mut background = background.expect("the first client has the page refreshed");
            let request = background.req.as_ref().unwrap();
            assert_eq!(request.method(), http::Method::GET);
            assert_eq!(
                sent(&background, "if-none-match").as_deref(),
                Some("\"v1\"")
            );
            assert_eq!(sent(&background, "if-match"), None);

            let (body, second) = stale_answer(&stage, http::Method::GET, &[]).await;
            assert_eq!(body, "page");
            assert!(second.is_none());

            let (ran, _) = exchange_response(&stage, &mut background, upstream).await;
            assert!(ran);
            assert_eq!(hit(&stage).await.as_deref(), Some(expected));
            let (_, third) = stale_answer(&stage, http::Method::GET, &[]).await;
            assert!(third.is_none(), "the page is fresh");
        });
    }
}

// Requirement: when the upstream says that the page has changed to something that
// can't be stored, clients must not get the old one until the window is over. A
// failure of the upstream says nothing about the page, and a refusal can be about the
// one client that asked.
#[test]
fn the_background_answer_decides_about_the_stale_page() {
    let no_store = [("cache-control", "no-store")];
    for (upstream, is_kept) in [
        (upstream_response(StatusCode::OK, &no_store, "own"), false),
        (
            upstream_response(StatusCode::GONE, &no_store, "gone"),
            false,
        ),
        (HttpResponse::BuiltinError(404, None), false),
        (HttpResponse::BuiltinError(400, None), true),
        (HttpResponse::BuiltinError(403, None), true),
        (HttpResponse::BuiltinError(502, None), true),
        (
            upstream_response(StatusCode::TOO_MANY_REQUESTS, &[], ""),
            true,
        ),
    ] {
        block_on(async move {
            let stage = test_stage();
            store(&stage, &STALE_WHILE_REVALIDATE, "page").await;
            let (_, background) = stale_answer(&stage, http::Method::GET, &[]).await;
            let mut background = background.unwrap();
            stage.run(&mut background).await.unwrap();
            background.res = Some(upstream);
            stage.run_inverse(&mut background).await.unwrap();
            assert_eq!(hit(&stage).await.is_some(), is_kept);
        });
    }
}

// Requirement: a private page is only for the client that asked, so a refusal is about
// that page too.
#[test]
fn a_refusal_makes_only_private_pages_outdated() {
    for (status, is_public_outdated, is_private_outdated) in [
        (200, true, true),
        (302, true, true),
        (400, false, true),
        (401, false, true),
        (403, false, true),
        (404, true, true),
        (408, false, false),
        (410, true, true),
        (429, false, false),
        (431, false, true),
        (500, false, false),
    ] {
        let code = StatusCode::from_u16(status).unwrap();
        assert_eq!(
            (
                makes_outdated(code, CacheScope::Public),
                makes_outdated(code, CacheScope::Private)
            ),
            (is_public_outdated, is_private_outdated),
            "{status}"
        );
    }
}

// Requirement: a background request that doesn't run, for example at a shutdown, lets
// the next client start one. Nothing may be stored for a client with `no-store`
// (RFC 9111 section 5.2.1.5), so it starts none.
#[test]
fn only_a_running_background_request_stops_others() {
    block_on(async {
        let stage = test_stage();
        store(&stage, &STALE_WHILE_REVALIDATE, "page").await;
        let get = http::Method::GET;
        let no_store = [("cache-control", "no-store")];
        let (body, background) = stale_answer(&stage, get.clone(), &no_store).await;
        assert_eq!(body, "page");
        assert!(background.is_none());
        let (_, background) = stale_answer(&stage, get.clone(), &[]).await;
        drop(background.unwrap());
        assert!(stale_answer(&stage, get, &[]).await.1.is_some());
    });
}
