//! Responses that belong together: cache groups and `No-Vary-Search`.

use super::*;

const PUBLIC: (&str, &str) = ("cache-control", "public, max-age=60");

/// Stores a page of the groups for the context.
#[expect(
    clippy::future_not_send,
    reason = "stages run on the thread of their connection, and tests on one"
)]
async fn store_in_groups(stage: &HttpCacheStage, mut ctx: HttpContext, groups: &str) {
    let headers = [PUBLIC, ("cache-groups", groups)];
    let page = upstream_response(http::StatusCode::OK, &headers, "page");
    exchange(stage, &mut ctx, page).await;
}

// Requirement: RFC 9875 sections 2.1 and 3.
#[test]
fn a_write_removes_the_groups_that_its_answer_names() {
    for (method, status, is_removed) in [
        ("POST", 200, true),
        ("POST", 500, true),
        ("GET", 200, false),
        ("HEAD", 200, false),
        ("QUERY", 200, false),
    ] {
        block_on(async move {
            let stage = test_stage();
            let secure = || cached_context("/a", &[]);
            let plain = || {
                let mut ctx = cached_context("/a", &[]);
                ctx.encrypted = false;
                ctx
            };
            let other_host = || {
                let mut ctx = cached_context("/a", &[]);
                set_host(&mut ctx, "other.test");
                ctx
            };
            store_in_groups(&stage, secure(), "\"x\", \"news\"").await;
            store_in_groups(&stage, plain(), "\"news\"").await;
            store_in_groups(&stage, other_host(), "\"news\"").await;
            let upper_case = || cached_context("/b", &[]);
            store_in_groups(&stage, upper_case(), "\"News\"").await;

            let method = http::Method::from_bytes(method.as_bytes()).unwrap();
            let mut ctx = method_context(method.clone(), "/edit", &[]);
            set_host(&mut ctx, "Example.com:443");
            let status = http::StatusCode::from_u16(status).unwrap();
            let fields = [
                ("cache-control", "no-store"),
                ("cache-group-invalidation", "\"sports\", \"news\""),
            ];
            exchange(&stage, &mut ctx, upstream_response(status, &fields, "")).await;

            assert_eq!(is_stored(&stage, secure()).await, !is_removed, "{method}");
            assert!(is_stored(&stage, plain()).await, "another scheme");
            assert!(is_stored(&stage, other_host()).await, "another host");
            assert!(is_stored(&stage, upper_case()).await, "another group");
        });
    }
}

#[test]
fn a_page_is_shared_by_the_urls_that_no_vary_search_names() {
    block_on(async {
        let stage = test_stage();
        let headers = [PUBLIC, ("no-vary-search", "key-order, params=(\"utm\")")];
        let page = upstream_response(http::StatusCode::OK, &headers, "page");
        exchange(&stage, &mut cached_context("/p?utm=1&b=1&a=1", &[]), page).await;

        for url in ["/p?a=1&b=1", "/p?utm=2&a=1&b=1"] {
            assert!(is_stored(&stage, cached_context(url, &[])).await, "{url}");
        }
        assert!(!is_stored(&stage, cached_context("/p?a=1", &[])).await);

        let mut write = method_context(http::Method::POST, "/p?b=1&a=1&utm=3", &[]);
        let done = upstream_response(http::StatusCode::NO_CONTENT, &[], "");
        exchange(&stage, &mut write, done).await;
        assert!(!is_stored(&stage, cached_context("/p?a=1&b=1", &[])).await);
    });
}
