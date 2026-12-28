use std::io::Write;

use reqwest::Method;
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt, TestcontainersError,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use crate::common;

async fn create_backend_container(
    network: &str,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let backend_image = self::common::build_lscache_backend_image().await?;
    backend_image
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .start()
        .await
}

async fn create_ferron_container(
    network: &str,
    config_file: &std::path::Path,
) -> Result<ContainerAsync<GenericImage>, TestcontainersError> {
    let ferron_image = self::common::build_ferron_image().await?;
    ferron_image
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("ferron")
        .with_mount(Mount::bind_mount(
            config_file.to_string_lossy().to_string(),
            "/etc/ferron.conf",
        ))
        .start()
        .await
}

fn test_network(test_name: &str) -> String {
    format!("e2e-test-lscache-{test_name}")
}

struct ControlPlane {
    _container: ContainerAsync<GenericImage>,
    received_url: String,
}

impl ControlPlane {
    async fn start(test_name: &str) -> Self {
        common::ensure_crypto_provider();

        let image = common::build_mock_control_plane_image().await.unwrap();
        let container = image
            .with_exposed_port(ContainerPort::Tcp(9090))
            .with_wait_for(WaitFor::message_on_stdout(
                "Mock control-plane listening on port 9090",
            ))
            .with_network(test_network(test_name))
            .with_hostname("control-plane")
            .start()
            .await
            .unwrap();
        let port = container
            .get_host_port_ipv4(ContainerPort::Tcp(9090))
            .await
            .unwrap();
        Self {
            _container: container,
            received_url: format!("http://localhost:{port}/received"),
        }
    }

    async fn received_webhooks(&self) -> Vec<serde_json::Value> {
        let response = reqwest::get(&self.received_url).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        response.json().await.unwrap()
    }

    /// Ferron sends webhooks from a background task, so one can arrive after the purge is answered.
    async fn wait_for_webhooks(&self) -> Vec<serde_json::Value> {
        for _ in 0..100 {
            let webhooks = self.received_webhooks().await;
            if !webhooks.is_empty() {
                return webhooks;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("the control plane received no webhook");
    }
}

struct LSCacheTestContext {
    _backend: ContainerAsync<GenericImage>,
    _ferron: ContainerAsync<GenericImage>,
    base_url: String,
    client: reqwest::Client,
    _config_file: tempfile::NamedTempFile,
}

impl LSCacheTestContext {
    async fn new(test_name: &str, config: &str) -> Self {
        common::ensure_crypto_provider();

        let mut config_file = common::create_temp_file();

        let network = test_network(test_name);

        let backend = create_backend_container(&network).await.unwrap();

        config_file
            .as_file_mut()
            .write_all(config.as_bytes())
            .unwrap();

        let ferron = create_ferron_container(&network, config_file.path())
            .await
            .unwrap();

        let port = ferron
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        Self {
            _backend: backend,
            _ferron: ferron,
            base_url: format!("http://localhost:{}", port),
            client: reqwest::Client::new(),
            _config_file: config_file,
        }
    }

    async fn get_with_headers(&self, path: &str, headers: &[(&str, &str)]) -> reqwest::Response {
        let mut req = self.client.get(format!(
            "{}/{}",
            self.base_url,
            path.trim_start_matches('/')
        ));
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        req.send().await.unwrap()
    }

    async fn purge(&self, path: &str) -> reqwest::Response {
        let method = Method::from_bytes(b"PURGE").unwrap();
        self.client
            .request(
                method,
                format!("{}/{}", self.base_url, path.trim_start_matches('/')),
            )
            .send()
            .await
            .unwrap()
    }
}

fn ls_cache(response: &reqwest::Response) -> &str {
    response
        .headers()
        .get("X-LiteSpeed-Cache")
        .expect("X-LiteSpeed-Cache header missing")
        .to_str()
        .unwrap()
}

const BASE_CONFIG_OVERRIDE_LS: &str = r#"
*:80 {
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
  }
}
"#;

#[tokio::test]
async fn test_lscache_miss_then_hit() {
    let ctx = LSCacheTestContext::new("miss-hit", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/cache-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "first"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "first");

    let resp = ctx
        .get_with_headers(
            "/cache-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "second"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "first");
}

#[tokio::test]
async fn test_lscache_hop_by_hop_headers_stripped_on_serve() {
    let ctx = LSCacheTestContext::new("hop-by-hop", BASE_CONFIG_OVERRIDE_LS).await;

    // Origin sends hop-by-hop headers, with Connection naming an extra field.
    let headers = [
        ("X-Test-Cache-Control", "public,max-age=60"),
        (
            "X-Test-Headers",
            "Connection: X-Custom|X-Custom: 1|Keep-Alive: timeout=5",
        ),
    ];
    let resp = ctx.get_with_headers("/cache-test", &headers).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx.get_with_headers("/cache-test", &headers).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    for name in ["Connection", "X-Custom", "Keep-Alive"] {
        assert!(
            resp.headers().get(name).is_none(),
            "cached response must not replay hop-by-hop header {name}"
        );
    }
}

#[tokio::test]
async fn test_lscache_private_cache() {
    let ctx = LSCacheTestContext::new("private", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/private-test",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Body", "private-content"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");

    let resp = ctx
        .get_with_headers(
            "/private-test",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Body", "private-content"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit,private");
}

#[tokio::test]
async fn test_lscache_private_hit_rehydrates_lsc_cookie_but_not_origin_set_cookie() {
    let ctx = LSCacheTestContext::new("private-cookie", BASE_CONFIG_OVERRIDE_LS).await;

    let headers = [
        ("X-Test-Cache-Control", "private,max-age=60"),
        ("X-Test-Body", "private-content"),
        ("Cookie", "phpsessid=abcdef1234567890"),
        ("X-Test-LSC-Cookie", "lsc_test=xyz"),
        ("X-Test-Headers", "Set-Cookie: session=origin"),
    ];

    let resp = ctx.get_with_headers("/private-cookie-test", &headers).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");

    let resp = ctx.get_with_headers("/private-cookie-test", &headers).await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit,private");

    let set_cookies: Vec<&str> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert!(
        set_cookies.contains(&"lsc_test=xyz"),
        "LSC-Cookie must rehydrate into Set-Cookie on a private hit: {set_cookies:?}"
    );
    assert!(
        set_cookies.iter().all(|cookie| *cookie != "session=origin"),
        "origin Set-Cookie must not be replayed from a private hit: {set_cookies:?}"
    );
}

#[tokio::test]
async fn test_lscache_no_store() {
    let ctx = LSCacheTestContext::new("no-store", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/nostore",
            &[("X-Test-Cache-Control", "no-store"), ("X-Test-Body", "v1")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/nostore",
            &[("X-Test-Cache-Control", "no-store"), ("X-Test-Body", "v2")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v2");
}

#[tokio::test]
async fn test_lscache_no_cache() {
    let ctx = LSCacheTestContext::new("no-cache", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/nocache",
            &[("X-Test-Cache-Control", "no-cache"), ("X-Test-Body", "v1")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/nocache",
            &[("X-Test-Cache-Control", "no-cache"), ("X-Test-Body", "v2")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v2");
}

#[tokio::test]
async fn test_lscache_override_standard_no_store() {
    let ctx = LSCacheTestContext::new("override", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/override",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Upstream-Cache-Control", "no-store"),
                ("X-Test-Body", "cached"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "cached");

    let resp = ctx
        .get_with_headers(
            "/override",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Upstream-Cache-Control", "no-store"),
                ("X-Test-Body", "should-not-appear"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "cached");
}

#[tokio::test]
async fn test_lscache_vary_cookie() {
    let ctx = LSCacheTestContext::new("vary-cookie", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=session"),
                ("X-Test-Body", "no-cookie"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");

    let resp = ctx
        .get_with_headers(
            "/vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=session"),
                ("X-Test-Body", "session-abc"),
                ("Cookie", "session=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "session-abc");

    let resp = ctx
        .get_with_headers(
            "/vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=session"),
                ("X-Test-Body", "session-abc-repeat"),
                ("Cookie", "session=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "session-abc");

    let resp = ctx
        .get_with_headers(
            "/vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=session"),
                ("X-Test-Body", "no-cookie-hit"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");
}

#[tokio::test]
async fn test_lscache_default_vary_cookie() {
    // Cookies starting with `_lscache_vary` vary the cache key without any
    // `X-LiteSpeed-Vary` declaration or `vary_cookies` configuration.
    let ctx = LSCacheTestContext::new("default-vary-cookie", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "no-cookie"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");

    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "session-abc"),
                ("Cookie", "_lscache_vary=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "session-abc");

    // Same vary cookie value hits the stored variant.
    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "session-abc-repeat"),
                ("Cookie", "_lscache_vary=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "session-abc");

    // A different vary cookie value is a separate variant.
    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "session-xyz"),
                ("Cookie", "_lscache_vary=xyz"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "session-xyz");

    // The blank variant (no cookies) still hits the first response.
    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "no-cookie-hit"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");

    // Unrelated cookies do not fragment the key: they hit the blank variant.
    let resp = ctx
        .get_with_headers(
            "/default-vary-cookie",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "tracking-hit"),
                ("Cookie", "tracking=uuid-123"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");
}

#[tokio::test]
async fn test_lscache_default_vary_cookie_no_vary() {
    // `X-LiteSpeed-Cache-Control: no-vary` suppresses the automatic
    // `_lscache_vary` cookies: all requests share one entry.
    let ctx = LSCacheTestContext::new("default-vary-no-vary", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/default-vary-no-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60,no-vary"),
                ("X-Test-Body", "v1"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/default-vary-no-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60,no-vary"),
                ("X-Test-Body", "v2-ignored"),
                ("Cookie", "_lscache_vary=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");

    let resp = ctx
        .get_with_headers(
            "/default-vary-no-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60,no-vary"),
                ("X-Test-Body", "v3-ignored"),
                ("Cookie", "_lscache_vary=xyz"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "v1");
}

#[tokio::test]
async fn test_lscache_no_vary_with_an_argument_keeps_the_vary_cookies() {
    // `no-vary` takes no argument. With one, the `_lscache_vary` cookies
    // stay in the cache key, so a different cookie gets its own variant.
    let ctx = LSCacheTestContext::new("no-vary-argument", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/no-vary-argument",
            &[
                ("X-Test-Cache-Control", "public,max-age=60,no-vary=0"),
                ("X-Test-Body", "for-abc"),
                ("Cookie", "_lscache_vary=abc"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "for-abc");

    let resp = ctx
        .get_with_headers(
            "/no-vary-argument",
            &[
                ("X-Test-Cache-Control", "public,max-age=60,no-vary=0"),
                ("X-Test-Body", "no-cookie"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "no-cookie");
}

#[tokio::test]
async fn test_lscache_tag() {
    let ctx = LSCacheTestContext::new("tag", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/tag-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "Page1,Cat1"),
                ("X-Test-Body", "tagged"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "tagged");

    let resp = ctx
        .get_with_headers(
            "/tag-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "Page1,Cat1"),
                ("X-Test-Body", "tagged-hit"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "tagged");
}

#[tokio::test]
async fn test_lscache_purge_by_tag() {
    let ctx = LSCacheTestContext::new("purge-tag", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/purge-tag-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "MyPage"),
                ("X-Test-Body", "before-purge"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "before-purge");

    let resp = ctx
        .get_with_headers(
            "/purge-tag-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "MyPage"),
                ("X-Test-Body", "before-purge-verify"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "before-purge");

    let resp = ctx
        .get_with_headers(
            "/purge-trigger",
            &[
                ("X-Test-Purge", "tag=MyPage"),
                ("X-Test-Body", "purge-response"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/purge-tag-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "MyPage"),
                ("X-Test-Body", "after-purge"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "after-purge");
}

#[tokio::test]
async fn test_lscache_purge_by_url() {
    let ctx = LSCacheTestContext::new("purge-url", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/url-purge-test",
            &[("X-Test-Cache-Control", "max-age=300")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "OK");

    let resp = ctx
        .get_with_headers(
            "/url-purge-test",
            &[("X-Test-Cache-Control", "max-age=300")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");

    let resp = ctx
        .get_with_headers(
            "/purge-url-trigger",
            &[
                ("X-Test-Cache-Control", "max-age=300"),
                ("X-Test-Purge", "url=/url-purge-test"),
                ("X-Test-Body", "purge-url-response"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/url-purge-test",
            &[("X-Test-Cache-Control", "max-age=300")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
}

#[tokio::test]
async fn test_lscache_purge_all() {
    let ctx = LSCacheTestContext::new("purge-all", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/page-a",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagA"),
                ("X-Test-Body", "page-a"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/page-b",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagB"),
                ("X-Test-Body", "page-b"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Old pages should be cached
    let resp = ctx
        .get_with_headers(
            "/page-a",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagA"),
                ("X-Test-Body", "page-a-new"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "page-a");

    let resp = ctx
        .get_with_headers(
            "/page-b",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagB"),
                ("X-Test-Body", "page-b-new"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "page-b");

    let resp = ctx
        .get_with_headers("/purge-all-trigger", &[("X-Test-Purge", "*")])
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // Now, the old pages are purged away
    let resp = ctx
        .get_with_headers(
            "/page-a",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagA"),
                ("X-Test-Body", "page-a-new"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "page-a-new");

    let resp = ctx
        .get_with_headers(
            "/page-b",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Tag", "TagB"),
                ("X-Test-Body", "page-b-new"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "page-b-new");
}

#[tokio::test]
async fn test_lsc_cookie_to_set_cookie() {
    let ctx = LSCacheTestContext::new("lsc-cookie", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/cookie-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-LSC-Cookie", "test_cookie=123"),
                ("X-Test-Body", "cookie-set"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "cookie-set");

    let resp = ctx
        .get_with_headers(
            "/cookie-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-LSC-Cookie", "test_cookie=123"),
                ("X-Test-Body", "cookie-hit"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    let set_cookie = resp
        .headers()
        .get_all("Set-Cookie")
        .iter()
        .find(|h| h.to_str().unwrap().contains("test_cookie=123"));
    assert!(
        set_cookie.is_some(),
        "Set-Cookie header with test_cookie=123 not found"
    );
    assert_eq!(resp.text().await.unwrap(), "cookie-set");
}

#[tokio::test]
async fn test_lscache_s_maxage() {
    // First-match freshness precedence (RFC 9111 section 4.2.1) ignores the
    // LSCache s-maxage when a standard max-age is present, so make the LSCache
    // directive authoritative.
    let ctx = LSCacheTestContext::new("s-maxage", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/smaxage-test",
            &[
                ("X-Test-Cache-Control", "public,s-maxage=2"),
                ("X-Test-Upstream-Cache-Control", "max-age=300"),
                ("X-Test-Body", "s-maxage-v1"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "s-maxage-v1");

    let resp = ctx
        .get_with_headers(
            "/smaxage-test",
            &[
                ("X-Test-Cache-Control", "public,s-maxage=2"),
                ("X-Test-Upstream-Cache-Control", "max-age=300"),
                ("X-Test-Body", "s-maxage-v2"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "s-maxage-v1");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    let resp = ctx
        .get_with_headers(
            "/smaxage-test",
            &[
                ("X-Test-Cache-Control", "public,s-maxage=2"),
                ("X-Test-Upstream-Cache-Control", "max-age=300"),
                ("X-Test-Body", "s-maxage-v3"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "s-maxage-v3");
}

#[tokio::test]
async fn test_lscache_public_tag_with_private_cache() {
    let ctx = LSCacheTestContext::new("public-tag-private", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/priv-pub-tag",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Tag", "public:PubTag,PrivTag"),
                ("X-Test-Body", "priv-with-pub-tag"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "priv-with-pub-tag");

    let resp = ctx
        .get_with_headers(
            "/priv-pub-tag",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Tag", "public:PubTag,PrivTag"),
                ("X-Test-Body", "priv-with-pub-tag-hit"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit,private");
    assert_eq!(resp.text().await.unwrap(), "priv-with-pub-tag");

    // FIXME: purging by the public tag is not tested, because Ferron finds no private entry by a
    // `public:` tag.
    for (tag, expected_result, expected_body) in [
        ("OtherTag", "hit,private", "priv-with-pub-tag"),
        ("PrivTag", "miss", "after-purge"),
    ] {
        let purge = format!("private,tag={tag}");
        let resp = ctx
            .get_with_headers(
                "/priv-pub-tag-trigger",
                &[
                    ("X-Test-Purge", purge.as_str()),
                    ("Cookie", "phpsessid=abcdef1234567890"),
                ],
            )
            .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        let resp = ctx
            .get_with_headers(
                "/priv-pub-tag",
                &[
                    ("X-Test-Cache-Control", "private,max-age=60"),
                    ("X-Test-Tag", "public:PubTag,PrivTag"),
                    ("X-Test-Body", "after-purge"),
                    ("Cookie", "phpsessid=abcdef1234567890"),
                ],
            )
            .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(ls_cache(&resp), expected_result, "{tag}");
        assert_eq!(resp.text().await.unwrap(), expected_body, "{tag}");
    }
}

#[tokio::test]
async fn test_lscache_bypass_uncacheable_status() {
    let ctx = LSCacheTestContext::new("bypass-status", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/error",
            &[("X-Test-Status", "500"), ("X-Test-Body", "error")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ls_cache(&resp), "miss");

    let resp = ctx
        .get_with_headers(
            "/error",
            &[("X-Test-Status", "500"), ("X-Test-Body", "error")],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(ls_cache(&resp), "miss");
}

#[tokio::test]
async fn test_lscache_shared_cache_control() {
    let ctx = LSCacheTestContext::new("shared", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/shared-test",
            &[
                ("X-Test-Cache-Control", "shared,private,max-age=60"),
                ("X-Test-Body", "shared-content"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "shared-content");

    let resp = ctx
        .get_with_headers(
            "/shared-test",
            &[
                ("X-Test-Cache-Control", "shared,private,max-age=60"),
                ("X-Test-Body", "shared-content-hit"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit,private");
    assert_eq!(resp.text().await.unwrap(), "shared-content");

    // `private` limits the entry to one client, also next to `shared`.
    let resp = ctx
        .get_with_headers(
            "/shared-test",
            &[
                ("X-Test-Cache-Control", "shared,private,max-age=60"),
                ("X-Test-Body", "other-client"),
                ("Cookie", "phpsessid=0987654321fedcba"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "other-client");
}

#[tokio::test]
async fn test_lscache_purge_private_scope() {
    let ctx = LSCacheTestContext::new("purge-private", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/public-entry",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "public-v1"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "public-v1");

    let resp = ctx
        .get_with_headers(
            "/priv-purge",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Body", "private-v1"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "private-v1");

    let resp = ctx
        .get_with_headers(
            "/priv-purge",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Body", "private-v1-verify"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "private-v1");

    let resp = ctx
        .get_with_headers(
            "/priv-purge-trigger",
            &[
                ("X-Test-Purge", "private,*"),
                ("X-Test-Body", "purge-private"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/priv-purge",
            &[
                ("X-Test-Cache-Control", "private,max-age=60"),
                ("X-Test-Body", "private-v2"),
                ("Cookie", "phpsessid=abcdef1234567890"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "private-v2");

    let resp = ctx
        .get_with_headers(
            "/public-entry",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "should-not-appear"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "public-v1");
}

#[tokio::test]
async fn test_lscache_purge_stale_flag() {
    let ctx = LSCacheTestContext::new("purge-stale", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/stale-test",
            &[
                (
                    "X-Test-Upstream-Cache-Control",
                    "public,max-age=60,stale-while-revalidate=120",
                ),
                ("X-Test-Tag", "StaleTag"),
                ("X-Test-Body", "stale-v1"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "stale-v1");

    let resp = ctx
        .get_with_headers(
            "/stale-purge",
            &[
                ("X-Test-Purge", "stale,tag=StaleTag"),
                ("X-Test-Body", "purge-stale"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    // The stale purge expires the entry in place instead of deleting it:
    // the next request revalidates (detail=revalidated) rather than missing,
    // and concurrent followers would keep serving stale while it does.
    let resp = ctx
        .get_with_headers(
            "/stale-test",
            &[
                (
                    "X-Test-Upstream-Cache-Control",
                    "public,max-age=60,stale-while-revalidate=120",
                ),
                ("X-Test-Tag", "StaleTag"),
                ("X-Test-Body", "stale-v2"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let cache_status = resp
        .headers()
        .get("Cache-Status")
        .expect("Cache-Status header missing")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cache_status.contains("revalidated"),
        "Cache-Status should be revalidated after a stale purge, got: {}",
        cache_status
    );
    assert_eq!(resp.text().await.unwrap(), "stale-v2");
}

const VARY_VALUE_CONFIG: &str = r#"
*:80 {
  set_var request.header.user_agent r"Mobile|Android" device_class {
    value mobile
  }
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
  }
}
"#;

#[tokio::test]
async fn test_lscache_vary_value() {
    // `X-LiteSpeed-Vary: value=<name>` partitions variants by the request
    // variable `<name>` (populated here with `set_var` from the User-Agent).
    let ctx = LSCacheTestContext::new("vary-value", VARY_VALUE_CONFIG).await;

    let desktop_ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36";
    let mobile_ua =
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Mobile Safari/537.36";

    // Desktop request misses and stores the default (empty value) variant.
    let resp = ctx
        .get_with_headers(
            "/vary-value-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "value=device_class"),
                ("X-Test-Body", "desktop"),
                ("User-Agent", desktop_ua),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "desktop");

    // Mobile request misses (different key) and stores its own variant.
    let resp = ctx
        .get_with_headers(
            "/vary-value-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "value=device_class"),
                ("X-Test-Body", "mobile-version"),
                ("User-Agent", mobile_ua),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "mobile-version");

    // Mobile request hits its variant instead of passing through upstream.
    let resp = ctx
        .get_with_headers(
            "/vary-value-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "value=device_class"),
                ("X-Test-Body", "mobile-hit"),
                ("User-Agent", mobile_ua),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "mobile-version");

    // Desktop request still hits the default variant.
    let resp = ctx
        .get_with_headers(
            "/vary-value-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "value=device_class"),
                ("X-Test-Body", "desktop-hit"),
                ("User-Agent", desktop_ua),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "desktop");
}

#[tokio::test]
async fn test_lscache_multiple_vary_cookies() {
    let ctx = LSCacheTestContext::new("vary-multi-cookie", BASE_CONFIG_OVERRIDE_LS).await;

    let resp = ctx
        .get_with_headers(
            "/multi-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=lang,cookie=theme"),
                ("X-Test-Body", "default"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "default");

    let resp = ctx
        .get_with_headers(
            "/multi-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=lang,cookie=theme"),
                ("X-Test-Body", "en-dark"),
                ("Cookie", "lang=en;theme=dark"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "en-dark");

    let resp = ctx
        .get_with_headers(
            "/multi-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=lang,cookie=theme"),
                ("X-Test-Body", "en-dark-hit"),
                ("Cookie", "lang=en;theme=dark"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "en-dark");

    let resp = ctx
        .get_with_headers(
            "/multi-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=lang,cookie=theme"),
                ("X-Test-Body", "fr-light"),
                ("Cookie", "lang=fr;theme=light"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "fr-light");
}

const VARY_COMBINED_CONFIG: &str = r#"
*:80 {
  set_var request.header.x_segment r"^us$" segment {
    value us
  }
  set_var request.header.x_segment r"^eu$" segment {
    value eu
  }
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
  }
}
"#;

#[tokio::test]
async fn test_lscache_combined_vary_cookie_and_value() {
    // `cookie=` varies on a request cookie while `value=<name>` varies on the
    // request variable `<name>`; the two dimensions combine in the cache key.
    let ctx = LSCacheTestContext::new("vary-combined", VARY_COMBINED_CONFIG).await;

    let resp = ctx
        .get_with_headers(
            "/combined-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=region,value=segment"),
                ("X-Test-Body", "region-us"),
                ("Cookie", "region=west"),
                ("X-Segment", "us"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "region-us");

    let resp = ctx
        .get_with_headers(
            "/combined-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=region,value=segment"),
                ("X-Test-Body", "region-eu"),
                ("Cookie", "region=east"),
                ("X-Segment", "eu"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "region-eu");

    // Same cookie and segment hits instead of passing through upstream.
    let resp = ctx
        .get_with_headers(
            "/combined-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=region,value=segment"),
                ("X-Test-Body", "region-us-hit"),
                ("Cookie", "region=west"),
                ("X-Segment", "us"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "region-us");

    // Same cookie but a different segment misses (other variant).
    let resp = ctx
        .get_with_headers(
            "/combined-vary",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Vary", "cookie=region,value=segment"),
                ("X-Test-Body", "region-west-eu"),
                ("Cookie", "region=west"),
                ("X-Segment", "eu"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "region-west-eu");
}

const BASE_CONFIG_PURGE_METHOD: &str = r#"
*:80 {
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
    purge_method true
    purge_allowed_ips "0.0.0.0/0"
  }
}
"#;

const BASE_CONFIG_PURGE_METHOD_NO_ALLOW: &str = r#"
*:80 {
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
    purge_method true
  }
}
"#;

#[tokio::test]
async fn test_lscache_purge_method() {
    let ctx = LSCacheTestContext::new("purge-method", BASE_CONFIG_PURGE_METHOD).await;

    let resp = ctx
        .get_with_headers(
            "/purge-method-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "before-purge"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "before-purge");

    let resp = ctx
        .get_with_headers(
            "/purge-method-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "should-not-appear"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "before-purge");

    let resp = ctx.purge("/purge-method-test").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/purge-method-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "after-purge"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "after-purge");
}

#[tokio::test]
async fn test_lscache_purge_method_security() {
    let ctx = LSCacheTestContext::new("purge-method-sec", BASE_CONFIG_PURGE_METHOD_NO_ALLOW).await;

    // PURGE without allowed IPs or auth should be rejected
    let resp = ctx.purge("/any-path").await;
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
}

const PURGE_PROPAGATION_CONFIG: &str = r#"
*:80 {
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
    litespeed_override_cache_control true
    purge_method true
    purge_allowed_ips "0.0.0.0/0"
    purge_propagation {
      control_plane_url "http://control-plane:9090/cache/purge"
      shared_secret "test-secret"
      node_id "edge-1"
    }
  }
}
"#;

#[tokio::test]
async fn test_lscache_purge_propagation_loop_prevention() {
    let test_name = "purge-propagation-loop";
    let control_plane = ControlPlane::start(test_name).await;
    let ctx = LSCacheTestContext::new(test_name, PURGE_PROPAGATION_CONFIG).await;

    let resp = ctx
        .get_with_headers(
            "/propagation-loop-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "original-content"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "original-content");

    let resp = ctx
        .get_with_headers(
            "/propagation-loop-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "should-not-appear"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "hit");
    assert_eq!(resp.text().await.unwrap(), "original-content");

    // Send PURGE with X-Purge-Source: propagation header.
    // This simulates a broadcast from the control-plane. The edge should purge
    // locally but NOT re-propagate (which would cause a loop).
    let method = Method::from_bytes(b"PURGE").unwrap();

    // A propagation claim without the shared secret is rejected.
    let resp = ctx
        .client
        .request(
            method.clone(),
            format!("{}/propagation-loop-test", ctx.base_url),
        )
        .header("X-Purge-Source", "propagation")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);

    // With the matching shared secret it purges.
    let resp = ctx
        .client
        .request(method, format!("{}/propagation-loop-test", ctx.base_url))
        .header("X-Purge-Source", "propagation")
        .header("X-Purge-Secret", "test-secret")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx
        .get_with_headers(
            "/propagation-loop-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "after-propagated-purge"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(ls_cache(&resp), "miss");
    assert_eq!(resp.text().await.unwrap(), "after-propagated-purge");

    // Control: a local purge of another path is sent on. It is the only webhook, so the
    // propagated purge before it sent none.
    let resp = ctx
        .get_with_headers(
            "/local-purge-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "local"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let resp = ctx.purge("/local-purge-test").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(
        control_plane.wait_for_webhooks().await,
        [serde_json::json!({ "path": "/local-purge-test", "origin": "edge-1" })]
    );
}

#[tokio::test]
async fn test_lscache_purge_propagation_outbound_webhook() {
    let test_name = "propagation-webhook";
    let control_plane = ControlPlane::start(test_name).await;
    let ctx = LSCacheTestContext::new(test_name, PURGE_PROPAGATION_CONFIG).await;

    let resp = ctx
        .get_with_headers(
            "/webhook-test",
            &[
                ("X-Test-Cache-Control", "public,max-age=60"),
                ("X-Test-Body", "cached"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let resp = ctx.purge("/webhook-test").await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);

    let webhooks = control_plane.wait_for_webhooks().await;
    let webhook = &webhooks[0];
    assert_eq!(webhook["path"], "/webhook-test");
    assert_eq!(webhook["origin"], "edge-1");
}

const STANDARD_RULES_CONFIG: &str = r#"
*:80 {
  proxy "http://backend:3000"
  cache {
    emit_litespeed_headers true
  }
}
"#;

#[tokio::test]
async fn test_cache_control_with_an_unclosed_quote_is_not_stored() {
    // The unclosed quoted string hides `private`, so the response must not
    // be stored in the shared cache: the second request reaches the backend.
    let ctx = LSCacheTestContext::new("unclosed-quote", STANDARD_RULES_CONFIG).await;
    let cache_control = r#"max-age=600, ext="x, private"#;

    let resp = ctx
        .get_with_headers(
            "/unclosed-quote",
            &[
                ("X-Test-Upstream-Cache-Control", cache_control),
                ("X-Test-Body", "for-the-first-user"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "for-the-first-user");

    let resp = ctx
        .get_with_headers(
            "/unclosed-quote",
            &[
                ("X-Test-Upstream-Cache-Control", cache_control),
                ("X-Test-Body", "for-the-second-user"),
            ],
        )
        .await;
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    assert_eq!(resp.text().await.unwrap(), "for-the-second-user");
}

#[tokio::test]
async fn test_cache_control_with_a_closed_quote_is_stored() {
    // Control: the same field with the quote closed is public and cached.
    let ctx = LSCacheTestContext::new("closed-quote", STANDARD_RULES_CONFIG).await;
    let cache_control = r#"max-age=600, ext="x", public"#;

    for body in ["first", "second"] {
        let resp = ctx
            .get_with_headers(
                "/closed-quote",
                &[
                    ("X-Test-Upstream-Cache-Control", cache_control),
                    ("X-Test-Body", body),
                ],
            )
            .await;
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "first");
    }
}

#[tokio::test]
async fn test_cache_authorized_request_skips_an_entry_without_permission() {
    // RFC 9111 section 3.5: a request without `Authorization` stores a
    // `max-age` response, but a request with `Authorization` must not get
    // it from the cache: it goes to the backend.
    let ctx = LSCacheTestContext::new("authorized-lookup", STANDARD_RULES_CONFIG).await;

    let resp = ctx
        .get_with_headers(
            "/authorized-lookup",
            &[
                ("X-Test-Upstream-Cache-Control", "max-age=600"),
                ("X-Test-Body", "anonymous"),
            ],
        )
        .await;
    assert_eq!(resp.text().await.unwrap(), "anonymous");

    let resp = ctx
        .get_with_headers(
            "/authorized-lookup",
            &[
                ("X-Test-Upstream-Cache-Control", "max-age=600"),
                ("X-Test-Body", "from-backend"),
                ("Authorization", "Bearer t"),
            ],
        )
        .await;
    assert_eq!(resp.text().await.unwrap(), "from-backend");

    // The anonymous entry is still there for requests without credentials.
    let resp = ctx
        .get_with_headers(
            "/authorized-lookup",
            &[
                ("X-Test-Upstream-Cache-Control", "max-age=600"),
                ("X-Test-Body", "should-not-appear"),
            ],
        )
        .await;
    assert_eq!(resp.text().await.unwrap(), "anonymous");
}

#[tokio::test]
async fn test_cache_authorized_request_uses_a_public_entry() {
    let ctx = LSCacheTestContext::new("authorized-public", STANDARD_RULES_CONFIG).await;

    let resp = ctx
        .get_with_headers(
            "/authorized-public",
            &[
                ("X-Test-Upstream-Cache-Control", "public, max-age=600"),
                ("X-Test-Body", "shared"),
            ],
        )
        .await;
    assert_eq!(resp.text().await.unwrap(), "shared");

    let resp = ctx
        .get_with_headers(
            "/authorized-public",
            &[
                ("X-Test-Upstream-Cache-Control", "public, max-age=600"),
                ("X-Test-Body", "should-not-appear"),
                ("Authorization", "Bearer t"),
            ],
        )
        .await;
    assert_eq!(resp.text().await.unwrap(), "shared");
}
