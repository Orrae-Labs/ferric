use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use e2e::common;

struct CorsTestContext {
    _container: ContainerAsync<GenericImage>,
    _webroot_dir: tempfile::TempDir,
    _config_file: tempfile::NamedTempFile,
    base_url: String,
    client: reqwest::Client,
}

impl CorsTestContext {
    async fn new(config_body: &[u8]) -> Self {
        common::ensure_crypto_provider();

        let webroot_dir = common::create_temp_dir();

        std::fs::write(webroot_dir.path().join("index.html"), b"cors test").unwrap();

        let mut config_file = common::create_temp_file();

        config_file.as_file_mut().write_all(config_body).unwrap();
        config_file.flush().unwrap();

        let ferric_image = common::build_ferric_image().await.unwrap();
        let container = ferric_image
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_mount(Mount::bind_mount(
                webroot_dir.path().to_string_lossy(),
                "/var/www/ferric",
            ))
            .with_mount(Mount::bind_mount(
                config_file.path().to_string_lossy(),
                "/etc/ferric.conf",
            ))
            .start()
            .await
            .unwrap();

        let port = container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        let client = reqwest::Client::builder().build().unwrap();
        let base_url = format!("http://localhost:{port}");

        Self {
            _container: container,
            _webroot_dir: webroot_dir,
            _config_file: config_file,
            base_url,
            client,
        }
    }
}

#[tokio::test]
async fn test_cors_preflight_wildcard_origin() {
    let config = br#"
*:80 {
    cors {
        origins "*"
        methods GET POST
        headers "Content-Type"
        max_age 3600
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .request(
            reqwest::Method::OPTIONS,
            format!("{}/index.html", ctx.base_url),
        )
        .header("Origin", "https://example.com")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .expect("preflight failed");

    assert_eq!(
        resp.status(),
        204,
        "CORS preflight should return 204 No Content"
    );

    let headers = resp.headers();
    assert_eq!(
        headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("*"),
        "Access-Control-Allow-Origin should be *"
    );
    assert_eq!(
        headers
            .get("access-control-allow-methods")
            .and_then(|v| v.to_str().ok()),
        Some("GET, POST"),
        "Access-Control-Allow-Methods should list the configured methods"
    );
    assert_eq!(
        headers
            .get("access-control-allow-headers")
            .and_then(|v| v.to_str().ok()),
        Some("Content-Type"),
        "Access-Control-Allow-Headers should list the configured headers"
    );
    assert_eq!(
        headers
            .get("access-control-max-age")
            .and_then(|v| v.to_str().ok()),
        Some("3600"),
        "Access-Control-Max-Age should be 3600"
    );
}

#[tokio::test]
async fn test_cors_simple_request() {
    let config = br#"
*:80 {
    cors {
        origins "https://example.com" "https://app.example.com"
        methods GET POST
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .get(format!("{}/index.html", ctx.base_url))
        .header("Origin", "https://example.com")
        .send()
        .await
        .expect("GET failed");

    assert_eq!(resp.status(), 200, "Expected 200 OK");
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://example.com"),
        "Access-Control-Allow-Origin should echo the matching origin"
    );
}

#[tokio::test]
async fn test_cors_disallowed_origin() {
    let config = br#"
*:80 {
    cors {
        origins "https://allowed.example.com"
        methods GET
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .get(format!("{}/index.html", ctx.base_url))
        .header("Origin", "https://evil.example.com")
        .send()
        .await
        .expect("GET failed");

    assert_eq!(resp.status(), 200, "Expected 200 OK");
    assert!(
        !resp.headers().contains_key("access-control-allow-origin"),
        "Non-allowed origin should NOT get CORS headers"
    );
}

#[tokio::test]
async fn test_cors_with_credentials() {
    let config = br#"
*:80 {
    cors {
        origins "https://example.com"
        methods GET
        credentials true
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .get(format!("{}/index.html", ctx.base_url))
        .header("Origin", "https://example.com")
        .send()
        .await
        .expect("GET failed");

    assert_eq!(resp.status(), 200, "Expected 200 OK");
    assert_eq!(
        resp.headers()
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok()),
        Some("true"),
        "Access-Control-Allow-Credentials should be true"
    );
    assert_eq!(
        resp.headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://example.com"),
        "Access-Control-Allow-Origin should be the specific origin (not *) when credentials are enabled"
    );
}

#[tokio::test]
async fn test_cors_expose_headers() {
    let config = br#"
*:80 {
    cors {
        origins "*"
        methods GET
        expose_headers "X-Total-Count" "X-Page"
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .get(format!("{}/index.html", ctx.base_url))
        .header("Origin", "https://example.com")
        .send()
        .await
        .expect("GET failed");

    assert_eq!(resp.status(), 200, "Expected 200 OK");
    let expose = resp
        .headers()
        .get("access-control-expose-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        expose.contains("X-Total-Count"),
        "Access-Control-Expose-Headers should contain X-Total-Count, got: {expose}"
    );
    assert!(
        expose.contains("X-Page"),
        "Access-Control-Expose-Headers should contain X-Page, got: {expose}"
    );
}

#[tokio::test]
async fn test_cors_vary_origin_header() {
    let config = br#"
*:80 {
    cors {
        origins "https://example.com"
        methods GET
    }
    root "/var/www/ferric"
}
"#;

    let ctx = CorsTestContext::new(config).await;

    let resp = ctx
        .client
        .get(format!("{}/index.html", ctx.base_url))
        .header("Origin", "https://example.com")
        .send()
        .await
        .expect("GET failed");

    assert_eq!(resp.status(), 200, "Expected 200 OK");
    // The header may come more than once, which means the same as one list (RFC 9110, 5.3).
    let vary: Vec<_> = resp
        .headers()
        .get_all("vary")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    let vary = vary.join(", ");
    assert!(
        vary.to_lowercase().contains("origin"),
        "Vary header should contain Origin, got: {vary}"
    );
}

// A stricter `cors` and `header` in a location win over the ones of the host.
#[tokio::test]
async fn test_location_overrides_host_cors_and_header() {
    let config = br#"
*:80 {
    cors {
        origins "*"
    }
    header X-Frame-Options "SAMEORIGIN"
    root "/var/www/ferric"

    location /private {
        cors {
            origins "https://app.example"
        }
        header X-Frame-Options "DENY"
    }
}
"#;

    let ctx = CorsTestContext::new(config).await;

    for (path, allowed_origin, frame_options) in [
        ("/index.html", Some("*"), "SAMEORIGIN"),
        ("/private/", None, "DENY"),
    ] {
        let resp = ctx
            .client
            .get(format!("{}{path}", ctx.base_url))
            .header("Origin", "https://other.example")
            .send()
            .await
            .expect("GET failed");

        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok());
        assert_eq!(header("access-control-allow-origin"), allowed_origin);
        assert_eq!(header("x-frame-options"), Some(frame_options));
    }
}
