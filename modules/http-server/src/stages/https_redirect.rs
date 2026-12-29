//! HTTPS redirect stage
//!
//! Redirects plain HTTP requests to their HTTPS equivalent when the server
//! has TLS enabled (indicated by `ctx.https_port` being set) and the
//! request arrived over an unencrypted connection.

use std::net::IpAddr;

use async_trait::async_trait;
use bytes::Bytes;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::StageConstraint;
use ferric_http::client_ip::TrustedProxies;
use ferric_http::field_list::elements_of_lines;
use ferric_http::span::HttpContextSpanExt;
use ferric_http::{HttpContext, HttpRequest, HttpResponse};
use ferric_observability::{
    Event, Measurement, MetricAttributeValue, MetricEvent, TraceAttributeValue, UnsignedOrFloat,
};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderValue, Response};
use http_body_util::{BodyExt, Empty};

#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub struct HttpsRedirectStage;

impl Default for HttpsRedirectStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

/// Whether a trusted proxy says that the client used HTTPS. The header can
/// have a value for each proxy, and then all of them have to be `https`.
fn client_used_https(ctx: &HttpContext) -> bool {
    let Some(req) = ctx.req.as_ref() else {
        return false;
    };
    let protocols = elements_of_lines(req.headers().get_all("x-forwarded-proto"));
    !protocols.is_empty()
        && protocols
            .iter()
            .all(|protocol| protocol.eq_ignore_ascii_case(b"https"))
        && TrustedProxies::resolve_from_context(ctx).contains_peer(ctx)
}

/// `name` as the host of a URL: without a port, and an IPv6 address in brackets.
/// `None` for a name that a URL cannot have.
fn url_host(name: &str) -> Option<String> {
    if let Ok(ip) = name.parse::<IpAddr>() {
        return Some(match ip.to_canonical() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => format!("[{ip}]"),
        });
    }
    let authority = name.parse::<Authority>().ok()?;
    let host = authority.host();
    (!host.is_empty()).then(|| host.to_owned())
}

/// The host that the client asked for, or the address it connected to.
fn requested_host(ctx: &HttpContext, req: &HttpRequest) -> Option<String> {
    req.headers()
        .get(http::header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(url_host)
        .or_else(|| ctx.hostname.as_deref().and_then(url_host))
        .or_else(|| url_host(&ctx.local_address?.ip().to_string()))
}

/// The HTTPS URL of the request, or `None` when neither the request nor the
/// connection names a host.
fn build_https_url(ctx: &HttpContext, https_port: u16) -> Option<String> {
    let req = ctx.req.as_ref()?;
    let host = requested_host(ctx, req)?;
    let path_and_query = ctx
        .original_uri
        .as_ref()
        .unwrap_or_else(|| req.uri())
        .path_and_query()
        .map_or("/", PathAndQuery::as_str);
    // `OPTIONS *` asks about the server, whose URL has no path (RFC 9110,
    // section 7.1).
    let path_and_query = if path_and_query == "*" {
        ""
    } else {
        path_and_query
    };
    let port = if https_port == 443 {
        String::new()
    } else {
        format!(":{https_port}")
    };
    Some(format!("https://{host}{port}{path_and_query}"))
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpsRedirectStage {
    #[inline]
    fn name(&self) -> &'static str {
        "https_redirect"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("headers".to_string()),
            StageConstraint::After("client_ip_from_header".to_string()),
        ]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        // Skip if:
        // - no https_port configured (TLS not enabled for this listener)
        // - already encrypted (came in over HTTPS)
        // - a trusted proxy already handled TLS (X-Forwarded-Proto: https)
        // - listener port equals https_port (no separate HTTPS listener)
        let Some(https_port) = ctx.https_port else {
            return Ok(StageOutcome::Continue);
        };
        if ctx.encrypted || ctx.local_address.is_some_and(|a| a.port() == https_port) {
            return Ok(StageOutcome::Continue);
        }

        if client_used_https(ctx) {
            return Ok(StageOutcome::Continue);
        }

        let redirect_enabled = ctx
            .configuration
            .get_value("https_redirect", false)
            .and_then(ferric_core::config::ServerConfigurationValue::as_boolean)
            .unwrap_or(true);

        if !redirect_enabled {
            return Ok(StageOutcome::Continue);
        }

        let Some(https_url) = build_https_url(ctx, https_port) else {
            // Serving the request over HTTP would get around the redirect.
            ctx.res = Some(HttpResponse::BuiltinError(400, None));
            return Ok(StageOutcome::Stop);
        };

        let location = HeaderValue::from_str(&https_url)
            .map_err(|e| PipelineError::custom(format!("Invalid redirect URL: {e}")))?;

        let response = Response::builder()
            .status(308) // Permanent Redirect preserves method and body
            .header(http::header::LOCATION, location)
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .map_err(|e| {
                PipelineError::custom(format!("Failed to build 308 redirect response: {e}"))
            })?;
        ctx.res = Some(HttpResponse::Custom(response));
        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferric.http.server.redirects",
            attributes: vec![
                ("http.response.status_code", MetricAttributeValue::I64(308)),
                (
                    "ferric.http.redirect.reason",
                    MetricAttributeValue::StaticStr("https_redirect"),
                ),
            ],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{redirect}"),
            description: Some("Number of HTTP redirects emitted by the server."),
            trace_context: ferric_http::trace_context::current_event_trace_context(ctx),
        }));

        ctx.get_span_attributes().insert(
            "ferric.redirect.target",
            TraceAttributeValue::String(https_url),
        );

        Ok(StageOutcome::Stop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferric_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::Empty;
    use rustc_hash::FxHashMap as StdHashMap;
    use std::sync::Arc;

    fn make_test_context(
        host_header: Option<&str>,
        encrypted: bool,
        https_port: Option<u16>,
        hostname: Option<String>,
    ) -> HttpContext {
        let mut builder = Request::builder().uri("/path?query=1");
        if let Some(h) = host_header {
            builder = builder.header(http::header::HOST, h);
        }
        let req: HttpRequest = builder
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = LayeredConfiguration::default();
        ctx.hostname = hostname;
        ctx.encrypted = encrypted;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("127.0.0.1:12345".parse().unwrap());
        ctx.https_port = https_port;
        ctx
    }

    #[tokio::test]
    async fn redirects_http_to_https() {
        let mut ctx = make_test_context(
            Some("example.com"),
            false,
            Some(443),
            Some("example.com".to_string()),
        );
        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Stop, "should stop the pipeline");
        if let Some(HttpResponse::Custom(resp)) = ctx.res {
            assert_eq!(resp.status(), 308);
            assert_eq!(
                resp.headers()[http::header::LOCATION],
                "https://example.com/path?query=1"
            );
        } else {
            panic!("Expected redirect response");
        }
    }

    #[tokio::test]
    async fn skips_when_already_encrypted() {
        let mut ctx = make_test_context(Some("example.com"), true, Some(443), None);
        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue, "should continue pipeline");
        assert!(ctx.res.is_none());
    }

    #[tokio::test]
    async fn skips_when_no_https_port() {
        let mut ctx = make_test_context(Some("example.com"), false, None, None);
        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue, "should continue pipeline");
        assert!(ctx.res.is_none());
    }

    // Requirement: a client cannot get a page over plain HTTP by sending the
    // header itself. The peer decides, not the client IP that the proxy reports.
    #[tokio::test]
    async fn only_a_trusted_proxy_can_say_that_the_client_used_https() {
        const PROXY: Option<&str> = Some("10.0.0.1:12345");
        const TRUST: &str = "client_ip_from_header x-forwarded-for {\n trusted_proxy 10.0.0.0/8\n}";
        const REDIRECT: StageOutcome = StageOutcome::Stop;
        const SERVE: StageOutcome = StageOutcome::Continue;

        for (config, peer, protocols, expected) in [
            ("", PROXY, &["https"][..], REDIRECT),
            (TRUST, PROXY, &["https"], SERVE),
            (TRUST, Some("[::ffff:10.0.0.1]:12345"), &["https"], SERVE),
            (TRUST, Some("192.0.2.1:12345"), &["https"], REDIRECT),
            // The peer of a Unix socket has no address.
            (TRUST, None, &["https"], REDIRECT),
            (
                "client_ip_from_header x-forwarded-for",
                PROXY,
                &["https"],
                REDIRECT,
            ),
            (TRUST, PROXY, &["HTTPS, https"], SERVE),
            (TRUST, PROXY, &["https", "http"], REDIRECT),
            (TRUST, PROXY, &["https, http"], REDIRECT),
            (TRUST, PROXY, &["http"], REDIRECT),
            (TRUST, PROXY, &[""], REDIRECT),
        ] {
            // Before and after the client IP stage.
            for remote in [peer, Some("192.0.2.7:12345"), PROXY] {
                let mut ctx = make_test_context(Some("example.com"), false, Some(443), None);
                ctx.configuration.add_layer(Arc::new(
                    (*crate::config::testing::parse(&format!("{{\n{config}\n}}")).global_config)
                        .clone(),
                ));
                ctx.peer_address = peer.map(|peer| peer.parse().unwrap());
                ctx.remote_address = remote.map(|remote| remote.parse().unwrap());
                let headers = ctx.req.as_mut().unwrap().headers_mut();
                for &protocol in protocols {
                    headers.append("x-forwarded-proto", HeaderValue::from_static(protocol));
                }
                assert_eq!(
                    HttpsRedirectStage.run(&mut ctx).await.unwrap(),
                    expected,
                    "{config:?} {peer:?} {remote:?} {protocols:?}"
                );
            }
        }
    }

    #[tokio::test]
    async fn uses_non_standard_port() {
        let mut ctx = make_test_context(
            Some("example.com"),
            false,
            Some(8443),
            Some("example.com".to_string()),
        );
        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Stop);
        if let Some(HttpResponse::Custom(resp)) = ctx.res {
            assert_eq!(
                resp.headers()[http::header::LOCATION],
                "https://example.com:8443/path?query=1"
            );
        } else {
            panic!("Expected redirect response");
        }
    }

    #[tokio::test]
    async fn disabled_by_config() {
        let mut ctx = make_test_context(Some("example.com"), false, Some(443), None);
        // Simulate https_redirect false in configuration
        let mut directives = StdHashMap::default();
        directives.insert(
            "https_redirect".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::Boolean(false, None)],
                children: None,
                span: None,
            }],
        );
        ctx.configuration
            .add_layer(Arc::new(ServerConfigurationBlock {
                directives: Arc::new(directives),
                matchers: StdHashMap::default(),
                span: None,
            }));

        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "should continue when redirect is disabled"
        );
        assert!(ctx.res.is_none());
    }

    // Requirement: `Location` is a URL that leads to the same host and path over
    // HTTPS. An IPv6 address in it has brackets (RFC 3986, section 3.2.2).
    #[tokio::test]
    async fn the_location_is_a_valid_url() {
        const LOCAL: &str = "[2001:db8::5]:80";
        for (host, hostname, local, https_port, expected) in [
            (
                Some("a.example"),
                None,
                LOCAL,
                443,
                "https://a.example/path?query=1",
            ),
            (
                Some("a.example:80"),
                None,
                LOCAL,
                443,
                "https://a.example/path?query=1",
            ),
            (
                Some("localhost"),
                None,
                LOCAL,
                443,
                "https://localhost/path?query=1",
            ),
            (
                Some("127.0.0.1"),
                None,
                LOCAL,
                443,
                "https://127.0.0.1/path?query=1",
            ),
            (
                Some("[::1]:80"),
                None,
                LOCAL,
                443,
                "https://[::1]/path?query=1",
            ),
            (
                Some("[::1]"),
                None,
                LOCAL,
                8443,
                "https://[::1]:8443/path?query=1",
            ),
            (
                None,
                Some("2001:db8::7"),
                LOCAL,
                443,
                "https://[2001:db8::7]/path?query=1",
            ),
            (None, None, LOCAL, 443, "https://[2001:db8::5]/path?query=1"),
            (
                Some(""),
                None,
                LOCAL,
                8443,
                "https://[2001:db8::5]:8443/path?query=1",
            ),
            (
                None,
                None,
                "[::ffff:192.0.2.1]:80",
                443,
                "https://192.0.2.1/path?query=1",
            ),
        ] {
            let mut ctx =
                make_test_context(host, false, Some(https_port), hostname.map(String::from));
            ctx.local_address = Some(local.parse().unwrap());
            let outcome = HttpsRedirectStage.run(&mut ctx).await.unwrap();
            assert_eq!(outcome, StageOutcome::Stop, "{expected}");
            let Some(HttpResponse::Custom(response)) = ctx.res else {
                panic!("{expected}: no redirect");
            };
            assert_eq!(response.headers()[http::header::LOCATION], expected);
        }
    }

    #[tokio::test]
    async fn options_star_is_redirected_to_the_server() {
        let mut ctx = make_test_context(Some("a.example"), false, Some(443), None);
        ctx.original_uri = Some("*".parse().unwrap());
        assert_eq!(
            build_https_url(&ctx, 443).as_deref(),
            Some("https://a.example")
        );
    }

    // Requirement: a request without any host is refused, because there is no
    // URL to redirect to and its content is only for HTTPS.
    #[tokio::test]
    async fn a_request_without_any_host_is_refused() {
        let mut ctx = make_test_context(None, false, Some(443), None);
        ctx.local_address = None;
        let outcome = HttpsRedirectStage.run(&mut ctx).await.unwrap();
        assert_eq!(outcome, StageOutcome::Stop);
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(400, None))
        ));
    }

    #[tokio::test]
    async fn skips_when_listener_port_equals_https_port() {
        // Simulates explicit port config where no separate HTTPS listener exists
        let mut ctx = make_test_context(Some("example.com"), false, Some(8080), None);
        // local_address port is 8080 (same as https_port)
        ctx.local_address = Some("0.0.0.0:8080".parse().unwrap());
        let stage = HttpsRedirectStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "should continue when listener port equals https_port"
        );
        assert!(ctx.res.is_none());
    }
}
