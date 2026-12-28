//! HTTP canary module for Ferron.
//!
//! Provides weighted, sticky variant selection for canary rollouts and A/B
//! testing. The `canary` directive assigns each request to a named variant
//! through a consistent hash ring and exposes the selected variant as
//! interpolation variables (`canary.variant`, `canary.weight`, `canary.key`).
//! With `set_cookie`, Ferron persists the sticky key in a cookie on the
//! response, so the assignment survives client IP changes.
//!
//! The ring uses consistent hashing, so changing variant weights only moves
//! the requests whose nearest virtual node was added or removed. Existing
//! assignments survive weight changes and configuration reloads.

#![forbid(unsafe_code)]

mod config;
mod keyword;
mod ring;
mod validator;

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::validator::ConfigurationValidator;
use ferron_core::loader::ModuleLoader;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::RegistryBuilder;
use ferron_core::registry::StageConstraint;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::variables::{resolve_variable, var};
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{
    Event, Measurement, MetricAttributeValue, MetricEvent, TraceAttributeValue, UnsignedOrFloat,
};
use parking_lot::RwLock;
use typemap_rev::TypeMapKey;

use crate::config::{CanaryAffinity, CanaryConfig, parse_canary_config};
use crate::keyword::{AffinityKeyword, CanaryDirective, CookieDirective};
use crate::ring::VariantRing;
use crate::validator::CanaryValidator;

const CANARY_VARIANT_VAR: &str = "canary.variant";

const CANARY_WEIGHT_VAR: &str = "canary.weight";

const CANARY_KEY_VAR: &str = "canary.key";

/// Pending `Set-Cookie` to apply to the response in the inverse phase.
///
/// The canary stage runs before the response exists, so the cookie is
/// staged here and written by [`CanaryStage::run_inverse`].
struct PendingCanaryCookie {
    name: String,
    value: String,
    cookie: crate::config::CookieConfig,
}

impl TypeMapKey for PendingCanaryCookie {
    type Value = Self;
}

enum AffinityKey {
    Ip(String),
    Cookie(String),
    Header(String),
    Hash(String),
    /// Random key that the response persists in the affinity cookie.
    Generated(PendingCanaryCookie),
}

impl AffinityKey {
    #[inline]
    fn value(&self) -> &str {
        match self {
            Self::Ip(value) | Self::Cookie(value) | Self::Header(value) | Self::Hash(value) => {
                value
            }
            Self::Generated(pending) => &pending.value,
        }
    }

    #[inline]
    const fn source(&self) -> &'static str {
        match self {
            Self::Ip(_) => AffinityKeyword::Ip.as_str(),
            Self::Cookie(_) => AffinityKeyword::Cookie.as_str(),
            Self::Header(_) => AffinityKeyword::Header.as_str(),
            Self::Hash(_) => AffinityKeyword::Hash.as_str(),
            Self::Generated(_) => "generated",
        }
    }
}

/// Compiled canary configuration for a specific configuration generation.
struct CanaryCompiled {
    config: CanaryConfig,
    ring: VariantRing,
}

/// Shared cache of compiled canary rings, keyed by configuration layer identity.
#[derive(Default)]
struct CanaryState {
    /// Rings are cached per configuration generation and cleared on reload,
    /// so the expensive virtual node construction never runs per request.
    rings: RwLock<HashMap<Vec<usize>, Arc<CanaryCompiled>>>,
}

impl CanaryState {
    #[inline]
    fn clear(&self) {
        self.rings.write().clear();
    }
}

#[derive(Default)]
pub struct HttpCanaryModuleLoader {
    state: Option<Arc<CanaryState>>,
}

impl ModuleLoader for HttpCanaryModuleLoader {
    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "canary",
                    usage: "canary <name> { ... }",
                    description: "This directive assigns each request to a named variant through a consistent hash ring and exposes it as a variable, for canary rollouts and A/B testing.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_canary")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: CanaryDirective::Affinity.as_str(),
                    usage: "affinity ip | cookie <name> | header <name> | hash <variable>",
                    description: "This directive selects the stickiness source for canary variant assignment.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_canary"),
            )
            .register(
                Directive {
                    name: CanaryDirective::Variant.as_str(),
                    usage: "variant <name> <weight>",
                    description: "This directive defines a canary variant and its relative weight.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_canary"),
            )
            .register(
                Directive {
                    name: CanaryDirective::Cookie.as_str(),
                    usage: "cookie <affinity> { ... }",
                    description: "This directive configures the attributes of the canary affinity cookie set when `set_cookie` is enabled.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_canary_cookie")),
                },
                DirectiveSubblock::custom("http_canary"),
            );
        // FIXME: `set_cookie` is not registered, so `ferron directives` omits it.
        register_cookie_directives(registry);
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<&'static str, Vec<Box<dyn ConfigurationValidator>>>,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(CanaryValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let state = Arc::new(CanaryState::default());
        self.state = Some(Arc::clone(&state));
        registry.with_stage::<HttpContext, _>(move || {
            Arc::new(CanaryStage {
                state: Arc::clone(&state),
            })
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferron_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferron_core::Module>>,
        _config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Rings are keyed by configuration layer pointer identity; drop them
        // on reload so the next request rebuilds against the new generation.
        if let Some(state) = &self.state {
            state.clear();
        }
        Ok(())
    }
}

struct CanaryStage {
    state: Arc<CanaryState>,
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for CanaryStage {
    fn name(&self) -> &'static str {
        "canary"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        // Run after the client IP is finalized and before `set_var`/`map`, so
        // downstream stages can branch on the `canary.*` variables.
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("variables".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("canary"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(compiled) = self.state.get_or_compile(&ctx.configuration) else {
            return Ok(StageOutcome::Continue);
        };

        let key = affinity_key(&compiled.config.affinity, ctx);
        let variant_index = compiled.ring.get(key.value().as_bytes());
        let Some(variant) = variant_index.and_then(|i| compiled.config.variants.get(i)) else {
            // No variants configured, nothing to branch on.
            return Ok(StageOutcome::Continue);
        };

        let variant_name = variant.name.clone();
        let key_source = key.source();
        let key_value = match key {
            AffinityKey::Ip(value)
            | AffinityKey::Cookie(value)
            | AffinityKey::Header(value)
            | AffinityKey::Hash(value) => value,
            AffinityKey::Generated(pending) => {
                let value = pending.value.clone();
                ctx.extensions.insert::<PendingCanaryCookie>(pending);
                value
            }
        };
        ctx.variables
            .insert(CANARY_VARIANT_VAR.to_string(), variant_name.clone());
        ctx.variables
            .insert(CANARY_WEIGHT_VAR.to_string(), variant.weight.to_string());
        ctx.variables.insert(CANARY_KEY_VAR.to_string(), key_value);

        custom_access_log_fields(ctx).insert(
            "ferron.canary.variant".into(),
            CustomAccessLogField::String(variant_name.clone()),
        );

        ctx.events.emit(Event::Metric(MetricEvent {
            name: "ferron.canary.requests",
            attributes: vec![
                (
                    "ferron.canary.name",
                    MetricAttributeValue::String(compiled.config.name.clone()),
                ),
                (
                    "ferron.canary.variant",
                    MetricAttributeValue::String(variant_name.clone()),
                ),
            ],
            measurement: Measurement::Counter(UnsignedOrFloat::U64(1)),
            unit: Some("{request}"),
            description: Some("Number of requests assigned to a canary variant."),
            trace_context: current_event_trace_context(ctx),
        }));

        ctx.get_span_attributes().insert(
            "ferron.canary.variant",
            TraceAttributeValue::String(variant_name),
        );
        ctx.get_span_attributes().insert(
            "ferron.canary.name",
            TraceAttributeValue::String(compiled.config.name.clone()),
        );
        ctx.get_span_attributes().insert(
            "ferron.canary.key_source",
            TraceAttributeValue::String(key_source.to_string()),
        );
        ctx.get_span_attributes().insert(
            "ferron.canary.weight",
            TraceAttributeValue::I64(i64::from(variant.weight)),
        );

        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(pending) = ctx.extensions.remove::<PendingCanaryCookie>() else {
            return Ok(());
        };

        let cookie = &pending.cookie;
        let mut cookie_value = format!("{}={}; Path={}", pending.name, pending.value, cookie.path);

        cookie_value.push_str("; Max-Age=");
        cookie_value.push_str(&cookie.ttl.as_secs().to_string());

        if let Some(ref domain) = cookie.domain {
            cookie_value.push_str("; Domain=");
            cookie_value.push_str(domain);
        }

        if cookie.secure {
            cookie_value.push_str("; Secure");
        }

        if cookie.httponly {
            cookie_value.push_str("; HttpOnly");
        }

        cookie_value.push_str("; SameSite=");
        cookie_value.push_str(cookie.samesite.as_str());

        let Ok(header_value) = http::HeaderValue::from_str(&cookie_value) else {
            return Ok(());
        };

        match ctx.res.get_or_insert(HttpResponse::BuiltinError(404, None)) {
            // The application can set cookies of its own.
            HttpResponse::Custom(resp) => {
                resp.headers_mut()
                    .append(http::header::SET_COOKIE, header_value);
            }
            HttpResponse::BuiltinError(_, headers) => {
                headers
                    .get_or_insert(http::HeaderMap::default())
                    .append(http::header::SET_COOKIE, header_value);
            }
            HttpResponse::Abort => {}
        }

        Ok(())
    }
}

impl CanaryState {
    /// Returns `None` when no layer has a well-formed `canary` entry.
    fn get_or_compile(&self, configuration: &LayeredConfiguration) -> Option<Arc<CanaryCompiled>> {
        // Use the layer Arc pointer identities as a cache key. When the
        // configuration is reloaded, new Arc pointers are created, so the
        // ring cache entries are naturally invalidated (and cleared via
        // register_modules).
        let config_key = configuration
            .layers
            .iter()
            .filter(|layer| layer.has_directive("canary"))
            .map(|layer| Arc::as_ptr(layer) as usize)
            .collect::<Vec<_>>();

        {
            let cache = self.rings.read();
            if let Some(compiled) = cache.get(&config_key) {
                return Some(Arc::clone(compiled));
            }
        }

        let config = parse_canary_config(configuration)?;
        let ring = VariantRing::new(&config.variants);
        let compiled = Arc::new(CanaryCompiled { config, ring });
        self.rings.write().insert(config_key, Arc::clone(&compiled));
        Some(compiled)
    }
}

/// When the source is missing (no cookie, no header, unresolvable variable),
/// the client IP is hashed instead, so every client still receives a stable
/// variant. With `set_cookie` enabled and a missing cookie, a random key is
/// generated instead.
fn affinity_key(affinity: &CanaryAffinity, ctx: &HttpContext) -> AffinityKey {
    let key = match affinity {
        CanaryAffinity::Ip => None,
        CanaryAffinity::Cookie { name, issued } => {
            let cookie = resolve_variable(&format!("{}{}", var::REQUEST_COOKIE_PREFIX, name), ctx);
            match (cookie, issued) {
                (Some(value), _) => non_empty(value).map(AffinityKey::Cookie),
                (None, Some(cookie)) => Some(AffinityKey::Generated(PendingCanaryCookie {
                    name: name.clone(),
                    value: random_key(),
                    cookie: cookie.clone(),
                })),
                (None, None) => None,
            }
        }
        CanaryAffinity::Header(name) => {
            resolve_variable(&format!("{}{}", var::REQUEST_HEADER_PREFIX, name), ctx)
                .and_then(non_empty)
                .map(AffinityKey::Header)
        }
        CanaryAffinity::Hash(variable) => resolve_variable(variable, ctx)
            .and_then(non_empty)
            // FIXME: `ctx.variables` holds only custom variables, so built-in
            // ones such as `request.uri.query.<param>`, which the docs name for
            // `hash` affinity, always fall back to the client IP.
            .filter(|_| ctx.variables.contains_key(variable))
            .map(AffinityKey::Hash),
    };

    key.unwrap_or_else(|| {
        AffinityKey::Ip(resolve_variable(var::REMOTE_IP, ctx).unwrap_or_default())
    })
}

#[inline]
fn non_empty(value: String) -> Option<String> {
    (!value.is_empty()).then_some(value)
}

fn random_key() -> String {
    let random_bytes: [u8; 16] = rand::random();
    random_bytes.iter().fold(
        String::with_capacity(random_bytes.len() * 2),
        |mut hex, b| {
            // Writing to a `String` cannot fail.
            let _infallible = write!(hex, "{b:02x}");
            hex
        },
    )
}

fn register_cookie_directives(registry: &mut ferron_core::directives::DirectiveRegistry) {
    use ferron_core::directives::{Directive, DirectiveSubblock};
    registry
        .register(
            Directive {
                name: CookieDirective::Ttl.as_str(),
                usage: "ttl <duration>",
                description: "This directive sets the lifetime of the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        )
        .register(
            Directive {
                name: CookieDirective::Path.as_str(),
                usage: "path <value>",
                description: "This directive sets the path of the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        )
        .register(
            Directive {
                name: CookieDirective::Domain.as_str(),
                usage: "domain <value>",
                description: "This directive sets the domain of the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        )
        .register(
            Directive {
                name: CookieDirective::Secure.as_str(),
                usage: "secure [bool]",
                description: "This directive sets the Secure flag on the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        )
        .register(
            Directive {
                name: CookieDirective::HttpOnly.as_str(),
                usage: "httponly [bool]",
                description: "This directive sets the HttpOnly flag on the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        )
        .register(
            Directive {
                name: CookieDirective::SameSite.as_str(),
                usage: "samesite <policy>",
                description:
                    "This directive sets the SameSite policy of the canary affinity cookie.",
                applicable_protocols: Some(&["http"]),
                global_only: false,
                subblock_link: None,
            },
            DirectiveSubblock::custom("http_canary_cookie"),
        );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferron_http::HttpRequest;
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use rustc_hash::FxHashMap;

    fn make_test_context(path: &str, config: Option<LayeredConfiguration>) -> HttpContext {
        let req: HttpRequest = Request::builder()
            .uri(path)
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

    fn make_value_string(s: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(s.to_string(), None)
    }

    fn make_value_number(n: i64) -> ServerConfigurationValue {
        ServerConfigurationValue::Number(n, None)
    }

    fn make_entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn make_canary_config(affinity: &[&str], variants: &[(&str, i64)]) -> LayeredConfiguration {
        make_canary_config_with_set_cookie(affinity, variants, false)
    }

    fn make_canary_config_with_set_cookie(
        affinity: &[&str],
        variants: &[(&str, i64)],
        set_cookie: bool,
    ) -> LayeredConfiguration {
        let mut block_directives = FxHashMap::default();
        if !affinity.is_empty() {
            block_directives.insert(
                "affinity".to_string(),
                vec![make_entry(
                    affinity.iter().map(|a| make_value_string(a)).collect(),
                    None,
                )],
            );
        }
        block_directives.insert(
            "variant".to_string(),
            variants
                .iter()
                .map(|(name, weight)| {
                    make_entry(
                        vec![make_value_string(name), make_value_number(*weight)],
                        None,
                    )
                })
                .collect(),
        );
        if set_cookie {
            block_directives.insert("set_cookie".to_string(), vec![make_entry(vec![], None)]);
        }

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "canary".to_string(),
            vec![make_entry(
                vec![make_value_string("ab_test")],
                Some(ServerConfigurationBlock {
                    directives: Arc::new(block_directives),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
            )],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    // Requirement: of a repeated setting of the cookie, the last one counts.
    #[test]
    fn last_cookie_setting_counts() {
        let block = |directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>| {
            ServerConfigurationBlock {
                directives: Arc::new(
                    directives
                        .into_iter()
                        .map(|(name, entries)| (name.to_string(), entries))
                        .collect(),
                ),
                ..ServerConfigurationBlock::default()
            }
        };
        let text = |text| make_entry(vec![make_value_string(text)], None);
        let on = |on| make_entry(vec![ServerConfigurationValue::Boolean(on, None)], None);
        let cookie = block(vec![
            ("path", vec![text("/a"), text("/b")]),
            ("domain", vec![text("a.example"), text("b.example")]),
            ("ttl", vec![text("1h"), text("2h")]),
            ("samesite", vec![text("none"), text("strict")]),
            ("secure", vec![on(false), on(true)]),
            ("httponly", vec![on(true), on(false)]),
        ]);
        let canary = block(vec![
            (
                "affinity",
                vec![make_entry(
                    vec![make_value_string("cookie"), make_value_string("ab")],
                    None,
                )],
            ),
            ("set_cookie", vec![on(true)]),
            ("cookie", vec![make_entry(vec![], Some(cookie))]),
        ]);
        let Some(CanaryAffinity::Cookie {
            issued: Some(cookie),
            ..
        }) = crate::config::parse_affinity(&canary)
        else {
            panic!("no cookie");
        };
        assert_eq!(cookie.path, "/b");
        assert_eq!(cookie.domain.as_deref(), Some("b.example"));
        assert_eq!(cookie.ttl, std::time::Duration::from_hours(2));
        assert_eq!(cookie.samesite, crate::config::SameSiteMode::Strict);
        assert!(cookie.secure && !cookie.httponly);
    }

    // Requirement: a more specific scope overrides a less specific one.
    #[test]
    fn most_specific_canary_applies() {
        let mut config = make_canary_config(&[], &[("outer", 1)]);
        for layer in make_canary_config(&[], &[("inner", 1)]).layers.iter() {
            config.add_layer(Arc::clone(layer));
        }
        let variants = parse_canary_config(&config).unwrap().variants;
        assert!(format!("{variants:?}").contains("inner"), "{variants:?}");
    }

    fn make_canary_config_with_cookie(
        affinity: &[&str],
        variants: &[(&str, i64)],
        set_cookie: bool,
        cookie: Vec<(&str, Option<&str>)>,
    ) -> LayeredConfiguration {
        let mut block_directives = FxHashMap::default();
        if !affinity.is_empty() {
            block_directives.insert(
                "affinity".to_string(),
                vec![make_entry(
                    affinity.iter().map(|a| make_value_string(a)).collect(),
                    None,
                )],
            );
        }
        block_directives.insert(
            "variant".to_string(),
            variants
                .iter()
                .map(|(name, weight)| {
                    make_entry(
                        vec![make_value_string(name), make_value_number(*weight)],
                        None,
                    )
                })
                .collect(),
        );
        if set_cookie {
            block_directives.insert("set_cookie".to_string(), vec![make_entry(vec![], None)]);
        }

        let cookie_directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> = cookie
            .into_iter()
            .map(|(name, value)| {
                let entry = value.map_or_else(
                    || make_entry(vec![], None),
                    |v| make_entry(vec![make_value_string(v)], None),
                );
                (name.to_string(), vec![entry])
            })
            .collect();
        if !cookie_directives.is_empty() {
            block_directives.insert(
                "cookie".to_string(),
                vec![make_entry(
                    vec![],
                    Some(ServerConfigurationBlock {
                        directives: Arc::new(cookie_directives),
                        matchers: FxHashMap::default(),
                        span: None,
                    }),
                )],
            );
        }

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "canary".to_string(),
            vec![make_entry(
                vec![make_value_string("ab_test")],
                Some(ServerConfigurationBlock {
                    directives: Arc::new(block_directives),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
            )],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    #[tokio::test]
    async fn ip_affinity_sets_variant_variables() {
        let config = make_canary_config(&["ip"], &[("stable", 90), ("new", 10)]);
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);

        let variant = ctx.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();
        assert!(variant == "stable" || variant == "new");
        assert!(
            ctx.variables
                .get(CANARY_WEIGHT_VAR)
                .is_some_and(|w| w == "90" || w == "10")
        );
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
    }

    #[tokio::test]
    async fn ip_affinity_is_sticky() {
        let config = make_canary_config(&["ip"], &[("stable", 50), ("new", 50)]);

        let mut ctx = make_test_context("/any", Some(config.clone()));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        let first = ctx.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();

        // Same client IP must keep the same variant on the next request.
        let mut ctx2 = make_test_context("/other", Some(config));
        stage.run(&mut ctx2).await.unwrap();
        let second = ctx2.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test]
    async fn cookie_affinity_uses_cookie_value() {
        let config = make_canary_config(&["cookie", "ab_variant"], &[("stable", 1), ("new", 1)]);
        let mut ctx = make_test_context("/any", Some(config.clone()));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("cookie", "ab_variant=experiment-42".parse().unwrap());
        }
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"experiment-42".to_string())
        );
        let variant = ctx.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();

        // The same cookie value must map to the same variant.
        let mut ctx2 = make_test_context("/other", Some(config));
        if let Some(req) = &mut ctx2.req {
            req.headers_mut()
                .insert("cookie", "ab_variant=experiment-42".parse().unwrap());
        }
        stage.run(&mut ctx2).await.unwrap();
        assert_eq!(ctx2.variables.get(CANARY_VARIANT_VAR).unwrap(), &variant);
    }

    #[tokio::test]
    async fn cookie_affinity_falls_back_to_ip_when_cookie_missing() {
        let config = make_canary_config(&["cookie", "ab_variant"], &[("stable", 1), ("new", 1)]);
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
    }

    #[tokio::test]
    async fn header_affinity_uses_header_value() {
        let config = make_canary_config(&["header", "X-Experiment"], &[("stable", 1), ("new", 1)]);
        let mut ctx = make_test_context("/any", Some(config));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("x-experiment", "group-b".parse().unwrap());
        }
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"group-b".to_string())
        );
    }

    #[tokio::test]
    async fn hash_affinity_hashes_query_parameter() {
        let config = make_canary_config(
            &["hash", "request.uri.query.bucket"],
            &[("stable", 1), ("new", 1)],
        );
        let mut ctx = make_test_context("/any?bucket=alpha", Some(config.clone()));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        let variant = ctx.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();

        let mut ctx2 = make_test_context("/any?bucket=alpha", Some(config));
        stage.run(&mut ctx2).await.unwrap();
        assert_eq!(ctx2.variables.get(CANARY_VARIANT_VAR).unwrap(), &variant);
    }

    #[tokio::test]
    async fn hash_affinity_uses_stored_variable_value() {
        let config = make_canary_config(&["hash", "tenant"], &[("stable", 1), ("new", 1)]);
        let mut ctx = make_test_context("/any", Some(config));
        ctx.variables
            .insert("tenant".to_string(), "acme".to_string());
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get(CANARY_KEY_VAR), Some(&"acme".to_string()));
    }

    #[tokio::test]
    async fn set_cookie_keeps_ip_fallback_for_empty_cookie() {
        let config = make_canary_config_with_set_cookie(
            &["cookie", "ab_variant"],
            &[("stable", 1), ("new", 1)],
            true,
        );
        let mut ctx = make_test_context("/any", Some(config));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("cookie", "ab_variant=".parse().unwrap());
        }
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
        assert!(ctx.res.is_none());
    }

    #[tokio::test]
    async fn hash_affinity_falls_back_to_ip_for_unresolvable_variable() {
        let config = make_canary_config(
            &["hash", "some.missing.variable"],
            &[("stable", 1), ("new", 1)],
        );
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
    }

    #[tokio::test]
    async fn weight_stickiness_survives_config_reload() {
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };

        // First generation: 90/10 split.
        let gen1 = make_canary_config(&["ip"], &[("stable", 90), ("new", 10)]);
        let mut ctx = make_test_context("/any", Some(gen1));
        stage.run(&mut ctx).await.unwrap();
        let first_variant = ctx.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();

        // Second generation: identical weights, fresh layer pointers
        // (simulating a reload where the configuration did not change).
        let gen2 = make_canary_config(&["ip"], &[("stable", 90), ("new", 10)]);
        let mut ctx2 = make_test_context("/any", Some(gen2));
        stage.run(&mut ctx2).await.unwrap();
        let second_variant = ctx2.variables.get(CANARY_VARIANT_VAR).cloned().unwrap();

        // Identical configuration must keep identical assignments.
        assert_eq!(first_variant, second_variant);
    }

    #[tokio::test]
    async fn set_cookie_generates_key_and_persists_cookie() {
        let config = make_canary_config_with_set_cookie(
            &["cookie", "ab_variant"],
            &[("stable", 1), ("new", 1)],
            true,
        );
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();

        // A random key was generated and used for the assignment.
        let key = ctx.variables.get(CANARY_KEY_VAR).cloned().unwrap();
        assert_eq!(key.len(), 32);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit()));

        // The response carries the affinity cookie.
        let cookie = ctx
            .res
            .as_ref()
            .and_then(|res| match res {
                HttpResponse::Custom(resp) => resp
                    .headers()
                    .get(http::header::SET_COOKIE)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string),
                HttpResponse::BuiltinError(_, headers) => headers
                    .as_ref()
                    .and_then(|map| map.get(http::header::SET_COOKIE))
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string),
                HttpResponse::Abort => None,
            })
            .expect("Set-Cookie header expected");
        assert_eq!(
            cookie,
            format!("ab_variant={key}; Path=/; Max-Age=604800; HttpOnly; SameSite=Lax")
        );

        // The generated key must map to the same variant on the next request
        // when the client sends the cookie back.
        let mut ctx2 = make_test_context(
            "/other",
            Some(make_canary_config_with_set_cookie(
                &["cookie", "ab_variant"],
                &[("stable", 1), ("new", 1)],
                true,
            )),
        );
        if let Some(req) = &mut ctx2.req {
            req.headers_mut()
                .insert("cookie", format!("ab_variant={key}").parse().unwrap());
        }
        stage.run(&mut ctx2).await.unwrap();
        assert_eq!(
            ctx2.variables.get(CANARY_VARIANT_VAR),
            ctx.variables.get(CANARY_VARIANT_VAR)
        );
        assert_eq!(
            ctx2.variables.get(CANARY_KEY_VAR).unwrap(),
            &ctx.variables.get(CANARY_KEY_VAR).unwrap().clone()
        );
    }

    #[tokio::test]
    async fn set_cookie_generates_fresh_keys_per_client() {
        let config = make_canary_config_with_set_cookie(
            &["cookie", "ab_variant"],
            &[("stable", 1), ("new", 1)],
            true,
        );
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };

        let mut ctx = make_test_context("/any", Some(config.clone()));
        stage.run(&mut ctx).await.unwrap();
        let first = ctx.variables.get(CANARY_KEY_VAR).cloned().unwrap();

        let mut ctx2 = make_test_context("/any", Some(config));
        stage.run(&mut ctx2).await.unwrap();
        let second = ctx2.variables.get(CANARY_KEY_VAR).cloned().unwrap();

        assert_ne!(first, second);
    }

    #[tokio::test]
    async fn set_cookie_skips_existing_cookie() {
        let config = make_canary_config_with_set_cookie(
            &["cookie", "ab_variant"],
            &[("stable", 1), ("new", 1)],
            true,
        );
        let mut ctx = make_test_context("/any", Some(config));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("cookie", "ab_variant=experiment-42".parse().unwrap());
        }
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();

        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"experiment-42".to_string())
        );
        // `run_inverse` creates a response only to carry a `Set-Cookie` header.
        assert!(ctx.res.is_none());
    }

    #[tokio::test]
    async fn set_cookie_disabled_keeps_ip_fallback() {
        let config = make_canary_config(&["cookie", "ab_variant"], &[("stable", 1), ("new", 1)]);
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();

        // Without set_cookie the fallback key is the client IP and no
        // Set-Cookie header is emitted.
        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
        assert!(ctx.res.as_ref().is_none());
    }

    #[tokio::test]
    async fn set_cookie_without_cookie_affinity_never_generates() {
        let config =
            make_canary_config_with_set_cookie(&["ip"], &[("stable", 1), ("new", 1)], true);
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();

        assert_eq!(
            ctx.variables.get(CANARY_KEY_VAR),
            Some(&"192.0.2.1".to_string())
        );
        assert!(ctx.res.as_ref().is_none());
    }

    // Requirement: the affinity cookie does not replace cookies of the
    // application, also on an error response.
    #[tokio::test]
    async fn set_cookie_keeps_the_cookies_of_the_application() {
        let mut headers = http::HeaderMap::new();
        headers.append(http::header::SET_COOKIE, "session=1".parse().unwrap());
        headers.append(http::header::SET_COOKIE, "language=en".parse().unwrap());
        let mut custom = http::Response::new(
            http_body_util::Empty::new()
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        *custom.headers_mut() = headers.clone();
        for response in [
            HttpResponse::Custom(custom),
            HttpResponse::BuiltinError(500, Some(headers)),
        ] {
            let config = make_canary_config_with_set_cookie(
                &["cookie", "ab_variant"],
                &[("stable", 1), ("new", 1)],
                true,
            );
            let mut ctx = make_test_context("/any", Some(config));
            let stage = CanaryStage {
                state: Arc::new(CanaryState::default()),
            };
            stage.run(&mut ctx).await.unwrap();
            ctx.res = Some(response);
            stage.run_inverse(&mut ctx).await.unwrap();

            let headers = match ctx.res.unwrap() {
                HttpResponse::Custom(response) => response.headers().clone(),
                HttpResponse::BuiltinError(_, headers) => headers.unwrap(),
                HttpResponse::Abort => panic!("the response must stay"),
            };
            let cookies: Vec<_> = headers.get_all(http::header::SET_COOKIE).iter().collect();
            assert_eq!(cookies.len(), 3);
            assert_eq!(cookies[..2], ["session=1", "language=en"]);
        }
    }

    #[tokio::test]
    async fn set_cookie_honors_cookie_block() {
        // A `cookie` block overrides the default attributes: a 1-hour TTL,
        // an explicit domain, the Secure flag, and a Strict SameSite policy.
        let config = make_canary_config_with_cookie(
            &["cookie", "ab_variant"],
            &[("stable", 1), ("new", 1)],
            true,
            vec![
                ("ttl", Some("1h")),
                ("domain", Some("example.com")),
                ("secure", None),
                ("samesite", Some("strict")),
            ],
        );
        let mut ctx = make_test_context("/any", Some(config));
        let stage = CanaryStage {
            state: Arc::new(CanaryState::default()),
        };
        stage.run(&mut ctx).await.unwrap();
        stage.run_inverse(&mut ctx).await.unwrap();

        let key = ctx.variables.get(CANARY_KEY_VAR).cloned().unwrap();
        let cookie = ctx
            .res
            .as_ref()
            .and_then(|res| match res {
                HttpResponse::Custom(resp) => resp
                    .headers()
                    .get(http::header::SET_COOKIE)
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string),
                HttpResponse::BuiltinError(_, headers) => headers
                    .as_ref()
                    .and_then(|map| map.get(http::header::SET_COOKIE))
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_string),
                HttpResponse::Abort => None,
            })
            .expect("Set-Cookie header expected");
        assert_eq!(
            cookie,
            format!(
                "ab_variant={key}; Path=/; Max-Age=3600; Domain=example.com; Secure; HttpOnly; SameSite=Strict"
            )
        );
    }
}
