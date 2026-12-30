//! HTTP map module for Ferric.
//!
//! Provides the `map` directive for creating variables whose values depend
//! on values of other variables.

#![forbid(unsafe_code)]

mod config;
mod validator;

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::RegistryBuilder;
use ferric_core::registry::StageConstraint;
use ferric_http::HttpContext;
use ferric_http::regexes::ConfiguredRegexes;
use ferric_http::span::HttpContextSpanExt;
use ferric_observability::TraceAttributeValue;

use crate::config::{configured_patterns, evaluate_map_directives};
use crate::validator::MapValidator;

#[derive(Default)]
pub struct HttpMapModuleLoader {
    /// Shared with the stages, which stay the same when a configuration is loaded.
    regexes: Arc<ConfiguredRegexes>,
}

impl ModuleLoader for HttpMapModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "map",
                    usage: "map <source> <destination> { ... }",
                    description: "This directive maps a source variable (string without \
                    interpolations) or an interpolated string to a destination variable using \
                    match rules with default value support.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_map")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "default",
                    usage: "default <value>",
                    description: "This directive sets the default value for a map block when no pattern matches.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_map"),
            )
            .register(
                Directive {
                    name: "exact",
                    usage: "exact <pattern> <result>",
                    description: "This directive sets the result for a source that equals the pattern, in which `*` stands for any characters.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_map"),
            )
            .register(
                Directive {
                    name: "regex",
                    usage: "regex <pattern> <result> { ... }",
                    description: "This directive sets the result for a source that matches the regular expression, with `$1` for its first capture group.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_map_regex")),
                },
                DirectiveSubblock::custom("http_map"),
            )
            .register(
                Directive {
                    name: config::CASE_INSENSITIVE,
                    usage: "case_insensitive [bool]",
                    description: "This directive matches the regular expression without regard to upper and lower case.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_map_regex"),
            );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn ferric_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(MapValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let regexes = Arc::clone(&self.regexes);
        registry.with_stage::<HttpContext, _>(move || {
            Arc::new(MapStage {
                regexes: Arc::clone(&regexes),
            })
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<ferric_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.regexes.load(configured_patterns(&config))?;
        Ok(())
    }
}

/// Pipeline stage that evaluates `map` directives and populates destination variables.
#[derive(Default)]
struct MapStage {
    regexes: Arc<ConfiguredRegexes>,
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for MapStage {
    fn name(&self) -> &'static str {
        "map"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("headers".to_string()),
            StageConstraint::Before("rewrite".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("map"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let mappings = evaluate_map_directives(&ctx.configuration, ctx, &self.regexes.current());
        let edited = !mappings.is_empty();
        let names: BTreeSet<&str> = mappings.iter().map(|(name, _)| name.as_str()).collect();
        let names = names.into_iter().collect::<Vec<_>>().join(", ");
        if edited {
            ctx.get_span_attributes()
                .insert("ferric.map.variables", TraceAttributeValue::String(names));
        }
        ctx.variables.extend(mappings);
        ctx.get_span_attributes()
            .insert("ferric.map.edited", TraceAttributeValue::Bool(edited));
        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferric_core::config::layer::LayeredConfiguration;
    use ferric_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    };
    use ferric_http::HttpRequest;
    use ferric_observability::CompositeEventSink;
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

    fn make_value_bool(b: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(b, None)
    }

    fn make_map_entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn make_map_layer(
        source: ServerConfigurationValue,
        destination: &str,
        default: Option<ServerConfigurationValue>,
        exact_entries: Vec<ServerConfigurationDirectiveEntry>,
        regex_entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> Arc<ServerConfigurationBlock> {
        let mut directives = FxHashMap::default();

        if let Some(d) = default {
            directives.insert("default".to_string(), vec![make_map_entry(vec![d], None)]);
        }

        if !exact_entries.is_empty() {
            directives.insert("exact".to_string(), exact_entries);
        }

        if !regex_entries.is_empty() {
            directives.insert("regex".to_string(), regex_entries);
        }

        let map_block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "map".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![source, make_value_string(destination)],
                children: Some(map_block),
                span: None,
            }],
        );

        Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        })
    }

    fn make_map_config(
        source: &str,
        destination: &str,
        default: Option<&str>,
        exact_entries: Vec<ServerConfigurationDirectiveEntry>,
        regex_entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> LayeredConfiguration {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_value_string(source),
            destination,
            default.map(make_value_string),
            exact_entries,
            regex_entries,
        ));
        config
    }

    fn make_interpolated(parts: &[(&str, bool)]) -> ServerConfigurationValue {
        ServerConfigurationValue::InterpolatedString(
            parts
                .iter()
                .map(|(text, is_variable)| {
                    if *is_variable {
                        ServerConfigurationInterpolatedStringPart::Variable((*text).to_string())
                    } else {
                        ServerConfigurationInterpolatedStringPart::String((*text).to_string())
                    }
                })
                .collect(),
            None,
        )
    }

    fn exact(pattern: &str, result: &str) -> ServerConfigurationDirectiveEntry {
        make_map_entry(
            vec![make_value_string(pattern), make_value_string(result)],
            None,
        )
    }

    #[tokio::test]
    async fn evaluates_map_with_exact_match() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("default"),
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/api", Some(config));
        let stage = MapStage::default();
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    // Requirement (map.md): the span names every variable that a map sets.
    #[tokio::test]
    async fn the_span_names_all_variables() {
        let mut config = LayeredConfiguration::new();
        for name in ["second", "first", "second"] {
            let source = make_value_string("request.uri.path");
            config.add_layer(make_map_layer(source, name, None, vec![], vec![]));
        }
        let mut ctx = make_test_context("/", Some(config));
        MapStage::default().run(&mut ctx).await.unwrap();
        let names = ctx.get_span_attributes().get("ferric.map.variables");
        assert_eq!(
            names.and_then(TraceAttributeValue::as_str),
            Some("first, second")
        );
    }

    // Requirement (map.md): the innermost scope wins for one destination.
    #[tokio::test]
    async fn innermost_map_of_a_destination_wins() {
        let mut config = LayeredConfiguration::new();
        for scope in ["global", "host", "location"] {
            config.add_layer(make_map_layer(
                make_value_string("request.uri.path"),
                "category",
                Some(make_value_string(scope)),
                vec![],
                vec![],
            ));
        }
        let mut ctx = make_test_context("/", Some(config));
        MapStage::default().run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("category"), Some(&"location".to_string()));
    }

    #[tokio::test]
    async fn evaluates_map_with_wildcard() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("default"),
            vec![make_map_entry(
                vec![make_value_string("/api/*"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        let stage = MapStage::default();
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    #[tokio::test]
    async fn evaluates_map_with_regex_captures() {
        let config = make_map_config(
            "request.uri.path",
            "user_id",
            Some(""),
            vec![],
            vec![make_map_entry(
                vec![
                    make_value_string("^/users/([0-9]+)"),
                    make_value_string("$1"),
                ],
                None,
            )],
        );
        let mut ctx = make_test_context("/users/42", Some(config));
        let stage = MapStage::default();
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("user_id"), Some(&"42".to_string()));
    }

    #[tokio::test]
    async fn map_sets_default_when_no_match() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("uncategorized"),
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/blog", Some(config));
        let stage = MapStage::default();
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get("category"),
            Some(&"uncategorized".to_string())
        );
    }

    #[tokio::test]
    async fn map_sets_empty_string_when_no_default() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/blog", Some(config));
        let stage = MapStage::default();
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("category"), Some(&String::new()));
    }

    #[tokio::test]
    async fn map_case_insensitive_regex() {
        let mut opts = FxHashMap::default();
        opts.insert(
            "case_insensitive".to_string(),
            vec![make_map_entry(vec![make_value_bool(true)], None)],
        );
        let regex_entry = make_map_entry(
            vec![make_value_string("^/api/.*"), make_value_string("api")],
            Some(ServerConfigurationBlock {
                directives: Arc::new(opts),
                matchers: FxHashMap::default(),
                span: None,
            }),
        );

        let mut directives = FxHashMap::default();
        directives.insert("regex".to_string(), vec![regex_entry]);

        let map_block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "map".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![
                    make_value_string("request.uri.path"),
                    make_value_string("category"),
                ],
                children: Some(map_block),
                span: None,
            }],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        }));

        let mut ctx = make_test_context("/API/USERS", Some(config));
        let stage = MapStage::default();
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    #[tokio::test]
    async fn interpolated_source_is_resolved_before_matching() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_interpolated(&[("path=", false), ("request.uri.path", true)]),
            "category",
            None,
            vec![exact("path=/api", "api")],
            vec![],
        ));
        let mut ctx = make_test_context("/api", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("api")
        );
    }

    #[tokio::test]
    async fn interpolated_default_is_resolved() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_value_string("request.uri.path"),
            "category",
            Some(make_interpolated(&[
                ("other:", false),
                ("request.uri.path", true),
            ])),
            vec![exact("/api", "api")],
            vec![],
        ));
        let mut ctx = make_test_context("/blog", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("other:/blog")
        );
    }

    #[tokio::test]
    async fn exact_match_wins_over_wildcard() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "wildcard"), exact("/api/users", "exact")],
            vec![],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("exact")
        );
    }

    #[tokio::test]
    async fn longest_matching_wildcard_wins() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "api"), exact("/api/v2/*", "v2")],
            vec![],
        );
        let mut ctx = make_test_context("/api/v2/users", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("v2")
        );
    }

    // Requirement (map.md): what `*` and characters with a meaning in regular expressions
    // look like inside Ferric does not count for the length.
    #[tokio::test]
    async fn only_literal_characters_make_a_wildcard_longer() {
        for (entries, expected) in [
            (
                vec![exact("...*", "dots"), exact("*abcd", "letters")],
                "letters",
            ),
            (
                vec![exact("*a*b*c*d*", "stars"), exact("...ab*", "text")],
                "text",
            ),
            (
                vec![exact("...a*", "first"), exact("*abcd", "second")],
                "first",
            ),
        ] {
            let mut config = LayeredConfiguration::new();
            config.add_layer(make_map_layer(
                make_value_string("source"),
                "category",
                None,
                entries,
                vec![],
            ));
            let mut ctx = make_test_context("/", Some(config));
            ctx.variables
                .insert("source".to_string(), "...abcd".to_string());
            MapStage::default().run(&mut ctx).await.unwrap();
            assert_eq!(
                ctx.variables.get("category").map(String::as_str),
                Some(expected)
            );
        }
    }

    // Requirement (map.md): results can have variables. `$1` in the value of one is text, as
    // it can come from the client.
    #[tokio::test]
    async fn interpolated_results_are_resolved() {
        let query = ("request.uri.query.q", true);
        for (path, exact_entries, regex_entries, expected) in [
            (
                "/api?q=1",
                vec![make_map_entry(
                    vec![
                        make_value_string("/api"),
                        make_interpolated(&[("q=", false), query]),
                    ],
                    None,
                )],
                vec![],
                "q=1",
            ),
            (
                "/api/2?q=$1",
                vec![],
                vec![make_map_entry(
                    vec![
                        make_value_string("^/api/(.)"),
                        make_interpolated(&[("$1:", false), query]),
                    ],
                    None,
                )],
                "2:$1",
            ),
        ] {
            let config =
                make_map_config("request.uri.path", "x", None, exact_entries, regex_entries);
            let mut ctx = make_test_context(path, Some(config));
            MapStage::default().run(&mut ctx).await.unwrap();
            assert_eq!(ctx.variables.get("x").map(String::as_str), Some(expected));
        }
    }

    // Requirement: an argument that the map cannot use is a configuration error. Patterns are
    // constant, as in nginx.
    #[test]
    fn validator_refuses_what_a_map_cannot_use() {
        use ferric_core::config::validator::{
            ConfigurationValidator, ConfigurationValidatorContext,
        };

        let validate = |source: ServerConfigurationValue,
                        destination: &str,
                        directive: &str,
                        args: Vec<ServerConfigurationValue>| {
            let entries = vec![make_map_entry(args, None)];
            let (exact, regex) = match directive {
                "exact" => (entries, vec![]),
                _ => (vec![], entries),
            };
            let mut ctx = ConfigurationValidatorContext {
                used_directives: std::collections::HashSet::new(),
                is_global: false,
                scoped_validators: std::rc::Rc::default(),
                diagnostics: Vec::new(),
                scope: None,
            };
            MapValidator
                .validate_block(
                    &make_map_layer(source, destination, None, exact, regex),
                    &mut ctx,
                )
                .map_err(|error| error.to_string())
        };
        let text = make_value_string;
        let variable = || make_interpolated(&[("request.host", true)]);
        for directive in ["exact", "regex"] {
            let valid = vec![text("a"), variable()];
            assert_eq!(
                validate(text("request.host"), "x", directive, valid.clone()),
                Ok(())
            );
            assert_eq!(validate(variable(), "x", directive, valid.clone()), Ok(()));
            for (source, destination, args) in [
                (text("request.hots"), "x", valid.clone()),
                (text("request.host"), "request.host", valid.clone()),
                (text("request.host"), "", valid),
                (text("request.host"), "x", vec![variable(), text("a")]),
            ] {
                let error = validate(source, destination, directive, args);
                assert!(error.is_err(), "{directive} {destination}");
            }
        }
    }

    #[tokio::test]
    async fn wildcard_wins_over_regex() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "wildcard")],
            vec![make_map_entry(
                vec![make_value_string("^/api/"), make_value_string("regex")],
                None,
            )],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("wildcard")
        );
    }

    // Requirement (map.md): a result can have the text `$1`, and `${1}` ends before a letter.
    #[tokio::test]
    async fn a_result_can_contain_a_dollar_sign() {
        let config = make_map_config(
            "request.uri.path",
            "user_id",
            None,
            vec![],
            vec![make_map_entry(
                vec![
                    make_value_string("^/users/([0-9]+)"),
                    make_value_string("$$1 ${1}a"),
                ],
                None,
            )],
        );
        let mut ctx = make_test_context("/users/42", Some(config));
        assert_eq!(
            MapStage::default().run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("user_id").map(String::as_str),
            Some("$1 42a")
        );
    }
}
