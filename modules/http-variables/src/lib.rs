//! HTTP variables module for Ferric.
//!
//! Provides the `set_var` directive for setting interpolation variables based
//! on request conditions, and the `log_field` directive for mapping variables
//! to custom access log fields after the response is generated.

#![forbid(unsafe_code)]

mod config;
mod validator;

use std::collections::HashMap;
use std::sync::Arc;

use ferric_core::config::validator::ConfigurationValidator;
use ferric_core::loader::ModuleLoader;
use ferric_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferric_core::registry::RegistryBuilder;
use ferric_core::registry::StageConstraint;
use ferric_http::HttpContext;
use ferric_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferric_http::regexes::ConfiguredRegexes;
use ferric_http::span::HttpContextSpanExt;
use ferric_observability::TraceAttributeValue;

use crate::config::{
    SetVarOption, configured_patterns, evaluate_log_field_rules, evaluate_set_var_rules,
};
use crate::validator::VariablesValidator;

#[derive(Default)]
pub struct HttpVariablesModuleLoader {
    /// Shared with the stages, which stay the same when a configuration is loaded.
    regexes: Arc<ConfiguredRegexes>,
}

impl ModuleLoader for HttpVariablesModuleLoader {
    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "set_var",
                    usage: "set_var <source> <regex> <variable> { ... }",
                    description: "This directive extracts values from request fields using regex and assigns them to custom variables with optional value, case_insensitive, and negate options.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_set_var")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "log_field",
                    usage: "log_field <name> <source>",
                    description: "This directive defines a custom log field by extracting data from request or response sources.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: SetVarOption::Value.name(),
                    usage: "value <string>",
                    description: "This directive sets the variable value returned when set_var matches.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            )
            .register(
                Directive {
                    name: SetVarOption::CaseInsensitive.name(),
                    usage: "case_insensitive [bool]",
                    description: "This directive enables case-insensitive regex matching for set_var.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            )
            .register(
                Directive {
                    name: SetVarOption::Negate.name(),
                    usage: "negate [bool]",
                    description: "This directive inverts the set_var match condition.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<&'static str, Vec<Box<dyn ConfigurationValidator>>>,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(VariablesValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let regexes = Arc::clone(&self.regexes);
        registry.with_stage::<HttpContext, _>(move || {
            Arc::new(VariablesStage {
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

/// Pipeline stage that evaluates `set_var` and `log_field` directives.
#[derive(Default)]
struct VariablesStage {
    regexes: Arc<ConfiguredRegexes>,
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for VariablesStage {
    fn name(&self) -> &'static str {
        "variables"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("map".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferric_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else {
            return false;
        };
        c.has_directive("set_var") || c.has_directive("log_field")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let mappings = evaluate_set_var_rules(&ctx.configuration, ctx, &self.regexes.current());
        let set_count = mappings.len();
        for (name, value) in mappings {
            ctx.variables.insert(name, value);
        }
        ctx.get_span_attributes().insert(
            "ferric.variables.set",
            TraceAttributeValue::I64(i64::try_from(set_count).unwrap_or(i64::MAX)),
        );
        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let resolved = evaluate_log_field_rules(&ctx.configuration, ctx);
        if resolved.is_empty() {
            return Ok(());
        }

        let log_fields = custom_access_log_fields(ctx);
        for (field_name, value) in resolved {
            log_fields.insert(field_name, CustomAccessLogField::String(value));
        }
        Ok(())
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
    use rustc_hash::FxHashMap as StdHashMap;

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

    fn make_set_var_config(
        source: &str,
        regex: &str,
        variable: &str,
        block: Option<ServerConfigurationBlock>,
    ) -> LayeredConfiguration {
        let mut top_directives = StdHashMap::default();
        top_directives.insert(
            "set_var".to_string(),
            vec![make_entry(
                vec![
                    make_value_string(source),
                    make_value_string(regex),
                    make_value_string(variable),
                ],
                block,
            )],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    fn make_set_var_block(
        value: Option<&str>,
        ci: Option<bool>,
        negate: Option<bool>,
    ) -> ServerConfigurationBlock {
        let mut directives = StdHashMap::default();

        if let Some(v) = value {
            directives.insert(
                "value".to_string(),
                vec![make_entry(vec![make_value_string(v)], None)],
            );
        }
        if let Some(ci) = ci {
            directives.insert(
                "case_insensitive".to_string(),
                vec![make_entry(
                    vec![ServerConfigurationValue::Boolean(ci, None)],
                    None,
                )],
            );
        }
        if let Some(n) = negate {
            directives.insert(
                "negate".to_string(),
                vec![make_entry(
                    vec![ServerConfigurationValue::Boolean(n, None)],
                    None,
                )],
            );
        }

        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }
    }

    #[tokio::test]
    async fn sets_variable_on_match() {
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn does_not_set_variable_on_no_match() {
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.txt", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("is_pdf"));
    }

    #[tokio::test]
    async fn sets_custom_value() {
        let block = make_set_var_block(Some("document"), None, None);
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "file_type", Some(block));
        let mut ctx = make_test_context("/file.pdf", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(
            ctx.variables.get("file_type"),
            Some(&"document".to_string())
        );
    }

    #[tokio::test]
    async fn case_insensitive_match() {
        let block = make_set_var_block(None, Some(true), None);
        let config = make_set_var_config("request.uri.path", r"\.PDF$", "is_pdf", Some(block));
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn case_sensitive_no_match() {
        let config = make_set_var_config("request.uri.path", r"\.PDF$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("is_pdf"));
    }

    #[tokio::test]
    async fn negate_sets_on_no_match() {
        let block = make_set_var_block(None, None, Some(true));
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "not_pdf", Some(block));
        let mut ctx = make_test_context("/doc.txt", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("not_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn negate_does_not_set_on_match() {
        let block = make_set_var_block(None, None, Some(true));
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "not_pdf", Some(block));
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("not_pdf"));
    }

    #[tokio::test]
    async fn remote_ip_match() {
        let config = make_set_var_config("remote.ip", r"^192\.168\.", "is_local", None);
        let mut ctx = make_test_context("/any", Some(config));
        ctx.remote_address = Some("192.168.1.100:12345".parse().unwrap());
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_local"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn header_match() {
        let config =
            make_set_var_config("request.header.user_agent", r"Mozilla", "is_browser", None);
        let mut ctx = make_test_context("/any", Some(config));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("user-agent", "Mozilla/5.0".parse().unwrap());
        }
        let stage = VariablesStage::default();
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_browser"), Some(&"1".to_string()));
    }

    fn make_log_field_config(
        entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> LayeredConfiguration {
        let mut top_directives = StdHashMap::default();
        top_directives.insert("log_field".to_string(), entries);
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    fn string_log_field<'a>(ctx: &'a mut HttpContext, name: &str) -> Option<&'a str> {
        match custom_access_log_fields(ctx).get(name)? {
            CustomAccessLogField::String(value) => Some(value),
            CustomAccessLogField::U64(_)
            | CustomAccessLogField::F64(_)
            | CustomAccessLogField::Bool(_) => None,
        }
    }

    // Requirement: `log_field <name> <variable>` logs the variable's value under that name.
    #[tokio::test]
    async fn log_field_logs_a_variable() {
        let config = make_log_field_config(vec![make_entry(
            vec![
                make_value_string("path"),
                make_value_string("request.uri.path"),
            ],
            None,
        )]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage::default()
            .run_inverse(&mut ctx)
            .await
            .unwrap();
        assert_eq!(string_log_field(&mut ctx, "path"), Some("/doc.pdf"));
    }

    // Requirement: an interpolated source is expanded with the request's variables.
    #[tokio::test]
    async fn log_field_logs_an_interpolated_string() {
        let source = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::String("path=".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("request.uri.path".to_string()),
            ],
            None,
        );
        let config = make_log_field_config(vec![make_entry(
            vec![make_value_string("path"), source],
            None,
        )]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage::default()
            .run_inverse(&mut ctx)
            .await
            .unwrap();
        assert_eq!(string_log_field(&mut ctx, "path"), Some("path=/doc.pdf"));
    }

    // Requirement: a variable that does not resolve adds no field; the resolved field beside
    // it is the control.
    #[tokio::test]
    async fn log_field_skips_an_unresolved_variable() {
        let config = make_log_field_config(vec![
            make_entry(
                vec![
                    make_value_string("missing"),
                    make_value_string("no_such_variable"),
                ],
                None,
            ),
            make_entry(
                vec![
                    make_value_string("path"),
                    make_value_string("request.uri.path"),
                ],
                None,
            ),
        ]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage::default()
            .run_inverse(&mut ctx)
            .await
            .unwrap();
        assert!(!custom_access_log_fields(&mut ctx).contains_key("missing"));
        assert_eq!(string_log_field(&mut ctx, "path"), Some("/doc.pdf"));
    }

    fn validator_context() -> ferric_core::config::validator::ConfigurationValidatorContext {
        ferric_core::config::validator::ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    fn validate(directive: &str, entry: ServerConfigurationDirectiveEntry) -> Result<(), String> {
        let mut directives = StdHashMap::default();
        directives.insert(directive.to_string(), vec![entry]);
        let block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        };
        VariablesValidator
            .validate_block(&block, &mut validator_context())
            .map_err(|error| error.to_string())
    }

    fn set_var_args() -> Vec<ServerConfigurationValue> {
        vec![
            make_value_string("request.uri.path"),
            make_value_string(r"\.pdf$"),
            make_value_string("is_pdf"),
        ]
    }

    #[test]
    fn validator_accepts_set_var_and_its_block() {
        let block = make_set_var_block(Some("document"), Some(true), Some(false));
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), None)),
            Ok(())
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Ok(())
        );
    }

    #[test]
    fn validator_refuses_set_var_without_three_arguments() {
        let mut args = set_var_args();
        args.pop();
        assert_eq!(
            validate("set_var", make_entry(args, None)),
            Err("Invalid `set_var` — must have exactly three arguments (source, regex, variable), got 2".to_string())
        );
    }

    #[test]
    fn validator_refuses_set_var_with_an_invalid_regex() {
        let mut args = set_var_args();
        args[1] = make_value_string("(");
        let error = validate("set_var", make_entry(args, None)).unwrap_err();
        assert!(
            error.starts_with("Invalid `set_var`: failed to compile regular expression: "),
            "{error}"
        );
    }

    #[test]
    fn validator_refuses_unknown_set_var_sub_directive() {
        let mut block = make_set_var_block(None, None, None);
        Arc::make_mut(&mut block.directives).insert(
            "unknown".to_string(),
            vec![make_entry(vec![make_value_string("x")], None)],
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Err("Invalid `set_var` — unknown sub-directive `unknown` inside set_var block (recognized: value, case_insensitive, negate)".to_string())
        );
    }

    #[test]
    fn validator_refuses_non_boolean_negate() {
        let mut block = make_set_var_block(None, None, None);
        Arc::make_mut(&mut block.directives).insert(
            "negate".to_string(),
            vec![make_entry(vec![make_value_string("yes")], None)],
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Err("Invalid `negate` - expected a boolean value".to_string())
        );
    }

    #[test]
    fn validator_accepts_log_field() {
        assert_eq!(
            validate(
                "log_field",
                make_entry(
                    vec![
                        make_value_string("path"),
                        make_value_string("request.uri.path")
                    ],
                    None,
                ),
            ),
            Ok(())
        );
    }

    #[test]
    fn validator_refuses_log_field_without_two_arguments() {
        assert_eq!(
            validate("log_field", make_entry(vec![make_value_string("path")], None)),
            Err("Invalid `log_field` — must have exactly two arguments (field name and source), got 1".to_string())
        );
    }

    #[test]
    fn validator_refuses_non_string_log_field_source() {
        assert_eq!(
            validate(
                "log_field",
                make_entry(
                    vec![
                        make_value_string("path"),
                        ServerConfigurationValue::Number(1, None),
                    ],
                    None,
                ),
            ),
            Err("Invalid source of `log_field`: it must be a string".to_string())
        );
    }

    fn interpolated(name: &str) -> ServerConfigurationValue {
        let part = ServerConfigurationInterpolatedStringPart::Variable(name.to_string());
        ServerConfigurationValue::InterpolatedString(vec![part], None)
    }

    // Requirement: a rule that could never apply, or whose result nothing could read, is a
    // configuration error.
    #[test]
    fn validator_refuses_arguments_that_cannot_work() {
        for (index, value, is_valid) in [
            (0, interpolated("request.host"), true),
            (0, make_value_string("request.path"), false),
            (1, interpolated("request.host"), false),
            (2, interpolated("request.host"), false),
            (2, make_value_string("request.host"), false),
            (2, make_value_string("a b"), false),
        ] {
            let mut args = set_var_args();
            args[index] = value.clone();
            let result = validate("set_var", make_entry(args, None));
            assert_eq!(result.is_ok(), is_valid, "{index} {value:?}");
        }
        for (field, source, is_valid) in [
            (make_value_string("a"), interpolated("request.host"), true),
            (
                make_value_string("a"),
                make_value_string("request.hots"),
                false,
            ),
            (interpolated("request.host"), make_value_string("x"), false),
        ] {
            let result = validate("log_field", make_entry(vec![field, source], None));
            assert_eq!(result.is_ok(), is_valid);
        }
    }

    // Requirement (variables.md): `value` can have variables.
    #[tokio::test]
    async fn an_interpolated_value_is_resolved() {
        let mut block = make_set_var_block(None, None, None);
        Arc::make_mut(&mut block.directives).insert(
            "value".to_string(),
            vec![make_entry(vec![interpolated("request.uri.path")], None)],
        );
        let config = make_set_var_config("request.uri.path", "a", "x", Some(block));
        let mut ctx = make_test_context("/a", Some(config));
        VariablesStage::default().run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("x").map(String::as_str), Some("/a"));
    }

    // Requirement: the rules of an inner block come after those of the blocks around it, so
    // that they win.
    #[tokio::test]
    async fn rules_of_inner_blocks_win() {
        let mut config = LayeredConfiguration::new();
        for scope in ["host", "location"] {
            let block = make_set_var_block(Some(scope), None, None);
            let set_var = make_set_var_config("request.uri.path", "a", "x", Some(block));
            let log_field = make_log_field_config(vec![make_entry(
                vec![
                    make_value_string("scope"),
                    ServerConfigurationValue::InterpolatedString(
                        vec![ServerConfigurationInterpolatedStringPart::String(
                            scope.to_string(),
                        )],
                        None,
                    ),
                ],
                None,
            )]);
            let mut layer = ServerConfigurationBlock::clone(&set_var.layers[0]);
            Arc::make_mut(&mut layer.directives).extend(
                log_field.layers[0]
                    .directives
                    .iter()
                    .map(|(name, entries)| (name.clone(), entries.clone())),
            );
            config.add_layer(Arc::new(layer));
        }
        let mut ctx = make_test_context("/a", Some(config));
        VariablesStage::default().run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("x").map(String::as_str), Some("location"));
        VariablesStage::default()
            .run_inverse(&mut ctx)
            .await
            .unwrap();
        assert_eq!(string_log_field(&mut ctx, "scope"), Some("location"));
    }
}
