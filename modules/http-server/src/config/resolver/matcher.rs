use std::borrow::Cow;
use std::fmt;

use ferron_core::config::{
    ServerConfigurationMatcherExpr, ServerConfigurationMatcherOperand,
    ServerConfigurationMatcherOperator, Variables,
};
use ferron_http::HttpContext;
use ferron_http::variables::resolve_variable;
use regex::Regex;

/// Why a condition can never work.
#[derive(Debug, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InvalidMatcher {
    /// A static regex pattern that does not compile.
    Pattern {
        pattern: String,
        source: regex::Error,
    },
    /// The right side is an environment variable that is unset, empty or not valid Unicode.
    MissingEnvironment { name: String },
    /// The pattern is an environment variable whose value does not compile. The
    /// value is left out, because it can be a secret.
    EnvironmentPattern { name: String },
}

impl fmt::Display for InvalidMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pattern { pattern, source } => {
                write!(f, "Invalid regex pattern '{pattern}': {source}")
            }
            Self::MissingEnvironment { name } => write!(
                f,
                "The environment variable '{name}' is not set or empty, so a condition can't compare with it"
            ),
            Self::EnvironmentPattern { name } => write!(
                f,
                "The environment variable '{name}' is not a valid regex pattern"
            ),
        }
    }
}

impl std::error::Error for InvalidMatcher {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            // `Display` already prints the regex error.
            Self::Pattern { source, .. } => source.source(),
            Self::MissingEnvironment { .. } | Self::EnvironmentPattern { .. } => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct CompiledMatcherExpr {
    left: ServerConfigurationMatcherOperand,
    test: CompiledTest,
}

/// What the left operand is tested against.
#[derive(Debug)]
enum CompiledTest {
    Eq(ServerConfigurationMatcherOperand),
    NotEq(ServerConfigurationMatcherOperand),
    Regex {
        negated: bool,
        pattern: RegexPattern,
    },
    In(ServerConfigurationMatcherOperand),
}

#[derive(Debug)]
enum RegexPattern {
    Static(Regex),
    /// The pattern is the value the variable has for the request.
    Dynamic {
        variable: String,
    },
}

impl RegexPattern {
    fn new(operand: ServerConfigurationMatcherOperand) -> Result<Self, InvalidMatcher> {
        match operand {
            ServerConfigurationMatcherOperand::Identifier(variable) => {
                match variable.strip_prefix(ENVIRONMENT_PREFIX) {
                    Some(name) => Regex::new(&environment_value(name)?)
                        .map(Self::Static)
                        .map_err(|_| InvalidMatcher::EnvironmentPattern {
                            name: name.to_owned(),
                        }),
                    None => Ok(Self::Dynamic { variable }),
                }
            }
            ServerConfigurationMatcherOperand::String(pattern) => Self::compile(pattern),
            ServerConfigurationMatcherOperand::Integer(n) => Self::compile(n.to_string()),
            ServerConfigurationMatcherOperand::Float(f) => Self::compile(f.to_string()),
        }
    }

    fn compile(pattern: String) -> Result<Self, InvalidMatcher> {
        match Regex::new(&pattern) {
            Ok(regex) => Ok(Self::Static(regex)),
            Err(source) => Err(InvalidMatcher::Pattern { pattern, source }),
        }
    }

    /// The pattern for the request. `None` for a dynamic pattern that is unset,
    /// empty or does not compile.
    fn resolve(&self, ctx: &HttpContext) -> Option<Cow<'_, Regex>> {
        match self {
            Self::Static(regex) => Some(Cow::Borrowed(regex)),
            Self::Dynamic { variable } => {
                let pattern = resolve_operand_variable(variable, ctx)
                    .filter(|pattern| !pattern.is_empty())?;
                Regex::new(&pattern).ok().map(Cow::Owned)
            }
        }
    }
}

impl CompiledMatcherExpr {
    /// # Errors
    ///
    /// Returns an error if a static pattern does not compile, or if the right side
    /// is an environment variable without a usable value.
    #[inline]
    pub(super) fn new(expr: ServerConfigurationMatcherExpr) -> Result<Self, InvalidMatcher> {
        let test = match expr.op {
            ServerConfigurationMatcherOperator::Eq => CompiledTest::Eq(fixed_operand(expr.right)?),
            ServerConfigurationMatcherOperator::NotEq => {
                CompiledTest::NotEq(fixed_operand(expr.right)?)
            }
            ServerConfigurationMatcherOperator::Regex => CompiledTest::Regex {
                negated: false,
                pattern: RegexPattern::new(expr.right)?,
            },
            ServerConfigurationMatcherOperator::NotRegex => CompiledTest::Regex {
                negated: true,
                pattern: RegexPattern::new(expr.right)?,
            },
            ServerConfigurationMatcherOperator::In => CompiledTest::In(fixed_operand(expr.right)?),
        };

        Ok(Self {
            left: expr.left,
            test,
        })
    }
}

/// Prefix of the variables that read the environment.
const ENVIRONMENT_PREFIX: &str = "env.";

/// The value of an environment variable, which stays the same while Ferron runs.
fn environment_value(name: &str) -> Result<String, InvalidMatcher> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| InvalidMatcher::MissingEnvironment {
            name: name.to_owned(),
        })
}

/// Replaces an environment variable on the right side with its value.
fn fixed_operand(
    operand: ServerConfigurationMatcherOperand,
) -> Result<ServerConfigurationMatcherOperand, InvalidMatcher> {
    if let ServerConfigurationMatcherOperand::Identifier(name) = &operand
        && let Some(name) = name.strip_prefix(ENVIRONMENT_PREFIX)
    {
        return environment_value(name).map(ServerConfigurationMatcherOperand::String);
    }
    Ok(operand)
}

/// Checks that every condition of a matcher can work.
///
/// # Errors
///
/// Returns an error for the first condition that can't.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_matcher(
    exprs: &[ServerConfigurationMatcherExpr],
) -> Result<(), InvalidMatcher> {
    exprs
        .iter()
        .cloned()
        .try_for_each(|expr| CompiledMatcherExpr::new(expr).map(drop))
}

#[inline]
pub(super) fn evaluate_matcher_conditions(
    exprs: &[CompiledMatcherExpr],
    ctx: &HttpContext,
) -> bool {
    exprs
        .iter()
        .all(|expr| evaluate_matcher_condition(expr, ctx))
}

#[inline]
fn evaluate_matcher_condition(expr: &CompiledMatcherExpr, ctx: &HttpContext) -> bool {
    let left_val = resolve_matcher_operand(&expr.left, ctx);

    match &expr.test {
        CompiledTest::Eq(right) => is_equal(left_val.as_deref(), right, ctx),
        CompiledTest::NotEq(right) => !is_equal(left_val.as_deref(), right, ctx),
        CompiledTest::Regex { negated, pattern } => {
            // A client can choose a pattern that comes from the request. If it
            // could meet `!~` with a broken one, it could pass any such guard.
            pattern.resolve(ctx).is_some_and(|pattern| {
                left_val.is_some_and(|left| pattern.is_match(&left)) != *negated
            })
        }
        CompiledTest::In(right) => match (left_val, resolve_matcher_operand(right, ctx)) {
            // An empty value, such as `auth.user` without a user, is no item of
            // `a,,b`.
            (Some(left), Some(_)) if left.is_empty() => false,
            (Some(left), Some(list)) => match ListKind::of(right) {
                ListKind::Languages => accepts_language(&list, &left),
                ListKind::Weighted => weighted_items(&list)
                    .any(|(item, is_accepted)| is_accepted && item.eq_ignore_ascii_case(&left)),
                ListKind::Plain => list
                    .split(',')
                    .any(|item| item.trim().eq_ignore_ascii_case(&left)),
            },
            (None, _) | (_, None) => false,
        },
    }
}

/// Whether both values exist and are the same.
///
/// A missing value is equal to nothing, so that a request without a credential
/// does not meet a comparison with one that is missing on the server. Some
/// variables, such as `auth.user` and `mtls.cn`, are empty when there is no
/// value. An empty variable on the right thus counts as missing, while the
/// literal `""` still asks for an empty value.
fn is_equal(
    left: Option<&str>,
    right: &ServerConfigurationMatcherOperand,
    ctx: &HttpContext,
) -> bool {
    let is_variable = matches!(right, ServerConfigurationMatcherOperand::Identifier(_));
    let right =
        resolve_matcher_operand(right, ctx).filter(|value| !is_variable || !value.is_empty());
    matches!((left, right), (Some(left), Some(right)) if left == right)
}

/// How `in` reads the items of a list.
enum ListKind {
    /// Items are compared as they are.
    Plain,
    /// A header with preferences (RFC 9110 section 12.5): items can have parameters.
    Weighted,
    /// `Accept-Language`, which also has regional variants.
    Languages,
}

impl ListKind {
    fn of(operand: &ServerConfigurationMatcherOperand) -> Self {
        let ServerConfigurationMatcherOperand::Identifier(name) = operand else {
            return Self::Plain;
        };
        let Some(header) = name.strip_prefix("request.header.") else {
            return Self::Plain;
        };
        match header.replace('_', "-").to_ascii_lowercase().as_str() {
            "accept-language" => Self::Languages,
            "accept" | "accept-encoding" | "accept-charset" | "te" => Self::Weighted,
            _ => Self::Plain,
        }
    }
}

/// The items of a header with preferences, without their parameters, and
/// whether the client accepts them. An item with `q=0` is not acceptable
/// (RFC 9110 section 12.4.2).
fn weighted_items(header: &str) -> impl Iterator<Item = (&str, bool)> {
    header.split(',').map(|item| {
        let mut parts = item.split(';').map(str::trim);
        let name = parts.next().unwrap_or_default();
        let weight = parts.find_map(|parameter| {
            let (name, value) = parameter.split_once('=')?;
            name.eq_ignore_ascii_case("q").then_some(value)
        });
        // An unreadable weight gives no permission.
        let is_accepted =
            weight.is_none_or(|weight| weight.parse::<f32>().is_ok_and(|weight| weight > 0.0));
        (name, is_accepted)
    })
}

/// Whether an `Accept-Language` value accepts `language`, either itself or in a
/// regional variant such as `en-US` for `en`. A range for `language` itself
/// decides over its variants.
fn accepts_language(header: &str, language: &str) -> bool {
    weighted_items(header)
        .find(|(range, _)| range.eq_ignore_ascii_case(language))
        .map_or_else(
            || {
                weighted_items(header).any(|(range, is_accepted)| {
                    is_accepted
                        && range
                            .split_once('-')
                            .is_some_and(|(base, _)| base.eq_ignore_ascii_case(language))
                })
            },
            |(_, is_accepted)| is_accepted,
        )
}

/// The value of a variable, with `env.NAME` as in interpolated strings.
fn resolve_operand_variable(name: &str, ctx: &HttpContext) -> Option<String> {
    name.strip_prefix(ENVIRONMENT_PREFIX).map_or_else(
        || resolve_variable(name, ctx),
        |env_name| ctx.resolve_env(env_name),
    )
}

#[inline]
fn resolve_matcher_operand<'a>(
    operand: &'a ServerConfigurationMatcherOperand,
    ctx: &HttpContext,
) -> Option<Cow<'a, str>> {
    match operand {
        ServerConfigurationMatcherOperand::Identifier(name) => {
            resolve_operand_variable(name, ctx).map(Cow::Owned)
        }
        ServerConfigurationMatcherOperand::String(s) => Some(Cow::Borrowed(s)),
        ServerConfigurationMatcherOperand::Integer(n) => Some(Cow::Owned(n.to_string())),
        ServerConfigurationMatcherOperand::Float(f) => Some(Cow::Owned(f.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::ServerConfigurationMatcherExpr;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_http::HttpRequest;
    use ferron_observability::CompositeEventSink;

    fn make_test_context() -> HttpContext {
        let mut ctx = HttpContext::default();
        ctx.req = Some(HttpRequest::default());
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = LayeredConfiguration::default();
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("127.0.0.1:12345".parse().unwrap());
        ctx
    }

    #[test]
    fn test_regex_matcher_expr_matching() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("test123".to_string()),
            op: ServerConfigurationMatcherOperator::Regex,
            right: ServerConfigurationMatcherOperand::String(r"test\d+".to_string()),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn static_pattern_that_does_not_compile_is_refused() {
        let regex_expr = |pattern: &str| ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("test".to_string()),
            op: ServerConfigurationMatcherOperator::Regex,
            right: ServerConfigurationMatcherOperand::String(pattern.to_string()),
        };

        assert!(CompiledMatcherExpr::new(regex_expr("(a)")).is_ok());

        let error = CompiledMatcherExpr::new(regex_expr("(a")).unwrap_err();
        let InvalidMatcher::Pattern { pattern, source } = &error else {
            panic!("{error:?}");
        };
        assert_eq!(pattern, "(a");
        std::assert_matches!(source, regex::Error::Syntax(_));
        assert_eq!(
            error.to_string(),
            format!("Invalid regex pattern '(a': {source}")
        );
    }

    // Requirement: `!~` is the negation of `~`, also when the left operand is
    // unset. Neither matches without a usable pattern, which a client could
    // otherwise send to meet the condition.
    #[test]
    fn not_regex_negates_regex_for_every_operand() {
        let mut ctx = make_test_context();
        for (name, value) in [("path", "test123"), ("digits", r"\d+"), ("broken", "(")] {
            ctx.variables.insert(name.to_string(), value.to_string());
        }
        let text = |s: &str| ServerConfigurationMatcherOperand::String(s.to_string());
        let variable = |s: &str| ServerConfigurationMatcherOperand::Identifier(s.to_string());

        for (left, right, matches) in [
            (variable("path"), text(r"\d+"), Some(true)),
            (variable("path"), text("^x"), Some(false)),
            (
                variable("path"),
                ServerConfigurationMatcherOperand::Integer(12),
                Some(true),
            ),
            (variable("path"), variable("digits"), Some(true)),
            (text("abc"), variable("digits"), Some(false)),
            (variable("path"), variable("broken"), None),
            (variable("path"), variable("unset"), None),
            (variable("unset"), text(".*"), Some(false)),
        ] {
            for (op, expected) in [
                (
                    ServerConfigurationMatcherOperator::Regex,
                    matches == Some(true),
                ),
                (
                    ServerConfigurationMatcherOperator::NotRegex,
                    matches == Some(false),
                ),
            ] {
                let expr = ServerConfigurationMatcherExpr {
                    left: left.clone(),
                    op,
                    right: right.clone(),
                };
                let compiled = CompiledMatcherExpr::new(expr.clone()).unwrap();
                assert_eq!(
                    evaluate_matcher_condition(&compiled, &ctx),
                    expected,
                    "{expr:?}"
                );
            }
        }
    }

    #[test]
    fn test_not_regex_matcher_expr() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("test".to_string()),
            op: ServerConfigurationMatcherOperator::NotRegex,
            right: ServerConfigurationMatcherOperand::String(r"\d+".to_string()),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    fn is_in(left: &str, right: ServerConfigurationMatcherOperand, ctx: &HttpContext) -> bool {
        let compiled = CompiledMatcherExpr::new(ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String(left.to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right,
        })
        .unwrap();
        evaluate_matcher_condition(&compiled, ctx)
    }

    fn compile_condition(condition: &str) -> Result<CompiledMatcherExpr, InvalidMatcher> {
        let configuration =
            crate::config::testing::parse(&format!("match test {{\n{condition}\n}}"));
        let exprs = configuration.global_config.matchers["test"].exprs.clone();
        CompiledMatcherExpr::new(exprs.into_iter().next().unwrap())
    }

    // Requirement: a condition that describes what is allowed is not met when a
    // value it compares with is missing, so that `if_not` denies the request.
    // An empty variable counts as missing, and `!=` is the opposite of `==`.
    #[test]
    fn a_missing_value_is_equal_to_nothing() {
        for (condition, expected) in [
            (
                r#"request.header.x_unset == "{{request.header.x_other}}""#,
                false,
            ),
            (
                r#"request.header.x_unset != "{{request.header.x_other}}""#,
                true,
            ),
            (r#"request.host == "{{request.header.x_other}}""#, false),
            (r#"request.host != "{{request.header.x_other}}""#, true),
            (r#"request.header.x_unset == "{{request.host}}""#, false),
            (r#"request.header.x_unset != "{{request.host}}""#, true),
            (r#"request.header.x_unset == """#, false),
            (r#"request.header.x_unset != """#, true),
            // No user and no certificate are empty strings, and the client can
            // send an empty header.
            (r#"request.header.x_empty == "{{auth.user}}""#, false),
            (r#"request.header.x_empty != "{{auth.user}}""#, true),
            (r#"auth.user == "{{request.header.x_empty}}""#, false),
            (r#"auth.user == """#, true),
            (r#"auth.user != """#, false),
            (
                r#"request.header.x_unset in "{{request.header.x_other}}""#,
                false,
            ),
            (r#"request.host in "{{request.header.x_other}}""#, false),
            (r#"auth.user in "{{request.header.x_empty}}""#, false),
            (r#"auth.user in "alice,,bob,""#, false),
            (r#"request.header.x_unset ~ ".*""#, false),
            (r#"request.host ~ "{{request.header.x_other}}""#, false),
            (r#"request.host !~ "{{request.header.x_other}}""#, false),
            (r#"request.host ~ "{{request.header.x_empty}}""#, false),
            (r#"request.host !~ "{{request.header.x_empty}}""#, false),
        ] {
            let mut ctx = make_test_context();
            ctx.hostname = Some("a.example".to_string());
            let request = http::Request::builder().header("X-Empty", "");
            ctx.req = Some(request.body(HttpRequest::default().into_body()).unwrap());
            let compiled = compile_condition(condition).unwrap();
            assert_eq!(
                evaluate_matcher_condition(&compiled, &ctx),
                expected,
                "{condition}"
            );
        }
    }

    // Requirement: a configuration that compares with a missing environment
    // variable is refused, because the condition can never work.
    #[test]
    fn a_missing_environment_variable_is_refused() {
        for operator in ["==", "!=", "~", "!~", "in"] {
            let error = compile_condition(&format!(
                r#"request.header.x_api_key {operator} "{{{{env.FERRON_TEST_UNSET}}}}""#
            ))
            .unwrap_err();
            assert_eq!(
                error.to_string(),
                "The environment variable 'FERRON_TEST_UNSET' is not set or empty, so a condition can't compare with it"
            );
        }
        // On the left, a missing variable has a meaning.
        assert!(compile_condition(r#""{{env.FERRON_TEST_UNSET}}" == "production""#).is_ok());
    }

    // Requirement: a condition can compare with a variable on the right. Text
    // stays text, also when it looks like the name of a variable.
    #[test]
    fn placeholders_in_a_configuration_are_variables() {
        for (condition, expected) in [
            ("\"en\" in \"{{request.header.accept_language}}\"", true),
            ("\"de\" in \"{{request.header.accept_language}}\"", false),
            ("request.host == \"{{ request.header.x_name }}\"", true),
            ("\"{{request.header.x_name}}\" == \"a.example\"", true),
            ("request.host != \"{{request.header.x_name}}\"", false),
            ("request.host ~ \"{{request.header.x_name}}\"", true),
            ("request.host == \"{{request.header.x_unset}}\"", false),
            ("\"{{env.PATH}}\" ~ \"/\"", true),
            ("request.header.x_text == request.host", true),
            ("request.header.x_text == \"request.host\"", true),
            ("request.header.x_braces == \"{{no variable}}\"", true),
        ] {
            let mut ctx = make_test_context();
            ctx.hostname = Some("a.example".to_string());
            let request = http::Request::builder()
                .header("Accept-Language", "en-US, de;q=0")
                .header("X-Name", "a.example")
                .header("X-Text", "request.host")
                .header("X-Braces", "{{no variable}}");
            ctx.req = Some(request.body(HttpRequest::default().into_body()).unwrap());
            let compiled = compile_condition(condition).unwrap();
            assert_eq!(
                evaluate_matcher_condition(&compiled, &ctx),
                expected,
                "{condition}"
            );
        }
    }

    // Requirement: `in` compares whole items of an ordinary list, whatever it
    // looks like.
    #[test]
    fn in_compares_whole_items_of_a_list() {
        for (item, list, expected) in [
            ("api", "web,api,admin", true),
            ("api", "web, API , admin", true),
            ("guest", "web,api,admin", false),
            ("api", "api-v2,web", false),
            ("en", "en-US,fr", false),
            ("api", "api;q=0.5,web", false),
            ("web", "web", true),
        ] {
            let mut ctx = make_test_context();
            ctx.variables.insert("list".to_string(), list.to_string());
            for right in [
                ServerConfigurationMatcherOperand::String(list.to_string()),
                ServerConfigurationMatcherOperand::Identifier("list".to_string()),
            ] {
                assert_eq!(is_in(item, right, &ctx), expected, "{item} in {list}");
            }
        }
    }

    // Requirement: the parameters of an item are not part of its name, and an
    // item with `q=0` is not listed (RFC 9110 section 12.4.2).
    #[test]
    fn in_ignores_the_parameters_in_negotiation_headers() {
        for (item, header, value, expected) in [
            ("br", "Accept-Encoding", "gzip;q=0.8, br;q=1.0", true),
            ("GZIP", "Accept-Encoding", "gzip ; q=0.8, br", true),
            ("gzip", "Accept-Encoding", "gzip;q=0, br", false),
            ("gzip", "Accept-Encoding", "gzip;Q=0.000", false),
            ("gzip", "Accept-Encoding", "gzip;q=high", false),
            ("zstd", "Accept-Encoding", "gzip, *", false),
            ("text/html", "Accept", "text/html;level=1, */*;q=0.1", true),
            ("text/html", "Accept", "text/html;level=1;q=0", false),
            (
                "text/html",
                "Accept",
                "text/html;level=1;q=0, text/html",
                true,
            ),
            ("text", "Accept", "text/html", false),
            ("utf-8", "Accept-Charset", "utf-8;q=0.7", true),
            ("trailers", "TE", "trailers, deflate;q=0.5", true),
            ("deflate", "TE", "trailers, deflate;q=0.5", true),
            ("api", "X-List", "api;q=0.5", false),
            ("api;q=0", "X-List", "web,api;q=0", true),
        ] {
            let mut ctx = make_test_context();
            let request = http::Request::builder().header(header, value);
            ctx.req = Some(request.body(HttpRequest::default().into_body()).unwrap());
            let right =
                ServerConfigurationMatcherOperand::Identifier(format!("request.header.{header}"));
            assert_eq!(
                is_in(item, right, &ctx),
                expected,
                "{item} in {header}: {value}"
            );
        }
    }

    // Requirement: a language matches its regional variants in `Accept-Language`,
    // and one with `q=0` is not acceptable (RFC 9110 section 12.4.2).
    #[test]
    fn in_matches_languages_in_accept_language() {
        for (language, header, expected) in [
            ("en", "en-US; q=0.8, fr-FR; q=0.5, de; q=0.3", true),
            ("EN", "en-US; q=0.8", true),
            ("zh", "en-US; q=0.8, fr-FR; q=0.5", false),
            ("fr", "en-US, fr-FR, de-DE", true),
            ("en", "en-US", true),
            ("en", "en;q=0", false),
            ("en", "fr, en ; Q=0.000", false),
            ("en", "en-US;q=0, en-GB", true),
            ("en", "en;q=0, en-GB", false),
            ("en", "en;q=high", false),
        ] {
            let mut ctx = make_test_context();
            let request = http::Request::builder().header("Accept-Language", header);
            ctx.req = Some(request.body(HttpRequest::default().into_body()).unwrap());
            for name in [
                "request.header.accept_language",
                "request.header.Accept-Language",
            ] {
                let right = ServerConfigurationMatcherOperand::Identifier(name.to_string());
                assert_eq!(
                    is_in(language, right, &ctx),
                    expected,
                    "{language}: {header}"
                );
            }
        }
    }
}
