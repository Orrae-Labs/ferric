use std::borrow::Cow;
use std::fmt;

use ferron_core::config::{
    ServerConfigurationMatcherExpr, ServerConfigurationMatcherOperand,
    ServerConfigurationMatcherOperator,
};
use ferron_http::HttpContext;
use ferron_http::variables::resolve_variable;
use regex::Regex;

/// A static regex pattern that does not compile.
#[derive(Debug, PartialEq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct InvalidPattern {
    pattern: String,
    source: regex::Error,
}

impl fmt::Display for InvalidPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Invalid regex pattern '{}': {}",
            self.pattern, self.source
        )
    }
}

impl std::error::Error for InvalidPattern {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        // `Display` already prints the regex error.
        self.source.source()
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
    fn new(operand: ServerConfigurationMatcherOperand) -> Result<Self, InvalidPattern> {
        match operand {
            ServerConfigurationMatcherOperand::Identifier(variable) => {
                Ok(Self::Dynamic { variable })
            }
            ServerConfigurationMatcherOperand::String(pattern) => Self::compile(pattern),
            ServerConfigurationMatcherOperand::Integer(n) => Self::compile(n.to_string()),
            ServerConfigurationMatcherOperand::Float(f) => Self::compile(f.to_string()),
        }
    }

    fn compile(pattern: String) -> Result<Self, InvalidPattern> {
        match Regex::new(&pattern) {
            Ok(regex) => Ok(Self::Static(regex)),
            Err(source) => Err(InvalidPattern { pattern, source }),
        }
    }

    /// The pattern for the request. `None` for a dynamic pattern that is unset
    /// or does not compile.
    fn resolve(&self, ctx: &HttpContext) -> Option<Cow<'_, Regex>> {
        match self {
            Self::Static(regex) => Some(Cow::Borrowed(regex)),
            Self::Dynamic { variable } => {
                let pattern = resolve_variable(variable, ctx)?;
                Regex::new(&pattern).ok().map(Cow::Owned)
            }
        }
    }
}

impl CompiledMatcherExpr {
    /// # Errors
    ///
    /// Returns an error naming the pattern if the expression is a
    /// `Regex`/`NotRegex` operation with a static pattern that does not compile.
    #[inline]
    pub(super) fn new(expr: ServerConfigurationMatcherExpr) -> Result<Self, InvalidPattern> {
        let test = match expr.op {
            ServerConfigurationMatcherOperator::Eq => CompiledTest::Eq(expr.right),
            ServerConfigurationMatcherOperator::NotEq => CompiledTest::NotEq(expr.right),
            ServerConfigurationMatcherOperator::Regex => CompiledTest::Regex {
                negated: false,
                pattern: RegexPattern::new(expr.right)?,
            },
            ServerConfigurationMatcherOperator::NotRegex => CompiledTest::Regex {
                negated: true,
                pattern: RegexPattern::new(expr.right)?,
            },
            ServerConfigurationMatcherOperator::In => CompiledTest::In(expr.right),
        };

        Ok(Self {
            left: expr.left,
            test,
        })
    }
}

/// Checks that the static regex patterns of a matcher compile.
///
/// # Errors
///
/// Returns an error naming the first pattern that does not compile.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check_patterns(
    exprs: &[ServerConfigurationMatcherExpr],
) -> Result<(), InvalidPattern> {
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
        CompiledTest::Eq(right) => left_val == resolve_matcher_operand(right, ctx),
        CompiledTest::NotEq(right) => left_val != resolve_matcher_operand(right, ctx),
        CompiledTest::Regex { negated, pattern } => {
            // A client can choose a pattern that comes from the request. If it
            // could meet `!~` with a broken one, it could pass any such guard.
            pattern.resolve(ctx).is_some_and(|pattern| {
                left_val.is_some_and(|left| pattern.is_match(&left)) != *negated
            })
        }
        CompiledTest::In(right) => {
            if let (Some(left), Some(right)) = (left_val, resolve_matcher_operand(right, ctx)) {
                let is_accept_language = right.contains("q=")
                    || (right.contains(',') && !right.split(',').any(|s| s.trim().is_empty()));

                if is_accept_language {
                    let accepted_languages: Vec<String> =
                        ferron_http::util::parse_q_value_header::parse_q_value_header(&right);
                    accepted_languages.iter().any(|lang| {
                        lang.eq_ignore_ascii_case(&left)
                            || lang.split_once('-').is_some_and(|(base, _): (&str, &str)| {
                                base.eq_ignore_ascii_case(&left)
                            })
                    })
                } else {
                    right
                        .split(',')
                        .any(|item| item.trim().eq_ignore_ascii_case(&left))
                }
            } else {
                false
            }
        }
    }
}

#[inline]
fn resolve_matcher_operand<'a>(
    operand: &'a ServerConfigurationMatcherOperand,
    ctx: &HttpContext,
) -> Option<Cow<'a, str>> {
    match operand {
        ServerConfigurationMatcherOperand::Identifier(name) => {
            resolve_variable(name, ctx).map(Cow::Owned)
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
        assert_eq!(error.pattern, "(a");
        std::assert_matches!(error.source, regex::Error::Syntax(_));
        assert_eq!(
            error.to_string(),
            format!("Invalid regex pattern '(a': {}", error.source)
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

    #[test]
    fn test_in_operator_accept_language_with_q_values() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("en".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String(
                "en-US; q=0.8, fr-FR; q=0.5, de; q=0.3".to_string(),
            ),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_accept_language_base_language_match() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("en".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String(
                "en-US; q=0.8, fr-FR; q=0.5".to_string(),
            ),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        // Should match "en" from "en-US" base language
        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_accept_language_no_match() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("zh".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String(
                "en-US; q=0.8, fr-FR; q=0.5".to_string(),
            ),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(!evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_accept_language_case_insensitive() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("EN".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String(
                "en-US; q=0.8, fr-FR; q=0.5".to_string(),
            ),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_simple_comma_separated_list() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("api".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String("web,api,admin".to_string()),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_simple_comma_separated_list_no_match() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("guest".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String("web,api,admin".to_string()),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(!evaluate_matcher_condition(&compiled, &ctx));
    }

    #[test]
    fn test_in_operator_accept_language_without_q_values() {
        let expr = ServerConfigurationMatcherExpr {
            left: ServerConfigurationMatcherOperand::String("fr".to_string()),
            op: ServerConfigurationMatcherOperator::In,
            right: ServerConfigurationMatcherOperand::String("en-US, fr-FR, de-DE".to_string()),
        };

        let compiled = CompiledMatcherExpr::new(expr).unwrap();
        let ctx = make_test_context();

        assert!(evaluate_matcher_condition(&compiled, &ctx));
    }
}
