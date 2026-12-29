//! Checks that Ferric 3 reads the names in a converted configuration as they are.
//! They are written without quotes, so other text could become a shorter name, more
//! values or other directives.

use std::fmt;
use std::str::FromStr;

use ferricconf::{
    Block, Config, Directive, HostBlock, HostPattern, ListedStatement, MatchBlock,
    MatcherExpression, Operand, Operator, ParseErrorKind, Span, Statement, StringPart, Value,
};

const NOWHERE: Span = Span { line: 0, column: 0 };

/// A name that Ferric 3 would not read back as one.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum UnusableName {
    Name(String),
    /// Ferric 3 refuses the host.
    Host {
        host: String,
        reason: ParseErrorKind,
    },
}

impl fmt::Display for UnusableName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => write!(
                formatter,
                "{name:?} cannot be a name in Ferric 3, as it would be read in another way. Names have \
                 letters, digits, `-` and `_`, and start with a letter. Change it in the Ferron 2 \
                 configuration first"
            ),
            Self::Host { host, reason } => write!(
                formatter,
                "{host:?} cannot be a host in Ferric 3: {reason}. Change it in the Ferron 2 \
                 configuration first"
            ),
        }
    }
}

impl std::error::Error for UnusableName {}

/// # Errors
///
/// Returns the first name in `statements` that cannot be written.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn check(statements: &[ListedStatement]) -> Result<(), UnusableName> {
    statements
        .iter()
        .try_for_each(|listed| match &listed.statement {
            Statement::Directive(directive) => check_directive(directive),
            Statement::HostBlock(host) => check_host(host),
            Statement::MatchBlock(block) => check_match(block),
            Statement::GlobalBlock(block) => check(&block.statements),
            Statement::SnippetBlock(snippet) => {
                check_name(&snippet.name)?;
                check(&snippet.block.statements)
            }
            Statement::Comment(_, _) => Ok(()),
        })
}

fn check_directive(directive: &Directive) -> Result<(), UnusableName> {
    check_name(&directive.name)?;
    // Ferric 3 looks for a snippet then.
    if matches!(directive.name.as_str(), "use" | "include") {
        return Err(UnusableName::Name(directive.name.clone()));
    }
    directive.args.iter().try_for_each(|value| match value {
        Value::InterpolatedString(parts, _) => parts.iter().try_for_each(|part| match part {
            StringPart::Expression(path) => check_path(path),
            StringPart::Literal(_) => Ok(()),
        }),
        Value::String(..) | Value::Integer(..) | Value::Float(..) | Value::Boolean(..) => Ok(()),
    })?;
    let block = directive.block.as_ref();
    block.map_or(Ok(()), |block| check(&block.statements))
}

fn check_host(host: &HostBlock) -> Result<(), UnusableName> {
    let written = Statement::HostBlock(HostBlock {
        hosts: host.hosts.clone(),
        block: empty_block(),
        span: NOWHERE,
    });
    let is_same = |(one, other): (&HostPattern, &HostPattern)| {
        one.labels == other.labels && one.port == other.port && one.protocol == other.protocol
    };
    let is_read_back = matches!(
        read_back(&written),
        Some(Statement::HostBlock(read))
            if read.hosts.len() == host.hosts.len()
                && read.hosts.iter().zip(&host.hosts).all(is_same)
    );
    if !is_read_back {
        let names: Vec<_> = host
            .hosts
            .iter()
            .map(|host| host.labels.to_text_without_brackets())
            .collect();
        let host = names.join(",");
        return Err(match Config::from_str(&written.to_string()) {
            Ok(_) => UnusableName::Name(host),
            Err(error) => UnusableName::Host {
                host,
                reason: error.kind,
            },
        });
    }
    check(&host.block.statements)
}

fn check_match(block: &MatchBlock) -> Result<(), UnusableName> {
    let written = match_block(&block.matcher, Vec::new());
    if !matches!(read_back(&written), Some(Statement::MatchBlock(read)) if read.matcher == block.matcher)
    {
        return Err(UnusableName::Name(block.matcher.clone()));
    }
    for expression in &block.expr {
        for operand in [&expression.left, &expression.right] {
            match operand {
                Operand::Identifier(path, _) | Operand::Placeholder(path, _) => {
                    check_variable(operand, path)?;
                }
                Operand::String(..) | Operand::Integer(..) | Operand::Float(..) => {}
            }
        }
    }
    Ok(())
}

/// Checks that the name of the variable `operand` in a condition is `path`.
fn check_variable(operand: &Operand, path: &[String]) -> Result<(), UnusableName> {
    let expression = MatcherExpression {
        left: operand.clone(),
        right: Operand::Integer(1, NOWHERE),
        op: Operator::Eq,
        span: NOWHERE,
    };
    let is_same = |read: &MatcherExpression| {
        matches!(
            (&read.left, operand),
            (Operand::Identifier(one, _), Operand::Identifier(other, _))
                | (Operand::Placeholder(one, _), Operand::Placeholder(other, _))
                if one == other
        ) && matches!(read.right, Operand::Integer(1, _))
    };
    let is_read_back = matches!(
        read_back(&match_block("name", vec![expression])),
        Some(Statement::MatchBlock(read)) if matches!(read.expr.as_slice(), [one] if is_same(one))
    );
    if is_read_back {
        Ok(())
    } else {
        Err(UnusableName::Name(path.join(".")))
    }
}

/// Checks the name of a variable in a string.
fn check_path(path: &[String]) -> Result<(), UnusableName> {
    let variable = Value::InterpolatedString(vec![StringPart::Expression(path.to_vec())], NOWHERE);
    let is_same = |value: &Value| match value {
        Value::InterpolatedString(parts, _) => {
            matches!(parts.as_slice(), [StringPart::Expression(other)] if other == path)
        }
        Value::String(..) | Value::Integer(..) | Value::Float(..) | Value::Boolean(..) => false,
    };
    let is_read_back = matches!(
        read_back(&directive("name", variable)),
        Some(Statement::Directive(read)) if matches!(read.args.as_slice(), [one] if is_same(one))
    );
    if is_read_back {
        Ok(())
    } else {
        Err(UnusableName::Name(path.join(".")))
    }
}

fn check_name(name: &str) -> Result<(), UnusableName> {
    let written = directive(name, Value::Integer(1, NOWHERE));
    let is_read_back = matches!(
        read_back(&written),
        Some(Statement::Directive(read))
            if read.name == name && matches!(read.args.as_slice(), [Value::Integer(1, _)])
    );
    if is_read_back {
        Ok(())
    } else {
        Err(UnusableName::Name(name.to_owned()))
    }
}

/// What Ferric 3 reads for `statement`, if this is one statement.
fn read_back(statement: &Statement) -> Option<Statement> {
    let config = Config::from_str(&statement.to_string()).ok()?;
    let [listed] = <[ListedStatement; 1]>::try_from(config.statements).ok()?;
    Some(listed.statement)
}

fn directive(name: &str, value: Value) -> Statement {
    Statement::Directive(Directive {
        name: name.to_owned(),
        args: vec![value],
        block: None,
        span: NOWHERE,
    })
}

fn match_block(name: &str, expr: Vec<MatcherExpression>) -> Statement {
    Statement::MatchBlock(MatchBlock {
        matcher: name.to_owned(),
        expr,
        span: NOWHERE,
    })
}

const fn empty_block() -> Block {
    Block {
        statements: Vec::new(),
        span: NOWHERE,
    }
}

#[cfg(test)]
mod tests {
    use ferricconf::HostLabels;

    use super::*;

    // Requirement: the error for a host says why Ferric 3 refuses it.
    #[test]
    fn a_host_that_ferric_refuses_has_the_reason() {
        for (host, reason) in [
            ("m\u{fc}nchen.example", "Write it in the `xn--` form"),
            ("a.*.example", "the whole first label"),
            ("a..example", "two dots in a row"),
            ("010.0.0.1", "no zeros before it"),
        ] {
            let block = Statement::HostBlock(HostBlock {
                hosts: vec![HostPattern {
                    labels: HostLabels::Hostname(host.split('.').map(str::to_owned).collect()),
                    port: None,
                    protocol: None,
                    span: NOWHERE,
                }],
                block: empty_block(),
                span: NOWHERE,
            });
            let error = check(&[block.into()]).unwrap_err().to_string();
            assert!(error.contains(host) && error.contains(reason), "{error}");
        }
    }
}
