//! Checks the names in a converted configuration. They are written without quotes,
//! so other text could end the name and be read as directives.

use std::fmt;

use ferronconf::{
    Directive, HostBlock, HostLabels, MatchBlock, Operand, Statement, StringPart, Value,
};

/// A name that Ferron 3 would not read back as one.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnusableName(String);

impl fmt::Display for UnusableName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:?} cannot be a name in Ferron 3. Change it in the Ferron 2 configuration first",
            self.0
        )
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
pub(crate) fn check(statements: &[Statement]) -> Result<(), UnusableName> {
    statements.iter().try_for_each(|statement| match statement {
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
    // Ferron 3 looks for a snippet then.
    if matches!(directive.name.as_str(), "use" | "include") {
        return Err(UnusableName(directive.name.clone()));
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
    for pattern in &host.hosts {
        match &pattern.labels {
            HostLabels::Hostname(labels) => {
                let name = labels.join(".");
                // An IPv6 address has brackets, and there can be a space after the
                // comma of a list.
                if !name
                    .trim_matches(' ')
                    .chars()
                    .all(|c| is_plain(c) || matches!(c, '[' | ']'))
                {
                    return Err(UnusableName(name));
                }
            }
            HostLabels::IpAddr(_) | HostLabels::Wildcard => {}
        }
    }
    check(&host.block.statements)
}

fn check_match(block: &MatchBlock) -> Result<(), UnusableName> {
    check_name(&block.matcher)?;
    for expression in &block.expr {
        for operand in [&expression.left, &expression.right] {
            match operand {
                Operand::Identifier(path, _) => check_path(path)?,
                Operand::String(..) | Operand::Integer(..) | Operand::Float(..) => {}
            }
        }
    }
    Ok(())
}

fn check_path(path: &[String]) -> Result<(), UnusableName> {
    path.iter().try_for_each(|name| check_name(name))
}

fn check_name(name: &str) -> Result<(), UnusableName> {
    if name.is_empty() || !name.chars().all(is_plain) {
        return Err(UnusableName(name.to_owned()));
    }
    Ok(())
}

/// Whether `character` can be in text without quotes.
const fn is_plain(character: char) -> bool {
    !character.is_whitespace()
        && !character.is_control()
        && !matches!(character, '{' | '}' | '"' | '#' | '[' | ']' | ',' | ';')
}
