//! Display implementations for formatting AST nodes as `ferric.conf` source code.
//!
//! This module provides [`fmt::Display`](std::fmt::Display) implementations for all
//! AST types, allowing configuration to be serialized back to text format. Parsing
//! that text gives a configuration that is equal except for its layout, as
//! [`Config::is_equal_except_layout`] compares it.
//!
//! # Example
//!
//! ```rust
//! # use ferricconf::Config;
//! # use std::str::FromStr;
//! let config = Config::from_str("example.com { root /var/www }").unwrap();
//! println!("{}", config); // Prints the formatted configuration
//! ```

use std::fmt::{self, Write as _};
use std::net::IpAddr;

use super::{
    Block, Config, Directive, HostBlock, HostLabels, HostPattern, ListedStatement, MatchBlock,
    MatcherExpression, Operand, SnippetBlock, Statement, StringPart, Value,
};
use crate::placeholder_name;

/// The spaces before a line that is in `depth` blocks.
struct Indentation {
    depth: usize,
}

impl fmt::Display for Indentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for _ in 0..self.depth {
            f.write_str("    ")?;
        }
        Ok(())
    }
}

impl Statement {
    /// Writes the statement without a line break after it. Further lines of it are indented for
    /// `depth` blocks.
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        match self {
            Self::Directive(directive) => directive.write_indented(f, depth),
            Self::HostBlock(host_block) => host_block.write_indented(f, depth),
            Self::MatchBlock(match_block) => match_block.write_indented(f, depth),
            Self::GlobalBlock(block) => block.write_in_braces(f, depth),
            Self::SnippetBlock(snippet) => snippet.write_indented(f, depth),
            // A comment that was read has its `#`.
            Self::Comment(text, _) if text.starts_with('#') => f.write_str(text),
            Self::Comment(text, _) => write!(f, "# {text}"),
        }
    }
}

impl ListedStatement {
    /// Writes the statement and what follows it on its last line. The statements `following` it
    /// can make a semicolon necessary.
    fn write_before(
        &self,
        f: &mut fmt::Formatter<'_>,
        following: &[Self],
        depth: usize,
    ) -> fmt::Result {
        self.statement.write_indented(f, depth)?;
        if self.needs_semicolon_before(following) {
            f.write_char(';')?;
        }
        if let Some(comment) = &self.trailing_comment {
            write!(f, " {comment}")?;
        }
        Ok(())
    }
}

impl Block {
    fn write_statements(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        let mut rest = self.statements.as_slice();
        while let Some((listed, following)) = rest.split_first() {
            write!(f, "{}", Indentation { depth })?;
            listed.write_before(f, following, depth)?;
            f.write_char('\n')?;
            rest = following;
        }
        Ok(())
    }

    fn write_in_braces(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        f.write_str("{\n")?;
        self.write_statements(f, depth + 1)?;
        write!(f, "{}}}", Indentation { depth })
    }
}

impl Directive {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        f.write_str(&self.name)?;
        for arg in &self.args {
            write!(f, " {arg}")?;
        }
        if let Some(block) = &self.block {
            f.write_char(' ')?;
            block.write_in_braces(f, depth)?;
        }
        Ok(())
    }
}

impl HostBlock {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        for (i, host) in self.hosts.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{host}")?;
        }
        f.write_char(' ')?;
        self.block.write_in_braces(f, depth)
    }
}

impl MatchBlock {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        writeln!(f, "match {} {{", self.matcher)?;
        for expression in &self.expr {
            writeln!(f, "{}{expression}", Indentation { depth: depth + 1 })?;
        }
        write!(f, "{}}}", Indentation { depth })
    }
}

impl SnippetBlock {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        write!(f, "snippet {} ", self.name)?;
        self.block.write_in_braces(f, depth)
    }
}

/// Writes text for a place between double quotes, except that a variable in it would be read as
/// one.
fn write_escaped(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    for character in text.chars() {
        match character {
            '\n' => f.write_str("\\n")?,
            '\r' => f.write_str("\\r")?,
            '\t' => f.write_str("\\t")?,
            '\\' => f.write_str("\\\\")?,
            '"' => f.write_str("\\\"")?,
            other => f.write_char(other)?,
        }
    }
    Ok(())
}

/// Writes text for a place between double quotes, in which no variable starts. `next` is the
/// character that is written after it.
fn write_escaped_literal(
    f: &mut fmt::Formatter<'_>,
    text: &str,
    next: Option<char>,
) -> fmt::Result {
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        write_escaped(f, before)?;
        let is_double = after.chars().next().or(next) == Some('{');
        f.write_str(if is_double { "\\{" } else { "{" })?;
        rest = after;
    }
    write_escaped(f, rest)
}

/// Writes a number that is read as a float again, also if it is a whole one.
// FIXME: infinity and NaN, which only a tree that was not read can have, are written as `inf.0`
// and `NaN.0`.
fn write_float(f: &mut fmt::Formatter<'_>, number: f64) -> fmt::Result {
    let text = number.to_string();
    f.write_str(&text)?;
    if text.contains('.') {
        Ok(())
    } else {
        f.write_str(".0")
    }
}

impl fmt::Display for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut rest = self.statements.as_slice();
        while let Some((listed, following)) = rest.split_first() {
            listed.write_before(f, following, 0)?;
            if !following.is_empty() {
                f.write_str("\n\n")?;
            }
            rest = following;
        }
        Ok(())
    }
}

impl fmt::Display for Statement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_indented(f, 0)
    }
}

impl fmt::Display for Directive {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_indented(f, 0)
    }
}

impl fmt::Display for HostBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_indented(f, 0)
    }
}

impl fmt::Display for MatchBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_indented(f, 0)
    }
}

impl fmt::Display for SnippetBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_indented(f, 0)
    }
}

/// The statements of the block, without its braces.
impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write_statements(f, 1)
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::String(text, _) => {
                f.write_char('"')?;
                write_escaped_literal(f, text, None)?;
                f.write_char('"')
            }
            Self::Integer(integer, _) => write!(f, "{integer}"),
            Self::Float(number, _) => write_float(f, *number),
            Self::Boolean(boolean, _) => write!(f, "{boolean}"),
            Self::InterpolatedString(parts, _) => {
                f.write_char('"')?;
                let mut rest = parts.as_slice();
                while let Some((part, following)) = rest.split_first() {
                    rest = following;
                    match part {
                        // A brace before another part could be the first one of a variable.
                        StringPart::Literal(literal) => {
                            let next = following.first().map(|_| '{');
                            write_escaped_literal(f, literal, next)?;
                        }
                        StringPart::Expression(path) => {
                            let name = path.join(".");
                            f.write_str("{{")?;
                            write_escaped(f, &name)?;
                            // Whitespace around a name doesn't count.
                            f.write_str(if name.ends_with('}') { " }}" } else { "}}" })?;
                        }
                    }
                }
                f.write_char('"')
            }
        }
    }
}

impl fmt::Display for HostLabels {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Hostname(hostname) => f.write_str(&hostname.join(".")),
            Self::IpAddr(IpAddr::V4(v4)) => write!(f, "{v4}"),
            Self::IpAddr(IpAddr::V6(v6)) => write!(f, "[{v6}]"),
            Self::Wildcard => f.write_char('*'),
        }
    }
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(protocol) = &self.protocol {
            write!(f, "{protocol} ")?;
        }
        write!(f, "{}", self.labels)?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        Ok(())
    }
}

impl fmt::Display for MatcherExpression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.left, self.op.as_str(), self.right)
    }
}

impl fmt::Display for Operand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identifier(parts, _) => f.write_str(&parts.join(".")),
            Self::Placeholder(parts, _) => write!(f, "\"{{{{{}}}}}\"", parts.join(".")),
            Self::String(text, _) => {
                f.write_char('"')?;
                if placeholder_name(text).is_some() {
                    write_escaped_literal(f, text, None)?;
                } else {
                    write_escaped(f, text)?;
                }
                f.write_char('"')
            }
            Self::Integer(integer, _) => write!(f, "{integer}"),
            Self::Float(number, _) => write_float(f, *number),
        }
    }
}
