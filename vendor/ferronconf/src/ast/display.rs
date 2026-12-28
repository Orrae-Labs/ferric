//! Display implementations for formatting AST nodes as `ferron.conf` source code.
//!
//! This module provides [`fmt::Display`](std::fmt::Display) implementations for all
//! AST types, allowing configuration to be serialized back to text format. Parsing
//! that text gives an equal configuration.
//!
//! # Example
//!
//! ```rust
//! # use ferronconf::Config;
//! # use std::str::FromStr;
//! let config = Config::from_str("example.com { root /var/www }").unwrap();
//! println!("{}", config); // Prints the formatted configuration
//! ```

use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::net::IpAddr;

use super::{
    Block, Config, Directive, HostBlock, HostLabels, HostPattern, MatchBlock, MatcherExpression,
    Operand, SnippetBlock, Statement, StringPart, Value,
};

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
    /// Writes the statement without a line break at its end. Further lines of it are
    /// indented for `depth` blocks.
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

impl Block {
    fn write_statements(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        for (i, statement) in self.statements.iter().enumerate() {
            write!(f, "{}", Indentation { depth })?;
            statement.write_indented(f, depth)?;
            write_end(f, &self.statements, i, &self.trailing_comments)?;
            f.write_char('\n')?;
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
        write_trailing_comment(f, self.trailing_comment.as_deref())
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
        self.block.write_in_braces(f, depth)?;
        write_trailing_comment(f, self.trailing_comment.as_deref())
    }
}

impl MatchBlock {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        writeln!(f, "match {} {{", self.matcher)?;
        for expression in &self.expr {
            writeln!(f, "{}{expression}", Indentation { depth: depth + 1 })?;
        }
        write!(f, "{}}}", Indentation { depth })?;
        write_trailing_comment(f, self.trailing_comment.as_deref())
    }
}

impl SnippetBlock {
    fn write_indented(&self, f: &mut fmt::Formatter<'_>, depth: usize) -> fmt::Result {
        write!(f, "snippet {} ", self.name)?;
        self.block.write_in_braces(f, depth)?;
        write_trailing_comment(f, self.trailing_comment.as_deref())
    }
}

/// Writes what follows the statement at `index` of a list on the same line.
fn write_end(
    f: &mut fmt::Formatter<'_>,
    statements: &[Statement],
    index: usize,
    trailing_comments: &HashMap<usize, String>,
) -> fmt::Result {
    if let [statement, next, ..] = statements.get(index..).unwrap_or_default()
        && statement.needs_semicolon_before(next)
    {
        f.write_char(';')?;
    }
    if let Some(Statement::GlobalBlock(_)) = statements.get(index) {
        write_trailing_comment(f, trailing_comments.get(&index).map(String::as_str))?;
    }
    Ok(())
}

fn write_trailing_comment(f: &mut fmt::Formatter<'_>, comment: Option<&str>) -> fmt::Result {
    if let Some(comment) = comment {
        write!(f, " {comment}")?;
    }
    Ok(())
}

/// Writes text for a place between double quotes.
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

fn write_quoted(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    f.write_char('"')?;
    write_escaped(f, text)?;
    f.write_char('"')
}

/// Writes a number that is read as a float again, also if it is a whole one.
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
        for (i, statement) in self.statements.iter().enumerate() {
            if i > 0 {
                f.write_str("\n\n")?;
            }
            write!(f, "{statement}")?;
            write_end(f, &self.statements, i, &self.trailing_comments)?;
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
            // Only a raw string can have braces that are not a variable. It can't
            // have quotes, so text with both can't be written.
            Self::String(s, _) if s.contains("{{") && !s.contains('"') => write!(f, "r\"{s}\""),
            Self::String(s, _) => write_quoted(f, s),
            Self::Integer(i, _) => write!(f, "{i}"),
            Self::Float(number, _) => write_float(f, *number),
            Self::Boolean(b, _) => write!(f, "{b}"),
            Self::InterpolatedString(parts, _) => {
                f.write_char('"')?;
                for part in parts {
                    match part {
                        StringPart::Literal(literal) => write_escaped(f, literal)?,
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
            Self::String(s, _) => write_quoted(f, s),
            Self::Integer(i, _) => write!(f, "{i}"),
            Self::Float(number, _) => write_float(f, *number),
        }
    }
}
