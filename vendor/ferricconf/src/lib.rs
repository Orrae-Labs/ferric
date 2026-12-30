#![forbid(unsafe_code)]
//! Reads and writes the `ferric.conf` configuration files of Ferric.
//!
//! ```rust
//! use std::str::FromStr;
//!
//! use ferricconf::{Config, Statement};
//!
//! let text = r#"
//! example.com:8080 {
//!     root "/var/www/example"
//! }
//! "#;
//!
//! let config = Config::from_str(text).unwrap();
//! let Statement::HostBlock(host_block) = &config.statements[0].statement else {
//!     panic!("not a host block");
//! };
//! assert_eq!(host_block.hosts[0].to_host_and_port(), "example.com:8080");
//! assert_eq!(host_block.block.to_string(), "    root \"/var/www/example\"\n");
//! ```

mod ast;
mod error;
mod lexer;
mod parser;
#[cfg(test)]
mod tests;

pub use ast::{
    Block, Config, Directive, FiniteFloat, HostBlock, HostLabels, HostPattern, ListedStatement,
    MatchBlock, MatcherExpression, Operand, Operator, SnippetBlock, Statement, StringPart, Value,
};
pub use error::{ParseError, ParseErrorKind};
pub use lexer::{Continuation, Gap, Lexer, Span, Token, TokenKind};
pub use parser::MAX_BLOCK_DEPTH;

/// Whether a directive takes the place of others from a file or snippet. It ends at the end of
/// its line, so that a global block can follow, which is not a part of it.
fn is_include_name(name: &str) -> bool {
    matches!(name, "include" | "use")
}

/// Whether the text is a letter followed by letters, digits, `_` and `-`.
fn is_identifier(text: &str) -> bool {
    text.starts_with(char::is_alphabetic)
        && text
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
}

/// The name of the variable if the whole text of an operand is one, as in `{{request.host}}`.
/// Other text with braces, such as the pattern `^a{{2}}`, has no variable.
fn placeholder_name(text: &str) -> Option<&str> {
    let name = text.strip_prefix("{{")?.strip_suffix("}}")?.trim();
    let is_name = name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '.')
        && name.contains('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    is_name.then_some(name)
}
