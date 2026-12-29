//! What a `ferric.conf` file contains.

mod display;

use std::collections::HashMap;
use std::net::IpAddr;
use std::str::FromStr;

use crate::error::ParseError;
use crate::lexer::{Lexer, Span};
use crate::parser::{Parser, is_include_name};

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub statements: Vec<Statement>,
    /// The comment after each statement on its last line, by the index of the statement.
    pub trailing_comments: HashMap<usize, String>,
    /// How many blank lines are before a statement, by its index. Statements without any are
    /// not in here.
    pub blank_lines_before: HashMap<usize, usize>,
}

impl FromStr for Config {
    type Err = ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut lexer = Lexer::new(text);
        let mut tokens = Vec::new();
        while let Some(token) = lexer.next_token()? {
            tokens.push(token);
        }
        Parser::new(tokens, lexer.position()).parse_config()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Statement {
    Directive(Directive),
    /// Only at the top level.
    HostBlock(HostBlock),
    MatchBlock(MatchBlock),
    GlobalBlock(Block),
    SnippetBlock(SnippetBlock),
    /// A comment on its own lines, with its `#`.
    Comment(String, Span),
}

impl Statement {
    /// Whether a semicolon has to be written between this statement and those `following` it.
    /// Without it, a directive would take a global block after it, and its name could be a host
    /// of a host block after it.
    #[must_use]
    pub fn needs_semicolon_before<'a>(
        &self,
        following: impl IntoIterator<Item = &'a Self>,
    ) -> bool {
        let directive = match self {
            Self::Directive(directive) => directive,
            Self::HostBlock(_)
            | Self::MatchBlock(_)
            | Self::GlobalBlock(_)
            | Self::SnippetBlock(_)
            | Self::Comment(..) => return false,
        };
        if directive.block.is_some() {
            return false;
        }
        let mut has_comment_behind = directive.trailing_comment.is_some();
        for statement in following {
            match statement {
                Self::Comment(..) => has_comment_behind = true,
                Self::GlobalBlock(_) => {
                    return !has_comment_behind && !is_include_name(&directive.name);
                }
                Self::HostBlock(_) => return directive.args.is_empty(),
                Self::Directive(_) | Self::MatchBlock(_) | Self::SnippetBlock(_) => return false,
            }
        }
        false
    }

    fn trailing_comment(&self) -> Option<&str> {
        match self {
            Self::Directive(directive) => directive.trailing_comment.as_deref(),
            Self::HostBlock(block) => block.trailing_comment.as_deref(),
            Self::MatchBlock(block) => block.trailing_comment.as_deref(),
            Self::SnippetBlock(block) => block.trailing_comment.as_deref(),
            Self::GlobalBlock(_) | Self::Comment(..) => None,
        }
    }
}

/// A setting, such as `root "/srv" { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<Value>,
    pub block: Option<Block>,
    pub span: Span,
    pub trailing_comment: Option<String>,
}

/// A named condition, which is met if all of its expressions are:
///
/// ```ferric
/// match api {
///     request.uri.path ~ "^/api/"
///     request.method in "GET,POST"
/// }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct MatchBlock {
    pub matcher: String,
    pub expr: Vec<MatcherExpression>,
    pub span: Span,
    pub trailing_comment: Option<String>,
}

/// The settings of one or several hosts.
#[derive(Debug, Clone, PartialEq)]
pub struct HostBlock {
    pub hosts: Vec<HostPattern>,
    pub block: Block,
    pub span: Span,
    pub trailing_comment: Option<String>,
}

/// Directives that other blocks can use by name.
#[derive(Debug, Clone, PartialEq)]
pub struct SnippetBlock {
    pub name: String,
    pub block: Block,
    pub span: Span,
    pub trailing_comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub statements: Vec<Statement>,
    /// The position of the `{`.
    pub span: Span,
    /// As in [`Config`].
    pub trailing_comments: HashMap<usize, String>,
    /// As in [`Config`].
    pub blank_lines_before: HashMap<usize, usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String, Span),
    Integer(i64, Span),
    Float(f64, Span),
    Boolean(bool, Span),
    /// Text with variables, such as `"{{app.root}}/www"`.
    InterpolatedString(Vec<StringPart>, Span),
}

impl Value {
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::String(_, span)
            | Self::Integer(_, span)
            | Self::Float(_, span)
            | Self::Boolean(_, span)
            | Self::InterpolatedString(_, span) => *span,
        }
    }

    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(text, _) => Some(text),
            Self::Integer(..)
            | Self::Float(..)
            | Self::Boolean(..)
            | Self::InterpolatedString(..) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StringPart {
    Literal(String),
    /// The name of a variable, split at its dots.
    Expression(Vec<String>),
}

impl StringPart {
    /// The part as it is written between quotes, but without escapes.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::Literal(text) => text.clone(),
            Self::Expression(path) => format!("{{{{{}}}}}", path.join(".")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostLabels {
    /// A name, split at its dots. The first label can be `*`.
    Hostname(Vec<String>),
    IpAddr(IpAddr),
    /// Any host.
    Wildcard,
}

impl HostLabels {
    /// The host without the brackets of an IPv6 address.
    #[must_use]
    pub fn as_str(&self) -> String {
        match self {
            Self::Hostname(labels) => labels.join("."),
            Self::IpAddr(ip) => ip.to_string(),
            Self::Wildcard => "*".to_string(),
        }
    }
}

/// A host of a [`HostBlock`], such as `http *.example.com:8080`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPattern {
    pub labels: HostLabels,
    pub port: Option<u16>,
    pub protocol: Option<String>,
    pub span: Span,
}

impl HostPattern {
    /// The host and its port, without the brackets of an IPv6 address.
    #[must_use]
    pub fn as_str(&self) -> String {
        let host = self.labels.as_str();
        match self.port {
            Some(port) => format!("{host}:{port}"),
            None => host,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct MatcherExpression {
    pub left: Operand,
    pub op: Operator,
    pub right: Operand,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    /// The name of a variable, split at its dots.
    Identifier(Vec<String>, Span),
    String(String, Span),
    Integer(i64, Span),
    Float(f64, Span),
}

impl Operand {
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Identifier(_, span)
            | Self::String(_, span)
            | Self::Integer(_, span)
            | Self::Float(_, span) => *span,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    /// `==`
    Eq,
    /// `!=`
    NotEq,
    /// `~`
    Regex,
    /// `!~`
    NotRegex,
    /// `in`
    In,
}

impl Operator {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::NotEq => "!=",
            Self::Regex => "~",
            Self::NotRegex => "!~",
            Self::In => "in",
        }
    }
}
