//! What a `ferric.conf` file contains.

mod display;
mod layout;

use std::net::IpAddr;

use crate::is_include_name;
use crate::lexer::Span;

#[derive(Debug, Clone, PartialEq)]
pub struct Config {
    pub statements: Vec<ListedStatement>,
}

/// A statement in the list of a file or a block, with what is written around it.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedStatement {
    pub statement: Statement,
    /// The comment after the statement on its last line.
    pub trailing_comment: Option<String>,
    pub blank_lines_before: usize,
}

impl From<Statement> for ListedStatement {
    fn from(statement: Statement) -> Self {
        Self {
            statement,
            trailing_comment: None,
            blank_lines_before: 0,
        }
    }
}

impl ListedStatement {
    /// Whether a semicolon has to be written between this statement and those `following` it.
    /// Without it, a directive would take a global block after it, and its name could be a host
    /// of a host block after it.
    #[must_use]
    pub fn needs_semicolon_before<'a>(
        &self,
        following: impl IntoIterator<Item = &'a Self>,
    ) -> bool {
        let directive = match &self.statement {
            Statement::Directive(directive) => directive,
            Statement::HostBlock(_)
            | Statement::MatchBlock(_)
            | Statement::GlobalBlock(_)
            | Statement::SnippetBlock(_)
            | Statement::Comment(..) => return false,
        };
        if directive.block.is_some() {
            return false;
        }
        let mut has_comment_behind = self.trailing_comment.is_some();
        for listed in following {
            match &listed.statement {
                Statement::Comment(..) => has_comment_behind = true,
                Statement::GlobalBlock(_) => {
                    return !has_comment_behind && !is_include_name(&directive.name);
                }
                Statement::HostBlock(_) => return directive.args.is_empty(),
                Statement::Directive(_) | Statement::MatchBlock(_) | Statement::SnippetBlock(_) => {
                    return false;
                }
            }
        }
        false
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

/// A setting, such as `root "/srv" { ... }`.
#[derive(Debug, Clone, PartialEq)]
pub struct Directive {
    pub name: String,
    pub args: Vec<Value>,
    pub block: Option<Block>,
    pub span: Span,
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
}

/// The settings of one or several hosts.
#[derive(Debug, Clone, PartialEq)]
pub struct HostBlock {
    pub hosts: Vec<HostPattern>,
    pub block: Block,
    pub span: Span,
}

/// Directives that other blocks can use by name.
#[derive(Debug, Clone, PartialEq)]
pub struct SnippetBlock {
    pub name: String,
    pub block: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub statements: Vec<ListedStatement>,
    /// The position of the `{`.
    pub span: Span,
}

/// A decimal number. Infinity and NaN have no form in a file.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FiniteFloat(f64);

impl FiniteFloat {
    #[must_use]
    pub fn new(number: f64) -> Option<Self> {
        number.is_finite().then_some(Self(number))
    }

    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    String(String, Span),
    Integer(i64, Span),
    Float(FiniteFloat, Span),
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
    #[must_use]
    pub fn to_unescaped_source(&self) -> String {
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
    #[must_use]
    pub fn to_text_without_brackets(&self) -> String {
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
    /// Without the brackets of an IPv6 address.
    #[must_use]
    pub fn to_host_and_port(&self) -> String {
        let host = self.labels.to_text_without_brackets();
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
    /// The name of a variable in quotes and braces, as in `"{{request.host}}"`, split at its dots.
    Placeholder(Vec<String>, Span),
    String(String, Span),
    Integer(i64, Span),
    Float(FiniteFloat, Span),
}

impl Operand {
    #[must_use]
    pub const fn span(&self) -> Span {
        match self {
            Self::Identifier(_, span)
            | Self::Placeholder(_, span)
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
