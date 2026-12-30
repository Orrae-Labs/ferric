use std::fmt;

use crate::lexer::{Span, TokenKind};
use crate::parser::MAX_BLOCK_DEPTH;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub kind: ParseErrorKind,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseErrorKind {
    UnexpectedCharacter(char),
    CommaAtLineStart,
    UnterminatedString,
    /// The character after the backslash, unless the file ends there.
    InvalidEscapeSequence(Option<char>),
    UnexpectedToken {
        expected: TokenKind,
        found: TokenKind,
    },
    /// No statement starts with this token.
    ExpectedStatement {
        found: TokenKind,
    },
    ExpectedOperator {
        found: TokenKind,
    },
    ExpectedOperand {
        found: TokenKind,
    },
    /// Text without quotes that is not on the line of its operator.
    OperandOnNextLine,
    ExpectedValue {
        found: TokenKind,
    },
    ExpectedVariableName {
        found: TokenKind,
    },
    BlocksTooDeep,
    TextAfterDirectiveName {
        name: String,
    },
    /// Only the hosts of a block are a list with commas.
    CommaAfterDirectiveName {
        name: String,
    },
    /// A `{` on the line of an `include` or `use`.
    BlockAfterInclude {
        name: String,
    },
    /// A `{` on the line after a directive, which may start a block of its own.
    BlockOnNextLine {
        name: String,
    },
    /// The name is a directive without a value, or a host without a comma after it.
    NameBeforeHostBlock {
        name: String,
    },
    ValuesNotSeparated,
    HostsNotSeparated,
    BracketAfterNumber,
    UnterminatedBracket,
    /// The text from the `{{` on.
    UnterminatedVariable(String),
    /// Two dots in a row, or one at the start or end of the name of a variable.
    EmptyVariablePart {
        name: String,
    },
    /// The part before the first dot is not an identifier.
    InvalidVariableName {
        name: String,
    },
    InvalidNumber,
    InvalidHost,
    /// Two dots in a row.
    EmptyHostLabel {
        host: String,
    },
    /// Clients send such a name in another form.
    NonAsciiHost {
        host: String,
    },
    /// A `*` that is neither the whole name nor the whole first label.
    MisplacedWildcard {
        host: String,
    },
    InvalidIpv4Address,
    InvalidIpv6Address,
    InvalidPort,
}

impl ParseErrorKind {
    pub(crate) const fn at(self, span: Span) -> ParseError {
        ParseError { kind: self, span }
    }
}

impl std::error::Error for ParseError {}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Parse error at line {}, column {}: {}",
            self.span.line, self.span.column, self.kind
        )
    }
}

fn write_invalid_variable_name(f: &mut fmt::Formatter<'_>, name: &str) -> fmt::Result {
    write!(
        f,
        "{name:?} is not the name of a variable. It must start with a letter, and have only letters, digits, '_' and '-' before the first dot. For braces as text, write \"\\{{{{\" in quotes"
    )
}

impl fmt::Display for ParseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedCharacter(character) => {
                write!(f, "Unexpected character {character:?}")
            }
            Self::CommaAtLineStart => {
                f.write_str("A line can't start with a comma. Put it at the end of the line before")
            }
            Self::UnterminatedString => f.write_str("The string has no closing quote"),
            Self::InvalidEscapeSequence(Some(character)) => {
                write!(f, "Invalid escape sequence \\{character}")
            }
            Self::InvalidEscapeSequence(None) => {
                f.write_str("Invalid escape sequence at end of file")
            }
            Self::UnexpectedToken { expected, found } => {
                write!(f, "Expected {expected}, got {found}")
            }
            Self::ExpectedStatement { found } => {
                write!(f, "Expected a directive or a block, got {found}")
            }
            Self::ExpectedOperator { found } => {
                write!(f, "Expected an operator (==, !=, ~, !~ or in), got {found}")
            }
            Self::ExpectedOperand { found } => {
                write!(f, "Expected a variable, text or a number, got {found}")
            }
            Self::OperandOnNextLine => {
                f.write_str("Text without quotes must be on the line of its operator")
            }
            Self::ExpectedValue { found } => write!(f, "Expected a value, got {found}"),
            Self::ExpectedVariableName {
                found: TokenKind::InterpEnd,
            } => f.write_str(
                "There is no name between '{{' and '}}'. For braces as text, write \"\\{{\" in quotes",
            ),
            Self::ExpectedVariableName { found } => {
                write!(f, "Expected the name of a variable, got {found}")
            }
            Self::BlocksTooDeep => {
                write!(f, "Blocks are nested deeper than {MAX_BLOCK_DEPTH} levels")
            }
            Self::TextAfterDirectiveName { name } => {
                write!(f, "Unexpected text after the name `{name}`")
            }
            Self::CommaAfterDirectiveName { name } => write!(
                f,
                "Unexpected comma after the name `{name}`. Hosts in a list need a block after the last one, and a comma at the end of each line before it"
            ),
            Self::BlockAfterInclude { name } => write!(
                f,
                "`{name}` can't have a block. For a global block after it, put the `{{` on the next line"
            ),
            Self::BlockOnNextLine { name } => write!(
                f,
                "This `{{` is on the line after `{name}`. If the block belongs to `{name}`, put the `{{` on the same line. If it is a block of its own, add a semicolon at the end of the line before it"
            ),
            Self::NameBeforeHostBlock { name } => write!(
                f,
                "`{name}` stands alone before a host block. If it is a host of this block, add a comma after it: `{name},`. If it is a directive, add a semicolon: `{name};`"
            ),
            Self::ValuesNotSeparated => f.write_str("Values must be separated by whitespace"),
            Self::HostsNotSeparated => f.write_str("Hosts must be separated by commas"),
            Self::BracketAfterNumber => {
                f.write_str("A number can't be followed by '[' without whitespace")
            }
            Self::UnterminatedBracket => f.write_str("Expected ']' after the text in brackets"),
            Self::UnterminatedVariable(text) => write!(
                f,
                "Expected '}}}}' after {text:?}. For braces as text, write \"\\{{{{\" in quotes"
            ),
            Self::InvalidVariableName { name } => write_invalid_variable_name(f, name),
            Self::EmptyVariablePart { name } => write!(
                f,
                "The name of the variable `{name}` has an empty part. Write one dot between two parts, and none at the start or the end"
            ),
            Self::InvalidNumber => f.write_str("Invalid number"),
            Self::InvalidHost => f.write_str(
                "Invalid host name. It has labels of letters, digits, '-' and '_', with a dot between two of them",
            ),
            Self::EmptyHostLabel { host } => write!(
                f,
                "The host name `{host}` has two dots in a row. Write one dot between two labels"
            ),
            Self::NonAsciiHost { host } => write!(
                f,
                "The host name `{host}` has characters that are not ASCII, and no request would match it. Write it in the `xn--` form that clients send, such as `xn--mnchen-3ya.example` for `m\u{fc}nchen.example`"
            ),
            Self::MisplacedWildcard { host } => write!(
                f,
                "Unsupported host `{host}`. A `*` can only be the whole name or the whole first label, as in `*.example.com`, which matches every name below `example.com`"
            ),
            Self::InvalidIpv4Address => f.write_str(
                "Invalid IPv4 address. Each of its four numbers is at most 255 and has no zeros before it",
            ),
            Self::InvalidIpv6Address => f.write_str("Invalid IPv6 address"),
            Self::InvalidPort => f.write_str(
                "Invalid port number. Write digits only, for a number that is at most 65535",
            ),
        }
    }
}

impl fmt::Display for TokenKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Identifier => f.write_str("a name"),
            Self::Number => f.write_str("a number"),
            Self::StringQuoted | Self::StringRaw => f.write_str("a string"),
            Self::StringBare => f.write_str("text without quotes"),
            Self::Boolean => f.write_str("a boolean"),
            Self::LBrace => f.write_str("'{'"),
            Self::RBrace => f.write_str("'}'"),
            Self::LBracket => f.write_str("'['"),
            Self::RBracket => f.write_str("']'"),
            Self::Semicolon => f.write_str("';'"),
            Self::Operator(operator) => write!(f, "'{}'", operator.as_str()),
            Self::Match => f.write_str("'match'"),
            Self::Snippet => f.write_str("'snippet'"),
            Self::InterpStart => f.write_str("'{{'"),
            Self::InterpEnd => f.write_str("'}}'"),
            Self::Comment | Self::TrailingComment => f.write_str("a comment"),
            Self::Eof => f.write_str("the end of the file"),
        }
    }
}
