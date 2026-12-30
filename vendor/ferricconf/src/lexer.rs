//! Splits the text of a `ferric.conf` file into tokens.

use std::str::Chars;

use crate::ast::Operator;
use crate::error::{ParseError, ParseErrorKind};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TokenKind {
    Identifier,
    /// An integer, or the part of a decimal number before its point.
    Number,
    StringQuoted,
    /// A string such as `r"^/api\."`, in which a backslash is an ordinary character.
    StringRaw,
    /// Text without quotes.
    StringBare,
    Boolean,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Semicolon,
    Operator(Operator),
    Match,
    Snippet,
    /// `{{`
    InterpStart,
    /// `}}`
    InterpEnd,
    /// A comment on a line without other tokens before it.
    Comment,
    /// A comment behind other tokens of its line.
    TrailingComment,
    /// The end of the file. The lexer returns no token there, but the parser needs one.
    Eof,
}

impl TokenKind {
    pub(crate) const fn is_comment(self) -> bool {
        match self {
            Self::Comment | Self::TrailingComment => true,
            Self::Identifier
            | Self::Number
            | Self::StringQuoted
            | Self::StringRaw
            | Self::StringBare
            | Self::Boolean
            | Self::LBrace
            | Self::RBrace
            | Self::LBracket
            | Self::RBracket
            | Self::Semicolon
            | Self::Operator(_)
            | Self::Match
            | Self::Snippet
            | Self::InterpStart
            | Self::InterpEnd
            | Self::Eof => false,
        }
    }
}

/// A position in a file. Both numbers start at 1.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Span {
    pub line: usize,
    /// Counts characters, not bytes.
    pub column: usize,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokenKind,
    /// The text of an identifier, number, string, boolean, keyword or comment. It is without
    /// quotes and escapes, and empty for other tokens.
    pub lexeme: String,
    /// The byte offsets in `lexeme` of the braces that are written as `\{`, in ascending order.
    /// No variable starts with them.
    pub escaped_braces: Vec<usize>,
    pub span: Span,
    /// The bytes in the text before this token.
    pub offset: usize,
    pub gap: Gap,
    /// The backslashes at line ends between this token and the one before it.
    pub continuations: Vec<Continuation>,
    /// Whether a comma separates this token from the one before it. The lexer skips commas,
    /// but a host after one starts a new pattern.
    pub had_comma: bool,
}

/// A backslash at the end of a line, which joins it with the next one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Continuation {
    /// The comment behind the backslash, with its `#`, and its position.
    pub comment: Option<(String, Span)>,
}

/// The whitespace between a token and the token or comma before it.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Gap {
    None,
    /// A backslash at the end of a line joins it with the next one.
    SameLine,
    NewLine {
        blank_lines: usize,
    },
}

impl Gap {
    pub(crate) const fn is_none(self) -> bool {
        match self {
            Self::None => true,
            Self::SameLine | Self::NewLine { .. } => false,
        }
    }

    pub(crate) const fn has_newline(self) -> bool {
        match self {
            Self::NewLine { .. } => true,
            Self::None | Self::SameLine => false,
        }
    }

    pub(crate) const fn blank_lines(self) -> usize {
        match self {
            Self::NewLine { blank_lines } => blank_lines,
            Self::None | Self::SameLine => 0,
        }
    }
}

#[derive(Clone)]
struct Cursor<'a> {
    rest: Chars<'a>,
    position: Span,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<char> {
        self.rest.clone().next()
    }

    fn peek_second(&self) -> Option<char> {
        self.rest.clone().nth(1)
    }

    fn advance(&mut self) -> Option<char> {
        let character = self.rest.next()?;
        // The two characters of a Windows line end are one line end.
        if is_line_end(character) && (character, self.peek()) != ('\r', Some('\n')) {
            self.position.line += 1;
            self.position.column = 1;
        } else {
            self.position.column += 1;
        }
        Some(character)
    }

    fn advance_if(&mut self, is_wanted: impl FnOnce(char) -> bool) -> Option<char> {
        if is_wanted(self.peek()?) {
            self.advance()
        } else {
            None
        }
    }

    fn take_while(&mut self, is_wanted: impl Fn(char) -> bool) -> String {
        std::iter::from_fn(|| self.advance_if(&is_wanted)).collect()
    }

    fn skip_while(&mut self, is_wanted: impl Fn(char) -> bool) {
        while self.advance_if(&is_wanted).is_some() {}
    }
}

#[derive(Copy, Clone)]
struct PreviousToken {
    kind: TokenKind,
    line: usize,
}

pub struct Lexer<'a> {
    text: &'a str,
    cursor: Cursor<'a>,
    /// The last token that is not a comment.
    previous: Option<PreviousToken>,
    /// Whether there was a comma since the last token that is not a comment.
    has_pending_comma: bool,
    /// The line continuations since the last token.
    pending_continuations: Vec<Continuation>,
    /// The `escaped_braces` of the string that is read.
    escaped_braces: Vec<usize>,
}

impl<'a> Lexer<'a> {
    #[must_use]
    pub fn new(text: &'a str) -> Self {
        Self {
            text,
            cursor: Cursor {
                rest: text.chars(),
                position: Span { line: 1, column: 1 },
            },
            previous: None,
            has_pending_comma: false,
            pending_continuations: Vec::new(),
            escaped_braces: Vec::new(),
        }
    }

    /// The position of the next character.
    pub(crate) const fn position(&self) -> Span {
        self.cursor.position
    }

    /// The bytes before the next character.
    pub(crate) fn offset(&self) -> usize {
        self.text.len() - self.cursor.rest.as_str().len()
    }

    /// The line continuations behind the last token.
    #[must_use]
    pub fn take_continuations(&mut self) -> Vec<Continuation> {
        std::mem::take(&mut self.pending_continuations)
    }

    /// Returns `None` at the end of the text.
    ///
    /// # Errors
    ///
    /// Returns an error for a character that no token starts with, a comma at the start of a
    /// line, an unknown escape sequence, and a string without an end. The lexer can't go on after an error.
    pub fn next_token(&mut self) -> Result<Option<Token>, ParseError> {
        loop {
            let gap = self.skip_whitespace();
            let span = self.cursor.position;
            let offset = self.offset();
            let Some(first) = self.cursor.peek() else {
                return Ok(None);
            };
            // Some editors start a file with a byte order mark.
            let is_byte_order_mark = first == '\u{feff}' && (span.line, span.column) == (1, 1);
            if first == ',' && (gap.has_newline() || self.previous.is_none()) {
                return Err(ParseErrorKind::CommaAtLineStart.at(span));
            }
            if first == ',' || is_byte_order_mark {
                self.cursor.advance();
                self.has_pending_comma |= first == ',';
                continue;
            }

            let (kind, lexeme) = if first == '#' {
                self.read_comment(gap)
            } else {
                self.read_token(first, gap)?
            };
            let is_comment = kind.is_comment();
            if !is_comment {
                self.previous = Some(PreviousToken {
                    kind,
                    line: span.line,
                });
            }
            return Ok(Some(Token {
                kind,
                lexeme,
                escaped_braces: std::mem::take(&mut self.escaped_braces),
                span,
                offset,
                gap,
                continuations: std::mem::take(&mut self.pending_continuations),
                had_comma: !is_comment && std::mem::take(&mut self.has_pending_comma),
            }));
        }
    }

    fn skip_whitespace(&mut self) -> Gap {
        let mut line_ends: usize = 0;
        let mut gap = Gap::None;
        loop {
            let mut line = self.cursor.position.line;
            while let Some(character) = self.cursor.advance_if(char::is_whitespace) {
                line_ends += self.cursor.position.line - line;
                line = self.cursor.position.line;
                gap = if gap.has_newline() || is_line_end(character) {
                    Gap::NewLine {
                        blank_lines: line_ends.saturating_sub(1),
                    }
                } else {
                    Gap::SameLine
                };
            }
            if !self.skip_line_continuation() {
                return gap;
            }
            if gap.is_none() {
                gap = Gap::SameLine;
            }
        }
    }

    /// Skips a backslash at the end of a line, which can have a comment behind it, together
    /// with the end of the line.
    fn skip_line_continuation(&mut self) -> bool {
        let mut cursor = self.cursor.clone();
        if cursor.advance_if(|c| c == '\\').is_none() {
            return false;
        }
        cursor.skip_while(|c| c.is_whitespace() && !is_line_end(c));
        let span = cursor.position;
        let comment =
            (cursor.peek() == Some('#')).then(|| (cursor.take_while(|c| !is_line_end(c)), span));
        let line_end = cursor.advance_if(is_line_end);
        if line_end == Some('\r') {
            cursor.advance_if(|c| c == '\n');
        }
        if line_end.is_some() {
            self.cursor = cursor;
            self.pending_continuations.push(Continuation { comment });
        }
        line_end.is_some()
    }

    fn read_comment(&mut self, gap: Gap) -> (TokenKind, String) {
        let line = self.cursor.position.line;
        let is_behind_token =
            !gap.has_newline() && self.previous.is_some_and(|previous| previous.line == line);
        let text = self.cursor.take_while(|c| !is_line_end(c));
        let kind = if is_behind_token {
            TokenKind::TrailingComment
        } else {
            TokenKind::Comment
        };
        (kind, text)
    }

    /// Reads the token that starts with `first`, which is the next character.
    fn read_token(&mut self, first: char, gap: Gap) -> Result<(TokenKind, String), ParseError> {
        let span = self.cursor.position;
        let second = self.cursor.peek_second();

        if let Some((kind, length)) = symbol(first, second) {
            for _ in 0..length {
                self.cursor.advance();
            }
            return Ok((kind, String::new()));
        }
        if first == '"' {
            return Ok((TokenKind::StringQuoted, self.read_quoted_string(span)?));
        }
        if first == 'r' && second == Some('"') {
            self.cursor.advance();
            return Ok((TokenKind::StringRaw, self.read_raw_string(span)?));
        }
        let is_signed = matches!(first, '-' | '+') && second.is_some_and(|c| c.is_ascii_digit());
        if first.is_ascii_digit() || is_signed {
            self.cursor.advance();
            let digits = self.cursor.take_while(|c| c.is_ascii_digit());
            return Ok((TokenKind::Number, format!("{first}{digits}")));
        }
        let can_be_bare_string = !gap.has_newline()
            && self
                .previous
                .is_some_and(|previous| can_precede_bare_string(previous.kind));
        if can_be_bare_string {
            if is_bare_string_character(first) {
                let text = self.cursor.take_while(is_bare_string_character);
                let kind = match text.as_str() {
                    "true" | "false" => TokenKind::Boolean,
                    _ => TokenKind::StringBare,
                };
                return Ok((kind, text));
            }
        } else if first == '*' {
            self.cursor.advance();
            return Ok((TokenKind::StringBare, first.to_string()));
        }
        if first.is_alphabetic() {
            let name = self
                .cursor
                .take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '-'));
            let kind = match name.as_str() {
                "match" => TokenKind::Match,
                "snippet" => TokenKind::Snippet,
                "true" | "false" => TokenKind::Boolean,
                "in" => TokenKind::Operator(Operator::In),
                _ => TokenKind::Identifier,
            };
            return Ok((kind, name));
        }
        Err(ParseErrorKind::UnexpectedCharacter(first).at(span))
    }

    /// Reads a string from its opening quote on. `start` is the position for errors.
    fn read_quoted_string(&mut self, start: Span) -> Result<String, ParseError> {
        self.cursor.advance();
        let mut text = String::new();
        loop {
            let span = self.cursor.position;
            match self.cursor.advance() {
                None => return Err(ParseErrorKind::UnterminatedString.at(start)),
                Some('"') => return Ok(text),
                Some('\\') => {
                    let character = self.read_escaped_character(span)?;
                    if character == '{' {
                        self.escaped_braces.push(text.len());
                    }
                    text.push(character);
                }
                Some(character) => text.push(character),
            }
        }
    }

    /// Reads what follows the backslash at `span`.
    fn read_escaped_character(&mut self, span: Span) -> Result<char, ParseError> {
        match self.cursor.advance() {
            Some('n') => Ok('\n'),
            Some('r') => Ok('\r'),
            Some('t') => Ok('\t'),
            Some(character @ ('\\' | '"' | '{')) => Ok(character),
            other => Err(ParseErrorKind::InvalidEscapeSequence(other).at(span)),
        }
    }

    /// Reads a raw string from its opening quote on. `start` is the position for errors.
    fn read_raw_string(&mut self, start: Span) -> Result<String, ParseError> {
        self.cursor.advance();
        let text = self.cursor.take_while(|c| c != '"');
        if self.cursor.advance().is_none() {
            return Err(ParseErrorKind::UnterminatedString.at(start));
        }
        Ok(text)
    }
}

/// The token that is written with one or two characters which can't start another token, and
/// how many characters it has.
const fn symbol(first: char, second: Option<char>) -> Option<(TokenKind, usize)> {
    Some(match (first, second) {
        ('{', Some('{')) => (TokenKind::InterpStart, 2),
        ('}', Some('}')) => (TokenKind::InterpEnd, 2),
        ('=', Some('=')) => (TokenKind::Operator(Operator::Eq), 2),
        ('!', Some('=')) => (TokenKind::Operator(Operator::NotEq), 2),
        ('!', Some('~')) => (TokenKind::Operator(Operator::NotRegex), 2),
        ('~', _) => (TokenKind::Operator(Operator::Regex), 1),
        ('{', _) => (TokenKind::LBrace, 1),
        ('}', _) => (TokenKind::RBrace, 1),
        ('[', _) => (TokenKind::LBracket, 1),
        (']', _) => (TokenKind::RBracket, 1),
        (';', _) => (TokenKind::Semicolon, 1),
        _ => return None,
    })
}

const fn is_line_end(character: char) -> bool {
    matches!(character, '\n' | '\r')
}

const fn is_bare_string_character(character: char) -> bool {
    !character.is_whitespace()
        && !matches!(character, '{' | '}' | '"' | '#' | '[' | ']' | ',' | ';')
}

/// Whether text without quotes can come after a token on the same line. It can't start a
/// statement, where it would look like a host.
const fn can_precede_bare_string(kind: TokenKind) -> bool {
    match kind {
        TokenKind::Identifier
        | TokenKind::Number
        | TokenKind::StringQuoted
        | TokenKind::StringRaw
        | TokenKind::StringBare
        | TokenKind::Boolean
        | TokenKind::Operator(_)
        | TokenKind::LBracket
        | TokenKind::RBracket
        | TokenKind::InterpEnd => true,
        TokenKind::LBrace
        | TokenKind::RBrace
        | TokenKind::Semicolon
        | TokenKind::Match
        | TokenKind::Snippet
        | TokenKind::InterpStart
        | TokenKind::Comment
        | TokenKind::TrailingComment
        | TokenKind::Eof => false,
    }
}
