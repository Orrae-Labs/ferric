//! Builds a [`Config`] from tokens. Each rule of the grammar has its own function.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ast::{
    Block, Config, Directive, HostBlock, HostLabels, HostPattern, MatchBlock, MatcherExpression,
    Operand, Operator, SnippetBlock, Statement, StringPart, Value,
};
use crate::error::{ParseError, ParseErrorKind};
use crate::lexer::{Span, Token, TokenKind};

/// How deep blocks can be nested.
///
/// The parser, and each reader of its result, needs stack space for every level.
pub const MAX_BLOCK_DEPTH: usize = 100;

enum ParsedNumber {
    Integer(i64),
    Float(f64),
}

/// The statements of a file or a block.
#[derive(Default)]
struct StatementList {
    statements: Vec<Statement>,
    trailing_comments: HashMap<usize, String>,
    blank_lines_before: HashMap<usize, usize>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Parser {
    tokens: std::vec::IntoIter<Token>,
    /// Stands for all tokens after the last one.
    end: Token,
    /// How many blocks the next token is in.
    depth: usize,
    /// No host block starts while there are more tokens than this, as an earlier lookahead
    /// showed.
    max_tokens_at_host_block: usize,
}

impl Parser {
    /// `end` is the position after the last token.
    pub(crate) fn new(tokens: Vec<Token>, end: Span) -> Self {
        Self {
            tokens: tokens.into_iter(),
            end: Token {
                kind: TokenKind::Eof,
                lexeme: String::new(),
                span: end,
                had_whitespace: true,
                had_newline: true,
                had_comma: false,
                blank_lines: 0,
            },
            depth: 0,
            max_tokens_at_host_block: usize::MAX,
        }
    }

    pub(crate) fn parse_config(mut self) -> Result<Config, ParseError> {
        let list = self.parse_statements(TokenKind::Eof)?;
        Ok(Config {
            statements: list.statements,
            trailing_comments: list.trailing_comments,
            blank_lines_before: list.blank_lines_before,
        })
    }

    fn peek(&self) -> &Token {
        self.tokens.as_slice().first().unwrap_or(&self.end)
    }

    fn take(&mut self) -> Token {
        self.tokens.next().unwrap_or_else(|| self.end.clone())
    }

    fn take_if(&mut self, is_wanted: impl FnOnce(&Token) -> bool) -> Option<Token> {
        if is_wanted(self.peek()) {
            self.tokens.next()
        } else {
            None
        }
    }

    fn check(&self, kind: TokenKind) -> bool {
        self.peek().kind == kind
    }

    fn expect(&mut self, kind: TokenKind) -> Result<Token, ParseError> {
        let token = self.take();
        if token.kind == kind {
            Ok(token)
        } else {
            Err(ParseErrorKind::UnexpectedToken {
                expected: kind,
                found: token.kind,
            }
            .at(token.span))
        }
    }

    /// Returns whether there was a semicolon.
    fn skip_semicolons(&mut self) -> bool {
        let count = self.tokens.len();
        while self
            .take_if(|token| token.kind == TokenKind::Semicolon)
            .is_some()
        {}
        self.tokens.len() < count
    }

    fn take_comment(&mut self) -> Option<Statement> {
        let token = self.take_if(is_comment)?;
        Some(Statement::Comment(token.lexeme, token.span))
    }

    /// Reads the statements up to the token `end`, which stays.
    fn parse_statements(&mut self, end: TokenKind) -> Result<StatementList, ParseError> {
        let mut list = StatementList::default();
        let mut possible_host = None;
        loop {
            if self.skip_semicolons() {
                possible_host = None;
            }
            if self.check(end) {
                return Ok(list);
            }
            let blank_lines = self.peek().blank_lines;
            if blank_lines > 0 {
                list.blank_lines_before
                    .insert(list.statements.len(), blank_lines);
            }
            if let Some(comment) = self.take_comment() {
                list.statements.push(comment);
                continue;
            }

            let is_top_level = end == TokenKind::Eof;
            let mut statement = self.parse_statement(is_top_level, &mut list.statements)?;
            if is_host_block(&statement)
                && let Some(error) = possible_host
            {
                return Err(error);
            }
            let is_ended = self.skip_semicolons();
            possible_host = missing_comma(&statement).filter(|_| !is_ended);
            if let Some(comment) = self.take_if(|token| token.kind == TokenKind::TrailingComment) {
                set_trailing_comment(&mut statement, comment.lexeme.clone());
                list.trailing_comments
                    .insert(list.statements.len(), comment.lexeme);
            }
            list.statements.push(statement);
        }
    }

    /// Comments inside of the statement that it has no place for go to `comments`.
    fn parse_statement(
        &mut self,
        is_top_level: bool,
        comments: &mut Vec<Statement>,
    ) -> Result<Statement, ParseError> {
        let kind = self.peek().kind;
        let span = self.peek().span;
        let can_be_host = can_start_host(kind) && !self.is_at_include();
        if is_top_level && can_be_host && self.is_at_host_block() {
            return Ok(Statement::HostBlock(self.parse_host_block(comments)?));
        }
        match kind {
            TokenKind::Match => Ok(Statement::MatchBlock(self.parse_match_block(comments)?)),
            TokenKind::Identifier => Ok(Statement::Directive(self.parse_directive()?)),
            TokenKind::LBrace => Ok(Statement::GlobalBlock(self.parse_block()?)),
            TokenKind::Snippet => Ok(Statement::SnippetBlock(self.parse_snippet_block()?)),
            TokenKind::Eof => Err(ParseErrorKind::UnexpectedToken {
                expected: TokenKind::RBrace,
                found: kind,
            }
            .at(span)),
            TokenKind::Number
            | TokenKind::StringQuoted
            | TokenKind::StringRaw
            | TokenKind::StringBare
            | TokenKind::Boolean
            | TokenKind::RBrace
            | TokenKind::LBracket
            | TokenKind::RBracket
            | TokenKind::Semicolon
            | TokenKind::Operator(_)
            | TokenKind::InterpStart
            | TokenKind::InterpEnd
            | TokenKind::Comment
            | TokenKind::TrailingComment => {
                Err(ParseErrorKind::ExpectedStatement { found: kind }.at(span))
            }
        }
    }

    fn parse_block(&mut self) -> Result<Block, ParseError> {
        let span = self.expect(TokenKind::LBrace)?.span;
        if self.depth == MAX_BLOCK_DEPTH {
            return Err(ParseErrorKind::BlocksTooDeep.at(span));
        }
        self.depth += 1;
        let list = self.parse_statements(TokenKind::RBrace)?;
        self.expect(TokenKind::RBrace)?;
        self.depth -= 1;
        Ok(Block {
            statements: list.statements,
            span,
            trailing_comments: list.trailing_comments,
            blank_lines_before: list.blank_lines_before,
        })
    }

    fn parse_snippet_block(&mut self) -> Result<SnippetBlock, ParseError> {
        let span = self.expect(TokenKind::Snippet)?.span;
        Ok(SnippetBlock {
            name: self.expect(TokenKind::Identifier)?.lexeme,
            block: self.parse_block()?,
            span,
            trailing_comment: None,
        })
    }

    fn parse_match_block(
        &mut self,
        comments: &mut Vec<Statement>,
    ) -> Result<MatchBlock, ParseError> {
        let span = self.expect(TokenKind::Match)?.span;
        let matcher = self.expect(TokenKind::Identifier)?.lexeme;
        self.expect(TokenKind::LBrace)?;

        let mut expr = Vec::new();
        loop {
            self.skip_semicolons();
            if let Some(comment) = self.take_comment() {
                comments.push(comment);
            } else if self.check(TokenKind::RBrace) {
                break;
            } else {
                expr.push(self.parse_match_expression()?);
            }
        }
        self.expect(TokenKind::RBrace)?;

        Ok(MatchBlock {
            matcher,
            expr,
            span,
            trailing_comment: None,
        })
    }

    fn parse_match_expression(&mut self) -> Result<MatcherExpression, ParseError> {
        let left = self.parse_operand()?;
        let span = left.span();
        let op = self.parse_operator()?;
        // Behind an operator, a name is text. The lexer doesn't know this on the next line.
        let next = self.peek();
        if next.had_newline && next.kind == TokenKind::Identifier {
            return Err(ParseErrorKind::OperandOnNextLine.at(next.span));
        }
        Ok(MatcherExpression {
            left,
            op,
            right: self.parse_operand()?,
            span,
        })
    }

    fn parse_operator(&mut self) -> Result<Operator, ParseError> {
        let token = self.take();
        match token.kind {
            TokenKind::Operator(operator) => Ok(operator),
            TokenKind::StringBare if token.lexeme == "in" => Ok(Operator::In),
            TokenKind::Identifier
            | TokenKind::Number
            | TokenKind::StringQuoted
            | TokenKind::StringRaw
            | TokenKind::StringBare
            | TokenKind::Boolean
            | TokenKind::LBrace
            | TokenKind::RBrace
            | TokenKind::LBracket
            | TokenKind::RBracket
            | TokenKind::Semicolon
            | TokenKind::Match
            | TokenKind::Snippet
            | TokenKind::InterpStart
            | TokenKind::InterpEnd
            | TokenKind::Comment
            | TokenKind::TrailingComment
            | TokenKind::Eof => {
                Err(ParseErrorKind::ExpectedOperator { found: token.kind }.at(token.span))
            }
        }
    }

    fn parse_operand(&mut self) -> Result<Operand, ParseError> {
        let token = self.take();
        let span = token.span;
        match token.kind {
            TokenKind::Identifier => {
                let mut path = vec![token.lexeme];
                while let Some(rest) = self.take_if(is_dotted_rest) {
                    path.extend(split_path(&rest.lexeme));
                }
                Ok(Operand::Identifier(path, span))
            }
            TokenKind::StringBare | TokenKind::StringQuoted | TokenKind::StringRaw => {
                Ok(Operand::String(token.lexeme, span))
            }
            TokenKind::Number => match self.parse_number(&token)? {
                ParsedNumber::Integer(integer) => Ok(Operand::Integer(integer, span)),
                ParsedNumber::Float(number) => Ok(Operand::Float(number, span)),
            },
            TokenKind::Boolean
            | TokenKind::LBrace
            | TokenKind::RBrace
            | TokenKind::LBracket
            | TokenKind::RBracket
            | TokenKind::Semicolon
            | TokenKind::Operator(_)
            | TokenKind::Match
            | TokenKind::Snippet
            | TokenKind::InterpStart
            | TokenKind::InterpEnd
            | TokenKind::Comment
            | TokenKind::TrailingComment
            | TokenKind::Eof => Err(ParseErrorKind::ExpectedOperand { found: token.kind }.at(span)),
        }
    }

    fn parse_directive(&mut self) -> Result<Directive, ParseError> {
        let name = self.expect(TokenKind::Identifier)?;
        let next = self.peek();
        if is_adjacent(next, TokenKind::StringBare) {
            return Err(ParseErrorKind::TextAfterDirectiveName { name: name.lexeme }.at(next.span));
        }
        if next.had_comma && can_start_value(next.kind) {
            return Err(
                ParseErrorKind::CommaAfterDirectiveName { name: name.lexeme }.at(name.span),
            );
        }

        let is_one_line = is_include_name(&name.lexeme);
        let mut args = Vec::new();
        while can_start_value(self.peek().kind) {
            if is_one_line && self.peek().had_newline {
                break;
            }
            // Values can go on in the next line, but not with a host such as `*` or `[::1]`.
            if self.depth == 0 && self.peek().had_newline && self.is_at_host_block() {
                break;
            }
            let next = self.peek();
            if !args.is_empty() && !next.had_whitespace {
                return Err(ParseErrorKind::ValuesNotSeparated.at(next.span));
            }
            args.push(self.parse_value()?);
        }
        let next = self.peek();
        let has_block = next.kind == TokenKind::LBrace && !(is_one_line && next.had_newline);
        if has_block && is_one_line {
            return Err(ParseErrorKind::BlockAfterInclude { name: name.lexeme }.at(next.span));
        }
        if has_block && next.had_newline {
            return Err(ParseErrorKind::BlockOnNextLine { name: name.lexeme }.at(next.span));
        }
        let block = if has_block {
            Some(self.parse_block()?)
        } else {
            None
        };

        Ok(Directive {
            name: name.lexeme,
            args,
            block,
            span: name.span,
            trailing_comment: None,
        })
    }

    fn parse_value(&mut self) -> Result<Value, ParseError> {
        let token = self.take();
        let span = token.span;
        match token.kind {
            TokenKind::StringRaw => {
                let text = self.parse_adjacent_brackets(token.lexeme)?;
                Ok(Value::String(text, span))
            }
            TokenKind::StringBare | TokenKind::StringQuoted => {
                let parts = split_interpolated_string(&token.lexeme, span)?;
                if parts.is_empty() {
                    let text = self.parse_adjacent_brackets(token.lexeme)?;
                    Ok(Value::String(text, span))
                } else {
                    Ok(Value::InterpolatedString(parts, span))
                }
            }
            TokenKind::LBracket => {
                let text = self.parse_bracket(String::new())?;
                let text = self.parse_adjacent_brackets(text)?;
                Ok(Value::String(text, span))
            }
            TokenKind::InterpStart => {
                let path = self.parse_variable()?;
                let parts = vec![StringPart::Expression(path)];
                Ok(Value::InterpolatedString(parts, span))
            }
            TokenKind::Number => self.parse_number_or_address(token),
            TokenKind::Boolean => Ok(Value::Boolean(token.lexeme == "true", span)),
            TokenKind::Identifier
            | TokenKind::LBrace
            | TokenKind::RBrace
            | TokenKind::RBracket
            | TokenKind::Semicolon
            | TokenKind::Operator(_)
            | TokenKind::Match
            | TokenKind::Snippet
            | TokenKind::InterpEnd
            | TokenKind::Comment
            | TokenKind::TrailingComment
            | TokenKind::Eof => Err(ParseErrorKind::ExpectedValue { found: token.kind }.at(span)),
        }
    }

    /// Reads the name of a variable and the `}}` after it.
    fn parse_variable(&mut self) -> Result<Vec<String>, ParseError> {
        let first = self.take();
        if !can_start_variable(first.kind) {
            return Err(ParseErrorKind::ExpectedVariableName { found: first.kind }.at(first.span));
        }
        let mut name = first.lexeme;
        while let Some(rest) = self.take_if(is_adjacent_text) {
            name.push_str(&rest.lexeme);
        }
        self.expect(TokenKind::InterpEnd)?;
        Ok(split_path(&name).collect())
    }

    /// Reads a number, or text that starts with one, such as `192.0.2.1:80`.
    fn parse_number_or_address(&mut self, number: Token) -> Result<Value, ParseError> {
        let span = number.span;
        let next = self.peek();
        if is_adjacent(next, TokenKind::LBracket) {
            return Err(ParseErrorKind::BracketAfterNumber.at(span));
        }
        if is_dotted_rest(next) && fraction_digits(next).is_none() {
            let mut text = number.lexeme;
            while let Some(rest) = self.take_if(|token| is_adjacent(token, TokenKind::StringBare)) {
                text.push_str(&rest.lexeme);
            }
            return Ok(Value::String(text, span));
        }
        match self.parse_number(&number)? {
            ParsedNumber::Integer(integer) => Ok(Value::Integer(integer, span)),
            ParsedNumber::Float(number) => Ok(Value::Float(number, span)),
        }
    }

    /// Reads the fraction that can follow `integer`.
    fn parse_number(&mut self, integer: &Token) -> Result<ParsedNumber, ParseError> {
        let Some(fraction) = self.take_if(|token| fraction_digits(token).is_some()) else {
            let number = integer.lexeme.parse();
            return number
                .map(ParsedNumber::Integer)
                .map_err(|_| ParseErrorKind::InvalidNumber.at(integer.span));
        };
        let text = format!("{}{}", integer.lexeme, fraction.lexeme);
        let number = text.parse().ok().filter(|number: &f64| number.is_finite());
        if let Some(number) = number
            && fraction.lexeme != "."
        {
            Ok(ParsedNumber::Float(number))
        } else {
            Err(ParseErrorKind::InvalidNumber.at(integer.span))
        }
    }

    /// Adds the brackets that follow `text` without whitespace, and the text around
    /// them, for example the `[::1]:8080/path` of `http://[::1]:8080/path`.
    fn parse_adjacent_brackets(&mut self, mut text: String) -> Result<String, ParseError> {
        while self
            .take_if(|token| is_adjacent(token, TokenKind::LBracket))
            .is_some()
        {
            text = self.parse_bracket(text)?;
        }
        Ok(text)
    }

    /// Adds the bracket that was just opened to `text`, and the text that follows it.
    fn parse_bracket(&mut self, mut text: String) -> Result<String, ParseError> {
        text.push('[');
        text.push_str(&self.parse_bracket_content()?);
        text.push(']');
        if let Some(rest) = self.take_if(|token| is_adjacent(token, TokenKind::StringBare)) {
            text.push_str(&rest.lexeme);
        }
        Ok(text)
    }

    /// Reads the text up to a `]`, and this as well.
    fn parse_bracket_content(&mut self) -> Result<String, ParseError> {
        let mut text = String::new();
        loop {
            let token = self.take();
            if token.kind == TokenKind::RBracket {
                return Ok(text);
            }
            if !is_adjacent_text(&token) {
                return Err(ParseErrorKind::UnterminatedBracket.at(token.span));
            }
            text.push_str(&token.lexeme);
        }
    }

    fn parse_host_block(&mut self, comments: &mut Vec<Statement>) -> Result<HostBlock, ParseError> {
        let span = self.peek().span;
        let mut hosts = Vec::new();
        while hosts.is_empty() || can_start_host(self.peek().kind) {
            let next = self.peek();
            if !hosts.is_empty() && !next.had_whitespace && !next.had_comma {
                return Err(ParseErrorKind::HostsNotSeparated.at(next.span));
            }
            hosts.push(self.parse_host_pattern()?);
            while let Some(comment) = self.take_comment() {
                comments.push(comment);
            }
        }
        Ok(HostBlock {
            hosts,
            block: self.parse_block()?,
            span,
            trailing_comment: None,
        })
    }

    fn parse_host_pattern(&mut self) -> Result<HostPattern, ParseError> {
        let span = self.peek().span;
        let mut protocol = None;
        if !self.check(TokenKind::LBracket) {
            let (mut labels, port) = self.parse_host_name()?;
            let next = self.peek();
            let is_protocol = labels.len() == 1
                && port.is_none()
                && next.had_whitespace
                && !next.had_comma
                && can_start_host(next.kind);
            if !is_protocol {
                return Ok(HostPattern {
                    labels: host_labels(labels, span)?,
                    port,
                    protocol,
                    span,
                });
            }
            protocol = labels.pop();
        }

        let host_span = self.peek().span;
        let (labels, port) = if self.check(TokenKind::LBracket) {
            self.parse_ipv6_host()?
        } else {
            let (labels, port) = self.parse_host_name()?;
            (host_labels(labels, host_span)?, port)
        };
        Ok(HostPattern {
            labels,
            port,
            protocol,
            span,
        })
    }

    /// Reads the labels and the port of a host without brackets.
    fn parse_host_name(&mut self) -> Result<(Vec<String>, Option<u16>), ParseError> {
        let first = self.take();
        if !can_start_host(first.kind) || first.lexeme.starts_with(['.', ':']) {
            return Err(ParseErrorKind::InvalidHost.at(first.span));
        }
        let mut text = first.lexeme;
        // The lexer splits a host behind its first label, and behind digits at its start.
        while let Some(rest) = self.take_if(is_adjacent_text) {
            text.push_str(&rest.lexeme);
        }
        let (host, port) = match text.split_once(':') {
            Some((host, port)) => (host, Some(parse_port(port, first.span)?)),
            None => (text.as_str(), None),
        };
        Ok((split_path(host).collect(), port))
    }

    fn parse_ipv6_host(&mut self) -> Result<(HostLabels, Option<u16>), ParseError> {
        let span = self.expect(TokenKind::LBracket)?.span;
        let Ok(address) = self.parse_bracket_content()?.parse::<Ipv6Addr>() else {
            return Err(ParseErrorKind::InvalidIpv6Address.at(span));
        };
        let port = self.take_if(|token| {
            is_adjacent(token, TokenKind::StringBare) || is_adjacent(token, TokenKind::Number)
        });
        let port = match port {
            Some(token) => match token.lexeme.strip_prefix(':') {
                Some(port) => Some(parse_port(port, token.span)?),
                None => return Err(ParseErrorKind::InvalidPort.at(token.span)),
            },
            None => None,
        };
        Ok((HostLabels::IpAddr(IpAddr::V6(address)), port))
    }

    /// Whether an `include` or `use` with a value starts here. Without this, `include a.conf`
    /// before a line with a `{` would be the host `a.conf` with the protocol `include`.
    fn is_at_include(&self) -> bool {
        let [name, value, ..] = self.tokens.as_slice() else {
            return false;
        };
        name.kind == TokenKind::Identifier
            && is_include_name(&name.lexeme)
            && can_start_value(value.kind)
            && value.had_whitespace
            && !value.had_newline
            && !value.had_comma
    }

    /// Whether the statement that starts here is a host block and not a directive.
    fn is_at_host_block(&mut self) -> bool {
        if self.tokens.len() > self.max_tokens_at_host_block {
            return false;
        }
        let tokens_after_hosts = self.count_tokens_after_hosts();
        // Without this, each of many directives without a value would look at all tokens
        // after it.
        self.max_tokens_at_host_block = tokens_after_hosts.unwrap_or(usize::MAX);
        tokens_after_hosts.is_none()
    }

    /// Looks for the first token that can't be between hosts, and returns how many tokens
    /// there are from it on. `None` means that a block follows the hosts.
    fn count_tokens_after_hosts(&self) -> Option<usize> {
        let mut rest = self.tokens.as_slice();
        let mut is_first = true;
        let mut is_in_brackets = false;
        while let Some((token, after)) = rest.split_first() {
            if token.kind == TokenKind::LBrace {
                return None;
            }
            // On another line, a host without a comma before it is in another statement.
            if token.had_newline && !token.had_comma && !is_first && !is_comment(token) {
                return Some(rest.len());
            }
            is_first = false;
            if is_in_brackets {
                is_in_brackets = token.kind != TokenKind::RBracket;
            } else if token.kind == TokenKind::LBracket {
                is_in_brackets = true;
            } else if is_comment(token) {
                // Without a comma, a comment ends the statement, as in
                // `directive # comment` before a host block.
                let comments = after.iter().take_while(|token| is_comment(token)).count();
                let (_, after_comments) = after.split_at_checked(comments)?;
                if after_comments.first().is_some_and(|token| token.had_comma) {
                    rest = after_comments;
                    continue;
                }
                return Some(rest.len());
            } else if !can_start_host(token.kind) {
                return Some(rest.len());
            }
            rest = after;
        }
        Some(0)
    }
}

fn set_trailing_comment(statement: &mut Statement, comment: String) {
    match statement {
        Statement::Directive(directive) => directive.trailing_comment = Some(comment),
        Statement::HostBlock(block) => block.trailing_comment = Some(comment),
        Statement::MatchBlock(block) => block.trailing_comment = Some(comment),
        Statement::SnippetBlock(block) => block.trailing_comment = Some(comment),
        // Only the list that has the statement keeps it.
        Statement::GlobalBlock(_) | Statement::Comment(..) => {}
    }
}

const fn is_host_block(statement: &Statement) -> bool {
    match statement {
        Statement::HostBlock(_) => true,
        Statement::Directive(_)
        | Statement::MatchBlock(_)
        | Statement::GlobalBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(..) => false,
    }
}

/// The error for a directive before a host block, if it could be a host of this block: it has
/// no value and no block, as in `localhost` on the line before `example.com {`.
fn missing_comma(statement: &Statement) -> Option<ParseError> {
    let directive = match statement {
        Statement::Directive(directive) => directive,
        Statement::HostBlock(_)
        | Statement::MatchBlock(_)
        | Statement::GlobalBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(..) => return None,
    };
    let has_only_name = directive.args.is_empty() && directive.block.is_none();
    has_only_name.then(|| {
        ParseErrorKind::NameBeforeHostBlock {
            name: directive.name.clone(),
        }
        .at(directive.span)
    })
}

/// Whether a directive takes the place of others from a file or snippet. It ends at the end of
/// its line, so that a global block can follow, which is not a part of it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn is_include_name(name: &str) -> bool {
    matches!(name, "include" | "use")
}

const fn is_comment(token: &Token) -> bool {
    token.kind.is_comment()
}

/// Whether the token is of `kind` and belongs to the one before it, with neither whitespace
/// nor a comma between them.
fn is_adjacent(token: &Token, kind: TokenKind) -> bool {
    token.kind == kind && !token.had_whitespace && !token.had_comma
}

/// Whether the token is more of the text without quotes before it.
fn is_adjacent_text(token: &Token) -> bool {
    is_adjacent(token, TokenKind::StringBare)
        || is_adjacent(token, TokenKind::Number)
        || is_adjacent(token, TokenKind::Boolean)
}

/// Whether the token is the rest of a name or number that the lexer split at its first dot.
fn is_dotted_rest(token: &Token) -> bool {
    is_adjacent(token, TokenKind::StringBare) && token.lexeme.starts_with('.')
}

/// The digits of a token such as `.25`, which belongs to the number before it.
fn fraction_digits(token: &Token) -> Option<&str> {
    let digits = token.lexeme.strip_prefix('.')?;
    let is_fraction = is_dotted_rest(token) && digits.chars().all(|c| c.is_ascii_digit());
    is_fraction.then_some(digits)
}

const fn can_start_value(kind: TokenKind) -> bool {
    match kind {
        TokenKind::Number
        | TokenKind::StringQuoted
        | TokenKind::StringRaw
        | TokenKind::StringBare
        | TokenKind::Boolean
        | TokenKind::LBracket
        | TokenKind::InterpStart => true,
        TokenKind::Identifier
        | TokenKind::LBrace
        | TokenKind::RBrace
        | TokenKind::RBracket
        | TokenKind::Semicolon
        | TokenKind::Operator(_)
        | TokenKind::Match
        | TokenKind::Snippet
        | TokenKind::InterpEnd
        | TokenKind::Comment
        | TokenKind::TrailingComment
        | TokenKind::Eof => false,
    }
}

const fn can_start_variable(kind: TokenKind) -> bool {
    match kind {
        TokenKind::Identifier | TokenKind::StringBare => true,
        TokenKind::Number
        | TokenKind::StringQuoted
        | TokenKind::StringRaw
        | TokenKind::Boolean
        | TokenKind::LBrace
        | TokenKind::RBrace
        | TokenKind::LBracket
        | TokenKind::RBracket
        | TokenKind::Semicolon
        | TokenKind::Operator(_)
        | TokenKind::Match
        | TokenKind::Snippet
        | TokenKind::InterpStart
        | TokenKind::InterpEnd
        | TokenKind::Comment
        | TokenKind::TrailingComment
        | TokenKind::Eof => false,
    }
}

const fn can_start_host(kind: TokenKind) -> bool {
    match kind {
        TokenKind::Identifier
        | TokenKind::Number
        | TokenKind::StringBare
        | TokenKind::Boolean
        | TokenKind::LBracket => true,
        TokenKind::StringQuoted
        | TokenKind::StringRaw
        | TokenKind::LBrace
        | TokenKind::RBrace
        | TokenKind::RBracket
        | TokenKind::Semicolon
        | TokenKind::Operator(_)
        | TokenKind::Match
        | TokenKind::Snippet
        | TokenKind::InterpStart
        | TokenKind::InterpEnd
        | TokenKind::Comment
        | TokenKind::TrailingComment
        | TokenKind::Eof => false,
    }
}

fn split_path(text: &str) -> impl Iterator<Item = String> {
    text.split('.')
        .filter(|part| !part.is_empty())
        .map(ToString::to_string)
}

fn parse_port(text: &str, span: Span) -> Result<u16, ParseError> {
    text.parse()
        .map_err(|_| ParseErrorKind::InvalidPort.at(span))
}

fn host_labels(labels: Vec<String>, span: Span) -> Result<HostLabels, ParseError> {
    if labels == ["*"] {
        return Ok(HostLabels::Wildcard);
    }
    let is_label = |label: &String| {
        label == "*"
            || label
                .chars()
                .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
    };
    if !labels.iter().all(is_label) {
        return Err(ParseErrorKind::InvalidHost.at(span));
    }
    if let [a, b, c, d] = labels.as_slice() {
        if let (Ok(a), Ok(b), Ok(c), Ok(d)) = (a.parse(), b.parse(), c.parse(), d.parse()) {
            return Ok(HostLabels::IpAddr(IpAddr::V4(Ipv4Addr::new(a, b, c, d))));
        }
        if labels.concat().chars().all(|c| c.is_ascii_digit()) {
            return Err(ParseErrorKind::InvalidIpv4Address.at(span));
        }
    }
    Ok(HostLabels::Hostname(labels))
}

/// Splits text at its variables. The result is empty if it has none.
fn split_interpolated_string(text: &str, span: Span) -> Result<Vec<StringPart>, ParseError> {
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some((literal, variable)) = rest.split_once("{{") {
        let Some((path, after)) = variable.split_once("}}") else {
            return Err(ParseErrorKind::UnterminatedVariable(format!("{{{{{variable}")).at(span));
        };
        if !literal.is_empty() {
            parts.push(StringPart::Literal(literal.to_string()));
        }
        let path = path.trim().split('.').map(ToString::to_string).collect();
        parts.push(StringPart::Expression(path));
        rest = after;
    }
    if !parts.is_empty() && !rest.is_empty() {
        parts.push(StringPart::Literal(rest.to_string()));
    }
    Ok(parts)
}
