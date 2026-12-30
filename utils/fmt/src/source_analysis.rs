use std::collections::{HashMap, HashSet};

use ferricconf::{Continuation, Lexer, Span, TokenKind};

/// What a file has that its parsed form does not tell.
#[derive(Debug, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourceAnalysis {
    /// Positions `(line, column)` of raw strings (1-indexed).
    raw_positions: HashSet<(usize, usize)>,
    quoted_positions: HashSet<(usize, usize)>,
    /// The line continuations before the token at a position.
    continuations: HashMap<(usize, usize), Vec<Continuation>>,
    /// All comments in the order of their text.
    comments: Vec<String>,
}

impl SourceAnalysis {
    pub(crate) fn is_raw(&self, span: Span) -> bool {
        self.raw_positions.contains(&(span.line, span.column))
    }

    pub(crate) fn has_quotes(&self, span: Span) -> bool {
        self.quoted_positions.contains(&(span.line, span.column)) || self.is_raw(span)
    }

    pub(crate) fn continuations_before(&self, span: Span) -> &[Continuation] {
        self.continuations
            .get(&(span.line, span.column))
            .map_or(&[], Vec::as_slice)
    }

    /// Whether both files have the same comments, in any order.
    pub(crate) fn has_comments_of(&self, other: &Self) -> bool {
        self.comments == other.comments
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn analyze_input(input: &str) -> SourceAnalysis {
    let mut analysis = SourceAnalysis::default();
    let mut lexer = Lexer::new(input);

    // A lexer error ends the scan; the parser reports it separately.
    while let Ok(Some(token)) = lexer.next_token() {
        let position = (token.span.line, token.span.column);
        if token.kind == TokenKind::StringRaw {
            analysis.raw_positions.insert(position);
        } else if token.kind == TokenKind::StringQuoted {
            analysis.quoted_positions.insert(position);
        } else if matches!(token.kind, TokenKind::Comment | TokenKind::TrailingComment) {
            analysis.comments.push(token.lexeme);
        }
        let comments = token
            .continuations
            .iter()
            .filter_map(|joined| joined.comment.as_ref());
        analysis
            .comments
            .extend(comments.map(|(text, _)| text.clone()));
        if !token.continuations.is_empty() {
            analysis.continuations.insert(position, token.continuations);
        }
    }
    let at_end = lexer.take_continuations().into_iter();
    analysis
        .comments
        .extend(at_end.filter_map(|joined| Some(joined.comment?.0)));
    analysis.comments.sort_unstable();
    analysis
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_raw_positions() {
        let input = "root \"/var/www\"\nproxy ~ r\"^/api/v1$\"\n";
        let analysis = analyze_input(input);
        // proxy is on line 2, "r" of r"..." starts at column 9
        assert!(analysis.is_raw(Span { line: 2, column: 9 }));
        assert!(!analysis.is_raw(Span { line: 1, column: 6 }));
    }
}
