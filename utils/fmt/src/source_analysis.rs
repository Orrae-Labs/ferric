use std::collections::{HashMap, HashSet};

use ferricconf::{Lexer, Span, TokenKind};

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourceAnalysis<'a> {
    text: &'a str,
    /// Positions `(line, column)` of raw strings (1-indexed).
    raw_positions: HashSet<(usize, usize)>,
    /// The byte offsets of names in `text`, by their position.
    name_offsets: HashMap<(usize, usize), usize>,
}

impl<'a> SourceAnalysis<'a> {
    /// The text from the name at `span` on.
    pub(crate) fn text_from_name(&self, span: Span) -> Option<&'a str> {
        let offset = *self.name_offsets.get(&(span.line, span.column))?;
        self.text.get(offset..)
    }

    pub(crate) fn is_raw(&self, line: usize, column: usize) -> bool {
        self.raw_positions.contains(&(line, column))
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn analyze_input(input: &str) -> SourceAnalysis<'_> {
    let mut raw_positions = HashSet::new();
    let mut name_offsets = HashMap::new();
    let mut lexer = Lexer::new(input);

    // A lexer error ends the scan; the parser reports it separately.
    while let Ok(Some(token)) = lexer.next_token() {
        let position = (token.span.line, token.span.column);
        if token.kind == TokenKind::StringRaw {
            raw_positions.insert(position);
        } else if token.kind == TokenKind::Identifier {
            name_offsets.insert(position, token.offset);
        }
    }

    SourceAnalysis {
        text: input,
        raw_positions,
        name_offsets,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_raw_positions() {
        let input = "root \"/var/www\"\nproxy ~ r\"^/api/v1$\"\n";
        let analysis = analyze_input(input);
        // proxy is on line 2, "r" of r"..." starts at column 9
        assert!(analysis.is_raw(2, 9));
        assert!(!analysis.is_raw(1, 6));
    }
}
