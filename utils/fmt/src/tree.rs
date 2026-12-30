//! Changes of a parsed configuration before it is written or compared.

use std::str::FromStr as _;

use ferricconf::{Block, Config, ListedStatement, Statement};

/// Whether `text` is a configuration that equals `config`, except for its layout.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn reads_back_as(text: &str, config: Config) -> bool {
    Config::from_str(text).is_ok_and(|read_back| read_back.is_equal_except_layout(config))
}

/// Sorts the directives in blocks by name. Statements stay on their side of a `use` or
/// `include`, because of a repeated directive the last one counts, also if one of them is from
/// a snippet. For the same reason, repeated directives keep their order. Comments stay in front
/// of the statement that follows them, or at the end of the block.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn sort_directives(config: &mut Config) {
    for block in config.statements.iter_mut().filter_map(child_block) {
        sort_block(block);
    }
}

/// The comment behind the `{` of `block` on its line, and the statements after it.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn split_brace_comment(block: &Block) -> Option<(&str, &[ListedStatement])> {
    let (first, statements) = block.statements.split_first()?;
    match &first.statement {
        Statement::Comment(text, span) if span.line == block.span.line => Some((text, statements)),
        Statement::Comment(..)
        | Statement::Directive(_)
        | Statement::HostBlock(_)
        | Statement::MatchBlock(_)
        | Statement::GlobalBlock(_)
        | Statement::SnippetBlock(_) => None,
    }
}

fn sort_block(block: &mut Block) {
    for child in block.statements.iter_mut().filter_map(child_block) {
        sort_block(child);
    }

    let mut section = 0;
    let mut sorted = Vec::with_capacity(block.statements.len());
    let mut comments = Vec::new();
    let behind_brace = usize::from(split_brace_comment(block).is_some());
    for listed in block.statements.split_off(behind_brace) {
        if matches!(listed.statement, Statement::Comment(..)) {
            comments.push(listed);
            continue;
        }
        let is_boundary = is_expanded_in_place(&listed.statement);
        section += usize::from(is_boundary);
        sorted.push((section, std::mem::take(&mut comments), listed));
        section += usize::from(is_boundary);
    }
    sorted.sort_by(|(section, _, listed), (other_section, _, other)| {
        section
            .cmp(other_section)
            .then_with(|| name(&listed.statement).cmp(name(&other.statement)))
    });
    for (_, comments_before, listed) in sorted {
        block.statements.extend(comments_before);
        block.statements.push(listed);
    }
    block.statements.extend(comments);
}

/// Whether other directives take the place of the statement.
fn is_expanded_in_place(statement: &Statement) -> bool {
    match statement {
        Statement::Directive(directive) => matches!(directive.name.as_str(), "use" | "include"),
        Statement::GlobalBlock(_) => true,
        Statement::HostBlock(_)
        | Statement::MatchBlock(_)
        | Statement::SnippetBlock(_)
        | Statement::Comment(..) => false,
    }
}

fn name(statement: &Statement) -> &str {
    match statement {
        Statement::Directive(directive) => &directive.name,
        Statement::MatchBlock(block) => &block.matcher,
        Statement::SnippetBlock(block) => &block.name,
        Statement::HostBlock(_) | Statement::GlobalBlock(_) | Statement::Comment(..) => "",
    }
}

const fn child_block(listed: &mut ListedStatement) -> Option<&mut Block> {
    match &mut listed.statement {
        Statement::Directive(directive) => directive.block.as_mut(),
        Statement::HostBlock(host_block) => Some(&mut host_block.block),
        Statement::GlobalBlock(block) => Some(block),
        Statement::SnippetBlock(snippet) => Some(&mut snippet.block),
        Statement::MatchBlock(_) | Statement::Comment(..) => None,
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;

    fn sorted(input: &str) -> String {
        let mut config = Config::from_str(input).unwrap();
        sort_directives(&mut config);
        let format = crate::Cli::parse_from(["ferric-fmt"]).format_config();
        crate::formatter::format_config_with_analysis(&config, &format, None)
    }

    // Requirement: `ferric-fmt` writes nothing that means something else, or that Ferric
    // can't read. Blank lines can change.
    #[test]
    fn a_changed_configuration_does_not_read_back() {
        let input =
            "a.example {\n\n\n    root /b # why\n\n    if m {\n\n        status 1\n    }\n}\n";
        for (text, is_equal) in [
            (input.to_owned(), true),
            (input.replace("\n\n", "\n"), true),
            (input.replace("status 1", "status \"1\""), false),
            (input.replace("why", "how"), false),
            (input.replace("/b", "/c"), false),
            (input.replace("a.example", "a.example b"), false),
            (input.replace("status 1\n    }", "status 1\n"), false),
        ] {
            let config = Config::from_str(input).unwrap();
            assert_eq!(reads_back_as(&text, config), is_equal, "{text}");
        }
    }

    // Requirement: sorting does not change which of several directives counts.
    #[test]
    fn directives_stay_on_their_side_of_a_snippet() {
        for boundary in ["use common", "include common"] {
            let input = format!(
                "a.example {{\n    root /b\n    index a\n    {boundary}\n    root /c\n    cors\n}}\n"
            );
            let output = format!(
                "a.example {{\n    index a\n    root /b\n    {boundary}\n    cors\n    root /c\n}}\n"
            );
            assert_eq!(sorted(&input), output);
        }
    }

    // Requirement: a comment behind a `{` is about the block, not about its first directive.
    #[test]
    fn a_comment_behind_a_brace_does_not_move() {
        assert_eq!(
            sorted("a.example { # Site\n    # Root\n    root /b\n    index a\n}\n"),
            "a.example { # Site\n    index a\n    # Root\n    root /b\n}\n"
        );
    }

    // Requirement: repeated directives keep their order, and comments their directive.
    #[test]
    fn repeated_directives_keep_their_order() {
        assert_eq!(
            sorted("a.example {\n    root /b # first\n    index a\n\n    root /a # second\n}\n"),
            "a.example {\n    index a\n    root /b # first\n\n    root /a # second\n}\n"
        );
    }

    // Requirement: a comment on its own line moves with the statement that follows it, and
    // one at the end of a block stays there.
    #[test]
    fn comments_move_with_the_statement_below_them() {
        for (input, output) in [
            (
                "    # About root\n    # Two lines\n    root /b\n    # About index\n    index a\n    # End\n",
                "    # About index\n    index a\n    # About root\n    # Two lines\n    root /b\n    # End\n",
            ),
            (
                "    root /b\n    # About the snippet\n    use common\n    # About tls\n    tls {\n        # Key\n        key a\n        # Certificate\n        cert b\n        # End of tls\n    }\n    cors\n",
                "    root /b\n    # About the snippet\n    use common\n    cors\n    # About tls\n    tls {\n        # Certificate\n        cert b\n        # Key\n        key a\n        # End of tls\n    }\n",
            ),
            (
                "    root /b\n\n    # About index\n\n    index a\n",
                "    # About index\n\n    index a\n    root /b\n",
            ),
            ("    # Only a comment\n", "    # Only a comment\n"),
        ] {
            let block = |content: &str| format!("a.example {{\n{content}}}\n");
            assert_eq!(sorted(&block(input)), block(output));
            assert_eq!(sorted(&block(output)), block(output));
        }
    }

    #[test]
    fn inner_blocks_are_sorted_and_the_top_level_is_not() {
        assert_eq!(
            sorted("root /a\nadmin {\n    b {\n        d 1\n        c 1\n    }\n    a 1\n}\n"),
            "root /a\nadmin {\n    a 1\n    b {\n        c 1\n        d 1\n    }\n}\n"
        );
    }
}
