//! Changes of a parsed configuration before it is written or compared.

use std::collections::HashMap;
use std::str::FromStr as _;

use ferricconf::{Block, Config, Statement};

/// Whether `text` is a configuration that equals `config`, except for blank lines.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn reads_back_as(text: &str, mut config: Config) -> bool {
    let Ok(mut read_back) = Config::from_str(text) else {
        return false;
    };
    for config in [&mut config, &mut read_back] {
        config.blank_lines_before.clear();
        for block in config.statements.iter_mut().filter_map(child_block) {
            clear_blank_lines(block);
        }
    }
    read_back == config
}

fn clear_blank_lines(block: &mut Block) {
    block.blank_lines_before.clear();
    for child in block.statements.iter_mut().filter_map(child_block) {
        clear_blank_lines(child);
    }
}

/// Sorts the directives in blocks by name. Statements stay on their side of a `use` or
/// `include`, because of a repeated directive the last one counts, also if one of them is from
/// a snippet. For the same reason, repeated directives keep their order.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn sort_directives(config: &mut Config) {
    for block in config.statements.iter_mut().filter_map(child_block) {
        sort_block(block);
    }
}

fn sort_block(block: &mut Block) {
    for child in block.statements.iter_mut().filter_map(child_block) {
        sort_block(child);
    }

    let mut section = 0;
    let mut sorted = Vec::with_capacity(block.statements.len());
    for (index, statement) in std::mem::take(&mut block.statements)
        .into_iter()
        .enumerate()
    {
        let is_boundary = is_expanded_in_place(&statement);
        section += usize::from(is_boundary);
        sorted.push((section, index, statement));
        section += usize::from(is_boundary);
    }
    sorted.sort_by(|(section, _, statement), (other_section, _, other)| {
        section
            .cmp(other_section)
            .then_with(|| name(statement).cmp(name(other)))
    });

    let new_indexes: HashMap<usize, usize> = sorted
        .iter()
        .enumerate()
        .map(|(new_index, (_, index, _))| (*index, new_index))
        .collect();
    block.trailing_comments = reindex(&mut block.trailing_comments, &new_indexes);
    block.blank_lines_before = reindex(&mut block.blank_lines_before, &new_indexes);
    block.statements = sorted
        .into_iter()
        .map(|(_, _, statement)| statement)
        .collect();
}

/// Moves what belongs to a statement to the new index of the statement.
fn reindex<T>(
    by_index: &mut HashMap<usize, T>,
    new_indexes: &HashMap<usize, usize>,
) -> HashMap<usize, T> {
    by_index
        .drain()
        .filter_map(|(index, entry)| Some((*new_indexes.get(&index)?, entry)))
        .collect()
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

const fn child_block(statement: &mut Statement) -> Option<&mut Block> {
    match statement {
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
        let format = crate::Cli::parse_from(["ferron-fmt"]).format_config();
        crate::formatter::format_config_with_analysis(&config, &format, None)
    }

    // Requirement: `ferron-fmt` writes nothing that means something else, or that Ferron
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

    // Requirement: repeated directives keep their order, and comments their directive.
    #[test]
    fn repeated_directives_keep_their_order() {
        assert_eq!(
            sorted("a.example {\n    root /b # first\n    index a\n\n    root /a # second\n}\n"),
            "a.example {\n    index a\n    root /b # first\n\n    root /a # second\n}\n"
        );
    }

    #[test]
    fn inner_blocks_are_sorted_and_the_top_level_is_not() {
        assert_eq!(
            sorted("root /a\nadmin {\n    b {\n        d 1\n        c 1\n    }\n    a 1\n}\n"),
            "root /a\nadmin {\n    a 1\n    b {\n        c 1\n        d 1\n    }\n}\n"
        );
    }
}
