#![no_main]

use std::str::FromStr;

use ferronconf::{Block, Config, Statement};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let Ok(mut config) = Config::from_str(input) else {
        return;
    };
    let text = config.to_string();
    let mut read_back = match Config::from_str(&text) {
        Ok(read_back) => read_back,
        Err(error) => panic!("written text can't be read: {error}\n{text}"),
    };

    // Writing sets its own blank lines.
    for config in [&mut config, &mut read_back] {
        config.blank_lines_before.clear();
        clear_blank_lines(&mut config.statements);
    }
    assert_eq!(
        config, read_back,
        "written text has another meaning:\n{text}"
    );
});

fn clear_blank_lines(statements: &mut [Statement]) {
    for statement in statements {
        if let Some(block) = block_mut(statement) {
            block.blank_lines_before.clear();
            clear_blank_lines(&mut block.statements);
        }
    }
}

fn block_mut(statement: &mut Statement) -> Option<&mut Block> {
    match statement {
        Statement::Directive(directive) => directive.block.as_mut(),
        Statement::HostBlock(host_block) => Some(&mut host_block.block),
        Statement::GlobalBlock(block) => Some(block),
        Statement::SnippetBlock(snippet) => Some(&mut snippet.block),
        Statement::MatchBlock(_) | Statement::Comment(..) => None,
    }
}
