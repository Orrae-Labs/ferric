use std::sync::Arc;

use ferric_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use typemap_rev::TypeMapKey;

use crate::HttpContext;

const SCRIPT_INDEX_FILES: [(&str, &str); 2] = [(".php", "index.php"), (".cgi", "index.cgi")];
const STATIC_INDEX_FILES: [&str; 3] = ["index.html", "index.htm", "index.xhtml"];

/// The script index files that modules added to the request so far.
struct AddedIndexFiles;

impl TypeMapKey for AddedIndexFiles {
    type Value = Vec<&'static str>;
}

/// Makes the index files of the script `extensions` part of the default of `index`.
///
/// They come before the static ones, and the files that other modules added for the request stay.
/// An `index` directive in the configuration has priority over all of them.
pub fn add_script_index_files<'a>(
    ctx: &mut HttpContext,
    extensions: impl IntoIterator<Item = &'a str>,
) {
    let mut added = match ctx.extensions.remove::<AddedIndexFiles>() {
        Some(added) => added,
        None if ctx.configuration.get_entry("index", false).is_some() => return,
        None => Vec::new(),
    };
    let previous = added.len();
    for extension in extensions {
        let index_file = SCRIPT_INDEX_FILES
            .iter()
            .find(|(script_extension, _)| *script_extension == extension)
            .map(|(_, index_file)| *index_file);
        added.extend(index_file.filter(|index_file| !added.contains(index_file)));
    }
    if added.is_empty() {
        return;
    }
    if added.len() > previous {
        // The order does not depend on the order of the modules and extensions.
        added.sort_by_key(|file| SCRIPT_INDEX_FILES.iter().position(|(_, name)| name == file));
        ctx.configuration.add_layer(Arc::new(index_block(&added)));
    }
    ctx.extensions.insert::<AddedIndexFiles>(added);
}

fn index_block(script_index_files: &[&str]) -> ServerConfigurationBlock {
    let entry = ServerConfigurationDirectiveEntry {
        args: script_index_files
            .iter()
            .chain(&STATIC_INDEX_FILES)
            .map(|name| ServerConfigurationValue::String((*name).to_owned(), None))
            .collect(),
        children: None,
        span: None,
    };
    ServerConfigurationBlock {
        directives: Arc::new(std::iter::once(("index".to_owned(), vec![entry])).collect()),
        ..ServerConfigurationBlock::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn index_files(ctx: &HttpContext) -> Vec<&str> {
        ctx.configuration
            .get_entry("index", false)
            .into_iter()
            .flat_map(|entry| &entry.args)
            .filter_map(|name| name.as_str())
            .collect()
    }

    // Requirement: the files come before the static ones, in an order that does not depend on
    // the order of the extensions.
    #[test]
    fn script_index_files_come_first() {
        let mut ctx = HttpContext::default();
        add_script_index_files(&mut ctx, [".cgi", ".php"]);
        assert_eq!(
            index_files(&ctx),
            [
                "index.php",
                "index.cgi",
                "index.html",
                "index.htm",
                "index.xhtml"
            ]
        );
    }

    // Requirement: with `cgi` and `fcgi` in one scope, a directory can have either index file.
    #[test]
    fn the_files_of_a_second_module_are_added() {
        let mut ctx = HttpContext::default();
        add_script_index_files(&mut ctx, [".cgi"]);
        add_script_index_files(&mut ctx, [".py"]);
        assert_eq!(index_files(&ctx)[..2], ["index.cgi", "index.html"]);
        add_script_index_files(&mut ctx, [".php"]);
        assert_eq!(
            index_files(&ctx)[..3],
            ["index.php", "index.cgi", "index.html"]
        );
    }

    #[test]
    fn an_extension_without_an_index_file_adds_nothing() {
        let mut ctx = HttpContext::default();
        add_script_index_files(&mut ctx, [".py"]);
        assert_eq!(index_files(&ctx), Vec::<&str>::new());
    }

    // Requirement: an `index` directive has priority.
    #[test]
    fn a_configured_index_stays() {
        let mut ctx = HttpContext::default();
        ctx.configuration
            .add_layer(Arc::new(index_block(&["home.html"])));
        let configured = index_files(&ctx).join(" ");
        add_script_index_files(&mut ctx, [".php"]);
        assert_eq!(index_files(&ctx).join(" "), configured);
    }
}
