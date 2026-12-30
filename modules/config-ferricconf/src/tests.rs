use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::error::{CrossFileHost, PlainStringUse, SourcePosition, TranslationError};
use ferric_core::config::ServerConfiguration;
use ferric_core::config::adapter::ConfigurationAdapterError;
use ferric_core::config::{ServerConfigurationHostFilters, ServerConfigurationMatcherOperand};

struct TestDir {
    dir: tempfile::TempDir,
}

impl TestDir {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("ferric-config-ferricconf-")
            .tempdir()
            .expect("failed to create test directory");

        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path().join(name);
        fs::write(&path, contents).expect("failed to write configuration file");
        path
    }
}

fn adapt_file(path: &Path) -> ServerConfiguration {
    let mut params = HashMap::new();
    params.insert("file".to_string(), path.display().to_string());

    FerricConfConfigurationAdapter::new()
        .adapt(&params)
        .expect("configuration should adapt successfully")
        .0
}

#[test]
fn adapt_loads_includes_and_merges_global_and_host_blocks() {
    let dir = TestDir::new();
    let shared = dir.write(
        "shared.conf",
        r#"
{
    runtime {
        workers 4
    }
}

match is_cli {
    request.header.user_agent ~ "curl"
}

example.com {
    header X-Shared 1
}
"#,
    );

    let main = dir.write(
        "main.conf",
        r#"
include "shared.conf"

{
    runtime {
        io_uring true
    }
}

match is_api {
    request.path ~ "^/api"
}

example.com {
    root /srv/www
    if is_api {
        header X-Api 1
    }
}

http example.com {
    header X-Explicit 1
}

example.com {
    header X-Test 2
}

http example.com:8080 {
    header X-Port 8080
}
"#,
    );

    let config = adapt_file(&main);
    let shared_path = shared.display().to_string();

    let runtime = config
        .global_config
        .directives
        .get("runtime")
        .expect("runtime directives should exist");
    assert_eq!(runtime.len(), 2);
    assert_eq!(
        runtime[0]
            .span
            .as_ref()
            .and_then(|span| span.file.as_deref()),
        Some(shared_path.as_str())
    );

    let http_ports = config.ports.get("http").expect("http ports should exist");
    let default_port = http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist");
    assert_eq!(default_port.hosts.len(), 1);

    let (filters, block) = &default_port.hosts[0];
    assert_eq!(filters.host.as_deref(), Some("example.com"));
    assert_eq!(block.directives.get("root").map(Vec::len), Some(1));
    assert_eq!(block.directives.get("header").map(Vec::len), Some(3));
    assert!(block.matchers.contains_key("is_api"));
    assert!(block.matchers.contains_key("is_cli"));

    let if_entry = block
        .directives
        .get("if")
        .and_then(|entries| entries.first())
        .expect("if directive should exist");
    let if_block = if_entry
        .children
        .as_ref()
        .expect("if directive should have a child block");
    assert!(if_block.matchers.contains_key("is_api"));
    assert!(if_block.matchers.contains_key("is_cli"));

    let port_8080 = http_ports
        .iter()
        .find(|port| port.port == Some(8080))
        .expect("http:8080 config should exist");
    assert_eq!(port_8080.hosts.len(), 1);
    assert_eq!(port_8080.hosts[0].0.host.as_deref(), Some("example.com"));
}

#[test]
fn adapt_expands_snippets_inside_blocks() {
    let dir = TestDir::new();
    dir.write(
        "shared.conf",
        r"
snippet shared_defaults {
    header X-Shared 1
}
",
    );

    let main = dir.write(
        "main.conf",
        r#"
include "shared.conf"

snippet local_defaults {
    header X-Local 1
}

example.com {
    include shared_defaults
    use local_defaults
    header X-Direct 1
}
"#,
    );

    let config = adapt_file(&main);

    let http_ports = config.ports.get("http").expect("http ports should exist");
    let host = &http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist")
        .hosts[0]
        .1;

    assert_eq!(host.directives.get("header").map(Vec::len), Some(3));
}

#[test]
fn adapt_rejects_include_cycles() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "include \"other.conf\"\n");
    dir.write("other.conf", "include \"main.conf\"\n");

    let main = fs::canonicalize(main).expect("main.conf should resolve");
    let other = fs::canonicalize(dir.path().join("other.conf")).expect("other.conf should resolve");

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::IncludeCycle { chain } if *chain == [main.clone(), other.clone(), main.clone()]
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Include cycle detected: {} -> {} -> {}",
            main.display(),
            other.display(),
            main.display()
        )
    );
    assert!(error.span.is_none());
}

fn adapt_file_error(path: &Path) -> ConfigurationAdapterError {
    let mut params = HashMap::new();
    params.insert("file".to_string(), path.display().to_string());

    match FerricConfConfigurationAdapter::new().adapt(&params) {
        Ok(_) => panic!("configuration should fail to adapt"),
        Err(error) => error,
    }
}

fn translation_error(error: &ConfigurationAdapterError) -> &TranslationError {
    error
        .inner
        .downcast_ref::<TranslationError>()
        .expect("error should be a translation error")
}

fn cross_file_hosts(error: &TranslationError) -> &[CrossFileHost] {
    match error {
        TranslationError::HostsInSeveralFiles { duplicates } => duplicates,
        TranslationError::ResolveFile { .. }
        | TranslationError::ReadFile { .. }
        | TranslationError::Parse { .. }
        | TranslationError::IncludeCycle { .. }
        | TranslationError::IncludeTooDeep { .. }
        | TranslationError::TooManyRepeatedIncludes { .. }
        | TranslationError::SnippetTooLarge { .. }
        | TranslationError::BlockTooDeep { .. }
        | TranslationError::IncludeArgumentCount { .. }
        | TranslationError::IncludeDirectory { .. }
        | TranslationError::IncludePattern { .. }
        | TranslationError::IncludeEntry { .. }
        | TranslationError::NotPlainString { .. }
        | TranslationError::DuplicateMatcher { .. }
        | TranslationError::DuplicateSnippet { .. }
        | TranslationError::SnippetArgumentCount { .. }
        | TranslationError::UnknownSnippet { .. }
        | TranslationError::NestedHostBlock { .. }
        | TranslationError::SnippetCycle { .. } => {
            panic!("expected a cross-file host error, got: {error}")
        }
    }
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).expect("path should resolve")
}

/// Write a main config that includes `sites/*.ferric` plus two site files
/// that both claim `shop.example.com`, on line 2 of `org-a.ferric` and on
/// line 3 of `org-b.ferric`.
fn write_two_sites_claiming_same_host(dir: &TestDir, global: &str) -> PathBuf {
    fs::create_dir_all(dir.path().join("sites")).expect("failed to create sites directory");
    dir.write(
        "sites/org-a.ferric",
        r"
shop.example.com {
    root /srv/org-a
}
",
    );
    dir.write(
        "sites/org-b.ferric",
        r"

shop.example.com {
    root /srv/org-b
}
",
    );
    dir.write(
        "main.conf",
        &format!("{global}\ninclude \"sites/*.ferric\"\n"),
    )
}

#[test]
fn adapt_merges_same_host_across_files_by_default() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "");

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let hosts = &http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist")
        .hosts;

    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].1.directives.get("root").map(Vec::len), Some(2));
}

#[test]
fn adapt_strict_hosts_rejects_same_host_across_files() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "{\n    strict_hosts\n}\n");

    let error = adapt_file_error(&main);

    let duplicates = cross_file_hosts(translation_error(&error));
    let [duplicate] = duplicates else {
        panic!("expected one duplicate host, got: {duplicates:?}");
    };
    assert_eq!(duplicate.host, "http shop.example.com");
    assert_eq!(
        duplicate.first.file,
        canonical(&dir.path().join("sites/org-a.ferric"))
    );
    assert_eq!(
        duplicate.again.file,
        canonical(&dir.path().join("sites/org-b.ferric"))
    );

    let error = error.to_string();
    assert!(
        error.contains("Host 'http shop.example.com' is defined in more than one file"),
        "unexpected error: {error}"
    );
    assert!(
        error.ends_with(" (`strict_hosts` is enabled)"),
        "unexpected error: {error}"
    );
}

#[test]
fn adapt_strict_hosts_reports_first_definition_location() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "strict_hosts true\n");

    let first = SourcePosition {
        file: canonical(&dir.path().join("sites/org-a.ferric")),
        line: 2,
        column: 1,
    };
    let again = SourcePosition {
        file: canonical(&dir.path().join("sites/org-b.ferric")),
        line: 3,
        column: 1,
    };

    let error = adapt_file_error(&main);

    assert_eq!(
        cross_file_hosts(translation_error(&error)),
        [CrossFileHost {
            host: "http shop.example.com".to_string(),
            first: first.clone(),
            again: again.clone(),
        }]
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Host 'http shop.example.com' is defined in more than one file: \
             first in file '{}' at line 2, column 1, \
             again in file '{}' at line 3, column 1 (`strict_hosts` is enabled)",
            first.file.display(),
            again.file.display()
        )
    );
}

#[test]
fn adapt_strict_hosts_false_keeps_merging() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "{\n    strict_hosts false\n}\n");

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports[0].hosts.len(), 1);
}

#[test]
fn adapt_strict_hosts_allows_same_host_twice_in_one_file() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        r"
{
    strict_hosts
}

example.com {
    root /srv/www
}

example.com {
    header X-Test 1
}
",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let host = &http_ports[0].hosts[0].1;

    assert!(host.directives.contains_key("root"));
    assert!(host.directives.contains_key("header"));
}

#[test]
fn adapt_strict_hosts_allows_same_hostname_on_different_ports() {
    let dir = TestDir::new();
    fs::create_dir_all(dir.path().join("sites")).expect("failed to create sites directory");
    dir.write("sites/a.ferric", "example.com:8080 {\n    root /srv/a\n}\n");
    dir.write("sites/b.ferric", "example.com:8081 {\n    root /srv/b\n}\n");
    let main = dir.write(
        "main.conf",
        "{\n    strict_hosts\n}\ninclude \"sites/*.ferric\"\n",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports.len(), 2);
}

#[test]
fn adapt_strict_hosts_rejects_wildcard_host_across_files() {
    let dir = TestDir::new();
    dir.write("other.conf", "*:8080 {\n    root /srv/b\n}\n");
    let main = dir.write(
        "main.conf",
        "{\n    strict_hosts\n}\n*:8080 {\n    root /srv/a\n}\ninclude \"other.conf\"\n",
    );

    let error = adapt_file_error(&main);
    let duplicates = cross_file_hosts(translation_error(&error));
    let hosts = duplicates
        .iter()
        .map(|duplicate| duplicate.host.as_str())
        .collect::<Vec<_>>();
    assert_eq!(hosts, ["http *:8080"]);

    let error = error.to_string();
    assert!(
        error.contains("Host 'http *:8080'"),
        "unexpected error: {error}"
    );
}

#[test]
fn adapt_orders_hosts_wildcard_then_names_then_ips() {
    // Requirement: within one port, merged hosts come out wildcard first, then
    // hostnames in name order, then IP addresses in address order.
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "10.0.0.1 {\n    root /a\n}\nb.example.com {\n    root /b\n}\n* {\n    root /c\n}\na.example.com {\n    root /d\n}\n",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports.len(), 1);
    let filters = http_ports[0]
        .hosts
        .iter()
        .map(|(filters, _)| filters.clone())
        .collect::<Vec<_>>();

    let ip = "10.0.0.1".parse().expect("valid IP address");
    assert_eq!(
        filters,
        [
            ServerConfigurationHostFilters {
                ip: None,
                host: None
            },
            ServerConfigurationHostFilters {
                ip: None,
                host: Some("a.example.com".to_string()),
            },
            ServerConfigurationHostFilters {
                ip: None,
                host: Some("b.example.com".to_string()),
            },
            ServerConfigurationHostFilters {
                ip: Some(ip),
                host: None
            },
        ]
    );
}

#[test]
fn adapt_block_snippet_shadows_top_level_snippet() {
    // Requirement: a snippet defined inside a block shadows a top-level
    // snippet with the same name for uses inside that block, and the
    // top-level snippet still applies elsewhere.
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        r"
snippet defaults {
    header X-Outer 1
}

inner.example.com {
    snippet defaults {
        header X-Inner 1
    }
    use defaults
}

outer.example.com {
    use defaults
}
",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let header_name_of = |host: &str| {
        let (_, block) = http_ports[0]
            .hosts
            .iter()
            .find(|(filters, _)| filters.host.as_deref() == Some(host))
            .expect("host should exist");
        let headers = block.directives.get("header").expect("header should exist");
        assert_eq!(headers.len(), 1);
        headers[0].args[0].as_str().map(str::to_string)
    };

    assert_eq!(
        header_name_of("inner.example.com").as_deref(),
        Some("X-Inner")
    );
    assert_eq!(
        header_name_of("outer.example.com").as_deref(),
        Some("X-Outer")
    );
}

#[test]
fn adapt_rejects_snippet_cycles() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "snippet a {\n    use b\n}\nsnippet b {\n    use a\n}\nexample.com {\n    use a\n}\n",
    );

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::SnippetCycle { chain } if *chain == ["a", "b", "a"]
    );
    assert_eq!(error.to_string(), "Snippet cycle detected: a -> b -> a");
}

#[test]
fn adapt_rejects_duplicate_matchers() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "match api {\n    request.path ~ \"^/api\"\n}\nmatch api {\n    request.path ~ \"^/v2\"\n}\n",
    );
    let at = SourcePosition {
        file: canonical(&main),
        line: 4,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::DuplicateMatcher { name, at: reported } if name == "api" && *reported == at
    );
    assert_eq!(error.to_string(), format!("Duplicate matcher 'api' ({at})"));
}

#[test]
fn adapt_rejects_duplicate_snippets() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "snippet common {\n    header X-A 1\n}\nsnippet common {\n    header X-B 1\n}\n",
    );
    let at = SourcePosition {
        file: canonical(&main),
        line: 4,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::DuplicateSnippet { name, at: reported } if name == "common" && *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Duplicate snippet 'common' ({at})")
    );
}

#[test]
fn adapt_rejects_non_string_snippet_reference() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "example.com {\n    use 5\n}\n");
    let at = SourcePosition {
        file: canonical(&main),
        line: 2,
        column: 9,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::NotPlainString { usage: PlainStringUse::SnippetReference, at: reported } if *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Snippet references must use a plain string literal ({at})")
    );
}

// Requirement: the characters in the name of the configuration directory are not
// part of the pattern.
#[test]
fn adapt_includes_from_a_directory_with_pattern_characters() {
    for name in ["ferric[prod]", "a?b", "a*"] {
        if cfg!(windows) && !name.contains('[') {
            continue;
        }
        let dir = TestDir::new();
        // With an unescaped name, `ferric[prod]` would be this one.
        fs::create_dir(dir.path().join("ferricp")).unwrap();
        dir.write("ferricp/site.ferric", "{\n    wrong\n}\n");
        fs::create_dir(dir.path().join(name)).unwrap();
        dir.write(&format!("{name}/site.ferric"), "{\n    included\n}\n");
        let main = dir.write(&format!("{name}/main.conf"), "include \"*.ferric\"\n");

        let global = adapt_file(&main).global_config;
        assert!(global.has_directive("included"), "{name}");
        assert!(!global.has_directive("wrong"), "{name}");

        // The path of a file is not a pattern.
        let site = dir.path().join(name).join("site.ferric");
        let main = dir.write("main.conf", &format!("include r\"{}\"\n", site.display()));
        let global = adapt_file(&main).global_config;
        assert!(global.has_directive("included"), "{name}");
        assert!(!global.has_directive("wrong"), "{name}");
    }
}

// Requirement: a file that is included by name must exist. A pattern can match
// nothing.
#[test]
fn adapt_rejects_an_include_of_a_missing_file() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "include \"access.conf\"\n");
    let error = adapt_file_error(&main);
    std::assert_matches!(
        translation_error(&error),
        TranslationError::ResolveFile { path, .. } if path.ends_with("access.conf")
    );

    let main = dir.write("main.conf", "include \"conf.d/*.conf\"\n");
    assert!(adapt_file(&main).ports.is_empty());
}

// Requirement: a global block after an `include` counts once, however many files match.
#[test]
fn adapt_keeps_a_global_block_after_an_include() {
    for files in [&[][..], &["a.conf"], &["a.conf", "b.conf"]] {
        let dir = TestDir::new();
        fs::create_dir(dir.path().join("conf.d")).unwrap();
        for name in files {
            dir.write(&format!("conf.d/{name}"), "included\n");
        }
        let main = dir.write(
            "main.conf",
            "include \"conf.d/*.conf\"\n{\n    from_block\n}\n",
        );
        let global = adapt_file(&main).global_config;
        let count = |name| global.directives.get(name).map_or(0, Vec::len);
        assert_eq!(count("from_block"), 1, "{files:?}");
        assert_eq!(count("included"), files.len(), "{files:?}");
    }

    let dir = TestDir::new();
    dir.write("one.conf", "included\n");
    let main = dir.write("main.conf", "include one.conf\n{\n    from_block\n}\n");
    let config = adapt_file(&main);
    assert!(config.ports.is_empty());
    for name in ["included", "from_block"] {
        assert!(config.global_config.has_directive(name), "{name}");
    }

    let main = dir.write("main.conf", "include one.conf {\n    from_block\n}\n");
    let error = adapt_file_error(&main).to_string();
    assert!(error.contains("put the `{` on the next line"), "{error}");
}

// Requirement: a `use` that adds nothing is an error, as the snippet can hold
// access rules.
#[test]
fn adapt_rejects_a_use_without_a_known_snippet() {
    let dir = TestDir::new();
    for (statement, message) in [
        ("use privat", "Unknown snippet 'privat'"),
        ("include private.conf", "Unknown snippet 'private.conf'"),
        ("use", "`use` requires exactly one snippet name"),
        (
            "use private other",
            "`use` requires exactly one snippet name",
        ),
        ("include", "`include` requires exactly one snippet name"),
    ] {
        let config =
            format!("snippet private {{\n    a\n}}\nexample.com {{\n    {statement}\n}}\n");
        let main = dir.write("main.conf", &config);
        let error = adapt_file_error(&main).to_string();
        assert!(error.starts_with(message), "{statement}: {error}");
        let at = SourcePosition {
            file: canonical(&main),
            line: 5,
            column: 5,
        };
        assert!(error.contains(&at.to_string()), "{statement}: {error}");
    }
}

#[test]
fn adapt_rejects_top_level_include_with_two_arguments() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "include \"a.conf\" \"b.conf\"\n");
    let at = SourcePosition {
        file: canonical(&main),
        line: 1,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::IncludeArgumentCount { at: reported } if *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Top-level include directives require exactly one string argument ({at})")
    );
}

#[test]
fn adapt_parse_error_carries_its_span() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "example.com {\n    root /srv\n");
    let main = canonical(&main);

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::Parse { path, .. } if *path == main
    );
    let span = error.span.as_ref().expect("parse errors carry a span");
    assert_eq!(
        span.file.as_deref(),
        Some(main.display().to_string().as_str())
    );
    let prefix = format!(
        "Failed to parse configuration file '{}': Parse error at line {}, column {}: ",
        main.display(),
        span.line,
        span.column
    );
    let error = error.to_string();
    assert!(error.starts_with(&prefix), "unexpected error: {error}");
}

#[test]
fn adapt_reports_missing_file() {
    let dir = TestDir::new();
    let missing = dir.path().join("missing.conf");

    let error = adapt_file_error(&missing);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::ResolveFile { path, .. } if *path == missing
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Failed to resolve configuration file '{}'",
            missing.display()
        )
    );
    assert!(std::error::Error::source(&*error.inner).is_some());
}

// Requirement: snippets that use each other in a long chain are an error, not the end of the
// process.
#[test]
fn a_long_chain_of_snippets_is_refused() {
    let dir = TestDir::new();
    let config = |snippets: usize| {
        let mut text = "snippet s0 {\n    root /srv\n}\n".to_owned();
        for index in 1..snippets {
            writeln!(text, "snippet s{index} {{\n    use s{}\n}}", index - 1).unwrap();
        }
        writeln!(text, "example.com {{\n    use s{}\n}}", snippets - 1).unwrap();
        dir.write("main.conf", &text)
    };

    // The host block is one level, too.
    let longest = ferricconf::MAX_BLOCK_DEPTH - 1;
    adapt_file(&config(longest));
    for snippets in [longest + 1, 20_000] {
        let error = adapt_file_error(&config(snippets));
        std::assert_matches!(
            translation_error(&error),
            TranslationError::BlockTooDeep { .. }
        );
    }
}

// Requirement: snippets that use each other several times are an error before they fill the
// memory. The limit is for one `use`, so many hosts can use a snippet.
#[test]
fn snippets_that_multiply_are_refused() {
    let dir = TestDir::new();
    let config = |levels: usize| {
        let mut text = "snippet s0 {\n    allow 192.0.2.1\n}\n".to_owned();
        for index in 1..levels {
            let inner = index - 1;
            writeln!(
                text,
                "snippet s{index} {{\n    use s{inner}\n    use s{inner}\n}}"
            )
            .unwrap();
        }
        for host in ["a", "b", "c"] {
            writeln!(text, "{host}.example {{\n    use s{}\n}}", levels - 1).unwrap();
        }
        dir.write("main.conf", &text)
    };

    // The snippets of 16 levels have 2^15 directives and 2^16 - 2 uses.
    let loaded = adapt_file(&config(16));
    for (_, host) in &loaded.ports["http"][0].hosts {
        assert_eq!(host.directives["allow"].len(), 1 << 15);
    }
    for levels in [17, 60] {
        let error = adapt_file_error(&config(levels));
        std::assert_matches!(
            translation_error(&error),
            TranslationError::SnippetTooLarge { snippet } if *snippet == format!("s{}", levels - 1)
        );
    }
}

// Requirement: the same for files that include each other several times.
#[test]
fn includes_that_multiply_are_refused() {
    let dir = TestDir::new();
    let main = |files: usize| {
        dir.write("0.conf", "a.example {\n}\n");
        for index in 1..files {
            let include = format!("include \"{}.conf\"\n", index - 1);
            dir.write(&format!("{index}.conf"), &include.repeat(2));
        }
        dir.path().join(format!("{}.conf", files - 1))
    };

    adapt_file(&main(8));
    let error = adapt_file_error(&main(60));
    std::assert_matches!(
        translation_error(&error),
        TranslationError::TooManyRepeatedIncludes { .. }
    );
}

// Requirement: a long chain of included files is an error, not the end of the process.
#[test]
fn a_long_chain_of_includes_is_refused() {
    let dir = TestDir::new();
    let main = |files: usize| {
        dir.write("0.conf", "{\n}\n");
        for index in 1..files {
            let text = format!("include \"{}.conf\"\n", index - 1);
            dir.write(&format!("{index}.conf"), &text);
        }
        dir.path().join(format!("{}.conf", files - 1))
    };

    adapt_file(&main(crate::error::MAX_INCLUDE_DEPTH));
    let error = adapt_file_error(&main(crate::error::MAX_INCLUDE_DEPTH + 1));
    std::assert_matches!(
        translation_error(&error),
        TranslationError::IncludeTooDeep { path } if path.ends_with("0.conf")
    );
}

// Requirement: on the right of an operator, a name in quotes and braces is a variable, and
// `\{{` is text.
#[test]
fn adapt_reads_escaped_braces_of_a_condition_as_text() {
    let dir = TestDir::new();
    for (right, expected) in [
        (
            r#""{{request.host}}""#,
            ServerConfigurationMatcherOperand::Identifier("request.host".to_string()),
        ),
        (
            r#""\{{request.host}}""#,
            ServerConfigurationMatcherOperand::String("{{request.host}}".to_string()),
        ),
    ] {
        let text = format!("example.com {{\n    match m {{\n        a.b == {right}\n    }}\n}}\n");
        let config = adapt_file(&dir.write("main.conf", &text));
        let (_, block) = &config.ports["http"][0].hosts[0];
        let operand = &block.matchers["m"].exprs[0].right;
        assert_eq!(format!("{operand:?}"), format!("{expected:?}"));
    }
}

// Requirement: docs/configuration/fundamentals/syntax.md, "Hot reload": a new file that matches
// an `include` counts as a change, also in a new directory that a wildcard matches.
#[test]
fn a_new_file_can_match_an_include_pattern() {
    let dir = TestDir::new();
    fs::create_dir(dir.path().join("sites")).unwrap();
    let main = dir.write(
        "ferric.conf",
        "include \"conf.d/*.conf\"\ninclude \"sites/*/site.conf\"\nserver_id 1\n",
    );
    let load = || load_configuration(&main).unwrap();
    let loaded = load();
    assert!(loaded.included.files.is_empty());
    assert_eq!(loaded.include_patterns.find().unwrap(), loaded.included);

    // Neither pattern matches a file in the end, but the directories can get one.
    for directory in ["conf.d", "sites/example"] {
        let before = load();
        fs::create_dir(dir.path().join(directory)).unwrap();
        assert_ne!(before.include_patterns.find().unwrap(), before.included);
        assert_eq!(load().included.files.len(), 0);
    }
    for file in ["conf.d/a.conf", "sites/example/site.conf"] {
        let before = load();
        dir.write("conf.d/not-matched", "");
        assert_eq!(before.include_patterns.find().unwrap(), before.included);
        let path = dir.write(file, "log_level 1\n");
        let parent = fs::canonicalize(path.parent().unwrap()).unwrap();
        assert!(before.included.directories.contains(&parent), "{file}");
        assert_ne!(before.include_patterns.find().unwrap(), before.included);
    }
    assert_eq!(load().files.len(), 3);
}

// Requirement: `watch` is on or off, so a value that is neither is an error.
#[test]
fn an_unknown_watch_value_is_refused() {
    let dir = TestDir::new();
    let main = dir.write("ferric.conf", "server_id 1\n");
    for (value, accepted) in [
        ("1", true),
        ("false", true),
        ("yes", false),
        ("TRUE", false),
    ] {
        let params = HashMap::from([
            ("file".to_string(), main.display().to_string()),
            ("watch".to_string(), value.to_string()),
        ]);
        let adapted = FerricConfConfigurationAdapter::new().adapt(&params);
        assert_eq!(adapted.is_ok(), accepted, "{value}");
    }
}
