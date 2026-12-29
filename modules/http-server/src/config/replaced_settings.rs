use std::collections::BTreeSet;

use ferric_core::config::validator::{
    ConfigurationValidatorDiagnostic, ConfigurationValidatorDiagnosticKind, entry_span,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

use super::prepare::PreparedHostConfigurationBlock;

/// Directives with access rules and other settings in one block, of which the last entry replaces
/// the others as a whole.
const REPLACED_AS_A_WHOLE: [&str; 3] = ["forward_proxy", "cors", "abuse_protection"];

/// The warnings for blocks of settings that another block for the same requests replaces, such as
/// the `forward_proxy` of `*` on a port that `*:8080` names.
///
/// The directives of nested blocks, such as `location`, replace those of the outer ones on
/// purpose, so they are not compared with each other.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReplacedSettings {
    diagnostics: Vec<ConfigurationValidatorDiagnostic>,
    /// The positions and names of the reported entries. A host can be on several ports.
    reported: BTreeSet<(Position, &'static str)>,
}

/// File, line and column.
type Position = (Option<String>, usize, usize);

impl ReplacedSettings {
    /// Adds the warnings for `host`, which has the blocks of one host on a port.
    pub(crate) fn check(&mut self, host_label: &str, host: &PreparedHostConfigurationBlock) {
        for directive in REPLACED_AS_A_WHOLE {
            let entries: Vec<_> = std::iter::once(&host.directives)
                .chain(&host.overlays)
                .filter_map(|directives| directives.get(directive))
                .flatten()
                .collect();
            // `false` turns the directive off on purpose.
            if let [replaced @ .., last] = entries.as_slice()
                && last.get_flag()
            {
                for entry in replaced.iter().filter(|entry| entry.get_flag()) {
                    self.report(host_label, directive, entry, last);
                }
            }
        }
        for nested in &host.matches {
            self.check(host_label, &nested.config);
        }
        for nested in &host.error_config {
            self.check(host_label, &nested.config);
        }
    }

    fn report(
        &mut self,
        host_label: &str,
        directive: &'static str,
        replaced: &ServerConfigurationDirectiveEntry,
        last: &ServerConfigurationDirectiveEntry,
    ) {
        if !self.reported.insert((position(replaced), directive)) {
            return;
        }
        let (file, line, _) = position(last);
        let file = file.map_or_else(String::new, |file| format!(" in file '{file}'"));
        let settings = replaced
            .children
            .as_ref()
            .map_or_else(String::new, |block| {
                let names = setting_names(block);
                if names.is_empty() {
                    String::new()
                } else {
                    format!(", such as {names},")
                }
            });
        self.diagnostics.push(ConfigurationValidatorDiagnostic {
            kind: ConfigurationValidatorDiagnosticKind::SecurityWarning,
            message: format!(
                "The settings of this `{directive}`{settings} have no effect where the `{directive}` \
                 at line {line}{file} applies too, because that one replaces it as a whole. Put all \
                 settings that the more specific block needs in its own `{directive}`"
            ),
            span: entry_span(replaced),
            scope: Some(format!("http {host_label}")),
        });
    }

    pub(crate) fn finish(mut self) -> Vec<ConfigurationValidatorDiagnostic> {
        self.diagnostics
            .sort_by(|left, right| report_order(left).cmp(&report_order(right)));
        self.diagnostics
    }
}

fn report_order(
    diagnostic: &ConfigurationValidatorDiagnostic,
) -> (Option<&str>, usize, usize, &str) {
    let (file, line, column) = diagnostic.span.as_ref().map_or((None, 0, 0), |span| {
        (span.file.as_deref(), span.line, span.column)
    });
    (file, line, column, &diagnostic.message)
}

fn setting_names(block: &ServerConfigurationBlock) -> String {
    let names: BTreeSet<_> = block.directives.keys().collect();
    let names: Vec<_> = names.iter().map(|name| format!("`{name}`")).collect();
    names.join(", ")
}

fn position(entry: &ServerConfigurationDirectiveEntry) -> Position {
    let span = entry_span(entry).unwrap_or_default();
    (span.file, span.line, span.column)
}
