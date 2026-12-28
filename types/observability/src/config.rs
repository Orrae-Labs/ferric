use rustc_hash::FxHashMap;
use std::collections::HashMap;
use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

/// A directive that is short for an `observability` block.
#[derive(Clone, Copy)]
enum ObservabilityAlias {
    Log,
    ErrorLog,
    ConsoleLog,
}

impl ObservabilityAlias {
    /// Every alias, in the order in which their blocks are extracted.
    const ALL: [Self; 3] = [Self::Log, Self::ErrorLog, Self::ConsoleLog];

    const fn name(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::ErrorLog => "error_log",
            Self::ConsoleLog => "console_log",
        }
    }

    /// The `observability` block that `directive` stands for, or `None` if the
    /// directive is disabled, as in `log false`.
    ///
    /// | Directive                  | Block                                     |
    /// |----------------------------|-------------------------------------------|
    /// | `log <path> { ... }`       | `provider file; access_log <path>; ...`   |
    /// | `error_log <path> { ... }` | `provider file; error_log <path>; ...`    |
    /// | `console_log { ... }`      | `provider console; ...`                   |
    ///
    /// A nested directive replaces a derived one of the same name, except in
    /// `error_log`, where the derived one wins.
    fn to_block(
        self,
        directive: &ServerConfigurationDirectiveEntry,
    ) -> Option<ServerConfigurationBlock> {
        if !directive.get_flag() {
            return None;
        }

        let nested = directive
            .children
            .as_ref()
            .map_or_else(FxHashMap::default, |children| {
                children.directives.as_ref().clone()
            });
        let entry = |value| {
            vec![ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: directive.span.clone(),
            }]
        };
        let provider = |name: &str| {
            let name = ServerConfigurationValue::String(name.to_string(), None);
            ("provider".to_string(), entry(name))
        };
        let path = |name: &str| {
            directive
                .args
                .first()
                .filter(|value| {
                    value
                        .as_string_with_interpolations(&HashMap::new())
                        .is_some()
                })
                .map(|value| (name.to_string(), entry(value.clone())))
        };

        let directives = match self {
            Self::Log => std::iter::once(provider("file"))
                .chain(path("access_log"))
                .chain(nested)
                .collect(),
            Self::ErrorLog => nested
                .into_iter()
                .chain([provider("file")])
                .chain(path("error_log"))
                .collect(),
            Self::ConsoleLog => std::iter::once(provider("console")).chain(nested).collect(),
        };
        Some(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: directive.span.clone(),
        })
    }
}

/// Reads the explicit `observability` blocks of a block and its alias
/// directives (`log`, `error_log`, `console_log`).
pub struct ObservabilityConfigExtractor<'a> {
    pub config: &'a ServerConfigurationBlock,
}

impl<'a> ObservabilityConfigExtractor<'a> {
    #[must_use]
    pub const fn new(config: &'a ServerConfigurationBlock) -> Self {
        Self { config }
    }

    /// The explicit blocks, followed by the ones that the aliases stand for.
    /// Disabled directives are left out.
    #[must_use]
    pub fn extract_observability_blocks(&self) -> Vec<ServerConfigurationBlock> {
        let mut blocks = Vec::new();

        if let Some(observability_directives) = self.config.directives.get("observability") {
            for directive in observability_directives {
                if !directive.get_flag() {
                    continue;
                }

                if let Some(children) = &directive.children {
                    blocks.push(children.clone());
                } else {
                    blocks.push(ServerConfigurationBlock {
                        directives: Arc::new(FxHashMap::default()),
                        matchers: FxHashMap::default(),
                        span: directive.span.clone(),
                    });
                }
            }
        }

        for alias in ObservabilityAlias::ALL {
            if let Some(alias_directives) = self.config.directives.get(alias.name()) {
                blocks.extend(
                    alias_directives
                        .iter()
                        .filter_map(|directive| alias.to_block(directive)),
                );
            }
        }

        blocks
    }

    #[must_use]
    pub fn has_observability(&self) -> bool {
        self.config.directives.contains_key("observability")
            || ObservabilityAlias::ALL
                .iter()
                .any(|alias| self.config.directives.contains_key(alias.name()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_owned(), None)
    }

    fn entry(
        value: ServerConfigurationValue,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![value],
            children,
            span: None,
        }
    }

    fn block<const N: usize>(
        directives: [(&str, ServerConfigurationDirectiveEntry); N],
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entry)| (name.to_owned(), vec![entry]))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn values(block: &ServerConfigurationBlock, names: [&str; 4]) -> [Option<String>; 4] {
        names.map(|name| Some(block.get_value(name)?.as_str()?.to_owned()))
    }

    // Requirement: `log` and `error_log` select the `file` provider with their
    // argument as the path, `console_log` selects the `console` provider, and
    // each keeps its nested directives.
    #[test]
    fn each_alias_stands_for_a_block_of_its_provider() {
        let nested = || Some(block([("format", entry(string("json"), None))]));
        let config = block([
            ("console_log", entry(string("ignored"), nested())),
            ("error_log", entry(string("error.log"), nested())),
            ("log", entry(string("access.log"), nested())),
        ]);
        let blocks: Vec<_> = ObservabilityConfigExtractor::new(&config)
            .extract_observability_blocks()
            .iter()
            .map(|block| values(block, ["provider", "access_log", "error_log", "format"]))
            .collect();
        let text = |value: &str| Some(value.to_owned());
        assert_eq!(
            blocks,
            [
                [text("file"), text("access.log"), None, text("json")],
                [text("file"), None, text("error.log"), text("json")],
                [text("console"), None, None, text("json")],
            ]
        );
    }

    // Requirement: `false` disables a directive, explicit or alias.
    #[test]
    fn a_disabled_directive_gives_no_block() {
        let disabled = || entry(ServerConfigurationValue::Boolean(false, None), None);
        let config = block([
            ("observability", disabled()),
            ("log", disabled()),
            ("error_log", disabled()),
            ("console_log", disabled()),
        ]);
        let extractor = ObservabilityConfigExtractor::new(&config);
        assert!(extractor.extract_observability_blocks().is_empty());
    }
}
