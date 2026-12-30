use std::collections::HashSet;

use ferric_core::config::validator::{
    ConfigurationValidationError, entry_span, validate_flag, validate_single_entry_or_off,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferric_http::cgi::{
    validate_backend, validate_environment, validate_extensions, validate_pass_authorization,
    validate_request_buffer,
};

use crate::config::{Mode, after_last_off, fcgi_mode};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiConfigurationValidator;

impl ferric_core::config::validator::ConfigurationValidator for FcgiConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;
        let used_directives = &mut ctx.used_directives;
        if is_global
            && let Some(directives) = config.directives.get(stringify!(fcgi_concurrent_conns))
        {
            used_directives.insert(stringify!(fcgi_concurrent_conns).to_string());
            for directive in directives {
                let [arg] = directive.args.as_slice() else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid directive '{}': expected {} argument(s), got {}",
                        stringify!(fcgi_concurrent_conns),
                        1,
                        directive.args.len()
                    ))
                    .with_span(entry_span(directive)));
                };
                if !matches!(arg, ServerConfigurationValue::Number(n,_) if *n > 0)
                    && !matches!(arg, ServerConfigurationValue::Boolean(false, _))
                {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid directive '{}': invalid type",
                        stringify!(fcgi_concurrent_conns)
                    ))
                    .with_span(entry_span(directive)));
                }
            }
        }

        for entry in config.directives.get("fcgi").into_iter().flatten() {
            used_directives.insert("fcgi".to_string());
            validate_backend(entry)?;
            let Some(fcgi) = &entry.children else {
                continue;
            };
            let mut sub = validate_settings(fcgi)?;
            validate_extensions(fcgi)?;
            sub.insert("extension".to_string());
            for pass in fcgi.directives.get("pass").into_iter().flatten() {
                sub.insert("pass".to_string());
                validate_flag(pass, "pass")?;
            }
            ferric_core::check_unused_subdirectives!(
                fcgi,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
        for entry in config.directives.get("fcgi_php").into_iter().flatten() {
            used_directives.insert("fcgi_php".to_string());
            validate_backend(entry)?;
            let Some(fcgi_php) = &entry.children else {
                continue;
            };
            let sub = validate_settings(fcgi_php)?;
            ferric_core::check_unused_subdirectives!(
                fcgi_php,
                sub,
                &mut ctx.diagnostics,
                ctx.scope.clone()
            );
        }
        validate_single_entry_or_off(config, "fcgi_php")?;
        validate_targets(config)
    }
}

/// Checks the settings that `fcgi` and `fcgi_php` share, and returns their names.
///
/// # Errors
///
/// Returns an error for a value that cannot be used.
fn validate_settings(
    block: &ServerConfigurationBlock,
) -> Result<HashSet<String>, ConfigurationValidationError> {
    validate_environment(block)?;
    for keepalive in block.directives.get("keepalive").into_iter().flatten() {
        validate_flag(keepalive, "keepalive")?;
    }
    validate_limit(block)?;
    validate_request_buffer(block)?;
    validate_pass_authorization(block)?;
    Ok([
        "backend",
        "environment",
        "keepalive",
        "limit",
        "request_buffer",
        "pass_authorization",
    ]
    .map(str::to_owned)
    .into())
}

/// Checks that each `fcgi` and `fcgi_php` can get a request besides the others in the block.
///
/// # Errors
///
/// Returns an error for an `fcgi` with settings that contradict each other, and for one whose
/// requests all go to another one.
fn validate_targets(config: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    let entries = |name| {
        let entries = config.directives.get(name).map_or_default(Vec::as_slice);
        after_last_off(entries)
    };
    let php = entries("fcgi_php");
    let fcgi = entries("fcgi");
    let is_alone = php.len() + fcgi.len() == 1;
    let mut taken: HashSet<String> = HashSet::new();
    if !php.is_empty() {
        taken.insert(".php".to_owned());
    }
    for entry in fcgi {
        let mode = entry.children.as_ref().map_or(Mode::Pass, fcgi_mode);
        let has_extension = entry
            .children
            .as_ref()
            .is_some_and(|block| block.directives.contains_key("extension"));
        let problem = match mode {
            Mode::Pass if has_extension => {
                "`extension` has no effect without `pass false`".to_owned()
            }
            Mode::Pass if is_alone => continue,
            Mode::Pass => {
                "it gets all requests, so the other `fcgi` or `fcgi_php` gets none; set `pass false` and `extension`".to_owned()
            }
            Mode::Scripts { extensions } if extensions.is_empty() => {
                "with `pass false`, it needs an `extension` to get requests".to_owned()
            }
            Mode::Scripts { extensions } => {
                let Some(extension) = extensions.intersection(&taken).min() else {
                    taken.extend(extensions);
                    continue;
                };
                format!("files with `{extension}` go to another `fcgi` or `fcgi_php` already")
            }
        };
        return Err(
            ConfigurationValidationError::from(format!("Invalid `fcgi`: {problem}"))
                .with_span(entry_span(entry)),
        );
    }
    Ok(())
}

/// The pool panics for a negative limit, and a request would wait forever for a
/// connection with a limit of 0.
fn validate_limit(block: &ServerConfigurationBlock) -> Result<(), ConfigurationValidationError> {
    for entry in block.directives.get("limit").into_iter().flatten() {
        let is_valid = match entry.args.as_slice() {
            [ServerConfigurationValue::Number(limit, _)] => *limit > 0,
            [ServerConfigurationValue::Boolean(false, _)] => true,
            _ => false,
        };
        if !is_valid {
            return Err(ConfigurationValidationError::from(
                "Invalid `limit` - expected a positive number or `false`",
            )
            .with_span(entry_span(entry)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferric_core::config::ServerConfigurationDirectiveEntry;
    use ferric_core::config::validator::{ConfigurationValidator, ConfigurationValidatorContext};

    use super::*;

    fn block(
        name: &str,
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationBlock {
        let entry = ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_string(), vec![entry])).collect()),
            ..Default::default()
        }
    }

    fn validate(config: &ServerConfigurationBlock) -> Result<usize, ConfigurationValidationError> {
        let mut ctx = ConfigurationValidatorContext {
            used_directives: HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        FcgiConfigurationValidator.validate_block(config, &mut ctx)?;
        Ok(ctx.diagnostics.len())
    }

    fn url() -> ServerConfigurationValue {
        ServerConfigurationValue::String("tcp://127.0.0.1:9000".into(), None)
    }

    // Requirement: `limit` is a known directive, and one that cannot work is refused.
    #[test]
    fn a_limit_must_be_positive() {
        for (limit, is_valid) in [(-1, false), (0, false), (1, true)] {
            for name in ["fcgi", "fcgi_php"] {
                let limit = vec![ServerConfigurationValue::Number(limit, None)];
                let settings = block("limit", limit, None);
                let result = validate(&block(name, vec![url()], Some(settings)));
                assert_eq!(result.ok(), is_valid.then_some(0), "{name}");
            }
        }
    }

    // Requirement: `fcgi_php` can have its settings in a block, and one that it does not know is
    // reported.
    #[test]
    fn the_settings_of_php_are_checked() {
        let settings = |name, args| block("fcgi_php", vec![], Some(block(name, args, None)));
        assert_eq!(validate(&settings("backend", vec![url()])).ok(), Some(0));
        assert!(validate(&settings("keepalive", vec![])).is_err());
        let unknown = block("fcgi_php", vec![url()], Some(block("pass", vec![], None)));
        assert_eq!(validate(&unknown).ok(), Some(1));
    }

    /// An `fcgi` with these settings, where `None` stands for no block.
    fn fcgi(settings: Option<(bool, &[&str])>) -> ServerConfigurationDirectiveEntry {
        let children = settings.map(|(passes_all, extensions)| {
            let entry = |args| ServerConfigurationDirectiveEntry {
                args,
                children: None,
                span: None,
            };
            let flag = ServerConfigurationValue::Boolean(passes_all, None);
            let mut directives = vec![("pass".to_owned(), vec![entry(vec![flag])])];
            if !extensions.is_empty() {
                let extensions = extensions
                    .iter()
                    .map(|&text| ServerConfigurationValue::String(text.to_owned(), None))
                    .collect();
                directives.push(("extension".to_owned(), vec![entry(extensions)]));
            }
            ServerConfigurationBlock {
                directives: Arc::new(directives.into_iter().collect()),
                ..Default::default()
            }
        });
        ServerConfigurationDirectiveEntry {
            args: vec![url()],
            children,
            span: None,
        }
    }

    // Requirement: a directive that never gets a request is refused, and so is a setting without
    // effect.
    #[test]
    fn each_directive_needs_requests_of_its_own() {
        let off = || ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::Boolean(false, None)],
            children: None,
            span: None,
        };
        let cgi = || fcgi(Some((false, &[".cgi", ".pl"])));
        let php = || fcgi(Some((false, &[".PHP"])));
        for (entries, has_php, is_valid) in [
            (vec![fcgi(None)], false, true),
            (vec![cgi(), php()], false, true),
            (vec![cgi()], true, true),
            (vec![fcgi(None), off()], true, true),
            (vec![fcgi(None), off(), cgi()], true, true),
            (vec![fcgi(None), fcgi(None)], false, false),
            (vec![cgi(), fcgi(None)], false, false),
            (vec![fcgi(None)], true, false),
            (vec![php()], true, false),
            (vec![cgi(), cgi()], false, false),
            (vec![fcgi(Some((true, &[".php"])))], false, false),
            (vec![fcgi(Some((false, &[])))], false, false),
        ] {
            let case = format!("{entries:?} {has_php}");
            let mut config = block("fcgi", vec![], None);
            let directives = Arc::make_mut(&mut config.directives);
            directives.insert("fcgi".to_owned(), entries);
            if has_php {
                directives.insert("fcgi_php".to_owned(), vec![fcgi(None)]);
            }
            let result = validate(&config);
            assert_eq!(result.is_ok(), is_valid, "{case}: {result:?}");
        }
    }
}
