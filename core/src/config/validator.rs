//! Configuration validation framework.
//!
//! Validators check configuration blocks for correctness during loading.
//! They track which directives have been used and report errors (and
//! optional best-practice diagnostics) for invalid or missing configuration.
//!
//! # Writing a validator
//!
//! 1. Implement [`ConfigurationValidator`] on a struct.
//! 2. Register it in your [`ModuleLoader`](crate::loader::ModuleLoader) via
//!    [`register_global_configuration_validators`](crate::loader::ModuleLoader::register_global_configuration_validators),
//!    [`register_per_protocol_configuration_validators`](crate::loader::ModuleLoader::register_per_protocol_configuration_validators),
//!    or [`register_scoped_configuration_validators`](crate::loader::ModuleLoader::register_scoped_configuration_validators).
//! 3. Use the [`validate_directive!`](crate::validate_directive) and [`validate_nested!`](crate::validate_nested) macros to
//!    check directive structure and argument types.
//!
//! # Diagnostic levels
//!
//! | Kind | Meaning |
//! |---|---|
//! | [`InvalidConfiguration`](ConfigurationValidatorDiagnosticKind::InvalidConfiguration) | Hard error: the config is invalid and the server cannot start |
//! | [`UnknownDirective`](ConfigurationValidatorDiagnosticKind::UnknownDirective) | A directive was not recognized by any validator |
//! | [`BestPracticeViolation`](ConfigurationValidatorDiagnosticKind::BestPracticeViolation) | Soft warning: the config works but may cause issues |

use serde::Serialize;

use crate::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
};

/// A key for scoped configuration validators.
///
/// Scoped validators are registered for a specific namespace (e.g. `"tls"`,
/// `"observability"`) and provider name (e.g. `"local"`, `"cloudflare"`).
/// They are invoked when a configuration block selects a provider via a
/// `provider` directive within that namespace.
///
/// Use the [`config_validator_scoped_key!`](crate::config_validator_scoped_key) macro to create instances.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ConfigurationValidatorScopedKey {
    pub namespace: &'static str,
    pub module: String,
}

/// Builds a [`ConfigurationValidatorScopedKey`]. The namespace must be a
/// string literal; the module is any value with `to_string`. The expansion
/// names `::ferric_core`, so it is for use outside this crate.
#[macro_export]
macro_rules! config_validator_scoped_key {
    ($namespace:literal, $module:expr_2021) => {
        (::ferric_core::config::validator::ConfigurationValidatorScopedKey {
            namespace: $namespace,
            module: $module.to_string(),
        })
    };
}

/// Validator for configuration blocks.
///
/// Implement this trait on a struct and register it in your
/// [`ModuleLoader`](crate::loader::ModuleLoader). The server calls
/// [`validate_block`](Self::validate_block) once per configuration block
/// during loading.
///
/// Use the [`validate_directive!`](crate::validate_directive) and [`validate_nested!`](crate::validate_nested) macros to check
/// directive structure and argument types. Track processed directives via
/// [`ConfigurationValidatorContext::used_directives`] and emit
/// diagnostics via [`ConfigurationValidatorContext::add_best_practice_violation`].
///
/// # Example
///
/// ```ignore
/// struct MyValidator;
///
/// impl ConfigurationValidator for MyValidator {
///     fn validate_block(
///         &self,
///         config: &ServerConfigurationBlock,
///         ctx: &mut ConfigurationValidatorContext,
///     ) -> Result<(), ConfigurationValidationError> {
///         let used = &mut ctx.used_directives;
///         validate_directive!(config, used, my_directive, optional args(1) => [
///             ServerConfigurationValue::String(_, _)
///         ], {
///             // directive is valid
///         });
///         Ok(())
///     }
/// }
/// ```
pub trait ConfigurationValidator {
    /// Validate a configuration block.
    ///
    /// # Arguments
    ///
    /// * `config` - The configuration block to validate
    /// * `validator_ctx` - Context for tracking used directives and other data.
    ///
    /// # Errors
    ///
    /// Returns an error if the configuration is invalid (missing required directives,
    /// unknown directives, value format errors, etc.)
    fn validate_block(
        &self,
        config: &crate::config::ServerConfigurationBlock,
        validator_ctx: &mut ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError>;
}

/// Context passed to [`ConfigurationValidator::validate_block`].
///
/// Tracks which directives have been processed (via [`used_directives`])
/// and collects diagnostics. After all validators run, any directive not
/// in `used_directives` is reported as
/// [`UnknownDirective`](ConfigurationValidatorDiagnosticKind::UnknownDirective).
///
/// [`used_directives`]: ConfigurationValidatorContext::used_directives
pub struct ConfigurationValidatorContext {
    /// Set of directive names that have been processed by validators.
    ///
    /// Any directive not in this set after validation triggers an
    /// [`UnknownDirective`](ConfigurationValidatorDiagnosticKind::UnknownDirective)
    /// diagnostic.
    pub used_directives: std::collections::HashSet<String>,
    /// Whether this is the global configuration block (as opposed to
    /// protocol-specific or host-specific blocks).
    // FIXME: a scoped provider block is a third case, forced to `false` in
    // `validate_with_provider`, and `scope` can disagree with this flag.
    // Replace both with one scope enum that validators match on.
    pub is_global: bool,
    /// Scoped validators registered by modules, keyed by
    /// [`ConfigurationValidatorScopedKey`].
    pub scoped_validators: std::rc::Rc<
        std::collections::HashMap<
            ConfigurationValidatorScopedKey,
            Box<dyn crate::config::validator::ConfigurationValidator>,
        >,
    >,
    /// Collected configuration diagnostics (errors and best-practice
    /// violations).
    pub diagnostics: Vec<crate::config::validator::ConfigurationValidatorDiagnostic>,
    /// Optional scope label for diagnostics (e.g. a host block name).
    pub scope: Option<String>,
}

impl ConfigurationValidatorContext {
    pub fn create_diagnostic(
        &self,
        kind: ConfigurationValidatorDiagnosticKind,
        message: impl Into<String>,
        span: Option<crate::config::ServerConfigurationSpan>,
    ) -> ConfigurationValidatorDiagnostic {
        ConfigurationValidatorDiagnostic {
            kind,
            message: message.into(),
            span,
            scope: self.scope.clone(),
        }
    }

    pub fn add_best_practice_violation(
        &mut self,
        message: impl Into<String>,
        span: Option<crate::config::ServerConfigurationSpan>,
    ) {
        let diagnostic = self.create_diagnostic(
            ConfigurationValidatorDiagnosticKind::BestPracticeViolation,
            message,
            span,
        );
        self.diagnostics.push(diagnostic);
    }
}

/// Validates a block of configuration that is scoped to a specific namespace/module.
///
/// # Errors
///
/// Returns an error when the provider name is missing or unknown, or when
/// the provider's validator rejects the block.
pub fn validate_scoped_block(
    block: &super::ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider_field: &'static str,
    provider_namespace: &'static str,
    default_provider: Option<&str>,
) -> Result<(), ConfigurationValidationError> {
    validate_with_provider(
        block,
        ctx,
        provider_field,
        provider_namespace,
        default_provider,
        |ctx, mut local_ctx| {
            ctx.diagnostics.append(&mut local_ctx.diagnostics);
            for (unused_directive, span) in block
                .directives
                .iter()
                .filter(|d| !local_ctx.used_directives.contains(d.0))
                .flat_map(|d| d.1.iter().map(|s| (d.0.as_str(), s.span.clone())))
            {
                ctx.diagnostics.push(local_ctx.create_diagnostic(
                    ConfigurationValidatorDiagnosticKind::UnknownDirective,
                    format!(
                        "`{unused_directive}` is unused in the block for `{provider_namespace}` namespace"
                    ),
                    span.or_else(|| block.span.clone()),
                ));
            }
        },
    )
}

/// Validates a flat block of configuration scoped to a namespace/module.
///
/// In the flat style the provider directive sits at the same level as the
/// other configuration directives, rather than in a nested block.
///
/// # Errors
///
/// Returns an error when the provider name is missing or unknown, or when
/// the provider's validator rejects the block.
pub fn validate_scoped_block_flat(
    block: &super::ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider_field: &'static str,
    provider_namespace: &'static str,
    default_provider: Option<&str>,
) -> Result<(), ConfigurationValidationError> {
    validate_with_provider(
        block,
        ctx,
        provider_field,
        provider_namespace,
        default_provider,
        |ctx, local_ctx| {
            ctx.used_directives.extend(local_ctx.used_directives);
            ctx.diagnostics.extend(local_ctx.diagnostics);
        },
    )
}

/// Runs the validator of the provider that `block` selects in a fresh
/// context, hands that context to `merge`, then returns the provider's
/// result.
fn validate_with_provider(
    block: &super::ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider_field: &'static str,
    provider_namespace: &'static str,
    default_provider: Option<&str>,
    merge: impl FnOnce(&mut ConfigurationValidatorContext, ConfigurationValidatorContext),
) -> Result<(), ConfigurationValidationError> {
    let mut local_ctx = ConfigurationValidatorContext {
        used_directives: std::collections::HashSet::new(),
        is_global: false, // Inapplicable for scoped configurations
        scoped_validators: ctx.scoped_validators.clone(), // Allow sub-scopes
        diagnostics: Vec::new(),
        scope: ctx.scope.clone(),
    };

    let entry = block
        .directives
        .get(provider_field)
        .and_then(|entries| entries.last());
    let provider = match entry.map(|entry| entry.args.as_slice()) {
        Some([super::ServerConfigurationValue::String(provider, _)]) => provider,
        Some(_) => {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid directive '{provider_field}': expected one name of a `{provider_namespace}` provider, without variables"
            ))
            .with_span(entry.and_then(entry_span)));
        }
        None => default_provider.ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Missing `{provider_field}` for `{provider_namespace}`"
            ))
        })?,
    };
    local_ctx.used_directives.insert(provider_field.to_string());
    let Some(provider_validator) = ctx.scoped_validators.get(&ConfigurationValidatorScopedKey {
        namespace: provider_namespace,
        module: provider.to_string(),
    }) else {
        Err(anyhow::anyhow!(
            "`{provider_namespace}` provider not found: {provider}"
        ))?
    };

    let result = provider_validator.validate_block(block, &mut local_ctx);
    merge(ctx, local_ctx);
    result
}

fn format_location(block_name: Option<&str>, span: Option<&ServerConfigurationSpan>) -> String {
    let mut location = block_name.map_or_else(
        || "global configuration".to_string(),
        |name| format!("block '{name}'"),
    );
    if let Some(span) = span {
        let file = span
            .file
            .as_ref()
            .map_or_else(String::new, |file| format!(" in file '{file}'"));
        location = format!(
            "{location}{file} at line {}, column {}",
            span.line, span.column
        );
    }
    location
}

/// A diagnostic emitted by a [`ConfigurationValidator`].
///
/// Diagnostics carry a severity kind, a human-readable message, and an
/// optional source location span. They are collected during validation and
/// reported to the user (or exposed via the admin API as JSON).
#[derive(Clone, Debug, Serialize)]
pub struct ConfigurationValidatorDiagnostic {
    pub kind: ConfigurationValidatorDiagnosticKind,
    pub message: String,
    pub span: Option<ServerConfigurationSpan>,
    /// Optional scope for the diagnostic (e.g., a specific block).
    pub scope: Option<String>,
}

impl std::fmt::Display for ConfigurationValidatorDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.kind,
            format_location(self.scope.as_deref(), self.span.as_ref()),
            self.message
        )
    }
}

/// The severity kind of a [`ConfigurationValidatorDiagnostic`].
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum ConfigurationValidatorDiagnosticKind {
    /// The configuration block contains an invalid or unknown directive.
    /// This is a hard error that prevents the server from starting.
    InvalidConfiguration,
    /// A directive was encountered that is not recognized by any registered
    /// validator. This is typically a typo or an unrecognized module directive.
    UnknownDirective,
    /// The configuration works, but may protect less than its author expects.
    /// This does not prevent the server from starting. It is reported on every
    /// load, and not only by `ferric doctor`.
    SecurityWarning,
    /// A best practice violation was detected. This is a soft warning that
    /// does not prevent the server from starting.
    BestPracticeViolation,
}

impl ConfigurationValidatorDiagnosticKind {
    /// Whether the configuration cannot be used.
    #[must_use]
    pub const fn is_error(self) -> bool {
        match self {
            Self::InvalidConfiguration => true,
            Self::UnknownDirective | Self::SecurityWarning | Self::BestPracticeViolation => false,
        }
    }

    /// Whether the diagnostic is advice that leaves the configuration usable.
    /// Only `ferric doctor` reports advisory diagnostics.
    #[must_use]
    pub const fn is_advisory(self) -> bool {
        match self {
            Self::InvalidConfiguration | Self::UnknownDirective | Self::SecurityWarning => false,
            Self::BestPracticeViolation => true,
        }
    }
}

impl std::fmt::Display for ConfigurationValidatorDiagnosticKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind_str = match self {
            Self::InvalidConfiguration => "Invalid configuration",
            Self::UnknownDirective => "Unknown directive",
            Self::SecurityWarning => "Security warning",
            Self::BestPracticeViolation => "Best practice violation",
        };
        write!(f, "{kind_str}")?;
        Ok(())
    }
}

impl Serialize for ConfigurationValidatorDiagnosticKind {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.collect_str(self)
    }
}

/// An error that occurred while validating configuration.
///
/// Carries the underlying error and an optional source location span for
/// pointing back to the offending directive.
// FIXME: expected failures (missing or unknown provider, argument count or
// type mismatch) are free-form strings with no error class, so a caller can
// only tell them apart by parsing English. Add a typed kind with the dynamic
// data in fields, keeping the span.
#[derive(Debug)]
pub struct ConfigurationValidationError {
    pub inner: Box<dyn std::error::Error>,
    /// The span of the configuration that caused the error, if known.
    pub span: Option<ServerConfigurationSpan>,
}

impl std::error::Error for ConfigurationValidationError {}

impl std::fmt::Display for ConfigurationValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&*self.inner, f)
    }
}

impl From<anyhow::Error> for ConfigurationValidationError {
    fn from(inner: anyhow::Error) -> Self {
        Self {
            inner: inner.into_boxed_dyn_error(),
            span: None,
        }
    }
}

impl From<Box<dyn std::error::Error>> for ConfigurationValidationError {
    fn from(inner: Box<dyn std::error::Error>) -> Self {
        Self { inner, span: None }
    }
}

impl From<std::io::Error> for ConfigurationValidationError {
    fn from(inner: std::io::Error) -> Self {
        Self {
            inner: Box::new(inner),
            span: None,
        }
    }
}

impl From<String> for ConfigurationValidationError {
    fn from(inner: String) -> Self {
        Self {
            inner: anyhow::anyhow!(inner).into_boxed_dyn_error(),
            span: None,
        }
    }
}

impl From<&'static str> for ConfigurationValidationError {
    fn from(inner: &'static str) -> Self {
        Self {
            inner: anyhow::anyhow!(inner).into_boxed_dyn_error(),
            span: None,
        }
    }
}

impl ConfigurationValidationError {
    #[must_use]
    pub fn with_span(mut self, span: Option<ServerConfigurationSpan>) -> Self {
        self.span = span;
        self
    }
}

/// Extract the source location span from a directive entry.
///
/// Returns the entry's own span, falling back to the first argument's span
/// if the entry has no span. Useful for attaching location info to
/// diagnostics.
#[must_use]
pub fn entry_span(entry: &ServerConfigurationDirectiveEntry) -> Option<ServerConfigurationSpan> {
    entry
        .span
        .clone()
        .or_else(|| entry.args.first().and_then(|value| value.span().cloned()))
}

/// Checks a directive that turns something on or off. Its value is a boolean, or
/// missing, which means `true`.
///
/// # Errors
///
/// Returns an error that names the directive for any other value, which
/// [`ServerConfigurationDirectiveEntry::get_flag`] would read as `true`.
pub fn validate_flag(
    entry: &ServerConfigurationDirectiveEntry,
    name: &str,
) -> Result<(), ConfigurationValidationError> {
    let problem = match entry.args.as_slice() {
        [] => return Ok(()),
        [value] if value.as_boolean().is_some() => return Ok(()),
        [_] => "expected a boolean value",
        [_, _, ..] => "expected at most one boolean argument",
    };
    Err(
        ConfigurationValidationError::from(format!("Invalid `{name}` - {problem}"))
            .with_span(entry_span(entry)),
    )
}

/// Checks a directive with settings in its block, of which only the last one in `config` would
/// count. The settings of the others, such as the addresses in `tcp { listen }`, would be lost.
///
/// # Errors
///
/// Returns an error at the second entry if there is one, also if it comes from a snippet.
pub fn validate_single_entry(
    config: &ServerConfigurationBlock,
    directive: &str,
) -> Result<(), ConfigurationValidationError> {
    let entries = config.directives.get(directive);
    let Some(second) = entries.and_then(|entries| entries.get(1)) else {
        return Ok(());
    };
    Err(ConfigurationValidationError::from(format!(
        "Invalid directive '{directive}': only one `{directive}` block is allowed here; put all settings in it"
    ))
    .with_span(entry_span(second)))
}

/// Like [`validate_single_entry`], but accepts `false` as the last value, which turns the
/// directive of a snippet off. This is only for directives that protect nothing.
///
/// # Errors
///
/// Returns an error at the second entry if there are several and the last one is not `false`.
pub fn validate_single_entry_or_off(
    config: &ServerConfigurationBlock,
    directive: &str,
) -> Result<(), ConfigurationValidationError> {
    if config.directives.contains_key(directive) && !config.get_flag(directive) {
        return Ok(());
    }
    validate_single_entry(config, directive)
}

/// Extract the source location span of the entry that applies for a named directive.
///
/// Returns the span of the last entry for the given directive in the
/// block, or `None` if the directive does not exist.
pub fn first_entry_span(
    block: &ServerConfigurationBlock,
    directive: &str,
) -> Option<ServerConfigurationSpan> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.last())
        .and_then(entry_span)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfigurationValue;

    // Requirement: the default provider is for a block that names none, and not for a value that
    // is no name.
    #[test]
    fn a_provider_that_is_no_name_is_refused() {
        struct Accepts;
        impl ConfigurationValidator for Accepts {
            fn validate_block(
                &self,
                _config: &ServerConfigurationBlock,
                _validator_ctx: &mut ConfigurationValidatorContext,
            ) -> Result<(), ConfigurationValidationError> {
                Ok(())
            }
        }
        let key = ConfigurationValidatorScopedKey {
            namespace: "logformat",
            module: "text".to_owned(),
        };
        let accepts: Box<dyn ConfigurationValidator> = Box::new(Accepts);
        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::new(std::iter::once((key, accepts)).collect()),
            diagnostics: Vec::new(),
            scope: None,
        };
        let text = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        for (values, is_valid) in [
            (None, true),
            (Some(vec![text("text")]), true),
            (Some(vec![text("other")]), false),
            (Some(vec![ServerConfigurationValue::Number(5, None)]), false),
            (Some(vec![text("text"), text("text")]), false),
            (Some(Vec::new()), false),
        ] {
            let entry = values
                .clone()
                .map(|args| ServerConfigurationDirectiveEntry {
                    args,
                    ..ServerConfigurationDirectiveEntry::default()
                });
            let directives = entry.map(|entry| ("format".to_owned(), vec![entry]));
            let block = ServerConfigurationBlock {
                directives: std::sync::Arc::new(directives.into_iter().collect()),
                ..ServerConfigurationBlock::default()
            };
            let result =
                validate_scoped_block_flat(&block, &mut ctx, "format", "logformat", Some("text"));
            assert_eq!(result.is_ok(), is_valid, "{values:?}");
        }
    }

    // Requirement: no block of settings replaces another one without an error, and `false` at the
    // end is what counts, as documented.
    #[test]
    fn a_repeated_block_is_refused_at_its_position() {
        let entry = |line, value: Option<bool>| ServerConfigurationDirectiveEntry {
            args: value
                .map(|value| ServerConfigurationValue::Boolean(value, None))
                .into_iter()
                .collect(),
            children: None,
            span: Some(ServerConfigurationSpan {
                line,
                column: 1,
                file: None,
            }),
        };
        let config = |values: &[Option<bool>]| ServerConfigurationBlock {
            directives: std::sync::Arc::new(
                std::iter::once((
                    "cors".to_owned(),
                    (1..)
                        .zip(values)
                        .map(|(line, &on)| entry(line, on))
                        .collect(),
                ))
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        };
        for (values, is_single, is_single_or_off) in [
            (&[None][..], true, true),
            (&[Some(false)], true, true),
            (&[None, None], false, false),
            (&[Some(false), None], false, false),
            (&[None, Some(false)], false, true),
        ] {
            let config = config(values);
            validate_single_entry(&config, "tcp").unwrap();
            validate_single_entry_or_off(&config, "tcp").unwrap();
            for (result, is_valid) in [
                (validate_single_entry(&config, "cors"), is_single),
                (
                    validate_single_entry_or_off(&config, "cors"),
                    is_single_or_off,
                ),
            ] {
                assert_eq!(result.is_ok(), is_valid, "{values:?}");
                let Err(error) = result else { continue };
                assert_eq!(error.span.as_ref().map(|span| span.line), Some(2));
                assert!(
                    error.to_string().contains("only one `cors` block"),
                    "{error}"
                );
            }
        }
    }

    // Requirement: only best-practice advice is left out of `ferric run` and
    // `ferric validate`; everything else is always reported.
    #[test]
    fn only_best_practice_violations_are_advisory() {
        assert!(ConfigurationValidatorDiagnosticKind::BestPracticeViolation.is_advisory());
        assert!(!ConfigurationValidatorDiagnosticKind::InvalidConfiguration.is_advisory());
        assert!(!ConfigurationValidatorDiagnosticKind::UnknownDirective.is_advisory());
        assert!(!ConfigurationValidatorDiagnosticKind::SecurityWarning.is_advisory());
    }
}
