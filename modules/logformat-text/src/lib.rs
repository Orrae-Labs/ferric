#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;

use chrono::{DateTime, Local, TimeZone};
use ferric_core::config::ServerConfigurationValue;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, first_entry_span,
};
use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::{config_validator_scoped_key, validate_directive};
use ferric_observability::{
    AccessVisitor, ApplicationLogFormatterContext, LogFormatterContext, LogLevel,
    request_header_field, response_header_field,
};

// Default Enhanced Combined Log Format pattern
const DEFAULT_ECLF_PATTERN: &str = "%client_ip - %auth_user [%t] \"%method %path_and_query %version\" %status %content_length \"%{Referer}i\" \"%{User-Agent}i\" \"%{Host}i\" \"%trace_id\"";

#[derive(Debug, Clone, PartialEq)]
enum FormatToken {
    /// %`field_name` - Access log field
    Field(String),
    /// %{Header-Name}i - Request header, held as its access log field name
    Header(String),
    /// %{Header-Name}o - Response header, held as its access log field name
    ResponseHeader(String),
    /// %{format}t or %t - Timestamp
    Timestamp(Option<String>),
    /// Literal text (including escaped %%)
    Literal(String),
}

#[derive(Debug)]
struct FormatPattern {
    tokens: Vec<FormatToken>,
}

/// Why a pattern is invalid.
#[derive(Debug, PartialEq, Eq)]
enum PatternError {
    /// A `%{` without a `}`. Holds the text after it.
    Unterminated(String),
    /// `%{...}` without a known letter after it. Holds the text in the braces.
    UnknownKind(String),
    /// `%{}i` or `%{}o`.
    NoHeaderName,
    /// A `%` before this character, or at the end.
    UnknownToken(Option<char>),
}

impl std::fmt::Display for PatternError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unterminated(text) => write!(f, "`%{{{text}` has no `}}`"),
            Self::UnknownKind(text) => write!(
                f,
                "`%{{{text}}}` needs an `i` (request header), `o` (response header) or `t` (time) \
                 after it"
            ),
            Self::NoHeaderName => write!(f, "`%{{}}` needs the name of a header"),
            Self::UnknownToken(next) => {
                let next = next.map_or_default(String::from);
                write!(f, "`%{next}` is no token; write `%%` for a percent sign")
            }
        }
    }
}

impl std::error::Error for PatternError {}

type Characters<'a> = std::iter::Peekable<std::str::Chars<'a>>;

impl FormatPattern {
    /// # Errors
    ///
    /// Returns an error if a `%` in the pattern does not start a token.
    fn parse(pattern: &str) -> Result<Self, PatternError> {
        let mut tokens = Vec::new();
        let mut chars = pattern.chars().peekable();
        let mut literal = String::new();

        while let Some(c) = chars.next() {
            if c != '%' {
                literal.push(c);
                continue;
            }
            if chars.next_if_eq(&'%').is_some() {
                literal.push('%');
                continue;
            }
            if !literal.is_empty() {
                tokens.push(FormatToken::Literal(std::mem::take(&mut literal)));
            }
            tokens.push(Self::parse_token(&mut chars)?);
        }

        if !literal.is_empty() {
            tokens.push(FormatToken::Literal(literal));
        }
        Ok(Self { tokens })
    }

    /// Parses the token after a `%`.
    fn parse_token(chars: &mut Characters<'_>) -> Result<FormatToken, PatternError> {
        if chars.next_if_eq(&'{').is_some() {
            return Self::parse_braced_token(chars);
        }
        if !chars.peek().is_some_and(|c| c.is_alphabetic() || *c == '_') {
            return Err(PatternError::UnknownToken(chars.next()));
        }
        let mut field_name = String::new();
        while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
            field_name.push(c);
        }
        Ok(if field_name == "t" {
            FormatToken::Timestamp(None)
        } else {
            FormatToken::Field(field_name)
        })
    }

    fn parse_braced_token(chars: &mut Characters<'_>) -> Result<FormatToken, PatternError> {
        let mut inner = String::new();
        loop {
            match chars.next() {
                Some('}') => break,
                Some(c) => inner.push(c),
                None => return Err(PatternError::Unterminated(inner)),
            }
        }

        match chars.next() {
            Some('i' | 'o') if inner.is_empty() => Err(PatternError::NoHeaderName),
            Some('i') => Ok(FormatToken::Header(request_header_field(&inner))),
            Some('o') => Ok(FormatToken::ResponseHeader(response_header_field(&inner))),
            Some('t') => Ok(FormatToken::Timestamp(Some(inner))),
            Some(_) | None => Err(PatternError::UnknownKind(inner)),
        }
    }

    fn format<Tz: TimeZone>(
        &self,
        fields: &HashMap<String, String>,
        timestamp_format: Option<&str>,
        now: impl Fn() -> DateTime<Tz>,
    ) -> String
    where
        Tz::Offset: std::fmt::Display,
    {
        let mut output = String::with_capacity(256);

        for token in &self.tokens {
            match token {
                FormatToken::Field(field)
                | FormatToken::Header(field)
                | FormatToken::ResponseHeader(field) => {
                    let value = fields
                        .get(field.as_str())
                        .map_or("-", std::string::String::as_str);
                    output.push_str(value);
                }
                FormatToken::Timestamp(Some(format)) => {
                    push_timestamp(&mut output, &now(), format);
                }
                FormatToken::Timestamp(None) => {
                    // Use configured timestamp_format or CLF default
                    let fmt = timestamp_format.unwrap_or("%d/%b/%Y:%H:%M:%S %z");
                    push_timestamp(&mut output, &now(), fmt);
                }
                FormatToken::Literal(text) => {
                    output.push_str(text);
                }
            }
        }

        // Strip away control characters for safety (e.g., newlines)
        output.retain(|c| !c.is_control());

        output
    }
}

/// Appends `now` in the strftime `format`, or `-` when the format is invalid.
fn push_timestamp<Tz: TimeZone>(output: &mut String, now: &DateTime<Tz>, format: &str)
where
    Tz::Offset: std::fmt::Display,
{
    match format_timestamp(now, format) {
        Ok(timestamp) => output.push_str(&timestamp),
        Err(std::fmt::Error) => output.push('-'),
    }
}

/// # Errors
///
/// Returns an error when the format is invalid. `to_string` would panic then.
/// Only formatting tells, as chrono has specifiers that it can only parse.
fn format_timestamp<Tz: TimeZone>(
    now: &DateTime<Tz>,
    format: &str,
) -> Result<String, std::fmt::Error>
where
    Tz::Offset: std::fmt::Display,
{
    let mut timestamp = String::new();
    write!(timestamp, "{}", now.format(format))?;
    Ok(timestamp)
}

type TextConfig = (Arc<FormatPattern>, Option<String>, Vec<String>);

/// # Errors
///
/// Returns an error if `access_pattern` is invalid.
fn parse_config(
    log_config: &ferric_core::config::ServerConfigurationBlock,
) -> Result<TextConfig, PatternError> {
    let pattern_str = log_config
        .directives
        .get("access_pattern")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|arg| arg.as_string_with_interpolations(&std::collections::HashMap::new()))
        .unwrap_or_else(|| DEFAULT_ECLF_PATTERN.to_string());

    let timestamp_format = log_config
        .directives
        .get("timestamp_format")
        .and_then(|entries| entries.last())
        .and_then(|entry| entry.args.first())
        .and_then(|arg| arg.as_string_with_interpolations(&std::collections::HashMap::new()));

    // Parse enabled fields (optional field filtering like JSON module)
    let enabled_fields: Vec<String> =
        log_config
            .directives
            .get("fields")
            .map_or_default(|entries| {
                entries
                    .iter()
                    .flat_map(|entry| entry.args.iter())
                    .filter_map(|arg| {
                        arg.as_string_with_interpolations(&std::collections::HashMap::new())
                    })
                    .collect::<Vec<_>>()
            });

    let pattern = get_or_compile_pattern(&pattern_str)?;
    Ok((pattern, timestamp_format, enabled_fields))
}

// FIXME: PATTERN_CACHE is a process-wide static that never evicts, and it
// is locked once per access event. Compiling the pattern once per log
// config block needs the formatter provider API to carry compiled state.
static PATTERN_CACHE: std::sync::LazyLock<parking_lot::Mutex<HashMap<String, Arc<FormatPattern>>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(HashMap::new()));

fn get_or_compile_pattern(pattern_str: &str) -> Result<Arc<FormatPattern>, PatternError> {
    if let Some(pattern) = PATTERN_CACHE.lock().get(pattern_str) {
        return Ok(Arc::clone(pattern));
    }
    let pattern = Arc::new(FormatPattern::parse(pattern_str)?);
    PATTERN_CACHE
        .lock()
        .insert(pattern_str.to_string(), Arc::clone(&pattern));
    Ok(pattern)
}

struct TextVisitor<'a> {
    fields: HashMap<String, String>,
    enabled_fields: &'a [String],
}

impl<'a> TextVisitor<'a> {
    fn new(enabled_fields: &'a [String]) -> Self {
        Self {
            fields: HashMap::new(),
            enabled_fields,
        }
    }

    fn is_enabled(&self, name: &str) -> bool {
        self.enabled_fields.is_empty() || self.enabled_fields.iter().any(|f| f == name)
    }
}

impl AccessVisitor for TextVisitor<'_> {
    fn field_string(&mut self, name: &str, value: &str) {
        if self.is_enabled(name) {
            self.fields.insert(name.to_string(), value.to_string());
        }
    }

    fn field_u64(&mut self, name: &str, value: u64) {
        if self.is_enabled(name) {
            self.fields.insert(name.to_string(), value.to_string());
        }
    }

    fn field_f64(&mut self, name: &str, value: f64) {
        if self.is_enabled(name) {
            self.fields.insert(name.to_string(), value.to_string());
        }
    }

    fn field_bool(&mut self, name: &str, value: bool) {
        if self.is_enabled(name) {
            self.fields.insert(name.to_string(), value.to_string());
        }
    }
}

struct TextFormatObservabilityProvider;

impl Provider<LogFormatterContext> for TextFormatObservabilityProvider {
    fn name(&self) -> &'static str {
        "text"
    }

    fn execute(&self, ctx: &mut LogFormatterContext) -> Result<(), Box<dyn std::error::Error>> {
        let (pattern, timestamp_format, enabled_fields) = parse_config(&ctx.log_config)?;
        let mut visitor = TextVisitor::new(&enabled_fields);
        ctx.access_event.visit(&mut visitor);

        let output = pattern.format(&visitor.fields, timestamp_format.as_deref(), Local::now);

        ctx.output = Some(output);
        Ok(())
    }
}

struct TextFormatApplicationObservabilityProvider;

impl Provider<ApplicationLogFormatterContext> for TextFormatApplicationObservabilityProvider {
    fn name(&self) -> &'static str {
        "text"
    }

    fn execute(
        &self,
        ctx: &mut ApplicationLogFormatterContext,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let trace_id_part = ctx
            .log_event
            .trace_context
            .as_ref()
            .map_or_default(|t| format!("[trace={}] ", t.trace_id));
        let line = format!(
            "[{} {}] {}{}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
            match ctx.log_event.level {
                LogLevel::Error => "ERROR",
                LogLevel::Warn => "WARN",
                LogLevel::Info => "INFO",
                LogLevel::Debug => "DEBUG",
            },
            trace_id_part,
            ctx.log_event.message.trim()
        );
        ctx.output = Some(line);

        Ok(())
    }
}

pub struct TextFormatObservabilityModuleLoader;

impl ModuleLoader for TextFormatObservabilityModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        registry
            .with_provider::<LogFormatterContext, _>(|| Arc::new(TextFormatObservabilityProvider))
            .with_provider::<ApplicationLogFormatterContext, _>(|| {
                Arc::new(TextFormatApplicationObservabilityProvider)
            })
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "fields",
                    usage: "fields <name>...",
                    description: "This directive specifies the log field names to include in text output. Empty means all fields.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "access_pattern",
                    usage: "access_pattern <pattern>",
                    description: "This directive specifies the access log format pattern for text output.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "timestamp_format",
                    usage: "timestamp_format <format>",
                    description: "This directive specifies the timestamp format for text log output.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            );
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            ferric_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferric_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("logformat", "text"),
            Box::new(TextFormatLogFormatConfigurationValidator),
        );
        registry.insert(
            config_validator_scoped_key!("logformat_application", "text"),
            Box::new(TextFormatApplicationLogFormatConfigurationValidator),
        );
    }
}

struct TextFormatLogFormatConfigurationValidator;

impl ConfigurationValidator for TextFormatLogFormatConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferric_core::config::ServerConfigurationBlock,
        validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        validate_directive!(config, validator_ctx.used_directives, fields, optional args(*) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, access_pattern, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});
        validate_directive!(config, validator_ctx.used_directives, timestamp_format, optional args(1) => [ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)], {});

        let (pattern, timestamp_format, _fields) = parse_config(config).map_err(|error| {
            ConfigurationValidationError::from(format!("Invalid `access_pattern` - {error}"))
                .with_span(first_entry_span(config, "access_pattern"))
        })?;
        let pattern_formats = pattern.tokens.iter().filter_map(|token| match token {
            FormatToken::Timestamp(format) => {
                format.as_deref().map(|format| ("access_pattern", format))
            }
            FormatToken::Field(_)
            | FormatToken::Header(_)
            | FormatToken::ResponseHeader(_)
            | FormatToken::Literal(_) => None,
        });
        let timestamp_format = timestamp_format
            .as_deref()
            .map(|format| ("timestamp_format", format));
        for (directive, format) in pattern_formats.chain(timestamp_format) {
            if format_timestamp(&Local::now(), format).is_err() {
                let error = ConfigurationValidationError::from(format!(
                    "Invalid `{directive}` - `{format}` is not a valid strftime format"
                ));
                return Err(error.with_span(first_entry_span(config, directive)));
            }
        }

        Ok(())
    }
}

struct TextFormatApplicationLogFormatConfigurationValidator;

impl ConfigurationValidator for TextFormatApplicationLogFormatConfigurationValidator {
    fn validate_block(
        &self,
        _config: &ferric_core::config::ServerConfigurationBlock,
        _validator_ctx: &mut ferric_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        // STUB: currently, there are no additional directives that need to be validated
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_time() -> DateTime<chrono::FixedOffset> {
        chrono::FixedOffset::east_opt(2 * 3600)
            .unwrap()
            .with_ymd_and_hms(2026, 4, 5, 12, 34, 56)
            .unwrap()
    }

    #[test]
    fn parses_timestamp_token_with_format() {
        let pattern = FormatPattern::parse("%{%Y-%m-%d}t").unwrap();
        assert_eq!(
            pattern.tokens,
            vec![FormatToken::Timestamp(Some("%Y-%m-%d".to_string()))]
        );
    }

    #[test]
    fn parses_escaped_percent() {
        let pattern = FormatPattern::parse("%%test").unwrap();
        assert_eq!(
            pattern.tokens,
            vec![FormatToken::Literal("%test".to_string())]
        );
    }

    #[test]
    fn parses_mixed_tokens() {
        let pattern = FormatPattern::parse("%client_ip - %method \"%{User-Agent}i\"").unwrap();
        assert_eq!(
            pattern.tokens,
            vec![
                FormatToken::Field("client_ip".to_string()),
                FormatToken::Literal(" - ".to_string()),
                FormatToken::Field("method".to_string()),
                FormatToken::Literal(" \"".to_string()),
                FormatToken::Header("header_user_agent".to_string()),
                FormatToken::Literal("\"".to_string()),
            ]
        );
    }

    #[test]
    fn parses_clf_default() {
        // Requirement: the Enhanced Combined Log Format, i.e. the Combined Log
        // Format (client, identity, user, time, request line, status, size,
        // Referer, User-Agent) with the Host header and trace ID appended.
        // The identity column is the literal `-`.
        let pattern = FormatPattern::parse(DEFAULT_ECLF_PATTERN).unwrap();
        let field = |name: &str| FormatToken::Field(name.to_string());
        let literal = |text: &str| FormatToken::Literal(text.to_string());
        let header = |name: &str| FormatToken::Header(name.to_string());
        assert_eq!(
            pattern.tokens,
            vec![
                field("client_ip"),
                literal(" - "),
                field("auth_user"),
                literal(" ["),
                FormatToken::Timestamp(None),
                literal("] \""),
                field("method"),
                literal(" "),
                field("path_and_query"),
                literal(" "),
                field("version"),
                literal("\" "),
                field("status"),
                literal(" "),
                field("content_length"),
                literal(" \""),
                header("header_referer"),
                literal("\" \""),
                header("header_user_agent"),
                literal("\" \""),
                header("header_host"),
                literal("\" \""),
                field("trace_id"),
                literal("\""),
            ]
        );
    }

    #[test]
    fn formats_fields_from_map() {
        let pattern = FormatPattern::parse("%client_ip %method %status").unwrap();
        let mut fields = HashMap::new();
        fields.insert("client_ip".to_string(), "192.168.1.1".to_string());
        fields.insert("method".to_string(), "GET".to_string());
        fields.insert("status".to_string(), "200".to_string());

        let output = pattern.format(&fields, None, fixed_time);
        assert_eq!(output, "192.168.1.1 GET 200");
    }

    #[test]
    fn formats_missing_field_as_dash() {
        let pattern = FormatPattern::parse("%client_ip %missing %status").unwrap();
        let mut fields = HashMap::new();
        fields.insert("client_ip".to_string(), "10.0.0.1".to_string());
        fields.insert("status".to_string(), "404".to_string());

        let output = pattern.format(&fields, None, fixed_time);
        assert_eq!(output, "10.0.0.1 - 404");
    }

    #[test]
    fn formats_header_from_map() {
        let pattern = FormatPattern::parse("%{Referer}i").unwrap();
        let mut fields = HashMap::new();
        fields.insert(
            "header_referer".to_string(),
            "http://example.com".to_string(),
        );

        let output = pattern.format(&fields, None, fixed_time);
        assert_eq!(output, "http://example.com");
    }

    #[test]
    fn formats_missing_header_as_dash() {
        let pattern = FormatPattern::parse("%{Referer}i").unwrap();
        let fields = HashMap::new();

        let output = pattern.format(&fields, None, fixed_time);
        assert_eq!(output, "-");
    }

    #[test]
    fn formats_timestamp_with_custom_format() {
        let pattern = FormatPattern::parse("%{%Y-%m-%d %H:%M:%S}t").unwrap();
        let fields = HashMap::new();

        let output = pattern.format(&fields, None, fixed_time);
        assert_eq!(output, "2026-04-05 12:34:56");
    }

    #[test]
    fn formats_bare_timestamp_in_clf_by_default() {
        let pattern = FormatPattern::parse("[%t]").unwrap();
        let output = pattern.format(&HashMap::new(), None, fixed_time);
        assert_eq!(output, "[05/Apr/2026:12:34:56 +0200]");
    }

    #[test]
    fn reads_the_clock_once_per_timestamp_token() {
        let reads = std::cell::Cell::new(0_u32);
        let counting_clock = || {
            reads.set(reads.get() + 1);
            fixed_time()
        };

        let pattern = FormatPattern::parse("%t %{%Y}t").unwrap();
        let output = pattern.format(&HashMap::new(), None, counting_clock);
        assert_eq!(output, "05/Apr/2026:12:34:56 +0200 2026");
        assert_eq!(reads.get(), 2);

        reads.set(0);
        let pattern = FormatPattern::parse("%h %s").unwrap();
        pattern.format(&HashMap::new(), None, counting_clock);
        assert_eq!(reads.get(), 0);
    }

    #[test]
    fn formats_bare_timestamp_with_configured_format() {
        let pattern = FormatPattern::parse("[%t]").unwrap();
        let output = pattern.format(&HashMap::new(), Some("%Y%m%dT%H%M%S"), fixed_time);
        assert_eq!(output, "[20260405T123456]");
    }

    #[test]
    fn visitor_collects_fields() {
        let mut visitor = TextVisitor::new(&[]);
        visitor.field_string("method", "POST");
        visitor.field_u64("status", 201);
        visitor.field_f64("duration_secs", 0.123);
        visitor.field_bool("is_secure", true);

        assert_eq!(visitor.fields.get("method").unwrap(), "POST");
        assert_eq!(visitor.fields.get("status").unwrap(), "201");
        assert!(
            visitor
                .fields
                .get("duration_secs")
                .unwrap()
                .starts_with("0.123")
        );
        assert_eq!(visitor.fields.get("is_secure").unwrap(), "true");
    }

    #[test]
    fn visitor_respects_enabled_fields() {
        let enabled = ["method".to_string(), "status".to_string()];
        let mut visitor = TextVisitor::new(&enabled);
        visitor.field_string("method", "GET");
        visitor.field_string("path", "/secret");
        visitor.field_u64("status", 200);

        assert_eq!(visitor.fields.len(), 2);
        assert!(visitor.fields.contains_key("method"));
        assert!(visitor.fields.contains_key("status"));
        assert!(!visitor.fields.contains_key("path"));
    }

    fn validate(directive: &str, value: &str) -> Result<(), String> {
        let entry = ferric_core::config::ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(value.to_string(), None)],
            children: None,
            span: None,
        };
        let config = ferric_core::config::ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((directive.to_string(), vec![entry])).collect()),
            ..Default::default()
        };
        let mut ctx = ferric_core::config::validator::ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        TextFormatLogFormatConfigurationValidator
            .validate_block(&config, &mut ctx)
            .map_err(|error| error.to_string())
    }

    // Requirement: a pattern that cannot be written as it is meant is a configuration error.
    #[test]
    fn invalid_patterns_are_refused() {
        for (pattern, reason) in [
            ("%status %{Referer}", "%{Referer}"),
            ("%{Referer}x", "%{Referer}"),
            ("a %{Referer", "no `}`"),
            ("%{}i", "name of a header"),
            ("100%", "`%`"),
            ("% status", "`% `"),
            ("%\"", "`%\"`"),
        ] {
            let error = validate("access_pattern", pattern).unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        assert_eq!(
            validate("access_pattern", "%{Referer}i} {%status} 100%%"),
            Ok(())
        );
    }

    // Requirement: a timestamp format that chrono cannot use is a
    // configuration error, and never a panic while a request is logged.
    #[test]
    fn invalid_timestamp_formats_are_refused() {
        assert_eq!(validate("timestamp_format", "%Y-%m-%d"), Ok(()));
        assert_eq!(validate("access_pattern", "%t %{%H:%M}t %status"), Ok(()));
        for (directive, value) in [
            ("timestamp_format", "%Y-%Q"),
            ("timestamp_format", "%"),
            // chrono can parse this one, but not write it.
            ("timestamp_format", "%d/%b/%Y %#z"),
            ("access_pattern", "%{%#z}t"),
            ("access_pattern", "%client_ip %{%Q}t"),
        ] {
            let error = validate(directive, value).unwrap_err();
            assert!(error.contains(directive), "{error}");
        }

        let pattern = FormatPattern::parse("%t|%{%Q}t|%{%Y %#z}t").unwrap();
        assert_eq!(
            pattern.format(&HashMap::new(), Some("%Q"), fixed_time),
            "-|-|-"
        );
    }
}
