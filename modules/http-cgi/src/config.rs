use std::collections::{HashMap, HashSet};
use std::time::Duration;

use ferric_core::config::ServerConfigurationValue;
use ferric_http::HttpContext;

/*
  cgi {
    extension ".php"
    interpreter ".php" php-cgi ...
    # or interpreter ".php" false
    environment "A" "B"
    output_timeout "5m"
    # or output_timeout false
    request_buffer 1048576
  }
*/

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiConfiguration {
    pub additional_extensions: HashSet<String>,
    pub interpreters: HashMap<String, InterpreterSetting>,
    pub environment: HashMap<String, String>,
    /// `None` means no limit.
    pub output_timeout: Option<Duration>,
    /// The most bytes of a body without a length to keep in the memory.
    pub request_buffer: usize,
    /// Whether the program gets the `Authorization` that Ferric has accepted.
    pub passes_authorization: bool,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum InterpreterSetting {
    Disabled,
    Command(Vec<String>),
}

/// The `timeout` of a request without one in the configuration.
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_mins(5);

impl CgiConfiguration {
    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Option<Self> {
        let cgi_config = ctx.configuration.get_entry("cgi", false)?;
        if !cgi_config.get_flag() {
            return None;
        }
        let Some(cgi_children) = cgi_config.children.as_ref() else {
            return Some(Self {
                additional_extensions: HashSet::new(),
                interpreters: HashMap::new(),
                environment: HashMap::new(),
                output_timeout: default_output_timeout(ctx),
                request_buffer: ferric_http::cgi::request_buffer(None),
                passes_authorization: ferric_http::cgi::passes_authorization(None),
            });
        };

        let mut additional_extensions = HashSet::new();
        if let Some(entries) = cgi_children.directives.get("extension") {
            for entry in entries {
                for arg in &entry.args {
                    if let Some(extension) = arg.as_str() {
                        additional_extensions.insert(extension.to_lowercase());
                    }
                }
            }
        }

        let mut interpreters = HashMap::new();
        if let Some(entries) = cgi_children.directives.get("interpreter") {
            for entry in entries {
                let mut args_iter = entry.args.iter();
                if let Some(extension) = args_iter.next().and_then(|v| v.as_str()) {
                    let is_disabled = args_iter.clone().any(|arg| arg.as_boolean() == Some(false));
                    let interpreter_args: Vec<String> = args_iter
                        .filter_map(|arg| arg.as_str().map(str::to_owned))
                        .collect();
                    interpreters.insert(
                        extension.to_string(),
                        if is_disabled || interpreter_args.is_empty() {
                            InterpreterSetting::Disabled
                        } else {
                            InterpreterSetting::Command(interpreter_args)
                        },
                    );
                }
            }
        }

        let mut environment = HashMap::new();
        if let Some(entries) = cgi_children.directives.get("environment") {
            for entry in entries {
                let mut args_iter = entry.args.iter();
                if let Some(name) = args_iter.next().and_then(|v| v.as_str())
                    && let Some(value) = args_iter
                        .next()
                        .and_then(|v| v.as_string_with_interpolations(ctx))
                {
                    environment.insert(name.to_string(), value);
                }
            }
        }

        let output_timeout = cgi_children
            .get_value("output_timeout")
            .and_then(parse_output_timeout)
            .unwrap_or_else(|| default_output_timeout(ctx));

        Some(Self {
            additional_extensions,
            interpreters,
            environment,
            output_timeout,
            request_buffer: ferric_http::cgi::request_buffer(Some(cgi_children)),
            passes_authorization: ferric_http::cgi::passes_authorization(Some(cgi_children)),
        })
    }
}

/// The `timeout` of the request, so that raising it or turning it off is enough for
/// programs that take long. It already limits the time until a program sends its headers.
fn default_output_timeout(ctx: &HttpContext) -> Option<Duration> {
    ctx.configuration
        .get_nested_value("http", "timeout", false)
        .and_then(parse_output_timeout)
        .unwrap_or(Some(DEFAULT_REQUEST_TIMEOUT))
}

/// The time limit that a value sets, with `Some(None)` for `false`. `None` if it is invalid.
#[expect(
    clippy::option_option,
    reason = "an invalid value and no limit are different, and both callers handle them at once"
)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_output_timeout(value: &ServerConfigurationValue) -> Option<Option<Duration>> {
    if value.as_boolean() == Some(false) {
        return Some(None);
    }
    value
        .as_duration()
        .filter(|duration| !duration.is_zero())
        .map(Some)
}
