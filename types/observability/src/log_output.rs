//! Log lines for the backends that write them, and their failures.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ferric_core::config::ServerConfigurationBlock;
use ferric_core::registry::Registry;

use crate::{AccessEvent, ApplicationLogFormatterContext, LogEvent, LogFormatterContext};

/// The formatter of a block that names none.
const DEFAULT_FORMATTER: &str = "text";

/// Why there is no log line for an event.
#[derive(Debug)]
pub enum FormatError {
    /// No module provides the formatter with this name.
    NoFormatter(String),
    /// The formatter with this name has set no output.
    NoOutput(String),
    Failed {
        formatter: String,
        reason: String,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Log lines are lost: ")?;
        match self {
            Self::NoFormatter(name) => write!(f, "there is no log format `{name}`"),
            Self::NoOutput(name) => write!(f, "the log format `{name}` returned nothing"),
            Self::Failed { formatter, reason } => {
                write!(f, "the log format `{formatter}` failed: {reason}")
            }
        }
    }
}

impl Error for FormatError {}

fn formatter_name<'a>(log_config: &'a ServerConfigurationBlock, directive: &str) -> &'a str {
    log_config
        .get_value(directive)
        .and_then(|value| value.as_str())
        .unwrap_or(DEFAULT_FORMATTER)
}

/// Formats `event` with the `format` of `log_config`.
///
/// # Errors
///
/// Returns why there is no line for the event.
pub fn format_access_event(
    event: &Arc<dyn AccessEvent>,
    log_config: &Arc<ServerConfigurationBlock>,
    registry: &Registry,
) -> Result<String, FormatError> {
    let name = formatter_name(log_config, "format");
    let formatter = registry
        .get_provider_registry::<LogFormatterContext>()
        .and_then(|formatters| formatters.get(name))
        .ok_or_else(|| FormatError::NoFormatter(name.to_owned()))?;
    let mut context = LogFormatterContext {
        access_event: Arc::clone(event),
        log_config: Arc::clone(log_config),
        output: None,
    };
    formatter
        .execute(&mut context)
        .map_err(|error| FormatError::Failed {
            formatter: name.to_owned(),
            reason: error.to_string(),
        })?;
    context
        .output
        .ok_or_else(|| FormatError::NoOutput(name.to_owned()))
}

/// Formats `event` with the `error_format` of `log_config`.
///
/// # Errors
///
/// Returns why there is no line for the event.
pub fn format_log_event(
    event: &LogEvent,
    log_config: &Arc<ServerConfigurationBlock>,
    registry: &Registry,
) -> Result<String, FormatError> {
    let name = formatter_name(log_config, "error_format");
    let formatter = registry
        .get_provider_registry::<ApplicationLogFormatterContext>()
        .and_then(|formatters| formatters.get(name))
        .ok_or_else(|| FormatError::NoFormatter(name.to_owned()))?;
    let mut context = ApplicationLogFormatterContext {
        log_event: event.clone(),
        log_config: Arc::clone(log_config),
        output: None,
    };
    formatter
        .execute(&mut context)
        .map_err(|error| FormatError::Failed {
            formatter: name.to_owned(),
            reason: error.to_string(),
        })?;
    context
        .output
        .ok_or_else(|| FormatError::NoOutput(name.to_owned()))
}

/// The message of `error`, followed by those of its causes. Errors of HTTP clients
/// leave the cause out of their own message, such as a refused connection.
#[must_use]
pub fn with_causes(error: &(dyn Error + 'static)) -> String {
    let mut text = error.to_string();
    for cause in std::iter::successors(error.source(), |&cause| cause.source()) {
        let message = cause.to_string();
        // Some errors, such as `io::Error`, already show their cause.
        if !text.ends_with(&message) {
            text.push_str(": ");
            text.push_str(&message);
        }
    }
    text
}

/// How long the same failure is not reported again.
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// Most failures reported in one interval. A failure can name a file, and the name can come from
/// a request.
const MAX_REPORTS: usize = 64;

/// Reports the failures of a log backend in the log of Ferric itself, where one failure can
/// follow for each request.
#[derive(Default)]
pub struct FailureLog {
    reported: HashMap<String, Instant>,
}

impl FailureLog {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Logs the failure, unless it was logged shortly before.
    pub fn report(&mut self, failure: &impl fmt::Display) {
        let failure = failure.to_string();
        if self.is_due(&failure, Instant::now()) {
            ferric_core::log_error!("{failure}");
        }
    }

    fn is_due(&mut self, failure: &str, now: Instant) -> bool {
        self.reported
            .retain(|_, reported| now.duration_since(*reported) < REPORT_INTERVAL);
        if self.reported.len() >= MAX_REPORTS || self.reported.contains_key(failure) {
            return false;
        }
        self.reported.insert(failure.to_owned(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::providers::Provider;
    use ferric_core::registry::RegistryBuilder;

    use super::*;
    use crate::LogLevel;

    // Requirement: a failure is reported once a minute, and requests cannot flood the log with
    // failures that differ.
    #[test]
    fn failures_are_reported_at_a_limited_rate() {
        let mut failures = FailureLog::new();
        let start = Instant::now();
        assert!(failures.is_due("a", start));
        assert!(!failures.is_due("a", start + REPORT_INTERVAL / 2));
        assert!(failures.is_due("a", start + REPORT_INTERVAL));

        let reported = (0..1000)
            .filter(|number| failures.is_due(&number.to_string(), start + REPORT_INTERVAL))
            .count();
        assert_eq!(reported, MAX_REPORTS - 1);
    }

    struct Formatter {
        name: &'static str,
        result: Result<Option<&'static str>, &'static str>,
    }

    impl Provider<ApplicationLogFormatterContext> for Formatter {
        fn name(&self) -> &str {
            self.name
        }

        fn execute(
            &self,
            context: &mut ApplicationLogFormatterContext,
        ) -> Result<(), Box<dyn Error>> {
            context.output = self.result?.map(str::to_owned);
            Ok(())
        }
    }

    // Requirement: the error tells why there is no line.
    #[test]
    fn a_lost_line_has_a_reason() {
        let mut registry = RegistryBuilder::new();
        for (name, result) in [
            ("text", Ok(Some("line"))),
            ("silent", Ok(None)),
            ("broken", Err("no reason")),
        ] {
            registry = registry.with_provider::<ApplicationLogFormatterContext, _>(move || {
                Arc::new(Formatter { name, result })
            });
        }
        let registry = registry.build();
        let event = LogEvent {
            level: LogLevel::Info,
            message: String::new(),
            summary: "".into(),
            target: "test",
            attributes: Vec::new(),
            trace_context: None,
        };
        for (name, expected) in [
            (None, Ok("line")),
            (Some("silent"), Err("`silent` returned nothing")),
            (Some("broken"), Err("`broken` failed: no reason")),
            (Some("missing"), Err("no log format `missing`")),
        ] {
            let mut block = ServerConfigurationBlock::default();
            if let Some(name) = name {
                let entry = ferric_core::config::ServerConfigurationDirectiveEntry {
                    args: vec![ferric_core::config::ServerConfigurationValue::String(
                        name.to_owned(),
                        None,
                    )],
                    ..Default::default()
                };
                block.directives =
                    Arc::new(std::iter::once(("error_format".to_owned(), vec![entry])).collect());
            }
            match (
                format_log_event(&event, &Arc::new(block), &registry),
                expected,
            ) {
                (Ok(line), Ok(expected)) => assert_eq!(line, expected),
                (Err(error), Err(expected)) => {
                    assert!(error.to_string().contains(expected), "{error}");
                }
                (result, _) => panic!("{name:?}: {result:?}"),
            }
        }
    }
}
