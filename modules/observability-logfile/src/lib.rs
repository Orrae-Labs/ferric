#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tokio::fs::OpenOptions;
use tokio::io::{AsyncWriteExt, BufWriter};
use tokio::time::{Duration, Instant, MissedTickBehavior, interval};

use ferric_core::loader::ModuleLoader;
use ferric_core::providers::Provider;
use ferric_core::registry::Registry;
use ferric_core::{Module, config_validator_scoped_key};
use ferric_observability::log_output::{FailureLog, format_access_event, format_log_event};
use ferric_observability::module::{
    ConfiguredEvent, EventSender, SharedEventChannel, config_uses_provider, count_received,
    finish_before_exit, format_metadata_prefix,
};
use ferric_observability::{
    AccessEvent, AccessVisitor, Event, EventSink, LogAttributeValue, LogEvent, ObservabilityContext,
};

use crate::path::PathVariables;
use crate::rotate::{Keep, Rotation, rotate_log_file};

mod path;
mod rotate;
mod validator;

const FLUSH_INTERVAL: Duration = Duration::from_millis(100);
const WRITE_BUFFER_CAPACITY: usize = 128 * 1024;
/// Most log files kept open at once. A path can hold request data, so a client
/// could otherwise use up the file descriptors of the whole server.
const MAX_OPEN_FILES: usize = 128;

struct LogFileEventSink {
    events: EventSender,
}

impl EventSink for LogFileEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if is_file_loggable(&event) {
            self.events.send(Arc::new(event));
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if is_file_loggable(&event) {
            self.events.send(event);
        }
    }

    #[inline]
    fn processes_access(&self) -> bool {
        true
    }
}

const fn is_file_loggable(event: &Event) -> bool {
    match event {
        Event::Access(_) | Event::Log(_) => true,
        Event::Metric(_) | Event::Trace(_) => false,
    }
}

/// How long a file that could not be rotated grows on before the next try.
const ROTATION_RETRY_INTERVAL: Duration = Duration::from_secs(60);

/// A failed step on the way of a line to its file.
#[derive(Debug)]
struct FileError {
    action: &'static str,
    path: String,
    source: std::io::Error,
}

impl FileError {
    fn new(action: &'static str, path: &str) -> impl FnOnce(std::io::Error) -> Self {
        move |source| Self {
            action,
            path: path.to_owned(),
            source,
        }
    }
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            action,
            path,
            source,
        } = self;
        write!(f, "Failed to {action} log file {path}: {source}")
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

struct FileHandle {
    writer: BufWriter<tokio::fs::File>,
    current_size: u64,
    /// [`FileWriter::writes`] at the last write.
    last_used: u64,
    /// Set after a failed rotation.
    next_rotation: Option<Instant>,
}

struct FileWriter {
    handles: HashMap<String, FileHandle>,
    /// Number of writes so far, which orders the handles by last use.
    writes: u64,
    failures: FailureLog,
}

impl FileHandle {
    /// Opens the file, in a directory that does not have to exist.
    async fn create(path: &str) -> Result<Self, FileError> {
        if let Some(parent) = Path::new(path).parent() {
            // If this fails, opening the file below fails and reports why.
            let _open_reports_the_error = tokio::fs::create_dir_all(parent).await;
        }
        Self::open(path).await
    }

    async fn open(path: &str) -> Result<Self, FileError> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .map_err(FileError::new("open", path))?;
        let metadata = file.metadata().await;
        let current_size = metadata
            .map_err(FileError::new("read the size of", path))?
            .len();
        Ok(Self {
            writer: BufWriter::with_capacity(WRITE_BUFFER_CAPACITY, file),
            current_size,
            last_used: 0,
            next_rotation: None,
        })
    }

    fn is_due(&self, rotation: Rotation) -> bool {
        self.current_size >= rotation.size.get()
            && self.next_rotation.is_none_or(|next| next <= Instant::now())
    }
}

impl FileWriter {
    fn new() -> Self {
        Self {
            handles: HashMap::new(),
            writes: 0,
            failures: FailureLog::new(),
        }
    }

    /// Flushes and closes the least recently used files until another one fits.
    async fn make_room(&mut self) {
        while self.handles.len() >= MAX_OPEN_FILES {
            let Some(path) = self
                .handles
                .iter()
                .min_by_key(|(_, handle)| handle.last_used)
                .map(|(path, _)| path.clone())
            else {
                return;
            };
            if let Some(mut handle) = self.handles.remove(&path) {
                self.flush(&path, &mut handle).await;
            }
        }
    }

    async fn flush(&mut self, path: &str, handle: &mut FileHandle) {
        let flushed = handle.writer.flush().await;
        if let Err(error) = flushed.map_err(FileError::new("write to", path)) {
            self.failures.report(&error);
        }
    }

    /// Takes the open file at `path`, or opens it.
    async fn take_handle(&mut self, path: &str) -> Result<FileHandle, FileError> {
        if let Some(handle) = self.handles.remove(path) {
            return Ok(handle);
        }
        self.make_room().await;
        FileHandle::create(path).await
    }

    /// Opens the files at the paths of the open ones, because another program can have moved
    /// these. A file whose path cannot be opened stays in use, so that no line is lost.
    async fn reopen_all(&mut self) {
        for (path, mut handle) in std::mem::take(&mut self.handles) {
            self.flush(&path, &mut handle).await;
            match FileHandle::create(&path).await {
                Ok(new) => {
                    handle = FileHandle {
                        last_used: handle.last_used,
                        ..new
                    }
                }
                Err(error) => self.failures.report(&error),
            }
            self.handles.insert(path, handle);
        }
    }

    /// Rotates the file. If that fails, the lines still go to it.
    async fn rotate(
        &mut self,
        path: &str,
        mut handle: FileHandle,
        keep: Keep,
    ) -> Result<FileHandle, FileError> {
        self.flush(path, &mut handle).await;
        drop(handle);

        let rotated = rotate_log_file(path, keep).await;
        let next_rotation = rotated.map_err(FileError::new("rotate", path)).err();
        let next_rotation = next_rotation.map(|error| {
            self.failures.report(&error);
            Instant::now() + ROTATION_RETRY_INTERVAL
        });
        let mut handle = FileHandle::open(path).await?;
        handle.next_rotation = next_rotation;
        Ok(handle)
    }

    async fn write_to_file(
        &mut self,
        path: &str,
        content: &[u8],
        rotation: Option<Rotation>,
    ) -> Result<(), FileError> {
        let mut handle = self.take_handle(path).await?;
        if let Some(rotation) = rotation.filter(|rotation| handle.is_due(*rotation)) {
            handle = self.rotate(path, handle, rotation.keep).await?;
        }

        self.writes += 1;
        handle.last_used = self.writes;
        let written = handle.writer.write_all(content).await;
        if written.is_ok() {
            handle.current_size += content.len() as u64;
        }
        self.handles.insert(path.to_owned(), handle);
        written.map_err(FileError::new("write to", path))
    }

    async fn flush_all(&mut self) {
        for (path, mut handle) in std::mem::take(&mut self.handles) {
            self.flush(&path, &mut handle).await;
            self.handles.insert(path, handle);
        }
    }

    /// Writes the line of an event to the file that its block names, if it names one.
    async fn write_event(&mut self, event: &ConfiguredEvent, registry: &Registry) {
        let config = &event.log_config;
        let (path, line, rotation) = match &*event.event {
            Event::Access(access_event) => {
                let variables = PathVariables(access_event_variables(access_event));
                let Some(path) = config
                    .get_value("access_log")
                    .and_then(|path| variables.resolve_path(path))
                else {
                    return;
                };
                let line = format_access_event(access_event, config, registry).map(|message| {
                    // Prefer event-level metadata over provider-level metadata
                    let metadata = access_event
                        .control_plane_metadata()
                        .or(event.control_plane_metadata.as_deref());
                    format!("{}{message}\n", format_metadata_prefix(metadata))
                });
                let rotation = Rotation::read_from_config(
                    config,
                    "access_log_rotate_size",
                    "access_log_rotate_keep",
                );
                (path, line, rotation)
            }
            Event::Log(log_event) => {
                let variables = PathVariables(log_event_variables(log_event));
                let Some(path) = config
                    .get_value("error_log")
                    .and_then(|path| variables.resolve_path(path))
                else {
                    return;
                };
                let line = format_log_event(log_event, config, registry)
                    .map(|message| format!("{}\n", message.replace('\n', "\n  ")));
                let rotation = Rotation::read_from_config(
                    config,
                    "error_log_rotate_size",
                    "error_log_rotate_keep",
                );
                (path, line, rotation)
            }
            // Log files hold access and application logs only.
            Event::Metric(_) | Event::Trace(_) => return,
        };
        match line {
            Ok(line) => {
                let written = self.write_to_file(&path, line.as_bytes(), rotation).await;
                if let Err(error) = written {
                    self.failures.report(&error);
                }
            }
            Err(error) => self.failures.report(&error),
        }
    }
}

/// Writes the events until `cancel_token` is cancelled, then those that are queued.
async fn write_events(
    events: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
    registry: Arc<Registry>,
) {
    let mut file_writer = FileWriter::new();
    let mut reopen_requests = ferric_core::log_files::reopen_requests();
    let mut flush_timer = interval(FLUSH_INTERVAL);
    flush_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            // Under a steady load, there is always another event.
            biased;

            () = cancel_token.cancelled() => break,
            // The sender is never dropped.
            Ok(()) = reopen_requests.changed() => file_writer.reopen_all().await,
            _ = flush_timer.tick() => file_writer.flush_all().await,
            event = events.recv() => {
                let Ok(event) = event else {
                    break;
                };
                file_writer.write_event(&count_received(event), &registry).await;
            }
        }
    }

    for _ in 0..events.len() {
        if let Ok(event) = events.try_recv() {
            let event = count_received(event);
            file_writer.write_event(&event, &registry).await;
        }
    }
    file_writer.flush_all().await;
}

struct LogFileObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
    registry: Arc<Registry>,
}

impl Module for LogFileObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-logfile"
    }

    fn start(
        &self,
        runtime: &mut ferric_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let registry = self.registry.clone();

        let rx = self.inner.clone();
        let unfinished = finish_before_exit("file", cancel_token.clone());
        runtime.spawn_secondary_task(async move {
            write_events(rx, cancel_token, registry).await;
            drop(unfinished);
        });

        Ok(())
    }
}

impl Drop for LogFileObservabilityModule {
    fn drop(&mut self) {
        self.cancel_token.cancel();
    }
}

/// Collects access event fields into a `HashMap` for variable interpolation in log filenames.
/// All variable names are prefixed with `accesslog.`.
fn access_event_variables(access_event: &Arc<dyn AccessEvent>) -> HashMap<String, String> {
    struct Collector {
        fields: HashMap<String, String>,
    }

    impl AccessVisitor for Collector {
        fn field_string(&mut self, name: &str, value: &str) {
            self.fields
                .insert(format!("accesslog.{name}"), value.to_string());
        }

        fn field_u64(&mut self, name: &str, value: u64) {
            self.fields
                .insert(format!("accesslog.{name}"), value.to_string());
        }

        fn field_f64(&mut self, name: &str, value: f64) {
            self.fields
                .insert(format!("accesslog.{name}"), value.to_string());
        }

        fn field_bool(&mut self, name: &str, value: bool) {
            self.fields
                .insert(format!("accesslog.{name}"), value.to_string());
        }
    }

    let mut collector = Collector {
        fields: HashMap::new(),
    };
    access_event.visit(&mut collector);
    collector.fields
}

/// Collects log event fields into a `HashMap` for variable interpolation in log filenames.
/// All variable names are prefixed with `log.`.
fn log_event_variables(log_event: &LogEvent) -> HashMap<String, String> {
    let mut fields = HashMap::new();

    fields.insert(
        "log.level".to_string(),
        match log_event.level {
            ferric_observability::LogLevel::Error => "ERROR",
            ferric_observability::LogLevel::Warn => "WARN",
            ferric_observability::LogLevel::Info => "INFO",
            ferric_observability::LogLevel::Debug => "DEBUG",
        }
        .to_string(),
    );
    fields.insert("log.target".to_string(), log_event.target.to_string());
    fields.insert("log.message".to_string(), log_event.message.clone());
    fields.insert("log.summary".to_string(), log_event.summary.to_string());

    for (name, value) in &log_event.attributes {
        let value_str = match value {
            LogAttributeValue::String(s) => s.clone(),
            LogAttributeValue::StaticStr(s) => s.to_string(),
            LogAttributeValue::Bool(b) => b.to_string(),
            LogAttributeValue::I64(i) => i.to_string(),
            LogAttributeValue::F64(f) => f.to_string(),
        };
        fields.insert(format!("log.{name}"), value_str);
    }

    if let Some(trace_context) = &log_event.trace_context {
        fields.insert(
            "log.trace_id".to_string(),
            trace_context.trace_id.to_string(),
        );
        fields.insert("log.span_id".to_string(), trace_context.span_id.to_string());
    }

    fields
}

struct LogFileObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for LogFileObservabilityProvider {
    fn name(&self) -> &'static str {
        "file"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn std::error::Error>> {
        ctx.sink = Some(Arc::new(LogFileEventSink {
            events: self.shared.sender(ctx, "file"),
        }));
        Ok(())
    }
}

pub struct LogFileObservabilityModuleLoader {
    cache: Option<Arc<LogFileObservabilityModule>>,
    shared: Arc<SharedEventChannel>,
}

impl Default for LogFileObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            cache: None,
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
        }
    }
}

impl ModuleLoader for LogFileObservabilityModuleLoader {
    fn register_providers(
        &mut self,
        registry: ferric_core::registry::RegistryBuilder,
    ) -> ferric_core::registry::RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(LogFileObservabilityProvider {
                shared: shared.clone(),
            })
        })
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferric_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferric_core::Module>>,
        config: Arc<ferric_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !config_uses_provider(&config, "file") {
            return Ok(());
        }
        if self.cache.is_none() {
            let module = Arc::new(LogFileObservabilityModule {
                inner: self.shared.receiver(),
                cancel_token: tokio_util::sync::CancellationToken::new(),
                registry,
            });

            self.cache = Some(module.clone());
            modules.push(module);
        }

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferric_core::directives::DirectiveRegistry) {
        use ferric_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "access_log",
                    usage: "access_log <path>",
                    description: "This directive specifies the path to the access log file.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "access_log_rotate_size",
                    usage: "access_log_rotate_size <size>",
                    description: "This directive specifies the maximum size of the access log file before rotation.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "access_log_rotate_keep",
                    usage: "access_log_rotate_keep <count>",
                    description: "This directive specifies the number of rotated access log files to keep.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "error_log",
                    usage: "error_log <path>",
                    description: "This directive specifies the path to the error log file.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "error_log_rotate_size",
                    usage: "error_log_rotate_size <size>",
                    description: "This directive specifies the maximum size of the error log file before rotation.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "error_log_rotate_keep",
                    usage: "error_log_rotate_keep <count>",
                    description: "This directive specifies the number of rotated error log files to keep.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "format",
                    usage: "format { ... }",
                    description: "This directive configures the access log format. Delegates to a log format sub-block (text or json).",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "error_format",
                    usage: "error_format { ... }",
                    description: "This directive configures the error log format. Delegates to a log format sub-block (text or json).",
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
            config_validator_scoped_key!("observability", "file"),
            Box::new(validator::LogFileObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests {
    use ferric_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use ferric_core::registry::RegistryBuilder;
    use ferric_observability::{ApplicationLogFormatterContext, LogLevel};

    use super::*;

    struct MessageFormatter;

    impl Provider<ApplicationLogFormatterContext> for MessageFormatter {
        fn name(&self) -> &'static str {
            "text"
        }

        fn execute(
            &self,
            context: &mut ApplicationLogFormatterContext,
        ) -> Result<(), Box<dyn std::error::Error>> {
            context.output = Some(context.log_event.message.clone());
            Ok(())
        }
    }

    // Requirement: a shutdown loses no event that was reported before it.
    #[tokio::test]
    async fn queued_events_are_written_at_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("error.log");
        let entry = ServerConfigurationDirectiveEntry {
            args: vec![ServerConfigurationValue::String(
                path.to_string_lossy().to_string(),
                None,
            )],
            ..Default::default()
        };
        let mut context = ObservabilityContext::new(Arc::default());
        context.log_config = Arc::new(ferric_core::config::ServerConfigurationBlock {
            directives: Arc::new(std::iter::once(("error_log".to_owned(), vec![entry])).collect()),
            ..Default::default()
        });
        let channel = SharedEventChannel::new();
        let sender = channel.sender(&context, "file");
        for number in 0..1000 {
            sender.send(Arc::new(Event::Log(LogEvent {
                level: LogLevel::Info,
                message: number.to_string(),
                summary: "".into(),
                target: "test",
                attributes: Vec::new(),
                trace_context: None,
            })));
        }

        let cancel_token = tokio_util::sync::CancellationToken::new();
        cancel_token.cancel();
        let registry = RegistryBuilder::new()
            .with_provider::<ApplicationLogFormatterContext, _>(|| Arc::new(MessageFormatter))
            .build();
        write_events(channel.receiver(), cancel_token, registry).await;

        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written.lines().count(), 1000);
        assert_eq!(written.lines().last(), Some("999"));
    }

    // Requirement: if a log cannot be opened at its path again, the lines still go to the file that
    // was moved, and to a new one as soon as that is possible.
    #[tokio::test]
    async fn a_log_that_cannot_be_reopened_stays_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let moved = dir.path().join("moved");
        let path = logs.join("access.log").display().to_string();
        let mut writer = FileWriter::new();
        writer.write_to_file(&path, b"first\n", None).await.unwrap();
        std::fs::rename(&logs, &moved).unwrap();
        std::fs::write(&logs, "not a directory").unwrap();
        writer.reopen_all().await;
        writer
            .write_to_file(&path, b"second\n", None)
            .await
            .unwrap();
        std::fs::remove_file(&logs).unwrap();
        writer.reopen_all().await;
        writer.write_to_file(&path, b"third\n", None).await.unwrap();
        writer.flush_all().await;
        let read = |path| std::fs::read_to_string(path).unwrap();
        assert_eq!(read(moved.join("access.log")), "first\nsecond\n");
        assert_eq!(read(path.into()), "third\n");
    }

    // Requirement: a full disk is an error that the log of Ferric shows.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_failed_write_is_an_error() {
        let mut writer = FileWriter::new();
        let content = vec![b'a'; WRITE_BUFFER_CAPACITY + 1];
        // The file reports the error of a write with the next one.
        let first = writer.write_to_file("/dev/full", &content, None).await;
        let second = writer.write_to_file("/dev/full", &content, None).await;
        let error = first.and(second).unwrap_err().to_string();
        assert!(error.contains("/dev/full"), "{error}");
        assert!(error.contains("No space left"), "{error}");
    }
}
