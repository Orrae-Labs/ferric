//! The entry point for the Ferric web server.
//!
//! Custom Ferric binaries use that to start the web server.
//! The default Ferric binary calls it like this:
//!
//! ```rust,ignore
//! fn main() {
//!     ferric_entrypoint::init();
//!     ferric_entrypoint::main(ferric_entrypoint::default_profile());
//! }
//! ```

mod cli;
#[cfg(windows)]
mod console_events;
#[cfg(unix)]
mod daemon;
mod panic;
#[cfg(windows)]
mod service;
#[cfg(unix)]
mod signals;
mod stop;
mod supervisor;
#[cfg(target_os = "linux")]
mod systemd;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write as _;
use std::sync::Arc;

use clap::Parser;
use ferric_core::config::adapter::{ConfigurationAdapter, flag_param};
use ferric_core::config::layer::LayeredConfiguration;
use ferric_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorContext, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use ferric_core::config::{ServerConfigurationBlock, ServerConfigurationSpan};
use ferric_core::directives::{DirectiveRegistry, DirectiveSubblock};
use ferric_core::listeners::check_addresses;
use ferric_core::loader::ModuleLoader;
use ferric_core::logging::LogLevel;
use ferric_core::registry::{Registry, RegistryBuilder};
use ferric_core::runtime::{Runtime, RuntimeSettings};
use ferric_core::shutdown::{
    ConfigurationLoad, RELOAD_STATE, RELOAD_TOKEN, ReloadState, StopTime, is_shutdown_requested,
    request_reload, request_shutdown, shutdown_requested,
};
use ferric_core::{log_debug, log_info, log_warn};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
use mimalloc::MiMalloc;
#[cfg(unix)]
use tikv_jemallocator::Jemalloc;

#[cfg(windows)]
use crate::cli::WinServiceCommands;
use crate::cli::{Cli, Commands, ConfigSource, parse_config_params};
use crate::panic::install_panic_hook;
use crate::supervisor::Supervisor;

/// A configuration validator registered by a module loader.
type ConfigValidator = Box<dyn ferric_core::config::validator::ConfigurationValidator>;

/// Validators registered per protocol name.
type PerProtocolValidators = HashMap<&'static str, Vec<ConfigValidator>>;

/// Validators registered per scope, shared with each validator context.
type ScopedValidators = std::rc::Rc<
    HashMap<ferric_core::config::validator::ConfigurationValidatorScopedKey, ConfigValidator>,
>;

/// What [`load_modules_config`] produces for one configuration load.
type LoadedConfiguration = (
    Arc<ferric_core::config::ServerConfiguration>,
    Box<dyn ferric_core::config::adapter::ConfigurationWatcher>,
    Vec<Arc<dyn ferric_core::Module>>,
    ferric_core::config::adapter::ConfigurationMetadata,
);

#[cfg(windows)]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
#[cfg(unix)]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

shadow_rs::shadow!(build);

/// Returns a vector of default module loaders to be used by the application.
/// This includes loaders for core functionality, HTTP server features, configuration adapters,
/// TLS, observability, and DNS.
#[cfg(feature = "profile-default")]
#[must_use]
pub fn default_profile() -> Vec<Box<dyn ModuleLoader>> {
    vec![
        Box::new(ferric_core::builtin::BuiltinModuleLoader),
        Box::new(ferric_http_server::BasicHttpModuleLoader::default()),
        Box::new(ferric_http_ratelimit::HttpRateLimitModuleLoader::default()),
        Box::new(ferric_http_abuseban::HttpAbuseProtectionModuleLoader),
        Box::new(ferric_http_response::HttpResponseModuleLoader),
        Box::new(ferric_http_rewrite::HttpRewriteModuleLoader),
        Box::new(ferric_http_map::HttpMapModuleLoader::default()),
        Box::new(ferric_http_variables::HttpVariablesModuleLoader::default()),
        Box::new(ferric_http_canary::HttpCanaryModuleLoader::default()),
        Box::new(ferric_http_cache::HttpCacheModuleLoader::default()),
        Box::new(ferric_http_buffer::HttpBufferModuleLoader),
        Box::new(ferric_http_compression::HttpCompressionModuleLoader::default()),
        Box::new(ferric_http_replace::HttpReplaceModuleLoader),
        Box::new(ferric_http_fauth::ForwardedAuthenticationModuleLoader::default()),
        Box::new(ferric_http_cgi::CgiModuleLoader),
        Box::new(ferric_http_scgi::ScgiModuleLoader),
        Box::new(ferric_http_fcgi::FcgiModuleLoader::default()),
        Box::new(ferric_http_static::StaticFileModuleLoader),
        Box::new(ferric_http_jsonerror::HttpJsonErrorModuleLoader),
        Box::new(ferric_http_headers::HttpHeadersModuleLoader),
        Box::new(ferric_http_proxy::ReverseProxyModuleLoader::default()),
        Box::new(ferric_http_fproxy::ForwardProxyModuleLoader),
        Box::new(ferric_http_basicauth::HttpBasicAuthModuleLoader::default()),
        Box::new(ferric_http_traceid::HttpTraceIdModuleLoader),
        Box::new(ferric_admin_api::AdminApiModuleLoader),
        Box::new(ferric_config_json::JsonConfigurationAdapterModuleLoader),
        Box::new(ferric_config_ferricconf::FerricConfConfigurationAdapterModuleLoader),
        Box::new(ferric_ocsp_stapler::OcspStaplerModuleLoader),
        Box::new(ferric_tls_manual::TlsManualModuleLoader::default()),
        Box::new(ferric_tls_acme::TlsAcmeModuleLoader),
        Box::new(ferric_tls_local::LocalTlsModuleLoader::default()),
        Box::new(ferric_tls_http::TlsHttpModuleLoader::default()),
        Box::new(ferric_observability_consolelog::ConsoleObservabilityModuleLoader::default()),
        Box::new(ferric_observability_logfile::LogFileObservabilityModuleLoader::default()),
        Box::new(ferric_observability_otlp::OtlpObservabilityModuleLoader::default()),
        Box::new(ferric_observability_prometheus::PrometheusObservabilityModuleLoader::default()),
        Box::new(ferric_observability_statsd::StatsdObservabilityModuleLoader::default()),
        Box::new(ferric_logformat_json::JsonFormatObservabilityModuleLoader),
        Box::new(ferric_logformat_text::TextFormatObservabilityModuleLoader),
        Box::new(ferric_metrics_process::ProcessMetricsModuleLoader::default()),
        Box::new(ferric_metrics_admin::AdminMetricsModuleLoader::default()),
        Box::new(ferric_metrics_reload::ReloadMetricsModuleLoader::default()),
        Box::new(ferric_dns_stalwartlite::StalwartDnsModuleLoader),
        Box::new(ferric_dns_command::CommandDnsModuleLoader),
    ]
}

/// Installs the crash-reporting panic hook. Debug builds keep the default hook.
pub fn init() {
    install_panic_hook();
}

/// Runs the command given on the command line and exits the process: with
/// status 0 when the command succeeds, and with status 1 after reporting the
/// error when it fails.
///
/// Argument parsing exits on its own first: with status 2
/// after a usage error, and with status 0 after `--help` or `--version`.
pub fn main(loaders: Vec<Box<dyn ModuleLoader>>) -> ! {
    let exit_code = match main_inner(loaders) {
        Ok(()) => 0,
        Err(EntrypointError::ValidationReported) => 1,
        Err(
            error @ (EntrypointError::AdapterNotDetermined
            | EntrypointError::AdapterNotFound
            | EntrypointError::Failed(_)),
        ) => {
            report_failure(&error);
            1
        }
        #[cfg(unix)]
        Err(error @ EntrypointError::DaemonAlreadyRunning { .. }) => {
            report_failure(&error);
            1
        }
        #[cfg(windows)]
        Err(error @ EntrypointError::ServiceAlreadyStarting) => {
            report_failure(&error);
            1
        }
    };
    ferric_core::logging::flush();
    std::process::exit(exit_code)
}

fn report_failure(error: &EntrypointError) {
    if !ferric_core::logging::is_init() {
        // On failure the fallback below reports the error.
        let _stdio_logger_failed = ferric_core::logging::init_stdio_logger(LogLevel::Error);
    }
    if ferric_core::logging::is_init() {
        ferric_core::log_error!("{}", error);
    } else {
        let _nobody_reads_stderr = writeln!(std::io::stderr(), "Error: {error}");
    }
}

/// Prints the result of a command. A reader that has seen enough, such as `head`, is no error.
fn print_result(text: std::fmt::Arguments<'_>) -> Result<(), EntrypointError> {
    use std::io::ErrorKind;

    let mut stdout = std::io::stdout().lock();
    match writeln!(stdout, "{text}").and_then(|()| stdout.flush()) {
        Err(error) if error.kind() != ErrorKind::BrokenPipe => {
            Err(anyhow::anyhow!("Cannot write to the standard output: {error}").into())
        }
        Ok(()) | Err(_) => Ok(()),
    }
}

/// Why a command failed.
#[derive(Debug)]
enum EntrypointError {
    /// The validation result, printed as JSON on stdout, already describes
    /// the failure.
    ValidationReported,
    /// `--pid-file` names a file that holds the PID of a running process.
    #[cfg(unix)]
    DaemonAlreadyRunning { pid_file: String },
    /// No `--config-adapter` was given and no adapter claims the
    /// configuration file's extension.
    AdapterNotDetermined,
    /// The adapter named by `--config-adapter` is not registered.
    AdapterNotFound,
    /// `run_service` was called again while an earlier launch is pending.
    #[cfg(windows)]
    ServiceAlreadyStarting,
    /// Any other failure; its message is the wrapped error's message.
    Failed(Box<dyn std::error::Error>),
}

impl std::fmt::Display for EntrypointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidationReported => f.write_str("configuration validation failed"),
            #[cfg(unix)]
            Self::DaemonAlreadyRunning { pid_file } => {
                write!(f, "Daemon is already running (PID file exists: {pid_file})")
            }
            Self::AdapterNotDetermined => f.write_str(
                "Configuration adapter not specified and could not be determined from file extension",
            ),
            Self::AdapterNotFound => f.write_str("Configuration adapter not found"),
            #[cfg(windows)]
            Self::ServiceAlreadyStarting => f.write_str("Windows service is already starting"),
            Self::Failed(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for EntrypointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ValidationReported | Self::AdapterNotDetermined | Self::AdapterNotFound => None,
            #[cfg(unix)]
            Self::DaemonAlreadyRunning { .. } => None,
            #[cfg(windows)]
            Self::ServiceAlreadyStarting => None,
            Self::Failed(error) => error.source(),
        }
    }
}

impl From<Box<dyn std::error::Error>> for EntrypointError {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        Self::Failed(error)
    }
}

impl From<anyhow::Error> for EntrypointError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error.into())
    }
}

impl From<serde_json::Error> for EntrypointError {
    fn from(error: serde_json::Error) -> Self {
        Self::Failed(error.into())
    }
}

fn main_inner(loaders: Vec<Box<dyn ModuleLoader>>) -> Result<(), EntrypointError> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run {
            config,
            verbose,
            #[cfg(windows)]
            service,
        } => {
            #[cfg(windows)]
            if service {
                return service::run_service(config, verbose, loaders);
            }
            init_logger(verbose)?;
            #[cfg(unix)]
            let signals = signals::ReceivedSignals::begin()?;
            #[cfg(windows)]
            let events = console_events::ConsoleEvents::begin()?;
            #[cfg(target_os = "linux")]
            let supervisor: Arc<dyn Supervisor> =
                Arc::new(systemd::ServiceManager::from_environment());
            #[cfg(not(target_os = "linux"))]
            let supervisor: Arc<dyn Supervisor> = Arc::new(());
            #[cfg(unix)]
            signals.listen(Arc::clone(&supervisor), None)?;
            #[cfg(windows)]
            events.listen(Arc::clone(&supervisor))?;
            run(&config, loaders, &*supervisor)?;
        }
        #[cfg(unix)]
        Commands::Daemon {
            config,
            verbose,
            pid_file,
        } => {
            run_daemon(&config, verbose, pid_file.as_deref(), loaders)?;
        }
        Commands::Validate { config, json } => {
            check_configuration(&config, loaders, Check::Validate, json)?;
        }
        Commands::Doctor { config, json } => {
            check_configuration(&config, loaders, Check::Doctor, json)?;
        }
        Commands::Adapt { config } => {
            adapt(&config, loaders)?;
        }
        #[cfg(windows)]
        Commands::WinService { subcommand } => {
            winservice(subcommand)?;
        }
        Commands::Version => {
            print_version()?;
        }
        Commands::Directives => {
            print_directives(loaders)?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn run_daemon(
    config: &ConfigSource,
    verbose: bool,
    pid_file: Option<&str>,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    init_logger(verbose)?;
    log_info!("Validating configuration before daemonizing...");
    let loaders = validate(
        config,
        loaders,
        Check::Validate,
        Report::Log(CleanResult::Silent),
    )?;
    log_info!("Configuration validation successful");

    if let Some(pid_path) = pid_file
        && daemon::check_pid_file(pid_path)?
    {
        return Err(EntrypointError::DaemonAlreadyRunning {
            pid_file: pid_path.to_owned(),
        });
    }

    log_info!("Daemonizing process...");
    match daemon::daemonize()? {
        daemon::ForkRole::Parent => {
            log_info!("Parent process exiting, daemon started in background");
            return Ok(());
        }
        daemon::ForkRole::SessionLeader => return Ok(()),
        daemon::ForkRole::Daemon => {}
    }

    // Whoever reads the PID file can send a signal at once.
    let signals = signals::ReceivedSignals::begin()?;
    let pid_file = pid_file
        .map(daemon::PidFile::create)
        .transpose()?
        .map(Arc::new);
    signals.listen(Arc::new(()), pid_file.clone())?;

    log_info!("Starting web server as daemon...");
    let result = run(config, loaders, &());
    // The thread for signals has the file, too.
    if let Some(pid_file) = pid_file {
        pid_file.remove();
    }
    result
}

/// # Errors
///
/// Returns an error if there can be no logger.
fn init_logger(verbose: bool) -> Result<(), EntrypointError> {
    let log_level = if verbose {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };
    if !ferric_core::logging::is_init() {
        ferric_core::logging::init_stdio_logger(log_level)?;
    }

    Ok(())
}

#[cfg(windows)]
fn winservice(subcommand: WinServiceCommands) -> Result<(), Box<dyn std::error::Error>> {
    match subcommand {
        WinServiceCommands::Install {
            config:
                ConfigSource {
                    path: config_path,
                    params: config_params,
                    adapter: config_adapter,
                },
            verbose,
        } => {
            let mut args = Vec::new();

            if let Some(path) = config_path {
                args.push("--config".to_string());
                args.push(path);
            }

            if let Some(params) = config_params {
                args.push("--config-params".to_string());
                args.push(params);
            }

            if let Some(adapter) = config_adapter {
                args.push("--config-adapter".to_string());
                args.push(adapter);
            }

            if verbose {
                args.push("--verbose".to_string());
            }

            service::install_service(args)?;
        }
        WinServiceCommands::Uninstall => {
            service::uninstall_service()?;
        }
    }

    Ok(())
}

/// Configuration adapters registered by module loaders, keyed by name.
type ConfigAdapterRegistry = HashMap<&'static str, Box<dyn ConfigurationAdapter>>;

struct ResolvedAdapter {
    adapter: Box<dyn ConfigurationAdapter>,
    params: HashMap<String, String>,
    /// Whether Ferric warns about a changed configuration file that it has not loaded.
    drift_hints: bool,
}

/// Takes the adapter named by `--config-adapter` out of `registry`, or else
/// the one that claims the configuration file's extension, and builds its
/// parameters: those from `--config-params`, and `file`, which `--config` sets.
///
/// When several adapters claim the extension, the one with the smallest name
/// is chosen.
///
/// # Errors
///
/// Fails when no adapter is named and none claims the extension, when the named adapter is
/// not registered, or when a parameter cannot be used.
fn resolve_config_adapter(
    config: &ConfigSource,
    registry: &mut ConfigAdapterRegistry,
) -> Result<ResolvedAdapter, EntrypointError> {
    let mut params = parse_config_params(config.params.as_deref().unwrap_or_default())?;
    if let Some(path) = &config.path
        && let Some(file) = params.insert("file".to_owned(), path.clone())
    {
        return Err(anyhow::anyhow!(
            "Both `--config {path}` and `file={file}` in `--config-params` name the \
             configuration file. Use only one of them"
        )
        .into());
    }
    let path = params
        .entry("file".to_owned())
        .or_insert_with(|| "./ferric.conf".to_owned());

    let adapter_name = config.adapter.as_deref().or_else(|| {
        let extension = std::path::Path::new(path).extension()?.to_str()?;
        registry
            .iter()
            .filter(|(_, adapter)| adapter.file_extensions().contains(&extension))
            .map(|(name, _)| *name)
            .min()
    });
    let adapter_name = adapter_name.ok_or(EntrypointError::AdapterNotDetermined)?;

    let adapter = registry
        .remove(adapter_name)
        .ok_or(EntrypointError::AdapterNotFound)?;

    let drift_hints = flag_param(&params, "drift_hints", true)
        .map_err(|error| EntrypointError::Failed(Box::new(error)))?;

    Ok(ResolvedAdapter {
        adapter,
        params,
        drift_hints,
    })
}

struct ConfigLoadResult {
    loaders: Vec<Box<dyn ModuleLoader>>,
    config_adapter: Box<dyn ConfigurationAdapter>,
    config_adapter_params: HashMap<String, String>,
}

fn load_config_adapters(
    config: &ConfigSource,
    mut loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<ConfigLoadResult, EntrypointError> {
    let mut config_registry = ConfigAdapterRegistry::new();
    for loader in &mut loaders {
        loader.register_configuration_adapters(&mut config_registry);
    }

    let ResolvedAdapter {
        adapter: config_adapter,
        params: adapter_params,
        drift_hints: _,
    } = resolve_config_adapter(config, &mut config_registry)?;

    Ok(ConfigLoadResult {
        loaders,
        config_adapter,
        config_adapter_params: adapter_params,
    })
}

#[derive(Serialize)]
pub struct ConfigurationValidationResult {
    valid: bool,
    diagnostics: Vec<ferric_core::config::validator::ConfigurationValidatorDiagnostic>,
}

impl ConfigurationValidationResult {
    /// The result of a check that found `error`, after `diagnostics`.
    fn refused(
        mut diagnostics: Vec<ConfigurationValidatorDiagnostic>,
        error: ConfigurationValidatorDiagnostic,
    ) -> Self {
        diagnostics.push(error);
        Self {
            valid: false,
            diagnostics,
        }
    }

    fn drop_advisory_diagnostics(&mut self) {
        self.diagnostics.retain(|d| !d.kind.is_advisory());
    }
}

/// Add an `UnknownDirective` diagnostic for each directive in `block` that no
/// validator marked as used.
fn push_unused_directive_diagnostics(
    validator_ctx: &mut ConfigurationValidatorContext,
    block: &ferric_core::config::ServerConfigurationBlock,
) {
    let unused_directives: Vec<(String, Option<ServerConfigurationSpan>)> = block
        .directives
        .iter()
        .filter(|d| !validator_ctx.used_directives.contains(d.0))
        .flat_map(|d| d.1.iter().map(|s| (d.0.clone(), s.span.clone())))
        .collect();
    for (directive, span) in unused_directives {
        let diagnostic = validator_ctx.create_diagnostic(
            ConfigurationValidatorDiagnosticKind::UnknownDirective,
            format!("`{directive}` is unused in the block"),
            span.or_else(|| block.span.clone()),
        );
        validator_ctx.diagnostics.push(diagnostic);
    }
}

/// The errors for global directives that no module knows. Such a name may be a host without its
/// comma, as in `localhost www` on the line before `example.com {`. Requests for this host would
/// silently get the settings of another block.
///
/// A module knows the directives that its validators use, and those that it registers for
/// `ferric directives`, which may have no effect in a global block.
fn unknown_global_directives(
    loaders: &mut [Box<dyn ModuleLoader>],
    config: &ServerConfigurationBlock,
    used_directives: &HashSet<String>,
) -> Vec<ConfigurationValidatorDiagnostic> {
    let mut registry = DirectiveRegistry::new();
    for loader in loaders {
        loader.register_directives(&mut registry);
    }
    let registered: HashSet<&str> = registry
        .directives
        .get(&DirectiveSubblock::Default)
        .into_iter()
        .flatten()
        .map(|directive| directive.name)
        .collect();
    let mut diagnostics: Vec<_> = config
        .directives
        .iter()
        .filter(|(name, _)| !used_directives.contains(*name) && !registered.contains(name.as_str()))
        .flat_map(|(name, entries)| entries.iter().map(move |entry| (name, entry)))
        .map(|(name, entry)| ConfigurationValidatorDiagnostic {
            kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
            message: format!(
                "No module of this server knows the directive `{name}`. If it is a host of a host \
                 block, separate the hosts with commas: `{name}, example.com {{ ... }}`. If it is \
                 a directive, check its spelling, and whether this build of Ferric has its module"
            ),
            span: entry.span.clone().or_else(|| config.span.clone()),
            scope: None,
        })
        .collect();
    diagnostics.sort_by_cached_key(|diagnostic| {
        let span = diagnostic.span.clone().unwrap_or_default();
        (
            span.file,
            span.line,
            span.column,
            diagnostic.message.clone(),
        )
    });
    diagnostics
}

/// The error for the first host block with a protocol that no module serves.
/// Without it, a host with a mistyped protocol, such as `https example.com`, would silently
/// be left out.
fn unserved_host_block(
    config: &ferric_core::config::ServerConfiguration,
    is_served: impl Fn(&str) -> bool,
) -> Option<ConfigurationValidatorDiagnostic> {
    let (protocol, port, (filters, block)) = config
        .ports
        .iter()
        .filter(|(protocol, _)| !is_served(protocol))
        .flat_map(|(protocol, ports)| ports.iter().map(move |port| (protocol, port)))
        .find_map(|(protocol, port)| Some((protocol, port.port, port.hosts.first()?)))?;
    let host = match (&filters.host, filters.ip) {
        (Some(host), _) => host.clone(),
        (None, Some(std::net::IpAddr::V6(ip))) => format!("[{ip}]"),
        (None, Some(std::net::IpAddr::V4(ip))) => ip.to_string(),
        (None, None) => "*".to_owned(),
    };
    let port = port.map_or_else(String::new, |port| format!(":{port}"));
    Some(ConfigurationValidatorDiagnostic {
        kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
        message: format!(
            "The host block `{protocol} {host}{port}` is for the protocol `{protocol}`, which no \
             module of this server serves. The word before a space is the protocol, and commas \
             separate hosts. For HTTP and HTTPS, use `http` or leave it out"
        ),
        span: block.span.clone(),
        scope: None,
    })
}

/// Leaves the diagnostics of an accepted block in `validator_ctx`.
///
/// # Errors
///
/// Returns the result of the whole validation if the block is refused.
fn validate_global_block(
    loaders: &mut [Box<dyn ModuleLoader>],
    block: &ServerConfigurationBlock,
    validators: &[ConfigValidator],
    validator_ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationResult> {
    for validator in validators {
        if let Err(err) = validator.validate_block(block, validator_ctx) {
            let diagnostic = validator_ctx.create_diagnostic(
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                err.to_string(),
                err.span.or_else(|| block.span.clone()),
            );
            return Err(ConfigurationValidationResult::refused(
                std::mem::take(&mut validator_ctx.diagnostics),
                diagnostic,
            ));
        }
    }
    let unknown_directives =
        unknown_global_directives(loaders, block, &validator_ctx.used_directives);
    if !unknown_directives.is_empty() {
        let mut diagnostics = std::mem::take(&mut validator_ctx.diagnostics);
        diagnostics.extend(unknown_directives);
        return Err(ConfigurationValidationResult {
            valid: false,
            diagnostics,
        });
    }
    push_unused_directive_diagnostics(validator_ctx, block);
    Ok(())
}

/// The diagnostic for an error that belongs to no single block.
fn diagnostic_of(error: ConfigurationValidationError) -> ConfigurationValidatorDiagnostic {
    ConfigurationValidatorDiagnostic {
        kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
        message: error.to_string(),
        span: error.span,
        scope: None,
    }
}

fn run_configuration_validators(
    loaders: &mut [Box<dyn ModuleLoader>],
    config: &ferric_core::config::ServerConfiguration,
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
) -> ConfigurationValidationResult {
    if config.ports.is_empty()
        && config.global_config.directives.is_empty()
        && config.global_config.matchers.is_empty()
    {
        return ConfigurationValidationResult {
            valid: false,
            diagnostics: vec![ConfigurationValidatorDiagnostic {
                kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                message: "Empty configuration provided".to_string(),
                span: None,
                scope: None,
            }],
        };
    }

    let mut all_diagnostics = Vec::new();

    let mut validator_ctx = ConfigurationValidatorContext {
        used_directives: HashSet::new(),
        is_global: true,
        scoped_validators: scoped_validator_registry.clone(),
        diagnostics: Vec::new(),
        scope: None,
    };
    if let Err(refused) = validate_global_block(
        loaders,
        &config.global_config,
        global_validator_registry,
        &mut validator_ctx,
    ) {
        return refused;
    }
    all_diagnostics.append(&mut validator_ctx.diagnostics);

    let mut config_blocks_registry = BTreeMap::new();
    for loader in &mut *loaders {
        loader.register_per_protocol_configuration_blocks(config, &mut config_blocks_registry);
    }
    if let Some(diagnostic) = unserved_host_block(config, |protocol| {
        config_blocks_registry.contains_key(protocol)
            || per_protocol_validator_registry.contains_key(protocol)
    }) {
        return ConfigurationValidationResult::refused(all_diagnostics, diagnostic);
    }
    for (protocol, blocks) in &config_blocks_registry {
        if let Some(validators) = per_protocol_validator_registry.get(protocol) {
            for block in blocks {
                validator_ctx.used_directives.clear();
                validator_ctx.diagnostics.clear();
                for validator in validators {
                    validator_ctx.is_global = false; // Reset validator ctx
                    validator_ctx.scoped_validators = scoped_validator_registry.clone();
                    validator_ctx.scope = Some(format!("{protocol} {}", block.0));
                    let validator_result = validator.validate_block(block.1, &mut validator_ctx);
                    if let Err(err) = validator_result {
                        let diagnostic = validator_ctx.create_diagnostic(
                            ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            err.to_string(),
                            err.span.or_else(|| block.1.span.clone()),
                        );
                        all_diagnostics.extend(validator_ctx.diagnostics);
                        return ConfigurationValidationResult::refused(all_diagnostics, diagnostic);
                    }
                }
                push_unused_directive_diagnostics(&mut validator_ctx, block.1);
                all_diagnostics.append(&mut validator_ctx.diagnostics);
            }
        }
    }

    let mut listen_addresses = Vec::new();
    for loader in loaders {
        let checked = loader
            .validate_configuration(config)
            .and_then(|diagnostics| {
                all_diagnostics.extend(diagnostics);
                listen_addresses.extend(loader.listen_addresses(config)?);
                Ok(())
            });
        if let Err(error) = checked {
            return ConfigurationValidationResult::refused(all_diagnostics, diagnostic_of(error));
        }
    }
    if let Err(error) = check_addresses(&listen_addresses) {
        return ConfigurationValidationResult::refused(all_diagnostics, diagnostic_of(error));
    }

    ConfigurationValidationResult {
        valid: !all_diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind.is_error()),
        diagnostics: all_diagnostics,
    }
}

fn print_validation_result(
    validation_result: ConfigurationValidationResult,
    clean_result: CleanResult,
) -> Result<(), Box<dyn std::error::Error>> {
    let all_good = validation_result.diagnostics.is_empty() && validation_result.valid;

    for diagnostic in validation_result.diagnostics {
        log_warn!("{diagnostic}");
    }

    if !validation_result.valid {
        Err(anyhow::anyhow!(
            "The configuration validation failed. Check the configuration diagnostics above."
        ))?;
    }

    match clean_result {
        CleanResult::Announce if all_good => {
            log_info!("All good! Configuration check passed with no issues.");
        }
        CleanResult::Announce | CleanResult::Silent => {}
    }

    Ok(())
}

/// Runs the server until it is told to shut down, and tells `supervisor` about it.
pub(crate) fn run(
    config: &ConfigSource,
    mut loaders: Vec<Box<dyn ModuleLoader>>,
    supervisor: &dyn Supervisor,
) -> Result<(), EntrypointError> {
    ferric_core::logging::write_in_background().map_err(anyhow::Error::from)?;
    let mut config_registry = ConfigAdapterRegistry::new();
    let mut registry_builder = RegistryBuilder::new();
    let mut global_validator_registry = Vec::new();
    let mut per_protocol_validator_registry = HashMap::new();
    let mut scoped_validator_registry = HashMap::new();
    for loader in &mut loaders {
        loader.register_per_protocol_configuration_validators(&mut per_protocol_validator_registry);
        loader.register_global_configuration_validators(&mut global_validator_registry);
        loader.register_scoped_configuration_validators(&mut scoped_validator_registry);
        loader.register_configuration_adapters(&mut config_registry);
        registry_builder = loader.register_stages(registry_builder);
        registry_builder = loader.register_providers(registry_builder);
    }
    let registry = registry_builder.build();
    registry.check().map_err(anyhow::Error::from)?;

    let adapter = resolve_config_adapter(config, &mut config_registry)?;
    ferric_core::admin::ADMIN_METRICS
        .config_drift_hints_enabled
        .store(adapter.drift_hints, std::sync::atomic::Ordering::Relaxed);

    load_modules(
        loaders,
        &registry,
        &adapter,
        &global_validator_registry,
        &per_protocol_validator_registry,
        &std::rc::Rc::new(scoped_validator_registry),
        supervisor,
    )?;

    Ok(())
}

/// Which diagnostics a configuration check reports.
#[derive(Clone, Copy)]
enum Check {
    /// Everything except advisory diagnostics (`ferric validate`).
    Validate,
    /// Every diagnostic (`ferric doctor`).
    Doctor,
}

/// How a configuration check reports its result.
#[derive(Clone, Copy)]
enum Report {
    /// One JSON document on stdout.
    Json,
    /// One log line per diagnostic.
    Log(CleanResult),
}

/// What the log says about a check that found nothing.
#[derive(Clone, Copy)]
enum CleanResult {
    Announce,
    Silent,
}

fn check_configuration(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
    check: Check,
    json: bool,
) -> Result<(), EntrypointError> {
    let report = if json {
        Report::Json
    } else {
        if !ferric_core::logging::is_init() {
            // Without a logger the validation result is still printed to stdout.
            let _stdio_logger_failed = ferric_core::logging::init_stdio_logger(LogLevel::Info);
        }
        Report::Log(CleanResult::Announce)
    };
    validate(config, loaders, check, report)?;
    Ok(())
}

fn validation_json(result: &ConfigurationValidationResult) -> anyhow::Result<String> {
    serde_json::to_string_pretty(result).map_err(|error| {
        anyhow::anyhow!("Failed to prepare JSON configuration validation result {error}")
    })
}

fn validate(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
    check: Check,
    report: Report,
) -> Result<Vec<Box<dyn ModuleLoader>>, EntrypointError> {
    let ConfigLoadResult {
        mut loaders,
        config_adapter,
        config_adapter_params,
    } = load_config_adapters(config, loaders)?;

    let mut global_validator_registry = Vec::new();
    let mut per_protocol_validator_registry = HashMap::new();
    let mut scoped_validator_registry = HashMap::new();
    for loader in &mut loaders {
        loader.register_per_protocol_configuration_validators(&mut per_protocol_validator_registry);
        loader.register_global_configuration_validators(&mut global_validator_registry);
        loader.register_scoped_configuration_validators(&mut scoped_validator_registry);
    }

    let (config, _, _) = {
        let result = config_adapter.adapt(&config_adapter_params);
        match report {
            Report::Json => match result {
                Ok(resultv) => resultv,
                Err(e) => {
                    let validation_result = ConfigurationValidationResult {
                        valid: false,
                        diagnostics: vec![ConfigurationValidatorDiagnostic {
                            kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            message: e.to_string(),
                            span: e.span,
                            scope: None,
                        }],
                    };
                    print_result(format_args!("{}", validation_json(&validation_result)?))?;
                    return Err(EntrypointError::ValidationReported);
                }
            },
            Report::Log(_) => {
                result.map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?
            }
        }
    };

    let mut validation_result = run_configuration_validators(
        &mut loaders,
        &config,
        &global_validator_registry,
        &per_protocol_validator_registry,
        &std::rc::Rc::new(scoped_validator_registry),
    );

    match check {
        Check::Validate => validation_result.drop_advisory_diagnostics(),
        Check::Doctor => {}
    }

    match report {
        Report::Json => {
            print_result(format_args!("{}", validation_json(&validation_result)?))?;
            if !validation_result.valid {
                return Err(EntrypointError::ValidationReported);
            }
        }
        Report::Log(clean_result) => print_validation_result(validation_result, clean_result)?,
    }

    Ok(loaders)
}

fn adapt(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    let ConfigLoadResult {
        config_adapter,
        config_adapter_params,
        ..
    } = load_config_adapters(config, loaders)?;

    let (config, _, _) = config_adapter
        .adapt(&config_adapter_params)
        .map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?;
    let json = serde_json::to_string_pretty(&config)?;
    print_result(format_args!("{json}"))
}

/// Build the runtime settings from the global `runtime` block.
fn runtime_settings(config: &ferric_core::config::ServerConfiguration) -> RuntimeSettings {
    let mut layered_config = LayeredConfiguration::new();
    layered_config.add_layer(config.global_config.clone());
    let runtime_block = layered_config
        .get_entry("runtime", false)
        .and_then(|d| d.children.as_ref());

    let mut settings = RuntimeSettings::default();
    if let Some(runtime_block) = runtime_block
        && runtime_block.directives.contains_key("io_uring")
    {
        settings.io_uring_enabled = runtime_block.get_flag("io_uring");
    }
    settings.cpu_affinity = runtime_block
        .and_then(|c| c.directives.get("cpu_affinity"))
        .and_then(|e| e.last())
        .map(|e| {
            e.args
                .iter()
                .filter_map(|v| v.as_number().and_then(|n| usize::try_from(n).ok()))
                .collect::<Vec<usize>>()
        });
    settings
}

/// Starts the modules of an accepted configuration, the ones that let clients in
/// last. After a reload, the server
/// is already running with that configuration, so a module that does not start
/// is logged and the last such error is returned.
///
/// # Errors
///
/// Returns the first error when the server starts.
fn start_modules(
    mut modules: Vec<Arc<dyn ferric_core::Module>>,
    runtime: &mut Runtime,
    first_time: bool,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    modules.sort_by_key(|module| module.accepts_clients());
    let mut start_error = None;
    for module in modules {
        log_debug!("Starting module: {}", module.name());
        if let Err(error) = module.start(runtime) {
            if first_time {
                return Err(error);
            }
            ferric_core::log_error!(
                "A part of the new configuration does not work, but the rest is in use: {error}"
            );
            start_error = Some(error.to_string());
        }
    }
    Ok(start_error)
}

/// Record a successful configuration load in the admin metrics: reload
/// counters (except on the first load) and the drift-detection metadata.
fn record_successful_load(
    metadata: ferric_core::config::adapter::ConfigurationMetadata,
    first_time: bool,
    start_error: Option<String>,
) {
    let metrics = &ferric_core::admin::ADMIN_METRICS;
    if !first_time {
        let mut reload_metrics = metrics.reload_metrics.write();
        reload_metrics.last_reload_error = start_error;
        reload_metrics.active_generation = reload_metrics.active_generation.saturating_add(1);
    }

    metrics.set_loaded_configuration(metadata);
}

/// Tells `supervisor` that a load has ended, unless it knows of a stop.
fn report_ready(supervisor: &dyn Supervisor, load_error: Option<&str>) {
    if !is_shutdown_requested() {
        supervisor.ready(load_error);
    }
}

fn load_modules(
    mut loaders: Vec<Box<dyn ModuleLoader>>,
    registry: &Arc<Registry>,
    adapter: &ResolvedAdapter,
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
    supervisor: &dyn Supervisor,
) -> Result<(), Box<dyn std::error::Error>> {
    // FIXME: the loop phase is encoded by these two Options (both None before
    // the first load, both Some once running), so the mixed states are
    // representable and only refused at run time. One state enum would rule
    // them out.
    let mut runtime = None;
    let mut watcher = None;

    let result = loop {
        // Taken before the configuration is read, so that a request that
        // arrives during the load is still seen after it. `RELOAD_STATE` comes
        // second: the admin API waits for the load after the one it finds there.
        let reload_token = RELOAD_TOKEN.load_full();
        if runtime.is_some() {
            // The time in this message tells systemd which requests it covers, so it comes after
            // the token.
            supervisor.reloading();
        }
        let reload_state: Arc<(CancellationToken, ReloadState)> = Arc::default();
        RELOAD_STATE.swap(reload_state.clone()).0.cancel();

        let (running, mut watcher_obtained, stale_watcher) = match load_modules_config(
            adapter.adapter.as_ref(),
            &adapter.params,
            &mut loaders,
            global_validator_registry,
            per_protocol_validator_registry,
            scoped_validator_registry,
            registry,
        ) {
            Ok((config, new_watcher, modules, metadata)) => {
                let first_time = runtime.is_none();
                stop::use_timeout_of(&config);
                let runtime = if let Some(existing) = runtime.as_mut() {
                    existing
                } else {
                    runtime.insert(Runtime::new(&runtime_settings(&config))?)
                };
                if first_time && is_shutdown_requested() {
                    log_info!("Stopping before the start is complete");
                    break Ok(());
                }

                let start_error = start_modules(modules, runtime, first_time)?;
                record_successful_load(metadata, first_time, start_error.clone());
                report_ready(supervisor, start_error.as_deref());
                reload_state.1.set_state(start_error);

                (runtime, new_watcher, watcher.take())
            }
            Err(e) => match (runtime.as_mut(), watcher.take()) {
                (Some(runtime), Some(watcher)) => {
                    ferric_core::log_error!(
                        "The configuration reload was refused, so the previous configuration \
                         stays in use: {e}"
                    );
                    {
                        let mut reload_metrics =
                            ferric_core::admin::ADMIN_METRICS.reload_metrics.write();
                        reload_metrics.last_reload_error = Some(e.to_string());
                    }

                    reload_state.1.set_state(Some(e.to_string()));
                    report_ready(supervisor, Some(&e.to_string()));

                    (runtime, watcher, None)
                }
                (None, Some(_) | None) | (Some(_), None) => {
                    return Err(e);
                }
            },
        };

        let (response, watcher_obtained) = running.block_on(async move {
            let response = tokio::select! {
                // A shutdown wins over a reload that was requested as well.
                biased;
                () = shutdown_requested() => {
                    Ok(true)
                }
                () = reload_token.cancelled() => {
                    Ok(false)
                }
                res = watcher_obtained.watch() => {
                    let res = res.map(|()| false);
                    if res.as_ref().is_ok_and(|r| !r) {
                        // Replaces the token like the other ways to request a reload
                        request_reload();
                    }
                    res
                }
            };
            drop(stale_watcher);
            (response, watcher_obtained)
        });
        watcher = Some(watcher_obtained);
        match response {
            Ok(true) => break Ok(()),
            Ok(false) => {}
            Err(error) => {
                // The clients still get their time.
                request_shutdown(StopTime::Configured);
                break Err(error);
            }
        }
        ferric_core::admin::ADMIN_METRICS
            .reloads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut reload_metrics = ferric_core::admin::ADMIN_METRICS.reload_metrics.write();
            reload_metrics.last_reload_time = std::time::SystemTime::now();
        }
    };
    if let Some(runtime) = runtime {
        stop::stop(runtime, supervisor);
    }
    result
}

fn print_version() -> Result<(), EntrypointError> {
    let fips = if cfg!(feature = "fips") {
        "\nThis build is configured to use FIPS-certified cryptography."
    } else {
        ""
    };
    let debug = if shadow_rs::is_debug() {
        "\nWARNING: This is a debug build. It is not recommended for production use."
    } else {
        ""
    };
    print_result(format_args!(
        "Ferric {}\n  Compiled on: {}\n  Git commit: {}\n  Build target: {}\n  \
         Rust version: {}\n  Build host: {}{fips}{debug}",
        build::PKG_VERSION,
        build::BUILD_TIME,
        build::COMMIT_HASH,
        build::BUILD_TARGET,
        build::RUST_VERSION,
        build::BUILD_OS,
    ))
}

fn print_directives(mut loaders: Vec<Box<dyn ModuleLoader>>) -> Result<(), EntrypointError> {
    let mut directive_registry = ferric_core::directives::DirectiveRegistry::new();
    for loader in &mut loaders {
        loader.register_directives(&mut directive_registry);
    }
    let json = serde_json::to_string_pretty(&directive_registry)?;
    print_result(format_args!("{json}"))
}

fn load_modules_config(
    config_adapter: &dyn ConfigurationAdapter,
    config_adapter_params: &HashMap<String, String>,
    loaders: &mut [Box<dyn ModuleLoader>],
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
    module_registry: &Arc<Registry>,
) -> Result<LoadedConfiguration, Box<dyn std::error::Error>> {
    let (config, source, metadata) = config_adapter
        .adapt(config_adapter_params)
        .map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?;
    let config = Arc::new(config);

    let mut modules = Vec::new();

    let mut validation_result = run_configuration_validators(
        loaders,
        &config,
        global_validator_registry,
        per_protocol_validator_registry,
        scoped_validator_registry,
    );
    validation_result.drop_advisory_diagnostics();
    print_validation_result(validation_result, CleanResult::Silent)?;

    let load = ConfigurationLoad::begin();
    for loader in &mut *loaders {
        loader.prepare_configuration(&config)?;
    }
    for loader in loaders {
        loader.register_modules(module_registry.clone(), &mut modules, config.clone())?;
    }
    let watcher = source
        .watch()
        .map_err(|e| anyhow::anyhow!("Failed to watch the configuration for changes: {e}"))?;
    load.accept();

    Ok((config, watcher, modules, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An adapter told apart from the others by the extensions it claims.
    struct ClaimsExtensions(&'static [&'static str]);

    impl ConfigurationAdapter for ClaimsExtensions {
        fn adapt(
            &self,
            _params: &HashMap<String, String>,
        ) -> ferric_core::config::adapter::AdaptResult {
            Err("test adapters read no configuration".into())
        }

        fn file_extensions(&self) -> &'static [&'static str] {
            self.0
        }
    }

    fn registry(adapters: &[(&'static str, &'static [&'static str])]) -> ConfigAdapterRegistry {
        adapters
            .iter()
            .map(|&(name, extensions)| {
                (
                    name,
                    Box::new(ClaimsExtensions(extensions)) as Box<dyn ConfigurationAdapter>,
                )
            })
            .collect()
    }

    // Requirement: docs/configuration/server/core-directives.md, `io_uring`: enabled unless the
    // configuration says otherwise.
    #[test]
    fn io_uring_is_enabled_unless_it_is_turned_off() {
        use ferric_core::config::{
            ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
            ServerConfigurationValue,
        };

        let entry = |args, children| ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        };
        let block = |name: &str, entry| ServerConfigurationBlock {
            directives: Arc::new(std::iter::once((name.to_owned(), vec![entry])).collect()),
            ..ServerConfigurationBlock::default()
        };
        let is_enabled = |global_config| {
            let config = ServerConfiguration {
                global_config: Arc::new(global_config),
                ..ServerConfiguration::default()
            };
            runtime_settings(&config).io_uring_enabled
        };
        assert!(is_enabled(ServerConfigurationBlock::default()));
        let runtime = |name, args| {
            block(
                "runtime",
                entry(vec![], Some(block(name, entry(args, None)))),
            )
        };
        assert!(is_enabled(runtime("cpu_affinity", vec![])));
        assert!(is_enabled(runtime("io_uring", vec![])));
        for value in [true, false] {
            let args = vec![ServerConfigurationValue::Boolean(value, None)];
            assert_eq!(is_enabled(runtime("io_uring", args)), value);
        }
    }

    fn source(path: Option<&str>, params: Option<&str>, adapter: Option<&str>) -> ConfigSource {
        ConfigSource {
            path: path.map(str::to_owned),
            params: params.map(str::to_owned),
            adapter: adapter.map(str::to_owned),
        }
    }

    fn file_param(path: &str) -> HashMap<String, String> {
        HashMap::from([("file".to_string(), path.to_string())])
    }

    /// Records when it starts.
    struct RecordsStart {
        name: &'static str,
        accepts_clients: bool,
        started: std::sync::mpsc::Sender<&'static str>,
    }

    impl ferric_core::Module for RecordsStart {
        fn name(&self) -> &'static str {
            self.name
        }

        fn accepts_clients(&self) -> bool {
            self.accepts_clients
        }

        fn start(&self, _runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
            Ok(self.started.send(self.name)?)
        }
    }

    #[test]
    fn modules_that_let_clients_in_start_last() {
        let (sender, started) = std::sync::mpsc::channel();
        let modules = [("server", true), ("proxy", false), ("metrics", false)]
            .into_iter()
            .map(|(name, accepts_clients)| {
                Arc::new(RecordsStart {
                    name,
                    accepts_clients,
                    started: sender.clone(),
                }) as Arc<dyn ferric_core::Module>
            })
            .collect();
        let mut runtime = Runtime::new(&RuntimeSettings::default()).unwrap();
        assert_eq!(start_modules(modules, &mut runtime, true).unwrap(), None);
        let order: Vec<_> = started.try_iter().collect();
        assert_eq!(order, ["proxy", "metrics", "server"]);
    }

    const JSON_AND_CONF: &[(&str, &[&str])] = &[("json", &["json"]), ("ferricconf", &["conf"])];

    #[test]
    fn extension_selects_adapter_and_path_becomes_file_param() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved =
            resolve_config_adapter(&source(Some("site.json"), None, None), &mut registry).unwrap();
        assert_eq!(resolved.adapter.file_extensions(), ["json"]);
        assert_eq!(resolved.params, file_param("site.json"));
    }

    #[test]
    fn default_path_is_ferric_conf() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved = resolve_config_adapter(&source(None, None, None), &mut registry).unwrap();
        assert_eq!(resolved.adapter.file_extensions(), ["conf"]);
        assert_eq!(resolved.params, file_param("./ferric.conf"));
    }

    #[test]
    fn named_adapter_overrides_extension() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved = resolve_config_adapter(
            &source(Some("site.json"), None, Some("ferricconf")),
            &mut registry,
        )
        .unwrap();
        assert_eq!(resolved.adapter.file_extensions(), ["conf"]);
        assert_eq!(resolved.params, file_param("site.json"));
    }

    // Requirement: `--config` works with every other parameter.
    #[test]
    fn config_params_add_to_the_path() {
        for source in [
            source(Some("site.json"), Some("url = x ; mode=y=z;"), None),
            source(None, Some("url=x;mode=y=z;file=site.json"), None),
        ] {
            let resolved = resolve_config_adapter(&source, &mut registry(JSON_AND_CONF)).unwrap();
            assert_eq!(resolved.adapter.file_extensions(), ["json"]);
            let mut params = file_param("site.json");
            params.insert("url".to_owned(), "x".to_owned());
            params.insert("mode".to_owned(), "y=z".to_owned());
            assert_eq!(resolved.params, params);
        }
    }

    // Requirement: no part of `--config-params` is ignored.
    #[test]
    fn unusable_config_params_are_refused() {
        for (path, params, named) in [
            (None, "watch", "`watch`"),
            (None, "=1", "`=1`"),
            (None, "watch=1; watch=0", "`watch`"),
            (Some("a.conf"), "file=b.conf", "`file=b.conf`"),
            (None, "drift_hints=no", "'drift_hints'"),
        ] {
            let source = source(path, Some(params), None);
            let Err(error) = resolve_config_adapter(&source, &mut registry(JSON_AND_CONF)) else {
                panic!("`{params}` was accepted");
            };
            assert!(error.to_string().contains(named), "{error}");
        }
        for (params, drift_hints) in [("drift_hints=0", false), ("drift_hints=true", true)] {
            let source = source(None, Some(params), None);
            let resolved = resolve_config_adapter(&source, &mut registry(JSON_AND_CONF)).unwrap();
            assert_eq!(resolved.drift_hints, drift_hints);
        }
    }

    #[test]
    fn shared_extension_selects_smallest_adapter_name() {
        let mut registry = registry(&[
            ("zeta", &["shared", "zeta"]),
            ("alpha", &["shared", "alpha"]),
            ("mid", &["shared", "mid"]),
        ]);
        let resolved =
            resolve_config_adapter(&source(Some("site.shared"), None, None), &mut registry)
                .unwrap();
        assert_eq!(resolved.adapter.file_extensions(), ["shared", "alpha"]);
    }

    #[test]
    fn unclaimed_extension_is_refused() {
        let mut registry = registry(JSON_AND_CONF);
        let Err(error) =
            resolve_config_adapter(&source(Some("site.yaml"), None, None), &mut registry)
        else {
            panic!("an unclaimed extension resolved to an adapter");
        };
        std::assert_matches!(error, EntrypointError::AdapterNotDetermined);
        assert_eq!(
            error.to_string(),
            "Configuration adapter not specified and could not be determined from file extension"
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_already_running_names_the_pid_file() {
        let error = EntrypointError::DaemonAlreadyRunning {
            pid_file: "/run/ferric.pid".to_string(),
        };
        assert_eq!(
            error.to_string(),
            "Daemon is already running (PID file exists: /run/ferric.pid)"
        );
    }

    #[test]
    fn wrapped_failure_prints_its_message_once_in_the_chain() {
        let inner = anyhow::anyhow!("cause").context("outer");
        let error = EntrypointError::from(inner);
        assert_eq!(error.to_string(), "outer");
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.to_string(), "cause");
        assert!(source.source().is_none());
    }

    #[test]
    fn unregistered_named_adapter_is_refused() {
        let mut registry = registry(JSON_AND_CONF);
        let Err(error) = resolve_config_adapter(
            &source(Some("site.json"), None, Some("yaml")),
            &mut registry,
        ) else {
            panic!("an unregistered adapter name resolved to an adapter");
        };
        std::assert_matches!(error, EntrypointError::AdapterNotFound);
        assert_eq!(error.to_string(), "Configuration adapter not found");
    }

    struct RefusesConfiguration;

    impl ModuleLoader for RefusesConfiguration {
        fn validate_configuration(
            &self,
            _config: &ferric_core::config::ServerConfiguration,
        ) -> Result<
            Vec<ConfigurationValidatorDiagnostic>,
            ferric_core::config::validator::ConfigurationValidationError,
        > {
            Err("blocks do not fit together".into())
        }
    }

    /// Reports a diagnostic of this kind.
    struct WarnsAboutConfiguration(ConfigurationValidatorDiagnosticKind);

    impl ModuleLoader for WarnsAboutConfiguration {
        fn validate_configuration(
            &self,
            _config: &ferric_core::config::ServerConfiguration,
        ) -> Result<
            Vec<ConfigurationValidatorDiagnostic>,
            ferric_core::config::validator::ConfigurationValidationError,
        > {
            Ok(vec![ConfigurationValidatorDiagnostic {
                kind: self.0,
                message: "a block is public".to_owned(),
                span: None,
                scope: None,
            }])
        }
    }

    struct AcceptsConfiguration;

    impl ModuleLoader for AcceptsConfiguration {}

    // Requirement: one module that refuses the whole configuration makes it
    // invalid, with the module's message.
    #[test]
    fn a_module_can_refuse_the_whole_configuration() {
        let mut config = ferric_core::config::ServerConfiguration::default();
        config.ports.insert("http".to_string(), Vec::new());
        let run = |loaders: &mut [Box<dyn ModuleLoader>]| {
            run_configuration_validators(
                loaders,
                &config,
                &[],
                &HashMap::new(),
                &std::rc::Rc::default(),
            )
        };

        assert!(run(&mut [Box::new(AcceptsConfiguration)]).valid);
        let result = run(&mut [
            Box::new(AcceptsConfiguration),
            Box::new(RefusesConfiguration),
        ]);
        assert!(!result.valid);
        assert_eq!(result.diagnostics.len(), 1);
        assert_eq!(result.diagnostics[0].message, "blocks do not fit together");

        // A warning is reported on every load, and refuses nothing.
        // An invalid value is an error, also if a validator goes on after it.
        for (kind, is_valid) in [
            (ConfigurationValidatorDiagnosticKind::SecurityWarning, true),
            (
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                false,
            ),
        ] {
            let mut result = run(&mut [Box::new(WarnsAboutConfiguration(kind))]);
            result.drop_advisory_diagnostics();
            assert_eq!(result.valid, is_valid);
            assert_eq!(result.diagnostics.len(), 1);
            assert_eq!(result.diagnostics[0].message, "a block is public");
        }
    }

    // Requirement: two modules that need one port are an error of the configuration.
    #[test]
    fn modules_with_one_port_are_refused() {
        struct Listens(&'static str, u16);

        impl ModuleLoader for Listens {
            fn listen_addresses(
                &self,
                _config: &ferric_core::config::ServerConfiguration,
            ) -> Result<Vec<ferric_core::listeners::ListenAddress>, ConfigurationValidationError>
            {
                Ok(vec![ferric_core::listeners::ListenAddress {
                    address: ([127, 0, 0, 1], self.1).into(),
                    user: self.0,
                }])
            }
        }

        let mut config = ferric_core::config::ServerConfiguration::default();
        config.ports.insert("http".to_owned(), Vec::new());
        for (second_port, is_valid) in [(8081, false), (8082, true)] {
            let result = run_configuration_validators(
                &mut [
                    Box::new(Listens("the first module", 8081)),
                    Box::new(Listens("the second module", second_port)),
                ],
                &config,
                &[],
                &HashMap::new(),
                &std::rc::Rc::default(),
            );
            assert_eq!(result.valid, is_valid);
            assert_eq!(result.diagnostics.len(), usize::from(!is_valid));
        }
    }

    // Requirement: a host block that no module serves is refused, as its
    // content would silently be missing.
    #[test]
    fn a_host_block_of_an_unknown_protocol_is_refused() {
        struct ServesTcp;

        impl ModuleLoader for ServesTcp {
            fn register_per_protocol_configuration_blocks<'a>(
                &mut self,
                _config: &'a ferric_core::config::ServerConfiguration,
                registry: &mut BTreeMap<
                    &'static str,
                    Vec<(String, &'a ferric_core::config::ServerConfigurationBlock)>,
                >,
            ) {
                registry.entry("tcp").or_default();
            }
        }

        let http = HashMap::from([("http", Vec::new())]);
        for (protocol, accepted) in [("http", true), ("tcp", true), ("www", false)] {
            let mut config = ferric_core::config::ServerConfiguration::default();
            let port = ferric_core::config::ServerConfigurationPort {
                port: Some(8099),
                hosts: vec![(
                    ferric_core::config::ServerConfigurationHostFilters {
                        ip: None,
                        host: Some("*.example.test".to_owned()),
                    },
                    ferric_core::config::ServerConfigurationBlock::default(),
                )],
            };
            config.ports.insert(protocol.to_owned(), vec![port]);
            let result = run_configuration_validators(
                &mut [Box::new(ServesTcp)],
                &config,
                &[],
                &http,
                &std::rc::Rc::default(),
            );
            assert_eq!(result.valid, accepted, "{protocol}");
            if !accepted {
                let message = &result.diagnostics[0].message;
                assert!(message.contains("`www *.example.test:8099`"), "{message}");
            }
        }
    }

    // Requirement: a name at the top level that no module knows, such as a host without its
    // comma, is refused. A directive that a module knows is not, also if it has no effect there.
    #[test]
    fn a_global_directive_that_no_module_knows_is_refused() {
        struct KnowsDirectives;

        impl ModuleLoader for KnowsDirectives {
            fn register_directives(&mut self, registry: &mut DirectiveRegistry) {
                for (name, subblock) in [
                    ("canary", DirectiveSubblock::Default),
                    ("weight", DirectiveSubblock::custom("canary")),
                ] {
                    registry.register(
                        ferric_core::directives::Directive {
                            name,
                            ..Default::default()
                        },
                        subblock,
                    );
                }
            }
        }

        struct UsesRoot;

        impl ferric_core::config::validator::ConfigurationValidator for UsesRoot {
            fn validate_block(
                &self,
                _config: &ServerConfigurationBlock,
                ctx: &mut ConfigurationValidatorContext,
            ) -> Result<(), ferric_core::config::validator::ConfigurationValidationError>
            {
                ctx.used_directives.insert("root".to_owned());
                Ok(())
            }
        }

        let run = |names: &[&str]| {
            let entry = |line| ferric_core::config::ServerConfigurationDirectiveEntry {
                span: Some(ServerConfigurationSpan {
                    line,
                    column: 1,
                    file: None,
                }),
                ..Default::default()
            };
            let directives = (1..)
                .zip(names)
                .map(|(line, &name)| (name.to_owned(), vec![entry(line)]))
                .collect();
            let config = ferric_core::config::ServerConfiguration {
                global_config: Arc::new(ServerConfigurationBlock {
                    directives: Arc::new(directives),
                    ..ServerConfigurationBlock::default()
                }),
                ..Default::default()
            };
            run_configuration_validators(
                &mut [Box::new(KnowsDirectives)],
                &config,
                &[Box::new(UsesRoot)],
                &HashMap::new(),
                &std::rc::Rc::default(),
            )
        };

        let result = run(&["root", "canary"]);
        assert!(result.valid);
        assert_eq!(result.diagnostics.len(), 1);
        std::assert_matches!(
            result.diagnostics[0].kind,
            ConfigurationValidatorDiagnosticKind::UnknownDirective
        );
        assert!(result.diagnostics[0].message.contains("`canary`"));

        let result = run(&["localhost", "root", "weight"]);
        assert!(!result.valid);
        assert_eq!(result.diagnostics.len(), 2);
        for (diagnostic, (name, line)) in result
            .diagnostics
            .iter()
            .zip([("localhost", 1), ("weight", 3)])
        {
            std::assert_matches!(
                diagnostic.kind,
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration
            );
            assert_eq!(diagnostic.span.as_ref().map(|span| span.line), Some(line));
            let host_list = format!("`{name}, example.com {{ ... }}`");
            assert!(diagnostic.message.contains(&host_list), "{diagnostic}");
        }
    }
}
