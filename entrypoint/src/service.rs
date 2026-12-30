//! Windows service management module.
//!
//! This module provides functionality to run the application as a Windows service,
//! including service registration, start/stop handling, and graceful restart support.

use std::sync::Arc;
use std::time::Duration;

use crate::EntrypointError;
use crate::cli::ConfigSource;
use crate::console_events::STOP_TIME_BEFORE_KILL;
use crate::stop::start_watchdog;
use crate::supervisor::Supervisor;
use ferric_core::loader::ModuleLoader;
use ferric_core::logging::LogLevel;
use ferric_core::logging::log_unless_full;
use ferric_core::shutdown::{StopTime, request_reload, request_shutdown};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
};

const SERVICE_NAME: &str = "Ferric";

const SERVICE_DISPLAY_NAME: &str = "Ferric web server";

const SERVICE_DESCRIPTION: &str =
    "Ferric is a fast, modern web server built for production debugging.";

/// How long Windows waits for the service to start before it reports a problem.
const START_TIMEOUT: Duration = Duration::from_secs(60);

const MAX_WAIT_HINT: Duration = Duration::from_millis(u32::MAX as u64);

/// What `run_service` hands to the service thread, which the dispatcher
/// starts without a way to pass arguments.
struct ServiceLaunch {
    config: ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
}

/// Holds the launch from `run_service` until the service thread takes it.
static LAUNCH: parking_lot::Mutex<Option<ServiceLaunch>> = parking_lot::Mutex::new(None);

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn run_service(
    config: ConfigSource,
    verbose: bool,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    let log_level = if verbose {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };
    ferric_core::logging::init_service_logger(SERVICE_NAME, log_level)?;
    ferric_core::log_info!(
        "Starting {} in Windows service mode",
        env!("CARGO_PKG_NAME")
    );

    {
        let mut launch = LAUNCH.lock();
        if launch.is_some() {
            return Err(EntrypointError::ServiceAlreadyStarting);
        }
        *launch = Some(ServiceLaunch { config, loaders });
    }

    define_windows_service!(ffi_service_entry, service_main);

    service_dispatcher::start(SERVICE_NAME, ffi_service_entry)
        .map_err(|error| EntrypointError::Failed(Box::new(error)))?;

    Ok(())
}

/// Tells the service control manager about the server.
struct ServiceStatusReporter {
    handle: ServiceStatusHandle,
}

impl ServiceStatusReporter {
    /// # Errors
    ///
    /// Returns an error if the service control manager refuses the status.
    fn report(&self, state: ServiceState, wait_hint: Duration) -> windows_service::Result<()> {
        self.send(state, wait_hint, ServiceExitCode::NO_ERROR)
    }

    /// # Errors
    ///
    /// Returns an error if the service control manager refuses the status.
    fn report_end(&self, exit_code: ServiceExitCode) -> windows_service::Result<()> {
        self.send(ServiceState::Stopped, Duration::ZERO, exit_code)
    }

    fn send(
        &self,
        current_state: ServiceState,
        wait_hint: Duration,
        exit_code: ServiceExitCode,
    ) -> windows_service::Result<()> {
        // Windows has 32 bits for the milliseconds, and `windows-service` panics above that.
        let wait_hint = wait_hint.min(MAX_WAIT_HINT);
        self.handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state,
            controls_accepted: if current_state == ServiceState::Running {
                ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::PARAM_CHANGE
            } else {
                ServiceControlAccept::empty()
            },
            exit_code,
            checkpoint: 0,
            wait_hint,
            process_id: None,
        })
    }
}

impl Supervisor for ServiceStatusReporter {
    fn ready(&self, _reload_error: Option<&str>) {
        if let Err(error) = self.report(ServiceState::Running, Duration::ZERO) {
            ferric_core::log_error!("Cannot report that the service runs: {error}");
        }
    }

    /// The service serves clients meanwhile, and Windows has no status for this.
    fn reloading(&self) {}

    fn stopping(&self, limit: Duration) {
        if let Err(error) = self.report(ServiceState::StopPending, limit) {
            ferric_core::log_error!("Cannot report that the service stops: {error}");
        }
    }
}

fn service_main(_arguments: Vec<std::ffi::OsString>) {
    if let Err(e) = run_service_impl() {
        ferric_core::log_error!("The {SERVICE_NAME} service failed: {e}");
    }
}

fn run_service_impl() -> Result<(), Box<dyn std::error::Error>> {
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                log_unless_full(LogLevel::Debug, "Service stop signal received");
                request_shutdown(StopTime::Configured);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Shutdown => {
                log_unless_full(LogLevel::Debug, "The system shuts down");
                request_shutdown(STOP_TIME_BEFORE_KILL);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::ParamChange => {
                // Treat parameter change as a config reload signal
                log_unless_full(
                    LogLevel::Debug,
                    "Service config reload signal received (ParamChange)",
                );
                request_reload();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Continue
            | ServiceControl::NetBindAdd
            | ServiceControl::NetBindDisable
            | ServiceControl::NetBindEnable
            | ServiceControl::NetBindRemove
            | ServiceControl::Pause
            | ServiceControl::Preshutdown
            | ServiceControl::HardwareProfileChange(_)
            | ServiceControl::PowerEvent(_)
            | ServiceControl::SessionChange(_)
            | ServiceControl::TimeChange
            | ServiceControl::TriggerEvent
            | ServiceControl::UserEvent(_)
            | _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status = Arc::new(ServiceStatusReporter {
        handle: service_control_handler::register(SERVICE_NAME, event_handler)?,
    });
    start_watchdog(Arc::<ServiceStatusReporter>::clone(&status), || {})?;
    let result = status
        .report(ServiceState::StartPending, START_TIMEOUT)
        .map_err(|error| EntrypointError::Failed(Box::new(error)))
        .and_then(|()| serve(&status));
    // The process can end as soon as the service is reported as stopped, so the log comes first.
    let exit_code = match &result {
        Ok(()) => {
            ferric_core::log_info!("{SERVICE_NAME} service stopped");
            ServiceExitCode::NO_ERROR
        }
        Err(error) => {
            ferric_core::log_error!("Server error: {error}");
            ServiceExitCode::ServiceSpecific(1)
        }
    };
    ferric_core::logging::flush();
    status.report_end(exit_code)?;

    Ok(())
}

/// Runs the server with what [`run_service`] left in [`LAUNCH`].
fn serve(status: &ServiceStatusReporter) -> Result<(), EntrypointError> {
    let launch = LAUNCH
        .lock()
        .take()
        .ok_or_else(|| anyhow::anyhow!("Windows service command line parameters not set"))?;

    if let Ok(mut program_dir) = std::env::current_exe() {
        program_dir.pop();
        if let Err(e) = std::env::set_current_dir(&program_dir) {
            ferric_core::log_warn!(
                "Failed to change the working directory to {}: {e}",
                program_dir.display()
            );
        }
    }

    crate::run(&launch.config, launch.loaders, status)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn install_service(args: Vec<String>) -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::{ServiceAccess, ServiceInfo, ServiceStartType};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager_access = ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)?;

    let exe_path = std::env::current_exe()?;

    // Build launch arguments: always include --service flag plus any user-provided args,
    // to prevent infinite recursion loop.
    let mut launch_arguments: Vec<std::ffi::OsString> = vec!["run".into(), "--service".into()];
    launch_arguments.extend(args.into_iter().map(std::convert::Into::into));

    let service_info = ServiceInfo {
        name: SERVICE_NAME.into(),
        display_name: SERVICE_DISPLAY_NAME.into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: windows_service::service::ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments,
        dependencies: vec![],
        account_name: None,
        account_password: None,
    };

    let service = service_manager.create_service(&service_info, ServiceAccess::CHANGE_CONFIG)?;

    service.set_description(SERVICE_DESCRIPTION)?;

    crate::print_result(format_args!(
        "Service '{SERVICE_NAME}' installed successfully\n\
         The service will start with the configured arguments.\n\n\
         To start the service:\n  sc start {SERVICE_NAME}\n\n\
         To view service logs, open Event Viewer and navigate to:\n  \
         Windows Logs -> Application (look for '{SERVICE_NAME}' source)"
    ))?;

    Ok(())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn uninstall_service() -> Result<(), Box<dyn std::error::Error>> {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    let manager_access = ServiceManagerAccess::CONNECT;
    let service_manager = ServiceManager::local_computer(None::<&str>, manager_access)?;

    let service_access = ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE;
    let service = service_manager.open_service(SERVICE_NAME, service_access)?;

    if let Ok(status) = service.query_status()
        && status.current_state != windows_service::service::ServiceState::Stopped
    {
        crate::print_result(format_args!("Stopping service..."))?;
        service.stop()?;

        let timeout = Duration::from_secs(30);
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            std::thread::sleep(Duration::from_secs(1));
            if let Ok(status) = service.query_status()
                && status.current_state == windows_service::service::ServiceState::Stopped
            {
                break;
            }
        }
    }

    service.delete()?;

    crate::print_result(format_args!(
        "Service '{SERVICE_NAME}' uninstalled successfully"
    ))?;

    Ok(())
}
