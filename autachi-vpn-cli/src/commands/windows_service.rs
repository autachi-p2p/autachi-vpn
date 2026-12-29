//! `autachi-vpn service`: runs the node under the Windows service manager, which
//! requires a process to connect to it and to report its state.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result};
use autachi_vpn::service::SERVICE_NAME;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::{define_windows_service, service_dispatcher};

/// Daily log files to keep.
const LOG_FILES: usize = 7;

/// How long the service manager waits for the node to stop.
const STOP_HINT: Duration = Duration::from_secs(20);

const LOCAL_SYSTEM: &str = "S-1-5-18";

struct Options {
    config_dir: PathBuf,
    operator: Option<String>,
}

/// The service manager's callback takes no context.
static OPTIONS: OnceLock<Options> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

/// Returns once the service stopped.
pub fn run(config_dir: PathBuf, operator: Option<String>) -> Result<()> {
    let _ = OPTIONS.set(Options {
        config_dir,
        operator,
    });
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .context("only the Windows service manager can run this; use `autachi-vpn serve` instead")
}

fn service_main(_arguments: Vec<OsString>) {
    let shutdown = CancellationToken::new();
    let on_stop = shutdown.clone();
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            on_stop.cancel();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    // Without a handle there is no way to report anything.
    let Ok(handle) = service_control_handler::register(SERVICE_NAME, handler) else {
        return;
    };
    report(handle, ServiceState::Running, 0);
    let options = OPTIONS.get().expect("set before the dispatcher starts");
    let result = serve(options, handle, shutdown);
    if let Err(e) = &result {
        error!("Service failed: {e:#}");
        log_event(&format!("{e:#}"));
    }
    // A failure code lets the service manager restart the service.
    report(handle, ServiceState::Stopped, result.is_err().into());
}

fn serve(
    options: &Options,
    handle: ServiceStatusHandle,
    shutdown: CancellationToken,
) -> Result<()> {
    // Before the first file, the log, is created in it.
    autachi_vpn::fsutil::secure_dir(&options.config_dir)?;
    init_file_logging(&options.config_dir.join("logs"))?;
    if let Err(e) = autachi_vpn::service::restart_after_failures() {
        warn!("The service won't restart after a failure: {e:#}");
    }
    if let Some(sid) = &options.operator {
        grant_first_operator(&options.config_dir, sid)?;
    }

    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(super::serve::run(&options.config_dir, async {
        shutdown.cancelled().await;
        report(handle, ServiceState::StopPending, 0);
        "Service stop"
    }));
    // Dropping the runtime would wait for blocking tasks.
    runtime.shutdown_background();
    result
}

/// Gives the installing user operator access unless someone already has it. A
/// deployment tool installs as SYSTEM, which needs none.
fn grant_first_operator(config_dir: &Path, sid: &str) -> Result<()> {
    if !sid.starts_with("S-1-")
        || sid == LOCAL_SYSTEM
        || autachi_vpn::control::operator_id(config_dir)?.is_some()
    {
        return Ok(());
    }
    autachi_vpn::control::set_operator(config_dir, sid)?;
    info!("Granted operator access to {sid}");
    Ok(())
}

/// Also reports a failure to the Windows event log: the log file doesn't exist
/// yet if the config folder can't be used.
fn log_event(message: &str) {
    let result = std::process::Command::new("eventcreate")
        .args(["/L", "APPLICATION", "/T", "ERROR", "/SO", "Autachi VPN"])
        .args(["/ID", "1", "/D", message])
        .output();
    if let Err(e) = result {
        error!("Failed to write to the event log: {e}");
    }
}

/// A service has no stdout.
fn init_file_logging(dir: &Path) -> Result<()> {
    let writer = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("autachi-vpn")
        .filename_suffix("log")
        .max_log_files(LOG_FILES)
        .build(dir)
        .with_context(|| format!("failed to create a log file in {}", dir.display()))?;
    tracing_subscriber::fmt()
        .with_env_filter(crate::log_filter()?)
        .with_ansi(false)
        .with_writer(writer)
        .init();
    Ok(())
}

fn report(handle: ServiceStatusHandle, state: ServiceState, exit_code: u32) {
    let status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: match exit_code {
            0 => ServiceExitCode::NO_ERROR,
            code => ServiceExitCode::ServiceSpecific(code),
        },
        checkpoint: 0,
        wait_hint: if state == ServiceState::StopPending {
            STOP_HINT
        } else {
            Duration::ZERO
        },
        process_id: None,
    };
    if let Err(e) = handle.set_service_status(status) {
        error!("Failed to report the service state: {e}");
    }
}
