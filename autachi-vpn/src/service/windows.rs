//! Registration with the Windows service manager for `autachi-vpn install`.
//!
//! The MSI (`installer/autachi-vpn.wxs`) registers the same service declaratively.
//! Both run `autachi-vpn service`, the entry point in `autachi-vpn-cli`.

use anyhow::{Context, Result, bail, ensure};
use std::ffi::OsStr;
use std::path::Path;
use std::time::{Duration, Instant};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState,
    ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

pub const SERVICE_NAME: &str = "autachi-vpn";

const FIREWALL_RULE: &str = "Autachi VPN";

/// Longer than a node needs to close its connections.
const STOP_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn is_installed() -> bool {
    open(ServiceAccess::QUERY_STATUS).is_ok()
}

/// Registers the service for `binary` and lets peers reach it through the
/// Windows firewall.
pub(super) fn register(binary: &Path, connection_stats: bool) -> Result<()> {
    if connection_stats {
        bail!(
            "--connection-stats is not supported for Windows services; set \
             AUTACHI_VPN_CONNECTION_STATS=1 in the service environment manually"
        );
    }
    let wintun = binary.with_file_name("wintun.dll");
    ensure!(
        wintun.exists(),
        "{} is missing; Autachi VPN needs it to create its network interface",
        wintun.display()
    );
    let service = manager(ServiceManagerAccess::CREATE_SERVICE)?
        .create_service(
            &ServiceInfo {
                name: SERVICE_NAME.into(),
                display_name: "Autachi VPN".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: binary.into(),
                launch_arguments: vec!["service".into()],
                dependencies: vec![],
                account_name: None,
                account_password: None,
            },
            ServiceAccess::CHANGE_CONFIG,
        )
        .context("failed to register the service (needs Administrator)")?;
    service.set_description(super::SERVICE_DESC)?;
    add_firewall_rule(binary)
}

pub(super) fn start() -> Result<()> {
    open(ServiceAccess::START)?
        .start::<&OsStr>(&[])
        .context("failed to start the service")
}

/// Stops the service, waits until it stopped and removes its registration.
pub(super) fn remove() -> Result<()> {
    ensure!(
        !is_managed_by_msi(),
        "Autachi VPN was installed with its installer; remove it in Settings > Apps"
    );
    let service = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop().context("failed to stop the service")?;
        let deadline = Instant::now() + STOP_TIMEOUT;
        while service.query_status()?.current_state != ServiceState::Stopped {
            ensure!(Instant::now() < deadline, "the service doesn't stop");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    service.delete().context("failed to remove the service")?;
    // Fails if the rule was already removed by hand.
    let _ = remove_firewall_rule();
    Ok(())
}

/// Lets the service manager restart the service when it fails, unless the
/// service already has failure actions.
///
/// The service calls this for itself on every start, because the MSI can't
/// declare it.
pub fn restart_after_failures() -> Result<()> {
    // START is required to set a restart action.
    let service =
        open(ServiceAccess::QUERY_CONFIG | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START)?;
    if service
        .get_failure_actions()?
        .actions
        .is_some_and(|actions| !actions.is_empty())
    {
        return Ok(());
    }
    let restart_after = |seconds| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(seconds),
    };
    service.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            restart_after(60),
            restart_after(120),
            restart_after(300),
        ]),
    })?;
    // Otherwise only a crash counts, not a node that stops with an error.
    service.set_failure_actions_on_non_crash_failures(true)?;
    Ok(())
}

fn manager(access: ServiceManagerAccess) -> Result<ServiceManager> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT | access)
        .context("failed to open the service manager (needs Administrator)")
}

fn open(access: ServiceAccess) -> Result<Service> {
    manager(ServiceManagerAccess::empty())?
        .open_service(SERVICE_NAME, access)
        .context("failed to open the service (needs Administrator)")
}

/// The MSI sets this value, see `installer/autachi-vpn.wxs`.
fn is_managed_by_msi() -> bool {
    crate::command::run(
        "reg",
        &[
            "query",
            r"HKLM\Software\Autachi VPN",
            "/v",
            "InstalledByMsi",
            "/reg:64",
        ],
    )
    .is_ok()
}

/// Services get no firewall prompt: without a rule, Windows drops connections
/// that peers start. The MSI calls this through `autachi-vpn windows-firewall`.
pub fn add_firewall_rule(binary: &Path) -> Result<()> {
    let _ = remove_firewall_rule();
    crate::command::run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={FIREWALL_RULE}"),
            "dir=in",
            "action=allow",
            "protocol=udp",
            &format!("program={}", binary.display()),
        ],
    )
}

pub fn remove_firewall_rule() -> Result<()> {
    crate::command::run(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={FIREWALL_RULE}"),
        ],
    )
}
