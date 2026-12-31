//! System service installation and removal.
//!
//! `autachi-vpn install` registers Autachi VPN as a system service that starts at boot
//! before login.  The service file references the current binary via
//! `std::env::current_exe()`.  On Linux, a binary outside the system
//! directories (e.g. in a home directory) is first copied to
//! `/usr/local/bin`: SELinux doesn't let systemd execute files labelled as
//! user data, and a root service shouldn't run a user-writable binary.
//!
//! # Platform support
//!
//! | Platform | Service manager | Unit file                                |
//! |----------|-----------------|------------------------------------------|
//! | macOS    | launchd         | `/Library/LaunchDaemons/com.autachi.vpn.plist` |
//! | Linux    | systemd         | `/etc/systemd/system/autachi-vpn.service`       |
//! | Windows  | Windows Service  | none, see `service/windows.rs`           |

use crate::config;
use anyhow::{Context, Result};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
use std::path::Path;
use std::path::PathBuf;
use tracing::info;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
pub use windows::{SERVICE_NAME, add_firewall_rule, remove_firewall_rule, restart_after_failures};

// ── Service metadata ───────────────────────────────────────────

/// Service name, following platform conventions:
/// - macOS (launchd): reverse-domain label  → `com.autachi.vpn`
/// - Linux (systemd): simple unit name      → `autachi-vpn`  (→ `autachi-vpn.service`)
/// - Windows: simple service name           → `autachi-vpn` (`service/windows.rs`)
#[cfg(target_os = "macos")]
const SERVICE_NAME: &str = "com.autachi.vpn";
// Unused on platforms without service installation (Android/iOS).
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const SERVICE_NAME: &str = "autachi-vpn";

/// Human-readable description for service managers.
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
const SERVICE_DESC: &str = "Autachi VPN — P2P network interface based on iroh.  Provides a DNS resolver for trusted root domains and a TUN interface.";

// ── Install / Uninstall ────────────────────────────────────────

/// Result of an install operation.
pub struct InstallResult {
    /// Path to the binary that the service runs.
    pub binary: PathBuf,
    /// Path to the service unit file that was created.
    pub unit_path: PathBuf,
    /// Path to the config directory that was created.
    pub config_dir: PathBuf,
}

/// Install Autachi VPN as a system service.
///
/// 1. Resolves the current binary via `current_exe()`.
/// 2. On Linux, copies it to a system directory unless it's already in one.
/// 3. Replaces a service of PeerLAN, the product's old name.
/// 4. Creates the system config directory.
/// 5. Writes the platform service unit file.
/// 6. Enables and starts the service.
pub fn install(connection_stats: bool) -> Result<InstallResult> {
    let binary = std::env::current_exe().context("Failed to resolve current binary path")?;
    // Windows would turn the path into a `\\?\` path, which other tools don't
    // expect in a service registration.
    #[cfg(not(target_os = "windows"))]
    let binary = canonicalize(&binary);
    #[cfg(target_os = "linux")]
    let binary = install_binary(binary)?;

    #[cfg(not(target_os = "windows"))]
    take_over_peerlan()?;
    let config_dir = config::system_config_dir();

    // Create config and state directories.
    std::fs::create_dir_all(&config_dir).context("Failed to create system config directory")?;
    std::fs::create_dir_all(config::state_dir(&config_dir))
        .context("Failed to create system state directory")?;
    #[cfg(target_os = "windows")]
    crate::fsutil::secure_dir(&config_dir)?;

    // Write platform service file.
    let unit_path = write_service_file(&binary, &config_dir, connection_stats)?;

    // Enable and start.
    start_service()?;

    info!(
        "Service installed — unit: {}, binary: {}, config: {}",
        unit_path.display(),
        binary.display(),
        config_dir.display()
    );

    Ok(InstallResult {
        binary,
        unit_path,
        config_dir,
    })
}

/// Replaces a service of PeerLAN, the product's old name: removes it and takes
/// over its config directory with the node key and the networks.
#[cfg(not(target_os = "windows"))]
fn take_over_peerlan() -> Result<()> {
    #[cfg(target_os = "macos")]
    remove_unit(Path::new("/Library/LaunchDaemons/com.ensody.peerlan.plist"))?;
    #[cfg(target_os = "linux")]
    remove_unit(Path::new("/etc/systemd/system/peerlan.service"))?;
    config::take_over_peerlan_dir()
}

/// Stops the service of a unit file and removes the file.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn remove_unit(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    #[cfg(target_os = "macos")]
    launchctl("unload", path)?;
    #[cfg(target_os = "linux")]
    {
        let unit = path.file_name().unwrap_or_default().to_string_lossy();
        systemctl(&["disable", "--now", &unit])?;
    }
    std::fs::remove_file(path)
        .with_context(|| format!("Failed to remove service file: {}", path.display()))
}

/// Remove the Autachi VPN system service.
///
/// Stops the running service, removes the unit file, and optionally
/// purges the system config directory.
pub fn uninstall(purge: bool) -> Result<()> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    remove_unit(&service_file_path())?;
    #[cfg(target_os = "windows")]
    windows::remove()?;

    if purge {
        let dir = config::system_config_dir();
        if dir.exists() {
            remove_config_dir(&dir).context("Failed to remove system config directory")?;
            info!("Purged system config directory: {}", dir.display());
        }
    }

    info!("Service uninstalled");
    Ok(())
}

/// Returns `true` if the service is currently installed.
pub fn is_installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        windows::is_installed()
    }
    #[cfg(not(target_os = "windows"))]
    {
        service_file_path().exists()
    }
}

#[cfg(not(target_os = "windows"))]
fn remove_config_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(dir)
}

/// The service process can hold its log file open for a moment after it
/// reports that it stopped.
#[cfg(target_os = "windows")]
fn remove_config_dir(dir: &Path) -> std::io::Result<()> {
    for _ in 0..20 {
        if std::fs::remove_dir_all(dir).is_ok() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    std::fs::remove_dir_all(dir)
}

// ── Platform-specific helpers ──────────────────────────────────

#[cfg(not(target_os = "windows"))]
fn service_file_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", SERVICE_NAME))
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/systemd/system").join(format!("{}.service", SERVICE_NAME))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        PathBuf::from("/etc/autachi-vpn/service")
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
fn write_service_file(binary: &Path, config_dir: &Path, connection_stats: bool) -> Result<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        write_launchd_plist(binary, config_dir, connection_stats)
    }
    #[cfg(target_os = "linux")]
    {
        write_systemd_unit(binary, config_dir, connection_stats)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = config_dir;
        windows::register(binary, connection_stats)?;
        // The service manager keeps the registration, not a file.
        Ok(PathBuf::from("Windows Service"))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn write_service_file(
    _binary: &PathBuf,
    _config_dir: &PathBuf,
    _connection_stats: bool,
) -> Result<PathBuf> {
    anyhow::bail!("Service installation is not supported on this platform");
}

fn start_service() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        launchctl("load", &service_file_path())?;
    }
    #[cfg(target_os = "linux")]
    {
        systemctl(&["enable", SERVICE_NAME])?;
        // Not only `start`: installing again updates a running service.
        systemctl(&["restart", SERVICE_NAME])?;
    }
    #[cfg(target_os = "windows")]
    {
        windows::start()?;
    }
    Ok(())
}

// ── macOS — launchd ────────────────────────────────────────────

/// Where launchd redirects the service's stdout/stderr.
#[cfg(target_os = "macos")]
const LOG_PATH: &str = "/var/log/autachi-vpn.log";

/// Log bytes kept when the job starts.  launchd opens the file in append mode
/// and never rotates it, so the wrapper trims it before Autachi VPN starts.
#[cfg(target_os = "macos")]
const LOG_KEEP_BYTES: u64 = 1024 * 1024;

/// `ProgramArguments` for the launchd job: trim the log, then hand over to
/// Autachi VPN with `exec` so launchd manages Autachi VPN directly.
#[cfg(target_os = "macos")]
fn launchd_program_arguments(binary: &Path) -> Vec<String> {
    let trim = format!(
        "PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH; \
         log=$2; keep={LOG_KEEP_BYTES}; \
         if [ -f \"$log\" ] && [ \"$(stat -f%z \"$log\")\" -gt \"$keep\" ]; then \
         if tail -c \"$keep\" \"$log\" > \"$log.tmp\"; then cat \"$log.tmp\" > \"$log\"; fi; \
         rm -f \"$log.tmp\"; fi; \
         exec \"$1\" serve"
    );
    vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        trim,
        "autachi-vpn".to_string(),
        binary.display().to_string(),
        LOG_PATH.to_string(),
    ]
}

/// The launchd job. Without `ProcessType` `Interactive`, launchd runs it below
/// the priority of apps, and the tunnel stalls while they keep all cores busy
/// (see doc/packet-optimization.md, §2.7).
#[cfg(target_os = "macos")]
fn launchd_plist(binary: &Path, config_dir: &Path, connection_stats: bool) -> String {
    let args = launchd_program_arguments(binary)
        .iter()
        .map(|arg| format!("        <string>{}</string>\n", escape_xml(arg)))
        .collect::<String>();
    let env = if connection_stats {
        r#"    <key>EnvironmentVariables</key>
    <dict>
        <key>AUTACHI_VPN_CONNECTION_STATS</key>
        <string>1</string>
    </dict>
"#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
{args}    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Interactive</string>
{env}    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
    <key>WorkingDirectory</key>
    <string>{config}</string>
</dict>
</plist>
"#,
        label = SERVICE_NAME,
        args = args,
        env = env,
        log = escape_xml(LOG_PATH),
        config = escape_xml(&config_dir.display().to_string()),
    )
}

#[cfg(target_os = "macos")]
fn write_launchd_plist(
    binary: &Path,
    config_dir: &Path,
    connection_stats: bool,
) -> Result<PathBuf> {
    let plist = launchd_plist(binary, config_dir, connection_stats);

    let path = service_file_path();
    std::fs::write(&path, plist)
        .with_context(|| format!("Failed to write launchd plist: {}", path.display()))?;
    Ok(path)
}

#[cfg(target_os = "macos")]
fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
fn launchctl(cmd: &str, path: &Path) -> Result<()> {
    crate::command::run("launchctl", &[cmd, "-w", &path.to_string_lossy()])
}

// ── Linux — systemd ────────────────────────────────────────────

/// Where [`install_binary`] puts the binary.
#[cfg(target_os = "linux")]
const INSTALLED_BINARY: &str = "/usr/local/bin/autachi-vpn";

/// Whether the (canonicalized) binary is in a directory for system-wide
/// software, so systemd can run it from there.
#[cfg(any(target_os = "linux", test))]
fn is_system_binary(binary: &Path) -> bool {
    // On ostree systems (e.g. Fedora Silverblue) /usr/local is a symlink to
    // /var/usrlocal.
    ["/usr", "/var/usrlocal", "/opt", "/nix/store"]
        .iter()
        .any(|dir| binary.starts_with(dir))
}

/// Copies the binary to [`INSTALLED_BINARY`] unless it's already in a system
/// directory, and returns the path that the service should run.
#[cfg(target_os = "linux")]
fn install_binary(binary: PathBuf) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let target = PathBuf::from(INSTALLED_BINARY);
    if !is_system_binary(&binary) {
        // Renamed into place because a running binary can't be overwritten.
        let tmp = target.with_extension("new");
        std::fs::create_dir_all("/usr/local/bin").context("Failed to create /usr/local/bin")?;
        std::fs::copy(&binary, &tmp)
            .and_then(|_| std::fs::set_permissions(&tmp, PermissionsExt::from_mode(0o755)))
            .and_then(|_| std::fs::rename(&tmp, &target))
            .with_context(|| {
                format!("Failed to copy {} to {INSTALLED_BINARY}", binary.display())
            })?;
    } else if binary != canonicalize(&target) {
        return Ok(binary);
    }

    // Also needed without a copy: a binary moved here with `mv` keeps the
    // SELinux label of its old directory.
    if Path::new("/sys/fs/selinux/enforce").exists() {
        crate::command::run("restorecon", &[INSTALLED_BINARY])?;
    }
    Ok(target)
}

#[cfg(any(target_os = "linux", test))]
fn systemd_unit(binary: &Path, config_dir: &Path, connection_stats: bool) -> String {
    let stats_env = if connection_stats {
        "Environment=AUTACHI_VPN_CONNECTION_STATS=1\n"
    } else {
        ""
    };
    format!(
        r#"[Unit]
Description={desc}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart={binary} serve
Restart=always
RestartSec=10
WorkingDirectory={config}
RuntimeDirectory=autachi-vpn
RuntimeDirectoryMode=0755
{stats_env}
[Install]
WantedBy=multi-user.target
"#,
        desc = SERVICE_DESC,
        binary = binary.display(),
        config = config_dir.display(),
    )
}

#[cfg(target_os = "linux")]
fn write_systemd_unit(binary: &Path, config_dir: &Path, connection_stats: bool) -> Result<PathBuf> {
    let unit = systemd_unit(binary, config_dir, connection_stats);

    let path = service_file_path();
    std::fs::write(&path, unit)
        .with_context(|| format!("Failed to write systemd unit: {}", path.display()))?;

    // Reload systemd so it picks up the new unit.
    systemctl(&["daemon-reload"])?;

    Ok(path)
}

#[cfg(target_os = "linux")]
fn systemctl(args: &[&str]) -> Result<()> {
    crate::command::run("systemctl", args)
}

#[cfg(not(target_os = "windows"))]
fn canonicalize(path: &PathBuf) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.clone())
}

// ── Tests ──────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_can_enable_connection_stats() {
        let binary = Path::new("/usr/local/bin/autachi-vpn");
        let config = Path::new("/etc/autachi-vpn");
        let with_stats = systemd_unit(binary, config, true);
        assert!(with_stats.contains("Environment=AUTACHI_VPN_CONNECTION_STATS=1"));

        let without_stats = systemd_unit(binary, config, false);
        assert!(!without_stats.contains("AUTACHI_VPN_CONNECTION_STATS"));
    }

    #[test]
    fn test_is_system_binary() {
        let cases = [
            ("/usr/bin/autachi-vpn", true),
            ("/usr/local/bin/autachi-vpn", true),
            ("/var/usrlocal/bin/autachi-vpn", true),
            ("/nix/store/abc-autachi-vpn/bin/autachi-vpn", true),
            ("/home/user/bin/autachi-vpn", false),
            ("/var/home/user/bin/autachi-vpn", false),
            ("/var/bin/autachi-vpn", false),
        ];
        for (binary, expected) in cases {
            assert_eq!(is_system_binary(Path::new(binary)), expected, "{binary}");
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn test_service_file_path_does_not_panic() {
        let _ = service_file_path();
    }

    #[test]
    fn test_is_installed_does_not_panic() {
        let _ = is_installed();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_launchd_plist_is_valid() {
        let dir =
            std::env::temp_dir().join(format!("autachi-vpn-plist-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("autachi-vpn.plist");
        std::fs::write(
            &path,
            launchd_plist(
                Path::new("/path with space/autachi-vpn"),
                Path::new("/path with space/config"),
                true,
            ),
        )
        .unwrap();
        let status = std::process::Command::new("plutil")
            .arg("-lint")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_launchd_job_trims_log_then_execs_binary() {
        let dir =
            std::env::temp_dir().join(format!("autachi-vpn-service-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("autachi-vpn.log");

        let mut args = launchd_program_arguments(Path::new("/usr/bin/true"));
        *args.last_mut().unwrap() = log.display().to_string();
        let run = || {
            std::process::Command::new(&args[0])
                .args(&args[1..])
                .status()
                .unwrap()
                .success()
        };

        std::fs::write(&log, b"small\n").unwrap();
        assert!(run());
        assert_eq!(std::fs::read(&log).unwrap(), b"small\n");

        let content = vec![b'x'; LOG_KEEP_BYTES as usize * 2];
        std::fs::write(&log, &content).unwrap();
        assert!(run());
        let trimmed = std::fs::read(&log).unwrap();
        assert_eq!(trimmed.len(), LOG_KEEP_BYTES as usize);
        assert_eq!(trimmed, content[content.len() - LOG_KEEP_BYTES as usize..]);
        assert!(!dir.join("autachi-vpn.log.tmp").exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
