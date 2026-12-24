//! System service installation and removal.
//!
//! `peerlan install` registers PeerLAN as a system service that starts at boot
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
//! | macOS    | launchd         | `/Library/LaunchDaemons/com.ensody.peerlan.plist` |
//! | Linux    | systemd         | `/etc/systemd/system/peerlan.service`       |
//! | Windows  | Windows Service  | registered via `sc.exe`                  |

use crate::config;
use anyhow::{Context, Result};
#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows", test))]
use std::path::Path;
use std::path::PathBuf;
use tracing::info;

// ── Service metadata ───────────────────────────────────────────

/// Service name, following platform conventions:
/// - macOS (launchd): reverse-domain label  → `com.ensody.peerlan`
/// - Linux (systemd): simple unit name      → `peerlan`  (→ `peerlan.service`)
/// - Windows (sc.exe): simple service name  → `peerlan`
#[cfg(target_os = "macos")]
const SERVICE_NAME: &str = "com.ensody.peerlan";
// Unused on platforms without service installation (Android/iOS).
#[cfg(not(target_os = "macos"))]
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
const SERVICE_NAME: &str = "peerlan";

/// Human-readable description for service managers.
#[cfg_attr(not(any(target_os = "linux", target_os = "windows")), allow(dead_code))]
const SERVICE_DESC: &str = "PeerLAN — P2P network interface based on iroh.  Provides a DNS resolver for trusted root domains and a TUN interface.";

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

/// Install PeerLAN as a system service.
///
/// 1. Resolves the current binary via `current_exe()`.
/// 2. On Linux, copies it to a system directory unless it's already in one.
/// 3. Creates the system config directory.
/// 4. Writes the platform service unit file.
/// 5. Enables and starts the service.
pub fn install(connection_stats: bool) -> Result<InstallResult> {
    let binary = std::env::current_exe().context("Failed to resolve current binary path")?;
    let binary = canonicalize(&binary);
    #[cfg(target_os = "linux")]
    let binary = install_binary(binary)?;

    let config_dir = config::system_config_dir();

    // Create config and state directories.
    std::fs::create_dir_all(&config_dir).context("Failed to create system config directory")?;
    std::fs::create_dir_all(config::state_dir(&config_dir))
        .context("Failed to create system state directory")?;
    #[cfg(target_os = "windows")]
    crate::fsutil::secure_dir(&config_dir)?;

    // Write platform service file.
    let unit_path = write_service_file(&binary, &config_dir, connection_stats)?;
    // Marker that also works where the platform has no user-visible unit path
    // (notably Windows).
    std::fs::write(service_marker_path(), b"installed")
        .context("Failed to write service marker")?;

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

/// Remove the PeerLAN system service.
///
/// Stops the running service, removes the unit file, and optionally
/// purges the system config directory.
pub fn uninstall(purge: bool) -> Result<()> {
    stop_service()?;
    remove_service_file()?;
    let _ = std::fs::remove_file(service_marker_path());

    if purge {
        let dir = config::system_config_dir();
        if dir.exists() {
            std::fs::remove_dir_all(&dir).context("Failed to remove system config directory")?;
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
        service_marker_path().exists()
    }
    #[cfg(not(target_os = "windows"))]
    {
        service_file_path().exists() || service_marker_path().exists()
    }
}

fn service_marker_path() -> PathBuf {
    config::state_dir(&config::system_config_dir()).join("service.installed")
}

// ── Platform-specific helpers ──────────────────────────────────

fn service_file_path() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/LaunchDaemons").join(format!("{}.plist", SERVICE_NAME))
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/systemd/system").join(format!("{}.service", SERVICE_NAME))
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from("C:\\Windows\\System32") // sc.exe manages this; path not directly used
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from("/etc/peerlan/service")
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
        write_windows_service(binary, config_dir, connection_stats)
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
        systemctl(&["start", SERVICE_NAME])?;
    }
    #[cfg(target_os = "windows")]
    {
        // Windows service is already started by sc.exe create.
    }
    Ok(())
}

fn stop_service() -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        let path = service_file_path();
        if path.exists() {
            launchctl("unload", &path)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        systemctl(&["stop", SERVICE_NAME])?;
        systemctl(&["disable", SERVICE_NAME])?;
    }
    #[cfg(target_os = "windows")]
    {
        sc(&["stop", SERVICE_NAME])?;
        sc(&["delete", SERVICE_NAME])?;
    }
    Ok(())
}

fn remove_service_file() -> Result<()> {
    let path = service_file_path();
    if path.exists() {
        std::fs::remove_file(&path)
            .with_context(|| format!("Failed to remove service file: {}", path.display()))?;
    }
    Ok(())
}

// ── macOS — launchd ────────────────────────────────────────────

/// Where launchd redirects the service's stdout/stderr.
#[cfg(target_os = "macos")]
const LOG_PATH: &str = "/var/log/peerlan.log";

/// Log bytes kept when the job starts.  launchd opens the file in append mode
/// and never rotates it, so the wrapper trims it before PeerLAN starts.
#[cfg(target_os = "macos")]
const LOG_KEEP_BYTES: u64 = 1024 * 1024;

/// `ProgramArguments` for the launchd job: trim the log, then hand over to
/// PeerLAN with `exec` so launchd manages PeerLAN directly.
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
        "peerlan".to_string(),
        binary.display().to_string(),
        LOG_PATH.to_string(),
    ]
}

#[cfg(target_os = "macos")]
fn launchd_plist(binary: &Path, config_dir: &Path, connection_stats: bool) -> String {
    let args = launchd_program_arguments(binary)
        .iter()
        .map(|arg| format!("        <string>{}</string>\n", escape_xml(arg)))
        .collect::<String>();
    let env = if connection_stats {
        r#"    <key>EnvironmentVariables</key>
    <dict>
        <key>PEERLAN_CONNECTION_STATS</key>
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
const INSTALLED_BINARY: &str = "/usr/local/bin/peerlan";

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
        "Environment=PEERLAN_CONNECTION_STATS=1\n"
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
RuntimeDirectory=peerlan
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

// ── Windows — sc.exe ───────────────────────────────────────────

#[cfg(target_os = "windows")]
fn write_windows_service(
    binary: &Path,
    _config_dir: &Path,
    connection_stats: bool,
) -> Result<PathBuf> {
    if connection_stats {
        anyhow::bail!(
            "--connection-stats is not supported for Windows services; set \
             PEERLAN_CONNECTION_STATS=1 in the service environment manually"
        );
    }
    let bin = format!("\"{}\" serve", binary.display());

    sc(&["create", SERVICE_NAME, "binPath=", &bin, "start=", "auto"])?;
    sc(&["description", SERVICE_NAME, SERVICE_DESC])?;
    sc(&[
        "failure",
        SERVICE_NAME,
        "reset=",
        "86400",
        "actions=",
        "restart/60000/restart/120000/restart/300000",
    ])?;
    sc(&["start", SERVICE_NAME])?;

    // Windows services don't have a single file path we control.
    Ok(PathBuf::from("Windows Service"))
}

#[cfg(target_os = "windows")]
fn sc(args: &[&str]) -> Result<()> {
    crate::command::run("sc.exe", args)
}

fn canonicalize(path: &PathBuf) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.clone())
}

// ── Tests ──────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systemd_unit_can_enable_connection_stats() {
        let binary = Path::new("/usr/local/bin/peerlan");
        let config = Path::new("/etc/peerlan");
        let with_stats = systemd_unit(binary, config, true);
        assert!(with_stats.contains("Environment=PEERLAN_CONNECTION_STATS=1"));

        let without_stats = systemd_unit(binary, config, false);
        assert!(!without_stats.contains("PEERLAN_CONNECTION_STATS"));
    }

    #[test]
    fn test_is_system_binary() {
        let cases = [
            ("/usr/bin/peerlan", true),
            ("/usr/local/bin/peerlan", true),
            ("/var/usrlocal/bin/peerlan", true),
            ("/nix/store/abc-peerlan/bin/peerlan", true),
            ("/home/user/bin/peerlan", false),
            ("/var/home/user/bin/peerlan", false),
            ("/var/bin/peerlan", false),
        ];
        for (binary, expected) in cases {
            assert_eq!(is_system_binary(Path::new(binary)), expected, "{binary}");
        }
    }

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
        let dir = std::env::temp_dir().join(format!("peerlan-plist-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("peerlan.plist");
        std::fs::write(
            &path,
            launchd_plist(
                Path::new("/path with space/peerlan"),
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
        let dir = std::env::temp_dir().join(format!("peerlan-service-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = dir.join("peerlan.log");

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
        assert!(!dir.join("peerlan.log.tmp").exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
