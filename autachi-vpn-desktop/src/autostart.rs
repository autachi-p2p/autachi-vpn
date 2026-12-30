//! Starting the tray icon when the user logs in.

use anyhow::{Context, Result};
use auto_launch::{AutoLaunch, AutoLaunchBuilder};

/// Starts only the tray icon, without a window.
pub const ARGUMENT: &str = "--background";

pub fn is_enabled() -> bool {
    entry()
        .and_then(|entry| Ok(entry.is_enabled()?))
        .unwrap_or(false)
}

pub fn set_enabled(enabled: bool) -> Result<()> {
    let entry = entry()?;
    if enabled {
        entry.enable()?;
    } else {
        entry.disable()?;
    }
    Ok(())
}

fn entry() -> Result<AutoLaunch> {
    let program = std::env::current_exe()?;
    Ok(AutoLaunchBuilder::new()
        .set_app_name("Autachi VPN")
        .set_app_path(&program.to_string_lossy())
        .set_args(&[ARGUMENT])
        .build()?)
}

/// Turns it on when the user opens the app for the first time. Later, the
/// setting is up to the user.
pub fn enable_once() -> Result<()> {
    // The build folder of a developer must not end up in the login items.
    if cfg!(debug_assertions) {
        return Ok(());
    }
    let dir = dirs::config_dir().context("the user has no config directory")?;
    let marker = dir.join("autachi-vpn-desktop").join("autostart-configured");
    if marker.exists() {
        return Ok(());
    }
    set_enabled(true)?;
    std::fs::create_dir_all(marker.parent().context("the marker is in a directory")?)?;
    std::fs::write(marker, "")?;
    Ok(())
}
