//! Starting the tray icon when the user logs in.

use anyhow::Result;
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
