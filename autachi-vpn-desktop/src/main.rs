//! The Autachi VPN desktop app: a tray icon that stays in the background and a
//! window for managing the running daemon through its control channel.
//!
//! The tray and the window are separate processes of the same program, so the
//! memory of the UI is only used while the window is open. See
//! doc/desktop.md.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod icon;
mod instance;
#[cfg(target_os = "macos")]
mod macos;
mod service;
mod texts;
mod tray;
mod window;

use anyhow::Result;
use instance::OpenWindow;
use std::path::PathBuf;

fn main() -> Result<()> {
    let config_dir = autachi_vpn::config::config_dir(None);
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    match first.as_ref().and_then(|arg| arg.to_str()) {
        Some(window::ARGUMENT) => window::run(config_dir, args.next().map(PathBuf::from), true),
        Some(autostart::ARGUMENT) => tray::run(config_dir, None),
        _ => {
            let file = first.map(PathBuf::from).map(std::path::absolute);
            let file = file.transpose()?;
            tray::run(config_dir, Some(OpenWindow { file }))
        }
    }
}
