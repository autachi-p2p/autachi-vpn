//! The tray icon: shows whether the VPN runs, pauses it and opens the window.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", windows))]
mod native;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(any(target_os = "macos", windows))]
use native as platform;

use crate::autostart;
use crate::instance::{self, OpenWindow};
use crate::service::{self, ServiceState};
use crate::texts;
use crate::window::WindowProcess;
use anyhow::Result;
use autachi_vpn::control::{ControlRequest, request_ok};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::{Handle, Runtime};

/// Runs the tray icon until the user quits, or passes `open` on to the
/// instance that already runs.
pub fn run(config_dir: PathBuf, open: Option<OpenWindow>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let Some(listener) = runtime.block_on(instance::send_or_listen(open.as_ref()))? else {
        return Ok(());
    };
    if let Err(e) = autostart::enable_once() {
        eprintln!("can't show the icon at login: {e:#}");
    }
    platform::run(config_dir, runtime, listener, open)
}

#[derive(Debug)]
enum Event {
    Open(OpenWindow),
    TogglePause,
    PauseFailed(String),
    Service(ServiceState),
    Quit,
}

type Send = Arc<dyn Fn(Event) + std::marker::Send + Sync>;

/// The part that is the same on every platform.
struct Tray {
    config_dir: PathBuf,
    runtime: Handle,
    send: Send,
    window: WindowProcess,
    service: ServiceState,
    /// Why pausing or resuming failed.
    error: Option<String>,
}

/// What the menu shows.
#[derive(Clone, Debug, PartialEq)]
struct Menu {
    status: String,
    /// The label of the pause item; `None` disables it.
    toggle: Option<&'static str>,
    active: bool,
}

impl Tray {
    fn start(
        config_dir: PathBuf,
        runtime: &Runtime,
        listener: instance::Listener,
        send: Send,
    ) -> Self {
        let on_service = send.clone();
        let dir = config_dir.clone();
        runtime.spawn(async move {
            service::watch(&dir, |state| on_service(Event::Service(state))).await;
        });
        let on_open = send.clone();
        runtime.spawn(listener.run(move |message| on_open(Event::Open(message))));
        Self {
            config_dir,
            runtime: runtime.handle().clone(),
            send,
            window: WindowProcess::default(),
            service: ServiceState::Unknown,
            error: None,
        }
    }

    /// Returns false when the app should quit.
    fn handle(&mut self, event: Event) -> bool {
        match event {
            Event::Open(message) => {
                if let Err(e) = self.window.open(&message) {
                    self.error = Some(texts::window_failed(e));
                }
            }
            Event::TogglePause => self.toggle_pause(),
            Event::PauseFailed(reason) => self.error = Some(reason),
            Event::Service(state) => {
                self.service = state;
                self.error = None;
            }
            Event::Quit => return false,
        }
        true
    }

    fn toggle_pause(&self) {
        let paused = self.service.is_running();
        let config_dir = self.config_dir.clone();
        let send = self.send.clone();
        self.runtime.spawn(async move {
            // On success, the new state arrives as `Event::Service`.
            if let Err(e) = request_ok(&config_dir, ControlRequest::SetPaused { paused }).await {
                send(Event::PauseFailed(e.to_string()));
            }
        });
    }

    fn menu(&self) -> Menu {
        let toggle = if self.service.is_running() {
            Some(texts::pause())
        } else if self.service.is_paused() {
            Some(texts::resume())
        } else {
            None
        };
        // Errors can have several lines with hints; the menu has one.
        let error = self.error.as_ref().and_then(|error| error.lines().next());
        Menu {
            status: error.map_or_else(|| self.service.summary(), str::to_string),
            toggle,
            active: self.service.is_running(),
        }
    }
}
