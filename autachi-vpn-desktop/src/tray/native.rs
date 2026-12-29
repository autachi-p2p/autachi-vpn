//! Tray icon on macOS and Windows.

use super::{Event, Menu, Send, Tray};
use crate::icon::Icon;
use crate::instance::{Listener, OpenWindow};
use crate::texts;
use anyhow::Result;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tray_icon::menu::{Menu as NativeMenu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::window::WindowId;

pub fn run(
    config_dir: PathBuf,
    runtime: Runtime,
    listener: Listener,
    open: Option<OpenWindow>,
) -> Result<()> {
    let mut builder = EventLoop::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        // No Dock icon.
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let events = builder.build()?;
    let proxy = events.create_proxy();
    let send: Send = Arc::new(move |event| {
        // Fails only when the app is quitting.
        let _ = proxy.send_event(event);
    });

    let on_menu = send.clone();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        match event.id.as_ref() {
            "toggle" => on_menu(Event::TogglePause),
            "open" => on_menu(Event::Open(OpenWindow::default())),
            "quit" => on_menu(Event::Quit),
            _ => {}
        }
    })));
    #[cfg(windows)]
    {
        use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent};
        let on_click = send.clone();
        TrayIconEvent::set_event_handler(Some(move |event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                on_click(Event::Open(OpenWindow::default()));
            }
        }));
    }
    #[cfg(target_os = "macos")]
    let _delegate = {
        let on_open = send.clone();
        crate::macos::handle_open(move |message| on_open(Event::Open(message)))
    };

    if let Some(message) = open {
        send(Event::Open(message));
    }
    let tray = Tray::start(config_dir, &runtime, listener, send);
    events.run_app(&mut App { tray, icon: None })?;
    Ok(())
}

struct App {
    tray: Tray,
    icon: Option<NativeIcon>,
}

struct NativeIcon {
    icon: TrayIcon,
    status: MenuItem,
    toggle: MenuItem,
    shown: Menu,
}

impl ApplicationHandler<Event> for App {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.icon.is_some() {
            return;
        }
        match NativeIcon::new(self.tray.menu()) {
            Ok(icon) => self.icon = Some(icon),
            Err(e) => {
                eprintln!("can't show the tray icon: {e:#}");
                event_loop.exit();
            }
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: Event) {
        if !self.tray.handle(event) {
            event_loop.exit();
        } else if let Some(icon) = &mut self.icon {
            icon.show(self.tray.menu());
        }
    }

    fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
}

impl NativeIcon {
    fn new(shown: Menu) -> Result<Self> {
        let status = MenuItem::with_id("status", &shown.status, false, None);
        let toggle = MenuItem::with_id("toggle", texts::pause(), false, None);
        let menu = NativeMenu::new();
        menu.append_items(&[
            &status,
            &toggle,
            &PredefinedMenuItem::separator(),
            &MenuItem::with_id("open", texts::open_app(), true, None),
            &MenuItem::with_id("quit", texts::quit(), true, None),
        ])?;
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            // On Windows, a left click opens the window.
            .with_menu_on_left_click(cfg!(target_os = "macos"))
            .with_tooltip("Autachi VPN")
            .build()?;
        set_image(&icon, shown.active)?;
        Ok(Self {
            icon,
            status,
            toggle,
            shown,
        })
    }

    fn show(&mut self, menu: Menu) {
        if menu == self.shown {
            return;
        }
        self.status.set_text(&menu.status);
        self.toggle.set_enabled(menu.toggle.is_some());
        if let Some(label) = menu.toggle {
            self.toggle.set_text(label);
        }
        let _ = self
            .icon
            .set_tooltip(Some(format!("Autachi VPN: {}", menu.status)));
        if menu.active != self.shown.active {
            let _ = set_image(&self.icon, menu.active);
        }
        self.shown = menu;
    }
}

fn set_image(tray: &TrayIcon, active: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    let icon = Icon::template(36, active);
    #[cfg(windows)]
    let icon = Icon::colored(32, active);
    let image = tray_icon::Icon::from_rgba(icon.rgba, icon.size, icon.size)?;
    #[cfg(target_os = "macos")]
    tray.set_icon_templated(Some(image))?;
    #[cfg(windows)]
    tray.set_icon(Some(image))?;
    Ok(())
}
