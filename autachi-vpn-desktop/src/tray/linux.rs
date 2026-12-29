//! Tray icon on Linux, through the StatusNotifierItem D-Bus protocol.

use super::{Event, Menu, Send, Tray};
use crate::icon::Icon;
use crate::instance::{Listener, OpenWindow};
use crate::texts;
use anyhow::Result;
use ksni::TrayMethods;
use ksni::menu::StandardItem;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::runtime::Runtime;
use tokio::sync::mpsc;

pub fn run(
    config_dir: PathBuf,
    runtime: Runtime,
    listener: Listener,
    open: Option<OpenWindow>,
) -> Result<()> {
    let (sender, mut events) = mpsc::unbounded_channel();
    let send: Send = Arc::new(move |event| {
        // Fails only when the app is quitting.
        let _ = sender.send(event);
    });
    let tray = Item {
        menu: Menu {
            status: String::new(),
            toggle: None,
            active: false,
        },
        send: send.clone(),
    };
    let handle = match runtime.block_on(tray.spawn()) {
        Ok(handle) => handle,
        // E.g. GNOME without the AppIndicator extension. The app then only
        // consists of its window.
        Err(e) => {
            eprintln!("this desktop has no tray icons: {e}");
            drop(listener);
            let file = open.unwrap_or_default().file;
            return crate::window::run(config_dir, file, false);
        }
    };

    if let Some(message) = open {
        send(Event::Open(message));
    }
    let mut tray = Tray::start(config_dir, &runtime, listener, send);
    runtime.block_on(async {
        while let Some(event) = events.recv().await {
            if !tray.handle(event) {
                break;
            }
            let menu = tray.menu();
            handle.update(|item| item.menu = menu).await;
        }
    });
    Ok(())
}

struct Item {
    menu: Menu,
    send: Send,
}

impl ksni::Tray for Item {
    fn id(&self) -> String {
        "com.autachi.vpn".into()
    }

    fn title(&self) -> String {
        "Autachi VPN".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let Icon { size, mut rgba } = Icon::colored(32, self.menu.active);
        // The protocol wants ARGB.
        for pixel in rgba.as_chunks_mut::<4>().0 {
            pixel.rotate_right(1);
        }
        vec![ksni::Icon {
            width: size as i32,
            height: size as i32,
            data: rgba,
        }]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: format!("Autachi VPN: {}", self.menu.status),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32, _token: Option<String>) {
        (self.send)(Event::Open(OpenWindow::default()));
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        let item = |label: &str, enabled: bool, event: fn() -> Event| {
            StandardItem {
                label: label.into(),
                enabled,
                activate: Box::new(move |item: &mut Self, _token| (item.send)(event())),
                ..Default::default()
            }
            .into()
        };
        let toggle = self.menu.toggle;
        vec![
            item(&self.menu.status, false, || Event::Quit),
            item(toggle.unwrap_or(texts::pause()), toggle.is_some(), || {
                Event::TogglePause
            }),
            ksni::MenuItem::Separator,
            item(texts::open_app(), true, || {
                Event::Open(OpenWindow::default())
            }),
            item(texts::quit(), true, || Event::Quit),
        ]
    }
}
