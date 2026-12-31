//! The window for managing Autachi VPN, a separate process of the tray icon.

mod create;
mod device;
mod home;
mod join;
mod material;
mod network;
mod networks;
mod password;
mod policy;
mod settings;
mod theme;

use crate::autostart;
use crate::instance::OpenWindow;
use crate::service::{self, ServiceState};
use crate::texts;
use anyhow::Result;
use autachi_vpn::control::{ControlRequest, request_data};
use autachi_vpn::networks::ZoneInfo;
use eframe::egui::{self, Ui, ViewportCommand};
use settings::Part;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

/// Starts the program as a window that belongs to a tray icon.
pub const ARGUMENT: &str = "--window";

/// The window process as seen from the tray. It gets one [`OpenWindow`] per
/// line on stdin and closes when stdin does.
#[derive(Default)]
pub struct WindowProcess(Option<ChildStdin>);

impl WindowProcess {
    /// Opens the window or brings it to the front.
    pub fn open(&mut self, message: &OpenWindow) -> std::io::Result<()> {
        // Writing fails once the window was closed.
        if let Some(stdin) = &mut self.0
            && stdin.write_all(message.to_line().as_bytes()).is_ok()
        {
            return Ok(());
        }
        let mut child = Command::new(std::env::current_exe()?)
            .arg(ARGUMENT)
            .args(&message.file)
            .stdin(Stdio::piped())
            .spawn()?;
        self.0 = child.stdin.take();
        std::thread::spawn(move || child.wait());
        Ok(())
    }
}

/// Shows the window until it's closed. `file` is a network profile to join with.
pub fn run(config_dir: PathBuf, file: Option<PathBuf>, has_tray: bool) -> Result<()> {
    #[cfg(target_os = "macos")]
    crate::macos::set_menu_name();
    // An empty icon keeps the one of the app bundle, which has the shape that
    // macOS apps use.
    #[cfg(target_os = "macos")]
    let icon = egui::IconData::default();
    #[cfg(not(target_os = "macos"))]
    let icon = {
        let icon = crate::icon::Icon::colored(256, true);
        egui::IconData {
            rgba: icon.rgba,
            width: icon.size,
            height: icon.size,
        }
    };
    let viewport = egui::ViewportBuilder::default()
        .with_title("Autachi VPN")
        .with_app_id("com.autachi.vpn")
        .with_icon(icon)
        .with_inner_size([900.0, 680.0])
        .with_min_inner_size([800.0, 420.0]);
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    // Info.plist hides the app from the Dock and Cmd+Tab because of the tray
    // process. The window needs both to be found again behind other windows.
    #[cfg(target_os = "macos")]
    let options = eframe::NativeOptions {
        event_loop_builder: Some(Box::new(|builder| {
            use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
            builder.with_activation_policy(ActivationPolicy::Regular);
        })),
        ..options
    };
    eframe::run_native(
        "Autachi VPN",
        options,
        Box::new(move |cc| {
            let mut app = App::new(config_dir, &cc.egui_ctx)?;
            if let Some(file) = file {
                app.open_file(&file);
            }
            if has_tray {
                app.follow_tray();
            }
            #[cfg(target_os = "macos")]
            app.follow_finder();
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("can't open the window: {e}"))
}

/// A change of the app that a background task asks for.
type Update = Box<dyn FnOnce(&mut App) + Send>;

struct App {
    config_dir: PathBuf,
    ctx: egui::Context,
    runtime: Runtime,
    sender: mpsc::Sender<Update>,
    updates: mpsc::Receiver<Update>,
    service: ServiceState,
    networks: Vec<ZoneInfo>,
    /// The settings of the daemon, if it runs and the user may change them.
    documents: Option<settings::Documents>,
    /// Whether the tray icon starts at login.
    autostart: bool,
    screen: Screen,
    /// The screen to show from the next frame on.
    next_screen: Option<Screen>,
    /// Whether a file dialog is open. The window ignores input until it closes.
    choosing_file: bool,
    /// What the running task does. Only one runs at a time.
    task: Option<&'static str>,
    notice: Option<Notice>,
    /// Whether the dialog for joining a network is open.
    is_joining: bool,
    question: Option<Question>,
    password: Option<password::PasswordDialog>,
    #[cfg(target_os = "macos")]
    finder: Option<objc2::rc::Retained<crate::macos::Delegate>>,
}

enum Screen {
    Home,
    Networks,
    Create(Box<create::CreateForm>),
    Network(Box<network::NetworkPage>),
    Settings(Box<settings::SettingsPage>),
}

struct Notice {
    text: String,
    kind: NoticeKind,
}

enum NoticeKind {
    /// Stays until the user dismisses it.
    Error,
    /// Disappears by itself.
    Message { until: Instant },
}

/// Long enough to notice and read a message.
fn reading_time(text: &str) -> Duration {
    Duration::from_secs(4) + Duration::from_millis(60) * text.chars().count() as u32
}

/// Asks before something that can't be undone or needs trust.
struct Question {
    title: String,
    text: String,
    button: &'static str,
    action: Update,
}

impl App {
    fn new(config_dir: PathBuf, ctx: &egui::Context) -> Result<Self> {
        material::apply(ctx);
        let (sender, updates) = mpsc::channel();
        let app = Self {
            config_dir,
            ctx: ctx.clone(),
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()?,
            sender,
            updates,
            service: ServiceState::Unknown,
            networks: Vec::new(),
            documents: None,
            autostart: autostart::is_enabled(),
            screen: Screen::Home,
            next_screen: None,
            choosing_file: false,
            task: None,
            notice: None,
            is_joining: false,
            question: None,
            password: None,
            #[cfg(target_os = "macos")]
            finder: None,
        };
        let update = app.updater();
        let dir = app.config_dir.clone();
        app.runtime.spawn(async move {
            service::watch(&dir, |state| {
                update(Box::new(|app| {
                    app.service = state;
                    app.reload();
                }));
            })
            .await;
        });
        Ok(app)
    }

    /// Sends updates from other threads.
    fn updater(&self) -> impl Fn(Update) + Send + 'static {
        let sender = self.sender.clone();
        let ctx = self.ctx.clone();
        move |update| {
            // Fails only when the window is closing.
            let _ = sender.send(update);
            ctx.request_repaint();
        }
    }

    fn follow_tray(&self) {
        let update = self.updater();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines().map_while(Result::ok) {
                if let Ok(message) = serde_json::from_str(&line) {
                    update(Box::new(|app| app.show_window(message)));
                }
            }
            update(Box::new(|app| {
                app.ctx.send_viewport_cmd(ViewportCommand::Close);
            }));
        });
    }

    #[cfg(target_os = "macos")]
    fn follow_finder(&mut self) {
        let update = self.updater();
        self.finder = Some(crate::macos::handle_open(move |message| {
            update(Box::new(|app| app.show_window(message)));
        }));
    }

    fn show_window(&mut self, message: OpenWindow) {
        self.ctx
            .send_viewport_cmd(ViewportCommand::Minimized(false));
        self.ctx.send_viewport_cmd(ViewportCommand::Focus);
        if let Some(file) = message.file {
            self.open_file(&file);
        }
    }

    /// Runs `task` in the background, then `done` with its result. Errors are
    /// shown to the user. `label` says what is going on.
    fn run<T: Send + 'static>(
        &mut self,
        label: &'static str,
        task: impl Future<Output = Result<T>> + Send + 'static,
        done: impl FnOnce(&mut Self, T) + Send + 'static,
    ) {
        self.task = Some(label);
        self.notice = None;
        let update = self.updater();
        self.runtime.spawn(async move {
            let result = task.await;
            update(Box::new(|app| {
                app.task = None;
                match result {
                    Ok(value) => done(app, value),
                    Err(e) => app.show_error(format!("{e:#}")),
                }
            }));
        });
    }

    /// Waits for the user to choose a file in `dialog`, then runs `done` unless
    /// it's cancelled.
    ///
    /// Never use the blocking `rfd::FileDialog`: winit panics if macOS delivers
    /// events while one of its event handlers is blocked, e.g. when the user
    /// resizes the dialog.
    fn choose_file(
        &mut self,
        dialog: impl Future<Output = Option<rfd::FileHandle>> + Send + 'static,
        done: impl FnOnce(&mut Self, PathBuf) + Send + 'static,
    ) {
        self.choosing_file = true;
        let update = self.updater();
        self.runtime.spawn(async move {
            let file = dialog.await;
            update(Box::new(move |app| {
                app.choosing_file = false;
                if let Some(file) = file {
                    done(app, file.path().to_owned());
                }
            }));
        });
    }

    /// Not a [`Self::run`] task: happens without the user asking for it.
    fn reload(&mut self) {
        if !self.service.is_running() {
            self.networks.clear();
            self.documents = None;
            return;
        }
        let dir = self.config_dir.clone();
        let update = self.updater();
        self.runtime.spawn(async move {
            // An error means that the daemon just stopped, which the service
            // state shows, or that the user may not see the settings.
            let networks = request_data::<Vec<ZoneInfo>>(&dir, ControlRequest::List).await;
            let documents = settings::Documents::load(&dir).await;
            update(Box::new(|app| {
                if let Ok(networks) = networks {
                    app.networks = networks;
                }
                app.documents = documents.ok();
            }));
        });
    }

    /// Runs `go`, which leaves the page. Asks first if changes would get lost.
    fn leave(&mut self, has_changes: bool, go: impl FnOnce(&mut Self) + Send + 'static) {
        if !has_changes {
            return go(self);
        }
        self.question = Some(Question {
            title: texts::discard_title().into(),
            text: texts::discard_text().into(),
            button: texts::discard(),
            action: Box::new(go),
        });
    }

    fn show_error(&mut self, text: impl Into<String>) {
        // Error messages start in lowercase, which looks wrong on their own.
        let text = text.into();
        let mut chars = text.chars();
        let first = chars.next().map(|first| first.to_uppercase());
        self.notice = Some(Notice {
            text: first.into_iter().flatten().chain(chars).collect(),
            kind: NoticeKind::Error,
        });
    }

    fn show_message(&mut self, text: impl Into<String>) {
        let text = text.into();
        let until = Instant::now() + reading_time(&text);
        self.notice = Some(Notice {
            text,
            kind: NoticeKind::Message { until },
        });
    }

    fn open(&mut self, screen: Screen) {
        self.next_screen = Some(screen);
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.add_space(12.0);
        ui.horizontal(|ui| {
            ui.add_space(12.0);
            ui.heading("Autachi VPN");
        });
        ui.add_space(12.0);
        let mut go: Option<fn(&mut Self)> = None;
        let part = match &self.screen {
            Screen::Settings(page) => Some(page.part),
            _ => None,
        };
        let is_general = part == Some(Part::General);
        let is_settings = is_general || part == Some(Part::Yaml);
        // The overview links to the other parts of the settings.
        let is_home = matches!(self.screen, Screen::Home) || part.is_some() && !is_settings;
        if theme::nav_item(ui, texts::overview(), is_home) {
            go = Some(|app| app.open(Screen::Home));
        }
        if theme::nav_item(ui, texts::networks(), !is_home && !is_settings) {
            go = Some(|app| app.open(Screen::Networks));
        }
        if theme::nav_item(ui, texts::settings(), is_settings) && !is_general {
            go = Some(|app| settings::open(app, Part::General));
        }
        if let Some(go) = go {
            self.leave(self.has_changes(), go);
        }
    }

    /// Whether the current page has changes that aren't saved.
    fn has_changes(&self) -> bool {
        match &self.screen {
            Screen::Network(page) => page.has_changes(),
            Screen::Settings(page) => page.has_changes(),
            Screen::Home | Screen::Networks | Screen::Create(_) => false,
        }
    }

    /// Warns about the `networks` where this device is a server without open
    /// ports.
    fn ports_warning(&mut self, ui: &mut Ui, networks: &[String]) {
        let text = format!("{}: {}", texts::server_without_ports(), networks.join(", "));
        let is_firewall =
            matches!(&self.screen, Screen::Settings(page) if page.part == Part::Firewall);
        // The settings are missing if the user may not change them.
        let can_edit = self.documents.is_some() && self.task.is_none() && !is_firewall;
        let button = can_edit.then(texts::edit_firewall);
        if theme::warning_bar(ui, &text, button) {
            self.leave(self.has_changes(), |app| {
                settings::open(app, Part::Firewall);
            });
        }
    }

    fn notices(&mut self, ui: &mut Ui) {
        if let Some(label) = self.task {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(label);
            });
        }
        let mut dismissed = false;
        if let Some(notice) = &self.notice {
            dismissed = theme::snackbar(ui, &notice.text, matches!(notice.kind, NoticeKind::Error));
        }
        if dismissed {
            self.notice = None;
        }
    }

    fn question(&mut self, ctx: &egui::Context) {
        let Some(question) = self.question.take() else {
            return;
        };
        let mut confirmed = false;
        let mut cancelled = false;
        let modal = theme::dialog(ctx, &question.title, |ui| {
            ui.label(&question.text);
            theme::dialog_buttons(ui, |ui| {
                confirmed = theme::primary_button(ui, question.button);
                cancelled = theme::text_button(ui, texts::cancel());
            });
        });
        if confirmed {
            (question.action)(self);
        } else if !cancelled && !modal.should_close() {
            self.question = Some(question);
        }
    }

    fn dropped_files(&mut self, ctx: &egui::Context) {
        let files = ctx.input(|input| input.raw.dropped_files.clone());
        if let Some(file) = files.first() {
            self.open_file(file.path());
        }
    }

    fn show_screen(&mut self, ui: &mut Ui) {
        let mut screen = std::mem::replace(&mut self.screen, Screen::Home);
        match &mut screen {
            Screen::Home => home::show(ui, self),
            Screen::Networks => networks::show(ui, self),
            Screen::Create(form) => form.show(ui, self),
            Screen::Network(page) => page.show(ui, self),
            Screen::Settings(page) => page.show(ui, self),
        }
        self.screen = screen;
    }

    fn apply_updates(&mut self) {
        while let Ok(update) = self.updates.try_recv() {
            update(self);
        }
    }

    /// Hides a message once its time is over.
    fn expire_notice(&mut self) {
        let Some(Notice {
            kind: NoticeKind::Message { until },
            ..
        }) = &self.notice
        else {
            return;
        };
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            self.notice = None;
        } else {
            self.ctx.request_repaint_after(remaining);
        }
    }

    fn show(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        self.dropped_files(&ctx);
        self.expire_notice();
        if let Some(screen) = self.next_screen.take() {
            self.screen = screen;
        }
        if self.choosing_file {
            ui.disable();
        }

        let closed_servers = self.service.servers_without_ports().to_vec();
        if !closed_servers.is_empty() {
            egui::Panel::top("warning")
                .frame(egui::Frame::NONE)
                .show_separator_line(false)
                .show(ui, |ui| self.ports_warning(ui, &closed_servers));
        }
        egui::Panel::left("navigation")
            .resizable(false)
            .show_separator_line(false)
            .exact_size(180.0)
            .show(ui, |ui| self.sidebar(ui));
        if self.task.is_some() || self.notice.is_some() {
            let panel = egui::Panel::bottom("notices").show_separator_line(false);
            panel.show(ui, |ui| {
                ui.add_space(6.0);
                self.notices(ui);
                ui.add_space(6.0);
            });
        }
        theme::page(ui, |ui| {
            // One task at a time, so nothing is started twice.
            ui.add_enabled_ui(self.task.is_none(), |ui| self.show_screen(ui));
        });
        self.join_dialog(&ctx);
        self.question(&ctx);
        self.password_dialog(&ctx);
        if self.next_screen.is_some() {
            ctx.request_repaint();
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, _: &egui::Context, _: &mut eframe::Frame) {
        self.apply_updates();
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.show(ui);
    }
}
