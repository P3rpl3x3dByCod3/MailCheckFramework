//! The window. All network work happens on other threads (see session.rs);
//! this file only draws and reacts to their events.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText, TextEdit};

use mailprobe::brute::{self, BruteCfg, BruteEvent};
use mailprobe::mime::{self, MailSpec, Parsed};
use mailprobe::net::{Dir, Logger};
use mailprobe::session::{self, Cmd};
use mailprobe::smtp::{self, EnumEvent, EnumHit, EnumMethod, Verdict};
use mailprobe::{Emit, Event, Proto, Security, Summary, Target, default_port};

const GOOD: Color32 = Color32::from_rgb(110, 215, 130);
const WARN: Color32 = Color32::from_rgb(235, 195, 90);
const BAD: Color32 = Color32::from_rgb(255, 115, 115);
const DIM: Color32 = Color32::from_rgb(140, 140, 140);
const SENT: Color32 = Color32::from_rgb(125, 190, 255);

/// Oldest log lines are dropped beyond this.
const MAX_LOG: usize = 20_000;
/// Longer texts are cut in the message view (the saved file is complete).
const MAX_VIEW: usize = 200_000;

/// Window size in points, before the text size is applied.
const WINDOW: [f32; 2] = [1120.0, 820.0];

fn main() -> eframe::Result {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png"))
        .expect("assets/icon.png is a valid PNG");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("mailprobe")
            .with_app_id("mailprobe")
            .with_icon(icon)
            .with_inner_size(WINDOW)
            .with_min_inner_size([760.0, 520.0]),
        ..Default::default()
    };
    eframe::run_native("mailprobe", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Mailbox,
    Send,
    Enum,
    Brute,
}

struct App {
    rx: Receiver<Event>,
    emit: Emit,
    session: session::Handle,

    // Where to connect.
    proto: Proto,
    host: String,
    port: String,
    security: Security,
    user: String,
    pass: String,
    show_pass: bool,
    timeout: u64,
    helo: String,

    /// Text size: 0 = not chosen yet, 1 = chosen, window not fitted yet, 2 = settled.
    zoom_step: u8,
    zoom_frames: u8,
    zoom: f32,
    /// Monitor size in real pixels, when the system tells.
    monitor_px: Option<egui::Vec2>,

    connected: bool,
    logged_in: bool,
    busy: bool,
    /// (is an error, text)
    status: (bool, String),
    tab: Tab,

    // Wire log and the line typed by hand.
    log: Vec<(Dir, String)>,
    raw: String,
    history: Vec<String>,
    history_pos: usize,
    auto_tag: bool,
    tag: u32,

    // Mailbox.
    folders: Vec<String>,
    folder: String,
    total: u32,
    messages: Vec<Summary>,
    open_num: Option<u32>,
    open: Option<Parsed>,
    open_raw: String,
    show_raw: bool,
    save_dir: String,

    // Send mail.
    mail: MailSpec,
    attach_path: String,

    // User enumeration and relay check.
    enum_method: EnumMethod,
    enum_users: String,
    enum_file: String,
    enum_domain: String,
    enum_from: String,
    enum_rows: Vec<EnumHit>,
    enum_notes: Vec<String>,
    enum_running: bool,
    enum_stop: Arc<AtomicBool>,
    enum_hits_only: bool,
    relay_from: String,
    relay_to: String,

    // Brute force.
    brute_users: String,
    brute_users_file: String,
    brute_pass: String,
    brute_pass_file: String,
    brute_threads: usize,
    brute_first: bool,
    brute_running: bool,
    brute_stop: Arc<AtomicBool>,
    brute_done: usize,
    brute_total: usize,
    brute_started: Instant,
    brute_took: Duration,
    brute_hits: Vec<(String, String)>,
    brute_notes: Vec<String>,
}

/// Where the chosen text size is kept between runs.
fn zoom_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("mailprobe").join("zoom"))
}

fn load_zoom() -> Option<f32> {
    let z: f32 = std::fs::read_to_string(zoom_file()?).ok()?.trim().parse().ok()?;
    (0.5..=4.0).contains(&z).then_some(z)
}

fn save_zoom(zoom: f32) {
    if let Some(path) = zoom_file() {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let _ = std::fs::write(path, format!("{zoom:.2}\n"));
    }
}

/// Non-empty lines of the text box, or of the file when a file is named.
fn load_list(text: &str, file: &str, trim: bool) -> Result<Vec<String>, String> {
    let file = file.trim();
    let content = if file.is_empty() {
        text.to_string()
    } else {
        let bytes = std::fs::read(file).map_err(|e| format!("Cannot read {file}: {e}"))?;
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ok(content
        .lines()
        .map(|l| if trim { l.trim() } else { l.trim_end_matches('\r') })
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect())
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max { s.to_string() } else { s.chars().take(max).chain(['…']).collect() }
}

fn human(n: usize) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

fn cut_for_view(mut s: String) -> String {
    if s.len() > MAX_VIEW {
        let mut end = MAX_VIEW;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n\n[… the rest is not shown here; save the message to get all of it]");
    }
    s
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> App {
        let (tx, rx) = mpsc::channel();
        let ctx = cc.egui_ctx.clone();
        let emit: Emit = Arc::new(move |ev| {
            let _ = tx.send(ev);
            ctx.request_repaint();
        });
        let mut app = App {
            rx,
            session: session::spawn(emit.clone()),
            emit,
            proto: Proto::Imap,
            host: String::new(),
            port: "143".into(),
            security: Security::Plain,
            user: String::new(),
            pass: String::new(),
            show_pass: false,
            timeout: 10,
            helo: "x".into(),
            zoom_step: 0,
            zoom_frames: 0,
            zoom: 1.0,
            monitor_px: None,
            connected: false,
            logged_in: false,
            busy: false,
            status: (false, String::new()),
            tab: Tab::Mailbox,
            log: Vec::new(),
            raw: String::new(),
            history: Vec::new(),
            history_pos: 0,
            auto_tag: true,
            tag: 1,
            folders: Vec::new(),
            folder: "INBOX".into(),
            total: 0,
            messages: Vec::new(),
            open_num: None,
            open: None,
            open_raw: String::new(),
            show_raw: false,
            save_dir: "loot".into(),
            mail: MailSpec::default(),
            attach_path: String::new(),
            enum_method: EnumMethod::Vrfy,
            enum_users: "root\nadmin\nadministrator\npostmaster\nwebmaster\nsupport\ninfo\ntest".into(),
            enum_file: String::new(),
            enum_domain: String::new(),
            enum_from: String::new(),
            enum_rows: Vec::new(),
            enum_notes: Vec::new(),
            enum_running: false,
            enum_stop: Arc::new(AtomicBool::new(false)),
            enum_hits_only: false,
            relay_from: "probe@example.org".into(),
            relay_to: "probe@example.net".into(),
            brute_users: String::new(),
            brute_users_file: String::new(),
            brute_pass: String::new(),
            brute_pass_file: String::new(),
            brute_threads: 4,
            brute_first: false,
            brute_running: false,
            brute_stop: Arc::new(AtomicBool::new(false)),
            brute_done: 0,
            brute_total: 0,
            brute_started: Instant::now(),
            brute_took: Duration::ZERO,
            brute_hits: Vec::new(),
            brute_notes: Vec::new(),
        };
        app.apply_args(std::env::args().skip(1).collect());
        app
    }

    /// `mailprobe [--tls|--starttls] [smtp|pop3|imap] [host] [port] [user] [password]`
    fn apply_args(&mut self, mut args: Vec<String>) {
        let mut chosen = None;
        args.retain(|a| match a.as_str() {
            "--tls" | "--ssl" => {
                chosen = Some(Security::Tls);
                false
            }
            "--starttls" => {
                chosen = Some(Security::StartTls);
                false
            }
            _ => true,
        });
        self.security = chosen.unwrap_or(Security::Plain);
        let mut args = args.into_iter();
        match args.next().map(|a| a.to_ascii_lowercase()).as_deref() {
            Some("smtp") => self.proto = Proto::Smtp,
            Some("pop3") => self.proto = Proto::Pop3,
            Some("imap") => self.proto = Proto::Imap,
            Some(other) => self.set_err(format!("Unknown protocol \"{other}\": use smtp, pop3 or imap.")),
            None => {}
        }
        self.tab = self.tabs()[0].0;
        self.host = args.next().unwrap_or_default();
        self.port = default_port(self.proto, self.security).to_string();
        if let Some(port) = args.next() {
            if chosen.is_none() {
                self.security = match port.as_str() {
                    "465" | "993" | "995" => Security::Tls,
                    "587" => Security::StartTls,
                    _ => Security::Plain,
                };
            }
            self.port = port;
        }
        self.user = args.next().unwrap_or_default();
        self.pass = args.next().unwrap_or_default();
    }

    fn tabs(&self) -> &'static [(Tab, &'static str)] {
        match self.proto {
            Proto::Smtp => &[(Tab::Send, "Send mail"), (Tab::Enum, "Find users"), (Tab::Brute, "Brute force")],
            _ => &[(Tab::Mailbox, "Mailbox"), (Tab::Brute, "Brute force")],
        }
    }

    fn set_ok(&mut self, text: impl Into<String>) {
        self.status = (false, text.into());
    }

    fn set_err(&mut self, text: impl Into<String>) {
        self.status = (true, text.into());
    }

    fn push_log(&mut self, dir: Dir, line: &str) {
        let mark = match dir {
            Dir::Out => "> ",
            Dir::In => "< ",
            Dir::Note => "# ",
            Dir::Error => "! ",
        };
        if self.log.len() >= MAX_LOG {
            self.log.drain(..MAX_LOG / 10);
        }
        self.log.push((dir, format!("{mark}{line}")));
    }

    fn target(&self) -> Result<Target, String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("Fill in the host first.".into());
        }
        let port: u16 = self.port.trim().parse().map_err(|_| format!("\"{}\" is not a port number.", self.port.trim()))?;
        Ok(Target {
            proto: self.proto,
            host: host.to_string(),
            port,
            security: self.security,
            user: self.user.trim().to_string(),
            pass: self.pass.clone(),
            timeout: Duration::from_secs(self.timeout.max(1)),
            helo: self.helo.trim().to_string(),
        })
    }

    fn connect(&mut self) {
        match self.target() {
            Ok(t) => {
                self.folders.clear();
                self.messages.clear();
                self.total = 0;
                self.open = None;
                self.open_num = None;
                self.set_ok(format!("Connecting to {}:{} …", t.host, t.port));
                self.session.send(Cmd::Connect(t));
            }
            Err(e) => self.set_err(e),
        }
    }

    /// Pick a text size that suits the monitor (or the one saved earlier),
    /// fit the window to it, and remember later changes.
    fn settle_zoom(&mut self, ctx: &egui::Context) {
        match self.zoom_step {
            0 => {
                let monitor = ctx.input(|i| i.viewport().monitor_size);
                self.zoom_frames += 1;
                if monitor.is_none() && self.zoom_frames < 5 {
                    return ctx.request_repaint();
                }
                // The monitor size is in points here: zoom is still 1.
                self.monitor_px = monitor.map(|m| m * ctx.pixels_per_point());
                self.zoom = load_zoom().unwrap_or(match monitor.map(|m| m.y) {
                    Some(h) if h >= 2000.0 => 2.0,
                    Some(h) if h >= 1300.0 => 1.5,
                    Some(h) if h >= 1000.0 => 1.25,
                    _ => 1.0,
                });
                ctx.set_zoom_factor(self.zoom);
                self.zoom_step = 1;
                ctx.request_repaint();
            }
            1 => {
                // Zoom is in effect now, so a point is more pixels than before.
                if let Some(px) = self.monitor_px {
                    let room = px / ctx.pixels_per_point();
                    let size = egui::vec2(WINDOW[0].min(room.x * 0.94), WINDOW[1].min(room.y * 0.86));
                    ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
                }
                self.zoom_step = 2;
            }
            _ => {
                let now = ctx.zoom_factor();
                if (now - self.zoom).abs() > 0.001 {
                    self.zoom = now;
                    save_zoom(now);
                }
            }
        }
    }

    // ------------------------------------------------------------ events

    fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Log(dir, line) => self.push_log(dir, &line),
            Event::Busy(b) => self.busy = b,
            Event::Connected { .. } => {
                self.connected = true;
                self.logged_in = false;
                self.set_ok(format!("Connected to {}:{}.", self.host.trim(), self.port.trim()));
            }
            Event::LoggedIn => {
                self.logged_in = true;
                self.set_ok(format!("Logged in as {}.", self.user.trim()));
            }
            Event::Disconnected(why) => {
                self.connected = false;
                self.logged_in = false;
                if !why.is_empty() {
                    self.push_log(Dir::Note, &why);
                    self.set_ok(why);
                }
            }
            Event::Status(s) => {
                self.push_log(Dir::Note, &s);
                self.set_ok(s);
            }
            Event::Failure(s) => {
                self.push_log(Dir::Error, &s);
                self.set_err(s);
            }
            Event::Folders(f) => self.folders = f,
            Event::Mailbox { folder, total, list } => {
                self.set_ok(match total {
                    0 => format!("{folder} is empty."),
                    1 => format!("{folder}: 1 message."),
                    n => format!("{folder}: {n} messages."),
                });
                self.folder = folder;
                self.total = total;
                self.messages = list;
                self.open = None;
                self.open_num = None;
            }
            Event::Message { num, raw } => {
                self.open_raw = cut_for_view(String::from_utf8_lossy(&raw).into_owned());
                let mut parsed = mime::parse(raw);
                parsed.body = cut_for_view(std::mem::take(&mut parsed.body));
                self.open = Some(parsed);
                self.open_num = Some(num);
                self.set_ok(format!("Message {num} loaded."));
            }
            Event::Enum(e) => match e {
                EnumEvent::Result(hit) => self.enum_rows.push(hit),
                EnumEvent::Note(n) => self.enum_notes.push(n),
                EnumEvent::Done(Ok(text)) => {
                    self.enum_running = false;
                    self.set_ok(text);
                }
                EnumEvent::Done(Err(text)) => {
                    self.enum_running = false;
                    self.push_log(Dir::Error, &text);
                    self.set_err(text);
                }
            },
            Event::Brute(e) => match e {
                BruteEvent::Progress { done, total } => {
                    self.brute_done = self.brute_done.max(done);
                    self.brute_total = total;
                }
                BruteEvent::Hit { user, pass } => self.brute_hits.push((user, pass)),
                BruteEvent::Note(n) => {
                    if self.brute_notes.len() < 500 {
                        self.brute_notes.push(n);
                    }
                }
                BruteEvent::Done => {
                    self.brute_running = false;
                    self.brute_took = self.brute_started.elapsed();
                    let how = if self.brute_done >= self.brute_total { "finished" } else { "stopped" };
                    self.set_ok(match self.brute_hits.len() {
                        0 => format!("Brute force {how}: no valid login."),
                        1 => format!("Brute force {how}: 1 valid login."),
                        n => format!("Brute force {how}: {n} valid logins."),
                    });
                }
            },
        }
    }

    // ------------------------------------------------------------ top bar

    fn ui_target(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.add_enabled_ui(!self.connected && !self.busy, |ui| {
                let before = (self.proto, self.security);
                for p in [Proto::Imap, Proto::Pop3, Proto::Smtp] {
                    ui.selectable_value(&mut self.proto, p, p.name());
                }
                ui.separator();
                ui.label("Host");
                ui.add(TextEdit::singleline(&mut self.host).desired_width(170.0).hint_text("10.10.11.x"));
                ui.label("Port");
                ui.add(TextEdit::singleline(&mut self.port).desired_width(46.0));
                ui.label("Encryption");
                egui::ComboBox::from_id_salt("security")
                    .selected_text(self.security.name())
                    .width(92.0)
                    .show_ui(ui, |ui| {
                        for s in [Security::Plain, Security::StartTls, Security::Tls] {
                            ui.selectable_value(&mut self.security, s, s.name());
                        }
                    });
                if before != (self.proto, self.security) {
                    self.port = default_port(self.proto, self.security).to_string();
                    if before.0 != self.proto {
                        self.tab = self.tabs()[0].0;
                    }
                }
            });
            ui.separator();
            if self.connected {
                if ui.button("Disconnect").clicked() {
                    if self.busy {
                        self.session.abort();
                    }
                    self.session.send(Cmd::Disconnect);
                }
            } else if self.busy {
                if ui.button("Cancel").clicked() {
                    self.session.abort();
                }
            } else if ui.button(RichText::new("Connect").strong()).clicked() {
                self.connect();
            }
            if self.busy {
                ui.spinner();
            }
        });
        ui.horizontal(|ui| {
            ui.label("User");
            ui.add(TextEdit::singleline(&mut self.user).desired_width(170.0).hint_text("empty = no login"));
            ui.label("Password");
            ui.add(TextEdit::singleline(&mut self.pass).desired_width(150.0).password(!self.show_pass));
            ui.checkbox(&mut self.show_pass, "show");
            if self.connected && !self.logged_in {
                let ready = !self.busy && !self.user.trim().is_empty();
                if ui.add_enabled(ready, egui::Button::new("Log in")).clicked() {
                    self.session.send(Cmd::Login(self.user.trim().to_string(), self.pass.clone()));
                }
            }
            ui.separator();
            ui.label("Timeout");
            ui.add(egui::DragValue::new(&mut self.timeout).range(1..=120).suffix(" s"));
            if self.proto == Proto::Smtp {
                ui.label("EHLO name");
                ui.add(TextEdit::singleline(&mut self.helo).desired_width(90.0));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let hint = "Text size (also Ctrl + and Ctrl -). It is remembered.";
                let zoom = ui.ctx().zoom_factor();
                if ui.button("A+").on_hover_text(hint).clicked() {
                    ui.ctx().set_zoom_factor((zoom + 0.1).min(3.0));
                }
                if ui.button("A-").on_hover_text(hint).clicked() {
                    ui.ctx().set_zoom_factor((zoom - 0.1).max(0.6));
                }
                ui.colored_label(DIM, format!("{:.0}%", zoom * 100.0));
            });
        });
        ui.horizontal(|ui| {
            if self.logged_in {
                ui.colored_label(GOOD, "Logged in");
            } else if self.connected {
                ui.colored_label(GOOD, "Connected");
            } else {
                ui.colored_label(DIM, "Not connected");
            }
            if !self.status.1.is_empty() {
                ui.separator();
                let color = if self.status.0 { BAD } else { ui.visuals().text_color() };
                ui.add(egui::Label::new(RichText::new(&self.status.1).color(color)).truncate());
            }
        });
        ui.add_space(2.0);
    }

    // ------------------------------------------------------------ wire log

    fn quick_buttons(&self) -> Vec<(&'static str, String, bool)> {
        let now = |label: &'static str| (label, label.to_string(), true);
        match self.proto {
            Proto::Smtp => vec![
                ("EHLO", format!("EHLO {}", self.helo.trim()), true),
                ("HELO", format!("HELO {}", self.helo.trim()), true),
                now("HELP"),
                ("VRFY …", "VRFY ".into(), false),
                ("EXPN …", "EXPN ".into(), false),
                ("MAIL FROM …", "MAIL FROM:<>".into(), false),
                ("RCPT TO …", "RCPT TO:<>".into(), false),
                now("RSET"),
                now("NOOP"),
                now("STARTTLS"),
                now("QUIT"),
            ],
            Proto::Pop3 => vec![
                now("CAPA"),
                ("USER …", "USER ".into(), false),
                ("PASS …", "PASS ".into(), false),
                now("STAT"),
                now("LIST"),
                now("UIDL"),
                ("RETR …", "RETR 1".into(), false),
                ("TOP …", "TOP 1 10".into(), false),
                now("STLS"),
                now("QUIT"),
            ],
            Proto::Imap => vec![
                now("CAPABILITY"),
                ("LOGIN …", "LOGIN user password".into(), false),
                ("LIST", "LIST \"\" \"*\"".into(), true),
                now("SELECT INBOX"),
                ("FETCH …", "FETCH 1 BODY[]".into(), false),
                now("SEARCH ALL"),
                now("STARTTLS"),
                now("LOGOUT"),
            ],
        }
    }

    fn next_tag(&mut self) -> String {
        self.tag += 1;
        format!("a{} ", self.tag - 1)
    }

    /// Send a hand-typed line. `tagged`: put an IMAP tag in front.
    fn send_raw(&mut self, line: String, tagged: bool) {
        if line.trim().is_empty() {
            return;
        }
        if self.history.last() != Some(&line) {
            self.history.push(line.clone());
        }
        self.history_pos = self.history.len();
        let line = if tagged && self.proto == Proto::Imap { self.next_tag() + &line } else { line };
        self.session.send(Cmd::Raw(line));
    }

    fn ui_console(&mut self, ui: &mut egui::Ui) {
        egui::TopBottomPanel::bottom("console_input").show_separator_line(false).show_inside(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                for (label, text, send_now) in self.quick_buttons() {
                    if ui.small_button(label).clicked() {
                        if send_now {
                            self.send_raw(text, true);
                        } else if self.proto == Proto::Imap && !self.auto_tag {
                            self.raw = format!("a{} {text}", self.tag);
                        } else {
                            self.raw = text;
                        }
                    }
                }
                if self.proto == Proto::Imap {
                    ui.checkbox(&mut self.auto_tag, "add the tag for me");
                }
            });
            ui.horizontal(|ui| {
                let hint = match self.proto {
                    Proto::Smtp => "type a command, e.g. VRFY root, then Enter",
                    Proto::Pop3 => "type a command, e.g. RETR 1, then Enter",
                    Proto::Imap if self.auto_tag => "type a command, e.g. FETCH 1 BODY[], then Enter",
                    Proto::Imap => "type a command with its tag, e.g. a1 FETCH 1 BODY[], then Enter",
                };
                let width = (ui.available_width() - 64.0).max(100.0);
                let edit = ui.add(
                    TextEdit::singleline(&mut self.raw)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(width)
                        .hint_text(hint),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if edit.has_focus() && !self.history.is_empty() {
                    let (up, down) =
                        ui.input(|i| (i.key_pressed(egui::Key::ArrowUp), i.key_pressed(egui::Key::ArrowDown)));
                    if up && self.history_pos > 0 {
                        self.history_pos -= 1;
                        self.raw = self.history[self.history_pos].clone();
                    } else if down && self.history_pos < self.history.len() {
                        self.history_pos += 1;
                        self.raw = self.history.get(self.history_pos).cloned().unwrap_or_default();
                    }
                }
                if ui.button("Send").clicked() || enter {
                    let line = std::mem::take(&mut self.raw);
                    let tagged = self.auto_tag;
                    self.send_raw(line, tagged);
                    edit.request_focus();
                }
            });
            ui.add_space(3.0);
        });

        ui.horizontal(|ui| {
            ui.strong("Wire log");
            ui.colored_label(SENT, "> sent");
            ui.label("< received");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Clear").clicked() {
                    self.log.clear();
                }
                if ui.small_button("Copy all").clicked() {
                    let all: Vec<&str> = self.log.iter().map(|(_, l)| l.as_str()).collect();
                    ui.ctx().copy_text(all.join("\n"));
                }
            });
        });
        let row = ui.text_style_height(&egui::TextStyle::Monospace);
        let text_color = ui.visuals().text_color();
        egui::ScrollArea::both().id_salt("log").auto_shrink([false, false]).stick_to_bottom(true).show_rows(
            ui,
            row,
            self.log.len(),
            |ui, range| {
                for (dir, line) in &self.log[range] {
                    let color = match dir {
                        Dir::Out => SENT,
                        Dir::In => text_color,
                        Dir::Note => DIM,
                        Dir::Error => BAD,
                    };
                    ui.add(
                        egui::Label::new(RichText::new(line).monospace().color(color))
                            .wrap_mode(egui::TextWrapMode::Extend),
                    );
                }
            },
        );
    }

    // ------------------------------------------------------------ mailbox

    fn ui_mailbox(&mut self, ui: &mut egui::Ui) {
        if !self.logged_in && self.messages.is_empty() && self.folders.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                ui.heading("No mailbox open");
                if self.connected {
                    ui.label("Connected, not logged in. Fill in user and password above, then press Log in.");
                    ui.label("Or talk to the server yourself with the command line at the bottom.");
                } else {
                    ui.label("Fill in host, user and password above, then press Connect.");
                    ui.label("Without a user name you get a bare connection: use the command line at the bottom.");
                }
            });
            return;
        }
        if self.proto == Proto::Imap {
            egui::SidePanel::left("folders").resizable(true).default_width(150.0).show_inside(ui, |ui| {
                ui.strong("Folders");
                egui::ScrollArea::vertical().id_salt("folder_list").auto_shrink([false, false]).show(ui, |ui| {
                    for f in &self.folders {
                        if ui.selectable_label(*f == self.folder, f).clicked() {
                            self.session.send(Cmd::OpenFolder(f.clone()));
                        }
                    }
                });
            });
        }
        egui::TopBottomPanel::top("message_list").resizable(true).default_height(170.0).min_height(70.0).show_inside(
            ui,
            |ui| {
                ui.horizontal(|ui| {
                    ui.strong(&self.folder);
                    let shown = self.messages.len() as u32;
                    if shown < self.total {
                        ui.label(format!("newest {shown} of {}", self.total));
                    } else {
                        ui.label(format!("{} messages", self.total));
                    }
                    if ui.add_enabled(!self.busy, egui::Button::new("Refresh").small()).clicked() {
                        self.session.send(Cmd::Refresh);
                    }
                });
                egui::ScrollArea::both().id_salt("messages").auto_shrink([false, false]).show(ui, |ui| {
                    egui::Grid::new("message_grid").striped(true).num_columns(5).show(ui, |ui| {
                        for s in self.messages.iter().rev() {
                            ui.label(s.num.to_string());
                            let subject = if s.subject.is_empty() { "(no subject)" } else { &s.subject };
                            if ui.selectable_label(self.open_num == Some(s.num), clip(subject, 70)).clicked() {
                                self.session.send(Cmd::Fetch(s.num));
                            }
                            ui.label(clip(&s.from, 44));
                            ui.label(&s.date);
                            ui.label(s.size.map(|n| human(n as usize)).unwrap_or_default());
                            ui.end_row();
                        }
                    });
                });
            },
        );
        egui::CentralPanel::default().show_inside(ui, |ui| self.ui_message(ui));
    }

    fn ui_message(&mut self, ui: &mut egui::Ui) {
        let Some(m) = self.open.as_ref() else {
            ui.add_space(8.0);
            ui.colored_label(DIM, "Click a subject to read the message.");
            return;
        };
        let mut save: Option<(String, Vec<u8>)> = None;
        egui::Grid::new("message_head").num_columns(2).show(ui, |ui| {
            for (name, value) in [("From", &m.from), ("To", &m.to), ("Subject", &m.subject), ("Date", &m.date)] {
                ui.colored_label(DIM, name);
                ui.label(value);
                ui.end_row();
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.show_raw, "Raw source");
            if ui.button("Save message (.eml)").clicked() {
                save = Some((format!("message_{}.eml", self.open_num.unwrap_or(0)), m.raw.clone()));
            }
            for a in &m.attachments {
                let label = format!("Save {} ({})", clip(&mime::safe_name(&a.name), 40), human(a.data.len()));
                if ui.button(label).on_hover_text(format!("{} · {}", a.name, a.mime)).clicked() {
                    save = Some((a.name.clone(), a.data.clone()));
                }
            }
            ui.label("into folder");
            ui.add(TextEdit::singleline(&mut self.save_dir).desired_width(160.0));
        });
        ui.separator();
        let text = if self.show_raw { &self.open_raw } else { &m.body };
        egui::ScrollArea::vertical().id_salt("message_body").auto_shrink([false, false]).show(ui, |ui| {
            if text.trim().is_empty() {
                ui.colored_label(DIM, "(no text in this message)");
            } else {
                ui.add(egui::Label::new(RichText::new(text).monospace()).wrap());
            }
        });
        if let Some((name, data)) = save {
            match mime::save(Path::new(self.save_dir.trim()), &name, &data) {
                Ok(path) => self.set_ok(format!("Saved {}", path.display())),
                Err(e) => self.set_err(format!("Cannot save into \"{}\": {e}", self.save_dir.trim())),
            }
        }
    }

    // ---------------------------------------------------------- send mail

    fn ui_send(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            let wide = (ui.available_width() - 70.0).max(200.0);
            egui::Grid::new("compose").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("From");
                ui.add(TextEdit::singleline(&mut self.mail.from).desired_width(wide).hint_text("it-support@corp.htb"));
                ui.end_row();
                ui.label("To");
                ui.add(
                    TextEdit::singleline(&mut self.mail.to).desired_width(wide).hint_text("bob@corp.htb, alice@corp.htb"),
                );
                ui.end_row();
                ui.label("Subject");
                ui.add(TextEdit::singleline(&mut self.mail.subject).desired_width(wide));
                ui.end_row();
            });
            ui.add(TextEdit::multiline(&mut self.mail.body).desired_rows(9).desired_width(f32::INFINITY).hint_text("Message"));
            ui.horizontal(|ui| {
                ui.label("Attach");
                let width = (ui.available_width() - 60.0).max(100.0);
                let edit = ui.add(
                    TextEdit::singleline(&mut self.attach_path)
                        .desired_width(width)
                        .hint_text("path of a file (or drop files on the window)"),
                );
                let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Add").clicked() || enter) && !self.attach_path.trim().is_empty() {
                    self.mail.attachments.push(std::mem::take(&mut self.attach_path).trim().to_string());
                }
            });
            let mut remove = None;
            for (i, path) in self.mail.attachments.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("remove").clicked() {
                        remove = Some(i);
                    }
                    match std::fs::metadata(path) {
                        Ok(meta) if meta.is_file() => ui.label(format!("{path} ({})", human(meta.len() as usize))),
                        _ => ui.colored_label(BAD, format!("{path} (not a readable file)")),
                    };
                });
            }
            if let Some(i) = remove {
                self.mail.attachments.remove(i);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(!self.busy, egui::Button::new(RichText::new("Send").strong())).clicked() {
                    match self.target() {
                        Ok(t) => {
                            self.set_ok("Sending …");
                            self.session.send(Cmd::SendMail(t, self.mail.clone()));
                        }
                        Err(e) => self.set_err(e),
                    }
                }
                ui.colored_label(DIM, "Connects by itself, and logs in when user and password are filled in above.");
            });
        });
    }

    // ---------------------------------------------------------- find users

    fn start_enum(&mut self) {
        let users = match load_list(&self.enum_users, &self.enum_file, true) {
            Ok(u) if u.is_empty() => return self.set_err("Give at least one name to check."),
            Ok(u) => u,
            Err(e) => return self.set_err(e),
        };
        let t = match self.target() {
            Ok(t) => t,
            Err(e) => return self.set_err(e),
        };
        self.enum_rows.clear();
        self.enum_notes.clear();
        self.enum_running = true;
        self.enum_stop = Arc::new(AtomicBool::new(false));
        self.set_ok(format!("Checking {} names with {} …", users.len(), self.enum_method.name()));
        let (emit, stop, method) = (self.emit.clone(), self.enum_stop.clone(), self.enum_method);
        let (domain, from) = (self.enum_domain.clone(), self.enum_from.trim().to_string());
        let log = self.logger();
        thread::spawn(move || {
            smtp::enumerate(&t, method, &users, &domain, &from, &stop, log, &|e| emit(Event::Enum(e)));
        });
    }

    fn logger(&self) -> Logger {
        let emit = self.emit.clone();
        Arc::new(move |dir: Dir, line: &str| emit(Event::Log(dir, line.to_string())))
    }

    fn start_relay_test(&mut self) {
        let t = match self.target() {
            Ok(t) => t,
            Err(e) => return self.set_err(e),
        };
        let (emit, log) = (self.emit.clone(), self.logger());
        let (from, to) = (self.relay_from.trim().to_string(), self.relay_to.trim().to_string());
        self.set_ok("Checking for an open relay …");
        thread::spawn(move || match smtp::relay_test(&t, &from, &to, log) {
            Ok((true, text)) => emit(Event::Failure(text)),
            Ok((false, text)) => emit(Event::Status(text)),
            Err(e) => emit(Event::Failure(format!("Relay check failed: {e}"))),
        });
    }

    fn ui_enum(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            ui.label("Ask with");
            for m in [EnumMethod::Vrfy, EnumMethod::Expn, EnumMethod::Rcpt] {
                ui.radio_value(&mut self.enum_method, m, m.name());
            }
            ui.separator();
            ui.label("Domain");
            ui.add(TextEdit::singleline(&mut self.enum_domain).desired_width(130.0).hint_text("optional: corp.htb"));
            if self.enum_method == EnumMethod::Rcpt {
                ui.label("MAIL FROM");
                ui.add(TextEdit::singleline(&mut self.enum_from).desired_width(150.0).hint_text("empty = <>"));
            }
        });
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            ui.label("Names to check, one per line");
            egui::ScrollArea::vertical().id_salt("enum_names").max_height(150.0).show(ui, |ui| {
                ui.add(TextEdit::multiline(&mut self.enum_users).desired_rows(8).desired_width(f32::INFINITY));
            });
            ui.horizontal(|ui| {
                ui.label("or a file");
                ui.add(
                    TextEdit::singleline(&mut self.enum_file)
                        .desired_width(f32::INFINITY)
                        .hint_text("/usr/share/seclists/Usernames/Names/names.txt"),
                );
            });
            ui.horizontal(|ui| {
                if self.enum_running {
                    if ui.button("Stop").clicked() {
                        self.enum_stop.store(true, Ordering::Relaxed);
                    }
                    ui.spinner();
                } else if ui.button(RichText::new("Start").strong()).clicked() {
                    self.start_enum();
                }
            });
            ui.add_space(10.0);
            ui.separator();
            ui.strong("Open relay check");
            ui.label("Asks the server to take mail from one outside address to another. Nothing is sent.");
            egui::Grid::new("relay").num_columns(2).show(ui, |ui| {
                ui.label("From");
                ui.add(TextEdit::singleline(&mut self.relay_from).desired_width(220.0));
                ui.end_row();
                ui.label("To");
                ui.add(TextEdit::singleline(&mut self.relay_to).desired_width(220.0));
                ui.end_row();
            });
            ui.horizontal(|ui| {
                if ui.button("Check relay").clicked() {
                    self.start_relay_test();
                }
            });

            let ui = &mut cols[1];
            let hits: Vec<&str> =
                self.enum_rows.iter().filter(|r| r.verdict == Verdict::Exists).map(|r| r.user.as_str()).collect();
            ui.horizontal_wrapped(|ui| {
                ui.strong(format!("{} checked, {} exist", self.enum_rows.len(), hits.len()));
                ui.checkbox(&mut self.enum_hits_only, "only those");
                if ui.add_enabled(!hits.is_empty(), egui::Button::new("Copy").small()).clicked() {
                    ui.ctx().copy_text(hits.join("\n"));
                }
                if ui.add_enabled(!hits.is_empty(), egui::Button::new("Use for brute force").small()).clicked() {
                    self.brute_users = hits.join("\n");
                    self.brute_users_file.clear();
                    self.tab = Tab::Brute;
                }
            });
            for note in &self.enum_notes {
                ui.colored_label(WARN, note);
            }
            egui::ScrollArea::both().id_salt("enum_rows").auto_shrink([false, false]).show(ui, |ui| {
                egui::Grid::new("enum_grid").striped(true).num_columns(3).show(ui, |ui| {
                    for r in &self.enum_rows {
                        if self.enum_hits_only && r.verdict != Verdict::Exists {
                            continue;
                        }
                        let (color, word) = match r.verdict {
                            Verdict::Exists => (GOOD, "exists"),
                            Verdict::Maybe => (WARN, "will not say"),
                            Verdict::No => (DIM, "no"),
                            Verdict::Unclear => (WARN, "unclear"),
                        };
                        ui.label(RichText::new(&r.user).monospace());
                        ui.colored_label(color, word);
                        ui.colored_label(DIM, &r.reply);
                        ui.end_row();
                    }
                });
            });
        });
    }

    // --------------------------------------------------------- brute force

    fn start_brute(&mut self) {
        let users = match load_list(&self.brute_users, &self.brute_users_file, true) {
            Ok(u) if u.is_empty() => return self.set_err("Give at least one user name."),
            Ok(u) => u,
            Err(e) => return self.set_err(e),
        };
        let passwords = match load_list(&self.brute_pass, &self.brute_pass_file, false) {
            Ok(p) if p.is_empty() => return self.set_err("Give at least one password."),
            Ok(p) => p,
            Err(e) => return self.set_err(e),
        };
        let target = match self.target() {
            Ok(t) => t,
            Err(e) => return self.set_err(e),
        };
        self.brute_hits.clear();
        self.brute_notes.clear();
        self.brute_done = 0;
        self.brute_total = users.len() * passwords.len();
        self.brute_running = true;
        self.brute_started = Instant::now();
        self.brute_stop = Arc::new(AtomicBool::new(false));
        self.set_ok(format!("Trying {} logins on {} …", self.brute_total, target.proto.name()));
        let cfg = BruteCfg { target, users, passwords, threads: self.brute_threads, stop_on_first: self.brute_first };
        let (emit, stop) = (self.emit.clone(), self.brute_stop.clone());
        thread::spawn(move || brute::run(cfg, stop, Arc::new(move |e| emit(Event::Brute(e)))));
    }

    fn ui_brute(&mut self, ui: &mut egui::Ui) {
        ui.label(format!(
            "Tries every user with every password on {} {}:{} ({}).",
            self.proto.name(),
            if self.host.trim().is_empty() { "<host>" } else { self.host.trim() },
            self.port.trim(),
            self.security.name()
        ));
        ui.add_space(4.0);
        ui.columns(2, |cols| {
            let lists = [
                ("Users, one per line", &mut self.brute_users, &mut self.brute_users_file, "users.txt", "brute_u"),
                (
                    "Passwords, one per line",
                    &mut self.brute_pass,
                    &mut self.brute_pass_file,
                    "/usr/share/wordlists/…",
                    "brute_p",
                ),
            ];
            for (ui, (title, text, file, hint, id)) in cols.iter_mut().zip(lists) {
                ui.label(title);
                egui::ScrollArea::vertical().id_salt(id).max_height(130.0).show(ui, |ui| {
                    ui.add_enabled(
                        file.trim().is_empty(),
                        TextEdit::multiline(text).desired_rows(7).desired_width(f32::INFINITY),
                    );
                });
                ui.horizontal(|ui| {
                    ui.label("or a file");
                    ui.add(TextEdit::singleline(file).desired_width(f32::INFINITY).hint_text(hint));
                });
            }
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if self.brute_running {
                if ui.button("Stop").clicked() {
                    self.brute_stop.store(true, Ordering::Relaxed);
                }
            } else if ui.button(RichText::new("Start").strong()).clicked() {
                self.start_brute();
            }
            ui.add(egui::Slider::new(&mut self.brute_threads, 1..=16).text("connections at once"));
            ui.checkbox(&mut self.brute_first, "stop at the first valid login");
        });
        if self.brute_total > 0 {
            let took = if self.brute_running { self.brute_started.elapsed() } else { self.brute_took };
            let rate = self.brute_done as f64 / took.as_secs_f64().max(0.001);
            let state = if self.brute_running {
                "running"
            } else if self.brute_done >= self.brute_total {
                "finished"
            } else {
                "stopped"
            };
            ui.add(
                egui::ProgressBar::new(self.brute_done as f32 / self.brute_total as f32).text(format!(
                    "{} of {} tried · {:.0} per second · {state}",
                    self.brute_done, self.brute_total, rate
                )),
            );
        }
        ui.add_space(4.0);
        egui::ScrollArea::vertical().id_salt("brute_out").auto_shrink([false, false]).show(ui, |ui| {
            let mut take = None;
            for (user, pass) in &self.brute_hits {
                ui.horizontal(|ui| {
                    ui.colored_label(GOOD, RichText::new(format!("valid login   {user}   {pass}")).monospace().strong());
                    if ui.small_button("Use").on_hover_text("Put this login into the fields at the top").clicked() {
                        take = Some((user.clone(), pass.clone()));
                    }
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(format!("{user}:{pass}"));
                    }
                });
            }
            if let Some((user, pass)) = take {
                self.user = user;
                self.pass = pass;
                self.status = (false, "Login copied to the fields at the top.".into());
            }
            if self.brute_total > 0 && !self.brute_running && self.brute_hits.is_empty() {
                ui.colored_label(DIM, "No valid login found.");
            }
            for note in &self.brute_notes {
                ui.colored_label(WARN, note);
            }
        });
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.settle_zoom(ctx);
        while let Ok(ev) = self.rx.try_recv() {
            self.on_event(ev);
        }
        // Files dropped on the window become attachments.
        let dropped: Vec<String> = ctx.input(|i| {
            i.raw.dropped_files.iter().filter_map(|f| f.path.as_ref()).map(|p| p.display().to_string()).collect()
        });
        if !dropped.is_empty() && self.proto == Proto::Smtp {
            self.mail.attachments.extend(dropped);
            self.tab = Tab::Send;
        }
        if self.brute_running {
            ctx.request_repaint_after(Duration::from_millis(300));
        }

        egui::TopBottomPanel::top("target").show(ctx, |ui| self.ui_target(ui));
        egui::TopBottomPanel::bottom("console")
            .resizable(true)
            .default_height(250.0)
            .min_height(110.0)
            .show(ctx, |ui| self.ui_console(ui));
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.horizontal(|ui| {
                for &(tab, name) in self.tabs() {
                    ui.selectable_value(&mut self.tab, tab, name);
                }
            });
            ui.separator();
            match self.tab {
                Tab::Mailbox => self.ui_mailbox(ui),
                Tab::Send => self.ui_send(ui),
                Tab::Enum => self.ui_enum(ui),
                Tab::Brute => self.ui_brute(ui),
            }
        });
    }
}
