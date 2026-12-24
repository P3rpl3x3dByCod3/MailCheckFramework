//! The one interactive connection, run on a thread of its own.
//!
//! The window sends commands and gets events back; everything that goes over
//! the wire is reported as log events. Between commands the thread prints
//! whatever the server sends, which is also how answers to hand-typed lines
//! show up.

use std::net::{Shutdown, TcpStream};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::mime::{self, MailSpec};
use crate::net::{Conn, Dir, Error, Logger, Result};
use crate::{Auth, Client, Emit, Event, Proto, Summary, Target, pop3};

/// Rows shown per mailbox (the newest ones).
const MAX_LIST: u32 = 500;

pub enum Cmd {
    Connect(Target),
    Login(String, String),
    Disconnect,
    /// A line typed by hand, sent as it is.
    Raw(String),
    OpenFolder(String),
    Refresh,
    Fetch(u32),
    SendMail(Target, MailSpec),
}

type SharedSock = Arc<Mutex<Option<TcpStream>>>;

pub struct Handle {
    tx: Sender<Cmd>,
    sock: SharedSock,
}

impl Handle {
    pub fn send(&self, cmd: Cmd) {
        let _ = self.tx.send(cmd);
    }

    /// Cut the connection under a command that is still waiting for the
    /// server.
    pub fn abort(&self) {
        if let Some(s) = self.sock.lock().unwrap().as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
}

pub fn spawn(emit: Emit) -> Handle {
    let (tx, rx) = mpsc::channel();
    let sock: SharedSock = Arc::new(Mutex::new(None));
    let worker = Worker { client: None, emit, sock: sock.clone(), folder: "INBOX".into() };
    thread::spawn(move || worker.run(rx));
    Handle { tx, sock }
}

struct Worker {
    client: Option<Client>,
    emit: Emit,
    sock: SharedSock,
    folder: String,
}

fn pop3_listing(p: &mut pop3::Pop3) -> Result<(u32, Vec<Summary>)> {
    let all = p.list()?;
    let total = all.len() as u32;
    let skip = all.len().saturating_sub(MAX_LIST as usize);
    let mut list = Vec::new();
    for &(num, size) in &all[skip..] {
        let headers = p.top(num)?.unwrap_or_default();
        list.push(mime::summary(num, &headers, Some(size)));
    }
    Ok((total, list))
}

impl Worker {
    fn run(mut self, rx: Receiver<Cmd>) {
        loop {
            let wait = if self.client.is_some() { 20 } else { 500 };
            match rx.recv_timeout(Duration::from_millis(wait)) {
                Ok(cmd) => {
                    (self.emit)(Event::Busy(true));
                    self.handle(cmd);
                    (self.emit)(Event::Busy(false));
                }
                Err(RecvTimeoutError::Timeout) => self.idle(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn logger(&self) -> Logger {
        let emit = self.emit.clone();
        Arc::new(move |dir: Dir, line: &str| emit(Event::Log(dir, line.to_string())))
    }

    fn drop_client(&mut self) {
        self.client = None;
        *self.sock.lock().unwrap() = None;
    }

    fn fail(&mut self, e: Error) {
        (self.emit)(Event::Failure(e.to_string()));
        if e.is_fatal() {
            self.drop_client();
            (self.emit)(Event::Disconnected(String::new()));
        }
    }

    fn not_connected(&mut self) {
        (self.emit)(Event::Failure("Not connected. Press Connect first.".into()));
    }

    fn idle(&mut self) {
        let Some(c) = self.client.as_mut() else { return };
        if let Err(e) = c.conn().poll_idle(Duration::from_millis(20)) {
            self.drop_client();
            let why = match e {
                Error::Closed => "The server closed the connection.".to_string(),
                other => format!("Connection lost: {other}"),
            };
            (self.emit)(Event::Disconnected(why));
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Connect(t) => {
                self.connect(&t);
            }
            Cmd::Login(user, pass) => {
                self.login(&user, &pass);
            }
            Cmd::Disconnect => {
                if let Some(mut c) = self.client.take() {
                    c.conn().set_timeout(Duration::from_secs(2));
                    c.quit();
                }
                self.drop_client();
                (self.emit)(Event::Disconnected("Disconnected.".into()));
            }
            Cmd::Raw(line) => self.raw(&line),
            Cmd::OpenFolder(folder) => {
                self.folder = folder;
                self.refresh();
            }
            Cmd::Refresh => self.refresh(),
            Cmd::Fetch(num) => self.fetch(num),
            Cmd::SendMail(t, spec) => self.send_mail(&t, &spec),
        }
    }

    /// True when the connection is up and, if a user name was given, logged in.
    fn connect(&mut self, t: &Target) -> bool {
        self.drop_client();
        let conn = match Conn::connect(&t.host, t.port, t.timeout, self.logger()) {
            Ok(c) => c,
            Err(e) => {
                (self.emit)(Event::Failure(e.to_string()));
                (self.emit)(Event::Disconnected(String::new()));
                return false;
            }
        };
        *self.sock.lock().unwrap() = conn.socket();
        match Client::start(conn, t) {
            Ok(c) => {
                (self.emit)(Event::Connected { caps: c.caps().to_vec() });
                self.client = Some(c);
            }
            Err(e) => {
                self.drop_client();
                (self.emit)(Event::Failure(e.to_string()));
                (self.emit)(Event::Disconnected(String::new()));
                return false;
            }
        }
        t.user.is_empty() || self.login(&t.user, &t.pass)
    }

    fn login(&mut self, user: &str, pass: &str) -> bool {
        let Some(c) = self.client.as_mut() else {
            self.not_connected();
            return false;
        };
        match c.login(user, pass) {
            Ok(Auth::Ok) => {
                (self.emit)(Event::LoggedIn);
                self.after_login();
                true
            }
            Ok(Auth::Failed(why)) => {
                (self.emit)(Event::Failure(format!("Login failed: {why}")));
                false
            }
            Err(e) => {
                self.fail(e);
                false
            }
        }
    }

    /// A mailbox connection shows its content right away.
    fn after_login(&mut self) {
        match self.client.as_mut() {
            Some(Client::Imap(i)) => match i.folders() {
                Ok(folders) => {
                    (self.emit)(Event::Folders(folders));
                    self.folder = "INBOX".into();
                    self.refresh();
                }
                Err(e) => self.fail(e),
            },
            Some(Client::Pop3(_)) => self.refresh(),
            _ => {}
        }
    }

    fn refresh(&mut self) {
        let r = match self.client.as_mut() {
            Some(Client::Pop3(p)) => pop3_listing(p).map(|(total, list)| ("INBOX".to_string(), total, list)),
            Some(Client::Imap(i)) => {
                let folder = self.folder.clone();
                i.select(&folder)
                    .and_then(|total| i.summaries(total, MAX_LIST).map(|list| (folder, total, list)))
            }
            _ => return self.not_connected(),
        };
        match r {
            Ok((folder, total, list)) => (self.emit)(Event::Mailbox { folder, total, list }),
            Err(e) => self.fail(e),
        }
    }

    fn fetch(&mut self, num: u32) {
        let r = match self.client.as_mut() {
            Some(Client::Pop3(p)) => p.retr(num),
            Some(Client::Imap(i)) => i.fetch(num),
            _ => return self.not_connected(),
        };
        match r {
            Ok(raw) => (self.emit)(Event::Message { num, raw }),
            Err(e) => self.fail(e),
        }
    }

    fn send_mail(&mut self, t: &Target, spec: &MailSpec) {
        let rcpts = mime::split_addrs(&spec.to);
        if rcpts.is_empty() {
            (self.emit)(Event::Failure("Fill in at least one recipient.".into()));
            return;
        }
        let msg = match mime::build(spec, &t.helo) {
            Ok(m) => m,
            Err(e) => {
                (self.emit)(Event::Failure(e));
                return;
            }
        };
        // No SMTP connection yet: make one (and log in) first.
        let ready = matches!(self.client, Some(Client::Smtp(_)));
        if !ready && (t.proto != Proto::Smtp || !self.connect(t)) {
            return;
        }
        let Some(Client::Smtp(s)) = self.client.as_mut() else { return };
        match s.send_mail(&mime::addr_of(&spec.from), &rcpts, &msg) {
            Ok(sent) if sent.refused.is_empty() => {
                (self.emit)(Event::Status(format!("Message sent: {} {}", sent.reply.code, sent.reply.text())))
            }
            Ok(sent) => (self.emit)(Event::Failure(format!(
                "Message sent, but not to everyone. Refused: {}",
                sent.refused.join(", ")
            ))),
            Err(e) => self.fail(e),
        }
    }

    fn raw(&mut self, line: &str) {
        let Some(c) = self.client.as_mut() else { return self.not_connected() };
        let words: Vec<String> = line.split_whitespace().map(str::to_ascii_uppercase).collect();
        let wants_tls = match c {
            Client::Smtp(_) => words == ["STARTTLS"],
            Client::Pop3(_) => words == ["STLS"],
            Client::Imap(_) => words.len() == 2 && words[1] == "STARTTLS",
        };
        let r = if wants_tls && !c.conn().is_tls() {
            c.raw_starttls(line).map(|_| ())
        } else {
            c.conn().send_line(line)
        };
        if let Err(e) = r {
            self.fail(e);
        }
    }
}
