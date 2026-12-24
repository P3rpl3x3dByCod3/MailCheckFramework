//! mailprobe: a small SMTP / POP3 / IMAP client core.
//!
//! Everything here is plain blocking I/O so that the GUI (src/main.rs) and the
//! tests (tests/) can drive it the same way.

pub mod brute;
pub mod imap;
pub mod mime;
pub mod net;
pub mod pop3;
pub mod session;
pub mod smtp;

use std::sync::Arc;
use std::time::Duration;

use net::{Conn, Dir, Error, Logger, Result};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proto {
    Smtp,
    Pop3,
    Imap,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Smtp => "SMTP",
            Proto::Pop3 => "POP3",
            Proto::Imap => "IMAP",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Security {
    /// No encryption.
    Plain,
    /// Connect in clear text, then upgrade (STARTTLS / STLS).
    StartTls,
    /// TLS from the first byte (smtps / pop3s / imaps).
    Tls,
}

impl Security {
    pub fn name(self) -> &'static str {
        match self {
            Security::Plain => "None",
            Security::StartTls => "STARTTLS",
            Security::Tls => "SSL/TLS",
        }
    }
}

pub fn default_port(proto: Proto, security: Security) -> u16 {
    match (proto, security) {
        (Proto::Smtp, Security::Plain) => 25,
        (Proto::Smtp, Security::StartTls) => 587,
        (Proto::Smtp, Security::Tls) => 465,
        (Proto::Pop3, Security::Tls) => 995,
        (Proto::Pop3, _) => 110,
        (Proto::Imap, Security::Tls) => 993,
        (Proto::Imap, _) => 143,
    }
}

/// Where to connect and how.
#[derive(Clone, Debug)]
pub struct Target {
    pub proto: Proto,
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub user: String,
    pub pass: String,
    pub timeout: Duration,
    /// Name sent in EHLO / HELO.
    pub helo: String,
}

/// Outcome of one login attempt that the server answered.
#[derive(Debug, PartialEq, Eq)]
pub enum Auth {
    Ok,
    /// The server said no; the text is its answer.
    Failed(String),
}

/// One row of a mailbox listing.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub num: u32,
    pub from: String,
    pub subject: String,
    pub date: String,
    pub size: Option<u64>,
}

/// Everything the background threads tell the window.
pub enum Event {
    Log(Dir, String),
    Busy(bool),
    Connected { caps: Vec<String> },
    LoggedIn,
    /// Empty text: keep the status line as it is.
    Disconnected(String),
    Status(String),
    Failure(String),
    Folders(Vec<String>),
    Mailbox { folder: String, total: u32, list: Vec<Summary> },
    Message { num: u32, raw: Vec<u8> },
    Enum(smtp::EnumEvent),
    Brute(brute::BruteEvent),
}

pub type Emit = Arc<dyn Fn(Event) + Send + Sync>;

/// A connected client of one of the three protocols.
pub enum Client {
    Smtp(smtp::Smtp),
    Pop3(pop3::Pop3),
    Imap(imap::Imap),
}

impl Client {
    /// Connect and get through the greeting, TLS and the capability listing.
    pub fn open(t: &Target, log: Logger) -> Result<Client> {
        let conn = Conn::connect(&t.host, t.port, t.timeout, log)?;
        Client::start(conn, t)
    }

    /// Same as `open` for a socket that is already connected.
    pub fn start(conn: Conn, t: &Target) -> Result<Client> {
        let started = match t.proto {
            Proto::Smtp => smtp::Smtp::start(conn, t.security, &t.helo).map(Client::Smtp),
            Proto::Pop3 => pop3::Pop3::start(conn, t.security).map(Client::Pop3),
            Proto::Imap => imap::Imap::start(conn, t.security).map(Client::Imap),
        };
        // The two classic mix-ups get a hint instead of a bare error.
        started.map_err(|e| match e {
            Error::Timeout if t.security != Security::Tls => Error::Connect(
                "the server did not answer in time. If this is an SSL/TLS port (465, 993, 995), set Encryption to SSL/TLS.".into(),
            ),
            Error::Tls(e) if t.security == Security::Tls => Error::Tls(format!(
                "{e}. If this is a clear-text port (25, 110, 143, 587), set Encryption to None or STARTTLS."
            )),
            other => other,
        })
    }

    pub fn login(&mut self, user: &str, pass: &str) -> Result<Auth> {
        match self {
            Client::Smtp(c) => c.auth(user, pass),
            Client::Pop3(c) => c.login(user, pass),
            Client::Imap(c) => c.login(user, pass),
        }
    }

    pub fn conn(&mut self) -> &mut Conn {
        match self {
            Client::Smtp(c) => &mut c.conn,
            Client::Pop3(c) => &mut c.conn,
            Client::Imap(c) => &mut c.conn,
        }
    }

    pub fn caps(&self) -> &[String] {
        match self {
            Client::Smtp(c) => &c.caps,
            Client::Pop3(c) => &c.caps,
            Client::Imap(c) => &c.caps,
        }
    }

    /// Say goodbye; errors do not matter here.
    pub fn quit(&mut self) {
        let _ = match self {
            Client::Smtp(c) => c.cmd("QUIT").map(|_| ()),
            Client::Pop3(c) => c.cmd("QUIT").map(|_| ()),
            Client::Imap(c) => c.cmd("LOGOUT").map(|_| ()),
        };
    }

    /// The user typed STARTTLS / STLS by hand: send it and, if the server
    /// agrees, switch the connection to TLS. Returns whether it switched.
    pub fn raw_starttls(&mut self, line: &str) -> Result<bool> {
        let ok = match self {
            Client::Smtp(c) => c.cmd(line)?.code == 220,
            Client::Pop3(c) => c.cmd(line)?.is_ok(),
            Client::Imap(c) => {
                let tag = line.split_whitespace().next().unwrap_or("").to_string();
                c.conn.send_line(line)?;
                loop {
                    let l = c.conn.read_line()?;
                    if let Some(rest) = l.strip_prefix(&format!("{tag} ")) {
                        break rest.to_ascii_uppercase().starts_with("OK");
                    }
                }
            }
        };
        if ok {
            self.conn().start_tls()?;
        }
        Ok(ok)
    }
}
