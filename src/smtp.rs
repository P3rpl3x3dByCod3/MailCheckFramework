//! SMTP: talk, log in, send, and check which users exist.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;

use crate::net::{Conn, Error, Logger, Result};
use crate::{Auth, Security, Target};

#[derive(Debug)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    pub fn is_ok(&self) -> bool {
        (200..300).contains(&self.code)
    }

    pub fn text(&self) -> String {
        self.lines.join(" / ")
    }

    fn describe(&self) -> String {
        format!("{} {}", self.code, self.text())
    }
}

/// A message the server took.
#[derive(Debug)]
pub struct Sent {
    /// The server's answer to the message.
    pub reply: Reply,
    /// Recipients the server refused, each with its answer.
    pub refused: Vec<String>,
}

pub struct Smtp {
    pub conn: Conn,
    /// The lines of the EHLO answer after the first one.
    pub caps: Vec<String>,
    helo: String,
}

impl Smtp {
    pub fn open(t: &Target, log: Logger) -> Result<Smtp> {
        let conn = Conn::connect(&t.host, t.port, t.timeout, log)?;
        Smtp::start(conn, t.security, &t.helo)
    }

    pub fn start(mut conn: Conn, security: Security, helo: &str) -> Result<Smtp> {
        if security == Security::Tls {
            conn.start_tls()?;
        }
        let helo = if helo.trim().is_empty() { "localhost" } else { helo.trim() };
        let mut s = Smtp { conn, caps: Vec::new(), helo: helo.to_string() };
        let banner = s.read_reply()?;
        if banner.code != 220 {
            return Err(Error::Proto(format!("the server greeted with {}", banner.describe())));
        }
        s.hello()?;
        if security == Security::StartTls {
            let r = s.cmd("STARTTLS")?;
            if r.code != 220 {
                return Err(Error::Proto(format!("STARTTLS refused: {}", r.describe())));
            }
            s.conn.start_tls()?;
            s.hello()?;
        }
        Ok(s)
    }

    pub fn read_reply(&mut self) -> Result<Reply> {
        let mut lines = Vec::new();
        loop {
            let l = self.conn.read_line()?;
            let b = l.as_bytes();
            if b.len() < 3 || !b[..3].iter().all(u8::is_ascii_digit) {
                return Err(Error::Proto(format!("not an SMTP answer: {l}")));
            }
            let code: u16 = l[..3].parse().unwrap_or(0);
            lines.push(l.get(4..).unwrap_or("").to_string());
            if b.get(3) != Some(&b'-') {
                return Ok(Reply { code, lines });
            }
        }
    }

    pub fn cmd(&mut self, line: &str) -> Result<Reply> {
        self.conn.send_line(line)?;
        self.read_reply()
    }

    /// EHLO, or HELO for servers that do not know EHLO.
    fn hello(&mut self) -> Result<()> {
        let r = self.cmd(&format!("EHLO {}", self.helo))?;
        if r.is_ok() {
            self.caps = r.lines.into_iter().skip(1).collect();
            return Ok(());
        }
        let r = self.cmd(&format!("HELO {}", self.helo))?;
        if !r.is_ok() {
            return Err(Error::Proto(format!("HELO refused: {}", r.describe())));
        }
        self.caps.clear();
        Ok(())
    }

    fn auth_mechanisms(&self) -> Vec<String> {
        let mut out = Vec::new();
        for line in &self.caps {
            let up = line.to_ascii_uppercase();
            if let Some(rest) = up.strip_prefix("AUTH") {
                out.extend(rest.replace('=', " ").split_whitespace().map(str::to_string));
            }
        }
        out
    }

    /// AUTH PLAIN, or AUTH LOGIN when that is all the server offers.
    pub fn auth(&mut self, user: &str, pass: &str) -> Result<Auth> {
        let mechs = self.auth_mechanisms();
        let has = |m: &str| mechs.iter().any(|x| x == m);
        let r = if has("LOGIN") && !has("PLAIN") {
            let mut r = self.cmd("AUTH LOGIN")?;
            if r.code == 334 {
                r = self.cmd(&B64.encode(user))?;
            }
            if r.code == 334 {
                r = self.cmd(&B64.encode(pass))?;
            }
            r
        } else {
            self.cmd(&format!("AUTH PLAIN {}", B64.encode(format!("\0{user}\0{pass}"))))?
        };
        match r.code {
            235 => Ok(Auth::Ok),
            535 => Ok(Auth::Failed(r.describe())),
            _ => Err(Error::Proto(format!("login not possible: {}", r.describe()))),
        }
    }

    /// MAIL FROM, RCPT TO, DATA. `msg` is the finished message with CRLF
    /// line ends. It goes out when at least one recipient is accepted.
    pub fn send_mail(&mut self, from: &str, rcpts: &[String], msg: &[u8]) -> Result<Sent> {
        let r = self.cmd(&format!("MAIL FROM:<{from}>"))?;
        if !r.is_ok() {
            return Err(Error::Proto(format!("sender refused: {}", r.describe())));
        }
        let mut refused = Vec::new();
        for rcpt in rcpts {
            let r = self.cmd(&format!("RCPT TO:<{rcpt}>"))?;
            if !r.is_ok() {
                refused.push(format!("{rcpt} ({})", r.describe()));
            }
        }
        if refused.len() == rcpts.len() {
            let _ = self.cmd("RSET")?;
            return Err(Error::Proto(format!("no recipient accepted: {}", refused.join(", "))));
        }
        let r = self.cmd("DATA")?;
        if r.code != 354 {
            return Err(Error::Proto(format!("DATA refused: {}", r.describe())));
        }
        // Dot-stuffing: a line that starts with a dot gets a second one.
        let mut data = Vec::with_capacity(msg.len() + 16);
        for line in msg.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.first() == Some(&b'.') {
                data.push(b'.');
            }
            data.extend_from_slice(line);
            data.extend_from_slice(b"\r\n");
        }
        if msg.ends_with(b"\n") {
            data.truncate(data.len() - 2);
        }
        data.extend_from_slice(b".\r\n");
        self.conn.note(&format!("[message, {} bytes]", msg.len()));
        self.conn.send_bytes(&data)?;
        let r = self.read_reply()?;
        if !r.is_ok() {
            return Err(Error::Proto(format!("message refused: {}", r.describe())));
        }
        Ok(Sent { reply: r, refused })
    }
}

// ------------------------------------------------------------ user check

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EnumMethod {
    Vrfy,
    Expn,
    Rcpt,
}

impl EnumMethod {
    pub fn name(self) -> &'static str {
        match self {
            EnumMethod::Vrfy => "VRFY",
            EnumMethod::Expn => "EXPN",
            EnumMethod::Rcpt => "RCPT TO",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Exists,
    /// 252 and friends: the server will not say.
    Maybe,
    No,
    Unclear,
}

#[derive(Clone, Debug)]
pub struct EnumHit {
    pub user: String,
    pub verdict: Verdict,
    pub reply: String,
}

pub enum EnumEvent {
    Result(EnumHit),
    Note(String),
    /// The run is over: how it went, or why it broke off.
    Done(std::result::Result<String, String>),
}

fn classify(method: EnumMethod, r: &Reply) -> Result<Verdict> {
    Ok(match r.code {
        250 | 251 => Verdict::Exists,
        252 => Verdict::Maybe,
        500 | 502 | 503 | 504 | 530 => {
            return Err(Error::Proto(format!(
                "the server does not allow {} here: {}",
                method.name(),
                r.describe()
            )));
        }
        400..=499 => Verdict::Unclear,
        500..=599 => Verdict::No,
        _ => Verdict::Unclear,
    })
}

fn probe(s: &mut Smtp, method: EnumMethod, addr: &str, mail_from: &str, in_mail: &mut bool) -> Result<Reply> {
    match method {
        EnumMethod::Vrfy => s.cmd(&format!("VRFY {addr}")),
        EnumMethod::Expn => s.cmd(&format!("EXPN {addr}")),
        EnumMethod::Rcpt => {
            if !*in_mail {
                let r = s.cmd(&format!("MAIL FROM:<{mail_from}>"))?;
                if r.code == 421 {
                    return Ok(r);
                }
                if !r.is_ok() {
                    return Err(Error::Proto(format!("MAIL FROM refused: {}", r.describe())));
                }
                *in_mail = true;
            }
            let r = s.cmd(&format!("RCPT TO:<{addr}>"))?;
            if r.is_ok() {
                // Do not pile up recipients on one envelope.
                let _ = s.cmd("RSET")?;
                *in_mail = false;
            }
            Ok(r)
        }
    }
}

fn nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

/// Ask the server about each name with VRFY, EXPN or RCPT TO.
///
/// A made-up name goes first: a server that says yes to it says yes to
/// everything, and the user is told so. Reconnects when the server hangs up.
#[allow(clippy::too_many_arguments)]
pub fn enumerate(
    t: &Target,
    method: EnumMethod,
    users: &[String],
    domain: &str,
    mail_from: &str,
    stop: &AtomicBool,
    log: Logger,
    emit: &dyn Fn(EnumEvent),
) {
    let done = match enumerate_inner(t, method, users, domain, mail_from, stop, log, emit) {
        Ok(found) if stop.load(Ordering::Relaxed) => Ok(format!("Stopped. {found} found so far.")),
        Ok(found) => Ok(format!("Finished: {found} of {} exist.", users.len())),
        Err(e) => Err(format!("User check stopped: {e}")),
    };
    emit(EnumEvent::Done(done));
}

#[allow(clippy::too_many_arguments)]
fn enumerate_inner(
    t: &Target,
    method: EnumMethod,
    users: &[String],
    domain: &str,
    mail_from: &str,
    stop: &AtomicBool,
    log: Logger,
    emit: &dyn Fn(EnumEvent),
) -> Result<usize> {
    let domain = domain.trim().trim_start_matches('@');
    let canary = format!("zz{:06x}", nonce() & 0xff_ffff);
    let mut smtp: Option<Smtp> = None;
    let mut in_mail = false;
    let mut found = 0;

    let names = std::iter::once((canary.as_str(), true)).chain(users.iter().map(|u| (u.as_str(), false)));
    for (user, is_canary) in names {
        let addr = if domain.is_empty() || user.contains('@') {
            user.to_string()
        } else {
            format!("{user}@{domain}")
        };
        let mut tries = 0;
        let reply = loop {
            if stop.load(Ordering::Relaxed) {
                return Ok(found);
            }
            let attempt = (|| {
                if smtp.is_none() {
                    let mut s = Smtp::open(t, log.clone())?;
                    if !t.user.is_empty() {
                        if let Auth::Failed(m) = s.auth(&t.user, &t.pass)? {
                            return Err(Error::Proto(format!("login failed: {m}")));
                        }
                    }
                    in_mail = false;
                    smtp = Some(s);
                }
                probe(smtp.as_mut().unwrap(), method, &addr, mail_from, &mut in_mail)
            })();
            match attempt {
                Ok(r) if r.code != 421 => break r,
                Err(e) if !e.is_fatal() => return Err(e),
                other => {
                    // 421 or a dropped connection: start over, a few times.
                    smtp = None;
                    tries += 1;
                    if tries >= 3 {
                        return Err(match other {
                            Err(e) => e,
                            Ok(r) => Error::Proto(format!("the server keeps hanging up: {}", r.describe())),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(700 * tries));
                }
            }
        };
        let verdict = classify(method, &reply)?;
        if is_canary {
            match verdict {
                Verdict::Exists => emit(EnumEvent::Note(format!(
                    "Careful: the server also said yes to the made-up name \"{canary}\", so a yes proves nothing here."
                ))),
                Verdict::Maybe => emit(EnumEvent::Note(format!(
                    "The server answers {} for a made-up name: it will not tell. Try another method.",
                    reply.code
                ))),
                _ => {}
            }
            continue;
        }
        if verdict == Verdict::Exists {
            found += 1;
        }
        emit(EnumEvent::Result(EnumHit { user: user.to_string(), verdict, reply: reply.describe() }));
    }
    if let Some(mut s) = smtp {
        let _ = s.cmd("QUIT");
    }
    Ok(found)
}

/// Does the server take mail from a foreign sender for a foreign recipient?
/// Only the envelope is tried; no message is sent.
pub fn relay_test(t: &Target, from: &str, to: &str, log: Logger) -> Result<(bool, String)> {
    let mut s = Smtp::open(t, log)?;
    let r = s.cmd(&format!("MAIL FROM:<{from}>"))?;
    if !r.is_ok() {
        let _ = s.cmd("QUIT");
        return Ok((false, format!("No relay: the sender was refused ({}).", r.describe())));
    }
    let r = s.cmd(&format!("RCPT TO:<{to}>"))?;
    let _ = s.cmd("RSET");
    let _ = s.cmd("QUIT");
    Ok(if r.is_ok() {
        (true, format!("Relay accepted: the server took {from} -> {to} ({}). No message was sent.", r.describe()))
    } else {
        (false, format!("No relay: the recipient was refused ({}).", r.describe()))
    })
}
