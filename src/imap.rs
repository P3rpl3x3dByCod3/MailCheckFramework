//! IMAP: log in, list folders, list and read messages.

use crate::net::{Conn, Error, Result};
use crate::{Auth, Security, Summary, mime};

/// One untagged answer. Literals (`{123}` + bytes) are kept apart; the
/// `{123}` marker stays in the text.
pub struct Untagged {
    pub text: String,
    pub literals: Vec<Vec<u8>>,
}

pub struct Response {
    pub untagged: Vec<Untagged>,
    /// OK, NO or BAD.
    pub status: String,
    pub text: String,
}

impl Response {
    pub fn is_ok(&self) -> bool {
        self.status == "OK"
    }
}

pub struct Imap {
    pub conn: Conn,
    pub caps: Vec<String>,
    tag: u32,
}

/// `"..."` with the two special characters escaped.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// The length in a trailing `{123}` or `{123+}`.
fn literal_len(line: &str) -> Option<usize> {
    let inner = line.strip_suffix('}')?;
    let open = inner.rfind('{')?;
    inner[open + 1..].trim_end_matches('+').parse().ok()
}

/// First token of `s` (quoted string or atom) and the rest.
fn take_token(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((i, ch)) = chars.next() {
            match ch {
                '\\' => out.push(chars.next()?.1),
                '"' => return Some((out, &rest[i + 1..])),
                _ => out.push(ch),
            }
        }
        None
    } else if s.is_empty() {
        None
    } else {
        let end = s.find(' ').unwrap_or(s.len());
        Some((s[..end].to_string(), &s[end..]))
    }
}

impl Imap {
    pub fn start(mut conn: Conn, security: Security) -> Result<Imap> {
        if security == Security::Tls {
            conn.start_tls()?;
        }
        let greeting = conn.read_line()?;
        let up = greeting.to_ascii_uppercase();
        if !(up.starts_with("* OK") || up.starts_with("* PREAUTH")) {
            return Err(Error::Proto(format!("not an IMAP greeting: {greeting}")));
        }
        let mut i = Imap { conn, caps: Vec::new(), tag: 0 };
        if security == Security::StartTls {
            let r = i.cmd("STARTTLS")?;
            if !r.is_ok() {
                return Err(Error::Proto(format!("STARTTLS refused: {} {}", r.status, r.text)));
            }
            i.conn.start_tls()?;
        }
        let r = i.cmd("CAPABILITY")?;
        for u in &r.untagged {
            if let Some(list) = u.text.strip_prefix("* CAPABILITY ") {
                i.caps = list.split_whitespace().map(str::to_string).collect();
            }
        }
        Ok(i)
    }

    /// A line, plus the literals it carries and the text after them.
    fn read_logical(&mut self) -> Result<Untagged> {
        let mut text = String::new();
        let mut literals = Vec::new();
        loop {
            let l = self.conn.read_line()?;
            let n = literal_len(&l);
            text.push_str(&l);
            match n {
                Some(n) => literals.push(self.conn.read_bytes(n)?),
                None => return Ok(Untagged { text, literals }),
            }
        }
    }

    /// Send a command with a fresh tag and collect everything up to its
    /// tagged answer.
    pub fn cmd(&mut self, command: &str) -> Result<Response> {
        self.tag += 1;
        let tag = format!("mp{}", self.tag);
        self.conn.send_line(&format!("{tag} {command}"))?;
        let prefix = format!("{tag} ");
        let mut untagged = Vec::new();
        loop {
            let u = self.read_logical()?;
            if let Some(rest) = u.text.strip_prefix(&prefix) {
                let (status, text) = rest.split_once(' ').unwrap_or((rest, ""));
                return Ok(Response {
                    untagged,
                    status: status.to_ascii_uppercase(),
                    text: text.to_string(),
                });
            }
            if u.text.starts_with('+') {
                return Err(Error::Proto(format!("the server wants more input: {}", u.text)));
            }
            untagged.push(u);
        }
    }

    fn cmd_ok(&mut self, command: &str) -> Result<Response> {
        let r = self.cmd(command)?;
        if r.is_ok() {
            Ok(r)
        } else {
            let verb = command.split_whitespace().next().unwrap_or("");
            Err(Error::Proto(format!("{verb} failed: {} {}", r.status, r.text)))
        }
    }

    pub fn login(&mut self, user: &str, pass: &str) -> Result<Auth> {
        let r = self.cmd(&format!("LOGIN {} {}", quote(user), quote(pass)))?;
        match r.status.as_str() {
            "OK" => Ok(Auth::Ok),
            "NO" => Ok(Auth::Failed(r.text)),
            _ => Err(Error::Proto(format!("login not possible: {} {}", r.status, r.text))),
        }
    }

    /// Names of the folders that can be opened.
    pub fn folders(&mut self) -> Result<Vec<String>> {
        let r = self.cmd_ok("LIST \"\" \"*\"")?;
        let mut out = Vec::new();
        for u in &r.untagged {
            let Some(rest) = u.text.strip_prefix("* LIST ") else { continue };
            let Some(close) = rest.find(')') else { continue };
            if rest[..close].to_ascii_lowercase().contains("\\noselect") {
                continue;
            }
            let Some((_delimiter, rest)) = take_token(&rest[close + 1..]) else { continue };
            let name = if rest.trim_start().starts_with('{') {
                u.literals.first().map(|l| String::from_utf8_lossy(l).into_owned())
            } else {
                take_token(rest).map(|(name, _)| name)
            };
            if let Some(name) = name {
                out.push(name);
            }
        }
        Ok(out)
    }

    /// Open a folder; returns how many messages it holds.
    pub fn select(&mut self, folder: &str) -> Result<u32> {
        let r = self.cmd_ok(&format!("SELECT {}", quote(folder)))?;
        let mut total = 0;
        for u in &r.untagged {
            let mut it = u.text.split_whitespace();
            if let (Some("*"), Some(n), Some(word)) = (it.next(), it.next(), it.next()) {
                if word.eq_ignore_ascii_case("EXISTS") {
                    total = n.parse().unwrap_or(0);
                }
            }
        }
        Ok(total)
    }

    /// Sender, subject and date of the newest `max` messages.
    pub fn summaries(&mut self, total: u32, max: u32) -> Result<Vec<Summary>> {
        if total == 0 {
            return Ok(Vec::new());
        }
        let first = total.saturating_sub(max.saturating_sub(1)).max(1);
        self.conn.limit_log(12);
        let r = self.cmd_ok(&format!(
            "FETCH {first}:{total} (RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])"
        ));
        self.conn.unlimit_log();
        let mut out = Vec::new();
        for u in &r?.untagged {
            let mut it = u.text.split_whitespace();
            let (Some("*"), Some(n), Some(word)) = (it.next(), it.next(), it.next()) else { continue };
            let (Ok(num), true) = (n.parse::<u32>(), word.eq_ignore_ascii_case("FETCH")) else { continue };
            let size = u
                .text
                .to_ascii_uppercase()
                .split_once("RFC822.SIZE ")
                .and_then(|(_, rest)| {
                    rest.split(|c: char| !c.is_ascii_digit()).next().and_then(|d| d.parse().ok())
                });
            let headers = u.literals.first().map(Vec::as_slice).unwrap_or(b"");
            out.push(mime::summary(num, headers, size));
        }
        out.sort_by_key(|s| s.num);
        Ok(out)
    }

    /// One whole message, without marking it as read.
    pub fn fetch(&mut self, num: u32) -> Result<Vec<u8>> {
        self.conn.limit_log(40);
        let r = self.cmd_ok(&format!("FETCH {num} (BODY.PEEK[])"));
        self.conn.unlimit_log();
        r?.untagged
            .into_iter()
            .find_map(|mut u| if u.literals.is_empty() { None } else { Some(u.literals.remove(0)) })
            .ok_or_else(|| Error::Proto(format!("the server sent no data for message {num}")))
    }
}
