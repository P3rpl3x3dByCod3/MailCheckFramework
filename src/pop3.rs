//! POP3: log in, list, read.

use crate::net::{Conn, Error, Result};
use crate::{Auth, Security};

pub struct Status {
    pub ok: bool,
    pub text: String,
}

impl Status {
    pub fn is_ok(&self) -> bool {
        self.ok
    }
}

pub struct Pop3 {
    pub conn: Conn,
    /// The CAPA answer, one capability per entry (empty if CAPA is unknown).
    pub caps: Vec<String>,
}

impl Pop3 {
    pub fn start(mut conn: Conn, security: Security) -> Result<Pop3> {
        if security == Security::Tls {
            conn.start_tls()?;
        }
        let mut p = Pop3 { conn, caps: Vec::new() };
        let greeting = p.read_status()?;
        if !greeting.ok {
            return Err(Error::Proto(format!("the server greeted with -ERR {}", greeting.text)));
        }
        if security == Security::StartTls {
            let r = p.cmd("STLS")?;
            if !r.ok {
                return Err(Error::Proto(format!("STLS refused: {}", r.text)));
            }
            p.conn.start_tls()?;
        }
        if p.cmd("CAPA")?.ok {
            let body = p.read_multi()?;
            p.caps = String::from_utf8_lossy(&body).lines().map(str::to_string).collect();
        }
        Ok(p)
    }

    fn read_status(&mut self) -> Result<Status> {
        let l = self.conn.read_line()?;
        if let Some(t) = l.strip_prefix("+OK") {
            Ok(Status { ok: true, text: t.trim().to_string() })
        } else if let Some(t) = l.strip_prefix("-ERR") {
            Ok(Status { ok: false, text: t.trim().to_string() })
        } else {
            Err(Error::Proto(format!("not a POP3 answer: {l}")))
        }
    }

    pub fn cmd(&mut self, line: &str) -> Result<Status> {
        self.conn.send_line(line)?;
        self.read_status()
    }

    /// The lines up to the single dot, with CRLF line ends.
    fn read_multi(&mut self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            let line = self.conn.read_line_raw()?;
            if line == b"." {
                return Ok(out);
            }
            let line = if line.first() == Some(&b'.') { &line[1..] } else { &line[..] };
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }

    pub fn login(&mut self, user: &str, pass: &str) -> Result<Auth> {
        let r = self.cmd(&format!("USER {user}"))?;
        if !r.ok {
            return Ok(Auth::Failed(r.text));
        }
        let r = self.cmd(&format!("PASS {pass}"))?;
        Ok(if r.ok { Auth::Ok } else { Auth::Failed(r.text) })
    }

    /// Message numbers and sizes.
    pub fn list(&mut self) -> Result<Vec<(u32, u64)>> {
        let r = self.cmd("LIST")?;
        if !r.ok {
            return Err(Error::Proto(format!("LIST failed: {}", r.text)));
        }
        let body = self.read_multi()?;
        Ok(String::from_utf8_lossy(&body)
            .lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
            })
            .collect())
    }

    /// The headers of one message; None when the server has no TOP.
    pub fn top(&mut self, num: u32) -> Result<Option<Vec<u8>>> {
        self.conn.limit_log(1);
        let r = self.cmd(&format!("TOP {num} 0")).and_then(|r| {
            if r.ok { self.read_multi().map(Some) } else { Ok(None) }
        });
        self.conn.unlimit_log();
        r
    }

    /// One whole message.
    pub fn retr(&mut self, num: u32) -> Result<Vec<u8>> {
        self.conn.limit_log(40);
        let r = self.cmd(&format!("RETR {num}")).and_then(|r| {
            if r.ok {
                self.read_multi()
            } else {
                Err(Error::Proto(format!("RETR failed: {}", r.text)))
            }
        });
        self.conn.unlimit_log();
        r
    }
}
