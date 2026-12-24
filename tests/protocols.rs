//! The client against small fake SMTP, POP3 and IMAP servers on localhost,
//! in clear text, with STARTTLS and with TLS from the start.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use mailprobe::brute::{self, BruteCfg, BruteEvent};
use mailprobe::mime::{self, MailSpec};
use mailprobe::net::{Dir, no_log};
use mailprobe::session::{self, Cmd};
use mailprobe::smtp::{self, EnumEvent, EnumMethod, Verdict};
use mailprobe::{Auth, Client, Event, Proto, Security, Target};

const MSG1: &str = "From: Alice <alice@corp.htb>\r\nTo: bob@corp.htb\r\nSubject: VPN password\r\nDate: Mon, 01 Jan 2024 10:00:00 +0000\r\n\r\nHi Bob,\r\n.this line starts with a dot\r\nthe password is hunter2\r\n";
const MSG2: &str = "From: root@corp.htb\r\nTo: bob@corp.htb\r\nSubject: =?UTF-8?B?QmFja3VwIGtleSDwn5SR?=\r\nDate: Tue, 02 Jan 2024 11:30:00 +0000\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"XX\"\r\n\r\n--XX\r\nContent-Type: text/plain\r\n\r\nKey attached.\r\n--XX\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"../../id_rsa\"\r\nContent-Transfer-Encoding: base64\r\n\r\nU0VDUkVUIEtFWQ==\r\n--XX--\r\n";
const MESSAGES: [&str; 2] = [MSG1, MSG2];

// ------------------------------------------------------------ fake servers

enum Io {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

struct Peer {
    io: Option<Io>,
    buf: Vec<u8>,
}

impl Peer {
    fn is_tls(&self) -> bool {
        matches!(self.io, Some(Io::Tls(_)))
    }

    fn line_bytes(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Some(line);
            }
            let mut tmp = [0u8; 4096];
            let n = match self.io.as_mut()? {
                Io::Plain(s) => s.read(&mut tmp),
                Io::Tls(s) => s.read(&mut tmp),
            }
            .unwrap_or(0);
            if n == 0 {
                return None;
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn line(&mut self) -> Option<String> {
        self.line_bytes().map(|l| String::from_utf8_lossy(&l).into_owned())
    }

    fn send_raw(&mut self, data: &[u8]) {
        let _ = match self.io.as_mut() {
            Some(Io::Plain(s)) => s.write_all(data),
            Some(Io::Tls(s)) => s.write_all(data),
            None => Ok(()),
        };
    }

    fn send(&mut self, line: &str) {
        self.send_raw(format!("{line}\r\n").as_bytes());
    }

    fn upgrade(&mut self) {
        let Some(Io::Plain(tcp)) = self.io.take() else { panic!("already TLS") };
        let conn = ServerConnection::new(server_cfg()).unwrap();
        self.io = Some(Io::Tls(Box::new(StreamOwned::new(conn, tcp))));
        self.buf.clear();
    }
}

fn server_cfg() -> Arc<ServerConfig> {
    static CFG: OnceLock<Arc<ServerConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        let ck = rcgen::generate_simple_self_signed(vec!["mail.corp.htb".to_string()]).unwrap();
        let cert = ck.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        Arc::new(cfg)
    })
    .clone()
}

#[derive(Clone, Default)]
struct Opts {
    /// TLS from the first byte.
    tls: bool,
    /// SMTP offers AUTH LOGIN only.
    login_only: bool,
    /// SMTP says yes to every name.
    accept_all: bool,
    /// SMTP hangs up with 421 after this many refusals (0 = never).
    max_errors: usize,
    /// POP3 / IMAP hang up without a word after this many bad logins.
    drop_after_fails: usize,
}

#[derive(Default)]
struct State {
    mails: Mutex<Vec<Vec<u8>>>,
    conns: AtomicUsize,
    logins: AtomicUsize,
}

fn valid(user: &str, pass: &str) -> bool {
    (user, pass) == ("admin", "s3cret") || (user, pass) == ("bob", "pa\"ss\\word")
}

fn serve(proto: Proto, opts: Opts) -> (u16, Arc<State>) {
    serve_on(proto, opts, 0)
}

fn serve_on(proto: Proto, opts: Opts, port: u16) -> (u16, Arc<State>) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(State::default());
    let st = state.clone();
    thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            let (o, st) = (opts.clone(), st.clone());
            thread::spawn(move || {
                st.conns.fetch_add(1, Ordering::Relaxed);
                let mut p = Peer { io: Some(Io::Plain(tcp)), buf: Vec::new() };
                if o.tls {
                    p.upgrade();
                }
                match proto {
                    Proto::Smtp => fake_smtp(p, &o, &st),
                    Proto::Pop3 => fake_pop3(p, &o, &st),
                    Proto::Imap => fake_imap(p, &o, &st),
                };
            });
        }
    });
    (port, state)
}

fn fake_smtp(mut p: Peer, o: &Opts, st: &State) -> Option<()> {
    let users = ["root", "admin", "bob"];
    let known = |a: &str| {
        let a = a.trim().trim_matches(['<', '>']);
        let local = a.split('@').next().unwrap_or("");
        o.accept_all || (users.contains(&local) && (!a.contains('@') || a.ends_with("@corp.htb")))
    };
    let mut errors = 0;
    p.send("220 mail.corp.htb ESMTP ready");
    loop {
        let l = p.line()?;
        let up = l.to_ascii_uppercase();
        let reply: String = if up.starts_with("EHLO") {
            p.send("250-mail.corp.htb");
            if !p.is_tls() {
                p.send("250-STARTTLS");
            }
            p.send(if o.login_only { "250-AUTH LOGIN" } else { "250-AUTH PLAIN LOGIN" });
            "250 VRFY".into()
        } else if up == "STARTTLS" {
            p.send("220 go ahead");
            p.upgrade();
            continue;
        } else if up.starts_with("AUTH PLAIN ") {
            st.logins.fetch_add(1, Ordering::Relaxed);
            let dec = B64.decode(&l[11..]).unwrap_or_default();
            let parts: Vec<&[u8]> = dec.split(|&b| b == 0).collect();
            let ok = parts.len() == 3
                && valid(&String::from_utf8_lossy(parts[1]), &String::from_utf8_lossy(parts[2]));
            if ok { "235 2.7.0 ok".into() } else { "535 5.7.8 authentication failed".into() }
        } else if up == "AUTH LOGIN" {
            st.logins.fetch_add(1, Ordering::Relaxed);
            p.send("334 VXNlcm5hbWU6");
            let u = B64.decode(p.line()?).unwrap_or_default();
            p.send("334 UGFzc3dvcmQ6");
            let pw = B64.decode(p.line()?).unwrap_or_default();
            if valid(&String::from_utf8_lossy(&u), &String::from_utf8_lossy(&pw)) {
                "235 2.7.0 ok".into()
            } else {
                "535 5.7.8 authentication failed".into()
            }
        } else if up.starts_with("VRFY ") {
            if known(&l[5..]) { "250 2.1.5 ok".into() } else { "550 5.1.1 unknown user".into() }
        } else if up.starts_with("EXPN") {
            "502 5.5.1 not implemented".into()
        } else if up.starts_with("MAIL FROM:") {
            "250 2.1.0 ok".into()
        } else if up.starts_with("RCPT TO:") {
            let a = &l[8..];
            if a.contains('@') && !a.contains("@corp.htb") && !o.accept_all {
                "554 5.7.1 relay access denied".into()
            } else if known(a) {
                "250 2.1.5 ok".into()
            } else {
                "550 5.1.1 unknown user".into()
            }
        } else if up == "DATA" {
            p.send("354 end with a dot");
            let mut msg = Vec::new();
            loop {
                let line = p.line_bytes()?;
                if line == b"." {
                    break;
                }
                msg.extend_from_slice(if line.first() == Some(&b'.') { &line[1..] } else { &line });
                msg.extend_from_slice(b"\r\n");
            }
            st.mails.lock().unwrap().push(msg);
            "250 2.0.0 queued as 1".into()
        } else if up == "RSET" || up == "NOOP" {
            "250 ok".into()
        } else if up == "QUIT" {
            p.send("221 bye");
            return None;
        } else {
            "500 5.5.2 unknown command".into()
        };
        if reply.starts_with('5') {
            errors += 1;
            if o.max_errors > 0 && errors >= o.max_errors {
                p.send("421 4.7.0 too many errors");
                return None;
            }
        }
        p.send(&reply);
    }
}

fn fake_pop3(mut p: Peer, o: &Opts, st: &State) -> Option<()> {
    let (mut user, mut authed, mut fails) = (String::new(), false, 0);
    p.send("+OK POP3 ready");
    loop {
        let l = p.line()?;
        let (cmd, arg) = l.split_once(' ').unwrap_or((&l, ""));
        match cmd.to_ascii_uppercase().as_str() {
            "CAPA" => p.send("+OK\r\nUSER\r\nTOP\r\nSTLS\r\n."),
            "STLS" => {
                p.send("+OK begin TLS");
                p.upgrade();
            }
            "USER" => {
                user = arg.to_string();
                p.send("+OK");
            }
            "PASS" => {
                st.logins.fetch_add(1, Ordering::Relaxed);
                if valid(&user, arg) {
                    authed = true;
                    p.send("+OK logged in");
                } else {
                    fails += 1;
                    if o.drop_after_fails > 0 && fails >= o.drop_after_fails {
                        return None;
                    }
                    p.send("-ERR [AUTH] authentication failed");
                }
            }
            "QUIT" => {
                p.send("+OK bye");
                return None;
            }
            _ if !authed => p.send("-ERR log in first"),
            "LIST" => {
                p.send("+OK 2 messages");
                for (i, m) in MESSAGES.iter().enumerate() {
                    p.send(&format!("{} {}", i + 1, m.len()));
                }
                p.send(".");
            }
            "TOP" | "RETR" => {
                let n: usize = arg.split(' ').next().unwrap_or("").parse().unwrap_or(0);
                let Some(m) = n.checked_sub(1).and_then(|i| MESSAGES.get(i)) else {
                    p.send("-ERR no such message");
                    continue;
                };
                let text = if cmd.eq_ignore_ascii_case("TOP") { m.split_once("\r\n\r\n").unwrap().0 } else { m };
                p.send("+OK");
                for line in text.trim_end_matches("\r\n").split("\r\n") {
                    p.send(&if line.starts_with('.') { format!(".{line}") } else { line.to_string() });
                }
                p.send(".");
            }
            _ => p.send("-ERR unknown command"),
        }
    }
}

/// Two IMAP words: quoted strings (with escapes) or atoms.
fn imap_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c == ' ' {
            chars.next();
        } else if c == '"' {
            chars.next();
            let mut w = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => w.push(chars.next().unwrap_or('\\')),
                    '"' => break,
                    _ => w.push(c),
                }
            }
            out.push(w);
        } else {
            let mut w = String::new();
            while let Some(&c) = chars.peek() {
                if c == ' ' {
                    break;
                }
                w.push(c);
                chars.next();
            }
            out.push(w);
        }
    }
    out
}

fn fake_imap(mut p: Peer, o: &Opts, st: &State) -> Option<()> {
    let (mut authed, mut fails) = (false, 0);
    p.send("* OK IMAP4rev1 ready");
    loop {
        let l = p.line()?;
        let mut it = l.splitn(3, ' ');
        let (tag, cmd, arg) = (it.next()?, it.next().unwrap_or("").to_ascii_uppercase(), it.next().unwrap_or(""));
        match cmd.as_str() {
            "CAPABILITY" => {
                p.send("* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN");
                p.send(&format!("{tag} OK done"));
            }
            "NOOP" => p.send(&format!("{tag} OK NOOP done")),
            "STARTTLS" => {
                p.send(&format!("{tag} OK begin TLS"));
                p.upgrade();
            }
            "LOGIN" => {
                st.logins.fetch_add(1, Ordering::Relaxed);
                let w = imap_words(arg);
                if w.len() == 2 && valid(&w[0], &w[1]) {
                    authed = true;
                    p.send(&format!("{tag} OK logged in"));
                } else {
                    fails += 1;
                    if o.drop_after_fails > 0 && fails >= o.drop_after_fails {
                        return None;
                    }
                    p.send(&format!("{tag} NO [AUTHENTICATIONFAILED] invalid credentials"));
                }
            }
            "LOGOUT" => {
                p.send("* BYE");
                p.send(&format!("{tag} OK bye"));
                return None;
            }
            _ if !authed => p.send(&format!("{tag} BAD log in first")),
            "LIST" => {
                p.send("* LIST (\\HasNoChildren) \"/\" \"INBOX\"");
                p.send("* LIST (\\Noselect \\HasChildren) \"/\" \"Archive\"");
                p.send("* LIST (\\HasNoChildren) \"/\" \"Sent \\\"old\\\" Items\"");
                p.send("* LIST (\\HasNoChildren) \"/\" Trash");
                p.send("* LIST () \"/\" {6}\r\nDrafts");
                p.send(&format!("{tag} OK LIST done"));
            }
            "SELECT" => {
                let name = imap_words(arg).into_iter().next().unwrap_or_default();
                if name == "INBOX" {
                    p.send("* 2 EXISTS");
                    p.send("* 0 RECENT");
                    p.send(&format!("{tag} OK [READ-WRITE] SELECT done"));
                } else if name == "Trash" {
                    p.send("* 0 EXISTS");
                    p.send(&format!("{tag} OK [READ-WRITE] SELECT done"));
                } else {
                    p.send(&format!("{tag} NO no such mailbox"));
                }
            }
            "FETCH" => {
                let (range, what) = arg.split_once(' ').unwrap_or((arg, ""));
                let (a, b) = range.split_once(':').unwrap_or((range, range));
                let (a, b): (usize, usize) = (a.parse().unwrap_or(0), b.parse().unwrap_or(0));
                for n in a..=b {
                    let Some(m) = n.checked_sub(1).and_then(|i| MESSAGES.get(i)) else { continue };
                    if what.contains("HEADER.FIELDS") {
                        let head = format!("{}\r\n\r\n", m.split_once("\r\n\r\n").unwrap().0);
                        p.send(&format!(
                            "* {n} FETCH (RFC822.SIZE {} BODY[HEADER.FIELDS (FROM SUBJECT DATE)] {{{}}}",
                            m.len(),
                            head.len()
                        ));
                        p.send_raw(head.as_bytes());
                        p.send(")");
                    } else {
                        p.send(&format!("* {n} FETCH (BODY[] {{{}}}", m.len()));
                        p.send_raw(m.as_bytes());
                        p.send(")");
                    }
                }
                p.send(&format!("{tag} OK FETCH done"));
            }
            _ => p.send(&format!("{tag} BAD unknown command")),
        }
    }
}

// ------------------------------------------------------------------ helpers

fn target(proto: Proto, port: u16, security: Security) -> Target {
    Target {
        proto,
        host: "127.0.0.1".into(),
        port,
        security,
        user: String::new(),
        pass: String::new(),
        timeout: Duration::from_secs(5),
        helo: "x".into(),
    }
}

/// A logger that keeps the lines, to look at what went over the wire.
fn recorder() -> (mailprobe::net::Logger, Arc<Mutex<Vec<(Dir, String)>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let l = lines.clone();
    (Arc::new(move |d, s: &str| l.lock().unwrap().push((d, s.to_string()))), lines)
}

fn all_three_ways(proto: Proto, mut check: impl FnMut(Target, Arc<State>)) {
    for security in [Security::Plain, Security::StartTls, Security::Tls] {
        let (port, st) = serve(proto, Opts { tls: security == Security::Tls, ..Default::default() });
        check(target(proto, port, security), st);
    }
}

// -------------------------------------------------------------------- SMTP

#[test]
fn smtp_sends_a_message_over_every_kind_of_connection() {
    all_three_ways(Proto::Smtp, |t, st| {
        let (log, lines) = recorder();
        let mut c = Client::open(&t, log).unwrap();
        assert_eq!(c.conn().is_tls(), t.security != Security::Plain);
        assert!(c.caps().iter().any(|l| l.starts_with("AUTH")), "{:?}", c.caps());
        assert_eq!(c.login("admin", "wrong").unwrap(), Auth::Failed("535 5.7.8 authentication failed".into()));
        assert_eq!(c.login("admin", "s3cret").unwrap(), Auth::Ok);

        let spec = MailSpec {
            from: "IT Support <it@corp.htb>".into(),
            to: "bob@corp.htb, nobody@corp.htb".into(),
            subject: "please read".into(),
            body: "first\n.dot line\n..two dots\nlast".into(),
            attachments: vec![],
        };
        let msg = mime::build(&spec, "x").unwrap();
        let Client::Smtp(s) = &mut c else { panic!() };
        let r = s.send_mail("it@corp.htb", &mime::split_addrs(&spec.to), &msg).unwrap();
        assert_eq!(r.reply.code, 250);
        assert_eq!(r.refused, ["nobody@corp.htb (550 5.1.1 unknown user)"]);
        assert_eq!(st.mails.lock().unwrap()[0], msg, "the server got a different message");

        let lines = lines.lock().unwrap();
        let sent: Vec<&str> = lines.iter().filter(|(d, _)| *d == Dir::Out).map(|(_, s)| s.as_str()).collect();
        assert!(sent.contains(&"MAIL FROM:<it@corp.htb>") && sent.contains(&"RCPT TO:<nobody@corp.htb>"));
        if t.security != Security::Plain {
            assert!(lines.iter().any(|(d, s)| *d == Dir::Note && s.contains("mail.corp.htb")), "no certificate names in the log");
        }
    });
}

#[test]
fn smtp_uses_auth_login_when_plain_is_not_offered() {
    let (port, _) = serve(Proto::Smtp, Opts { login_only: true, ..Default::default() });
    let (log, lines) = recorder();
    let mut c = Client::open(&target(Proto::Smtp, port, Security::Plain), log).unwrap();
    assert_eq!(c.login("admin", "s3cret").unwrap(), Auth::Ok);
    assert!(lines.lock().unwrap().iter().any(|(_, s)| s == "AUTH LOGIN"));
    let mut c = Client::open(&target(Proto::Smtp, port, Security::Plain), no_log()).unwrap();
    assert!(matches!(c.login("admin", "nope").unwrap(), Auth::Failed(_)));
}

#[test]
fn smtp_send_fails_cleanly_when_nobody_is_accepted() {
    let (port, st) = serve(Proto::Smtp, Opts::default());
    let mut s = smtp::Smtp::open(&target(Proto::Smtp, port, Security::Plain), no_log()).unwrap();
    let e = s.send_mail("a@corp.htb", &["ghost@corp.htb".to_string()], b"Subject: x\r\n\r\nx\r\n").unwrap_err();
    assert!(e.to_string().contains("550"), "{e}");
    assert!(!e.is_fatal());
    // The connection is still usable.
    assert_eq!(s.cmd("NOOP").unwrap().code, 250);
    assert!(st.mails.lock().unwrap().is_empty());
}

fn run_enum(t: &Target, method: EnumMethod, users: &[&str], domain: &str) -> (Vec<(String, Verdict)>, Vec<String>, String) {
    let users: Vec<String> = users.iter().map(|s| s.to_string()).collect();
    let out = Mutex::new((Vec::new(), Vec::new(), String::new()));
    smtp::enumerate(t, method, &users, domain, "", &AtomicBool::new(false), no_log(), &|ev| {
        let mut o = out.lock().unwrap();
        match ev {
            EnumEvent::Result(h) => o.0.push((h.user, h.verdict)),
            EnumEvent::Note(n) => o.1.push(n),
            EnumEvent::Done(d) => o.2 = d.unwrap_or_else(|e| e),
        }
    });
    out.into_inner().unwrap()
}

#[test]
fn smtp_user_check_with_vrfy_survives_the_server_hanging_up() {
    let (port, st) = serve(Proto::Smtp, Opts { max_errors: 3, ..Default::default() });
    let t = target(Proto::Smtp, port, Security::Plain);
    let (rows, notes, done) = run_enum(&t, EnumMethod::Vrfy, &["a", "root", "b", "c", "admin", "d", "e", "bob", "f"], "");
    let found: Vec<&str> = rows.iter().filter(|r| r.1 == Verdict::Exists).map(|r| r.0.as_str()).collect();
    assert_eq!(found, ["root", "admin", "bob"]);
    assert_eq!(rows.len(), 9, "every name gets one row");
    assert!(rows.iter().filter(|r| r.1 == Verdict::No).count() == 6);
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(done, "Finished: 3 of 9 exist.");
    assert!(st.conns.load(Ordering::Relaxed) > 1, "the server hung up, so there must be more than one connection");
}

#[test]
fn smtp_user_check_with_rcpt_and_a_domain() {
    let (port, _) = serve(Proto::Smtp, Opts::default());
    let t = target(Proto::Smtp, port, Security::StartTls);
    let (rows, _, _) = run_enum(&t, EnumMethod::Rcpt, &["root", "ghost", "bob@corp.htb", "bob@other.htb"], "corp.htb");
    let verdicts: Vec<Verdict> = rows.iter().map(|r| r.1).collect();
    assert_eq!(verdicts, [Verdict::Exists, Verdict::No, Verdict::Exists, Verdict::No]);
}

#[test]
fn smtp_user_check_reports_what_cannot_be_trusted_or_used() {
    let (port, _) = serve(Proto::Smtp, Opts { accept_all: true, ..Default::default() });
    let t = target(Proto::Smtp, port, Security::Plain);
    let (rows, notes, _) = run_enum(&t, EnumMethod::Rcpt, &["anyone"], "");
    assert_eq!(rows[0].1, Verdict::Exists);
    assert!(notes.len() == 1 && notes[0].contains("made-up name"), "{notes:?}");

    let (port, _) = serve(Proto::Smtp, Opts::default());
    let t = target(Proto::Smtp, port, Security::Plain);
    let (rows, _, done) = run_enum(&t, EnumMethod::Expn, &["root"], "");
    assert!(rows.is_empty());
    assert!(done.contains("does not allow EXPN") && done.contains("502"), "{done}");

    let (rows, _, done) = run_enum(&target(Proto::Smtp, 1, Security::Plain), EnumMethod::Vrfy, &["root"], "");
    assert!(rows.is_empty() && done.contains("cannot connect"), "{done}");
}

#[test]
fn smtp_relay_check() {
    let (port, st) = serve(Proto::Smtp, Opts::default());
    let (open, text) = smtp::relay_test(&target(Proto::Smtp, port, Security::Plain), "a@evil.test", "b@far.test", no_log()).unwrap();
    assert!(!open && text.contains("554"), "{text}");
    let (port2, _) = serve(Proto::Smtp, Opts { accept_all: true, ..Default::default() });
    let (open, _) = smtp::relay_test(&target(Proto::Smtp, port2, Security::Plain), "a@evil.test", "b@far.test", no_log()).unwrap();
    assert!(open);
    assert!(st.mails.lock().unwrap().is_empty(), "the check must not send mail");
}

// -------------------------------------------------------------------- POP3

#[test]
fn pop3_lists_and_reads_over_every_kind_of_connection() {
    all_three_ways(Proto::Pop3, |t, _| {
        let mut c = Client::open(&t, no_log()).unwrap();
        assert_eq!(c.caps(), ["USER", "TOP", "STLS"]);
        assert!(matches!(c.login("admin", "bad").unwrap(), Auth::Failed(_)));
        assert_eq!(c.login("admin", "s3cret").unwrap(), Auth::Ok);
        let Client::Pop3(p) = &mut c else { panic!() };
        assert_eq!(p.list().unwrap(), [(1, MSG1.len() as u64), (2, MSG2.len() as u64)]);
        let s = mime::summary(2, &p.top(2).unwrap().unwrap(), None);
        assert_eq!((s.from.as_str(), s.subject.as_str()), ("root@corp.htb", "Backup key 🔑"));
        assert_eq!(p.retr(1).unwrap(), MSG1.as_bytes(), "the leading dot must come back as one dot");
        assert!(p.retr(9).unwrap_err().to_string().contains("no such message"));
        let m = mime::parse(p.retr(2).unwrap());
        assert_eq!(m.body.trim(), "Key attached.");
        assert_eq!(m.attachments[0].data, b"SECRET KEY");
        assert_eq!(mime::safe_name(&m.attachments[0].name), "id_rsa");
    });
}

// -------------------------------------------------------------------- IMAP

#[test]
fn imap_lists_and_reads_over_every_kind_of_connection() {
    all_three_ways(Proto::Imap, |t, _| {
        let mut c = Client::open(&t, no_log()).unwrap();
        assert!(c.caps().contains(&"IMAP4rev1".to_string()));
        assert!(matches!(c.login("bob", "pa\"ss\\wor").unwrap(), Auth::Failed(_)));
        assert_eq!(c.login("bob", "pa\"ss\\word").unwrap(), Auth::Ok, "quoting of the password");
        let Client::Imap(i) = &mut c else { panic!() };
        assert_eq!(i.folders().unwrap(), ["INBOX", "Sent \"old\" Items", "Trash", "Drafts"]);
        assert_eq!(i.select("Trash").unwrap(), 0);
        assert!(i.summaries(0, 500).unwrap().is_empty());
        assert!(i.select("Nope").unwrap_err().to_string().contains("no such mailbox"));
        assert_eq!(i.select("INBOX").unwrap(), 2);
        let list = i.summaries(2, 500).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].from, "Alice <alice@corp.htb>");
        assert_eq!(list[0].subject, "VPN password");
        assert_eq!(list[0].date, "Mon, 01 Jan 2024 10:00:00 +0000");
        assert_eq!(list[1].size, Some(MSG2.len() as u64));
        assert_eq!(i.summaries(2, 1).unwrap().len(), 1, "only the newest one");
        assert_eq!(i.fetch(1).unwrap(), MSG1.as_bytes());
        assert_eq!(i.fetch(2).unwrap(), MSG2.as_bytes());
        // A command after a literal still lines up.
        assert!(i.cmd("NOOP").unwrap().is_ok());
    });
}

// ------------------------------------------------------------- brute force

fn run_brute(t: Target, users: &[&str], passwords: &[&str], threads: usize, first: bool) -> (Vec<(String, String)>, Vec<String>, usize) {
    let (tx, rx) = mpsc::channel();
    let cfg = BruteCfg {
        target: t,
        users: users.iter().map(|s| s.to_string()).collect(),
        passwords: passwords.iter().map(|s| s.to_string()).collect(),
        threads,
        stop_on_first: first,
    };
    brute::run(cfg, Arc::new(AtomicBool::new(false)), Arc::new(move |e| tx.send(e).unwrap()));
    let (mut hits, mut notes, mut done) = (Vec::new(), Vec::new(), 0);
    for e in rx.try_iter() {
        match e {
            BruteEvent::Hit { user, pass } => hits.push((user, pass)),
            BruteEvent::Note(n) => notes.push(n),
            BruteEvent::Progress { done: d, .. } => done = done.max(d),
            BruteEvent::Done => {}
        }
    }
    hits.sort();
    (hits, notes, done)
}

#[test]
fn brute_force_finds_the_logins_on_all_three_protocols() {
    let passwords = ["123456", "password", "s3cret", "letmein", "pa\"ss\\word", "qwerty"];
    for proto in [Proto::Smtp, Proto::Pop3, Proto::Imap] {
        for security in [Security::Plain, Security::StartTls] {
            let (port, st) = serve(proto, Opts::default());
            let (hits, notes, done) = run_brute(target(proto, port, security), &["root", "admin", "bob"], &passwords, 4, false);
            let want = vec![("admin".to_string(), "s3cret".to_string()), ("bob".to_string(), "pa\"ss\\word".to_string())];
            assert_eq!(hits, want, "{proto:?} {security:?}");
            assert!(notes.is_empty(), "{notes:?}");
            assert_eq!(done, 18);
            assert!(st.logins.load(Ordering::Relaxed) <= 18);
        }
    }
}

#[test]
fn brute_force_keeps_going_when_the_server_drops_the_connection() {
    for proto in [Proto::Pop3, Proto::Imap] {
        let (port, st) = serve(proto, Opts { drop_after_fails: 2, ..Default::default() });
        let passwords = ["a", "b", "c", "d", "e", "s3cret", "f"];
        let (hits, notes, _) = run_brute(target(proto, port, Security::Plain), &["admin"], &passwords, 1, false);
        assert_eq!(hits, [("admin".to_string(), "s3cret".to_string())], "{proto:?}");
        assert!(notes.is_empty(), "{notes:?}");
        assert!(st.conns.load(Ordering::Relaxed) >= 3);
    }
}

#[test]
fn brute_force_stops_at_the_first_login_and_gives_up_on_a_dead_port() {
    let (port, st) = serve(Proto::Imap, Opts::default());
    let passwords: Vec<String> = (0..200).map(|i| format!("pw{i}")).collect();
    let mut passwords: Vec<&str> = passwords.iter().map(String::as_str).collect();
    passwords.insert(3, "s3cret");
    let (hits, _, done) = run_brute(target(Proto::Imap, port, Security::Plain), &["admin", "root"], &passwords, 2, true);
    assert_eq!(hits.len(), 1);
    assert!(done < 50 && st.logins.load(Ordering::Relaxed) < 50, "it went on after the hit: {done}");

    let started = Instant::now();
    let (hits, notes, _) = run_brute(target(Proto::Pop3, 1, Security::Plain), &["admin"], &passwords, 4, false);
    assert!(hits.is_empty());
    assert!(notes.iter().any(|n| n.contains("Giving up")), "{notes:?}");
    assert!(started.elapsed() < Duration::from_secs(20));
}

// ----------------------------------------------------------------- session

struct Events(mpsc::Receiver<Event>, Vec<String>);

impl Events {
    /// Wait for an event that `pick` accepts; log lines are kept on the side.
    fn wait<T>(&mut self, what: &str, mut pick: impl FnMut(&Event) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let ev = self.0.recv_timeout(left).unwrap_or_else(|_| panic!("no event: {what}\nlog: {:#?}", self.1));
            match &ev {
                Event::Log(d, s) => self.1.push(format!("{d:?} {s}")),
                Event::Failure(s) => self.1.push(format!("Failure {s}")),
                _ => {}
            }
            if let Some(v) = pick(&ev) {
                return v;
            }
        }
    }

    fn wait_log(&mut self, needle: &str) {
        if self.1.iter().any(|l| l.contains(needle)) {
            return;
        }
        self.wait(needle, |e| matches!(e, Event::Log(_, s) if s.contains(needle)).then_some(()));
    }
}

fn start_session() -> (session::Handle, Events) {
    let (tx, rx) = mpsc::channel();
    let tx = Mutex::new(tx);
    let handle = session::spawn(Arc::new(move |e| {
        let _ = tx.lock().unwrap().send(e);
    }));
    (handle, Events(rx, Vec::new()))
}

#[test]
fn session_shows_an_imap_mailbox_and_takes_typed_commands() {
    let (port, _) = serve(Proto::Imap, Opts::default());
    let (h, mut ev) = start_session();
    let mut t = target(Proto::Imap, port, Security::StartTls);
    (t.user, t.pass) = ("admin".into(), "s3cret".into());
    h.send(Cmd::Connect(t));
    ev.wait("connected", |e| matches!(e, Event::Connected { .. }).then_some(()));
    ev.wait("logged in", |e| matches!(e, Event::LoggedIn).then_some(()));
    let folders = ev.wait("folders", |e| if let Event::Folders(f) = e { Some(f.clone()) } else { None });
    assert_eq!(folders.len(), 4);
    let (folder, total, n) = ev.wait("mailbox", |e| {
        if let Event::Mailbox { folder, total, list } = e { Some((folder.clone(), *total, list.len())) } else { None }
    });
    assert_eq!((folder.as_str(), total, n), ("INBOX", 2, 2));

    h.send(Cmd::Fetch(1));
    let raw = ev.wait("message", |e| if let Event::Message { num: 1, raw } = e { Some(raw.clone()) } else { None });
    assert_eq!(raw, MSG1.as_bytes());

    h.send(Cmd::OpenFolder("Trash".into()));
    let total = ev.wait("trash", |e| if let Event::Mailbox { total, .. } = e { Some(*total) } else { None });
    assert_eq!(total, 0);

    h.send(Cmd::OpenFolder("Nope".into()));
    let why = ev.wait("failure", |e| if let Event::Failure(s) = e { Some(s.clone()) } else { None });
    assert!(why.contains("no such mailbox"), "{why}");

    // Still connected after that error: a typed line gets its answer.
    h.send(Cmd::Raw("zz9 NOOP".into()));
    ev.wait_log("zz9 OK NOOP done");

    h.send(Cmd::Disconnect);
    let why = ev.wait("disconnected", |e| if let Event::Disconnected(s) = e { Some(s.clone()) } else { None });
    assert_eq!(why, "Disconnected.");
    h.send(Cmd::Fetch(1));
    let why = ev.wait("not connected", |e| if let Event::Failure(s) = e { Some(s.clone()) } else { None });
    assert!(why.contains("Not connected"));
}

#[test]
fn session_reports_a_bad_login_and_a_later_good_one() {
    let (port, _) = serve(Proto::Pop3, Opts { tls: true, ..Default::default() });
    let (h, mut ev) = start_session();
    let mut t = target(Proto::Pop3, port, Security::Tls);
    (t.user, t.pass) = ("admin".into(), "wrong".into());
    h.send(Cmd::Connect(t));
    let why = ev.wait("failure", |e| if let Event::Failure(s) = e { Some(s.clone()) } else { None });
    assert!(why.starts_with("Login failed"), "{why}");
    h.send(Cmd::Login("admin".into(), "s3cret".into()));
    let list = ev.wait("mailbox", |e| if let Event::Mailbox { list, .. } = e { Some(list.clone()) } else { None });
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].subject, "Backup key 🔑");
    assert_eq!(list[0].size, Some(MSG1.len() as u64));
    h.send(Cmd::Fetch(2));
    ev.wait("message", |e| matches!(e, Event::Message { num: 2, .. }).then_some(()));
}

#[test]
fn session_sends_mail_by_itself_and_upgrades_a_typed_starttls() {
    let (port, st) = serve(Proto::Smtp, Opts::default());
    let (h, mut ev) = start_session();
    let mut t = target(Proto::Smtp, port, Security::Plain);
    (t.user, t.pass) = ("admin".into(), "s3cret".into());
    let spec = MailSpec {
        from: "admin@corp.htb".into(),
        to: "Bob <bob@corp.htb>".into(),
        subject: "hello".into(),
        body: "see you".into(),
        attachments: vec![],
    };
    // Not connected yet: sending connects and logs in first.
    h.send(Cmd::SendMail(t.clone(), spec.clone()));
    let status = ev.wait("sent", |e| if let Event::Status(s) = e { Some(s.clone()) } else { None });
    assert!(status.starts_with("Message sent: 250"), "{status}");
    assert_eq!(st.mails.lock().unwrap().len(), 1);

    // A second message goes over the same connection; a refused recipient is reported.
    let mut two = spec.clone();
    two.to = "bob@corp.htb, ghost@corp.htb".into();
    h.send(Cmd::SendMail(t.clone(), two));
    let why = ev.wait("sent again", |e| if let Event::Failure(s) = e { Some(s.clone()) } else { None });
    assert!(why.contains("not to everyone") && why.contains("ghost@corp.htb (550"), "{why}");
    assert_eq!(st.conns.load(Ordering::Relaxed), 1);

    // STARTTLS typed by hand switches to TLS, and the session goes on.
    h.send(Cmd::Raw("STARTTLS".into()));
    ev.wait_log("TLS on:");
    h.send(Cmd::Raw("EHLO again".into()));
    ev.wait_log("250 VRFY");
    h.send(Cmd::Raw("VRFY root".into()));
    ev.wait_log("250 2.1.5 ok");

    // The server says goodbye: the window is told.
    h.send(Cmd::Raw("QUIT".into()));
    let why = ev.wait("closed", |e| if let Event::Disconnected(s) = e { Some(s.clone()) } else { None });
    assert!(why.contains("closed"), "{why}");

    // A missing attachment is an error before anything is sent.
    let mut bad = spec;
    bad.attachments = vec!["/no/such/file.bin".into()];
    h.send(Cmd::SendMail(t, bad));
    let why = ev.wait("attachment", |e| if let Event::Failure(s) = e { Some(s.clone()) } else { None });
    assert!(why.contains("/no/such/file.bin"), "{why}");
    assert_eq!(st.mails.lock().unwrap().len(), 2);
}

#[test]
fn session_can_be_cut_while_it_waits_for_a_silent_server() {
    // A server that accepts and then says nothing.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let held: Vec<TcpStream> = listener.incoming().flatten().collect();
        drop(held);
    });
    let (h, mut ev) = start_session();
    let mut t = target(Proto::Smtp, port, Security::Plain);
    t.timeout = Duration::from_secs(60);
    h.send(Cmd::Connect(t));
    ev.wait_log("connected to");
    let started = Instant::now();
    h.abort();
    ev.wait("gave up", |e| matches!(e, Event::Disconnected(_)).then_some(()));
    assert!(started.elapsed() < Duration::from_secs(5));
}

// -------------------------------------------------------------- playground

/// Not a test: the fake servers on fixed ports, to try the window against.
///
///     cargo test --test protocols playground -- --ignored --nocapture
///     cargo run -- imap 127.0.0.1 2143 admin s3cret
///
/// Logins: admin / s3cret and bob / pa"ss\word. SMTP users: root, admin, bob
/// at corp.htb.
#[test]
#[ignore]
fn playground() {
    for (proto, port, tls) in [
        (Proto::Smtp, 2525, false),
        (Proto::Pop3, 2110, false),
        (Proto::Imap, 2143, false),
        (Proto::Smtp, 2465, true),
        (Proto::Pop3, 2995, true),
        (Proto::Imap, 2993, true),
    ] {
        serve_on(proto, Opts { tls, ..Default::default() }, port);
        println!("{} on 127.0.0.1:{port}{}", proto.name(), if tls { " (SSL/TLS)" } else { " (clear text and STARTTLS)" });
    }
    println!("Ctrl-C to stop.");
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

#[test]
fn wrong_encryption_setting_gets_a_hint() {
    // Clear text to a TLS port: the server waits for a handshake, we for a greeting.
    let (port, _) = serve(Proto::Imap, Opts { tls: true, ..Default::default() });
    let mut t = target(Proto::Imap, port, Security::Plain);
    t.timeout = Duration::from_millis(600);
    let e = Client::open(&t, no_log()).err().unwrap().to_string();
    assert!(e.contains("set Encryption to SSL/TLS"), "{e}");
    // TLS to a clear-text port.
    let (port, _) = serve(Proto::Pop3, Opts::default());
    let e = Client::open(&target(Proto::Pop3, port, Security::Tls), no_log()).err().unwrap().to_string();
    assert!(e.contains("set Encryption to None or STARTTLS"), "{e}");
}
