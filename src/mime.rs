//! Reading messages (for display) and writing them (for sending).

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mail_parser::{Address, MessageParser, MimeHeaders};

use crate::Summary;

// ------------------------------------------------------------------ reading

pub struct Attachment {
    pub name: String,
    pub mime: String,
    pub data: Vec<u8>,
}

/// A message taken apart for display.
pub struct Parsed {
    pub from: String,
    pub to: String,
    pub subject: String,
    pub date: String,
    pub body: String,
    pub attachments: Vec<Attachment>,
    pub raw: Vec<u8>,
}

fn addresses(a: Option<&Address>) -> String {
    let Some(a) = a else { return String::new() };
    a.iter()
        .filter_map(|x| match (x.name(), x.address()) {
            (Some(n), Some(a)) => Some(format!("{n} <{a}>")),
            (None, Some(a)) => Some(a.to_string()),
            (Some(n), None) => Some(n.to_string()),
            (None, None) => None,
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// One line, no control characters: safe to put in a table cell.
fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// A row for the message list, from the header block of a message.
pub fn summary(num: u32, headers: &[u8], size: Option<u64>) -> Summary {
    let mut s = Summary { num, size, ..Default::default() };
    if let Some(m) = MessageParser::default().parse(headers) {
        s.from = one_line(&addresses(m.from()));
        s.subject = one_line(m.subject().unwrap_or(""));
        s.date = one_line(m.header_raw("Date").unwrap_or(""));
    }
    s
}

pub fn parse(raw: Vec<u8>) -> Parsed {
    let mut p = Parsed {
        from: String::new(),
        to: String::new(),
        subject: String::new(),
        date: String::new(),
        body: String::new(),
        attachments: Vec::new(),
        raw,
    };
    let Some(m) = MessageParser::default().parse(&p.raw[..]) else {
        p.body = String::from_utf8_lossy(&p.raw).into_owned();
        return p;
    };
    p.from = one_line(&addresses(m.from()));
    p.to = one_line(&addresses(m.to()));
    p.subject = one_line(m.subject().unwrap_or(""));
    p.date = one_line(m.header_raw("Date").unwrap_or(""));
    let bodies: Vec<String> =
        (0..m.text_body_count()).filter_map(|i| m.body_text(i).map(|b| b.into_owned())).collect();
    p.body = bodies.join("\n\n");
    for (i, part) in m.attachments().enumerate() {
        let mime = part
            .content_type()
            .map(|c| match c.subtype() {
                Some(sub) => format!("{}/{}", c.ctype(), sub),
                None => c.ctype().to_string(),
            })
            .unwrap_or_else(|| "application/octet-stream".to_string());
        let name = part
            .attachment_name()
            .map(str::to_string)
            .unwrap_or_else(|| if part.is_message() { format!("message{}.eml", i + 1) } else { format!("attachment{}", i + 1) });
        p.attachments.push(Attachment { name, mime, data: part.contents().to_vec() });
    }
    p
}

/// A file name that stays inside the folder it is saved to, whatever the
/// sender of the message put in it.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| if c.is_alphanumeric() || " .-_()+@".contains(c) { c } else { '_' })
        .take(150)
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').to_string();
    if cleaned.is_empty() { "attachment".to_string() } else { cleaned }
}

/// Write `data` into `dir` under a safe name; never overwrites a file.
pub fn save(dir: &Path, name: &str, data: &[u8]) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let name = safe_name(name);
    let mut n = 0;
    loop {
        let path = if n == 0 { dir.join(&name) } else { dir.join(format!("{n}_{name}")) };
        match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(data)?;
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => return Err(e),
        }
    }
}

// ------------------------------------------------------------------ writing

/// What the user typed into the "Send mail" form.
#[derive(Clone, Default)]
pub struct MailSpec {
    pub from: String,
    /// One or more addresses, separated by commas.
    pub to: String,
    pub subject: String,
    pub body: String,
    /// Paths of files to attach.
    pub attachments: Vec<String>,
}

/// `a@b` out of `Name <a@b>`.
pub fn addr_of(s: &str) -> String {
    let s = s.trim();
    match (s.rfind('<'), s.rfind('>')) {
        (Some(a), Some(b)) if a < b => s[a + 1..b].trim().to_string(),
        _ => s.to_string(),
    }
}

/// The bare addresses in a comma-separated list.
pub fn split_addrs(s: &str) -> Vec<String> {
    s.split([',', ';']).map(addr_of).filter(|a| !a.is_empty()).collect()
}

fn nonce() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

fn rfc2822_now() -> String {
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] =
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Days since 1970-01-01 to a calendar date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    let weekday = (days.rem_euclid(7) + 4) % 7;
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} +0000",
        DAYS[weekday as usize],
        day,
        MONTHS[(month - 1) as usize],
        year,
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Header text: as it is when plain ASCII, otherwise as UTF-8 encoded words.
fn encode_word(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    let mut words = Vec::new();
    let mut chunk = String::new();
    for ch in s.chars() {
        if chunk.len() + ch.len_utf8() > 39 {
            words.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
            chunk.clear();
        }
        chunk.push(ch);
    }
    words.push(format!("=?UTF-8?B?{}?=", B64.encode(&chunk)));
    words.join("\r\n ")
}

fn wrap64(data: &[u8]) -> String {
    let encoded = B64.encode(data);
    let mut out = String::with_capacity(encoded.len() + encoded.len() / 38 + 2);
    for chunk in encoded.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

fn text_part(body: &str) -> String {
    let start = body.trim_start().to_ascii_lowercase();
    let kind = if start.starts_with("<html") || start.starts_with("<!doctype html") { "html" } else { "plain" };
    let lines: Vec<&str> = body.lines().collect();
    if body.is_ascii() && lines.iter().all(|l| l.len() <= 990) {
        format!(
            "Content-Type: text/{kind}; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\n{}\r\n",
            lines.join("\r\n")
        )
    } else {
        format!(
            "Content-Type: text/{kind}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
            wrap64(body.as_bytes())
        )
    }
}

fn mime_type(name: &str) -> &'static str {
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "txt" | "log" | "md" => "text/plain",
        "htm" | "html" => "text/html",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "doc" => "application/msword",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "docm" => "application/vnd.ms-word.document.macroEnabled.12",
        "xls" => "application/vnd.ms-excel",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "xlsm" => "application/vnd.ms-excel.sheet.macroEnabled.12",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "rtf" => "application/rtf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "eml" => "message/rfc822",
        _ => "application/octet-stream",
    }
}

/// The finished message (CRLF line ends), attachments read from disk.
pub fn build(spec: &MailSpec, helo: &str) -> Result<Vec<u8>, String> {
    let clean = |s: &str| s.replace(['\r', '\n'], " ");
    let from_addr = addr_of(&spec.from);
    let domain = match from_addr.rsplit_once('@') {
        Some((_, d)) if !d.is_empty() => d.to_string(),
        _ if !helo.trim().is_empty() => helo.trim().to_string(),
        _ => "localhost".to_string(),
    };
    let mut msg = String::new();
    msg += &format!("From: {}\r\n", clean(&spec.from));
    msg += &format!("To: {}\r\n", clean(&spec.to));
    msg += &format!("Subject: {}\r\n", encode_word(&clean(&spec.subject)));
    msg += &format!("Date: {}\r\n", rfc2822_now());
    msg += &format!("Message-ID: <{:016x}@{}>\r\n", nonce(), clean(&domain));
    msg += "MIME-Version: 1.0\r\n";

    if spec.attachments.is_empty() {
        msg += &text_part(&spec.body);
        return Ok(msg.into_bytes());
    }

    let boundary = format!("=_mailprobe_{:016x}", nonce());
    msg += &format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n");
    msg += &format!("--{boundary}\r\n{}", text_part(&spec.body));
    for path in &spec.attachments {
        let data = fs::read(path).map_err(|e| format!("cannot read {path}: {e}"))?;
        let name = Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let ascii: String =
            name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' }).collect();
        let kind = mime_type(&name);
        msg += &format!("--{boundary}\r\n");
        msg += &format!("Content-Type: {kind}; name=\"{ascii}\"\r\n");
        msg += &format!("Content-Disposition: attachment; filename=\"{ascii}\"");
        if !name.is_ascii() {
            let encoded: String = name
                .bytes()
                .map(|b| if b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_' { (b as char).to_string() } else { format!("%{b:02X}") })
                .collect();
            msg += &format!(";\r\n filename*=UTF-8''{encoded}");
        }
        msg += "\r\nContent-Transfer-Encoding: base64\r\n\r\n";
        msg += &wrap64(&data);
    }
    msg += &format!("--{boundary}--\r\n");
    Ok(msg.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_extracted() {
        assert_eq!(addr_of(" Bob <bob@x.htb> "), "bob@x.htb");
        assert_eq!(addr_of("bob@x.htb"), "bob@x.htb");
        assert_eq!(split_addrs("a@x, B <b@x>; c@x,"), ["a@x", "b@x", "c@x"]);
    }

    #[test]
    fn file_names_cannot_leave_the_folder() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\boot.ini"), "boot.ini");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("/"), "attachment");
        assert_eq!(safe_name("a\0b\nc.txt"), "a_b_c.txt");
    }

    #[test]
    fn built_message_reads_back() {
        let dir = std::env::temp_dir().join(format!("mailprobe-test-{:x}", nonce()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("note.bin");
        let payload: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
        fs::write(&file, &payload).unwrap();
        let spec = MailSpec {
            from: "Alice <alice@corp.htb>".into(),
            to: "bob@corp.htb".into(),
            subject: "Привет, Bob".into(),
            body: "line one\n.starts with a dot\nüber".into(),
            attachments: vec![file.to_string_lossy().into_owned()],
        };
        let raw = build(&spec, "x").unwrap();
        assert!(raw.windows(2).all(|w| w[1] != b'\n' || w[0] == b'\r'), "bare LF in message");
        let p = parse(raw);
        assert_eq!(p.from, "Alice <alice@corp.htb>");
        assert_eq!(p.to, "bob@corp.htb");
        assert_eq!(p.subject, "Привет, Bob");
        assert_eq!(p.body.trim_end(), "line one\n.starts with a dot\nüber");
        assert_eq!(p.attachments.len(), 1);
        assert_eq!(p.attachments[0].name, "note.bin");
        assert_eq!(p.attachments[0].data, payload);
        let saved = save(&dir, "../note.bin", b"x").unwrap();
        assert_eq!(saved, dir.join("1_note.bin"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn date_has_the_mail_format() {
        let d = rfc2822_now();
        assert!(d.ends_with("+0000") && d.len() == 31, "{d}");
    }
}
