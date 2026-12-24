//! TCP and TLS transport: a line reader plus a wire log.
//!
//! TLS is rustls with certificate checks switched off on purpose: lab and
//! CTF servers use self-signed certificates, and the certificate details are
//! printed to the log instead.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

/// Longest line (or run of bytes without a line end) accepted from a server.
const MAX_LINE: usize = 64 << 20;

#[derive(Debug)]
pub enum Error {
    /// The server closed the connection.
    Closed,
    Timeout,
    /// Could not reach the server at all.
    Connect(String),
    Io(io::Error),
    Tls(String),
    /// The server answered, but not with what the protocol step needs.
    Proto(String),
}

impl Error {
    /// After a fatal error the connection cannot be used any more.
    pub fn is_fatal(&self) -> bool {
        !matches!(self, Error::Proto(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Closed => write!(f, "connection closed by the server"),
            Error::Timeout => write!(f, "timed out waiting for the server"),
            Error::Connect(e) => write!(f, "{e}"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Tls(e) => write!(f, "TLS: {e}"),
            Error::Proto(e) => write!(f, "{e}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Who a log line comes from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    /// Sent by us.
    Out,
    /// Received from the server.
    In,
    /// A remark of the client itself.
    Note,
    Error,
}

pub type Logger = Arc<dyn Fn(Dir, &str) + Send + Sync>;

/// A logger that drops everything.
pub fn no_log() -> Logger {
    Arc::new(|_, _| {})
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ClientConnection, TcpStream>>),
    Gone,
}

pub struct Conn {
    stream: Stream,
    /// Received bytes that nobody has consumed yet.
    buf: Vec<u8>,
    host: String,
    timeout: Duration,
    log: Logger,
    /// How many more received lines go to the log; None = no limit.
    log_budget: Option<usize>,
    log_skipped: usize,
    /// The idle poll saw an unfinished line last time.
    partial_seen: bool,
}

fn map_io(e: io::Error) -> Error {
    use io::ErrorKind::*;
    match e.kind() {
        WouldBlock | TimedOut => Error::Timeout,
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe | NotConnected => {
            Error::Closed
        }
        _ => Error::Io(e),
    }
}

impl Conn {
    pub fn connect(host: &str, port: u16, timeout: Duration, log: Logger) -> Result<Conn> {
        let host = host.trim();
        let addrs = (host, port)
            .to_socket_addrs()
            .map_err(|e| Error::Connect(format!("cannot resolve {host}: {e}")))?;
        let mut last = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, timeout) {
                Ok(tcp) => {
                    let _ = tcp.set_nodelay(true);
                    let _ = tcp.set_write_timeout(Some(timeout));
                    log(Dir::Note, &format!("connected to {addr}"));
                    return Ok(Conn {
                        stream: Stream::Plain(tcp),
                        buf: Vec::new(),
                        host: host.to_string(),
                        timeout,
                        log,
                        log_budget: None,
                        log_skipped: 0,
                        partial_seen: false,
                    });
                }
                Err(e) => last = Some(e),
            }
        }
        Err(match last {
            Some(e) => Error::Connect(format!("cannot connect to {host}:{port}: {e}")),
            None => Error::Connect(format!("{host} has no address")),
        })
    }

    pub fn is_tls(&self) -> bool {
        matches!(self.stream, Stream::Tls(_))
    }

    /// A second handle on the socket, so that another thread can shut it down.
    pub fn socket(&self) -> Option<TcpStream> {
        match &self.stream {
            Stream::Plain(s) => s.try_clone().ok(),
            Stream::Tls(s) => s.sock.try_clone().ok(),
            Stream::Gone => None,
        }
    }

    /// How long to wait for the server from now on.
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }

    pub fn note(&self, text: &str) {
        (self.log)(Dir::Note, text);
    }

    /// Switch the connection to TLS (right after connecting, or after the
    /// server agreed to STARTTLS).
    pub fn start_tls(&mut self) -> Result<()> {
        let mut tcp = match std::mem::replace(&mut self.stream, Stream::Gone) {
            Stream::Plain(t) => t,
            other => {
                self.stream = other;
                return Err(Error::Proto("the connection is already encrypted".into()));
            }
        };
        // Anything received before the handshake is not part of the TLS session.
        self.buf.clear();
        let name = match ServerName::try_from(self.host.clone()) {
            Ok(n) => n,
            Err(_) => {
                let ip = tcp.peer_addr().map_err(map_io)?.ip();
                ServerName::IpAddress(ip.into())
            }
        };
        let mut tls =
            ClientConnection::new(tls_config(), name).map_err(|e| Error::Tls(e.to_string()))?;
        let _ = tcp.set_read_timeout(Some(self.timeout));
        while tls.is_handshaking() {
            tls.complete_io(&mut tcp)
                .map_err(|e| Error::Tls(format!("handshake failed: {e}")))?;
        }
        for line in describe_tls(&tls) {
            self.note(&line);
        }
        self.stream = Stream::Tls(Box::new(StreamOwned::new(tls, tcp)));
        Ok(())
    }

    /// Read once from the socket into the buffer, waiting at most `wait`.
    /// Ok(0) means nothing arrived in time.
    fn read_some(&mut self, wait: Duration) -> Result<usize> {
        let wait = wait.max(Duration::from_millis(1));
        let mut tmp = [0u8; 16384];
        let r = match &mut self.stream {
            Stream::Plain(s) => {
                let _ = s.set_read_timeout(Some(wait));
                s.read(&mut tmp)
            }
            Stream::Tls(s) => {
                let _ = s.sock.set_read_timeout(Some(wait));
                s.read(&mut tmp)
            }
            Stream::Gone => return Err(Error::Closed),
        };
        match r {
            Ok(0) => Err(Error::Closed),
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                Ok(n)
            }
            Err(e) => match map_io(e) {
                Error::Timeout => Ok(0),
                other => Err(other),
            },
        }
    }

    fn take_line(&mut self) -> Option<Vec<u8>> {
        let pos = self.buf.iter().position(|&b| b == b'\n')?;
        let mut line: Vec<u8> = self.buf.drain(..=pos).collect();
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Some(line)
    }

    /// One line without its line end, as bytes.
    pub fn read_line_raw(&mut self) -> Result<Vec<u8>> {
        let deadline = Instant::now() + self.timeout;
        loop {
            if let Some(line) = self.take_line() {
                self.log_in(&String::from_utf8_lossy(&line));
                return Ok(line);
            }
            if self.buf.len() > MAX_LINE {
                return Err(Error::Proto("the server sent an endless line".into()));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Timeout);
            }
            self.read_some(left)?;
        }
    }

    pub fn read_line(&mut self) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.read_line_raw()?).into_owned())
    }

    /// Exactly `n` bytes (an IMAP literal).
    pub fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        if n > MAX_LINE {
            return Err(Error::Proto(format!("the server announced {n} bytes: too much")));
        }
        while self.buf.len() < n {
            if self.read_some(self.timeout)? == 0 {
                return Err(Error::Timeout);
            }
        }
        let data: Vec<u8> = self.buf.drain(..n).collect();
        for line in String::from_utf8_lossy(&data).lines() {
            self.log_in(line);
        }
        Ok(data)
    }

    pub fn send_line(&mut self, line: &str) -> Result<()> {
        (self.log)(Dir::Out, line);
        let mut data = Vec::with_capacity(line.len() + 2);
        data.extend_from_slice(line.as_bytes());
        data.extend_from_slice(b"\r\n");
        self.send_bytes(&data)
    }

    /// Send without logging (message data).
    pub fn send_bytes(&mut self, data: &[u8]) -> Result<()> {
        let r = match &mut self.stream {
            Stream::Plain(s) => s.write_all(data).and_then(|_| s.flush()),
            Stream::Tls(s) => s.write_all(data).and_then(|_| s.flush()),
            Stream::Gone => return Err(Error::Closed),
        };
        r.map_err(map_io)
    }

    /// Log only the next `lines` received lines, then count the rest.
    pub fn limit_log(&mut self, lines: usize) {
        self.log_budget = Some(lines);
        self.log_skipped = 0;
    }

    pub fn unlimit_log(&mut self) {
        if self.log_skipped > 0 {
            self.note(&format!("… {} more lines not shown here", self.log_skipped));
        }
        self.log_budget = None;
        self.log_skipped = 0;
    }

    fn log_in(&mut self, line: &str) {
        match self.log_budget {
            None => (self.log)(Dir::In, line),
            Some(0) => self.log_skipped += 1,
            Some(n) => {
                self.log_budget = Some(n - 1);
                (self.log)(Dir::In, line);
            }
        }
    }

    /// Between commands: print whatever the server sent on its own (and the
    /// answers to lines typed by hand). An error means the connection is gone.
    pub fn poll_idle(&mut self, wait: Duration) -> Result<()> {
        let got = self.read_some(wait)?;
        while let Some(line) = self.take_line() {
            (self.log)(Dir::In, &String::from_utf8_lossy(&line));
        }
        if self.buf.is_empty() {
            self.partial_seen = false;
        } else if got == 0 && self.partial_seen {
            // An unfinished line that is not growing: show it as it is.
            let rest = std::mem::take(&mut self.buf);
            (self.log)(Dir::In, &String::from_utf8_lossy(&rest));
            self.partial_seen = false;
        } else {
            self.partial_seen = true;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- TLS setup

/// Accepts every certificate. See the module comment.
#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        #[allow(deprecated)] // the plain ring provider is what old lab servers need
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("the ring provider supports TLS 1.2 and 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth();
        Arc::new(cfg)
    })
    .clone()
}

/// What `openssl s_client` would show that matters: protocol, cipher and the
/// names in the certificate (they often reveal host names).
fn describe_tls(tls: &ClientConnection) -> Vec<String> {
    let mut out = Vec::new();
    let version = tls.protocol_version().map(|v| format!("{v:?}")).unwrap_or_default();
    let suite = tls
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_default();
    out.push(format!("TLS on: {version} {suite} (certificate not verified)"));
    let Some(cert) = tls.peer_certificates().and_then(|c| c.first()) else {
        return out;
    };
    let Ok((_, x)) = x509_parser::parse_x509_certificate(cert.as_ref()) else {
        out.push("certificate: could not be parsed".into());
        return out;
    };
    out.push(format!("cert subject: {}", x.subject()));
    out.push(format!("cert issuer:  {}", x.issuer()));
    if let Ok(Some(san)) = x.subject_alternative_name() {
        use x509_parser::extensions::GeneralName;
        let names: Vec<String> = san
            .value
            .general_names
            .iter()
            .map(|n| match n {
                GeneralName::DNSName(s) => s.to_string(),
                GeneralName::RFC822Name(s) => s.to_string(),
                GeneralName::IPAddress(b) if b.len() == 4 => {
                    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
                }
                other => format!("{other:?}"),
            })
            .collect();
        if !names.is_empty() {
            out.push(format!("cert names:   {}", names.join(", ")));
        }
    }
    let v = x.validity();
    out.push(format!("cert valid:   {} to {}", v.not_before, v.not_after));
    out
}
