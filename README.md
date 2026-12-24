# mailprobe

A small IMAP / POP3 / SMTP client with a window, made for lab and CTF boxes
(Hack The Box and the like). One window does what you would otherwise do by
hand with `nc`, `telnet`, `openssl s_client`, `swaks`, `smtp-user-enum` and
`hydra`. It calls none of them: the protocols and TLS are built in.

Use it only on machines you are allowed to test.

## Build and run

    cargo build --release
    ./target/release/mailprobe

The fields can be filled from the command line:

    mailprobe imap 10.10.11.5 143 bob 'P@ssw0rd'
    mailprobe --tls pop3 10.10.11.5 995
    mailprobe --starttls smtp 10.10.11.5 587

Text size follows the monitor (150 % on a 2560x1440 screen). Change it with
the `A-` / `A+` buttons at the top right or Ctrl + / Ctrl -; the choice is
kept in `~/.config/mailprobe/zoom`.

To get a menu entry with the icon:

    install -Dm755 target/release/mailprobe ~/.local/bin/mailprobe
    install -Dm644 assets/icon.png ~/.local/share/icons/hicolor/256x256/apps/mailprobe.png
    install -Dm644 assets/mailprobe.desktop ~/.local/share/applications/mailprobe.desktop

## What it does

| You want to                                   | Where                                   |
|-----------------------------------------------|-----------------------------------------|
| grab a banner, talk to the server by hand     | Connect with no user, type at the bottom |
| see the certificate names (`openssl s_client`) | Encryption = STARTTLS or SSL/TLS, read the log |
| read mail and save attachments                | IMAP or POP3, fill in user and password, Connect |
| send mail, with attachments                   | SMTP, tab "Send mail"                   |
| check which users exist (VRFY / EXPN / RCPT TO) | SMTP, tab "Find users"                |
| check for an open relay                       | SMTP, tab "Find users", "Check relay"   |
| guess passwords from lists                    | any protocol, tab "Brute force"         |

Everything sent and received is shown in the wire log at the bottom. The
buttons above the command line send the usual commands; the ones with "…"
only fill the line so you can finish it. Up / Down recall earlier lines.
Typing `STARTTLS` (or `STLS`) by hand switches the connection to TLS.

Saved messages and attachments go into `loot/` in the folder you started the
program from. Attachment names are cleaned, so a name like `../../x` cannot
write outside that folder.

## Good to know

- Certificates are not checked. Lab servers use self-signed ones; the
  certificate's subject and names are printed to the log instead.
- TLS 1.2 and 1.3 only. A very old server that speaks only TLS 1.0 / 1.1
  will fail the handshake.
- SMTP login is AUTH PLAIN or AUTH LOGIN; POP3 is USER / PASS; IMAP is LOGIN.
- Messages are read with `BODY.PEEK[]`, so reading over IMAP does not mark
  them as seen. POP3 never deletes anything.

## Trying it without a target

    cargo test --test protocols playground -- --ignored --nocapture

starts fake servers on 127.0.0.1 (SMTP 2525, POP3 2110, IMAP 2143, and with
SSL/TLS on 2465, 2995, 2993). Logins: `admin` / `s3cret`. `cargo test` runs
the client against the same fake servers.
