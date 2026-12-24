//! Try a list of users against a list of passwords, a few connections at once.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::net::{Error, Result, no_log};
use crate::{Auth, Client, Target};

pub struct BruteCfg {
    pub target: Target,
    pub users: Vec<String>,
    pub passwords: Vec<String>,
    /// Connections at the same time.
    pub threads: usize,
    /// Stop everything at the first valid login (otherwise only that user
    /// is skipped from then on).
    pub stop_on_first: bool,
}

pub enum BruteEvent {
    Progress { done: usize, total: usize },
    Hit { user: String, pass: String },
    Note(String),
    Done,
}

pub type BruteEmit = Arc<dyn Fn(BruteEvent) + Send + Sync>;

struct Shared {
    cfg: BruteCfg,
    total: usize,
    next: AtomicUsize,
    done: AtomicUsize,
    /// Indexes of users whose password is known.
    found: Mutex<HashSet<usize>>,
    stop: Arc<AtomicBool>,
    emit: BruteEmit,
}

/// Runs until every pair is tried or `stop` is set. Blocks; call it from a
/// thread of its own.
pub fn run(cfg: BruteCfg, stop: Arc<AtomicBool>, emit: BruteEmit) {
    let total = cfg.users.len() * cfg.passwords.len();
    let threads = cfg.threads.clamp(1, 64).min(total.max(1));
    let shared = Arc::new(Shared {
        cfg,
        total,
        next: AtomicUsize::new(0),
        done: AtomicUsize::new(0),
        found: Mutex::new(HashSet::new()),
        stop,
        emit: emit.clone(),
    });
    let handles: Vec<_> = (0..threads)
        .map(|_| {
            let s = shared.clone();
            thread::spawn(move || worker(&s))
        })
        .collect();
    for h in handles {
        let _ = h.join();
    }
    emit(BruteEvent::Done);
}

fn worker(s: &Shared) {
    let passwords = s.cfg.passwords.len();
    let mut client: Option<Client> = None;
    let mut errors_in_a_row = 0;
    loop {
        if s.stop.load(Ordering::Relaxed) {
            break;
        }
        let i = s.next.fetch_add(1, Ordering::Relaxed);
        if i >= s.total {
            break;
        }
        let user_index = i / passwords;
        let (user, pass) = (&s.cfg.users[user_index], &s.cfg.passwords[i % passwords]);
        let known = s.found.lock().unwrap().contains(&user_index);
        if !known {
            match attempt(s, &mut client, user, pass) {
                None => break,
                Some(Ok(true)) => {
                    errors_in_a_row = 0;
                    if s.found.lock().unwrap().insert(user_index) {
                        (s.emit)(BruteEvent::Hit { user: user.clone(), pass: pass.clone() });
                    }
                    if s.cfg.stop_on_first {
                        s.stop.store(true, Ordering::Relaxed);
                    }
                }
                Some(Ok(false)) => errors_in_a_row = 0,
                Some(Err(e)) => {
                    errors_in_a_row += 1;
                    (s.emit)(BruteEvent::Note(format!("{user} / {pass} not tested: {e}")));
                    if errors_in_a_row >= 3 || !e.is_fatal() {
                        if !s.stop.swap(true, Ordering::Relaxed) {
                            (s.emit)(BruteEvent::Note(
                                "Giving up: the server no longer answers login attempts.".into(),
                            ));
                        }
                        break;
                    }
                }
            }
        }
        let done = s.done.fetch_add(1, Ordering::Relaxed) + 1;
        (s.emit)(BruteEvent::Progress { done, total: s.total });
    }
}

/// One pair, with a fresh connection when the old one is gone. None = stopped.
fn attempt(s: &Shared, client: &mut Option<Client>, user: &str, pass: &str) -> Option<Result<bool>> {
    let mut tries = 0;
    loop {
        if s.stop.load(Ordering::Relaxed) {
            return None;
        }
        let r = try_once(&s.cfg.target, client, user, pass);
        match r {
            Ok(Auth::Ok) => {
                // A logged-in connection cannot log in again.
                *client = None;
                return Some(Ok(true));
            }
            Ok(Auth::Failed(_)) => return Some(Ok(false)),
            Err(e) => {
                *client = None;
                tries += 1;
                if tries >= 3 || !e.is_fatal() {
                    return Some(Err(e));
                }
                thread::sleep(Duration::from_millis(400 * tries));
            }
        }
    }
}

fn try_once(t: &Target, client: &mut Option<Client>, user: &str, pass: &str) -> std::result::Result<Auth, Error> {
    if client.is_none() {
        *client = Some(Client::open(t, no_log())?);
    }
    client.as_mut().unwrap().login(user, pass)
}
