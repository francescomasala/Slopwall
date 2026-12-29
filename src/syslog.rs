//! Remote log: RFC 5424 lines over UDP or TCP. Nobody ever waits for a log server.
use crate::{config::{Config, Proto, Settings}, sys};
use std::{collections::VecDeque, fs, io::{self, ErrorKind, Write}, net::{TcpStream, ToSocketAddrs, UdpSocket}, sync::{Mutex, OnceLock, mpsc::{Receiver, SyncSender, sync_channel}}, thread, time::{Duration, Instant}};

/// Lines that wait: first for the sender thread, then for each server that does not answer. Beyond this the oldest are lost.
const WAITING: usize = 1000;
const PATIENCE: Duration = Duration::from_secs(3);
const RETRY: Duration = Duration::from_secs(5);

#[derive(Clone, PartialEq)]
struct Dest {
    host: String,
    port: u16,
    tcp: bool,
    all: bool,
}

static TO: Mutex<Vec<Dest>> = Mutex::new(vec![]);

pub fn activate(cfg: &Config, _s: &Settings) -> Result<(), String> {
    *TO.lock().unwrap() = cfg.syslog.iter().filter(|d| d.on)
        .map(|d| Dest { host: d.host.to_string(), port: d.port, tcp: d.proto == Proto::Tcp, all: d.what == "all" }).collect();
    Ok(())
}

pub fn wants_firewall() -> bool {
    TO.lock().unwrap().iter().any(|d| d.all)
}

/// `what`: "audit" or "firewall". Queues the line and returns at once.
pub fn send(what: &str, msg: &str) {
    static QUEUE: OnceLock<SyncSender<(bool, String)>> = OnceLock::new();
    let firewall = what == "firewall";
    if !TO.lock().unwrap().iter().any(|d| d.all || !firewall) {
        return;
    }
    let queue = QUEUE.get_or_init(|| {
        let (tx, rx) = sync_channel(WAITING);
        thread::spawn(move || sender(&rx));
        tx
    });
    // Full: the servers are slower than the news, and the firewall does not wait for them.
    let _ = queue.try_send((firewall, line(what, msg, sys::now())));
}

fn line(what: &str, msg: &str, time: u64) -> String {
    // Facility 13 "log audit" and notice, facility 16 "local0" and informational.
    let priority = if what == "audit" { 13 * 8 + 5 } else { 16 * 8 + 6 };
    let host: String = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().chars().filter(char::is_ascii_graphic).take(255).collect();
    let msg: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).take(2000).collect();
    format!("<{priority}>1 {} {} slopwall {} {what} - {msg}", stamp(time), if host.is_empty() { "-" } else { &host }, std::process::id())
}

fn stamp(time: u64) -> String {
    let time = time as libc::time_t;
    // SAFETY: both pointers are valid for the call, and an all-zero tm is a valid value.
    let t = unsafe {
        let mut tm = std::mem::zeroed();
        libc::gmtime_r(&time, &mut tm);
        tm
    };
    format!("{}-{:02}-{:02}T{:02}:{:02}:{:02}Z", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec)
}

enum Link {
    Udp(UdpSocket),
    Tcp(TcpStream),
}

struct Server {
    to: Dest,
    link: Option<Link>,
    waiting: VecDeque<String>,
    retry: Option<Instant>,
}

fn sender(rx: &Receiver<(bool, String)>) {
    let mut servers: Vec<Server> = vec![];
    loop {
        let news = rx.recv_timeout(RETRY).ok();
        let want = TO.lock().unwrap().clone();
        servers.retain(|s| want.contains(&s.to));
        for d in want {
            if servers.iter().all(|s| s.to != d) {
                servers.push(Server { to: d, link: None, waiting: VecDeque::new(), retry: None });
            }
        }
        for s in &mut servers {
            if let Some((_, text)) = news.as_ref().filter(|(firewall, _)| s.to.all || !firewall) {
                if s.waiting.len() == WAITING {
                    s.waiting.pop_front();
                }
                s.waiting.push_back(text.clone());
            }
            s.flush();
        }
    }
}

impl Server {
    fn flush(&mut self) {
        while let Some(text) = self.waiting.front() {
            if self.retry.is_some_and(|t| Instant::now() < t) {
                return;
            }
            if let Err(e) = put(&mut self.link, &self.to, text) {
                if self.retry.is_none() {
                    eprintln!("syslog {}:{}: {e}", self.to.host, self.to.port);
                }
                self.link = None;
                self.retry = Some(Instant::now() + RETRY);
                return;
            }
            self.retry = None;
            self.waiting.pop_front();
        }
    }
}

fn put(link: &mut Option<Link>, to: &Dest, text: &str) -> io::Result<()> {
    // The first write to a server that has gone still succeeds, and the line would be lost: look before.
    if let Some(Link::Tcp(s)) = link {
        s.set_nonblocking(true)?;
        let alive = matches!(s.peek(&mut [0]), Err(e) if e.kind() == ErrorKind::WouldBlock);
        s.set_nonblocking(false)?;
        if !alive {
            *link = None;
        }
    }
    let link = match link {
        Some(l) => l,
        None => link.insert(connect(to)?),
    };
    match link {
        Link::Udp(s) => s.send(text.as_bytes()).map(drop),
        Link::Tcp(s) => s.write_all(format!("{text}\n").as_bytes()),
    }
}

/// shortcut: the name is looked up once per connection, look again from time to time when a UDP server can move.
fn connect(to: &Dest) -> io::Result<Link> {
    let addr = (&*to.host, to.port).to_socket_addrs()?.next().ok_or(ErrorKind::NotFound)?;
    if to.tcp {
        let s = TcpStream::connect_timeout(&addr, PATIENCE)?;
        s.set_write_timeout(Some(PATIENCE))?;
        return Ok(Link::Tcp(s));
    }
    let s = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    s.connect(addr)?;
    Ok(Link::Udp(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::{BufRead, BufReader}, net::TcpListener};

    #[test]
    fn lines_follow_rfc_5424() {
        let l = line("audit", "anna: ha detto\n\"ciao\"", 1_798_550_000);
        assert!(l.starts_with("<109>1 2026-12-29T13:13:20Z ") && l.ends_with(" audit - anna: ha detto \"ciao\""), "{l}");
        assert!(line("firewall", "x", 0).starts_with("<134>1 1970-01-01T00:00:00Z "));
    }

    #[test]
    fn a_server_that_comes_back_gets_what_it_missed_and_nobody_waits() {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_read_timeout(Some(PATIENCE)).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp.local_addr().unwrap();
        let cfg = Config::new(&serde_json::json!({"syslog": [
            {"host": "127.0.0.1", "port": udp.local_addr().unwrap().port(), "proto": "udp", "what": "audit"},
            {"host": "127.0.0.1", "port": addr.port(), "proto": "tcp", "what": "all"},
        ]})).unwrap();
        let s: Settings = serde_json::from_value(serde_json::json!({"wan": "w", "lan": "l", "mgmt": "m", "leases": "x"})).unwrap();
        activate(&cfg, &s).unwrap();
        send("firewall", "drop uno");
        send("audit", "due");
        let mut lines = BufReader::new(tcp.accept().unwrap().0).lines();
        assert!(lines.next().unwrap().unwrap().ends_with("drop uno"));
        assert!(lines.next().unwrap().unwrap().ends_with("due"));
        let mut b = [0; 500];
        let n = udp.recv(&mut b).unwrap();
        assert!(b[..n].ends_with(b" audit - due"), "the audit-only server gets no firewall lines");
        drop((lines, tcp));
        let start = Instant::now();
        for n in 0..5000 {
            send("audit", &format!("spento {n}"));
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        let tcp = TcpListener::bind(addr).unwrap();
        send("audit", "di nuovo qui");
        let got = BufReader::new(tcp.accept().unwrap().0).lines().map_while(Result::ok).take_while(|l| !l.ends_with("di nuovo qui")).count();
        assert!((1..=WAITING).contains(&got), "{got}");
    }
}
