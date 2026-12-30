//! Reads the packets logged by nftables rules (`log group 403 prefix "..."`) from the kernel.
//! Needs CAP_NET_ADMIN in the network namespace of the calling thread, nothing else.

use crate::{config::{Config, Settings}, engine::tag, syslog};
use libc::c_int;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, Once};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    /// Unix time in milliseconds.
    pub time: u64,
    pub prefix: String,
    /// Interface names, "" if there is none or if it is already gone.
    pub iif: String,
    pub oif: String,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    /// None if the protocol has no ports, or in the later fragments of a packet.
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    /// Size of the whole IP packet, as its header says.
    pub len: u32,
    /// TCP flags in the letters of pf: "S", "SA", "FA", "R"...
    pub flags: String,
    /// Name of the rule when the packet came: later the same number can be another rule.
    pub rule: String,
    /// Tag of the whole rule at that time, "" if it is not a row of the config.
    pub row: String,
}

impl Entry {
    /// accept, drop or reject.
    pub fn verdict(&self) -> &str {
        self.prefix.split(' ').next().unwrap_or_default()
    }

    pub fn protocol(&self) -> String {
        match self.proto {
            1 => "icmp".into(),
            2 => "igmp".into(),
            6 => "tcp".into(),
            17 => "udp".into(),
            47 => "gre".into(),
            50 => "esp".into(),
            58 => "icmpv6".into(),
            132 => "sctp".into(),
            n => format!("proto {n}"),
        }
    }
}

const GROUP: u16 = 403;
const KEEP: usize = 2000;

struct Log {
    /// Newest last.
    entries: VecDeque<Entry>,
    /// Minute and blocked packets, for the last hour. Kept apart: a flood pushes old entries out.
    minutes: VecDeque<(u64, u64)>,
    /// Name and tag of each rule, by its number.
    names: BTreeMap<String, (String, String)>,
    trouble: Option<String>,
}

static LOG: Mutex<Log> = Mutex::new(Log { entries: VecDeque::new(), minutes: VecDeque::new(), names: BTreeMap::new(), trouble: None });

fn with<R>(f: impl FnOnce(&mut Log) -> R) -> R {
    f(&mut LOG.lock().unwrap())
}

/// Starts the reader the first time, and learns the names of the rules. A log that cannot be read is told on its own page:
/// an error here would make every apply fail.
pub fn activate(cfg: &Config, _s: &Settings) -> Result<(), String> {
    static READER: Once = Once::new();
    READER.call_once(|| {
        thread::spawn(|| loop {
            with(|l| l.trouble = None);
            let why = listen(GROUP, keep).err().map(|e| e.to_string());
            eprintln!("firewall log: {}", why.as_deref().unwrap_or_default());
            with(|l| l.trouble = why);
            thread::sleep(Duration::from_secs(5));
        });
    });
    let label = |kind: &str, n: usize, name: &str| format!("{kind} {}{}{name}", n + 1, if name.is_empty() { "" } else { ": " });
    let mut names = BTreeMap::from([("wan_drop".to_string(), ("Da Internet, non richiesto".to_string(), String::new()))]);
    for (key, id, kind) in [("rules", "r", "Regola"), ("forwards", "f", "Port forward")] {
        let rows = cfg.json[key].as_array().into_iter().flatten().enumerate();
        names.extend(rows.map(|(n, r)| (format!("{id}{n}"), (label(kind, n, r["name"].as_str().unwrap_or_default()), tag(r)))));
    }
    with(|l| l.names = names);
    Ok(())
}

impl Log {
    fn add(&mut self, e: &mut Entry) {
        let id = e.prefix.split_once(' ').map_or("", |p| p.1);
        (e.rule, e.row) = self.names.get(id).cloned().unwrap_or_else(|| (id.to_string(), String::new()));
        if e.verdict() != "accept" {
            let minute = e.time / 60_000;
            match self.minutes.back_mut() {
                Some(m) if m.0 == minute => m.1 += 1,
                _ => self.minutes.push_back((minute, 1)),
            }
            if self.minutes.len() > 60 {
                self.minutes.pop_front();
            }
        }
        if self.entries.len() == KEEP {
            self.entries.pop_front();
        }
        self.entries.push_back(e.clone());
    }
}

fn keep(mut e: Entry) {
    with(|l| l.add(&mut e));
    if syslog::wants_firewall() {
        syslog::send("firewall", &text(&e));
    }
}

/// One line for the remote log. The text filter of the page looks here too.
pub fn text(e: &Entry) -> String {
    let at = |ip: IpAddr, port: Option<u16>| port.map_or(ip.to_string(), |p| std::net::SocketAddr::new(ip, p).to_string());
    format!("{} rule=\"{}\" in={} out={} proto={} src={} dst={} len={} flags={}", e.verdict(), e.rule.replace('"', "'"), e.iif, e.oif, e.protocol().replace(' ', ""), at(e.src, e.sport), at(e.dst, e.dport), e.len, e.flags)
}

/// The last packets that pass `f`, newest first.
pub fn recent(max: usize, f: impl Fn(&Entry) -> bool) -> Vec<Entry> {
    with(|l| l.entries.iter().rev().filter(|e| f(e)).take(max).cloned().collect())
}

/// Blocked packets per minute since the epoch, only the minutes that had some.
pub fn minutes() -> Vec<(u64, u64)> {
    with(|l| l.minutes.iter().copied().collect())
}

/// Name of the rule with this number, if it is still the same rule: numbers move, and many rules have no name.
pub fn name(id: &str, row: &str) -> Option<String> {
    with(|l| l.names.get(id).filter(|n| n.1 == row).map(|n| n.0.clone()))
}

/// Why nothing is being read.
pub fn trouble() -> Option<String> {
    with(|l| l.trouble.clone())
}

/// Enough for IPv6, some extension headers and TCP.
const COPY_BYTES: u32 = 128;
/// The kernel doubles it. When it is full, new entries are lost: packets never wait for this log.
const RECEIVE_BUFFER: c_int = 4 << 20;

/// Calls `on` for every packet logged to `group`. Returns only on an error.
/// "Operation not permitted" means no CAP_NET_ADMIN, or that another process already reads this group.
pub fn listen(group: u16, mut on: impl FnMut(Entry)) -> io::Result<()> {
    // SAFETY: plain system calls. Pointers and sizes describe live local values.
    let socket = unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_NETFILTER);
        check(fd as isize)?;
        OwnedFd::from_raw_fd(fd)
    };
    let fd = socket.as_raw_fd();
    unsafe {
        // Connected to port 0, the kernel: other processes cannot send us forged entries.
        let mut kernel: libc::sockaddr_nl = std::mem::zeroed();
        kernel.nl_family = libc::AF_NETLINK as u16;
        check(libc::connect(fd, (&raw const kernel).cast(), size_of_val(&kernel) as u32) as isize)?;
        let size = RECEIVE_BUFFER;
        check(libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, (&raw const size).cast(), size_of_val(&size) as u32) as isize)?;
    }

    let command = |command: c_int| attribute(libc::NFULA_CFG_CMD, &[command as u8]);
    let mut mode = COPY_BYTES.to_be_bytes().to_vec();
    mode.extend([libc::NFULNL_COPY_PACKET as u8, 0]);
    let bind = [command(libc::NFULNL_CFG_CMD_BIND), attribute(libc::NFULA_CFG_MODE, &mode)].concat();
    for request in [
        message(libc::NFULNL_MSG_CONFIG, libc::AF_INET, 0, &command(libc::NFULNL_CFG_CMD_PF_BIND)),
        message(libc::NFULNL_MSG_CONFIG, libc::AF_INET6, 0, &command(libc::NFULNL_CFG_CMD_PF_BIND)),
        message(libc::NFULNL_MSG_CONFIG, libc::AF_UNSPEC, group, &bind),
    ] {
        check(unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) })?;
    }

    // The kernel answers a refused request with an error message, which the loop below returns.
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let got = match check(unsafe { libc::recv(fd, buffer.as_mut_ptr().cast(), buffer.len(), 0) }) {
            Ok(got) => got,
            // Entries were lost in a flood, or a signal came: carry on.
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EINTR)) => continue,
            Err(e) => return Err(e),
        };
        for (kind, body) in messages(&buffer[..got]) {
            if kind == PACKET {
                entry(body).map(&mut on);
            } else if kind == libc::NLMSG_ERROR as u16 {
                match at(body, 0).map(i32::from_ne_bytes) {
                    Some(0) | None => {}
                    Some(error) => return Err(io::Error::from_raw_os_error(error.saturating_neg())),
                }
            }
        }
    }
}

fn check(result: isize) -> io::Result<usize> {
    usize::try_from(result).map_err(|_| io::Error::last_os_error())
}

const PACKET: u16 = kind(libc::NFULNL_MSG_PACKET);

const fn kind(message: c_int) -> u16 {
    (libc::NFNL_SUBSYS_ULOG << 8 | message) as u16
}

fn message(message: c_int, family: c_int, group: u16, attributes: &[u8]) -> Vec<u8> {
    let mut m = (20 + attributes.len() as u32).to_ne_bytes().to_vec();
    m.extend(kind(message).to_ne_bytes());
    m.extend((libc::NLM_F_REQUEST as u16).to_ne_bytes());
    m.extend([0; 8]); // sequence and port
    m.extend([family as u8, 0]);
    m.extend(group.to_be_bytes());
    m.extend(attributes);
    m
}

fn attribute(kind: c_int, data: &[u8]) -> Vec<u8> {
    let mut a = (4 + data.len() as u16).to_ne_bytes().to_vec();
    a.extend((kind as u16).to_ne_bytes());
    a.extend(data);
    a.resize(a.len().next_multiple_of(4), 0);
    a
}

/// The `N` bytes at `start`, if they are there.
fn at<const N: usize>(b: &[u8], start: usize) -> Option<[u8; N]> {
    b.get(start..)?.first_chunk().copied()
}

/// Type and body of each netlink message. Stops at the first broken one.
fn messages(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u32::from_ne_bytes(at(b, 0)?) as usize;
        let found = (u16::from_ne_bytes(at(b, 4)?), b.get(16..len)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(found)
    })
}

/// Type and value of each netlink attribute. Stops at the first broken one.
fn attributes(mut b: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = u16::from_ne_bytes(at(b, 0)?) as usize;
        let found = (u16::from_ne_bytes(at(b, 2)?) & 0x3fff, b.get(4..len)?);
        b = b.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some(found)
    })
}

/// None if the packet is not IP or if its header is cut short.
fn entry(body: &[u8]) -> Option<Entry> {
    let (mut time, mut prefix, mut iif, mut oif, mut packet) = (None, &[][..], 0, 0, &[][..]);
    for (kind, data) in attributes(body.get(4..)?) {
        let index = || at(data, 0).map_or(0, u32::from_be_bytes);
        match kind.into() {
            libc::NFULA_PREFIX => prefix = data,
            libc::NFULA_IFINDEX_INDEV => iif = index(),
            libc::NFULA_IFINDEX_OUTDEV => oif = index(),
            libc::NFULA_PAYLOAD => packet = data,
            libc::NFULA_TIMESTAMP => {
                if let (Some(s), Some(us)) = (at(data, 0), at(data, 8)) {
                    time = Some(u64::from_be_bytes(s).saturating_mul(1000).saturating_add(u64::from_be_bytes(us) / 1000));
                }
            }
            _ => {}
        }
    }
    let (src, dst, proto, len, transport) = ip(packet)?;
    // TCP, UDP, DCCP, SCTP and UDP-Lite all start with the two ports.
    let port = |start| at(transport, start).filter(|_| matches!(proto, 6 | 17 | 33 | 132 | 136)).map(u16::from_be_bytes);
    let bits = transport.get(13).filter(|_| proto == 6).copied().unwrap_or(0);
    Some(Entry {
        // The kernel leaves the time out on the way out of the machine.
        time: time.unwrap_or_else(|| SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64),
        prefix: String::from_utf8_lossy(prefix).trim_end_matches('\0').to_string(),
        iif: interface(iif),
        oif: interface(oif),
        src,
        dst,
        proto,
        sport: port(0),
        dport: port(2),
        len,
        flags: "FSRPAUEW".chars().enumerate().filter(|(bit, _)| bits >> bit & 1 == 1).map(|(_, letter)| letter).collect(),
        rule: String::new(),
        row: String::new(),
    })
}

/// Addresses, protocol, length and what was copied of the transport header (nothing in later fragments).
fn ip(p: &[u8]) -> Option<(IpAddr, IpAddr, u8, u32, &[u8])> {
    let u16_at = |start| at(p, start).map(u16::from_be_bytes);
    match p.first()? >> 4 {
        4 => {
            let (src, dst): ([u8; 4], [u8; 4]) = (at(p, 12)?, at(p, 16)?);
            let header = usize::from(p[0] & 15) * 4;
            if header < 20 {
                return None;
            }
            let first = u16_at(6)? & 0x1fff == 0;
            let transport = p.get(header..).filter(|_| first).unwrap_or_default();
            Some((Ipv4Addr::from(src).into(), Ipv4Addr::from(dst).into(), p[9], u16_at(2)?.into(), transport))
        }
        6 => {
            let (src, dst): ([u8; 16], [u8; 16]) = (at(p, 8)?, at(p, 24)?);
            let (mut proto, mut rest) = (p[6], &p[40..]);
            // Extension headers. Each one takes at least 8 bytes, so this ends.
            while let (0 | 43 | 44 | 51 | 60 | 135 | 139 | 140, &[next, size, ..]) = (proto, rest) {
                let size = usize::from(size);
                rest = match proto {
                    44 if at(rest, 2).is_none_or(|offset| u16::from_be_bytes(offset) & !7 != 0) => &[],
                    44 => rest.get(8..).unwrap_or_default(),
                    51 => rest.get((size + 2) * 4..).unwrap_or_default(),
                    _ => rest.get((size + 1) * 8..).unwrap_or_default(),
                };
                proto = next;
            }
            Some((Ipv6Addr::from(src).into(), Ipv6Addr::from(dst).into(), proto, 40 + u32::from(u16_at(4)?), rest))
        }
        _ => None,
    }
}

fn interface(index: u32) -> String {
    let mut name = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the call writes at most IF_NAMESIZE bytes. On failure the name stays empty.
    unsafe { libc::if_indextoname(index, name.as_mut_ptr().cast()) };
    CStr::from_bytes_until_nul(&name).unwrap_or_default().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn logged(packet: &[u8]) -> Vec<u8> {
        let mut time = 1_798_550_000u64.to_be_bytes().to_vec();
        time.extend(123_456u64.to_be_bytes());
        let attributes = [
            attribute(libc::NFULA_PACKET_HDR, &[8, 0, 1, 0]),
            attribute(libc::NFULA_PREFIX, b"blocca: \xc3\xa8\0"),
            attribute(libc::NFULA_IFINDEX_INDEV, &1u32.to_be_bytes()),
            attribute(libc::NFULA_TIMESTAMP, &time),
            attribute(libc::NFULA_PAYLOAD, packet),
        ];
        message(libc::NFULNL_MSG_PACKET, libc::AF_INET, 403, &attributes.concat())
    }

    fn read(packet: &[u8]) -> Option<Entry> {
        let m = logged(packet);
        let (kind, body) = messages(&m).next().unwrap();
        assert_eq!(kind, PACKET);
        entry(body)
    }

    fn v4(proto: u8, fragment: u16, transport: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0, 0, 60, 0, 0];
        p.extend(fragment.to_be_bytes());
        p.extend([64, proto, 0, 0, 10, 0, 0, 1, 192, 0, 2, 7]);
        p.extend(transport);
        p
    }

    fn v6(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut p = vec![0x60, 0, 0, 0, 0, 20, next, 64];
        p.extend("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        p.extend("2001:db8::2".parse::<Ipv6Addr>().unwrap().octets());
        p.extend(rest);
        p
    }

    fn tcp(flags: u8) -> Vec<u8> {
        let mut t = vec![0x30, 0x39, 0, 23, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, flags];
        t.resize(20, 0);
        t
    }

    #[test]
    fn reads_ipv4() {
        let e = read(&v4(6, 0x4000, &tcp(0x12))).unwrap();
        assert_eq!((e.time, e.prefix.as_str(), e.iif.as_str(), e.oif.as_str()), (1_798_550_000_123, "blocca: è", "lo", ""));
        assert_eq!((e.src.to_string(), e.dst.to_string()), ("10.0.0.1".into(), "192.0.2.7".into()));
        assert_eq!((e.proto, e.sport, e.dport, e.len, e.flags.as_str()), (6, Some(12345), Some(23), 60, "SA"));
        assert_eq!(read(&v4(6, 0, &tcp(0xff))).unwrap().flags, "FSRPAUEW");
        let icmp = read(&v4(1, 0, &[8, 0, 1, 2, 3, 4, 5, 6])).unwrap();
        assert_eq!((icmp.proto, icmp.sport, icmp.dport, icmp.flags.as_str()), (1, None, None, ""));
    }

    #[test]
    fn a_flood_does_not_grow_the_log() {
        let mut l = Log { entries: VecDeque::new(), minutes: VecDeque::new(), names: BTreeMap::from([("r1".into(), ("Regola 2: x".into(), String::new()))]), trouble: None };
        for n in 0..100_000 {
            let mut e = Entry { time: n * 1000, prefix: if n % 2 == 0 { "drop r1" } else { "accept f0" }.into(), ..read(&v4(6, 0, &tcp(2))).unwrap() };
            l.add(&mut e);
        }
        assert_eq!((l.entries.len(), l.minutes.len(), l.minutes.iter().map(|m| m.1).max()), (KEEP, 60, Some(30)));
        assert_eq!((l.entries[0].rule.as_str(), l.entries[1].rule.as_str(), l.entries[KEEP - 1].time), ("Regola 2: x", "f0", 99_999_000));
    }

    #[test]
    fn a_later_fragment_has_no_ports() {
        assert_eq!(read(&v4(17, 0x2000, &[0, 53, 0, 54])).unwrap().dport, Some(54));
        assert_eq!(read(&v4(17, 0x2001, &[0, 53, 0, 54])).unwrap().dport, None);
        assert_eq!(read(&v6(44, &[17, 0, 0, 1, 0, 0, 0, 0, 0, 53, 0, 54])).unwrap().dport, Some(54));
        assert_eq!(read(&v6(44, &[17, 0, 0, 9, 0, 0, 0, 0, 0, 53, 0, 54])).unwrap().dport, None);
    }

    #[test]
    fn walks_ipv6_extension_headers() {
        // hop-by-hop, routing (16 bytes), authentication (12 bytes), then TCP
        let mut rest = vec![43, 0, 0, 0, 0, 0, 0, 0, 51, 1];
        rest.resize(24, 0);
        rest.extend([6, 1]);
        rest.resize(36, 0);
        rest.extend(tcp(2));
        let e = read(&v6(0, &rest)).unwrap();
        assert_eq!((e.proto, e.dport, e.len, e.flags.as_str()), (6, Some(23), 60, "S"));
        // A chain longer than the copied bytes: the entry stays, the ports are unknown.
        let e = read(&v6(0, &[60, 255, 0, 0])).unwrap();
        assert_eq!((e.proto, e.dport), (60, None));
    }

    #[test]
    fn broken_input_never_panics() {
        for packet in [&[][..], &[0x45], &[0x44; 40], &[0x60; 39], &[0xff; 128], &[0, 1, 8, 0]] {
            assert_eq!(read(packet), None);
        }
        let mut seed = 403u64;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as usize
        };
        let good = [logged(&v4(6, 0, &tcp(2))), logged(&v6(0, &[44; 80])), logged(&v6(51, &[60; 80]))];
        for round in 0..300_000 {
            let mut m = good[round % 3].clone();
            for _ in 0..random() % 6 {
                let i = random() % m.len();
                m[i] = [0, 1, 4, 0x7f, 0xff, random() as u8][random() % 6];
            }
            m.truncate(m.len() - random() % 40 * (random() % 2));
            for (_, body) in messages(&m) {
                entry(body);
            }
            attributes(&m).count();
            ip(&m);
        }
    }
}
