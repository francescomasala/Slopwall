//! DNS and DHCP: writes the config of dnsmasq and keeps its unit in the right state.
use crate::{config::{Config, Host, Net, Settings}, engine::{state_dir, tag}, ipv6, lists, sys};
use serde_json::json;
use std::{collections::{BTreeMap, BTreeSet, HashSet}, fmt::Write, fs, iter, net::{Ipv4Addr, UdpSocket}, os::unix::fs::OpenOptionsExt, path::{Path, PathBuf}, sync::Mutex, thread, time::Duration};

const UNIT: &str = "slopwall-dns.service";
const LOG_MAX: u64 = 10_000_000;

/// Questions of the devices, when the user wants them kept. Next to the leases, where dnsmasq can write.
pub fn logs(s: &Settings) -> [PathBuf; 2] {
    [s.leases.with_file_name("dns.log.1"), s.leases.with_file_name("dns.log")]
}

pub fn blocked_file() -> PathBuf {
    state_dir().join("dnsmasq.blocklist")
}

/// The names to block, one per line. Allowed names win, with everything under them.
fn blocked(cfg: &Config) -> String {
    let allow: HashSet<_> = cfg.dns.allow.iter().map(|h| h.to_ascii_lowercase()).collect();
    let special: HashSet<_> = cfg.domains.iter().filter(|d| d.on).map(|d| d.domain.to_ascii_lowercase()).collect();
    let spared = |name: &str| special.contains(name) || iter::successors(Some(name), |n| n.split_once('.').map(|p| p.1)).any(|n| allow.contains(n));
    let mut names = BTreeSet::new();
    for l in cfg.blocklists.iter().filter(|l| l.on) {
        // Without a dot it is a whole top level domain, or "localhost".
        names.extend(lists::domains(&l.url).iter().filter(|h| h.contains('.')).map(|h| h.to_ascii_lowercase()).filter(|h| !spared(h)));
    }
    names.iter().fold(String::with_capacity(names.len() * 32), |out, n| out + "local=/" + n + "/\n")
}

/// Writes the names to block and returns their fingerprint.
fn write_blocked(cfg: &Config) -> Result<String, String> {
    // Long lists are too much work for every 15 seconds: remember what the file was made of.
    static LAST: Mutex<Option<(String, String)>> = Mutex::new(None);
    let downloads: Vec<_> = cfg.blocklists.iter().map(|l| lists::info(&l.url)).map(|i| (i.tried, i.count)).collect();
    let (key, path) = (tag(&json!([cfg.json["blocklists"], cfg.json["dns"]["allow"], cfg.json["domains"], downloads])), blocked_file());
    let mut last = LAST.lock().unwrap();
    if let Some((k, print)) = &*last && *k == key && path.exists() {
        return Ok(print.clone());
    }
    let text = blocked(cfg);
    let print = tag(&json!(text));
    if fs::read_to_string(&path).ok().as_ref() != Some(&text) {
        sys::save(&path, text.as_bytes()).map_err(|e| format!("Blocklist non scritta: {e}"))?;
    }
    *last = Some((key, print.clone()));
    Ok(print)
}

/// Network of an interface, if it has an address now.
fn net_of(dev: &str) -> Option<Net> {
    let found = sys::json(&["ip", "-j", "-4", "addr", "show", "dev", dev]).ok()?;
    let a = &found[0]["addr_info"][0];
    format!("{}/{}", a["local"].as_str()?, a["prefixlen"]).parse().ok()
}

fn render(cfg: &Config, s: &Settings, blocklist: &str) -> Result<String, String> {
    let d = &cfg.dns;
    let mut out = format!("# Written by slopwall: changes made here are lost. Blocklist {blocklist}
no-resolv
no-hosts
bind-dynamic
domain-needed
bogus-priv
stop-dns-rebind
cache-size=10000
domain={0}
local=/{0}/
rebind-domain-ok=/{0}/
dhcp-authoritative
dhcp-leasefile={1}
dhcp-ignore-names=tag:taken
conf-file={2}
", d.domain, s.leases.display(), blocked_file().display());
    let mut add = |line: String| writeln!(out, "{line}").unwrap();
    // No device gets the name of the firewall. Whoever is called wpad becomes the proxy of every Windows PC (CERT VU#598349), isatap its IPv6 router.
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().split('.').next().and_then(|h| h.parse::<Host>().ok());
    // With a domain behind it, it is the same name for dnsmasq.
    ["wpad", "isatap", "localhost"].into_iter().chain(host.as_deref()).for_each(|n| add(format!("dhcp-name-match=set:taken,{n}\ndhcp-name-match=set:taken,{n}.*")));
    // dnsmasq adds the loopback by itself: that is where the statistics come from.
    cfg.inside(s).into_iter().for_each(|(_, dev, _)| add(format!("interface={dev}")));
    d.upstream.iter().for_each(|ip| add(format!("server={ip}")));
    for (n, r) in cfg.dhcp.iter().enumerate().filter(|(_, r)| r.on) {
        // The network may be switched off.
        let Some(dev) = cfg.dev(s, &r.iface) else { continue };
        let net = cfg.networks.iter().find(|n| n.on && n.name == r.iface).map(|n| n.addr.net()).or_else(|| net_of(&dev));
        if let Some(net) = net.filter(|net| !net.has(r.from) || !net.has(r.to)) {
            return Err(format!("Intervalli DHCP, riga {}: da {} a {} non sta nella rete di {} ({net})", n + 1, r.from, r.to, r.iface));
        }
        // No netmask: dnsmasq takes the one of the interface.
        add(format!("dhcp-range={},{},{}h", r.from, r.to, r.hours));
    }
    if cfg.ipv6.on && ipv6::supported() {
        for (_, dev, _) in ipv6::networks(cfg, s) {
            // It announces the network that it finds on the interface. A short life, so that devices soon forget IPv6 when it goes away, or the prefix of before when the provider changes it during a reboot.
            add(format!("dhcp-range=::,constructor:{dev},ra-stateless,64,10m\nra-param={dev},60,180"));
        }
    }
    let mut fixed: BTreeMap<Ipv4Addr, BTreeSet<String>> = BTreeMap::new();
    for (n, h) in cfg.hosts.iter().enumerate().filter(|(_, h)| h.on) {
        if h.host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
            return Err(format!("Host, riga {}: «{}» è un numero, serve un nome", n + 1, h.host));
        }
        add(if h.host.contains('.') { format!("host-record={},{}", h.host, h.ip) } else { format!("host-record={0},{0}.{1},{2}", h.host, d.domain, h.ip) });
        if let Some(mac) = &h.mac {
            fixed.entry(h.ip).or_default().insert(mac.to_ascii_lowercase());
        }
    }
    // dnsmasq refuses the same address in two lines.
    fixed.into_iter().for_each(|(ip, macs)| add(format!("dhcp-host={},{ip}", macs.into_iter().collect::<Vec<_>>().join(","))));
    let domains: Vec<_> = cfg.domains.iter().filter(|x| x.on).collect();
    for x in &domains {
        match x.to {
            Some(ip) => add(format!("server=/{0}/{ip}\nrebind-domain-ok=/{0}/", x.domain)),
            None => add(format!("local=/{}/", x.domain)),
        }
    }
    // "#" is the usual servers: an allowed name works even when its parent is blocked.
    d.allow.iter().filter(|a| !domains.iter().any(|x| x.domain.eq_ignore_ascii_case(a))).for_each(|a| add(format!("server=/{a}/#")));
    if d.log {
        add(format!("log-queries\nlog-facility={}", logs(s)[1].display()));
    }
    Ok(out)
}

/// Writes the config of dnsmasq and says if it changed. Switched off there is none, so the unit cannot start at boot.
pub fn write(cfg: &Config, s: &Settings) -> Result<bool, String> {
    let path = state_dir().join("dnsmasq.conf");
    let old = fs::read_to_string(&path).ok();
    if !cfg.dns.on {
        let _ = fs::remove_file(&path);
        return Ok(old.is_some());
    }
    let new = render(cfg, s, &write_blocked(cfg)?)?;
    if old.as_ref() == Some(&new) {
        return Ok(false);
    }
    let fail = |e: std::io::Error| format!("Configurazione di dnsmasq non scritta: {e}");
    let trial = path.with_extension("trial");
    fs::write(&trial, &new).map_err(fail)?;
    let good = sys::run(&["dnsmasq", "--test", &format!("--conf-file={}", trial.display())]);
    let _ = fs::remove_file(&trial);
    if let Err(e) = good.or_else(|e| if e.starts_with(sys::MISSING) { Ok(e) } else { Err(e) }) {
        return Err(format!("dnsmasq non accetta la configurazione. {e}"));
    }
    sys::save(&path, new.as_bytes()).map_err(fail)?;
    Ok(true)
}

/// What systemd says of the unit: active, inactive, failed...
pub fn state() -> Result<String, String> {
    sys::run(&["systemctl", "show", "--property=ActiveState", "--value", UNIT]).map(|s| s.trim().to_string())
}

/// One at a time: the engine, the download of the lists and the restart button all end up here.
static ONE: Mutex<()> = Mutex::new(());

pub fn restart() -> Result<(), String> {
    let _one = ONE.lock().unwrap();
    start_again()
}

/// Restarts dnsmasq and waits until it answers.
fn start_again() -> Result<(), String> {
    sys::run(&["systemctl", "restart", UNIT])?;
    for _ in 0..50 {
        if stats("cachesize").is_some() {
            return Ok(());
        }
        // It died: waiting longer would only hold up the GUI.
        if state()? != "active" {
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("dnsmasq è stato avviato ma non risponde: il motivo è in Sistema: File di log: Generale".into())
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let _one = ONE.lock().unwrap();
    let written = write(cfg, s);
    trim(cfg, s);
    let now = match state() {
        Ok(now) => now,
        // No systemd at all: a container, where there is no unit to start either.
        Err(_) if !Path::new("/run/systemd/system").exists() => return written.map(drop),
        Err(e) => return Err(e),
    };
    if !cfg.dns.on {
        return if ["inactive", "failed"].contains(&now.as_str()) { Ok(()) } else { sys::run(&["systemctl", "stop", UNIT]).map(drop) };
    }
    // What dnsmasq was started with. After a crash the file on disk may be newer than what runs.
    let (wanted, started) = (fs::read(state_dir().join("dnsmasq.conf")).unwrap_or_default(), state_dir().join("dnsmasq.started"));
    if !wanted.is_empty() && (now != "active" || fs::read(&started).ok().as_ref() != Some(&wanted)) {
        start_again()?;
        sys::save(&started, &wanted).map_err(|e| e.to_string())?;
    }
    written.map(drop)
}

/// The log says who visits what: it has a size limit, and goes away when nobody wants it.
fn trim(cfg: &Config, s: &Settings) {
    let [old, new] = logs(s);
    if !cfg.dns.log {
        let _ = (fs::remove_file(old), fs::remove_file(new));
    } else if let Ok(mut from) = sys::peek(&new) && from.metadata().is_ok_and(|m| m.len() > LOG_MAX) {
        // dnsmasq may write in this folder and we are root: never through a link that it left here.
        let _ = fs::remove_file(&old);
        let copied = fs::OpenOptions::new().write(true).create_new(true).open(old).and_then(|mut to| std::io::copy(&mut from, &mut to));
        if copied.is_ok() {
            // It appends, so it goes on from the start of the emptied file.
            let _ = fs::OpenOptions::new().write(true).custom_flags(libc::O_NOFOLLOW).open(new).and_then(|f| f.set_len(0));
        }
    }
}

/// Counters of dnsmasq: TXT records of class CHAOS, like "hits.bind".
pub fn stats(what: &str) -> Option<Vec<String>> {
    let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(500))).ok()?;
    sock.connect("127.0.0.1:53").ok()?;
    let mut ask = vec![0x40, 0xc3, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in [what, "bind"] {
        ask.push(label.len() as u8);
        ask.extend(label.as_bytes());
    }
    ask.extend([0, 0, 16, 0, 3]);
    sock.send(&ask).ok()?;
    let mut buf = [0; 1500];
    let n = sock.recv(&mut buf).ok()?;
    // Header, the same question, then one record: name 2, type 2, class 2, TTL 4, length 2, texts with their length in front.
    let mut rest = buf[..n].get(ask.len() + 12..).filter(|_| buf[7] > 0)?;
    let mut out = vec![];
    while let Some((&len, tail)) = rest.split_first() {
        out.push(String::from_utf8_lossy(tail.get(..len as usize)?).into_owned());
        rest = &tail[len as usize..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_of_dnsmasq() {
        let s: Settings = serde_json::from_value(json!({"wan": "w0", "lan": "l0", "mgmt": "m0", "leases": "/x/leases"})).unwrap();
        let cfg = |v| Config::new(&v).unwrap();
        let text = render(&cfg(json!({
            "networks": [{"on": true, "name": "ospiti", "port": "l1", "addr": "10.9.0.1/24"}, {"on": false, "name": "spenta", "port": "l2", "addr": "10.8.0.1/24"}],
            "dhcp": [{"on": true, "iface": "ospiti", "from": "10.9.0.10", "to": "10.9.0.20", "hours": 2}, {"on": true, "iface": "spenta", "from": "10.8.0.10", "to": "10.8.0.20"}],
            "hosts": [{"on": true, "host": "nas", "ip": "10.9.0.5", "mac": "AA:bb:cc:dd:ee:01"}, {"on": true, "host": "nas.example.org", "ip": "10.9.0.5", "mac": "aa:bb:cc:dd:ee:02"}],
            "domains": [{"on": true, "domain": "corp.example", "to": "10.9.0.7"}, {"on": true, "domain": "tv.example", "to": ""}],
            "dns": {"on": true, "allow": "ok.example\ncorp.example"}
        })), &s, "x").unwrap();
        for line in ["interface=l0", "interface=l1", "dhcp-range=10.9.0.10,10.9.0.20,2h", "host-record=nas,nas.lan,10.9.0.5", "host-record=nas.example.org,10.9.0.5",
            "dhcp-host=aa:bb:cc:dd:ee:01,aa:bb:cc:dd:ee:02,10.9.0.5", "server=/corp.example/10.9.0.7", "local=/tv.example/", "server=/ok.example/#", "server=9.9.9.9"] {
            assert!(text.lines().any(|l| l == line), "{line}: {text}");
        }
        for word in ["w0", "m0", "l2", "10.8.0", "server=/corp.example/#", "log-"] {
            assert!(!text.contains(word), "{word}: {text}");
        }
        for bad in [json!({"networks": [{"on": true, "name": "ospiti", "port": "l1", "addr": "10.9.0.1/24"}], "dhcp": [{"on": true, "iface": "ospiti", "from": "10.9.0.10", "to": "10.9.1.20"}]}), json!({"hosts": [{"on": true, "host": "5", "ip": "10.9.0.5"}]})] {
            assert!(render(&cfg(bad), &s, "x").is_err());
        }
    }
}
