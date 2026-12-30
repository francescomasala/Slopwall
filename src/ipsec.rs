//! Site-to-site IPsec with strongSwan, IKEv2 only. One XFRM interface per tunnel, so that rules can name it: what the route does not
//! send there is not encrypted, what comes out of it was. strongSwan negotiates, interfaces and routes are ours.
use crate::{audit::sha256, config::{Config, Ipsec, Net, Secret, Settings}, engine::state_dir, nft, sys};
use serde_json::{Map, Value};
use std::{collections::{BTreeMap, BTreeSet}, fs::{self, DirBuilder, Permissions}, io::{ErrorKind, Read}, iter::Peekable, net::{Ipv4Addr, ToSocketAddrs}, ops::RangeInclusive, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::{Path, PathBuf}, str::Chars, sync::{Mutex, mpsc::channel}, thread, time::Duration};

const UNIT: &str = "slopwall-ipsec.service";
const URI: &str = "unix:///run/slopwall-ipsec/charon.vici";
/// Marks our routes in the kernel, like the number of ESP.
const PROTO: &str = "50";
/// Room for ESP, its padding and NAT traversal inside 1500, whatever the cipher.
const MTU: &str = "1400";
const TITLE: &str = "VPN: IPsec: Site-to-Site";

/// Name in the config, proposal for IKE, proposal for ESP. The group in the second is perfect forward secrecy.
const SUITES: &[(&str, &str, &str)] = &[
    ("gcm256", "aes256gcm16-prfsha384-ecp384", "aes256gcm16-ecp384"),
    ("gcm128", "aes128gcm16-prfsha256-ecp256", "aes128gcm16-ecp256"),
    ("cbc256", "aes256-sha256-modp2048", "aes256-sha256-modp2048"),
    ("vecchia", "aes256-sha1-modp1536", "aes256-sha1-modp1536"),
];

/// What strongSwan may read. The keys of rows that are not in use stay outside.
fn dir() -> PathBuf {
    state_dir().join("ipsec")
}

fn keys() -> PathBuf {
    state_dir().join("ipsec-keys")
}

fn on(cfg: &Config) -> impl Iterator<Item = &Ipsec> {
    cfg.ipsec.iter().filter(|t| t.on)
}

// ---------------------------------------------------------------- the key

/// Only root reads it. The directory is closed before the file is written.
pub fn private(file: &Path, text: &str) -> Result<(), String> {
    DirBuilder::new().recursive(true).mode(0o700).create(file.parent().unwrap())
        .and_then(|()| sys::save(file, text.as_bytes()))
        .and_then(|()| fs::set_permissions(file, Permissions::from_mode(0o600)))
        .map_err(|e| format!("{} non scritto: {e}", file.display()))
}

/// Keeps a pre-shared key and gives back the name that goes in the config in its place: the config is shown, sent and archived.
/// The same key gets the same name, or a double click would make two.
// shortcut: keys that no row uses any more stay on disk, because the history can bring the row back; clean up when it has an end
pub fn seal(key: &str, lens: RangeInclusive<usize>) -> Result<String, String> {
    if !lens.contains(&key.len()) || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!("Chiave o password: servono da {} a {} caratteri, senza spazi e senza accenti", lens.start(), lens.end()));
    }
    let old = fs::read_dir(keys()).into_iter().flatten().flatten().find(|f| fs::read(f.path()).is_ok_and(|k| k == key.as_bytes()));
    if let Some(name) = old.and_then(|f| f.file_name().into_string().ok()).filter(|n| n.parse::<Secret>().is_ok()) {
        return Ok(name);
    }
    let mut dice = [0; 16];
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut dice)).map_err(|e| e.to_string())?;
    let name = format!("psk-{}", dice.iter().map(|b| format!("{b:02x}")).collect::<String>());
    private(&keys().join(&name), key).map(|()| name)
}

pub fn open(name: &Secret) -> Result<Vec<u8>, String> {
    fs::read(keys().join(&**name)).map_err(|e| if e.kind() == ErrorKind::NotFound { "la chiave non è su questa macchina: riscrivila nella riga".into() } else { format!("chiave non leggibile: {e}") })
}

// ---------------------------------------------------------------- checks

pub fn check(cfg: &Config) -> Result<(), String> {
    // The files of strongSwan have an "include" of their own.
    if let Some(t) = cfg.ipsec.iter().find(|t| ["lan", "wan", "mgmt", "any", "include"].contains(&&*t.name) || cfg.networks.iter().any(|n| n.name == t.name) || cfg.wg.iter().any(|w| w.name == t.name)) {
        return Err(format!("{TITLE}: il nome «{}» è già preso", t.name));
    }
    let mut taken: Vec<(Net, String)> = cfg.networks.iter().filter(|n| n.on).map(|n| (n.addr.net(), format!("la rete «{}»", n.name))).collect();
    taken.extend(cfg.wg.iter().filter(|w| w.on).map(|w| (w.addr.net(), format!("l'istanza WireGuard «{}»", w.name))));
    // A peer with 0.0.0.0/0 may send anything, but gets no route for it.
    taken.extend(cfg.peers.iter().filter(|p| p.on).flat_map(|p| &p.ips).filter(|n| n.1 > 0).map(|n| (*n, "un peer WireGuard".into())));
    let (mut peers, mut ids) = (BTreeSet::new(), BTreeSet::new());
    let mut callers = BTreeSet::new();
    for t in on(cfg) {
        let at = format!("{TITLE}, «{}»", t.name);
        if t.psk.is_none() {
            return Err(format!("{at}: manca la chiave precondivisa. Si scrive solo nella GUI"));
        }
        if t.local.is_empty() || t.remote.is_empty() || t.local.len() * t.remote.len() > 64 {
            return Err(format!("{at}: servono almeno una rete di qua e una di là, e al massimo 64 coppie"));
        }
        if !peers.insert(&*t.peer) {
            return Err(format!("{at}: {} ha già un tunnel. Aggiungi le reti a quella riga", t.peer));
        }
        // It finds the key by this, so the second tunnel would try the key of the first.
        if !callers.insert(theirs(t).to_ascii_lowercase()) {
            return Err(format!("{at}: un altro tunnel ha già «{}» come identità dell'altra sede. Ne serve una diversa per ogni sede", theirs(t)));
        }
        if ids.replace(id(&t.name)).is_some() {
            return Err(format!("{at}: scegli un altro nome, questo si confonde con quello di un altro tunnel"));
        }
        taken.extend(t.local.iter().map(|n| (*n, "le reti di questa sede".into())));
        taken.extend(t.peer.parse::<Ipv4Addr>().ok().map(|ip| (Net(ip, 32), "l'indirizzo dell'altra sede: il tunnel finirebbe dentro sé stesso".into())));
        for net in &t.remote {
            if let Some((other, whose)) = taken.iter().find(|(n, _)| n.overlaps(net)) {
                return Err(format!("{at}: la rete remota {net} si sovrappone a {other}, {whose}"));
            }
            taken.push((*net, format!("rete remota di «{}»", t.name)));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- what strongSwan reads

/// Number that ties the interface to its policies. From the name, so that it stays when rows move.
fn id(name: &str) -> u32 {
    u32::from_str_radix(&sha256(name.as_bytes())[..8], 16).unwrap_or(0).max(1)
}

/// How the other site calls itself.
fn theirs(t: &Ipsec) -> &str {
    t.peer_id.as_deref().unwrap_or(&t.peer)
}

/// One pair of networks each: an ASA takes no more than one per child.
fn children(t: &Ipsec) -> impl Iterator<Item = (String, &Net, &Net)> {
    t.local.iter().enumerate().flat_map(move |(a, l)| t.remote.iter().enumerate().map(move |(b, r)| (format!("{}-{a}-{b}", t.name), l, r)))
}

/// With addresses in the place of a name: strongSwan would stop everything while it asks a DNS server that is down.
fn render(t: &Ipsec, at: &[Ipv4Addr], key: &[u8]) -> String {
    let (_, ike, esp) = SUITES.iter().find(|s| s.0 == t.suite).unwrap_or(&SUITES[0]);
    let (name, number, theirs) = (&t.name, id(&t.name), theirs(t));
    let ours = t.own_id.as_ref().map_or(String::new(), |i| format!("      id = \"{i}\"\n"));
    // With the trap as well a tunnel that was refused tries again at the next packet.
    let (start, closed, dead, tries) = if t.start == "start" { ("trap|start", "start", "restart", 0) } else { ("trap", "trap", "trap", 1) };
    // A value goes on to the end of its line.
    let mut out = format!("connections {{
  {name} {{
    version = 2
    mobike = no
    remote_addrs = {}
    proposals = {ike}
    keyingtries = {tries}
    dpd_delay = 30s
    if_id_in = {number}
    if_id_out = {number}
    local {{
      auth = psk
{ours}    }}
    remote {{
      auth = psk
      id = \"{theirs}\"
    }}
    children {{
", at.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", "));
    for (child, local, remote) in children(t) {
        out += &format!("      {child} {{
        local_ts = {local}
        remote_ts = {remote}
        esp_proposals = {esp}
        start_action = {start}
        close_action = {closed}
        dpd_action = {dead}
      }}
");
    }
    // As hex, so that no character of the key means anything to the parser.
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    out + &format!("    }}
  }}
}}
secrets {{
  ike-{name} {{
    id = \"{theirs}\"
    secret = 0x{hex}
  }}
}}
")
}

fn daemon_conf(cfg: &Config, s: &Settings) -> String {
    format!("# Written by slopwall: changes made here are lost.
charon-systemd {{
  load = random nonce openssl kdf kernel-netlink socket-default vici
  install_routes = no
  install_virtual_ip = no
  interfaces_use = {}
  retry_initiate_interval = 30
  retransmit_tries = 3
  plugins {{
    vici {{
      socket = {URI}
    }}
  }}
  journal {{
    default = 1
  }}
}}
", s.wan.to_string() + &cfg.spare().map_or(String::new(), |w| format!(",{w}")))
}

// ---------------------------------------------------------------- who may call

/// Addresses behind the names, and when we last asked.
static FOUND: Mutex<BTreeMap<String, (u64, Vec<Ipv4Addr>)>> = Mutex::new(BTreeMap::new());

/// Where a tunnel goes. Nothing yet for a name that DNS does not know.
pub fn addresses(t: &Ipsec) -> Vec<Ipv4Addr> {
    t.peer.parse().map_or_else(|_| FOUND.lock().unwrap().get(&*t.peer).map_or(vec![], |f| f.1.clone()), |ip| vec![ip])
}

/// Addresses that the WAN opens IKE and ESP for.
pub fn peers(cfg: &Config) -> BTreeSet<Ipv4Addr> {
    on(cfg).flat_map(addresses).collect()
}

/// Names can take long to resolve. The first time we wait a moment, or every restart would cut the tunnel; after that nobody waits,
/// and what it finds goes in at the next round.
fn look_up(cfg: &Config) {
    let (asked, answers) = channel::<()>();
    for host in on(cfg).map(|t| t.peer.to_string()).filter(|h| h.parse::<Ipv4Addr>().is_err()) {
        let mut found = FOUND.lock().unwrap();
        let entry = found.entry(host.clone()).or_default();
        // One that is not known yet is worth asking for at every round.
        if sys::now().abs_diff(entry.0) < if entry.1.is_empty() { 10 } else { 60 } {
            continue;
        }
        let first = (entry.0 == 0).then(|| asked.clone());
        entry.0 = sys::now();
        thread::spawn(move || {
            let mut ips: Vec<_> = (&*host, 500).to_socket_addrs().into_iter().flatten().filter_map(|a| match a.ip() { std::net::IpAddr::V4(ip) => Some(ip), _ => None }).collect();
            // DNS servers like to shuffle them.
            ips.sort();
            ips.dedup();
            // A DNS server that is down is no reason to close the door.
            if !ips.is_empty() {
                FOUND.lock().unwrap().entry(host).or_default().1 = ips;
            }
            drop(first);
        });
    }
    drop(asked);
    // Nobody sends anything: it ends when the last one is done.
    let _ = answers.recv_timeout(Duration::from_secs(2));
}

fn let_in(cfg: &Config) -> Result<(), String> {
    let want = peers(cfg);
    let have: BTreeSet<Ipv4Addr> = nft::elements("sites").iter().filter_map(|(v, _)| v.as_str()?.parse().ok()).collect();
    if want == have {
        return Ok(());
    }
    sys::run_with(&["nft", "-f", "-"], &format!("flush set inet slopwall sites\n{}", if want.is_empty() { String::new() } else { format!("add element inet slopwall sites {{ {} }}\n", want.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", ")) })).map(drop)
}

// ---------------------------------------------------------------- interfaces, routes, the unit

fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// An XFRM interface with the number we would give it.
fn ours(link: &Value) -> bool {
    let n = &link["linkinfo"]["info_data"]["if_id"];
    let n = n.as_str().map_or(n.as_u64(), |s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    link["linkinfo"]["info_kind"] == "xfrm" && link["ifname"].as_str().and_then(|d| d.strip_prefix("xf-")).is_some_and(|name| n == Some(id(name).into()))
}

fn up(t: &Ipsec, now: &Value) -> Result<(), String> {
    let dev = t.dev();
    let link = rows(now).find(|l| l["ifname"] == *dev);
    match link {
        None => { sys::run(&["ip", "link", "add", "dev", &dev, "mtu", MTU, "type", "xfrm", "if_id", &id(&t.name).to_string()]).map_err(|e| if e.contains("Unknown device type") { "questo kernel non ha il modulo xfrm_interface".into() } else { e })?; }
        Some(l) if !ours(l) => return Err(format!("l'interfaccia {dev} esiste già e non l'ha creata slopwall")),
        _ => {}
    }
    if !link.is_some_and(|l| rows(&l["flags"]).any(|f| f == "UP")) {
        sys::run(&["ip", "link", "set", "dev", &dev, "up"])?;
    }

    // With an address of ours that the tunnel carries, or what the firewall itself sends there would leave with the one of the WAN.
    let src = rows(now).flat_map(|l| rows(&l["addr_info"])).filter_map(|a| a["local"].as_str()?.parse::<Ipv4Addr>().ok()).find(|ip| t.local.iter().any(|n| n.has(*ip))).map(|ip| ip.to_string());
    let have = sys::json(&["ip", "-j", "route", "show", "dev", &dev, "proto", PROTO])?;
    let have: BTreeSet<(String, Option<String>)> = rows(&have).filter_map(|r| Some((r["dst"].as_str()?.into(), r["prefsrc"].as_str().map(String::from)))).collect();
    let want: BTreeSet<_> = t.remote.iter().map(|n| (n.to_string(), src.clone())).collect();
    for (old, _) in have.difference(&want) {
        sys::run(&["ip", "route", "del", old, "dev", &dev, "proto", PROTO])?;
    }
    let all = sys::json(&["ip", "-j", "route", "show"])?;
    for new @ (to, src) in &want {
        let net: Net = to.parse().map_err(|()| to.clone())?;
        // Taking over a part of the LAN or of the management network would lock people out. Its cable may come back after we were here.
        if let Some(r) = rows(&all).find(|r| r["dev"] != *dev && r["dst"].as_str().and_then(|d| d.parse::<Net>().ok()).is_some_and(|d| d.overlaps(&net))) {
            if have.contains(new) {
                sys::run(&["ip", "route", "del", to, "dev", &dev, "proto", PROTO])?;
            }
            return Err(format!("la rete remota {to} si sovrappone a {}, che è collegata a {}", r["dst"].as_str().unwrap_or_default(), r["dev"].as_str().unwrap_or("un'altra porta")));
        }
        if have.contains(new) {
            continue;
        }
        let mut cmd = vec!["ip", "route", "add", to, "dev", &dev, "proto", PROTO];
        cmd.extend(src.iter().flat_map(|s| ["src", s]));
        sys::run(&cmd)?;
    }
    Ok(())
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    // No tunnel, and there never was one.
    if on(cfg).next().is_none() && !dir().exists() {
        return Ok(());
    }
    look_up(cfg);
    let mut wrong = vec![];
    let now = sys::json(&["ip", "-j", "-d", "addr"])?;
    for l in rows(&now).filter(|l| ours(l) && on(cfg).all(|t| l["ifname"] != *t.dev())) {
        wrong.extend(sys::run(&["ip", "link", "del", "dev", l["ifname"].as_str().unwrap_or_default()]).err());
    }
    let mut text = String::from("# Written by slopwall: changes made here are lost.\n");
    for t in on(cfg) {
        // A tunnel without its interface is not even negotiated.
        match up(t, &now).and_then(|()| open(t.psk.as_ref().ok_or("manca la chiave precondivisa")?)) {
            Ok(key) => match addresses(t) {
                at if at.is_empty() => {}
                at => text += &render(t, &at, &key),
            },
            Err(e) => wrong.push(format!("tunnel «{}»: {e}", t.name)),
        }
    }
    wrong.extend(let_in(cfg).err());
    wrong.extend(PROGRAM.run(on(cfg).next().is_some(), &[("swanctl.conf", &text), ("strongswan.conf", &daemon_conf(cfg, s))]).err());
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// Somebody else's program in a unit of ours.
pub struct Program {
    pub unit: &'static str,
    pub name: &'static str,
    /// The command that comes with it.
    pub tool: &'static str,
    pub dir: fn() -> PathBuf,
}

const PROGRAM: Program = Program { unit: UNIT, name: "strongSwan", tool: "swanctl", dir };

impl Program {
    /// The unit runs with these files, or does not run.
    pub fn run(&self, on: bool, files: &[(&str, &str)]) -> Result<(), String> {
        let (dir, mut changed) = ((self.dir)(), false);
        if on {
            for (name, text) in files {
                if fs::read(dir.join(name)).ok().as_deref() != Some(text.as_bytes()) {
                    private(&dir.join(name), text)?;
                    changed = true;
                }
            }
        }
        let done = self.switch(on, changed, files);
        // Not before: what the unit does at its end may still need them.
        if !on {
            files.iter().for_each(|f| { let _ = fs::remove_file(dir.join(f.0)); });
        }
        done
    }

    fn stuck(&self) -> String {
        format!("{} non parte: il motivo è in Sistema: File di log: Generale, servizio {}", self.name, self.unit.trim_end_matches(".service"))
    }

    fn switch(&self, on: bool, changed: bool, files: &[(&str, &str)]) -> Result<(), String> {
        let dir = (self.dir)();
        let look = || sys::run(&["systemctl", "show", "--property=ActiveState", "--value", self.unit]);
        let state = match look() {
            Ok(s) => s.trim().to_string(),
            // No systemd at all: a container, where there is no unit to start either.
            Err(_) if !Path::new("/run/systemd/system").exists() => return Ok(()),
            Err(e) => return Err(e),
        };
        if !on {
            return if ["inactive", "failed"].contains(&&*state) { Ok(()) } else { sys::run(&["systemctl", "stop", self.unit]).map(drop) };
        }
        // systemd is trying by itself, with these files. Waiting for it each time would hold the engine, and with it every page and the rollback.
        if state == "activating" && !changed {
            return Err(self.stuck());
        }
        // What it was started with: after a crash the files may be newer than what runs.
        let (print, started) = (sha256(files.iter().map(|f| f.1).collect::<String>().as_bytes()), dir.join("started"));
        if state != "active" || fs::read_to_string(&started).ok().as_ref() != Some(&print) {
            if let Err(e) = sys::run(&[self.tool, "--help"]) && e.starts_with(sys::MISSING) {
                return Err(format!("{} non è installato", self.name));
            }
            // shortcut: a change to one row restarts all the tunnels or sessions, a second or two; reload only what changed when somebody has many
            // Before: a start that takes longer than we wait still ends well, and must not be thrown away then.
            private(&started, &print)?;
            if sys::run(&["systemctl", "restart", self.unit]).is_err() {
                // It never stopped, so it runs with what it had.
                if look().is_ok_and(|s| s.trim() == "active") { let _ = fs::remove_file(&started); }
                return Err(self.stuck());
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- what it does now

fn swanctl(args: &[&str]) -> Result<String, String> {
    // Without a config it does not even start, and NixOS has none in /etc.
    sys::run(&[&["env", &format!("STRONGSWAN_CONF={}", dir().join("strongswan.conf").display()), "swanctl"], args, &["--uri", URI]].concat())
}

/// The connections as strongSwan tells them. Two with the same name are possible while they change keys.
pub fn sas() -> Result<Vec<(String, Value)>, String> {
    let text = swanctl(&["--list-sas", "--raw"])?;
    Ok(text.lines().filter_map(|l| l.split_once("event {")).flat_map(|(_, l)| parse(&mut l.chars().peekable())).collect())
}

/// `key=value key=[a b] key {...}`, up to the brace that closes it.
fn parse(it: &mut Peekable<Chars>) -> Map<String, Value> {
    let mut out = Map::new();
    loop {
        while it.next_if(|c| *c == ' ').is_some() {}
        let mut key = String::new();
        while let Some(c) = it.next_if(|c| !" ={}".contains(*c)) { key.push(c) }
        while it.next_if(|c| *c == ' ').is_some() {}
        match it.next_if(|c| "={}".contains(*c)) {
            Some('=') => {
                let end = if it.next_if(|c| *c == '[').is_some() { "]" } else { " }" };
                let mut value = String::new();
                while let Some(c) = it.next_if(|c| !end.contains(*c)) { value.push(c) }
                it.next_if(|c| *c == ']');
                out.insert(key, value.into());
            }
            Some('{') => { out.insert(key, parse(it).into()); }
            Some(_) => return out,
            None if it.peek().is_none() => return out,
            None => {}
        }
    }
}

pub fn connect(cfg: &Config, name: &str) -> Result<(), String> {
    let t = on(cfg).find(|t| *t.name == *name).ok_or("Questo tunnel non è in funzione")?;
    if addresses(t).is_empty() {
        return Err(format!("«{name}» non si collega: {UNKNOWN}"));
    }
    for (child, ..) in children(t) {
        swanctl(&["--initiate", "--ike", name, "--child", &child, "--timeout", "15"]).map_err(|_| format!("«{name}» non si collega: {}", trouble().get(name).map_or("nessuna risposta in 15 secondi", |e| e)))?;
    }
    Ok(())
}

pub fn disconnect(name: &str) -> Result<(), String> {
    swanctl(&["--terminate", "--ike", name, "--timeout", "10"]).map(drop).map_err(|_| format!("«{name}» non era collegato"))
}

pub const UNKNOWN: &str = "il nome dell'altra sede non si trova nel DNS";

/// What strongSwan writes, and what it means.
const WHY: &[(&str, &str)] = &[
    ("MAC mismatched", "la chiave precondivisa non è la stessa"),
    ("received AUTHENTICATION_FAILED", "l'altra sede rifiuta la chiave o l'identità"),
    ("no shared key found", "nessuna chiave per l'identità che manda l'altra sede"),
    ("no matching peer config found", "l'altra sede si presenta con un'identità diversa da quella scritta qui"),
    ("received IDr", "l'altra sede si presenta con un'identità diversa da quella scritta qui"),
    ("no acceptable proposal found", "le due sedi non hanno le stesse cifrature"),
    ("received NO_PROPOSAL_CHOSEN", "l'altra sede rifiuta le cifrature"),
    ("received TS_UNACCEPTABLE", "l'altra sede non ha le stesse reti"),
    ("no acceptable traffic selectors", "le due sedi non hanno le stesse reti"),
    ("peer not responding", "l'altra sede non risponde"),
    ("giving up after", "l'altra sede non risponde"),
];

/// Last trouble of every tunnel since it last came up. Under "" what strongSwan could not give to any of them.
pub fn trouble() -> BTreeMap<String, &'static str> {
    let text = sys::run(&["journalctl", "-u", UNIT, "-n", "1000", "-o", "json", "--output-fields=MESSAGE,IKE_SA_NAME", "--no-pager"]).unwrap_or_default();
    let mut out = BTreeMap::new();
    for l in text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()) {
        let (what, name) = (l["MESSAGE"].as_str().unwrap_or_default(), l["IKE_SA_NAME"].as_str().unwrap_or_default());
        if what.starts_with("CHILD_SA") && what.contains(" established") {
            out.remove(name);
            // Who was refused calls again: if it still goes on, it is back in a moment.
            out.remove("");
        } else if let Some((_, why)) = WHY.iter().find(|w| what.contains(w.0)) {
            out.insert(name.to_string(), *why);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(change: Value) -> Result<Config, String> {
        let mut t = json!({"name": "torino", "peer": "203.0.113.7", "psk": "psk-0123456789abcdef0123456789abcdef", "local": "10.1.0.0/24", "remote": "10.2.0.0/24\n10.3.0.0/24"});
        t.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        Config::new(&json!({"networks": [{"name": "ospiti", "port": "e4", "addr": "10.9.0.1/24"}], "ipsec": [t]}))
    }

    #[test]
    fn overlaps_and_secrets_are_refused() {
        assert!(row(json!({})).is_ok());
        for bad in [json!({"remote": "10.1.0.128/25"}), json!({"remote": "10.0.0.0/8"}), json!({"remote": "10.9.0.7"}), json!({"remote": "0.0.0.0/0"}), json!({"remote": "203.0.113.0/24"}), json!({"remote": "10.2.0.0/24,10.2.0.9"}),
            json!({"remote": ""}), json!({"local": ""}), json!({"psk": ""}), json!({"name": "ospiti"}), json!({"name": "wan"}), json!({"name": "include"}), json!({"peer_id": "a\" b"}), json!({"suite": "des"})] {
            assert!(row(bad.clone()).is_err(), "{bad}");
        }
        // The key itself in the place of its name: refused, and not repeated in the error.
        assert!(!row(json!({"psk": "parola-segreta"})).unwrap_err().contains("segreta"));
        // Two sites with one name: strongSwan could not tell their keys apart.
        let site = |name, peer, remote, id: &str| json!({"name": name, "peer": peer, "peer_id": id, "psk": "psk-0123456789abcdef0123456789abcdef", "local": "10.1.0.0/24", "remote": remote});
        let two = |id| Config::new(&json!({"ipsec": [site("a", "192.0.2.1", "10.2.0.0/24", "asa"), site("b", "192.0.2.2", "10.3.0.0/24", id)]}));
        assert!(two("ASA").is_err() && two("altro").is_ok());
        assert!(row(json!({"on": false, "psk": "", "remote": "0.0.0.0/0"})).is_ok());
    }

    #[test]
    fn config_of_strongswan() {
        let cfg = row(json!({"peer_id": "sede.example", "start": "trap"})).unwrap();
        let text = render(&cfg.ipsec[0], &[Ipv4Addr::new(198, 51, 100, 1), Ipv4Addr::new(198, 51, 100, 2)], b"a\"}b");
        for part in ["torino-0-1 {\n        local_ts = 10.1.0.0/24\n        remote_ts = 10.3.0.0/24\n", "id = \"sede.example\"\n    secret = 0x61227d62\n", "start_action = trap\n", "version = 2", "remote_addrs = 198.51.100.1, 198.51.100.2\n"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert_eq!(text.matches('{').count(), text.matches('}').count());
    }

    #[test]
    fn reads_what_swanctl_prints() {
        let found = parse(&mut "torino {uniqueid=3 state=ESTABLISHED remote-id=a b tasks-active=[X Y] child-sas {t-1 {name=t bytes-in=84 local-ts=[10.1.0.0/24]}}}}".chars().peekable());
        let sa = &found["torino"];
        assert_eq!((&sa["state"], &sa["tasks-active"], &sa["child-sas"]["t-1"]["bytes-in"], &sa["child-sas"]["t-1"]["local-ts"]), (&json!("ESTABLISHED"), &json!("X Y"), &json!("84"), &json!("10.1.0.0/24")));
        assert!(parse(&mut "torino {a {b=".chars().peekable()).contains_key("torino"));
    }
}
