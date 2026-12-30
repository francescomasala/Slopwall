//! WireGuard. One interface per instance. Its private key is made once, lives in the state directory and never leaves it.
use crate::{config::{Config, Key, Net, Peer, Settings, Wg}, engine::state_dir, sys};
use std::{collections::{BTreeMap, BTreeSet, HashSet}, fs, io::ErrorKind, net::ToSocketAddrs, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::PathBuf, sync::Mutex, thread};

/// Marks our routes in the kernel: the others are not ours to remove.
const PROTO: &str = "51";

fn dir() -> PathBuf {
    state_dir().join("wg")
}

/// None: this instance never had a key. A broken file is an error, not a reason for a new key: the clients know the old one.
pub fn private(name: &str) -> Result<Option<Key>, String> {
    let file = dir().join(format!("{name}.key"));
    let text = match fs::read_to_string(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        r => r.map_err(|e| format!("chiave non leggibile, {}: {e}", file.display()))?,
    };
    text.trim().parse().map(Some).map_err(|()| format!("{} non contiene una chiave WireGuard: rimetti quella giusta, o cancella il file per farne una nuova", file.display()))
}

pub fn key(name: &str) -> Result<Key, String> {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap();
    if let Some(key) = private(name)? {
        return Ok(key);
    }
    let (key, file) = (new_key()?, dir().join(format!("{name}.key")));
    // The directory is closed before the key is written, so nobody can read it in between.
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir())
        .and_then(|()| sys::save(&file, key.as_bytes()))
        .and_then(|()| fs::set_permissions(&file, fs::Permissions::from_mode(0o600)))
        .map_err(|e| format!("chiave non salvata, {}: {e}", file.display()))?;
    Ok(key)
}

fn wg(args: &[&str], input: &str) -> Result<String, String> {
    sys::run_with(&[&["wg"], args].concat(), input).map_err(|e| format!("il comando wg manca o si è lamentato ({e})"))
}

pub fn new_key() -> Result<Key, String> {
    wg(&["genkey"], "")?.trim().parse().map_err(|()| "wg genkey non ha dato una chiave".into())
}

pub fn public(private: &Key) -> Result<String, String> {
    Ok(wg(&["pubkey"], private)?.trim().into())
}

/// What runs now. Interface rows have 5 columns: name, private key, public key, port, mark. Peer rows have 9:
/// interface, key, preshared key, endpoint, networks, last handshake, received, sent, keepalive.
pub fn dump() -> Result<Vec<Vec<String>>, String> {
    Ok(wg(&["show", "all", "dump"], "")?.lines().map(|l| l.split('\t').map(String::from).collect()).collect())
}

pub fn peers<'a>(cfg: &'a Config, w: &'a Wg) -> impl Iterator<Item = &'a Peer> {
    cfg.peers.iter().filter(|p| p.on && p.wg == w.name)
}

/// The kernel would take these and quietly give them to only one of the two.
fn twice(cfg: &Config) -> Option<String> {
    let mut seen = HashSet::new();
    cfg.wg.iter().filter(|w| w.on).flat_map(|w| {
        let mut all = vec![format!("la porta UDP {}", w.port)];
        for p in peers(cfg, w) {
            all.push(format!("la chiave {} dell'istanza «{}»", p.key, w.name));
            all.extend(p.ips.iter().map(|n| format!("la rete {n}")));
        }
        all
    }).find(|what| !seen.insert(what.clone()))
}

pub fn activate(cfg: &Config, _s: &Settings) -> Result<(), String> {
    // No instance, and there never was one.
    if cfg.wg.iter().all(|w| !w.on) && !dir().exists() {
        return Ok(());
    }
    if let Some(what) = twice(cfg) {
        return Err(format!("{what} compare due volte"));
    }
    let rows = dump()?;
    let mut wrong = vec![];
    for row in rows.iter().filter(|r| r.len() == 5) {
        let Some(name) = row[0].strip_prefix("wg-") else { continue };
        if cfg.wg.iter().all(|w| !w.on || *w.name != *name) && private(name).is_ok_and(|k| k.is_some_and(|k| ours(row, &k))) {
            wrong.extend(sys::run(&["ip", "link", "del", "dev", &row[0]]).err());
        }
    }
    wrong.extend(cfg.wg.iter().filter(|w| w.on).filter_map(|w| up(w, cfg, &rows).err().map(|e| format!("istanza «{}»: {e}", w.name))));
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// It runs with our key, or was left without one by a crash.
fn ours(row: &[String], key: &Key) -> bool {
    row[1] == **key || row[1] == "(none)"
}

fn up(w: &Wg, cfg: &Config, rows: &[Vec<String>]) -> Result<(), String> {
    let (dev, key) = (w.dev(), key(&w.name)?);
    let link = rows.iter().find(|r| r.len() == 5 && r[0] == dev);
    match link {
        None => { sys::run(&["ip", "link", "add", "dev", &dev, "type", "wireguard"]).map_err(|e| if e.contains("Unknown device type") { "questo kernel non ha il modulo wireguard".into() } else { e })?; }
        Some(r) if !ours(r, &key) => return Err(format!("l'interfaccia {dev} esiste già e non l'ha creata slopwall")),
        _ => {}
    }

    let line = |key: &str, ips: Vec<Net>, keepalive: u16| {
        let mut ips: Vec<_> = ips.iter().map(Net::to_string).collect();
        ips.sort();
        format!("{key} {} {keepalive}", ips.join(","))
    };
    let live: Vec<_> = rows.iter().filter(|r| r.len() == 9 && r[0] == dev).collect();
    let have: BTreeSet<_> = live.iter().map(|r| line(&r[1], r[4].split(',').filter_map(|n| n.parse().ok()).collect(), r[8].parse().unwrap_or(0))).collect();
    let want: BTreeSet<_> = peers(cfg, w).map(|p| line(&p.key, p.ips.clone(), p.keepalive.unwrap_or(0))).collect();
    if have != want || link.is_none_or(|r| r[1] != *key || r[3] != w.port.to_string()) {
        wg(&["syncconf", &dev, "/dev/stdin"], &render(w, cfg, &key))?;
    }
    for p in peers(cfg, w) {
        call(&dev, p, live.iter().find(|r| r[1] == *p.key).map(|r| &r[..]));
    }

    let info = sys::json(&["ip", "-j", "addr", "show", "dev", &dev])?;
    let addr = w.addr.to_string();
    let now: Vec<_> = info[0]["addr_info"].as_array().into_iter().flatten().filter(|a| a["family"] == "inet").map(|a| format!("{}/{}", a["local"].as_str().unwrap_or_default(), a["prefixlen"])).collect();
    for old in now.iter().filter(|a| **a != addr) {
        sys::run(&["ip", "addr", "del", old, "dev", &dev])?;
    }
    if !now.contains(&addr) {
        sys::run(&["ip", "addr", "add", &addr, "dev", &dev])?;
    }
    if !info[0]["flags"].as_array().is_some_and(|f| f.iter().any(|f| f == "UP")) {
        sys::run(&["ip", "link", "set", "dev", &dev, "up"])?;
    }
    routes(w, cfg, &dev)
}

fn render(w: &Wg, cfg: &Config, key: &Key) -> String {
    let mut out = format!("[Interface]\nPrivateKey = {key}\nListenPort = {}\n", w.port);
    for p in peers(cfg, w) {
        out += &format!("[Peer]\nPublicKey = {}\nPersistentKeepalive = {}\n", p.key, p.keepalive.unwrap_or(0));
        out.extend(p.ips.iter().map(|n| format!("AllowedIPs = {n}\n")));
    }
    out
}

/// Tells WireGuard where a peer is when that is new, or when the peer went quiet: behind a name there may be another address by now.
/// Not otherwise, because WireGuard follows peers that move. Names can take long to resolve, so nobody waits for it.
fn call(dev: &str, p: &Peer, live: Option<&[String]>) {
    static TOLD: Mutex<BTreeMap<(String, String), (String, u16)>> = Mutex::new(BTreeMap::new());
    let Some(host) = &p.host else { return };
    let to = (host.to_string(), p.port.unwrap_or(51820));
    let quiet = live.is_none_or(|r| r[3] == "(none)" || sys::now().saturating_sub(r[5].parse().unwrap_or(0)) > 135);
    let (dev, key) = (dev.to_string(), p.key.to_string());
    let old = TOLD.lock().unwrap().insert((dev.clone(), key.clone()), to.clone());
    if quiet || old.as_ref() != Some(&to) {
        thread::spawn(move || {
            let found = to.to_socket_addrs().map_err(|e| format!("{}: {e}", to.0)).and_then(|mut a| a.next().ok_or(format!("{}: nessun indirizzo", to.0)));
            if let Err(e) = found.and_then(|a| wg(&["set", &dev, "peer", &key, "endpoint", &a.to_string()], "")) {
                eprintln!("wireguard: {e}");
            }
        });
    }
}

/// The tunnel's own network has a route already. A peer with 0.0.0.0/0 may send anything, but does not become the way to the Internet:
/// the packets of the tunnel itself would go into the tunnel.
fn routes(w: &Wg, cfg: &Config, dev: &str) -> Result<(), String> {
    let want: BTreeSet<_> = peers(cfg, w).flat_map(|p| &p.ips).filter(|n| n.1 > 0 && !(n.1 >= w.addr.1 && w.addr.net().has(n.0))).map(Net::to_string).collect();
    let now = sys::json(&["ip", "-j", "route", "show", "dev", dev, "proto", PROTO])?;
    let now: BTreeSet<_> = now.as_array().into_iter().flatten().filter_map(|r| r["dst"].as_str().map(String::from)).collect();
    for old in now.difference(&want) {
        sys::run(&["ip", "route", "del", old, "dev", dev, "proto", PROTO])?;
    }
    for new in want.difference(&now) {
        // Taking over the route of the LAN or of the management port would lock people out.
        if let Some(r) = sys::json(&["ip", "-j", "route", "show", "exact", new])?.get(0) {
            return Err(format!("la rete {new} di un peer è già collegata a {}", r["dev"].as_str().unwrap_or("un'altra porta")));
        }
        sys::run(&["ip", "route", "add", new, "dev", dev, "proto", PROTO])?;
    }
    Ok(())
}
