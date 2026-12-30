//! BGP and OSPF with FRR: IPv4 only. What a neighbour says is hostile input. FRR puts a route in the kernel only through a filter that names it,
//! and no filter lets through what would cover, replace or split a network of ours. A learned route opens nothing: the rules decide.
use crate::{config::{BgpPeer, Config, Net, OspfIface, Settings}, engine::state_dir, ipsec::{self, Program, private}, sys};
use serde_json::{Value, json};
use std::{collections::{BTreeMap, BTreeSet}, env, fs, net::Ipv4Addr, os::unix::net::UnixDatagram, path::{Path, PathBuf}, process::{Child, Command, Stdio}, sync::{Mutex, mpsc::channel}, thread, time::{Duration, Instant}};

const PROGRAM: Program = Program { unit: "slopwall-routing.service", name: "FRR", tool: "vtysh", dir };
/// The sockets of FRR, as seen from outside its unit.
const RUN: &str = "/run/slopwall-routing";
const BGP: &str = "Routing: BGP: Vicini";
const OSPF: &str = "Routing: OSPF";
const ALL: Net = Net(Ipv4Addr::UNSPECIFIED, 0);
/// In the kernel the routes of FRR have these protocols: BGP, OSPF, zebra itself.
const PROTOS: [&str; 3] = ["186", "188", "11"];
/// Those that `ip` calls them by, where it knows them.
const NAMES: [&str; 3] = ["bgp", "ospf", "zebra"];

fn dir() -> PathBuf {
    state_dir().join("routing")
}

fn peers(cfg: &Config) -> impl Iterator<Item = &BgpPeer> {
    cfg.bgp_peers.iter().filter(|p| cfg.routing.on && p.on)
}

fn ifaces(cfg: &Config) -> impl Iterator<Item = &OspfIface> {
    cfg.ospf_ifaces.iter().filter(|i| cfg.routing.on && i.on)
}

// ---------------------------------------------------------------- checks

/// What nobody else may tell us the way to, as far as the config knows.
fn ours(cfg: &Config) -> Vec<(Net, String)> {
    let mut all: Vec<(Net, String)> = cfg.networks.iter().filter(|n| n.on).map(|n| (n.addr.net(), format!("la rete «{}»", n.name))).collect();
    all.extend(cfg.wg.iter().filter(|w| w.on).map(|w| (w.addr.net(), format!("l'istanza WireGuard «{}»", w.name))));
    all.extend(cfg.peers.iter().filter(|p| p.on).flat_map(|p| &p.ips).map(|n| (*n, "un peer WireGuard".into())));
    for t in cfg.ipsec.iter().filter(|t| t.on) {
        all.extend(t.local.iter().chain(&t.remote).map(|n| (*n, format!("il tunnel IPsec «{}»", t.name))));
        // Only what is written: with an address out of DNS a config that was good yesterday could be refused today.
        all.extend(t.peer.parse().ok().map(|ip| (Net(ip, 32), format!("l'altra sede di «{}»", t.name))));
    }
    all.extend(cfg.routes.iter().filter(|r| r.on).map(|r| (r.net, "una rotta scritta a mano".into())));
    all.extend(cfg.vips.iter().filter(|v| v.on).map(|v| (v.addr.net(), "un IP virtuale".into())));
    all.extend(cfg.bgp_peers.iter().filter(|p| p.on).map(|p| (Net(p.addr, 32), format!("l'indirizzo del vicino «{}»", p.name))));
    all.extend(cfg.bgp.announce.iter().chain(&cfg.ospf.announce).map(|n| (*n, "una rete che annunci tu".into())));
    // Nobody lives there: this machine, link-local, multicast.
    all.extend([(0, 8), (127, 8), (224, 3)].map(|(a, bits)| (Net(Ipv4Addr::new(a, 0, 0, 0), bits), "indirizzi riservati".into())));
    all.push((Net(Ipv4Addr::new(169, 254, 0, 0), 16), "indirizzi riservati".into()));
    // A default route is nobody's network.
    all.retain(|n| n.0.1 > 0);
    all
}

pub fn check(cfg: &Config) -> Result<(), String> {
    let taken = ours(cfg);
    let accepted = |at: &str, nets: &[Net]| match nets.iter().find_map(|n| taken.iter().find(|t| n.1 >= t.0.1 && t.0.has(n.0)).map(|t| (n, t))) {
        Some((net, (other, whose))) => Err(format!("{at}: {net} non si può accettare, sta in {other}, {whose}")),
        None => Ok(()),
    };
    // Two halves of the Internet are a default route too, without what is asked of one.
    let wide = |at: &str, nets: &[Net]| nets.iter().find(|n| (1..8).contains(&n.1)).map_or(Ok(()), |n| Err(format!("{at}: {n} è troppo larga, le reti accettate partono da /8. Per la rotta predefinita si scrive 0.0.0.0/0")));
    let reserved = |n: u32| n == 23456 || n == 65535;
    if cfg.bgp.asn.is_some_and(reserved) {
        return Err("Routing: BGP: Generale: 23456 e 65535 sono riservati, serve un altro numero di AS".into());
    }
    let mut seen = BTreeSet::new();
    for p in cfg.bgp_peers.iter().filter(|p| p.on) {
        let at = format!("{BGP}, «{}»", p.name);
        if cfg.bgp.asn.is_none() {
            return Err(format!("{at}: prima serve il tuo numero di AS, in Routing: BGP: Generale"));
        }
        if reserved(p.asn) {
            return Err(format!("{at}: 23456 e 65535 sono riservati, serve un altro numero di AS"));
        }
        if !seen.insert(p.addr) {
            return Err(format!("{at}: {} è già il vicino di un'altra riga", p.addr));
        }
        if p.addr.is_unspecified() || p.addr.is_loopback() || p.addr.is_multicast() || p.addr.is_broadcast() {
            return Err(format!("{at}: {} non è l'indirizzo di un router", p.addr));
        }
        if p.accept.contains(&ALL) && &*p.iface != "wan" {
            return Err(format!("{at}: la rotta predefinita si accetta solo da un vicino sulla WAN, perché le difese da Internet stanno lì"));
        }
        // Tables 141 and 142 decide where the Internet is: a third opinion would lose, or win at the wrong time.
        if p.accept.contains(&ALL) && cfg.wan2.on {
            return Err(format!("{at}: con la WAN di riserva accesa la rotta predefinita la sceglie lei. Togli 0.0.0.0/0, o spegni la riserva"));
        }
        if let Some(n) = p.announce.iter().find(|n| !cfg.bgp.announce.contains(n)) {
            return Err(format!("{at}: {n} non è tra le reti da annunciare di Routing: BGP: Generale"));
        }
        wide(&at, &p.accept)?;
        accepted(&at, &p.accept)?;
    }
    if cfg.ospf.accept.contains(&ALL) {
        return Err(format!("{OSPF}: Generale: la rotta predefinita da OSPF non si prende. Con BGP si può, da un vicino sulla WAN"));
    }
    wide(&format!("{OSPF}: Generale"), &cfg.ospf.accept)?;
    accepted(&format!("{OSPF}: Generale"), &cfg.ospf.accept)?;
    let mut seen = BTreeSet::new();
    match cfg.ospf_ifaces.iter().filter(|i| i.on).find(|i| !seen.insert(&*i.iface)) {
        Some(twice) => Err(format!("{OSPF}: Interfacce: «{}» c'è due volte", twice.iface)),
        None => Ok(()),
    }
}

/// What the input chain opens. After the rules: one that blocks the neighbour wins.
pub fn doors(cfg: &Config, s: &Settings) -> String {
    let bgp = peers(cfg).filter_map(|p| Some(format!("    iifname \"{}\" ip saddr {} tcp dport 179 counter accept comment \"bgp\"\n", cfg.dev(s, &p.iface)?, p.addr)));
    let ospf = ifaces(cfg).filter(|i| !i.passive).filter_map(|i| Some(format!("    iifname \"{}\" meta l4proto 89 counter accept comment \"ospf\"\n", cfg.dev(s, &i.iface)?)));
    bgp.chain(ospf).collect()
}

/// We knock too, and the answers come in whatever the doors say. When the cable of a neighbour is out the default route would lead us
/// to a stranger with the same address.
pub fn knock(cfg: &Config, s: &Settings) -> String {
    let lines: String = peers(cfg).filter_map(|p| Some(format!("    oifname != \"{}\" ip daddr {} tcp dport 179 drop\n", cfg.dev(s, &p.iface)?, p.addr))).collect();
    if lines.is_empty() { lines } else { format!("  chain bgp_out {{\n    type filter hook output priority filter;\n{lines}  }}\n") }
}

// ---------------------------------------------------------------- what FRR reads

/// With the /32 that `Net` leaves out.
fn full(n: &Net) -> String {
    format!("{}/{}", n.0, n.1)
}

/// Lets through these networks and what is inside them, except whatever is, contains or is part of something protected.
fn incoming(name: &str, accept: &BTreeSet<Net>, protected: &BTreeSet<Net>) -> String {
    let within = |n: &Net| if n.1 == 32 { full(n) } else { format!("{} le 32", full(n)) };
    let nets: Vec<&Net> = accept.iter().filter(|a| a.1 > 0).collect();
    let mut deny = BTreeSet::new();
    for p in protected.iter().filter(|p| nets.iter().any(|a| a.overlaps(p))) {
        deny.insert(within(p));
        deny.extend((1..p.1).map(|bits| p.wider(bits)).filter(|w| nets.iter().any(|a| a.1 <= w.1 && a.has(w.0))).map(|w| full(&w)));
    }
    list(name, deny.into_iter().map(|n| format!("deny {n}")).chain(accept.iter().map(|a| format!("permit {}", if a.1 == 0 { full(a) } else { within(a) }))))
}

/// Exactly these.
fn outgoing(name: &str, nets: &[Net]) -> String {
    list(name, nets.iter().map(|n| format!("permit {}", full(n))))
}

/// The last line is there also when no other is: a list that does not exist may let everything through.
fn list(name: &str, lines: impl Iterator<Item = String>) -> String {
    lines.chain(["deny any".into()]).enumerate().map(|(n, l)| format!("ip prefix-list {name} seq {} {l}\n", (n + 1) * 5)).collect::<String>()
        + &format!("route-map {name} permit 10\n match ip address prefix-list {name}\n")
}

/// The last filter, between FRR and the kernel. Every line of this has to be in force before the first neighbour is heard.
fn filters(cfg: &Config, protected: &BTreeSet<Net>) -> String {
    let mut out = String::from("no zebra nexthop kernel enable\n");
    let bgp = peers(cfg).flat_map(|p| p.accept.clone()).collect();
    let ospf = if ifaces(cfg).next().is_some() { cfg.ospf.accept.iter().copied().collect() } else { BTreeSet::new() };
    for (proto, accept) in [("bgp", bgp), ("ospf", ospf)] {
        out += &format!("{}exit\nip protocol {proto} route-map learned-{proto}\n", incoming(&format!("learned-{proto}"), &accept, protected));
    }
    out
}

/// `key`: the text of a secret. The error stops the row, not the others.
fn sessions(cfg: &Config, s: &Settings, protected: &BTreeSet<Net>, key: &dyn Fn(&crate::config::Secret, usize) -> Result<String, String>) -> (String, Vec<String>) {
    let (mut out, mut wrong) = (String::new(), vec![]);
    let id = |word: &str| cfg.routing.router_id.map_or(String::new(), |id| format!(" {word} {id}\n"));
    let secret = |k: &Option<crate::config::Secret>, max| k.as_ref().map(|k| key(k, max)).transpose();
    let away = |name: &str| format!("l'interfaccia di «{name}» è spenta");

    let mut rows = vec![];
    for p in peers(cfg) {
        match cfg.dev(s, &p.iface).ok_or(away(&p.iface)).and_then(|_| secret(&p.password, 80)) {
            Ok(password) => rows.push((p, password)),
            Err(e) => wrong.push(format!("vicino «{}»: {e}", p.name)),
        }
    }
    if let (Some(asn), false) = (cfg.bgp.asn, rows.is_empty()) {
        for (p, _) in &rows {
            out += &incoming(&format!("in-{}", p.name), &p.accept.iter().copied().collect(), protected);
            // Whoever says it is the way there, whatever they say.
            out += &format!(" set ip next-hop peer-address\nexit\n{}exit\n", outgoing(&format!("out-{}", p.name), &p.announce));
        }
        if rows.iter().any(|r| r.0.multihop) { out += "ip nht resolve-via-default\n" }
        // Without graceful restart a neighbour that is gone takes its routes along.
        out += &format!("router bgp {asn}\n{} bgp log-neighbor-changes\n bgp graceful-restart-disable\n no bgp network import-check\n", id("bgp router-id"));
        for (p, password) in &rows {
            let n = format!(" neighbor {}", p.addr);
            out += &format!("{n} remote-as {}\n", p.asn);
            // TCP takes only packets that no router has touched.
            out += &if p.multihop { if p.asn == asn { String::new() } else { format!("{n} ebgp-multihop 255\n") } } else { format!("{n} ttl-security hops 1\n") };
            if let Some(word) = password { out += &format!("{n} password {word}\n") }
            out += &format!("{n} timers 10 30\n{n} timers connect 10\n");
        }
        out += " address-family ipv4 unicast\n";
        for net in &cfg.bgp.announce { out += &format!("  network {}\n", full(net)) }
        for (p, _) in &rows {
            let n = format!("  neighbor {}", p.addr);
            out += &format!("{n} activate\n{n} route-map in-{0} in\n{n} route-map out-{0} out\n{n} maximum-prefix {1}\n", p.name, p.max);
        }
        out += " exit-address-family\nexit\n";
    }

    let mut areas = BTreeSet::new();
    for i in ifaces(cfg) {
        match cfg.dev(s, &i.iface).ok_or(away(&i.iface)).and_then(|dev| Ok((dev, secret(&i.key, 16)?))) {
            Ok((dev, key)) => {
                areas.insert(i.area);
                out += &format!("interface {dev}\n ip ospf area {}\n", i.area);
                if let Some(cost) = i.cost { out += &format!(" ip ospf cost {cost}\n") }
                if cfg.wg.iter().any(|w| w.name == i.iface) { out += " ip ospf network point-to-point\n" }
                if let Some(key) = key { out += &format!(" ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 {key}\n") }
                if i.passive { out += " ip ospf passive\n" }
                out += "exit\n";
            }
            Err(e) => wrong.push(format!("OSPF su «{}»: {e}", i.iface)),
        }
    }
    if !areas.is_empty() {
        out += &format!("{}exit\nrouter ospf\n{} log-adjacency-changes\n redistribute connected route-map announce-ospf\n redistribute kernel route-map announce-ospf\n", outgoing("announce-ospf", &cfg.ospf.announce), id("ospf router-id"));
        if cfg.ospf.announce.contains(&ALL) { out += " default-information originate\n" }
        // Between two areas this router would tell each about the other.
        if areas.len() > 1 { for a in &areas { out += &format!(" area {a} filter-list prefix announce-ospf in\n") } }
        out += "exit\n";
    }
    (out, wrong)
}

// ---------------------------------------------------------------- apply

fn rows(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

/// The networks this machine is in now, and those that the platform has a route to: whoever manages us may be behind another router.
/// LAN and Management count also while their card is away: when it comes back they must find nobody in their place.
fn here(s: &Settings) -> Result<BTreeSet<Net>, String> {
    let mut nets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for l in rows(&sys::json(&["ip", "-j", "-4", "addr"])?) {
        nets.insert(l["ifname"].as_str().unwrap_or_default().into(), rows(&l["addr_info"]).map(|a| format!("{}/{}", a["local"].as_str().unwrap_or_default(), a["prefixlen"])).collect());
    }
    for r in rows(&sys::json(&["ip", "-j", "-4", "route"])?).filter(|r| !r["protocol"].as_str().is_some_and(|p| PROTOS.contains(&p) || NAMES.contains(&p))) {
        // Without its address a card has no routes: it is away.
        let dev = nets.entry(r["dev"].as_str().unwrap_or_default().into()).or_default();
        if let Some(to) = r["dst"].as_str().filter(|d| *d != "default") { dev.insert(to.into()); }
    }
    let file = dir().join("known");
    let old: BTreeMap<String, BTreeSet<String>> = fs::read(&file).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default();
    let mut known = BTreeMap::new();
    for dev in [&*s.mgmt, &*s.lan] {
        if nets.get(dev).is_none_or(BTreeSet::is_empty) && let Some(was) = old.get(dev) { nets.insert(dev.into(), was.clone()); }
        known.insert(dev.to_string(), nets.get(dev).cloned().unwrap_or_default());
    }
    if known[&*s.mgmt].is_empty() {
        return Err("Management non ha mai avuto un indirizzo, quindi non si sa quale rete difendere dai vicini: collega il cavo, poi si parte da soli".into());
    }
    if known != old { private(&file, &json!(known).to_string())? }
    Ok(nets.values().flatten().filter_map(|n| n.parse().ok()).collect())
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let on = peers(cfg).next().is_some() || ifaces(cfg).next().is_some();
    // Nothing to do, and there never was.
    if !on && !dir().exists() {
        return Ok(());
    }
    let (mut text, mut wrong) = ([String::new(), String::new()], vec![]);
    if on {
        let mut protected = here(s)?;
        protected.extend(ours(cfg).into_iter().map(|n| n.0));
        protected.extend(ipsec::peers(cfg).into_iter().map(|ip| Net(ip, 32)));
        let key = |k: &crate::config::Secret, max: usize| String::from_utf8(ipsec::open(k)?).ok().filter(|k| k.len() <= max && k.bytes().all(|b| b.is_ascii_graphic())).ok_or(format!("la chiave è più lunga di {max} caratteri: riscrivila nella riga"));
        text[0] = filters(cfg, &protected);
        (text[1], wrong) = sessions(cfg, s, &protected, &key);
    }
    // FRR runs as root, and wants root in the group for its sockets, which this system may not have.
    let files = [("filters.conf", &*text[0]), ("sessions.conf", &*text[1]), ("group", "root:x:0:\nfrrvty:x:0:root\n")];
    // Without a session there is nothing to run, only a reason.
    let on = !text[1].is_empty();
    wrong.extend(PROGRAM.run(on, &files).err());
    let started = dir().join("started");
    if !on && started.exists() {
        wrong.extend(flush().and_then(|()| fs::remove_file(&started).map_err(|e| e.to_string())).err());
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// zebra takes its routes back when it stops, but not when it is killed.
pub fn flush() -> Result<(), String> {
    // All of them, also after one that fails.
    let done = PROTOS.map(|proto| sys::run(&["ip", "-4", "route", "flush", "proto", proto]).map(drop));
    done.into_iter().collect()
}

// ---------------------------------------------------------------- the unit

/// Inside the unit, where FRR has its usual folders. A line that vtysh does not know makes it fail.
fn load(file: &Path) -> Result<(), String> {
    sys::run(&["vtysh", "-f", &file.display().to_string()]).map(drop)
}

/// Runs FRR for as long as all of it runs. The order is the point: first the filters, then a look at whether they are in force, and only then the
/// daemons that talk to neighbours. When one dies they all go, or zebra would come back without filters.
pub fn supervise(bin: &str) -> Result<(), String> {
    let mut all: Vec<(&str, Child)> = vec![];
    let done = watch(Path::new(bin), &mut all);
    for (_, child) in &mut all { let _ = child.kill(); }
    done
}

fn watch(bin: &Path, all: &mut Vec<(&'static str, Child)>) -> Result<(), String> {
    let start = |name: &'static str| {
        let mut cmd = Command::new(bin.join(name));
        cmd.args(["-u", "root", "-g", "root", "-P", "0", "--log", "stdout"]).stdin(Stdio::null())
            // With it FRR looks for the journal, which is not in here, and falls over.
            .env_remove("JOURNAL_STREAM");
        // It has no file of its own.
        if name != "mgmtd" { cmd.args(["-f", "/dev/null"]); }
        cmd.spawn().map(|c| (name, c)).map_err(|e| format!("{name}: {e}"))
    };
    flush()?;
    let (filters, sessions) = (dir().join("filters.conf"), dir().join("sessions.conf"));
    let read = |f: &Path| fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()));
    let (want, talk) = (read(&filters)?, read(&sessions)?);

    // Since FRR 10 it holds the filters of the others.
    if bin.join("mgmtd").exists() { all.push(start("mgmtd")?) }
    all.push(start("zebra")?);
    let give_up = Instant::now() + Duration::from_secs(100);
    let patiently = |f: &dyn Fn() -> Result<(), String>| loop {
        match f() {
            Err(e) if Instant::now() > give_up => return Err(e),
            Err(_) => thread::sleep(Duration::from_millis(200)),
            done => return done,
        }
    };
    patiently(&|| {
        load(&filters)?;
        let now = sys::run(&["vtysh", "-c", "show running-config"])?;
        let now: BTreeSet<&str> = now.lines().map(str::trim).collect();
        // vtysh says nothing about a line that nobody took.
        want.lines().map(str::trim).find(|l| !now.contains(l)).map_or(Ok(()), |l| Err(format!("FRR non ha preso il filtro «{l}»")))
    })?;
    for (name, sign) in [("bgpd", "router bgp "), ("ospfd", "router ospf")] {
        if !talk.lines().any(|l| l.starts_with(sign)) { continue }
        all.push(start(name)?);
        patiently(&|| sys::run(&["vtysh", "-d", name, "-c", "show version"]).map(drop))?;
    }
    // It repeats the line, which may be the one with a password, and this ends up in the journal.
    load(&sessions).map_err(|e| format!("FRR non accetta sessions.conf: {}", e.split([':', '\n']).map(str::trim).find(|part| part.starts_with("line ")).unwrap_or("non dice dove")))?;
    if let Some(to) = env::var_os("NOTIFY_SOCKET") {
        UnixDatagram::unbound().and_then(|s| s.send_to(b"READY=1", to)).map_err(|e| format!("systemd: {e}"))?;
    }
    // One that hangs is as good as dead: its routes would stay after the neighbour is gone.
    let (hung, silent) = channel();
    for name in all.iter().map(|a| a.0).filter(|n| *n != "mgmtd") {
        let hung = hung.clone();
        thread::spawn(move || {
            while sys::run(&["vtysh", "-d", name, "-c", "show version"]).is_ok() { thread::sleep(Duration::from_secs(30)) }
            let _ = hung.send(name);
        });
    }
    loop {
        for (name, child) in all.iter_mut() {
            if let Some(how) = child.try_wait().map_err(|e| e.to_string())? { return Err(format!("{name} si è fermato: {how}")) }
        }
        if let Ok(name) = silent.try_recv() { return Err(format!("{name} non risponde più")) }
        thread::sleep(Duration::from_millis(200));
    }
}

// ---------------------------------------------------------------- what it does now

/// The engine waits for this, and so does the rollback.
fn tell(cmd: &str) -> Result<String, String> {
    sys::run(&["timeout", "5", "vtysh", "--vty_socket", RUN, "-c", cmd])
}

fn ask(cmd: &str) -> Result<Value, String> {
    let text = tell(cmd)?;
    serde_json::from_str(&text).map_err(|_| "risposta non leggibile".into())
}

/// The neighbours as bgpd tells them, by address.
pub fn bgp() -> Result<Value, String> {
    ask("show bgp neighbors json")
}

/// The routers that ospfd sees: number, interface, address, state, seconds.
pub fn ospf() -> Result<Vec<[String; 5]>, String> {
    let found = ask("show ip ospf neighbor json")?;
    // Some versions have a level more, and all of them more than one name for things.
    let nets = found["neighbors"].as_object().or(found.as_object()).cloned().unwrap_or_default();
    Ok(nets.iter().flat_map(|(id, list)| rows(list).map(move |n| {
        let text = |keys: [&str; 2]| keys.iter().find_map(|k| n[*k].as_str()).unwrap_or_default().to_string();
        let up = n["upTimeInMsec"].as_u64().unwrap_or(0) / 1000;
        [id.clone(), text(["ifaceName", "interfaceName"]).split(':').next().unwrap_or_default().into(), text(["ifaceAddress", "address"]), text(["nbrState", "state"]), up.to_string()]
    })).collect())
}

/// Who a route of the kernel comes from, if a neighbour told it.
pub fn origin(protocol: &str) -> Option<&'static str> {
    match protocol { "bgp" | "186" => Some("BGP"), "ospf" | "188" => Some("OSPF"), _ => None }
}

/// Who told us the way to this address, if it was a neighbour.
pub fn whose(ip: Ipv4Addr) -> Option<&'static str> {
    origin(sys::json(&["ip", "-j", "-4", "route", "get", "fibmatch", &ip.to_string()]).ok()?[0]["protocol"].as_str()?)
}

/// The routes in the kernel that neighbours told us.
pub fn learned() -> Vec<Value> {
    let all = sys::json(&["ip", "-j", "-4", "route"]).unwrap_or_default();
    rows(&all).filter(|r| r["protocol"].as_str().and_then(origin).is_some()).cloned().collect()
}

const NO_WAY: &str = "non c'è una strada verso quell'indirizzo";

/// Why a session is not up, in the words of a person.
const WHY: &[(&str, &str)] = &[
    ("Reached received prefix count", "ha mandato più rotte del massimo: resta chiusa finché non la riavvii"),
    ("Maximum Number of Prefixes", "di là dicono che gli mandiamo troppe rotte"),
    ("Bad Peer AS", "i numeri di AS non corrispondono: controlla il tuo e quello del vicino, dalle due parti"),
    ("Hold Timer Expired", "il vicino ha smesso di rispondere"),
    ("Administrat", "l'hanno chiusa dall'altra parte"),
    ("Peer De-configured", "di là hanno tolto la riga"),
    ("Connection Rejected", "di là rifiutano la sessione: forse manca la riga per questo firewall"),
    ("Interface down", "la porta è scollegata"),
    ("Neighbor address lost", "la porta è scollegata"),
    ("No path to specified Neighbor", NO_WAY),
    ("Waiting for peer address", NO_WAY),
    ("User reset", "l'hai riavviata tu"),
    ("Admin. shutdown", "l'hai fermata tu"),
    ("Peer closed the session", "il vicino ha chiuso la sessione"),
];

pub fn why(neighbor: &Value) -> Option<&'static str> {
    let said = |key: &str| neighbor[key].as_str().unwrap_or_default();
    // The first text says that a message was sent, the second one which.
    let text = format!("{} {}", said("lastResetDueTo"), if said("lastResetDueTo").contains("Notification") { said("lastNotificationReason") } else { "" });
    if neighbor["prefixesConfigExceedMax"] == true { return Some(WHY[0].1) }
    // It knocks, so there is a way by now: FRR 10 still says how it was when it started.
    let knocks = neighbor["bgpState"] != "Idle";
    WHY.iter().find(|w| text.contains(w.0) && !(knocks && w.1 == NO_WAY)).map(|w| w.1)
        .or((neighbor["bgpState"] != "Established").then_some("non risponde: controlla indirizzo e password, e che di là ci sia «ttl-security hops 1» se è collegato direttamente"))
}

pub fn restart(cfg: &Config, what: &str) -> Result<(), String> {
    let cmd = match what {
        "ospf" if ifaces(cfg).next().is_some() => "clear ip ospf neighbor".into(),
        name => format!("clear bgp {}", peers(cfg).find(|p| *p.name == *name).ok_or("Questa sessione non è in funzione: ricarica la pagina")?.addr),
    };
    tell(&cmd).map(drop)
}

/// Since when each session is down.
static DOWN: Mutex<BTreeMap<String, Instant>> = Mutex::new(BTreeMap::new());

/// Neighbours that have been away for a minute: a restart is no news.
pub fn trouble(cfg: &Config, s: &Settings) -> Vec<String> {
    let mut down = vec![];
    // The program that does not answer is news as well.
    let mute = |e: String| format!("Routing: FRR non risponde: {e}");
    if peers(cfg).next().is_some() {
        match bgp() { Err(e) => down.push(mute(e)), Ok(now) => down.extend(peers(cfg).filter(|p| now[p.addr.to_string()]["bgpState"] != "Established").map(|p| format!("Il vicino BGP «{}» non è collegato: le sue rotte non ci sono", p.name))) }
    }
    if ifaces(cfg).any(|i| !i.passive) {
        match ospf() { Err(e) => down.push(mute(e)), Ok(now) => down.extend(ifaces(cfg).filter(|i| !i.passive && !cfg.dev(s, &i.iface).is_some_and(|d| now.iter().any(|n| n[1] == d))).map(|i| format!("OSPF non vede nessun router su «{}». Se è giusto così, rendila passiva", i.iface))) }
    }
    let mut since = DOWN.lock().unwrap();
    since.retain(|k, _| down.contains(k));
    down.into_iter().filter(|k| since.entry(k.clone()).or_insert_with(Instant::now).elapsed() > Duration::from_secs(60)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> Net { s.parse().unwrap() }

    fn cfg(change: Value) -> Result<Config, String> {
        let mut all = json!({"routing": {"on": true}, "bgp": {"asn": 65001, "announce": "10.92.0.0/24"}, "networks": [{"name": "ospiti", "port": "e4", "addr": "10.9.0.1/24"}],
            "bgp_peers": [{"name": "core", "addr": "10.92.0.2", "asn": 4200000001u32, "accept": "10.0.0.0/8", "announce": "10.92.0.0/24"}]});
        for (k, v) in change.as_object().unwrap() {
            match (k.as_str(), v) { ("peer", v) => all["bgp_peers"][0].as_object_mut().unwrap().extend(v.as_object().unwrap().clone()), _ => all[k] = v.clone() }
        }
        Config::new(&all)
    }

    /// What FRR does with such a list: the first line that matches.
    fn passes(text: &str, given: &str) -> bool {
        let given = net(given);
        for l in text.lines().filter(|l| l.starts_with("ip prefix-list")) {
            let w: Vec<&str> = l.split(' ').collect();
            let hit = w[6] == "any" || { let n = net(w[6]); n.has(given.0) && if w.get(7) == Some(&"le") { given.1 >= n.1 } else { given.1 == n.1 } };
            if hit { return w[5] == "permit" }
        }
        unreachable!("no last line")
    }

    #[test]
    fn a_filter_never_lets_through_what_touches_ours() {
        let nets = |l: &[&str]| l.iter().map(|n| net(n)).collect::<BTreeSet<_>>();
        let text = incoming("x", &nets(&["10.0.0.0/8", "203.0.113.7"]), &nets(&["10.92.0.0/24", "10.93.0.1", "192.0.2.0/24"]));
        for (given, ok) in [("10.50.0.0/16", true), ("10.50.3.4", true), ("203.0.113.7", true), ("10.92.0.0/24", false), ("10.92.0.128/25", false), ("10.92.0.7", false), ("10.92.0.0/23", false), ("10.0.0.0/8", false), ("10.93.0.1", false), ("10.93.0.0/24", false),
            ("10.93.0.2", true), ("0.0.0.0/0", false), ("192.0.2.0/24", false), ("203.0.113.0/24", false), ("8.8.8.0/24", false)] {
            assert_eq!(passes(&text, given), ok, "{given}: {text}");
        }
        assert!(!passes(&incoming("x", &nets(&[]), &nets(&[])), "10.0.0.0/8"));
        let only = incoming("x", &nets(&["0.0.0.0/0"]), &nets(&["10.92.0.0/24"]));
        assert!(passes(&only, "0.0.0.0/0") && !passes(&only, "10.0.0.0/8") && !passes(&only, "0.0.0.0/1"));
    }

    #[test]
    fn rows_that_make_no_sense_are_refused() {
        assert!(cfg(json!({})).is_ok());
        for bad in [json!({"bgp": {}}), json!({"bgp": {"asn": 23456}}), json!({"bgp": {"asn": 65001}}), json!({"peer": {"asn": ""}}), json!({"peer": {"asn": 0}}), json!({"peer": {"accept": "10.9.0.0/24"}}), json!({"peer": {"accept": "10.9.0.128/25"}}),
            json!({"peer": {"accept": "10.92.0.7"}}), json!({"peer": {"accept": "0.0.0.0/0"}}), json!({"peer": {"accept": "0.0.0.0/0", "iface": "wan"}, "wan2": {"on": true, "iface": "x"}}), json!({"peer": {"password": "parola"}}), json!({"peer": {"addr": "224.0.0.5"}}),
            json!({"peer": {"iface": "mgmt"}}), json!({"peer": {"accept": "224.0.0.0/8"}}), json!({"routes": [{"net": "10.40.0.0/16", "via": "10.92.0.3"}], "peer": {"accept": "10.40.1.0/24"}}), json!({"ospf": {"accept": "0.0.0.0/0"}}), json!({"peer": {"accept": "128.0.0.0/1"}}), json!({"ospf": {"accept": "64.0.0.0/7"}}),
            json!({"ospf_ifaces": [{"iface": "lan"}, {"iface": "lan", "area": 1}]}), json!({"ospf_ifaces": [{"iface": "mgmt"}]}), json!({"ospf_ifaces": [{"key": "parola"}]})] {
            assert!(cfg(bad.clone()).is_err(), "{bad}");
        }
        assert!(cfg(json!({"peer": {"accept": "0.0.0.0/0", "iface": "wan"}})).is_ok());
        assert!(!cfg(json!({"peer": {"password": "parola-segreta"}})).unwrap_err().contains("segreta"));
    }

    #[test]
    fn what_frr_gets() {
        let s: Settings = serde_json::from_value(json!({"wan": "w", "lan": "l", "mgmt": "m", "leases": "x"})).unwrap();
        let c = cfg(json!({"ospf": {"announce": "0.0.0.0/0"}, "ospf_ifaces": [{"iface": "lan", "key": "psk-0123456789abcdef0123456789abcdef"}, {"iface": "ospiti", "area": 7, "passive": true}, {"iface": "wan", "on": false}]})).unwrap();
        let (text, wrong) = sessions(&c, &s, &BTreeSet::new(), &|_, _| Ok("a!#|?".into()));
        assert!(wrong.is_empty());
        for part in [" neighbor 10.92.0.2 remote-as 4200000001\n neighbor 10.92.0.2 ttl-security hops 1\n", "  neighbor 10.92.0.2 maximum-prefix 100\n", "ip prefix-list out-core seq 5 permit 10.92.0.0/24\nip prefix-list out-core seq 10 deny any\n",
            "interface l\n ip ospf area 0\n ip ospf authentication message-digest\n ip ospf message-digest-key 1 md5 a!#|?\n", "interface e4\n ip ospf area 7\n ip ospf passive\n", " default-information originate\n", " area 7 filter-list prefix announce-ospf in\n"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(!text.contains("interface w"));
        assert_eq!(doors(&c, &s), "    iifname \"l\" ip saddr 10.92.0.2 tcp dport 179 counter accept comment \"bgp\"\n    iifname \"l\" meta l4proto 89 counter accept comment \"ospf\"\n");
        assert_eq!(knock(&c, &s).lines().nth(2), Some("    oifname != \"l\" ip daddr 10.92.0.2 tcp dport 179 drop"));
        let off = cfg(json!({"routing": {"on": false}, "ospf_ifaces": [{}]})).unwrap();
        assert!(doors(&off, &s).is_empty() && knock(&off, &s).is_empty() && sessions(&off, &s, &BTreeSet::new(), &|_, _| Ok(String::new())).0.is_empty());
        // The key is not here: that neighbour stays out, and the reason is said.
        let c = cfg(json!({"peer": {"password": "psk-0123456789abcdef0123456789abcdef"}})).unwrap();
        let (text, wrong) = sessions(&c, &s, &BTreeSet::new(), &|_, _| Err("manca".into()));
        assert!(text.is_empty() && wrong == ["vicino «core»: manca"]);
    }

    #[test]
    fn reasons_in_plain_words() {
        for (given, want) in [(json!({"bgpState": "Idle", "lastResetDueTo": "BGP Notification send", "lastNotificationReason": "OPEN Message Error/Bad Peer AS"}), "AS"), (json!({"bgpState": "Idle", "lastResetDueTo": "Reached received prefix count"}), "massimo"),
            (json!({"bgpState": "Active", "lastResetDueTo": "Waiting for peer OPEN"}), "ttl-security"), (json!({"bgpState": "Connect", "lastResetDueTo": "No path to specified Neighbor"}), "password"), (json!({"bgpState": "Idle", "lastResetDueTo": "No path to specified Neighbor"}), "strada"), (json!({"bgpState": "Idle", "lastResetDueTo": "Interface down", "lastNotificationReason": "OPEN Message Error/Bad Peer AS"}), "scollegata")] {
            assert!(why(&given).unwrap().contains(want), "{given}");
        }
        assert_eq!(why(&json!({"bgpState": "Established", "lastResetDueTo": "Waiting for peer OPEN"})), None);
    }
}
