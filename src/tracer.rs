//! The packet tracer: which way one new connection takes through the rules. It does not know the rules a second time: it reads the
//! very text that `nft::render` gives to the kernel, line by line, and asks the kernel for routes, addresses and bans.
//! Words that it does not know are an error, never a guess: whoever adds a new kind of match to the ruleset adds it to `Walk::rule`.
use crate::{config::{Config, Net, Settings}, nft, sys, wireguard};
use serde_json::Value;
use std::{cell::RefCell, collections::{HashMap, HashSet}, net::Ipv4Addr};

/// The first packet of a new connection, coming in. ICMP is a ping and has no ports.
#[derive(Clone, PartialEq, Debug)]
pub struct Packet {
    pub iif: String,
    /// tcp, udp or icmp.
    pub proto: &'static str,
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
    pub mac: Mac,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Mac {
    /// Tunnels have none.
    Without,
    Unknown,
    Is(String),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Act { Accept, Drop, Reject }

/// Where the routing sends it. None: to the firewall itself.
#[derive(Clone, PartialEq, Debug)]
pub struct Way {
    pub dev: Option<String>,
    pub via: Option<Ipv4Addr>,
}

/// What only the kernel knows. The unit tests bring their own.
pub trait World {
    fn banned(&self, ip: Ipv4Addr) -> bool;
    /// The interface that has this address, if it is one of ours.
    fn local(&self, ip: Ipv4Addr) -> Option<String>;
    /// The interface that leads to an address.
    fn towards(&self, ip: Ipv4Addr, mark: u32) -> Option<String>;
    fn route(&self, p: &Packet, mark: u32) -> Result<Way, String>;
    /// The sender that masquerade picks.
    fn sender(&self, dev: &str, hop: Ipv4Addr) -> Option<Ipv4Addr>;
}

/// What happened. Every `String` that names a rule is its comment in the ruleset.
pub struct Trace {
    /// Rule of the translation on the way in, and the destination after it.
    pub dnat: Option<String>,
    pub dst: (Ipv4Addr, u16),
    pub way: Result<Way, String>,
    /// The verdict of the rules without chaos.
    pub verdict: (Act, String),
    /// Dice on the way: how many times in a hundred, and what they say.
    pub dice: Vec<(u32, Act)>,
    /// How many times in a hundred the rules let it through, chaos included.
    pub pass: u32,
    /// The sender ends up among the banned.
    pub bans: bool,
    pub suricata: bool,
    /// Rule of the translation on the way out, and the sender after it. No address: the firewall has none, and the kernel drops.
    pub snat: Option<(String, Option<Ipv4Addr>)>,
    pub shaper: Option<String>,
    /// It goes into a tunnel that does not carry it.
    pub nobody: bool,
}

/// The way of a packet that WireGuard or IPsec drops when it comes out of the tunnel.
pub const NO_PEER: &str = "no peer";

/// `dev` is a tunnel that carries nothing between these two: in WireGuard no peer may have the far address, in IPsec the pair is not agreed.
fn stranger(cfg: &Config, dev: &str, far: Ipv4Addr, near: Ipv4Addr) -> bool {
    let has = |nets: &[Net], ip| nets.iter().any(|n| n.has(ip));
    if let Some(t) = cfg.ipsec.iter().find(|t| t.on && t.dev() == dev) { return !has(&t.remote, far) || !has(&t.local, near) }
    cfg.wg.iter().find(|w| w.on && w.dev() == dev).is_some_and(|w| !wireguard::peers(cfg, w).any(|p| has(&p.ips, far)))
}

enum End { Verdict(Act), Return, Jump(String), Dnat(String), Snat(String), Masquerade, Queue }

/// Words of a line of the ruleset. What is in braces or in quotes is one word.
fn words(line: &str) -> Vec<&str> {
    let (mut out, mut rest) = (vec![], line.trim_start());
    while let Some(first) = rest.chars().next() {
        let end = match first {
            '{' => rest.find('}').map(|n| n + 1),
            '"' => rest[1..].find('"').map(|n| n + 2),
            _ => rest.find(char::is_whitespace),
        }.unwrap_or(rest.len());
        out.push(&rest[..end]);
        rest = rest[end..].trim_start();
    }
    out
}

fn number(s: &str) -> Option<u32> {
    s.strip_prefix("0x").map_or_else(|| s.parse().ok(), |hex| u32::from_str_radix(hex, 16).ok())
}

#[derive(Debug)]
enum Is<'a> { Ip(Ipv4Addr), Num(u32), Word(&'a str) }

impl Is<'_> {
    /// One element: an address or a network, a number or a range, a name.
    fn one(&self, item: &str) -> Result<bool, String> {
        let bad = || format!("valore «{item}»");
        Ok(match self {
            Is::Ip(ip) => item.parse::<Net>().map_err(|()| bad())?.has(*ip),
            Is::Num(n) => {
                let (from, to) = item.split_once('-').unwrap_or((item, item));
                (number(from).ok_or_else(bad)?..=number(to).ok_or_else(bad)?).contains(n)
            }
            Is::Word(w) => item.trim_matches('"') == *w,
        })
    }
}

struct Walk<'a> {
    chains: HashMap<&'a str, Vec<&'a str>>,
    sets: HashMap<&'a str, Vec<&'a str>>,
    /// Lists can be long, and every rule may ask the same.
    asked: RefCell<HashMap<String, bool>>,
    world: &'a dyn World,
    p: Packet,
    oif: String,
    mark: u32,
    ct_mark: u32,
    label: u32,
    translated: bool,
    dice: Vec<(u32, Act)>,
    bans: bool,
}

/// What is between the braces.
fn items(s: &str) -> Vec<&str> {
    s.trim_matches(['{', '}', ' ']).split(',').map(str::trim).filter(|x| !x.is_empty()).collect()
}

impl<'a> Walk<'a> {
    fn new(text: &'a str, world: &'a dyn World, p: Packet) -> Self {
        let (mut chains, mut sets, mut open) = (HashMap::<&str, Vec<&str>>::new(), HashMap::new(), "");
        for line in text.lines().map(str::trim) {
            if let Some(name) = line.strip_prefix("chain ").and_then(|l| l.strip_suffix(" {")) {
                open = name;
                chains.insert(name, vec![]);
            } else if let Some((name, body)) = line.strip_prefix("set ").and_then(|l| l.split_once(' ')) {
                sets.insert(name, body.split_once("elements = ").map_or(vec![], |e| items(e.1)));
            } else if line == "}" {
                open = "";
            } else if !open.is_empty() && !line.starts_with("type ") {
                chains.get_mut(open).unwrap().push(line);
            }
        }
        Walk { chains, sets, asked: RefCell::default(), world, p, oif: String::new(), mark: 0, ct_mark: 0, label: 0, translated: false, dice: vec![], bans: false }
    }

    /// `[!=] value | { values } | @set`
    fn test(&self, it: &mut std::vec::IntoIter<&str>, what: Is) -> Result<bool, String> {
        let mut to = it.next().unwrap_or_default();
        let not = to == "!=";
        if not { to = it.next().unwrap_or_default() }
        let any = |all: &[&str]| all.iter().try_fold(false, |hit, x| Ok::<_, String>(hit || what.one(x)?));
        let hit = match (to, &what) {
            ("@banned", Is::Ip(ip)) => self.world.banned(*ip),
            (s, _) if s.starts_with('@') => {
                let key = format!("{s} {what:?}");
                let known = self.asked.borrow().get(&key).copied();
                match known {
                    Some(hit) => hit,
                    None => {
                        let hit = any(self.sets.get(&s[1..]).ok_or(format!("insieme {s}"))?)?;
                        self.asked.borrow_mut().insert(key, hit);
                        hit
                    }
                }
            }
            (s, _) if s.starts_with('{') => any(&items(s))?,
            (s, _) => what.one(s)?,
        };
        Ok(hit != not)
    }

    /// One line of the ruleset: how it ends and its comment, if the packet matches and it decides something.
    fn rule(&mut self, line: &str) -> Result<Option<(End, String)>, String> {
        let unknown = |what: &str| format!("Il tracer non sa leggere «{what}» in questa regola: {line}");
        let all = words(line);
        // The packet is IPv4: no line that looks into an IPv6 header can match it.
        if all.iter().any(|w| matches!(*w, "ip6" | "icmpv6")) { return Ok(None) }
        let mut it = all.into_iter();
        // The rest is read also after a "no": an unknown word must not hide behind it.
        let (mut hit, mut end, mut id, mut dice) = (true, None, String::new(), None);
        while let Some(w) = it.next() {
            let ok = match w {
                "iifname" => self.test(&mut it, Is::Word(&self.p.iif)),
                "oifname" => self.test(&mut it, Is::Word(&self.oif)),
                "ip" => match it.next() {
                    Some("saddr") => self.test(&mut it, Is::Ip(self.p.src)),
                    Some("daddr") => self.test(&mut it, Is::Ip(self.p.dst)),
                    _ => Err(w.into()),
                },
                "ether" if it.next() == Some("saddr") => match self.p.mac.clone() {
                    Mac::Is(mac) => self.test(&mut it, Is::Word(&mac)),
                    // Also with "!=": a packet without an Ethernet header matches neither.
                    Mac::Without => self.test(&mut it, Is::Word("")).map(|_| false),
                    Mac::Unknown if hit => return Err("Una regola guarda il MAC del mittente, e il firewall non lo conosce: scrivilo nel campo MAC".into()),
                    Mac::Unknown => self.test(&mut it, Is::Word("")),
                },
                "tcp" if it.as_slice().first() == Some(&"flags") => { it.nth(3); Ok(self.p.proto == "tcp") }
                // The size of the segments: it changes no verdict.
                "tcp" if it.as_slice().first() == Some(&"option") => { it.by_ref().for_each(drop); Ok(true) }
                "tcp" | "udp" | "th" => match it.next() {
                    Some("dport") => self.test(&mut it, Is::Num(self.p.dport.into())).map(|ok| ok && (w == "th" || w == self.p.proto)),
                    Some("sport") => self.test(&mut it, Is::Num(self.p.sport.into())).map(|ok| ok && (w == "th" || w == self.p.proto)),
                    _ => Err(w.into()),
                },
                "meta" | "ct" => match (w, it.next().unwrap_or_default()) {
                    ("meta", "l4proto") => self.test(&mut it, Is::Word(self.p.proto)),
                    ("meta", "nfproto") => self.test(&mut it, Is::Word("ipv4")),
                    ("meta", "pkttype") => self.test(&mut it, Is::Word("host")),
                    ("meta", "priority") => { it.nth(1); Ok(true) }
                    ("ct", "state") => Ok(it.next().unwrap_or_default().split(',').any(|s| s == "new")),
                    ("ct", "status") => Ok(it.next() == Some("dnat") && self.translated),
                    (_, what @ ("mark" | "label")) => {
                        let field = match (w, what) { ("meta", _) => &mut self.mark, (_, "mark") => &mut self.ct_mark, _ => &mut self.label };
                        if it.as_slice().first() == Some(&"set") {
                            let to = it.nth(1).and_then(number).ok_or_else(|| unknown(what))?;
                            if hit { *field = to }
                            Ok(true)
                        } else {
                            let now = *field;
                            self.test(&mut it, Is::Num(now))
                        }
                    }
                    (_, what) => Err(what.into()),
                },
                "fib" => {
                    let what: Vec<&str> = it.by_ref().take_while(|w| !matches!(*w, "missing" | "local")).collect();
                    match (hit, what.join(" ").as_str()) {
                        (_, "saddr . iif oif" | "saddr . mark . iif oif") => Ok(hit && self.world.towards(self.p.src, if what.contains(&"mark") { self.mark } else { 0 }).as_ref() != Some(&self.p.iif)),
                        (_, "daddr type") => Ok(hit && self.world.local(self.p.dst).is_some()),
                        (_, "daddr . iif type !=") => Ok(hit && self.world.local(self.p.dst).as_ref() != Some(&self.p.iif)),
                        (_, what) => Err(what.into()),
                    }
                }
                "numgen" => { dice = it.nth(4).and_then(number).map(|n| (n + 1).min(100)); if dice.is_some() { Ok(true) } else { Err(w.into()) } }
                "limit" => { it.nth(4); Ok(true) }
                "log" => { it.nth(3); Ok(true) }
                "add" | "update" => {
                    let set = it.next().unwrap_or_default();
                    it.next();
                    // Many packets in a minute are not one packet. The line after it drops too.
                    self.bans |= hit && set == "@banned";
                    Ok(set != "@scan_meter")
                }
                "counter" => Ok(true),
                "comment" => { id = it.next().unwrap_or_default().trim_matches('"').into(); Ok(true) }
                "queue" => { it.nth(3); end = Some(End::Queue); Ok(true) }
                "with" => { it.nth(1); Ok(true) }
                _ => {
                    end = Some(match w {
                        "accept" => End::Verdict(Act::Accept),
                        "drop" => End::Verdict(Act::Drop),
                        "reject" => End::Verdict(Act::Reject),
                        "return" => End::Return,
                        "masquerade" => End::Masquerade,
                        "jump" => End::Jump(it.next().unwrap_or_default().into()),
                        "dnat" => End::Dnat(it.nth(2).unwrap_or_default().into()),
                        "snat" => End::Snat(it.nth(2).unwrap_or_default().into()),
                        _ => return Err(unknown(w)),
                    });
                    Ok(true)
                }
            };
            hit &= ok.map_err(|what| unknown(&what))?;
        }
        if let (true, Some(n), Some(End::Verdict(v))) = (hit, dice, &end) {
            self.dice.push((n, *v));
            return Ok(None);
        }
        Ok(end.filter(|_| hit).map(|e| (e, id)))
    }

    /// None: nobody in this chain decided, or there is no such chain.
    fn chain(&mut self, name: &str) -> Result<Option<(End, String)>, String> {
        for line in self.chains.get(name).cloned().unwrap_or_default() {
            match self.rule(line)? {
                None => {}
                Some((End::Return, id)) => return Ok(Some((End::Return, id))),
                Some((End::Jump(to), _)) => if let Some(end) = self.chain(&to)?.filter(|e| !matches!(e.0, End::Return)) { return Ok(Some(end)) },
                end => return Ok(end),
            }
        }
        Ok(None)
    }
}

/// `p` comes in now: which rule says what. Order and priorities are those of the chains in `nft.rs`.
pub fn trace(cfg: &Config, s: &Settings, world: &dyn World, p: &Packet) -> Result<Trace, String> {
    let text = nft::render(cfg, s, &[]);
    let mut w = Walk::new(&text, world, p.clone());
    let mut out = Trace { dnat: None, dst: (p.dst, p.dport), way: Err(String::new()), verdict: (Act::Drop, "route".into()), dice: vec![], pass: 0, bans: false, suricata: false, snat: None, shaper: None, nobody: false };

    w.chain("wan_in")?;
    if let Some((End::Dnat(to), id)) = w.chain("prerouting")? {
        let (ip, port) = to.split_once(':').unwrap_or((&to, ""));
        w.p.dst = ip.parse().map_err(|_| format!("Traduzione non leggibile: {to}"))?;
        if !port.is_empty() { w.p.dport = port.parse().map_err(|_| format!("Traduzione non leggibile: {to}"))? }
        // The kernel only calls it a translation if something changed.
        w.translated = (w.p.dst, w.p.dport) != out.dst;
        out.dst = (w.p.dst, w.p.dport);
        out.dnat = Some(id);
    }
    out.way = if stranger(cfg, &p.iif, p.src, p.dst) { Err(NO_PEER.into()) } else { world.route(&w.p, w.mark) };
    let Ok(way) = &out.way else { return Ok(out) };

    w.oif = way.dev.clone().unwrap_or_default();
    if way.dev.is_some() {
        out.shaper = w.chain("shaper")?.map(|e| e.1);
        w.chain("mangle")?;
    }
    let hook = if way.dev.is_some() { "forward" } else { "input" };
    out.verdict = match w.chain(hook)? {
        Some((End::Verdict(v), id)) => (v, id),
        // The policy of both chains.
        _ => (Act::Drop, "policy".into()),
    };
    let (mut left, mut pass) = (100.0, 0.0);
    for (n, v) in &w.dice {
        let share = left * f64::from(*n) / 100.0;
        if *v == Act::Accept { pass += share }
        left -= share;
    }
    if out.verdict.0 == Act::Accept { pass += left }
    out.pass = pass.round() as u32;
    out.dice = w.dice.clone();
    out.bans = w.bans;
    out.suricata = matches!(w.chain(&format!("suricata_{hook}"))?, Some((End::Queue, _)));
    if let Some(dev) = &way.dev {
        out.snat = match w.chain("postrouting")? {
            Some((End::Snat(to), id)) => Some((id, Some(to.parse().map_err(|_| format!("Traduzione non leggibile: {to}"))?))),
            Some((End::Masquerade, id)) => Some((id, world.sender(dev, way.via.unwrap_or(w.p.dst)))),
            // A rule that says: leave the sender alone.
            Some((_, id)) => Some((id, Some(p.src))),
            None => None,
        };
        out.nobody = stranger(cfg, dev, w.p.dst, w.p.src);
    }
    Ok(out)
}

// ---------------------------------------------------------------- the kernel

/// The kernel answers questions about routes without sending anything.
pub struct Kernel {
    banned: HashSet<Ipv4Addr>,
    local: Vec<(Net, String)>,
}

fn rows(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

fn get(args: &[&str], mark: u32) -> Result<Value, String> {
    let mark = mark.to_string();
    let mut found = sys::json(&[&["ip", "-4", "-j", "route", "get"], args, &["mark", &mark][..if mark == "0" { 0 } else { 2 }]].concat())?;
    Ok(found[0].take())
}

impl Kernel {
    pub fn new() -> Result<Kernel, String> {
        let local = sys::json(&["ip", "-4", "-j", "route", "show", "table", "local", "type", "local"])?;
        Ok(Kernel {
            banned: nft::elements("banned").iter().filter_map(|(ip, _)| ip.as_str()?.parse().ok()).collect(),
            local: rows(&local).filter_map(|r| Some((r["dst"].as_str()?.parse().ok()?, r["dev"].as_str()?.to_string()))).collect(),
        })
    }

    /// The sender as the firewall sees it on the wire: the device itself, or the router in front of it.
    pub fn mac(&self, src: Ipv4Addr, dev: &str) -> Option<String> {
        let hop = get(&[&src.to_string()], 0).ok().and_then(|r| r["gateway"].as_str().map(String::from)).unwrap_or(src.to_string());
        rows(&sys::json(&["ip", "-4", "-j", "neigh", "show", &hop, "dev", dev]).ok()?).find_map(|n| n["lladdr"].as_str().map(String::from))
    }
}

impl World for Kernel {
    fn banned(&self, ip: Ipv4Addr) -> bool {
        self.banned.contains(&ip)
    }

    fn local(&self, ip: Ipv4Addr) -> Option<String> {
        self.local.iter().filter(|l| l.0.has(ip)).max_by_key(|l| l.0.1).map(|l| l.1.clone())
    }

    fn towards(&self, ip: Ipv4Addr, mark: u32) -> Option<String> {
        // Our own address, or a broadcast, is nobody's sender: those routes have a type.
        get(&[&ip.to_string()], mark).ok().filter(|r| r["type"].is_null()).and_then(|r| r["dev"].as_str().map(String::from))
    }

    fn route(&self, p: &Packet, mark: u32) -> Result<Way, String> {
        let r = get(&[&p.dst.to_string(), "from", &p.src.to_string(), "iif", &p.iif], mark)?;
        match r["type"].as_str() {
            None => Ok(Way { dev: r["dev"].as_str().map(String::from), via: r["gateway"].as_str().and_then(|v| v.parse().ok()) }),
            Some("local") => Ok(Way { dev: None, via: None }),
            Some(other) => Err(other.into()),
        }
    }

    fn sender(&self, dev: &str, hop: Ipv4Addr) -> Option<Ipv4Addr> {
        let all = sys::json(&["ip", "-4", "-j", "addr"]).ok()?;
        let of = |mine: bool| rows(&all).filter(move |i| !mine || i["ifname"] == dev).flat_map(|i| rows(&i["addr_info"])).filter(|a| a["scope"] == "global" && a["secondary"] != true)
            .filter_map(|a| Some((a["local"].as_str()?.parse().ok()?, a["prefixlen"].as_u64()?)));
        let near = |(ip, bits): &(Ipv4Addr, u64)| format!("{ip}/{bits}").parse::<Net>().is_ok_and(|n| n.has(hop));
        // An interface without an address borrows one from the others.
        of(true).find(near).or_else(|| of(true).next()).or_else(|| of(false).next()).map(|a| a.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// WAN w 198.51.100.1, LAN l 10.0.0.1/24, 1.2.3.4 is banned.
    struct Paper;
    impl World for Paper {
        fn banned(&self, ip: Ipv4Addr) -> bool { ip == Ipv4Addr::new(1, 2, 3, 4) }
        fn local(&self, ip: Ipv4Addr) -> Option<String> { [("198.51.100.1", "w"), ("10.0.0.1", "l")].iter().find(|l| l.0 == ip.to_string()).map(|l| l.1.into()) }
        fn towards(&self, ip: Ipv4Addr, _: u32) -> Option<String> { Some(if ip.octets()[0] == 10 { "l" } else { "w" }.into()) }
        fn route(&self, p: &Packet, _: u32) -> Result<Way, String> { Ok(Way { dev: if self.local(p.dst).is_some() { None } else { self.towards(p.dst, 0) }, via: None }) }
        fn sender(&self, _: &str, _: Ipv4Addr) -> Option<Ipv4Addr> { Some(Ipv4Addr::new(198, 51, 100, 1)) }
    }

    fn settings() -> Settings {
        serde_json::from_value(json!({"wan": "w", "lan": "l", "mgmt": "m", "leases": "x"})).unwrap()
    }

    fn packet(iif: &str, src: &str, dst: &str, dport: u16) -> Packet {
        Packet { iif: iif.into(), proto: "tcp", src: src.parse().unwrap(), sport: 50_000, dst: dst.parse().unwrap(), dport, mac: Mac::Unknown }
    }

    /// Everything that `nft::render` can write. A new kind of match belongs in here too.
    fn everything() -> Config {
        Config::new(&json!({"chaos": 5, "ids": "ips", "reflection": true, "mss_clamp": true, "block_bogons": true, "log_default": true, "trusted": "9.9.9.0/24",
            "aliases": [{"name": "a", "content": "10.0.0.0/8\n1.1.1.1"}, {"name": "p", "kind": "port", "content": "80\n8000-8100"}, {"name": "m", "kind": "mac", "content": "02:00:00:00:00:01"}],
            "networks": [{"name": "ospiti", "port": "e4", "addr": "10.0.20.1/24", "verdict": "drop"}], "wan2": {"on": true, "iface": "w2"}, "wg": [{"name": "tunnel"}],
            "ipsec": [{"name": "torino", "peer": "192.0.2.1", "psk": "psk-0123456789abcdef0123456789abcdef", "local": "10.0.0.0/24", "remote": "10.7.0.0/24"}],
            "rules": [{"action": "drop", "src": "m"}, {"action": "reject", "src": "m", "src_not": true, "log": true}, {"action": "accept", "iface": "any", "dst": "a", "dst_not": true, "proto": "both", "port": "p"},
                {"action": "drop", "dst": "firewall", "proto": "icmp"}, {"action": "accept", "iface": "wan", "dst": "10.0.0.2", "proto": "udp", "port": "1-5,9"}],
            "forwards": [{"port": "80", "to": "10.0.0.2", "to_port": 81, "src": "a", "log": true}, {"port": "p", "proto": "both", "to": "10.0.0.3"}],
            "onetoone": [{"ext": "198.51.100.9", "int": "10.0.0.9"}], "outbound": [{"nonat": true}, {"to": "198.51.100.7", "dst": "a"}, {"proto": "tcp", "port": "p"}],
            "pipes": [{"name": "tubo"}], "shaper": [{"pipe": "tubo", "src": "m"}, {"pipe": "tubo", "proto": "tcp", "port": "443"}], "suricata": {"on": true, "zones": "wan"}, "ipv6": {"on": true}, "routing": {"on": true}, "bgp": {"asn": 65001}, "bgp_peers": [{"name": "core", "addr": "10.0.0.2", "asn": 65002}], "ospf_ifaces": [{}]})).unwrap()
    }

    #[test]
    fn ipsec_carries_only_the_agreed_pairs() {
        let (cfg, at) = (everything(), |s: &str| s.parse::<Ipv4Addr>().unwrap());
        let dev = cfg.tunnels()[0].1.clone();
        for (far, near, no) in [("10.7.0.5", "10.0.0.2", false), ("10.7.0.5", "10.0.20.2", true), ("10.8.0.5", "10.0.0.2", true)] {
            assert_eq!(stranger(&cfg, &dev, at(far), at(near)), no, "{far} {near}");
        }
        assert!(!stranger(&cfg, "l", at("8.8.8.8"), at("10.0.0.2")));
    }

    #[test]
    fn every_word_of_the_ruleset_is_known() {
        let text = nft::render(&everything(), &settings(), &[]);
        let mut p = packet("l", "10.0.0.5", "8.8.8.8", 80);
        p.mac = Mac::Is("02:00:00:00:00:01".into());
        let mut w = Walk::new(&text, &Paper, p);
        // The chains that only count connections decide nothing: no packet is walked through them.
        let all: Vec<&str> = w.chains.iter().filter(|(name, _)| !name.starts_with("new_")).flat_map(|c| c.1).copied().collect();
        assert!(all.len() > 80, "{}", all.len());
        for line in all {
            if let Err(why) = w.rule(line) { panic!("{why}") }
        }
        assert!(w.rule("vlan id 3 drop").is_err_and(|e| e.contains("vlan")));
        assert!(matches!(w.rule("ip6 saddr ::1 drop"), Ok(None)) && matches!(w.rule("meta nfproto ipv6 drop"), Ok(None)));
        assert!(w.rule("iifname \"nowhere\" ip saddr @nothing drop").is_err());
    }

    #[test]
    fn the_first_rule_that_matches_decides_and_the_dice_are_counted() {
        let cfg = |more: Value| { let mut c = json!({"chaos": 1, "ids": "ips", "block_bogons": true}); c.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); Config::new(&c).unwrap() };
        let go = |c: &Config, p: Packet| trace(c, &settings(), &Paper, &p).map(|t| (t.verdict.0, t.verdict.1, t.pass));
        let c = cfg(json!({"rules": [{"on": false, "action": "drop"}, {"action": "reject", "dst": "8.8.8.8", "port": "443", "proto": "tcp"}], "forwards": [{"port": "8080", "to": "10.0.0.2", "to_port": 80}]}));
        assert_eq!(go(&c, packet("l", "10.0.0.5", "8.8.8.8", 443)).unwrap(), (Act::Reject, "r1".into(), 1));
        assert_eq!(go(&c, packet("l", "10.0.0.5", "8.8.8.8", 80)).unwrap(), (Act::Accept, "default".into(), 99));
        assert_eq!(go(&c, packet("l", "8.8.4.4", "8.8.8.8", 80)).unwrap(), (Act::Drop, "source".into(), 0));
        assert_eq!(go(&c, packet("w", "8.8.8.8", "198.51.100.1", 8080)).unwrap(), (Act::Accept, "forwarded".into(), 99));
        assert_eq!(go(&c, packet("w", "1.2.3.4", "198.51.100.1", 8080)).unwrap(), (Act::Drop, "banned".into(), 0));
        assert_eq!(go(&c, packet("w", "192.0.2.1", "198.51.100.1", 8080)).unwrap(), (Act::Drop, "bogon".into(), 0));
        assert_eq!(go(&c, packet("w", "8.8.8.8", "198.51.100.1", 23)).unwrap(), (Act::Drop, "honeypot".into(), 0));
        assert_eq!(go(&c, packet("m", "10.0.0.5", "10.0.0.1", 22)).unwrap(), (Act::Accept, "ssh".into(), 100));
        let t = trace(&c, &settings(), &Paper, &packet("w", "8.8.8.8", "198.51.100.1", 8080)).unwrap();
        assert_eq!((t.dnat.as_deref(), t.dst), (Some("f0"), (Ipv4Addr::new(10, 0, 0, 2), 80)));
        assert!(trace(&c, &settings(), &Paper, &packet("w", "8.8.8.8", "198.51.100.1", 23)).unwrap().bans);
        // A rule about a MAC that nobody knows is no answer. The rows before it still are.
        let c = cfg(json!({"aliases": [{"name": "m", "kind": "mac", "content": "02:00:00:00:00:01"}], "rules": [{"action": "drop", "proto": "udp"}, {"action": "drop", "src": "m"}]}));
        assert!(go(&c, packet("l", "10.0.0.5", "8.8.8.8", 80)).is_err_and(|e| e.contains("MAC")));
        assert_eq!(go(&c, Packet { proto: "udp", ..packet("l", "10.0.0.5", "8.8.8.8", 80) }).unwrap().1, "r0");
        assert_eq!(go(&c, Packet { mac: Mac::Is("02:00:00:00:00:01".into()), ..packet("l", "10.0.0.5", "8.8.8.8", 80) }).unwrap().1, "r1");
    }
}
