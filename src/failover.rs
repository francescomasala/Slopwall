//! A second WAN as a reserve. nftables treats both the same way; here is which one the default route uses.
//! The gateways are those of the platform (DHCP or fixed). We copy them into tables of our own and choose with routing rules,
//! so whoever manages the network never finds its routes changed.
use crate::{audit, config::{Config, Iface, Settings}, engine::Engine, net::MARK, nft, sys};
use serde_json::Value;
use std::{fs, net::Ipv4Addr, path::Path, sync::{Arc, Mutex}, thread, time::{Duration, Instant}};

/// Routing table, and in hexadecimal the packet mark that leads to it. Label 1 or 2 is on the connections that came in from there.
const TABLES: [(&str, &str); 2] = [("141", "0x40c31"), ("142", "0x40c32")];
const EVERY: Duration = Duration::from_secs(5);

/// Which line the traffic takes, and what the probes said.
struct State {
    /// The card of the second WAN that all this is about.
    dev: Iface,
    second: bool,
    /// Probes that failed in a row, per WAN. None until the first one.
    failed: [Option<u32>; 2],
    /// Since when the first WAN answers again.
    good: Option<Instant>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

impl State {
    /// True if the traffic has to take the other line. A line that does not answer either is no way out.
    fn judge(&mut self, up: [bool; 2], failures: u32, back: Duration, now: Instant) -> bool {
        for (n, up) in up.into_iter().enumerate() {
            self.failed[n] = Some(if up { 0 } else { self.failed[n].unwrap_or(0) + 1 });
        }
        self.good = if up[0] { self.good.or(Some(now)) } else { None };
        let dead = |n: usize| self.failed[n].is_some_and(|f| f >= failures);
        let change = if self.second { up[0] && (dead(1) || self.good.is_some_and(|t| now - t >= back)) } else { up[1] && dead(0) };
        self.second ^= change;
        change
    }
}

/// Answers leave from where the question came in, whatever line the rest of the traffic takes.
/// The mark on what comes in is for the check of the sender.
pub fn chain(cfg: &Config, s: &Settings) -> String {
    if cfg.spare().is_none() {
        return String::new();
    }
    let (mut input, mut output) = (String::new(), String::new());
    let insides = nft::names(&cfg.inside(s).into_iter().map(|i| i.1).collect::<Vec<_>>());
    for (n, (dev, (_, mark))) in cfg.wans(s).iter().zip(TABLES).enumerate() {
        let n = n + 1;
        input += &format!("    iifname \"{dev}\" ct state new ct label set {n}\n    iifname \"{dev}\" meta mark set {mark}\n    iifname {insides} ct label {n} meta mark set {mark}\n");
        output += &format!("    ct label {n} meta mark set {mark}\n");
    }
    format!("  chain wan_in {{\n    type filter hook prerouting priority mangle;\n{input}  }}\n  chain wan_out {{\n    type route hook output priority mangle;\n{output}  }}\n")
}

fn rows(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

/// Default route of an interface in one of the tables, as arguments for `ip route`.
fn gateway(routes: &Value, table: &Value, dev: &str) -> Option<Vec<String>> {
    let r = rows(routes).filter(|r| r["dst"] == "default" && r["table"] == *table && r["dev"] == dev).min_by_key(|r| r["metric"].as_u64().unwrap_or(0))?;
    let mut to = vec![];
    for (word, key) in [("via", "gateway"), ("dev", "dev"), ("src", "prefsrc")] {
        to.extend(r[key].as_str().into_iter().flat_map(|v| [word.to_string(), v.to_string()]));
    }
    Some(to)
}

fn ip(args: &[&str], more: &[String]) -> Result<(), String> {
    sys::run(&[&["ip"], args, &more.iter().map(String::as_str).collect::<Vec<_>>()].concat()).map(drop)
}

/// Ends the connections that use the addresses of a WAN: they start again on the other one.
/// `inbound`: also those that came in from there.
fn cut(dev: &str, inbound: bool) -> Result<(), String> {
    let sides: &[&str] = if inbound { &["--reply-dst", "--orig-dst"] } else { &["--reply-dst"] };
    let found = sys::json(&["ip", "-j", "-4", "addr", "show", "dev", dev]).unwrap_or_default();
    for addr in rows(&found).flat_map(|i| rows(&i["addr_info"])).filter_map(|a| a["local"].as_str()) {
        for side in sides {
            // Finding none is an error for conntrack.
            if let Err(e) = sys::run(&["conntrack", "-D", "-f", "ipv4", side, addr]) && !e.contains(" 0 flow entries") {
                return Err(format!("connessioni di {dev} non chiuse: {e}"));
            }
        }
    }
    Ok(())
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let mut wrong: Vec<String> = vec![];
    let spare = cfg.spare();
    let routes = sys::json(&["ip", "-j", "-4", "route", "show", "table", "all"])?;
    let ours: Vec<(String, String)> = rows(&sys::json(&["ip", "-j", "-4", "rule", "show"])?).filter(|r| r["protocol"] == MARK)
        .map(|r| (r["priority"].to_string(), r["table"].as_str().unwrap_or_default().to_string())).collect();
    let old = |n: usize| rows(&routes).find(|r| r["table"] == TABLES[n].0).and_then(|r| r["dev"].as_str()).map(String::from);

    let mut state = STATE.lock().unwrap();
    // After a crash the kernel remembers.
    let was = state.as_ref().map(|s| s.dev.to_string()).or(old(1));
    let was_second = ours.iter().any(|r| r.0 == "14003" && r.1 == TABLES[1].0);
    let same = spare.map(|d| d.to_string()) == was;
    if !same || state.is_none() {
        *state = spare.map(|dev| State { dev: dev.clone(), second: same && was_second, failed: [None; 2], good: None });
    }
    let second = state.as_ref().is_some_and(|s| s.second);

    let mut want: Vec<(&str, &str, &[&str])> = vec![];
    if let Some(spare) = spare {
        for (n, dev) in [&s.wan, spare].into_iter().enumerate() {
            let table = TABLES[n].0;
            if !Path::new("/sys/class/net").join(&**dev).exists() {
                wrong.extend((n > 0).then(|| format!("la porta {dev} non c'è")));
                continue;
            }
            // Strict checking of the sender would refuse the answers on the line that is not in use. Our rules check it for both.
            let filter = format!("/proc/sys/net/ipv4/conf/{dev}/rp_filter");
            if fs::read_to_string(&filter).is_ok_and(|v| v.trim() != "2") {
                wrong.extend(fs::write(&filter, "2").err().map(|e| format!("{filter}: {e}")));
            }
            match (gateway(&routes, &Value::Null, dev), gateway(&routes, &table.into(), dev)) {
                (new, now) if new == now => {}
                (Some(new), now) => {
                    // While it had none, what left took the reserve: those connections cannot go on from here.
                    if n == 0 && now.is_none() && same && !second {
                        wrong.extend(cut(spare, false).err());
                    }
                    wrong.extend(ip(&["route", "replace", "default", "table", table, "proto", MARK, "onlink"][..if new[0] == "via" { 8 } else { 7 }], &new).err());
                }
                (None, _) => wrong.extend(ip(&["route", "flush", "table", table], &[]).err()),
            }
        }
        want = vec![("14000", "main", &["suppress_prefixlength", "0"]), ("14001", TABLES[0].0, &["fwmark", TABLES[0].1]), ("14002", TABLES[1].0, &["fwmark", TABLES[1].1]), ("14003", TABLES[second as usize].0, &[])];
    }
    // The new ones first: never a moment without. A table without a route leads to the next rule, and in the end to the routes of the platform.
    for (pref, table, how) in want.iter().filter(|w| !ours.iter().any(|r| r.0 == w.0 && r.1 == w.1)) {
        wrong.extend(ip(&[&["rule", "add", "pref", pref, "table", table, "protocol", MARK], *how].concat(), &[]).err());
    }
    for (pref, table) in ours.iter().filter(|r| !want.iter().any(|w| r.0 == w.0 && r.1 == w.1)) {
        wrong.extend(ip(&["rule", "del", "pref", pref, "table", table, "protocol", MARK], &[]).err());
    }
    if spare.is_none() {
        for (n, (table, _)) in TABLES.into_iter().enumerate().filter(|(n, _)| old(*n).is_some()) {
            wrong.extend(ip(&["route", "flush", "table", table], &[]).err().map(|e| format!("tabella {}: {e}", n + 1)));
        }
    }

    // Only now that the packets take the new way.
    match was {
        Some(was) if !same => wrong.extend(cut(&was, true).err()),
        Some(was) if was_second && !second => wrong.extend(cut(&was, false).err()),
        _ if !was_second && second => wrong.extend(cut(&s.wan, true).err()),
        _ => {}
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// Whether somebody on the Internet answers through this card.
fn answers(dev: &str, probe: &[Ipv4Addr]) -> bool {
    thread::scope(|t| {
        let all: Vec<_> = probe.iter().map(|ip| t.spawn(move || sys::run(&["ping", "-n", "-q", "-c1", "-W2", "-w2", "-I", dev, &ip.to_string()]).is_ok())).collect();
        all.into_iter().fold(false, |any, h| h.join().unwrap() || any)
    })
}

/// Probes for as long as the daemon lives, without holding the engine.
pub fn start(e: &Arc<Engine>) {
    let e = e.clone();
    thread::spawn(move || loop {
        thread::sleep(EVERY);
        let cfg = e.view().running;
        let Some(spare) = cfg.spare() else { continue };
        let probe = &cfg.wan2.probe;
        let up = thread::scope(|t| {
            let first = t.spawn(|| answers(&e.settings.wan, probe));
            let second = answers(spare, probe);
            [first.join().unwrap(), second]
        });
        let changed = {
            let mut state = STATE.lock().unwrap();
            // The config may have changed in the meantime.
            let Some(st) = state.as_mut().filter(|st| st.dev == *spare) else { continue };
            st.judge(up, cfg.wan2.failures, Duration::from_secs(cfg.wan2.back), Instant::now()).then_some(st.second)
        };
        if let Some(second) = changed {
            audit::log("sistema", &if second { format!("La WAN {} non risponde: si esce dalla riserva {spare}", e.settings.wan) } else { format!("Si torna dalla riserva {spare} alla WAN {}", e.settings.wan) });
            // `tend` tries again.
            if let Err(why) = e.refresh_wan() {
                eprintln!("failover: {why}");
            }
        }
    });
}

/// For the pages: whether the second WAN is in use, and whether each one answers. None: it is off.
pub fn now() -> Option<(bool, [Option<bool>; 2])> {
    STATE.lock().unwrap().as_ref().map(|s| (s.second, s.failed.map(|f| f.map(|n| n == 0))))
}

pub fn trouble() -> Option<String> {
    match now()? {
        (true, _) => Some("La prima WAN non risponde o è appena tornata: si esce da quella di riserva".into()),
        (_, [_, Some(false)]) => Some("La WAN di riserva non risponde: se cade la prima, si resta senza Internet".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn goes_over_and_comes_back() {
        let t = Instant::now();
        let mut s = State { dev: "x".parse().unwrap(), second: false, failed: [None; 2], good: None };
        let mut at = |secs: u64, up: [bool; 2]| { s.judge(up, 3, Duration::from_secs(60), t + Duration::from_secs(secs)); s.second };
        assert!(![at(0, [true, true]), at(5, [false, true]), at(10, [false, true]), at(15, [true, true]), at(20, [false, true]), at(25, [false, false])].contains(&true));
        assert!(!at(30, [false, false]), "the other one is dead too");
        assert!(at(35, [false, true]));
        // One good answer is not enough, and a bad one starts the wait again.
        assert!([at(40, [true, true]), at(90, [true, true]), at(95, [false, true]), at(100, [true, true]), at(155, [true, true])].iter().all(|x| *x));
        assert!(!at(160, [true, true]));
        assert!([at(170, [false, true]), at(175, [false, true]), at(180, [false, true])][2]);
        // The reserve dies: back at once.
        assert!([at(185, [false, false]), at(190, [false, false]), at(195, [false, false])].iter().all(|x| *x) && !at(200, [true, false]));
    }
}
