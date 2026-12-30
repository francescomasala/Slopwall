//! Bandwidth limits. Traffic is slowed where it leaves: upload on the WAN, download on the inside interface.
//! nftables puts packets in a class, HTB holds the class to its rate. What no rule matches goes at full speed.
use crate::{config::{Addr, AliasKind, Config, Settings, Shape}, nft, sys};
use std::{collections::BTreeMap, path::Path};

/// Handle of our queues (hexadecimal): how we tell them from those of others.
pub const ROOT: &str = "40c3:";

/// Rules in use: row, rule, interface and number of the class.
fn rules<'a>(cfg: &'a Config, s: &Settings) -> Vec<(usize, &'a Shape, String, usize)> {
    cfg.shaper.iter().enumerate().filter(|(_, r)| r.on).filter_map(|(at, r)| Some((at, r, cfg.dev(s, &r.iface)?, cfg.pipes.iter().position(|p| p.name == r.pipe)? + 1))).collect()
}

/// The nftables side. The first rule that matches wins: `return` leaves this chain, the filter still decides who passes.
pub fn chain(cfg: &Config, s: &Settings) -> String {
    let mut out = "  chain shaper {\n    type filter hook forward priority mangle;\n".to_string();
    let wan = nft::names(&cfg.wans(s));
    for (at, r, dev, n) in rules(cfg, s) {
        // The way back does not carry the MAC of the device inside, so the connection remembers its pipe.
        let mac = matches!(&r.src, Addr::Alias(a) if cfg.aliases.iter().any(|x| x.name == *a && x.kind == AliasKind::Mac));
        let (mark, back) = if mac { (format!("ct mark set {n} "), format!("ct mark {n} ")) } else { (String::new(), nft::source(cfg, &r.src, "daddr")) };
        out += &format!("    iifname \"{dev}\" oifname {wan} {}{}{mark}meta priority set {ROOT}{n:x} return comment \"s{at}\"\n", nft::source(cfg, &r.src, "saddr"), nft::proto(r.proto, &r.port, "dport"));
        out += &format!("    iifname {wan} oifname \"{dev}\" {back}{}meta priority set {ROOT}{n:x} return comment \"s{at}\"\n", nft::proto(r.proto, &r.port, "sport"));
    }
    out + "  }\n"
}

/// Classes every interface should have, with their Mbit/s.
pub fn wanted(cfg: &Config, s: &Settings) -> BTreeMap<String, BTreeMap<usize, u32>> {
    let mut want: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    for (_, _, dev, n) in rules(cfg, s) {
        // shortcut: two inside networks in one pipe share its upload but get its whole download each, an ifb device when someone needs one total
        want.entry(dev).or_default().insert(n, cfg.pipes[n - 1].down);
        for wan in cfg.wans(s) {
            want.entry(wan).or_default().insert(n, cfg.pipes[n - 1].up);
        }
    }
    want
}

/// What the kernel says about a class.
pub struct Class {
    pub mbit: u32,
    pub bytes: u64,
    pub packets: u64,
    pub drops: u64,
    /// Packets waiting now.
    pub queued: u64,
    pub fq_codel: bool,
}

/// From the text, because tc 6.1 has no JSON for classes.
fn parse(text: &str) -> BTreeMap<usize, Class> {
    text.split(&format!("class htb {ROOT}")).skip(1).filter_map(|c| {
        let words: Vec<&str> = c.split_whitespace().collect();
        let at = |key: &str, skip: usize| words.iter().position(|w| *w == key).and_then(|i| words.get(i + skip)).copied().unwrap_or_default();
        let num = |key, skip| at(key, skip).trim_end_matches([',', 'p']).parse().unwrap_or(0);
        let rate = at("rate", 1);
        let mbit = rate.strip_suffix("Gbit").map_or_else(|| rate.trim_end_matches("Mbit").parse(), |g| g.parse().map(|g: u32| g * 1000)).unwrap_or(0);
        Some((usize::from_str_radix(words.first()?, 16).ok()?, Class { mbit, bytes: num("Sent", 1), packets: num("Sent", 3), drops: num("(dropped", 1), queued: num("backlog", 2), fq_codel: words.contains(&"leaf") }))
    }).collect()
}

pub fn classes(dev: &str) -> Result<BTreeMap<usize, Class>, String> {
    sys::run(&["tc", "-s", "class", "show", "dev", dev]).map(|t| parse(&t))
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let want = wanted(cfg, s);
    let queues = sys::json(&["tc", "-j", "qdisc", "show"])?;
    let ours: Vec<&str> = queues.as_array().into_iter().flatten().filter(|q| q["kind"] == "htb" && q["handle"] == ROOT).filter_map(|q| q["dev"].as_str()).collect();
    for dev in ours.iter().filter(|d| !want.contains_key(**d)) {
        sys::run(&["tc", "qdisc", "del", "dev", dev, "root"]).map_err(|e| format!("{dev}: il limite di banda non si toglie: {e}"))?;
    }
    for (dev, pipes) in &want {
        let there = ours.contains(&dev.as_str());
        // An interface that is not there yet gets its turn when it comes.
        if !Path::new("/sys/class/net").join(dev).exists() || there && classes(dev)?.iter().map(|(n, c)| (n, &c.mbit)).eq(pipes) {
            continue;
        }
        let mut tc = if there { format!("qdisc del dev {dev} root\n") } else { String::new() };
        // "add" refuses to replace a queue somebody else set up.
        tc += &format!("qdisc add dev {dev} root handle {ROOT} htb\n");
        let mut leaves = String::new();
        for (n, mbit) in pipes {
            // Two milliseconds of traffic: with tc's own value the kernel's timers do not keep up with a fast pipe.
            let burst = (mbit * 250).max(3000);
            tc += &format!("class add dev {dev} parent {ROOT} classid {ROOT}{n:x} htb rate {mbit}mbit ceil {mbit}mbit burst {burst} cburst {burst} quantum 60000\n");
            leaves += &format!("qdisc add dev {dev} parent {ROOT}{n:x} fq_codel\n");
        }
        sys::run_with(&["tc", "-batch", "-"], &tc).map_err(|e| format!("{dev}: il limite di banda non entra in funzione: {e}"))?;
        // A kernel without fq_codel still limits, with a plain queue: the status page says so.
        let _ = sys::run_with(&["tc", "-force", "-batch", "-"], &leaves);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_tc_prints() {
        let found = parse("class htb 40c3:a root leaf 8001: prio 0 rate 2Gbit ceil 2Gbit burst 500000b cburst 500000b \n Sent 1514 bytes 7 pkt (dropped 3, overlimits 0 requeues 0) \n backlog 12Kb 9p requeues 0\n\n\
            class htb 40c3:1 root prio 0 rate 1500Mbit ceil 1500Mbit burst 375000b cburst 375000b \n Sent 0 bytes 0 pkt (dropped 0, overlimits 0 requeues 0) \n backlog 0b 0p requeues 0\n\n\
            class fq_codel 8001:1a parent 8001: \n (dropped 5, overlimits 0 requeues 0) \n backlog 1b 1p requeues 0\n");
        let c = &found[&10];
        assert_eq!((c.mbit, c.bytes, c.packets, c.drops, c.queued, c.fq_codel), (2000, 1514, 7, 3, 9, true));
        assert_eq!((found.len(), found[&1].mbit, found[&1].fq_codel), (2, 1500, false));
    }
}
