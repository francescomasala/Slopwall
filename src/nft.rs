//! Config to nftables, and back: counters.
use crate::{config::{Action, Addr, AliasKind, Config, Ids, Ports, Proto, Rule, Schedule, Settings}, failover, ipsec, ipv6, lists, routing, shaper, suricata, sys};
use serde_json::Value;
use std::{collections::BTreeMap, fs, sync::Mutex};

/// Mark on connections that came in through a port forward. Not just any DNAT: one-to-one needs a WAN rule, and Docker
/// publishes ports of its own. The shaper uses 1 to 500.
const FORWARDED: &str = "0x40c30";

const NET6: &str = "ip6 saddr & ffff:ffff:ffff:ffff::";

/// Is it time for the rules on this schedule?
fn now_active(s: &Schedule, (day, minute): (usize, u16)) -> bool {
    const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];
    let on = |day: usize| s.days.split(',').any(|d| d == DAYS[day]);
    if s.from <= s.to { on(day) && (s.from..s.to).contains(&minute) } else { on(day) && minute >= s.from || on((day + 6) % 7) && minute < s.to }
}

/// Changes when some schedule starts or ends: then the rules have to be loaded again.
pub fn schedules(cfg: &Config) -> Vec<bool> {
    let now = sys::weekday_minute(sys::now());
    cfg.schedules.iter().map(|s| now_active(s, now)).collect()
}

fn addr(cfg: &Config, dir: &str, a: &Addr, not: bool) -> String {
    let ne = if not { "!= " } else { "" };
    match a {
        Addr::Any | Addr::Me => String::new(),
        Addr::Net(n) => format!("ip {dir} {ne}{n} "),
        Addr::Alias(n) if cfg.aliases.iter().any(|x| x.name == *n && x.kind == AliasKind::Mac) => format!("ether saddr {ne}@a_{n} "),
        Addr::Alias(n) => format!("ip {dir} {ne}@a_{n} "),
    }
}

pub fn is_mac(cfg: &Config, a: &Addr) -> bool {
    matches!(a, Addr::Alias(n) if cfg.aliases.iter().any(|x| x.name == *n && x.kind == AliasKind::Mac))
}

/// Whether a rule names IPv4 addresses: it cannot see the same devices over IPv6. One that blocks then stops IPv6 for its whole network.
pub fn blind(cfg: &Config, r: &Rule) -> bool {
    [&r.src, &r.dst].into_iter().any(|a| matches!(a, Addr::Net(_) | Addr::Alias(_)) && !is_mac(cfg, a))
}

/// Interfaces for a match.
pub fn names(devs: &[String]) -> String {
    match devs {
        [one] => format!("\"{one}\""),
        all => format!("{{ {} }}", all.iter().map(|d| format!("\"{d}\"")).collect::<Vec<_>>().join(", ")),
    }
}

fn set(ports: &Ports) -> String {
    match ports {
        Ports::Alias(n) => format!("@a_{n}"),
        p => format!("{{ {} }}", p.to_string().replace(',', ", ")),
    }
}

/// `side` is dport, or sport for the way back.
pub fn proto(p: Proto, ports: &Ports, side: &str) -> String {
    match (p, ports) {
        (Proto::Any, _) => String::new(),
        (Proto::Both, Ports::Any) => "meta l4proto { tcp, udp } ".into(),
        (Proto::Both, _) => format!("meta l4proto {{ tcp, udp }} th {side} {} ", set(ports)),
        (Proto::Icmp, _) => "meta l4proto { icmp, icmpv6 } ".into(),
        (_, Ports::Any) => format!("meta l4proto {p} "),
        _ => format!("{p} {side} {} ", set(ports)),
    }
}

pub fn source(cfg: &Config, a: &Addr, dir: &str) -> String {
    addr(cfg, dir, a, false)
}

fn log(on: bool, m: &str, verdict: Action, id: &str) -> String {
    // The limit keeps a flood from drowning the log, not the filter.
    if on { format!("    {m}limit rate 50/second burst 100 packets log prefix \"{verdict} {id}\" group 403\n") } else { String::new() }
}

fn verdict(m: &str, v: Action, id: &str) -> String {
    match v {
        Action::Reject => format!("    {m}meta l4proto tcp counter reject with tcp reset comment \"{id}\"\n    {m}counter reject comment \"{id}\"\n"),
        v => format!("    {m}counter {v} comment \"{id}\"\n"),
    }
}

/// `stale`: alias sets that are in the kernel now.
pub fn render(cfg: &Config, s: &Settings, stale: &[String]) -> String {
    let (wan, mgmt) = (names(&cfg.wans(s)), &*s.mgmt);
    let inside = cfg.inside(s);
    let tunnels = cfg.tunnels();
    let (far, callers) = (format!("{{ {} }}", tunnels.iter().map(|t| format!("\"{}\"", t.1)).collect::<Vec<_>>().join(", ")), ipsec::peers(cfg));
    let insides = format!("{{ {} }}", inside.iter().map(|i| format!("\"{}\"", i.1)).collect::<Vec<_>>().join(", "));
    // nft refuses "< 100", and the tests need 100.
    let dice = format!("numgen random mod 100 <= {} ", cfg.chaos.max(1) - 1);
    let chaos = |m: &str, v: Action| if cfg.chaos == 0 { String::new() } else { format!("    {m}{dice}counter {v} comment \"chaos\"\n") };
    let ips = cfg.ids == Ids::Ips;
    let v6 = cfg.ipv6.on;

    let mut out = String::from("table inet slopwall {\n");
    // Declaring what already exists changes nothing, so the bans and their timers survive.
    for (name, of, ttl) in [("banned", "ipv4_addr", cfg.ban_minutes), ("honeypot", "ipv4_addr . inet_service", 60), ("scanner", "ipv4_addr", 60), ("scan_meter", "ipv4_addr", 1)] {
        out += &format!("  set {name} {{ type {of}; size 65536; flags dynamic,timeout; timeout {ttl}m; }}\n");
    }
    if v6 {
        for (name, of, ttl) in [("banned6", "ipv6_addr", cfg.ban_minutes), ("honeypot6", "ipv6_addr . inet_service", 60), ("scanner6", "ipv6_addr", 60), ("scan_meter6", "ipv6_addr", 1)] {
            out += &format!("  set {name} {{ type {of}; size 65536; flags dynamic,timeout; timeout {ttl}m; }}\n");
        }
    }
    out += "  set sites { type ipv4_addr; }
  chain wan_closed { }
  chain input { type filter hook input priority filter; policy drop; }
  chain forward { type filter hook forward priority filter; policy drop; }
  chain mangle { type filter hook forward priority mangle; }
  chain prerouting { type nat hook prerouting priority dstnat; }
  chain postrouting { type nat hook postrouting priority srcnat; }
  counter new_tcp { }
  counter new_udp { }
  chain new_in { type filter hook input priority 300; }
  chain new_out { type filter hook postrouting priority 300; }
}
flush table inet slopwall
flush set inet slopwall sites\n";
    for name in stale {
        out += &format!("delete set inet slopwall {name}\n");
    }
    out += "table inet slopwall {\n";
    if !callers.is_empty() {
        out += &format!("  set sites {{ type ipv4_addr; elements = {{ {} }} }}\n", callers.iter().map(|ip| ip.to_string()).collect::<Vec<_>>().join(", "));
    }
    for a in &cfg.aliases {
        let (of, items): (_, Vec<String>) = match a.kind {
            AliasKind::Net => ("ipv4_addr", a.content.lines().map(String::from).collect()),
            AliasKind::Url => ("ipv4_addr", a.content.lines().flat_map(lists::nets).map(|n| n.to_string()).collect()),
            AliasKind::Port => ("inet_service", a.content.lines().map(String::from).collect()),
            // The tracer compares these texts with its own, and nft does not care.
            AliasKind::Mac => ("ether_addr", a.content.lines().map(str::to_ascii_lowercase).collect()),
        };
        let flags = if a.kind == AliasKind::Mac { "" } else { " flags interval; auto-merge;" };
        let items = if items.is_empty() { String::new() } else { format!(" elements = {{ {} }}", items.join(", ")) };
        out += &format!("  set a_{} {{ type {of};{flags}{items} }}\n", a.name);
    }

    // Everything from the WAN that nobody asked for ends here. Every path drops.
    // Neighbours' broadcast chatter is not a scan. Adding to a full set ends that rule, so the ban has its own.
    out += "  chain wan_closed {\n    meta pkttype != host counter drop comment \"wan_drop\"\n";
    out += &log(cfg.log_default, "", Action::Drop, "wan_drop");
    if v6 && cfg.ids != Ids::Off {
        // The provider's router has such an address. Whoever has one IPv6 address has the whole /64, so that is what gets banned.
        out += "    ip6 saddr fe80::/10 counter drop comment \"wan_drop\"\n";
        let (m, ban) = ("meta nfproto ipv6 ", if ips { format!("add @banned6 {{ {NET6} }} ") } else { String::new() });
        if cfg.trap_ports != Ports::Any {
            let trap = proto(Proto::Tcp, &cfg.trap_ports, "dport");
            out += &format!("    {m}{trap}update @honeypot6 {{ ip6 saddr . tcp dport }}\n    {m}{trap}{ban}counter drop comment \"honeypot\"\n");
        }
        out += &format!("    {m}update @scan_meter6 {{ {NET6} limit rate over {0}/minute burst {0} packets }} {ban}update @scanner6 {{ ip6 saddr }} counter drop comment \"scan\"\n", cfg.scan_rate);
        out += &format!("    {m}counter drop comment \"wan_drop\"\n");
    }
    if cfg.ids != Ids::Off {
        if cfg.trusted != Addr::Any {
            out += &format!("    {}counter drop comment \"wan_drop\"\n", addr(cfg, "saddr", &cfg.trusted, false));
        }
        let ban = if ips { "add @banned { ip saddr } " } else { "" };
        if cfg.trap_ports != Ports::Any {
            let trap = proto(Proto::Tcp, &cfg.trap_ports, "dport");
            out += &format!("    {trap}update @honeypot {{ ip saddr . tcp dport }}\n    {trap}{ban}counter drop comment \"honeypot\"\n");
        }
        out += &format!("    update @scan_meter {{ ip saddr limit rate over {0}/minute burst {0} packets }} {ban}update @scanner {{ ip saddr }} counter drop comment \"scan\"\n", cfg.scan_rate);
    }
    out += "    counter drop comment \"wan_drop\"\n  }\n";

    let not_trusted = if cfg.trusted == Addr::Any { String::new() } else { addr(cfg, "saddr", &cfg.trusted, true) };
    let mut banned = if ips { format!("    iifname {wan} {not_trusted}ip saddr @banned counter drop comment \"banned\"\n") } else { String::new() };
    if ips && v6 {
        let spared = if is_mac(cfg, &cfg.trusted) { &*not_trusted } else { "" };
        banned += &format!("    iifname {wan} {spared}{NET6} @banned6 counter drop comment \"banned\"\n");
    }
    if cfg.block_bogons {
        banned += &format!("    iifname {wan} ip saddr {{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3 }} counter drop comment \"bogon\"\n");
    }

    let active = schedules(cfg);
    let live = |r: &Rule| r.on && r.schedule.as_ref().is_none_or(|n| cfg.schedules.iter().zip(&active).any(|(s, on)| s.name == *n && *on));
    let rules: Vec<_> = cfg.rules.iter().enumerate().filter(|(_, r)| live(r)).collect();
    let from = |r: &Rule| match &*r.iface {
        // A floating pass is for the inside networks: what opens from the Internet has to say so.
        "any" if r.action == Action::Accept => Some(format!("iifname {insides} ")),
        "any" => Some(String::new()),
        "wan" => Some(format!("iifname {wan} ")),
        z => cfg.dev(s, z).map(|d| format!("iifname \"{d}\" ")),
    };
    // What stands in for a rule that cannot see IPv6. Chaos does not touch it.
    let stop6 = |from: &str, r: &Rule, id: &str| {
        if !v6 || r.action == Action::Accept || !blind(cfg, r) { return String::new() }
        let mac = if is_mac(cfg, &r.src) { addr(cfg, "saddr", &r.src, r.src_not) } else { String::new() };
        let m = format!("{from}meta nfproto ipv6 {mac}{}", proto(r.proto, &r.port, "dport"));
        log(r.log, &m, r.action, id) + &verdict(&m, r.action, id)
    };
    let body = |r: &Rule| format!("{}{}{}", addr(cfg, "saddr", &r.src, r.src_not), addr(cfg, "daddr", &r.dst, r.dst_not), proto(r.proto, &r.port, "dport"));

    // The sender has to be behind the interface that it came from. With two WANs the mark says which default route to look at.
    let mark = if cfg.spare().is_some() { " . mark" } else { "" };
    // Established comes before the ban check: sources can be forged, and a forged ban on 9.9.9.9 must not kill DNS.
    // SSH from MGMT comes before the source check: a routing mistake must not lock the admin out.
    // The addresses of the neighbours, checked by the kernel to come from next door: no rule and no ban may stop them.
    // Only the provider may say where the Internet is, and only its DHCP answers.
    let (first, next_door, icmp, wan_shut) = if v6 {
        (format!("    icmpv6 type {{ nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert }} accept
    iifname \"{0}\" icmpv6 type nd-router-advert accept
    iifname \"{0}\" ip6 saddr fe80::/10 udp dport 546 accept\n", s.wan),
            format!("    iifname {} udp dport 547 accept\n", names(&ipv6::networks(cfg, s).into_iter().map(|n| n.1).collect::<Vec<_>>())),
            "meta l4proto icmp accept comment \"ping\"
    icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } accept comment \"ping\"",
            // No row can name an IPv6 address, so none can open this.
            format!("    iifname {wan} meta nfproto ipv6 jump wan_closed\n"))
    } else {
        (String::new(), String::new(), "meta l4proto { icmp, icmpv6 } accept comment \"ping\"", String::new())
    };
    out += &format!("  chain input {{
    iifname \"lo\" accept
    ct state established,related accept
    ct state invalid drop
    iifname \"{mgmt}\" tcp dport 22 accept comment \"ssh\"
    iifname {insides} udp dport 67 accept comment \"dhcp\"
{first}{next_door}    fib saddr{mark} . iif oif missing drop comment \"source\"
{banned}    {icmp}
{wan_shut}");
    for (n, r) in rules.iter().filter(|(_, r)| r.dst == Addr::Me) {
        let Some(from) = from(r) else { continue };
        let (id, m) = (format!("r{n}"), format!("{from}{}", body(r)));
        out += &(log(r.log, &m, r.action, &id) + &verdict(&m, r.action, &id) + &stop6(&from, r, &id));
    }
    out += &format!("    iifname {insides} meta l4proto {{ tcp, udp }} th dport 53 accept comment \"dns\"\n");
    for w in cfg.wg.iter().filter(|w| w.on) {
        out += &format!("    iifname {wan} udp dport {} counter accept comment \"wg_{}\"\n", w.port, w.name);
    }
    if !tunnels.is_empty() {
        for what in ["udp dport { 500, 4500 }", "meta l4proto esp"] {
            out += &format!("    iifname {wan} ip saddr @sites {what} counter accept comment \"ipsec\"\n");
        }
    }
    out += &routing::doors(cfg, s);
    out += &format!("    iifname {wan} jump wan_closed\n  }}\n");
    out += &routing::knock(cfg, s);

    // MGMT forwards nothing. IPv6 is routed only if somebody switched it on, and only between the inside networks that have it and the first WAN.
    // It comes first: switched off, it stops what was open too.
    let routed = if v6 {
        let on = names(&[s.wan.to_string()].into_iter().chain(ipv6::networks(cfg, s).into_iter().map(|n| n.1)).collect::<Vec<_>>());
        format!("iifname != {on} meta nfproto ipv6 drop\n    oifname != {on} meta nfproto ipv6 drop")
    } else {
        "meta nfproto ipv6 drop".into()
    };
    // Without its interface the route is gone too, and the packets for the other site would go out in the clear.
    let there: Vec<_> = cfg.ipsec.iter().filter(|t| t.on).flat_map(|t| &t.remote).map(|n| n.to_string()).collect();
    let leak = if there.is_empty() { String::new() } else {
        format!("    oifname {wan} ip daddr {{ {} }} counter drop comment \"ipsec_leak\"\n", there.join(", "))
    };
    out += &format!("  chain forward {{
    {routed}
{leak}    ct state established,related accept
    ct state invalid drop
    iifname \"{mgmt}\" drop comment \"mgmt\"
    oifname \"{mgmt}\" drop comment \"mgmt\"
    fib saddr{mark} . iif oif missing drop comment \"source\"
{banned}{wan_shut}");
    for (n, r) in rules.iter().filter(|(_, r)| r.dst != Addr::Me) {
        let Some(from) = from(r) else { continue };
        let (id, m) = (format!("r{n}"), body(r));
        // "Anywhere" is the Internet: inside networks talk to each other only when a rule names a destination.
        let out_wan = format!("oifname {wan} ");
        // An exclusion names none, so it must not open more than the same rule without it.
        let to = if (r.dst == Addr::Any || r.dst_not) && r.action == Action::Accept { &*out_wan } else { "" };
        let real = format!("{from}{to}{m}");
        // Chaos turns the verdict around only from the inside to the Internet. From the WAN and from other sites it can only drop,
        // and from a site to the inside there are no dice at all.
        if &*r.iface != "wan" && !tunnels.iter().any(|t| t.0 == *r.iface) {
            let opposite = if r.action == Action::Accept { Action::Drop } else { Action::Accept };
            let inside_only = if &*r.iface == "any" { format!("iifname {insides} ") } else { from.clone() };
            out += &chaos(&format!("{inside_only}{out_wan}{m}"), opposite);
        } else if r.action == Action::Accept {
            out += &chaos(&if &*r.iface == "wan" { real.clone() } else { format!("{from}{out_wan}{m}") }, Action::Drop);
        }
        out += &(log(r.log, &real, r.action, &id) + &verdict(&real, r.action, &id) + &stop6(&from, r, &id));
    }
    // One-to-one only translates: a WAN rule decides who gets in.
    let forwarded = format!("iifname {wan} oifname {insides} ct status dnat ct mark {FORWARDED} ");
    out += &(chaos(&forwarded, Action::Drop) + &format!("    {forwarded}accept comment \"forwarded\"\n"));
    if cfg.reflection {
        out += &format!("    iifname {insides} oifname {insides} ct status dnat ct mark {FORWARDED} accept comment \"forwarded\"\n");
    }
    for (name, dev, v) in &inside {
        let m = format!("iifname \"{dev}\" oifname {wan} ");
        let id = if name == "lan" { "default".to_string() } else { format!("default_{name}") };
        out += &(chaos(&m, if *v == Action::Accept { Action::Drop } else { Action::Accept }) + &verdict(&m, *v, &id));
    }
    out += &format!("    iifname {wan} jump wan_closed\n    counter drop comment \"inside_drop\"\n  }}\n  chain mangle {{\n");
    if cfg.mss_clamp {
        out += &format!("    oifname {wan} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n    iifname {wan} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n");
        if !tunnels.is_empty() {
            out += &format!("    oifname {far} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n    iifname {far} tcp flags syn / syn,rst tcp option maxseg size set rt mtu\n");
        }
    }
    out += "  }\n  chain prerouting {\n";
    for (n, f) in cfg.forwards.iter().enumerate().filter(|(_, f)| f.on) {
        let m = format!("{}{}", addr(cfg, "saddr", &f.src, false), proto(f.proto, &f.port, "dport"));
        let to = f.to_port.map_or(String::new(), |p| format!(":{p}"));
        out += &log(f.log, &format!("meta nfproto ipv4 iifname {wan} fib daddr type local {m}"), Action::Accept, &format!("f{n}"));
        out += &format!("    meta nfproto ipv4 iifname {wan} fib daddr type local {m}counter ct mark set {FORWARDED} dnat ip to {}{to} comment \"f{n}\"\n", f.to);
        if cfg.reflection {
            out += &format!("    meta nfproto ipv4 iifname {insides} fib daddr type local fib daddr . iif type != local {m}counter ct mark set {FORWARDED} dnat ip to {}{to} comment \"f{n}\"\n", f.to);
        }
    }
    for (n, o) in cfg.onetoone.iter().enumerate().filter(|(_, o)| o.on) {
        out += &format!("    iifname \"{}\" ip daddr {} counter dnat ip to {} comment \"b{n}\"\n", s.wan, o.ext, o.int);
    }
    out += "  }\n  chain postrouting {\n";
    // Virtual IPs are on the first WAN: through the second one they would leave with a sender that the provider does not know.
    for (n, o) in cfg.onetoone.iter().enumerate().filter(|(_, o)| o.on) {
        out += &format!("    oifname \"{}\" ip saddr {} counter snat ip to {} comment \"b{n}\"\n", s.wan, o.int, o.ext);
    }
    for (n, o) in cfg.outbound.iter().enumerate().filter(|(_, o)| o.on) {
        let how = match (o.nonat, o.to) {
            (true, _) => "accept".to_string(),
            (_, Some(ip)) => format!("snat ip to {ip}"),
            _ => "masquerade".into(),
        };
        let out_wan = if o.to.is_some() && !o.nonat { format!("\"{}\"", s.wan) } else { wan.clone() };
        out += &format!("    meta nfproto ipv4 oifname {out_wan} iifname {insides} {}{}{}counter {how} comment \"o{n}\"\n", addr(cfg, "saddr", &o.src, false), addr(cfg, "daddr", &o.dst, false), proto(o.proto, &o.port, "dport"));
    }
    out += &format!("    meta nfproto ipv4 iifname {insides} oifname {wan} masquerade\n");
    if !tunnels.is_empty() {
        out += &format!("    meta nfproto ipv4 iifname {far} oifname {wan} masquerade\n");
    }
    if cfg.reflection {
        out += &format!("    meta nfproto ipv4 iifname {insides} oifname {insides} ct status dnat ct mark {FORWARDED} masquerade\n");
    }
    out += "  }\n";
    // Behind every other chain. A connection is confirmed when its first packet gets through: each counts once, a blocked one never.
    for chain in ["new_in", "new_out"] {
        out += &format!("  chain {chain} {{\n    ct state new ct status & confirmed == 0 meta l4proto tcp counter name new_tcp\n    ct state new ct status & confirmed == 0 meta l4proto udp counter name new_udp\n  }}\n");
    }
    out + &failover::chain(cfg, s) + &shaper::chain(cfg, s) + &suricata::chain(cfg, s) + "}\n"
}

/// Without what is in the sets.
pub fn table() -> Result<Value, String> {
    sys::json(&["nft", "-j", "-t", "list", "table", "inet", "slopwall"])
}

/// One transaction: all the rules or none, and never a moment without.
pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let stale: Vec<String> = table().map_or(vec![], |t| t["nftables"].as_array().into_iter().flatten()
        .filter_map(|x| x["set"]["name"].as_str()).filter(|n| n.starts_with("a_")).map(String::from).collect());
    let text = render(cfg, s, &stale);
    if let Err(e) = sys::run_with(&["nft", "-f", "-"], &text) {
        // A table left by another version can refuse the changes. Starting from scratch loses only the bans.
        let fresh = format!("table inet slopwall\ndelete table inet slopwall\n{}", render(cfg, s, &[]));
        sys::run_with(&["nft", "-f", "-"], &fresh).map_err(|_| format!("nftables ha rifiutato le regole: {e}"))?;
    }
    *LOADED.lock().unwrap() = print();
    let put = |key: &str, value: &str| fs::write(format!("/proc/sys/{key}"), value).map_err(|e| format!("{key}: {e}"));
    let _ = put("net/netfilter/nf_conntrack_acct", "1"); // traffic per connection, only for the reports
    // Only once the rules are in place.
    put("net/ipv4/ip_forward", "1")
}

/// The rules as the kernel had them after the last load.
static LOADED: Mutex<Option<String>> = Mutex::new(None);

/// Our rules in the kernel, without counters and without what is in the sets.
fn print() -> Option<String> {
    sys::run(&["nft", "-s", "-t", "list", "table", "inet", "slopwall"]).ok().map(|t| uncounted(&t))
}

/// nft 1.1 writes how full a set is, so every stranger who knocks would look like somebody who changed the rules.
fn uncounted(text: &str) -> String {
    text.lines().map(|l| l.split("# count ").next().unwrap_or(l).trim_end()).collect::<Vec<_>>().join("\n")
}

/// Whether the rules in the kernel are still the ones that we loaded.
pub fn intact() -> bool {
    let now = print();
    now.is_some() && now == *LOADED.lock().unwrap()
}

/// Packets per rule comment.
pub fn hits() -> Result<BTreeMap<String, u64>, String> {
    let mut hits = BTreeMap::new();
    for rule in table()?["nftables"].as_array().into_iter().flatten().map(|x| &x["rule"]) {
        for e in rule["expr"].as_array().into_iter().flatten() {
            if let (Some(comment), Some(n)) = (rule["comment"].as_str(), e["counter"]["packets"].as_u64()) {
                *hits.entry(comment.to_string()).or_default() += n;
            }
        }
    }
    Ok(hits)
}

/// Connections opened since the table exists: TCP and UDP.
pub fn opened() -> Option<[u64; 2]> {
    let found = sys::json(&["nft", "-j", "list", "counters", "table", "inet", "slopwall"]).ok()?;
    let one = |name| found["nftables"].as_array()?.iter().find(|x| x["counter"]["name"] == name)?["counter"]["packets"].as_u64();
    Some([one("new_tcp")?, one("new_udp")?])
}

/// Elements of one of our sets with the seconds they have left.
pub fn elements(set: &str) -> Vec<(Value, u64)> {
    let found = sys::json(&["nft", "-j", "list", "set", "inet", "slopwall", set]).unwrap_or_default();
    found["nftables"].as_array().into_iter().flatten().flat_map(|x| x["set"]["elem"].as_array().into_iter().flatten())
        .map(|e| (if e["elem"].is_object() { e["elem"]["val"].clone() } else { e.clone() }, e["elem"]["expires"].as_u64().unwrap_or(0))).collect()
}

/// Who is banned and for how many seconds, IPv6 with its /64.
pub fn banned() -> Vec<(String, u64)> {
    let text = |set: &str, tail: &str| elements(set).into_iter().filter_map(|(ip, left)| Some((format!("{}{tail}", ip.as_str()?), left))).collect::<Vec<_>>();
    [text("banned", ""), text("banned6", "/64")].concat()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_set_that_fills_up_is_not_another_ruleset() {
        assert_eq!(uncounted("set banned {\n\t\tsize 65536\t# count 2\n}"), uncounted("set banned {\n\t\tsize 65536\n}"));
        assert_ne!(uncounted("counter drop"), uncounted("counter accept"));
    }

    #[test]
    fn schedules_can_pass_midnight() {
        let s = |from, to| Schedule { name: "x".parse().unwrap(), days: "mon".into(), from, to };
        assert!(now_active(&s(480, 1080), (0, 480)) && !now_active(&s(480, 1080), (0, 1080)) && !now_active(&s(480, 1080), (1, 600)));
        assert!(now_active(&s(1320, 360), (0, 1400)) && now_active(&s(1320, 360), (1, 100)) && !now_active(&s(1320, 360), (0, 100)));
    }

    #[test]
    fn chaos_never_opens_the_wan_the_firewall_or_another_inside_network() {
        let cfg = Config::new(&json!({"chaos": 5, "ids": "ips", "reflection": true, "networks": [{"name": "ospiti", "port": "e4", "tag": 20, "addr": "10.0.20.1/24", "verdict": "drop"}],
            "ipsec": [{"name": "torino", "peer": "192.0.2.1", "psk": "psk-0123456789abcdef0123456789abcdef", "local": "10.0.0.0/24", "remote": "10.7.0.0/24"}],
            "rules": [{"action": "drop", "iface": "wan"}, {"action": "drop", "iface": "torino"}, {"action": "accept", "iface": "torino", "dst": "10.0.0.2"}, {"action": "drop", "dst": "firewall"}, {"action": "drop", "iface": "any"}, {"action": "reject", "dst": "10.0.20.0/24"}, {"action": "accept", "iface": "wan", "dst": "10.0.0.2"}],
            "forwards": [{"port": 80, "to": "10.0.0.2"}]})).unwrap();
        let s: Settings = serde_json::from_value(json!({"wan": "w", "lan": "l", "mgmt": "m", "leases": "x"})).unwrap();
        let text = render(&cfg, &s, &[]);
        let dice: Vec<_> = text.lines().filter(|l| l.contains("numgen")).collect();
        assert!(dice.len() >= 6, "{text}");
        for l in dice.iter().filter(|l| l.contains(" accept ")) {
            assert!(l.contains("oifname \"w\"") && !l.contains("iifname \"w\"") && !l.contains("xf-torino") && l.contains("iifname "), "{l}");
        }
        // Between two sites a rule is a rule.
        assert!(dice.iter().filter(|l| l.contains("xf-torino")).all(|l| l.contains("oifname \"w\"")), "{text}");
        assert!(!render(&Config::new(&json!({"chaos": 0})).unwrap(), &s, &[]).contains("numgen"));

        // With a second WAN every line about the first one is about both, except what uses its addresses.
        let mut more = cfg.json.clone();
        for (key, rows) in [("suricata", json!({"on": true})), ("wg", json!([{"name": "tunnel"}])), ("pipes", json!([{"name": "tubo"}])), ("shaper", json!([{"pipe": "tubo"}])), ("outbound", json!([{"nonat": true}])), ("block_bogons", json!(true))] {
            more[key] = rows;
        }
        let one = render(&Config::new(&more).unwrap(), &s, &[]);
        more["wan2"] = json!({"on": true, "iface": "w2"});
        let both = render(&Config::new(&more).unwrap(), &s, &[]);
        assert!(both.lines().filter(|l| l.contains("\"w\"") && !l.contains("ct label") && !l.contains("meta mark")).all(|l| l.contains("{ \"w\", \"w2\" }")), "{both}");
        assert_eq!(one.matches("\"w\"").count(), both.matches("{ \"w\", \"w2\" }").count());

        // With IPv6 its packets from the Internet meet nothing that lets them in, and rules that cannot see them stop them all.
        more["ipv6"] = json!({"on": true});
        more["aliases"] = json!([{"name": "tv", "kind": "mac", "content": "02:00:00:00:00:01"}, {"name": "cattivi", "content": "1.2.3.0/24"}]);
        more["rules"].as_array_mut().unwrap().extend([json!({"action": "accept", "iface": "wan", "dst": "firewall"}), json!({"action": "drop", "src": "tv"}), json!({"action": "drop", "src": "tv", "dst": "cattivi"}),
            json!({"action": "drop", "src": "10.0.0.9", "src_not": true, "proto": "tcp", "port": 80}), json!({"action": "accept", "src": "10.0.0.9"})]);
        let six = render(&Config::new(&more).unwrap(), &s, &[]);
        for chain in ["input", "forward"] {
            let lines: Vec<_> = six.split(&format!("  chain {chain} {{\n")).nth(1).unwrap().lines().take_while(|l| *l != "  }").collect();
            let shut = lines.iter().position(|l| *l == "    iifname { \"w\", \"w2\" } meta nfproto ipv6 jump wan_closed").unwrap();
            let open: Vec<_> = lines[..shut].iter().map(|l| l.split(" comment ").next().unwrap()).filter(|l| l.ends_with("accept") && !l.contains("icmp") && !l.contains("established")).map(|l| l.trim()).collect();
            assert_eq!(open, if chain == "input" { vec!["iifname \"lo\" accept", "iifname \"m\" tcp dport 22 accept", "iifname { \"l\", \"e4.20\", \"wg-tunnel\" } udp dport 67 accept", "iifname \"w\" ip6 saddr fe80::/10 udp dport 546 accept", "iifname { \"l\", \"e4.20\" } udp dport 547 accept"] } else { vec![] });
        }
        assert!(six.split("chain wan_closed {\n").nth(1).unwrap().split("  }").next().unwrap().lines().all(|l| !l.contains("accept")));
        let twin = |id: &str| six.lines().filter(|l| l.contains("meta nfproto ipv6") && l.contains(&format!("comment \"{id}\""))).map(|l| l.trim().split(" counter").next().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(twin("r5"), ["iifname \"l\" meta nfproto ipv6 meta l4proto tcp", "iifname \"l\" meta nfproto ipv6"], "reject to a network");
        assert_eq!([twin("r8"), twin("r9"), twin("r10"), twin("r11")], [vec![], vec!["iifname \"l\" meta nfproto ipv6 ether saddr @a_tv".to_string()], vec!["iifname \"l\" meta nfproto ipv6 tcp dport { 80 }".into()], vec![]]);
        more["ipv6"]["on"] = json!(false);
        assert!(!render(&Config::new(&more).unwrap(), &s, &[]).contains("ip6"));
        (more["rules"], more["aliases"]) = (cfg.json["rules"].clone(), json!([]));
        more["wan2"]["on"] = json!(false);
        assert_eq!(render(&Config::new(&more).unwrap(), &s, &[]), one);
    }
}
