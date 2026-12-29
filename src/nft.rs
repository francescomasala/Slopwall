//! Config to nftables, and back: counters.
use crate::config::{Config, Proto, Settings};
use serde_json::Value;
use std::{collections::BTreeMap, fs, io::Write, process::{Command, Stdio}};

pub fn render(cfg: &Config, s: &Settings) -> String {
    let (wan, lan, mgmt) = (&s.wan, &s.lan, &s.mgmt);
    let (mut rules, mut dnat) = (String::new(), String::new());
    for (n, r) in cfg.rules.iter().enumerate().filter(|(_, r)| r.on) {
        let mut m = format!(r#"iifname "{lan}" oifname "{wan}""#);
        if let Some(src) = r.src {
            m += &format!(" ip saddr {src}");
        }
        if let Some(dst) = r.dst {
            m += &format!(" ip daddr {dst}");
        }
        if let Some(port) = r.port {
            m += &format!(" {} dport {port}", r.proto);
        } else if r.proto != Proto::Any {
            m += &format!(" meta l4proto {}", r.proto);
        }
        rules += &format!("    {m} counter {} comment \"r{n}\"\n", r.action);
    }
    for (n, f) in cfg.forwards.iter().enumerate().filter(|(_, f)| f.on) {
        dnat += &format!("    iifname \"{wan}\" {} dport {} counter dnat ip to {}:{} comment \"f{n}\"\n", f.proto, f.port, f.to, f.to_port);
    }
    let last = cfg.lan_default;
    format!(
        r#"table inet slopwall
delete table inet slopwall
table inet slopwall {{
  chain input {{
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    ct state invalid drop
    meta l4proto {{ icmp, ipv6-icmp }} accept
    iifname "{mgmt}" tcp dport 22 accept
    iifname "{lan}" meta l4proto {{ tcp, udp }} th dport 53 accept
    iifname "{lan}" udp dport 67 accept
    iifname "{wan}" counter comment "wan_drop"
  }}
  chain forward {{
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname "{wan}" oifname "{lan}" ct status dnat accept
{rules}    iifname "{lan}" oifname "{wan}" counter {last} comment "default"
    iifname "{wan}" counter comment "wan_drop"
  }}
  chain prerouting {{
    type nat hook prerouting priority dstnat;
{dnat}  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat;
    meta nfproto ipv4 iifname "{lan}" oifname "{wan}" masquerade
  }}
}}
"#
    )
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let mut nft = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|e| format!("nft: {e}"))?;
    // If nft dies early the write fails, and its own message says more than "broken pipe".
    let _ = nft.stdin.take().unwrap().write_all(render(cfg, s).as_bytes());
    let out = nft.wait_with_output().map_err(|e| format!("nft: {e}"))?; // atomic: all or nothing
    if !out.status.success() {
        let why: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect();
        return Err(format!("nftables ha rifiutato le regole: {why}"));
    }
    // Only once the rules are in place.
    fs::write("/proc/sys/net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))
}

pub fn run_json(cmd: &[&str]) -> Result<Value, String> {
    let out = Command::new(cmd[0]).args(&cmd[1..]).output().map_err(|e| format!("{}: {e}", cmd[0]))?;
    if !out.status.success() {
        return Err(format!("{}: {}", cmd[0], String::from_utf8_lossy(&out.stderr).trim()));
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("{}: {e}", cmd[0]))
}

/// Packets per rule comment.
pub fn hits() -> Result<BTreeMap<String, u64>, String> {
    let mut hits = BTreeMap::new();
    let table = run_json(&["nft", "-j", "list", "table", "inet", "slopwall"])?;
    for rule in table["nftables"].as_array().into_iter().flatten().map(|x| &x["rule"]) {
        for e in rule["expr"].as_array().into_iter().flatten() {
            if let (Some(comment), Some(n)) = (rule["comment"].as_str(), e["counter"]["packets"].as_u64()) {
                *hits.entry(comment.to_string()).or_default() += n;
            }
        }
    }
    Ok(hits)
}
