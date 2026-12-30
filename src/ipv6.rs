//! IPv6 for the inside networks: a /64 for each, out of the prefix that the provider delegates or that is written by hand.
//! dnsmasq announces what it finds on the interfaces, nftables decides who passes. Only the first WAN: its prefix works nowhere else.
use crate::{config::{Config, Net6, Settings}, failover, net::MARK, sys::{self, run}};
use serde_json::Value;
use std::{fs, net::Ipv6Addr, path::Path};

fn rows(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

pub fn supported() -> bool {
    Path::new("/proc/sys/net/ipv6").exists()
}

/// What systemd-networkd got for the inside networks with DHCPv6-PD.
fn delegated(status: &Value) -> Option<Net6> {
    let all = rows(&status["DHCPv6Client"]["Prefixes"]).filter_map(|p| {
        let bytes: Vec<u8> = rows(&p["Prefix"]).filter_map(|b| b.as_u64()?.try_into().ok()).collect();
        format!("{}/{}", Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?), p["PrefixLength"]).parse().ok()
    });
    all.min_by_key(|p: &Net6| p.1)
}

/// The networks that get IPv6: name, interface and number of their /64. WireGuard peers have IPv4 addresses only.
pub fn networks(cfg: &Config, s: &Settings) -> Vec<(String, String, u64)> {
    // shortcut: the number is the place in the list, so removing a network renumbers those after it, a field when that hurts someone
    let more = cfg.networks.iter().enumerate().filter(|(_, n)| n.on).map(|(i, n)| (n.name.to_string(), n.dev(), i as u64 + 1));
    [("lan".to_string(), s.lan.to_string(), 0)].into_iter().chain(more).collect()
}

pub struct Plan {
    pub prefix: Option<Net6>,
    /// Name, interface and address of the firewall there. None: the prefix is too small.
    pub nets: Vec<(String, String, Option<Net6>)>,
}

pub fn plan(cfg: &Config, s: &Settings) -> Plan {
    let ask = || sys::json(&["networkctl", "--json=short", "status", &s.wan]).ok().and_then(|v| delegated(&v));
    let prefix = if cfg.ipv6.on { cfg.ipv6.prefix.or_else(ask) } else { None };
    Plan { nets: networks(cfg, s).into_iter().map(|(name, dev, n)| (name, dev, prefix.and_then(|p| p.router(n)))).collect(), prefix }
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    if !supported() {
        return if cfg.ipv6.on { Err("questo kernel non ha IPv6".into()) } else { Ok(()) };
    }
    let (plan, mut wrong) = (plan(cfg, s), vec![]);
    let now = sys::json(&["ip", "-j", "-6", "addr"])?;
    let have: Vec<(String, String)> = rows(&now).flat_map(|l| rows(&l["addr_info"]).filter(|a| a["metric"].to_string() == MARK)
        .map(|a| (l["ifname"].as_str().unwrap_or_default().to_string(), format!("{}/{}", a["local"].as_str().unwrap_or_default(), a["prefixlen"])))).collect();
    // An interface that is not there yet gets its turn when it comes. `net` has said so already.
    let want: Vec<(String, String)> = plan.nets.iter().filter(|n| rows(&now).any(|l| l["ifname"] == *n.1)).filter_map(|(_, dev, a)| Some((dev.clone(), a.as_ref()?.to_string()))).collect();
    for (dev, addr) in have.iter().filter(|a| !want.contains(a)) {
        wrong.extend(run(&["ip", "-6", "addr", "del", addr, "dev", dev]).err().map(|e| format!("L'indirizzo {addr} non se ne va da {dev}: {e}")));
    }
    // The firewall must not take an address from an announcement on its own networks, not even from its own.
    for (dev, _) in &want {
        let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{dev}/accept_ra"), "0");
    }
    for (dev, addr) in want.iter().filter(|a| !have.contains(a)) {
        wrong.extend(run(&["ip", "-6", "addr", "add", addr, "dev", dev, "metric", MARK, "nodad"]).err().map(|e| format!("Indirizzo {addr} su {dev}: {e}")));
    }

    // What nobody inside uses must not go back to the provider, who would send it here again.
    let mut want: Vec<String> = plan.prefix.iter().map(Net6::to_string).collect();
    // The reserve has no IPv6. Devices that hear so at once go to IPv4 without waiting.
    if cfg.ipv6.on && failover::now().is_some_and(|n| n.0) {
        want.push("default".into());
    }
    let have: Vec<String> = rows(&sys::json(&["ip", "-j", "-6", "route", "show", "type", "unreachable", "proto", MARK])?).filter_map(|r| r["dst"].as_str().map(String::from)).collect();
    for net in have.iter().filter(|n| !want.contains(n)) {
        wrong.extend(run(&["ip", "-6", "route", "del", "unreachable", net, "proto", MARK]).err());
    }
    for net in want.iter().filter(|n| !have.contains(n)) {
        wrong.extend(run(&["ip", "-6", "route", "add", "unreachable", net, "proto", MARK, "metric", if net == "default" { "1" } else { "4096" }]).err());
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// Nothing that an apply could be blamed for: the provider may answer later.
pub fn trouble(cfg: &Config, s: &Settings) -> Option<String> {
    if !cfg.ipv6.on {
        return None;
    }
    if !cfg.dns.on {
        return Some("IPv6 è acceso ma DNS e DHCP sono spenti: nessuno lo annuncia ai dispositivi, che restano in IPv4".into());
    }
    let plan = plan(cfg, s);
    let Some(prefix) = plan.prefix else { return Some("IPv6 è acceso ma il provider non ha dato nessun prefisso: le reti interne restano in IPv4".into()) };
    // NetworkManager does this with ipv6.method disabled, and the kernel then takes no address.
    let off: Vec<_> = plan.nets.iter().filter(|n| n.2.is_some() && fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{}/disable_ipv6", n.1)).is_ok_and(|v| v.trim() == "1")).map(|n| n.1.as_str()).collect();
    if !off.is_empty() {
        return Some(format!("IPv6 è acceso ma il sistema lo tiene spento su {}. Con NetworkManager il profilo di quella scheda deve avere ipv6.method ignore", off.join(", ")));
    }
    let out: Vec<_> = plan.nets.iter().filter(|n| n.2.is_none()).map(|n| n.0.as_str()).collect();
    (!out.is_empty()).then(|| format!("Il prefisso IPv6 {prefix} non basta per tutte: restano in IPv4 {}", out.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn each_network_has_its_own_64() {
        let status = json!({"DHCPv6Client": {"Prefixes": [{"Prefix": [32, 1, 13, 184, 64, 195, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], "PrefixLength": 64}, {"Prefix": [32, 1, 13, 184, 64, 195, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0], "PrefixLength": 56}]}});
        let p = delegated(&status).unwrap();
        assert_eq!(p.to_string(), "2001:db8:40c3:ff00::/56");
        assert_eq!((p.router(0).unwrap().to_string(), p.router(255).unwrap().to_string(), p.router(256)), ("2001:db8:40c3:ff00::1/64".into(), "2001:db8:40c3:ffff::1/64".into(), None));
        let one: Net6 = "2001:db8::/64".parse().unwrap();
        assert!(one.router(0).is_some() && one.router(1).is_none());
        assert_eq!((delegated(&json!({})), delegated(&json!({"DHCPv6Client": {"Prefixes": [{"Prefix": [1], "PrefixLength": 56}]}}))), (None, None));
    }
}
