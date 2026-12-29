//! VLAN links, addresses, fixed neighbours, routes and kernel parameters. Linux itself remembers which ones are ours.
use crate::{config::{Config, Network, Settings}, engine, sys::{self, run}};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs};

/// Protocol of our routes and neighbours, metric of our addresses: iproute2 6.1 cannot set the protocol of an address.
pub const MARK: &str = "140";
const ALIAS: &str = "slopwall";

fn rows(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

fn text(row: &Value, key: &str) -> String {
    row[key].as_str().unwrap_or_default().to_string()
}

fn is_vlan(link: &Value, n: &Network) -> bool {
    link["linkinfo"]["info_kind"] == "vlan" && n.tag.is_some_and(|t| link["linkinfo"]["info_data"]["id"] == t) && link["link"] == *n.port && link["ifname"] == n.dev()
}

/// What one interface lacks does not stop the others: the error names everything that is missing.
pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let mut wrong: Vec<String> = vec![];
    let nets: Vec<&Network> = cfg.networks.iter().filter(|n| n.on).collect();

    let now = sys::json(&["ip", "-j", "-d", "addr"])?;
    let stale = |l: &Value| l["ifalias"] == ALIAS && !nets.iter().any(|n| is_vlan(l, n));
    for l in rows(&now).filter(|l| stale(l)) {
        let dev = text(l, "ifname");
        wrong.extend(run(&["ip", "link", "del", "dev", &dev]).err().map(|e| format!("La VLAN {dev} non se ne va: {e}")));
    }
    let link = |dev: &str| rows(&now).find(|l| l["ifname"] == dev && !stale(l));
    for n in &nets {
        let dev = n.dev();
        let ready = match (n.tag, link(&n.port), link(&dev)) {
            (_, None, _) => Err(format!("la porta {} non c'è", n.port)),
            (Some(tag), _, None) => run(&["ip", "link", "add", "link", &n.port, "name", &dev, "type", "vlan", "id", &tag.to_string()])
                .and_then(|_| run(&["ip", "link", "set", "dev", &dev, "alias", ALIAS])).map(drop),
            (Some(tag), _, Some(l)) if !is_vlan(l, n) => Err(format!("{dev} esiste già e non è la VLAN {tag} di {}", n.port)),
            _ => Ok(()),
        };
        let up = |d: &str| if link(d).is_some_and(|l| rows(&l["flags"]).any(|f| f == "UP")) { Ok(()) } else { run(&["ip", "link", "set", "dev", d, "up"]).map(drop) };
        wrong.extend(ready.and_then(|()| up(&n.port)).and_then(|()| up(&dev)).err().map(|e| format!("Rete «{}»: {e}", n.name)));
    }

    let now = sys::json(&["ip", "-j", "-d", "addr"])?;
    let mut addrs: Vec<(String, String)> = nets.iter().filter(|n| n.tag.is_none() || rows(&now).any(|l| is_vlan(l, n))).map(|n| (n.dev(), n.addr.to_string())).collect();
    addrs.extend(cfg.vips.iter().filter(|v| v.on).filter_map(|v| Some((cfg.dev(s, &v.iface)?, v.addr.to_string()))));
    let have = |l: &Value, ours: bool| -> Vec<(String, String)> {
        rows(&l["addr_info"]).filter(|a| a["family"] == "inet" && (!ours || a["metric"].to_string() == MARK)).map(|a| (text(l, "ifname"), format!("{}/{}", text(a, "local"), a["prefixlen"]))).collect()
    };
    for (dev, addr) in rows(&now).flat_map(|l| have(l, true)).filter(|a| !addrs.contains(a)) {
        // Without this, Linux drops the other addresses of the same network together with their first one: maybe that of the LAN.
        let keep = fs::write(format!("/proc/sys/net/ipv4/conf/{dev}/promote_secondaries"), "1").map_err(|e| e.to_string());
        wrong.extend(keep.and_then(|()| run(&["ip", "addr", "del", &addr, "dev", &dev])).err().map(|e| format!("L'indirizzo {addr} non se ne va da {dev}: {e}")));
    }
    for (dev, addr) in &addrs {
        match rows(&now).find(|l| l["ifname"] == **dev) {
            // Networks have said so already.
            None if nets.iter().any(|n| n.dev() == *dev) => {}
            None => wrong.push(format!("Indirizzo {addr}: l'interfaccia {dev} non c'è")),
            Some(l) if have(l, false).iter().any(|a| a.1 == *addr) => {}
            Some(_) => wrong.extend(run(&["ip", "addr", "add", addr, "dev", dev, "metric", MARK]).err().map(|e| format!("Indirizzo {addr} su {dev}: {e}"))),
        }
    }

    let want: Vec<_> = cfg.neighbors.iter().filter(|n| n.on).filter_map(|n| Some((cfg.dev(s, &n.iface)?, n.ip.to_string(), n.mac.to_string()))).collect();
    let have: Vec<_> = rows(&sys::json(&["ip", "-j", "neigh", "show", "nud", "permanent"])?).filter(|n| n["protocol"] == MARK).map(|n| (text(n, "dev"), text(n, "dst"), text(n, "lladdr"))).collect();
    for (dev, ip, _) in have.iter().filter(|n| !want.contains(n)) {
        wrong.extend(run(&["ip", "neigh", "del", ip, "dev", dev]).err().map(|e| format!("Il vicino {ip} non se ne va: {e}")));
    }
    for (dev, ip, mac) in want.iter().filter(|n| !have.contains(n)) {
        wrong.extend(run(&["ip", "neigh", "replace", ip, "lladdr", mac, "dev", dev, "nud", "permanent", "protocol", MARK]).err().map(|e| format!("Vicino {ip} su {dev}: {e}")));
    }

    let want: Vec<_> = cfg.routes.iter().filter(|r| r.on).map(|r| (r.net.to_string(), r.via.to_string())).collect();
    let have: Vec<_> = rows(&sys::json(&["ip", "-j", "route", "show", "proto", MARK])?).map(|r| (text(r, "dst").replace("default", "0.0.0.0/0"), text(r, "gateway"))).collect();
    for (net, via) in have.iter().filter(|r| !want.contains(r)) {
        wrong.extend(run(&["ip", "route", "del", net, "via", via, "proto", MARK]).err().map(|e| format!("La rotta per {net} non se ne va: {e}")));
    }
    for (net, via) in want.iter().filter(|r| !have.contains(r)) {
        // "add" and not "replace": the route that is already there belongs to someone else.
        wrong.extend(run(&["ip", "route", "add", net, "via", via, "proto", MARK]).err().map(|e| match e {
            e if e.contains("File exists") => format!("Rotta per {net}: ce n'è già un'altra per la stessa rete"),
            e if e.contains("invalid gateway") || e.contains("unreachable") => format!("Rotta per {net}: il gateway {via} non sta in nessuna rete collegata"),
            e => format!("Rotta per {net}: {e}"),
        }));
    }

    sysctl(cfg, &mut wrong);
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join(". ")) }
}

/// The values from before are in a file: when a row goes away its value comes back.
fn sysctl(cfg: &Config, wrong: &mut Vec<String>) {
    let file = engine::state_dir().join("sysctl.json");
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let mut before: Value = fs::read(&file).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default();
    // After a reboot the kernel has its own values again.
    if before["boot"] != boot || !before["old"].is_object() {
        before = json!({"boot": boot, "old": {}});
    }
    let mut old: BTreeMap<String, String> = before["old"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().into())).collect();
    let was = old.clone();
    let path = |key: &str| format!("/proc/sys/{}", key.replace('.', "/"));
    let save = |old: &BTreeMap<String, String>| sys::save(&file, json!({"boot": boot, "old": old}).to_string().as_bytes()).map_err(|e| e.to_string());

    // Two rows with the same key: the last one wins, or they would take turns.
    let want: BTreeMap<&str, String> = cfg.sysctl.iter().filter(|r| r.on).map(|r| (&*r.key, r.value.to_string()))
        .chain(cfg.ipv6.on.then(|| ("net.ipv6.conf.all.forwarding", "1".into())))
        .chain(cfg.max_states.map(|n| ("net.netfilter.nf_conntrack_max", n.to_string()))).collect();
    for (key, value) in was.iter().filter(|(k, _)| !want.contains_key(k.as_str())) {
        match fs::write(path(key), value) {
            Ok(()) => { old.remove(key); }
            Err(e) => wrong.push(format!("{key} non torna a {value}: {e}")),
        }
    }
    if old != was {
        wrong.extend(save(&old).err());
    }
    for (key, value) in &want {
        let done = fs::read_to_string(path(key)).map_err(|_| "questo kernel non lo ha".to_string()).and_then(|now| {
            if now.trim() == value {
                return Ok(());
            }
            let first = !old.contains_key(*key);
            if first {
                old.insert(key.to_string(), now.trim().into());
                save(&old)?;
            }
            fs::write(path(key), value).map_err(|e| {
                // It never changed, so there is nothing to bring back.
                if first {
                    old.remove(*key);
                    let _ = save(&old);
                }
                format!("il kernel rifiuta {value}: {e}")
            })
        });
        wrong.extend(done.err().map(|e| format!("Parametro {key}: {e}")));
    }
}
