//! The dashboard. Everything that moves is a frame of its own.
use crate::{config::{Ids, OnMatch}, engine::state_dir, gui::{Ctx, ago, bytes, frame}, health::{self, Span, history, read}, lists, memes, nft, pages::slop, panel::{Port, panel}, rulesets, suricata, sys};
use maud::{Html, html};
use std::{env, fs, path::Path};

/// Folklore of the congress and of the camp. None of it is about this network, and the widget says so.
fn widget(title: &str, path: &str, name: &str, class: &str, wide: bool) -> Html {
    html! { section.box.wide[wide] { h2 { a href=(path) { (title) } } (frame(name, class)) } }
}

pub fn dashboard(cx: &Ctx) -> Html {
    let rows = jacks(cx).len().div_ceil(4).clamp(1, 4);
    let first = memes::pick(memes::ANNOUNCEMENTS);
    html! { div.widgets {
        section.box.wide.bay { h2 { a href="/interfaces/overview" { "Pannello frontale" } } (frame("ports", &format!("jacks r{rows}"))) }
        (widget("Informazioni di sistema", "/reporting/health", "system", "info", false))
        section.box.span { h2 { "Lame Software" } (blades(cx)) }
        (widget("Traffico", "/reporting/traffic", "traffic", "tall", true))
        (widget("Interfacce", "/interfaces/overview", "links", "low", true))
        (widget("Sessioni VPN", "/vpn/wireguard/status", "vpn", "low", true))
        @if !cx.e.view().running.tunnels().is_empty() { (widget("Tunnel IPsec", "/vpn/ipsec/status", "ipsec", "low", true)) }
        (widget("Gateway", "/system/gateways", "gateway", "mid", false))
        (widget("Servizi", "/system/diag/services", "services", "mid", false))
        (widget("Connessioni", "/firewall/diag/states", "states", "mid", false))
        (widget("Registro del firewall", "/firewall/log/live", "log", "mid", true))
        (widget("Allarmi", "/services/ids", "alerts", "mid", false))
        section.box {
            h2 { "Annunci" }
            p.count { "Nessuno di questi riguarda la tua rete." }
            ul.news { @for n in memes::ANNOUNCEMENTS.iter().cycle().skip_while(|n| **n != first).take(3) { li { (n) "." } } }
        }
        section.box {
            h2 { "Dicono di noi" }
            blockquote { (memes::pick(memes::TESTIMONIALS)) }
            p.count { "Recensioni inventate da noi, con cura." }
        }
    } }
}

// ---------------------------------------------------------------- software blades

/// A knife switch: up is on.
fn lever(on: bool) -> Html {
    html! { svg viewBox="0 0 36 60" width="36" height="60" aria-hidden="true" {
        rect x="6" y="1" width="24" height="58" rx="5" fill="#2a0f57" stroke="#b48cf0" {}
        rect x="15" y="9" width="6" height="42" rx="3" fill="#0b0216" {}
        g transform=[(!on).then_some("rotate(180 18 30)")] {
            path d="M18 32V14" stroke="#d3cddd" stroke-width="5" stroke-linecap="round" {}
            circle cx="18" cy="12" r="8.5" fill=(if on { "#75b54b" } else { "#8b849b" }) stroke="#fff" stroke-width="2" {}
        }
    } }
}

fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// What the running config really does, one lever each.
fn blades(cx: &Ctx) -> Html {
    let c = cx.e.view().running;
    let rules = nft::hits();
    let lists = c.blocklists.iter().filter(|b| b.on && lists::info(&b.url).age.is_some()).count();
    let shaped = c.shaper.iter().filter(|s| s.on).count();
    let wg = c.wg.iter().filter(|w| w.on).count();
    let ipsec = c.tunnels().len();
    let routers = c.bgp_peers.iter().filter(|p| p.on).count() + c.ospf_ifaces.iter().filter(|i| i.on).count();
    let key = env::var_os("CREDENTIALS_DIRECTORY").is_some_and(|d| Path::new(&d).join("api-key").exists());
    let blocks = read(&state_dir().join("chain.jsonl").to_string_lossy()).lines().count();
    let looks = c.suricata.on && suricata::stats().running;
    // Those that were downloaded: the others have no rules yet.
    let sets: Vec<_> = c.rulesets.iter().filter(|r| r.on && rulesets::info(&r.url).age.is_some()).collect();
    let (sets, drops, on) = (sets.len(), sets.iter().filter(|r| r.action == OnMatch::Drop).count(), c.rulesets.iter().filter(|r| r.on).count());
    let sets = if sets < on { format!("{sets} di {}", count(on, "raccolta", "raccolte")) } else { count(sets, "raccolta", "raccolte") };
    let all: [(&str, &str, bool, String); 13] = [
        ("Firewall", "/firewall/rules", rules.is_ok(), match &rules { Ok(_) => format!("{}, {}", count(c.rules.iter().filter(|r| r.on).count(), "regola", "regole"), count(c.forwards.iter().filter(|f| f.on).count(), "porta aperta", "porte aperte")), Err(e) => e.clone() }),
        ("Caos", "/firewall/chaos", c.chaos > 0, format!("{} % di dadi", c.chaos)),
        ("IDS/IPS", "/services/ids", c.ids != Ids::Off, match c.ids { Ids::Off => "Non guarda", Ids::Ids => "Registra e basta", Ids::Ips => "Registra e bandisce" }.into()),
        ("Suricata", "/services/suricata", looks, match (c.suricata.on, looks, c.suricata.mode) {
            (false, ..) => "Non guarda dentro".into(),
            (_, false, _) => "Acceso, ma non guarda ancora".into(),
            (.., Ids::Ips) => format!("{sets}, {drops} su blocca"),
            _ => format!("{sets}, avvisa e basta"),
        }),
        ("DNS e DHCP", "/services/dns/general", c.dns.on, count(c.dhcp.iter().filter(|d| d.on).count(), "intervallo DHCP", "intervalli DHCP")),
        // The lists are read by the DNS server: without it they do nothing.
        ("Blocklist", "/services/dns/blocklists", c.dns.on && lists > 0, if lists > 0 && !c.dns.on { "Serve il DNS acceso".into() } else { count(lists, "lista", "liste") }),
        ("WireGuard", "/vpn/wireguard/instances", wg > 0, format!("{}, {} peer", count(wg, "istanza", "istanze"), c.peers.iter().filter(|p| p.on).count())),
        ("IPsec", "/vpn/ipsec/status", ipsec > 0, count(ipsec, "tunnel", "tunnel")),
        ("Routing", "/routing/status", c.routing.on && routers > 0, count(routers, "vicino o interfaccia", "vicini e interfacce")),
        ("Shaper", "/firewall/shaper/rules", shaped > 0, count(shaped, "regola", "regole")),
        ("Agente AI", "/services/agent", key, if key { "Chiave presente" } else { "Manca la chiave API" }.into()),
        ("SlopChain", "/system/config/history", blocks > 0, if blocks > 0 { count(blocks, "blocco", "blocchi") } else { "Parte alla prima conferma".into() }),
        ("MCP", "/services/mcp", true, "Via SSH, propone e basta".into()),
    ];
    html! {
        ul.blades { @for (name, path, on, what) in all { li { a.blade.on[on] href=(path) { (lever(on)) span { b { (name) } " " em { @if on { "ON" } @else { "OFF" } } " " small { (what) } } } } } }
        p.count { i { (memes::pick(memes::BLADES)) } }
        p.count { "Le leve mostrano la configurazione in funzione. Per spostarne una, aprila: qui non si tira niente." }
    }
}

// ---------------------------------------------------------------- frames

fn net(dev: &str, file: &str) -> String {
    read(&format!("/sys/class/net/{dev}/{file}"))
}

/// The holes in the front panel: real cards, and whatever does a job without being a VLAN or a tunnel.
fn jacks(cx: &Ctx) -> Vec<Port> {
    let cfg = cx.e.view().running;
    let h = history();
    cx.e.ifaces(&cfg).unwrap_or_default().iter().filter_map(|i| {
        let (name, role) = (i["name"].as_str()?, i["role"].as_str()?);
        let card = Path::new("/sys/class/net").join(name).join("device").exists();
        if !card && (role.is_empty() || net(name, "uevent").contains("DEVTYPE=")) {
            return None;
        }
        // A trunk has no network of its own: name what it carries.
        let carries = || cfg.networks.iter().filter(|n| n.on && *n.port == *name).map(|n| n.name.to_string()).collect::<Vec<_>>().join("+");
        let busy = ["rx", "tx"].iter().any(|d| h.last(Span::Live, &format!("{d}/{name}")).is_some_and(|v| v > 0.0));
        Some(Port { name: name.into(), label: String::new(), role: if role.is_empty() { carries() } else { role.to_uppercase() }, up: i["up"] == true, speed: net(name, "speed").trim().parse().ok(), busy })
    }).collect()
}

pub fn ports(cx: &Ctx) -> Html {
    let model = ["product_name", "board_name"].iter().map(|f| read(&format!("/sys/class/dmi/id/{f}"))).find(|m| !m.trim().is_empty() && !m.contains("O.E.M")).unwrap_or("Scatola senza targhetta".into());
    panel(&model, &jacks(cx), &format!("{}/100", slop::score(cx)))
}

/// Text after `key` in files like /etc/os-release and /proc/cpuinfo.
fn field(text: &str, key: &str) -> Option<String> {
    Some(text.lines().find_map(|l| l.strip_prefix(key))?.trim_start_matches([' ', '\t', ':', '=']).trim().trim_matches('"').to_string())
}

pub fn system(_cx: &Ctx) -> Html {
    let cpu = read("/proc/cpuinfo");
    let load = read("/proc/loadavg").split_whitespace().take(3).collect::<Vec<_>>().join(", ").replace('.', ",");
    let up = read("/proc/uptime").split('.').next().and_then(|s| s.parse().ok());
    let changed = fs::metadata(state_dir().join("config.json")).and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs());
    let room = |r: Option<(f64, f64)>| html! { @match r {
        Some((used, whole)) => { meter min="0" max="100" high="90" value=(format!("{:.0}", used / whole * 100.0)) {} " " (format!("{:.0}", used / whole * 100.0)) " %, " (bytes(used)) " di " (bytes(whole)) }
        None => "non leggibile",
    } };
    let h = history();
    let hot = h.names(Span::Day, "temp/").into_iter().filter_map(|n| Some((h.last(Span::Day, &format!("temp/{n}"))?, n))).max_by(|a, b| a.0.total_cmp(&b.0));
    html! { dl.facts {
        dt { "Nome" } dd { (read("/proc/sys/kernel/hostname").trim()) }
        dt { "Sistema" } dd { (field(&read("/etc/os-release"), "PRETTY_NAME").unwrap_or("sconosciuto".into())) }
        dt { "Kernel" } dd { "Linux " (read("/proc/sys/kernel/osrelease").trim()) }
        dt { "Processore" } dd { (field(&cpu, "model name").unwrap_or("sconosciuto".into())) ", " (count(cpu.lines().filter(|l| l.starts_with("processor")).count(), "core", "core")) }
        @if let Some(v) = h.last(Span::Day, "cpu") { dt { "Uso della CPU" } dd { meter min="0" max="100" high="90" value=(format!("{v:.0}")) {} " " (format!("{v:.0}")) " % nell'ultimo minuto" } }
        dt { "Acceso da" } dd { (up.map_or("non leggibile".into(), ago)) }
        dt { "Carico" } dd { (load) }
        dt { "Memoria" } dd { (room(health::memory(&read("/proc/meminfo")))) }
        dt { "Disco" } dd { (room(health::disk())) }
        @if let Some((v, name)) = hot { dt { "Temperatura" } dd { (format!("{v:.0}")) " °C, " bdi { (name) } } }
        dt { "Data e ora" } dd { (sys::date(sys::now())) }
        dt { "Ultima modifica" } dd { @match changed { Some(t) => { (sys::date(t)) ", " (ago(sys::now().saturating_sub(t))) " fa" }, None => "mai: girano le impostazioni di fabbrica" } }
    } }
}
