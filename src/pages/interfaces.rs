use crate::{config::Config, engine::View, failover, gui::{Ctx, bytes, frame, num, output, table}, net::MARK, sys};
use maud::{Html, html};
use serde_json::Value;
use std::{collections::BTreeMap, net::{Ipv4Addr, UdpSocket}, path::Path, thread, time::{Duration, Instant}};

fn rows(list: &Value) -> impl Iterator<Item = &Value> {
    list.as_array().into_iter().flatten()
}

fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or_default()
}

fn role(name: &str) -> String {
    match name {
        "" => "Nessun ruolo".into(),
        "wan" => "WAN, verso Internet".into(),
        "wan 2" => "WAN di riserva".into(),
        "lan" => "LAN".into(),
        "mgmt" => "Management, solo SSH".into(),
        n => format!("Rete «{n}»"),
    }
}

pub fn state(up: bool) -> Html {
    if up { html! { span.pass { "● Collegata" } } } else { html! { span.block { "▲ Scollegata o spenta" } } }
}

// ---------------------------------------------------------------- gateways

/// Five pings in less than two seconds: percentage lost and average time.
fn ping(to: &str) -> Result<(f64, Option<f64>), String> {
    // With no answer at all ping fails, and has nothing to say about it.
    match sys::run(&["env", "LC_ALL=C", "ping", "-n", "-q", "-c5", "-i0.2", "-W1", "-w2", to]) {
        Ok(out) => {
            let lost = out.split('%').next().and_then(|s| s.rsplit(' ').next()).and_then(|n| n.parse().ok()).ok_or("ping: risposta incomprensibile")?;
            Ok((lost, out.rsplit("= ").next().and_then(|s| s.split('/').nth(1)).and_then(|n| n.parse().ok())))
        }
        Err(e) if e == "env: non riuscito" => Ok((100.0, None)),
        Err(e) => Err(e),
    }
}

/// Asks a DNS server for the root servers: milliseconds until the answer.
fn dns(server: Ipv4Addr) -> Result<f64, String> {
    let ask = || {
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.set_read_timeout(Some(Duration::from_millis(1500)))?;
        s.connect((server, 53))?;
        let start = Instant::now();
        s.send(b"SW\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01")?;
        let mut answer = [0; 512];
        s.recv(&mut answer).map(|_| (answer[3] & 15, start.elapsed().as_secs_f64() * 1000.0))
    };
    match ask() {
        Ok((0, ms)) => Ok(ms),
        Ok((code, _)) => Err(format!("Risponde, ma con l'errore DNS {code}")),
        Err(_) => Err("Non risponde".into()),
    }
}

fn ms(t: f64) -> String {
    format!("{t:.1} ms").replace('.', ",")
}

pub fn gateway_live(cx: &Ctx) -> Html {
    let routes = match sys::json(&["ip", "-j", "route", "show", "default"]) {
        Ok(r) => r,
        Err(e) => return output(&Err(e)),
    };
    let servers = cx.e.view().running.dns.upstream;
    let (gateways, answers) = thread::scope(|t| {
        let pings: Vec<_> = rows(&routes).map(|r| (r, t.spawn(|| ping(text(r, "gateway"))))).collect();
        // shortcut: the first 8 servers, more when someone really has more.
        let asks: Vec<_> = servers.iter().take(8).map(|&s| (s, t.spawn(move || dns(s)))).collect();
        (pings.into_iter().map(|(r, h)| (r, h.join().unwrap())).collect::<Vec<_>>(), asks.into_iter().map(|(s, h)| (s, h.join().unwrap())).collect::<Vec<_>>())
    });
    let gateways: Vec<_> = gateways.into_iter().map(|(r, p)| {
        let (lost, time, verdict) = match (text(r, "gateway"), p) {
            ("", _) => (html! { "-" }, html! { "-" }, html! { "Punto a punto: non c'è un indirizzo da provare" }),
            (_, Err(e)) => (html! { "-" }, html! { "-" }, html! { span.block { "▲ Prova non riuscita: " (e) } }),
            (_, Ok((lost, time))) => (html! { (format!("{lost:.0} %")) }, html! { (time.map_or("-".into(), ms)) }, match lost {
                0.0 => html! { span.pass { "● Risponde" } },
                100.0 => html! { span.block { "▲ Non risponde al ping" } " Alcuni router non lo fanno mai: guarda anche i DNS" },
                _ => html! { span.block { "▲ Perde pacchetti" } },
            }),
        };
        vec![html! { b { (if text(r, "gateway").is_empty() { "Nessuno" } else { text(r, "gateway") }) } }, html! { (text(r, "dev")) }, html! { (r["metric"].as_u64().unwrap_or(0)) }, verdict, time, lost]
    }).collect();
    let answers: Vec<_> = answers.into_iter().map(|(s, a)| match a {
        Ok(t) => vec![html! { b { (s) } }, html! { span.pass { "● Risponde" } }, html! { (ms(t)) }],
        Err(e) => vec![html! { b { (s) } }, html! { span.block { "▲ " (e) } }, html! { "-" }],
    }).collect();
    html! {
        @if gateways.is_empty() { p.warn { b { "Manca la rotta predefinita. " } "Senza, da qui non si raggiunge Internet: controlla il cavo e l'indirizzo della WAN." } }
        @else { (table(&["Gateway", "Interfaccia", "Metrica", "Stato", "Tempo medio", "Persi"], &gateways)) }
        (table(&["Server DNS", "Stato", "Tempo"], &answers))
    }
}

pub fn gateways(_cx: &Ctx) -> Html {
    html! {
        section.box {
            h2 { "Gateway predefinito e DNS, misurati adesso" }
            (frame("gateway", "h-m"))
            p.hint { "Ogni 10 secondi: cinque ping al gateway e una domanda vera a ogni server DNS. Più rotte predefinite? Vince la metrica più bassa, a meno che ci sia una " a href="/interfaces/wan2" { "WAN di riserva" } "." }
        }
        section.box {
            h2 { "Da dove arriva" }
            p { "Il gateway lo decide la WAN: il DHCP del provider, oppure la configurazione di rete del sistema. Per raggiungere altre reti usa " a href="/system/routes" { "Sistema: Rotte" } "." }
            p.hint { "La rotta predefinita porta nel default world. Cosa ci trovi non dipende da noi." }
        }
    }
}

// ---------------------------------------------------------------- the second WAN

pub fn wan2_live(cx: &Ctx) -> Html {
    let Some((second, up)) = failover::now() else { return html! { p { "Spenta. Si esce solo dalla prima WAN." } } };
    let devs = cx.e.view().running.wans(&cx.e.settings);
    let list: Vec<_> = devs.iter().zip(["Prima", "Riserva"]).zip(up).enumerate().map(|(n, ((dev, name), up))| vec![
        html! { b { (name) } }, html! { (dev) },
        match up { Some(true) => html! { span.pass { "● Risponde" } }, Some(false) => html! { span.block { "▲ Non risponde" } }, None => html! { "Prima prova in corso" } },
        html! { @if second == (n == 1) { b { "In uso" } } @else { "In attesa" } },
    ]).collect();
    table(&["WAN", "Interfaccia", "Internet", "Traffico"], &list)
}

pub fn wan2(_cx: &Ctx) -> Html {
    html! {
        section.box {
            h2 { "Da dove si esce, adesso" }
            (frame("wan2", "h-m"))
            p.hint { "Quando si cambia linea le connessioni si chiudono e ripartono dall'altra: un sito si ricarica, una chiamata cade. Il cambio finisce nel " a href="/system/log/audit" { "registro di audit" } "." }
        }
        section.box {
            h2 { "Cosa sapere prima" }
            ul {
                li { "Le due linee non si sommano: si usa la prima finché risponde." }
                li { "Port forward, regole WAN e WireGuard valgono su tutte e due, anche mentre la riserva aspetta. Chi si collega da fuori deve conoscere anche il secondo indirizzo." }
                li { "Le traduzioni con un IP virtuale valgono solo sulla prima WAN. Dalla riserva si esce con il suo indirizzo." }
                li { "Da spenta, la sua porta è chiusa come quella di una scheda sconosciuta." }
                li { "Indirizzo e gateway arrivano dal sistema. Su NixOS c'è " code { "services.slopwall.wan2" } ", su Arch la guida per Omarchy dice cosa fare con NetworkManager." }
            }
            p.hint { "Il piano B ha un piano C: il telefono sul davanzale." }
        }
    }
}

// ---------------------------------------------------------------- routes

pub fn routes(_cx: &Ctx) -> Html {
    let found = match sys::json(&["ip", "-j", "route"]) {
        Ok(r) => r,
        Err(e) => return html! { section.box { (output(&Err(e))) } },
    };
    let or = |t: &str, other: &str| if t.is_empty() { other.to_string() } else { t.to_string() };
    let list: Vec<_> = rows(&found).map(|r| vec![
        html! { b { (if text(r, "dst") == "default" { "0.0.0.0/0 (predefinita)" } else { text(r, "dst") }) } },
        html! { (or(text(r, "gateway"), "Collegata direttamente")) },
        html! { (text(r, "dev")) @if rows(&r["flags"]).any(|f| f == "linkdown" || f == "dead") { " " span.block { "▲ scollegata" } } },
        html! { (or(text(r, "prefsrc"), "-")) },
        html! { @match text(r, "protocol") { MARK => { a href="/system/routes" { "slopwall" } }, "kernel" => { "Indirizzo dell'interfaccia" }, "dhcp" => { "DHCP" }, "static" | "boot" | "" => { "Sistema" }, p => { (p) } } },
        html! { (r["metric"].as_u64().unwrap_or(0)) },
    ]).collect();
    html! { section.box {
        h2 { "Rotte IPv4 nel kernel, adesso" }
        (table(&["Rete", "Gateway", "Interfaccia", "Indirizzo sorgente", "Origine", "Metrica"], &list))
        p.hint { "Vince la rete più piccola che contiene la destinazione, poi la metrica più bassa. Con la " a href="/interfaces/wan2" { "WAN di riserva" } " accesa, la rotta predefinita la sceglie quella pagina. IPv6 qui non viene inoltrato." }
    } }
}

// ---------------------------------------------------------------- interfaces

pub fn overview(cx: &Ctx) -> Html {
    let found = match cx.e.ifaces(&cx.e.view().running) {
        Ok(f) => f,
        Err(e) => return html! { section.box { (output(&Err(e))) } },
    };
    let count = |i: &Value, key: &str| i[key].as_u64().unwrap_or(0);
    html! { div.widgets { @for i in &found { section.box {
        h2 { (text(i, "name")) }
        table.grid { tbody {
            @for (label, value) in [
                ("Ruolo", html! { (role(text(i, "role"))) }),
                ("Stato", state(i["up"] == true)),
                ("Indirizzi", html! { @for a in rows(&i["addr"]) { div { (a.as_str().unwrap_or_default()) } } @if rows(&i["addr"]).next().is_none() { "Nessuno" } }),
                ("MAC", html! { (if text(i, "mac").is_empty() { "-" } else { text(i, "mac") }) }),
                ("MTU", html! { (count(i, "mtu")) }),
                ("Traffico", html! { "↓ " (bytes(count(i, "rx") as f64)) " ricevuti" br; "↑ " (bytes(count(i, "tx") as f64)) " inviati" }),
                ("Errori in ricezione", html! { span.block[count(i, "errors") > 0] { (num(count(i, "errors"))) } }),
                ("Scartati in ricezione", html! { (num(count(i, "dropped"))) }),
            ] { tr { th scope="row" { (label) } td { (value) } } }
        } }
    } } } }
}

/// Who uses a port of this machine, in the draft.
fn jobs(cx: &Ctx, v: &View, port: &str) -> Vec<String> {
    let s = &cx.e.settings;
    let cfg: &Config = &v.draft;
    let mut jobs: Vec<_> = [(&s.wan, "wan"), (&s.lan, "lan"), (&s.mgmt, "mgmt")].iter().filter(|(dev, _)| ***dev == *port).map(|(_, name)| role(name)).collect();
    jobs.extend(cfg.spare().filter(|d| ***d == *port).map(|_| role("wan 2")));
    jobs.extend(cfg.networks.iter().filter(|n| n.on && *n.port == *port).map(|n| n.tag.map_or(role(&n.name), |t| format!("VLAN {t} «{}»", n.name))));
    jobs
}

pub fn networks(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let found = match cx.e.ifaces(&v.running) {
        Ok(f) => f,
        Err(e) => return html! { section.box { (output(&Err(e))) } },
    };
    // Only real hardware has a device behind it: bridges, tunnels and VLANs do not.
    let ports: BTreeMap<_, _> = found.iter().filter(|i| Path::new("/sys/class/net").join(text(i, "name")).join("device").exists()).map(|i| (text(i, "name"), (i, jobs(cx, &v, text(i, "name"))))).collect();
    let free: Vec<_> = ports.iter().filter(|p| p.1.1.is_empty()).map(|(name, (i, _))| vec![html! { b { (name) } }, state(i["up"] == true), html! { (text(i, "mac")) }]).collect();
    html! { section.box {
        h2 { "Porte fisiche libere" }
        @if free.is_empty() { p { "Nessuna: hanno già tutte un lavoro. Una VLAN può comunque viaggiare sulla porta della LAN." } }
        @else { (table(&["Porta", "Stato", "MAC"], &free)) }
        @for (name, (_, jobs)) in ports.iter().filter(|p| !p.1.1.is_empty()) { p.hint { (name) ": " (jobs.join(", ")) } }
        p.hint { "Una rete nuova va su Internet, ma non vede le altre reti interne finché una regola non lo dice. Per dare indirizzi ai dispositivi aggiungi un intervallo in " a href="/services/dns/dhcp" { "Servizi: DNS e DHCP" } "." }
    } }
}
