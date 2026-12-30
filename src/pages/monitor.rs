//! One page with everything that moves, and one list with all the logs.
use crate::{audit, charts::chart, engine::tag, gui::{Ctx, frame, get, num}, health::{Span, history, read}, memes, nflog, pages::{fwlog::{at, enc, trouble}, interfaces, reporting::named, suricata::cut}, suricata, sys};
use maud::{Html, html};
use serde_json::{Value, json};
use std::net::IpAddr;

const MINUTES: (&str, &str) = ("5 minuti fa", "adesso");

pub fn live(cx: &Ctx) -> Html {
    let part = |title: &str, path: &str, name: &str, class: &str, wide: bool| html! { section.box.wide[wide] { h2 { a href=(path) { (title) } } (frame(name, class)) } };
    html! {
        div.widgets.pair {
            (part("Processore e memoria", "/reporting/health", "load", "tall", false))
            (part("Connessioni nuove", "/firewall/diag/states", "opened", "tall", false))
            (part("Interfacce", "/interfaces/overview", "links", "low", true))
            (part("Connessioni aperte", "/firewall/diag/states", "states", "h-s", true))
            (part("Sessioni WireGuard", "/vpn/wireguard/status", "vpn", "low", true))
            @if !cx.e.view().running.tunnels().is_empty() { (part("Tunnel IPsec", "/vpn/ipsec/status", "ipsec", "low", true)) }
            (part("Ultimi messaggi", "/monitoring/log", "messages", "h-l", true))
        }
    }
}

pub fn load(_cx: &Ctx) -> Html {
    let h = history();
    chart("Processore e memoria", "%", MINUTES, &[("Processore", &h.series(Span::Live, "cpu")), ("Memoria", &h.series(Span::Live, "memory"))])
}

pub fn opened(_cx: &Ctx) -> Html {
    let (tcp, udp) = { let h = history(); (h.series(Span::Calls, "new/tcp"), h.series(Span::Calls, "new/udp")) };
    html! {
        (chart("Connessioni nuove", "al secondo", MINUTES, &[("TCP", &tcp), ("UDP", &udp)]))
        p.hint { "Contano una volta sola, e solo se passano: i tentativi bloccati no." }
    }
}

/// 3,2 (TCP 3,0, UDP 0,2)
pub fn rates() -> Html {
    let (tcp, udp) = { let h = history(); (h.last(Span::Calls, "new/tcp"), h.last(Span::Calls, "new/udp")) };
    let n = |v: f64| format!("{v:.1}").replace('.', ",");
    html! { @if let (Some(t), Some(u)) = (tcp, udp) { b { (n(t + u)) } " (TCP " (n(t)) ", UDP " (n(u)) ")" } @else { "ancora da misurare" } }
}

pub fn links(cx: &Ctx) -> Html {
    let all = match named(cx) { Ok(l) => l, Err(e) => return html! { p.warn { "Interfacce non leggibili. " (e) } } };
    let h = history();
    let rate = |way: &str, dev: &str| html! { @match h.last(Span::Live, &format!("{way}/{dev}")) { Some(v) => (num((v / 1000.0).round() as u64)), None => "–" } };
    html! { div.scroll { table.grid.cards.plain {
        thead { tr { @for h in ["Interfaccia", "Indirizzo", "Link", "Velocità", "Entrano (kbit/s)", "Escono (kbit/s)"] { th scope="col" { (h) } } } }
        tbody { @for (title, dev, i) in &all { tr {
            td data-label="Interfaccia" { b { (title) } }
            td data-label="Indirizzo" { @for a in i["addr"].as_array().into_iter().flatten().filter_map(Value::as_str) { div { (a) } } @if i["addr"].as_array().is_none_or(Vec::is_empty) { "Nessuno" } }
            td data-label="Link" { (interfaces::state(i["up"] == true)) }
            // Tunnels and unplugged ports say -1, or nothing.
            td data-label="Velocità" { @match read(&format!("/sys/class/net/{dev}/speed")).trim().parse::<u32>() { Ok(v) => { (num(v.into())) " Mbit/s" }, Err(_) => "–" } }
            td data-label="Entrano (kbit/s)" { (rate("rx", dev)) }
            td data-label="Escono (kbit/s)" { (rate("tx", dev)) }
        } } }
    } } }
}

// ---------------------------------------------------------------- all the logs

/// Of syslog, worst first.
const LEVELS: [&str; 8] = ["Emergenza", "Allarme", "Critico", "Errore", "Avviso", "Notifica", "Informazione", "Debug"];
const SOURCES: [(&str, &str); 4] = [("firewall", "Firewall"), ("audit", "Audit"), ("suricata", "Suricata"), ("system", "Sistema")];
const FILTERS: [&str; 4] = ["level", "from", "addr", "text"];
/// Lines taken from each log, and lines on the page.
const READ: usize = 1000;
const SHOWN: usize = 200;

struct Msg {
    /// Unix time in milliseconds.
    time: u64,
    /// Position in SOURCES.
    from: usize,
    level: usize,
    src: Option<(IpAddr, Option<u16>)>,
    dst: Option<(IpAddr, Option<u16>)>,
    text: String,
    more: Vec<(&'static str, String)>,
    /// The form for a new rule about this packet, filled in.
    rule: Option<String>,
}

impl Msg {
    fn id(&self) -> String {
        tag(&json!([self.time, self.from, self.text, end(self.src), end(self.dst)]))
    }
}

fn end(e: Option<(IpAddr, Option<u16>)>) -> String {
    e.map_or(String::new(), |(ip, port)| at(ip, port))
}

/// The line of a port forward: before the rules, so they still decide, and still with the address of the firewall.
fn translated(e: &nflog::Entry) -> bool {
    e.prefix.starts_with("accept f")
}

/// The opposite of what happened to this packet, for this source and this destination only. IPv4, like the rules.
/// `zones`: interfaces and what a rule calls them.
fn rule(zones: &[(String, String)], e: &nflog::Entry) -> Option<String> {
    if !e.src.is_ipv4() || !e.dst.is_ipv4() || translated(e) {
        return None;
    }
    let zone = &zones.iter().find(|z| z.0 == e.iif)?.1;
    let (proto, port) = match (e.proto, e.dport) { (6, Some(p)) => ("tcp", p.to_string()), (17, Some(p)) => ("udp", p.to_string()), (1, _) => ("icmp", String::new()), _ => return None };
    // Without a way out the packet was for the firewall itself.
    let dst = if e.oif.is_empty() { "firewall".into() } else { e.dst.to_string() };
    Some(format!("/firewall/rules?edit=new&action={}&iface={zone}&proto={proto}&src={}&dst={dst}&port={port}&name={}", if e.verdict() == "accept" { "drop" } else { "accept" }, e.src, enc("Dal registro")))
}

fn firewall(cx: &Ctx) -> Vec<Msg> {
    // Once for all the lines: every view copies the whole config.
    let s = &cx.e.settings;
    let cfg = cx.e.view().running;
    // A rule for the WAN is for both.
    let mut zones: Vec<_> = cfg.wans(s).into_iter().map(|dev| (dev, "wan".to_string())).collect();
    zones.extend(cfg.inside(s).into_iter().map(|(name, dev, _)| (name, dev)).chain(cfg.tunnels()).map(|(name, dev)| (dev, name)));
    nflog::recent(READ, |_| true).into_iter().map(|e| {
        let (level, what) = match e.verdict() { _ if translated(&e) => (6, "Tradotto"), "accept" => (6, "Passato"), "reject" => (4, "Rifiutato"), _ => (4, "Bloccato") };
        let way = if e.oif.is_empty() { e.iif.clone() } else { format!("{} → {}", e.iif, e.oif) };
        Msg {
            time: e.time, from: 0, level, src: Some((e.src, e.sport)), dst: Some((e.dst, e.dport)), text: format!("{what}: {}, {}, {way}", e.rule, e.protocol()), rule: rule(&zones, &e),
            more: vec![("Regola", e.rule), ("Interfacce", way), ("Byte", e.len.to_string()), ("Flag TCP", e.flags)],
        }
    }).collect()
}

fn trail() -> Vec<Msg> {
    audit::recent(READ).into_iter().map(|l| Msg { time: l.time * 1000, from: 1, level: 5, src: None, dst: None, text: format!("{}: {}", l.who, l.what), more: vec![("Chi", l.who), ("Hash", l.hash)], rule: None }).collect()
}

fn alerts() -> Vec<Msg> {
    suricata::alerts(READ).into_iter().map(|e| {
        let a = &e["alert"];
        let side = |ip: &Value, port: &Value| Some((ip.as_str()?.parse().ok()?, port.as_u64().and_then(|p| p.try_into().ok())));
        Msg {
            time: e["timestamp"].as_str().and_then(sys::epoch).unwrap_or(0) * 1000, from: 2,
            // Its priorities are 1 to 3 (4 for a few): no program says which syslog levels these are, so this is our choice.
            level: match a["severity"].as_u64() { Some(1) => 2, Some(2) => 4, _ => 5 },
            src: side(&e["src_ip"], &e["src_port"]), dst: side(&e["dest_ip"], &e["dest_port"]),
            text: format!("{}: {}", if a["action"] == "blocked" { "Scartato" } else { "Avvisato" }, cut(&a["signature"], 160)),
            more: vec![("Priorità di Suricata", a["severity"].to_string()), ("Firma", a["signature_id"].to_string()), ("Categoria", cut(&a["category"], 60)), ("Protocollo", format!("{} {}", cut(&e["proto"], 12), cut(&e["app_proto"], 12)))],
            rule: None,
        }
    }).collect()
}

/// `worst`: journalctl leaves the others out, so old errors are not buried under new chatter.
fn journal(worst: usize) -> Result<Vec<Msg>, String> {
    let (n, worst) = (READ.to_string(), worst.to_string());
    let out = sys::run(&["journalctl", "--no-pager", "-o", "json", "--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_PID,_SYSTEMD_UNIT", "-r", "-n", &n, "-p", &worst])?;
    Ok(out.lines().filter_map(|l| entry(&serde_json::from_str(l).ok()?)).collect())
}

fn entry(e: &Value) -> Option<Msg> {
    let text = |key: &str| match &e[key] {
        // Bytes that are not UTF-8 come as numbers.
        Value::Array(b) => json!(String::from_utf8_lossy(&b.iter().filter_map(|b| b.as_u64()?.try_into().ok()).collect::<Vec<u8>>())),
        v => v.clone(),
    };
    let (who, what) = (cut(&text("SYSLOG_IDENTIFIER"), 40), cut(&text("MESSAGE"), 1000));
    // The daemon prints its audit lines too, and they are in the list already.
    if who == "slopwall" && what.starts_with("audit: ") {
        return None;
    }
    Some(Msg {
        time: e["__REALTIME_TIMESTAMP"].as_str()?.parse::<u64>().ok()? / 1000, from: 3, level: e["PRIORITY"].as_str().and_then(|p| p.parse().ok()).filter(|p| *p < 8).unwrap_or(6),
        src: None, dst: None, text: if who.is_empty() { what } else { format!("{who}: {what}") }, more: vec![("Unità", cut(&text("_SYSTEMD_UNIT"), 80)), ("Processo", cut(&e["_PID"], 10))], rule: None,
    })
}

/// Newest first, with the filters of the page, and why a log is missing.
fn messages(cx: &Ctx) -> (Vec<Msg>, Option<String>) {
    let q = |key| get(&cx.query, key).trim().to_lowercase();
    let (from, addr, text) = (q("from"), q("addr"), q("text"));
    let worst = q("level").parse().ok().filter(|l| *l < 8).unwrap_or(7);
    let wants = |name: &str| from.is_empty() || from == name;
    let mut all = vec![];
    let mut why = None;
    if wants("firewall") { all.extend(firewall(cx)) }
    if wants("audit") { all.extend(trail()) }
    if wants("suricata") { all.extend(alerts()) }
    // No address there has a place of its own.
    if wants("system") && addr.is_empty() {
        match journal(worst) { Ok(more) => all.extend(more), Err(e) => why = Some(e) }
    }
    let near = |e: Option<(IpAddr, Option<u16>)>| e.is_some_and(|(ip, _)| addr.parse::<IpAddr>().map_or_else(|_| ip.to_string().contains(&addr), |a| a == ip));
    all.retain(|m| m.level <= worst && (addr.is_empty() || near(m.src) || near(m.dst))
        && (text.is_empty() || m.text.to_lowercase().contains(&text) || m.more.iter().any(|(_, v)| v.to_lowercase().contains(&text))));
    all.sort_by_key(|m| std::cmp::Reverse(m.time));
    (all, why)
}

fn query(cx: &Ctx) -> String {
    FILTERS.map(|k| format!("{k}={}", enc(get(&cx.query, k)))).join("&")
}

fn level(n: usize) -> Html {
    html! { span.block[n < 4] { @if n < 4 { "▲ " } (n) " " (LEVELS[n]) } }
}

fn follow(m: &Msg) -> Html {
    html! { @if let Some(to) = &m.rule { a href=(to) target="_top" { @if m.level == 6 { "Crea una regola che blocca" } @else { "Crea una regola che fa passare" } } } }
}

pub fn log(cx: &Ctx) -> Html {
    let q = |key| get(&cx.query, key);
    let id = q("id");
    html! {
        section.box {
            form.toolbar method="get" action=(cx.path) {
                label { "Gravità " select name="level" { option value="" { "Tutte" } @for (n, name) in LEVELS.iter().enumerate() { option value=(n) selected[n.to_string() == q("level")] { (n) " " (name) @if n > 0 { " o peggio" } } } } }
                label { "Origine " select name="from" { option value="" { "Tutte" } @for (key, name) in SOURCES { option value=(key) selected[key == q("from")] { (name) } } } }
                label { "Indirizzo " input name="addr" value=(q("addr")) size="15" autocomplete="off"; }
                label { "Testo " input name="text" value=(q("text")) size="16" autocomplete="off"; }
                span { button.main { "Filtra" } " " a.button href=(cx.path) { "Togli i filtri" } }
            }
            iframe.live.h-l src={ "/live/messages?" (query(cx)) } title="Tutti i registri, dal vivo" {}
            p.hint { "Si cerca nelle ultime " (num(READ as u64)) " righe di ogni registro e se ne vedono " (SHOWN) ". Per andare più indietro ci sono le pagine dei singoli registri." }
        }
        @if !id.is_empty() { section.box id="riga" {
            h2 { "Una riga da vicino" }
            @match messages(cx).0.iter().find(|m| m.id() == id) {
                None => p { "Questa riga non è più tra le ultime: quelle del firewall stanno solo in memoria, e le nuove spingono fuori le vecchie." },
                Some(m) => {
                    dl.facts {
                        dt { "Quando" } dd { (sys::date(m.time / 1000)) }
                        dt { "Origine" } dd { (SOURCES[m.from].1) }
                        dt { "Gravità" } dd { (level(m.level)) }
                        @if m.src.is_some() { dt { "Da" } dd { (end(m.src)) } dt { "A" } dd { (end(m.dst)) } }
                        dt { "Testo" } dd { bdi { (m.text) } }
                        @for (label, value) in m.more.iter().filter(|x| !x.1.trim().is_empty()) { dt { (label) } dd { bdi { (value) } } }
                    }
                    @if m.rule.is_some() {
                        p { (follow(m)) ". Il modulo si apre già compilato, solo per questi due indirizzi e questo servizio: finché non premi Salva non cambia niente." }
                        p.hint { "La regola nuova va in fondo all'elenco. Se a decidere è stata un'altra regola, poi spostala sopra quella." }
                    }
                }
            }
        } }
        section.box {
            h2 { "Da dove viene la gravità" }
            ul {
                li { b { "Sistema. " } "La scrive il programma che manda il messaggio. Chi non la scrive vale 6." }
                li { b { "Firewall. " } "Un pacchetto bloccato o rifiutato vale 4, uno passato o tradotto da un port forward 6. Tradotto non vuol dire passato: le regole vengono dopo." }
                li { b { "Audit. " } "Sempre 5: qualcuno ha fatto qualcosa, e non è detto che sia un problema." }
                li { b { "Suricata. " } "Ha solo tre priorità sue. Qui alta vale 2, media 4 e bassa 5: la traduzione è nostra, il numero vero è nei dettagli." }
            }
        }
    }
}

pub fn messages_live(cx: &Ctx) -> Html {
    let (all, why) = messages(cx);
    html! {
        @if ["", "firewall"].contains(&get(&cx.query, "from")) { (trouble()) }
        @if let Some(why) = why { p.warn role="alert" { b { "Il registro di sistema non si legge. " } (why) } }
        div.scroll { table.grid.cards {
            thead { tr { @for h in ["Quando", "Origine", "Gravità", "Da", "A", "Testo", "Comandi"] { th scope="col" { (h) } } } }
            tbody { @for m in all.iter().take(SHOWN) { tr {
                td data-label="Quando" { (sys::date(m.time / 1000)) }
                td data-label="Origine" { (SOURCES[m.from].1) }
                td data-label="Gravità" { (level(m.level)) }
                td data-label="Da" { (end(m.src)) }
                td data-label="A" { (end(m.dst)) }
                td data-label="Testo" { bdi.long { (m.text.chars().take(200).collect::<String>()) } @if m.text.chars().nth(200).is_some() { "…" } }
                td.commands data-label="Comandi" {
                    a.button href={ "/monitoring/log?" (query(cx)) "&id=" (m.id()) "#riga" } target="_top" { "Dettagli" }
                    @if m.level < 6 { @if let Some(to) = &m.rule { " " a.button href=(to) target="_top" title="Apre il modulo compilato, non salva niente" { "Crea regola" } } }
                }
            } } }
        } }
        @if all.is_empty() { p.empty { b { "Niente da mostrare. " } (memes::pick(memes::EMPTY)) "." } }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_lines_in_all_shapes() {
        let of = |v: Value| entry(&v).map(|m| (m.time, m.level, m.text));
        assert_eq!(of(json!({"__REALTIME_TIMESTAMP": "1798549804123456", "PRIORITY": "3", "SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "no\u{7}"})), Some((1798549804123, 3, "sshd: no".into())));
        assert_eq!(of(json!({"__REALTIME_TIMESTAMP": "1000", "PRIORITY": "99", "MESSAGE": [104, 105, 255]})), Some((1, 6, "hi\u{fffd}".into())));
        for bad in [json!({}), json!([]), json!({"__REALTIME_TIMESTAMP": 7}), json!({"__REALTIME_TIMESTAMP": "1000", "SYSLOG_IDENTIFIER": "slopwall", "MESSAGE": "audit: pina: x"})] { assert!(of(bad).is_none()); }
    }
}
