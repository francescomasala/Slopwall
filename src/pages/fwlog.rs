use crate::{audit, engine, gui::{Ctx, Pairs, Reply, ago, bytes, frame, get, num, table}, memes, nflog::{self, Entry}, pages::{monitor, oracle, tracer}, sys};
use maud::{Html, html};
use std::{collections::HashMap, fs, hash::Hash, net::{IpAddr, SocketAddr}};

// ---------------------------------------------------------------- log

const FILTERS: [&str; 5] = ["verdict", "iface", "addr", "port", "text"];

/// Text for the query part of an address.
pub fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

pub fn trouble() -> Html {
    html! { @if let Some(why) = nflog::trouble() { p.warn role="alert" { b { "Il registro non riceve niente. " } "Il kernel risponde: " (why) ". Il firewall filtra lo stesso, riprovo ogni 5 secondi." } } }
}

pub fn live(cx: &Ctx) -> Html {
    let q = |key| get(&cx.query, key);
    let query = FILTERS.map(|k| format!("{k}={}", enc(q(k)))).join("&");
    let (cfg, s) = (cx.e.view().running, &cx.e.settings);
    let mut ifaces = vec![(String::new(), "Tutte".to_string()), (s.wan.to_string(), "wan".into())];
    ifaces.extend(cfg.spare().map(|w| (w.to_string(), "wan 2".into())));
    ifaces.extend(cfg.inside(s).into_iter().map(|(name, dev, _)| (dev, name)));
    ifaces.extend(cfg.tunnels().into_iter().map(|(name, dev)| (dev, name)));
    html! { section.box {
        form.toolbar method="get" action=(cx.path) {
            label { "Esito " select name="verdict" { @for (value, text) in [("", "Tutti"), ("drop", "Bloccati"), ("reject", "Rifiutati"), ("accept", "Passati")] { option value=(value) selected[value == q("verdict")] { (text) } } } }
            label { "Interfaccia " select name="iface" { @for (dev, name) in &ifaces { option value=(dev) selected[dev == q("iface")] { (name) @if !dev.is_empty() && dev != name { " (" (dev) ")" } } } } }
            label { "Indirizzo " input name="addr" value=(q("addr")) size="15" autocomplete="off"; }
            label { "Porta " input type="number" name="port" value=(q("port")) min="1" max="65535"; }
            label { "Testo " input name="text" value=(q("text")) size="12" autocomplete="off"; }
            span { button.main { "Filtra" } " " a.button href=(cx.path) { "Togli i filtri" } }
        }
        iframe.live.h-l src={ "/live/log?" (query) } title="Registro del firewall, dal vivo" {}
        p.hint { "Qui finiscono le regole con «Registra» acceso e, se lo dicono le " a href="/firewall/settings" { "impostazioni" } ", i blocchi automatici da Internet: al massimo 50 al secondo per regola. In memoria restano le ultime 2.000 righe, un riavvio le cancella: per tenerle serve un " a href="/system/settings/syslog" { "log remoto" } "." }
        p.hint { "L'ultima colonna è inventata di sana pianta. Le altre no." }
    } }
}

fn passes(cx: &Ctx, e: &Entry) -> bool {
    let q = |key| get(&cx.query, key).trim().to_lowercase();
    let (verdict, iface, addr, port, text) = (q("verdict"), get(&cx.query, "iface"), q("addr"), q("port"), q("text"));
    let addr_ok = match addr.parse::<IpAddr>() {
        Ok(ip) => e.src == ip || e.dst == ip,
        Err(_) => e.src.to_string().contains(&addr) || e.dst.to_string().contains(&addr),
    };
    (verdict.is_empty() || e.verdict() == verdict) && (iface.is_empty() || e.iif == iface || e.oif == iface) && addr_ok
        && (port.is_empty() || [e.sport, e.dport].iter().flatten().any(|p| p.to_string() == port)) && (text.is_empty() || nflog::text(e).to_lowercase().contains(&text))
}

pub fn at(ip: IpAddr, port: Option<u16>) -> String {
    port.map_or(ip.to_string(), |p| SocketAddr::new(ip, p).to_string())
}

pub fn live_rows(cx: &Ctx) -> Html {
    let rows: Vec<_> = nflog::recent(200, |e| passes(cx, e)).iter().map(|e| vec![
        html! { (sys::date(e.time / 1000)) },
        match e.verdict() {
            "accept" => html! { span.pass { "▶ Passato" } " " (tracer::link(e)) },
            "reject" => html! { span.block { "↩ Rifiutato" } " " (oracle::link(e)) " " (tracer::link(e)) },
            _ => html! { span.block { "✖ Bloccato" } " " (oracle::link(e)) " " (tracer::link(e)) },
        },
        html! { bdi { (e.rule) } },
        html! { (e.iif) @if !e.oif.is_empty() { " → " (e.oif) } },
        html! { (e.protocol()) },
        html! { (at(e.src, e.sport)) },
        html! { (at(e.dst, e.dport)) },
        html! { (num(e.len.into())) },
        html! { (e.flags) },
        {
            let of = if e.verdict() == "accept" { memes::LOG } else { memes::DROP };
            html! { i.none { (of[(e.time as usize + usize::from(e.sport.unwrap_or(0))) % of.len()]) } }
        },
    ]).collect();
    html! { (trouble()) (table(&["Quando", "Esito", "Regola", "Interfaccia", "Protocollo", "Da", "A", "Byte", "Flag TCP", "Motivo di fantasia"], &rows)) }
}

/// The ten most frequent.
fn top<K: Hash + Eq + Ord>(keys: impl Iterator<Item = K>) -> Vec<(K, u64)> {
    let mut n = HashMap::new();
    for k in keys {
        *n.entry(k).or_default() += 1;
    }
    let mut all: Vec<_> = n.into_iter().collect();
    all.sort_by(|a: &(K, u64), b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    all.truncate(10);
    all
}

pub fn overview(_cx: &Ctx) -> Html {
    let blocked = nflog::recent(usize::MAX, |e| e.verdict() != "accept");
    let list = |title: &str, head: &str, key: &str, rows: Vec<(String, String, u64)>| html! { section.box {
        h2 { (title) }
        (table(&[head, "Pacchetti"], &rows.iter().map(|(name, value, n)| vec![html! { a href={ "/firewall/log/live?" (key) "=" (enc(value)) } { (name) } }, html! { (num(*n)) }]).collect::<Vec<_>>()))
    } };
    html! {
        section.box {
            h2 { "Bloccati al minuto, nell'ultima ora" }
            (trouble())
            (bars(&nflog::minutes(), sys::now() / 60))
            p.hint { "Solo i pacchetti finiti nel registro, da quando gira il servizio: sotto un diluvio ne scrive al massimo 50 al secondo per regola, quindi i veri sono di più." }
            @if let (Some(new), Some(old)) = (blocked.first(), blocked.last()) {
                p.count { "Classifiche qui sotto: ultimi " (num(blocked.len() as u64)) " blocchi in memoria, dal " (sys::date(old.time / 1000)) " al " (sys::date(new.time / 1000)) "." }
            }
        }
        div.widgets {
            (list("Chi bussa di più", "Indirizzo", "addr", top(blocked.iter().map(|e| e.src)).into_iter().map(|(ip, n)| (ip.to_string(), ip.to_string(), n)).collect()))
            (list("Porte più bloccate", "Porta", "port", top(blocked.iter().filter_map(|e| Some((e.dport?, e.protocol())))).into_iter().map(|((port, proto), n)| (format!("{port}/{proto}"), port.to_string(), n)).collect()))
            (list("Interfacce", "Interfaccia", "iface", top(blocked.iter().map(|e| e.iif.clone())).into_iter().map(|(i, n)| (i.clone(), i, n)).collect()))
        }
        section.box { h2 { "Gli ultimi bloccati" } (oracle::latest(10)) }
    }
}

/// One bar per minute, the last one is now. Hovering a column tells its number, the table below says the same.
fn bars(minutes: &[(u64, u64)], now: u64) -> Html {
    let hour: Vec<(String, u64)> = (now - 59..=now).map(|m| (sys::date(m * 60)[11..16].to_string(), minutes.iter().filter(|x| x.0 == m).map(|x| x.1).sum())).collect();
    let max = hour.iter().map(|m| m.1).max().unwrap_or(0);
    html! {
        svg viewBox="0 0 600 104" role="img" aria-label={ "Pacchetti bloccati al minuto, massimo " (num(max)) } {
            @for (i, (time, n)) in hour.iter().enumerate() {
                @let h = if *n == 0 { 0 } else { (n * 100 / max).max(2) };
                g { title { (time) ": " (num(*n)) }
                    rect x=(i * 10) y="0" width="10" height="100" fill="transparent" {}
                    rect x=(i * 10 + 1) y=(100 - h) width="8" height=(h) rx="2" fill="#7b2ff7" {} }
            }
            line x1="0" x2="600" y1="100.5" y2="100.5" stroke="#b48cf0" {}
        }
        p.count { "Dalle " (hour[0].0) " alle " (hour[59].0) ". Il minuto peggiore: " (num(max)) " pacchetti." }
        details { summary { "Gli stessi numeri in tabella" } (table(&["Minuto", "Pacchetti"], &hour.iter().rev().filter(|m| m.1 > 0).map(|(t, n)| vec![html! { (t) }, html! { (num(*n)) }]).collect::<Vec<_>>())) }
    }
}

// ---------------------------------------------------------------- connections

#[derive(Debug, PartialEq)]
struct Conn {
    proto: u8,
    name: String,
    state: String,
    secs: u64,
    src: IpAddr,
    sport: Option<u16>,
    dst: IpAddr,
    dport: Option<u16>,
    /// Who really answers, and to which address: different from dst and src with NAT.
    from: IpAddr,
    to: IpAddr,
    sent: u64,
    got: u64,
}

/// ipv4 2 tcp 6 431999 ESTABLISHED src=... dst=... sport=... dport=... packets=5 bytes=300 src=... (the way back) [ASSURED] mark=0 use=1
fn parse(line: &str) -> Option<Conn> {
    let words: Vec<&str> = line.split_whitespace().collect();
    let all = |key: &str| words.iter().filter_map(|w| w.split_once('=')).filter(|w| w.0 == key).map(|w| w.1).collect::<Vec<_>>();
    let ip = |key, n: usize| all(key).get(n)?.parse().ok();
    let port = |key| all(key).first()?.parse().ok();
    // Without nf_conntrack_acct there are no bytes.
    let count = |n: usize| all("bytes").get(n).and_then(|b| b.parse().ok()).unwrap_or(0);
    Some(Conn {
        proto: words.get(3)?.parse().ok()?, name: words[2].into(), secs: words.get(4)?.parse().ok()?,
        state: words.get(5).filter(|w| w.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')).map_or(String::new(), |w| w.to_string()),
        src: ip("src", 0)?, sport: port("sport"), dst: ip("dst", 0)?, dport: port("dport"), from: ip("src", 1)?, to: ip("dst", 1)?, sent: count(0), got: count(1),
    })
}

fn conntrack(args: &[&str]) -> Result<String, String> {
    sys::run(&[&["conntrack"], args].concat()).map_err(|e| if e.starts_with(sys::MISSING) { "Manca il comando conntrack (pacchetto conntrack-tools)".into() } else { e })
}

/// Older versions of conntrack show only IPv4 unless asked. A kernel without IPv6 has none to show.
fn conns() -> Result<Vec<Conn>, String> {
    let four = conntrack(&["-L", "-f", "ipv4", "-o", "extended"])?;
    let six = conntrack(&["-L", "-f", "ipv6", "-o", "extended"]).unwrap_or_default();
    Ok(four.lines().chain(six.lines()).filter_map(parse).collect())
}

fn family(ip: &str) -> &'static str {
    if ip.contains(':') { "ipv6" } else { "ipv4" }
}

pub fn states(cx: &Ctx) -> Html {
    let q = get(&cx.query, "q");
    let found = conns().map(|mut all| {
        let text = |c: &Conn| format!("{} {} {} {} {} {}", c.name, c.state, at(c.src, c.sport), at(c.dst, c.dport), c.from, c.to).to_lowercase();
        all.retain(|c| { let t = text(c); q.to_lowercase().split_whitespace().all(|w| t.contains(w)) });
        all.sort_by_key(|c| std::cmp::Reverse(c.sent + c.got));
        all
    });
    html! {
        section.box {
            h2 { "Adesso" }
            (frame("states", "h-s"))
        }
        section.box {
            form.toolbar method="get" action=(cx.path) {
                span { label { "Cerca " input type="search" name="q" value=(q) placeholder="10.0.0.9 443" autocomplete="off"; } " " button.main { "Cerca" } " " a.button href=(cx.path) { "Tutte" } }
            }
            @match &found {
                Err(e) => p.warn role="alert" { b { "Elenco non disponibile. " } (e) },
                Ok(all) => {
                    p.count { "Connessioni: " (num(all.len() as u64)) @if all.len() > 200 { ", qui le 200 più pesanti" } ". L'elenco è una fotografia: ricarica la pagina per rifarla." }
                    form method="post" action={ (cx.path) "?q=" (enc(q)) } {
                        // Enter must not press the first button of the list.
                        button hidden disabled {}
                        (table(&["Protocollo", "Stato", "Da", "A", "NAT", "Inviati", "Ricevuti", "Scade tra", "Chiudi"], &all.iter().take(200).map(row).collect::<Vec<_>>()))
                    }
                }
            }
            p.hint { "Una connessione TCP chiusa qui si blocca subito e il programma deve riaprirla. UDP e ping ripartono da soli, se le regole li lasciano passare." }
        }
        section.box {
            h2 { "Chiudi in blocco" }
            form.toolbar method="post" action=(cx.path) {
                span { label { "Tutte quelle aperte da " input name="addr" placeholder="10.0.0.9" autocomplete="off"; } " " button name="do" value="from" { "Chiudi" } }
            }
            form.toolbar method="post" action=(cx.path) {
                button hidden disabled {}
                span { label { input type="checkbox" name="sure"; " Sì, dimentica tutte le connessioni" } " " button name="do" value="reset" { "Azzera la tabella" } }
            }
            p.hint { "Azzerare fa ripassare tutto dalle regole in vigore: quello che è ancora permesso di solito riprende da solo, il resto cade. Se chiudi quelle del tuo indirizzo cade anche il tunnel SSH di questa pagina: basta riaprirlo." }
        }
    }
}

fn row(c: &Conn) -> Vec<Html> {
    let port = |p: Option<u16>| p.map_or("-".into(), |p| p.to_string());
    let (src, dst) = (at(c.src, c.sport), at(c.dst, c.dport));
    vec![
        html! { (c.name) }, html! { (c.state) }, html! { (src) }, html! { (dst) },
        html! { @if c.from != c.dst { "risponde " (c.from) } @if c.to != c.src { " esce come " (c.to) } },
        html! { (bytes(c.sent as f64)) }, html! { (bytes(c.got as f64)) }, html! { (ago(c.secs)) },
        html! {
            button name="do" value={ "kill " (c.proto) " " (c.src) " " (c.dst) " " (port(c.sport)) " " (port(c.dport)) } aria-label={ "Chiudi da " (src) " a " (dst) } { "Questa" } " "
            button name="do" value={ "from " (c.src) } aria-label={ "Chiudi tutte da " (c.src) } { "Tutte da " (c.src) }
        },
    ]
}

pub fn states_live(_cx: &Ctx) -> Html {
    let total = engine::conns();
    let max = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_max").ok().and_then(|n| n.trim().parse().ok()).unwrap_or(0);
    // shortcut: a very long table costs seconds of CPU at every reload, read netlink directly if people need this under load.
    let all = if total > 20_000 { Ok(vec![]) } else { conns() };
    let line = |rows: Vec<(String, u64)>| html! { @for (i, (name, n)) in rows.iter().enumerate() { @if i > 0 { ", " } (name) " " b { (num(*n)) } } };
    html! {
        p { "Connessioni: " b { (num(total)) } " su " (num(max)) " possibili." }
        p { "Nuove al secondo: " (monitor::rates()) "." }
        @match &all {
            Err(e) => p { "Dettagli non disponibili. " (e) },
            Ok(all) if !all.is_empty() => {
                p { "Protocolli: " (line(top(all.iter().map(|c| c.name.clone())))) "." }
                p { "Chi ne apre di più: " (line(top(all.iter().map(|c| c.src)).into_iter().take(5).map(|(ip, n)| (ip.to_string(), n)).collect())) "." }
            }
            Ok(_) => {}
        }
    }
}

/// Can Linux pick up a TCP connection it does not know in the middle?
fn loose(on: &str) -> Result<(), String> {
    fs::write("/proc/sys/net/netfilter/nf_conntrack_tcp_loose", on).map_err(|e| format!("nf_conntrack_tcp_loose: {e}"))
}

fn delete(args: &[&str]) -> Result<(), String> {
    // Otherwise the next packet would bring the connection back to life.
    loose("0")?;
    conntrack(&[&["-D"], args].concat()).map(drop).map_err(|e| if e.contains(" 0 flow entries") { "Nessuna connessione così: forse è finita da sola".into() } else { e })
}

pub fn states_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let ip = |s: &str| s.trim().parse::<IpAddr>().map(|ip| ip.to_string()).map_err(|_| format!("«{}» non è un indirizzo IP", s.trim()));
    let what = get(form, "do");
    match what.split(' ').collect::<Vec<_>>()[..] {
        ["kill", proto, src, dst, sport, dport] => {
            let (proto, src, dst) = (proto.parse::<u8>().map_err(|_| "Protocollo sconosciuto")?.to_string(), ip(src)?, ip(dst)?);
            let ports = [sport, dport].map(|p| p.parse::<u16>().ok().map(|p| p.to_string()));
            let mut args = vec!["-f", family(&src), "-p", &proto, "-s", &src, "-d", &dst];
            if let [Some(sport), Some(dport)] = &ports {
                args.extend(["--sport", sport, "--dport", dport]);
            }
            delete(&args)?;
            audit::log(&cx.who, &format!("Chiusa la connessione {}", args[2..].join(" ")));
        }
        ["from", ..] => {
            let src = ip(what.strip_prefix("from ").unwrap_or(get(form, "addr")))?;
            delete(&["-f", family(&src), "-s", &src])?;
            audit::log(&cx.who, &format!("Chiuse tutte le connessioni aperte da {src}"));
        }
        ["reset"] if get(form, "sure") != "on" => return Err("Per azzerare la tabella spunta prima la casella".into()),
        ["reset"] => {
            // Here it helps: what the rules still allow goes on, first of all the SSH tunnel of whoever pressed the button.
            loose("1")?;
            conntrack(&["-F", "-f", "ipv4"])?;
            let _ = conntrack(&["-F", "-f", "ipv6"]); // not every kernel has it
            audit::log(&cx.who, "Azzerata la tabella delle connessioni");
        }
        _ => return Err("Questo pulsante non esiste".into()),
    }
    Ok(Reply::Go(format!("{}?q={}", cx.path, enc(get(&cx.query, "q")))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_conntrack_prints() {
        let c = parse("ipv4     2 tcp      6 431999 ESTABLISHED src=10.0.0.2 dst=1.1.1.1 sport=60332 dport=8080 packets=2 bytes=112 src=10.0.0.9 dst=1.1.1.7 sport=80 dport=60332 packets=1 bytes=60 [ASSURED] mark=0 use=1").unwrap();
        assert_eq!((c.proto, &*c.name, &*c.state, c.secs, c.sport, c.dport, c.sent, c.got), (6, "tcp", "ESTABLISHED", 431999, Some(60332), Some(8080), 112, 60));
        assert_eq!([c.src, c.dst, c.from, c.to].map(|ip| ip.to_string()), ["10.0.0.2", "1.1.1.1", "10.0.0.9", "1.1.1.7"]);
        let c = parse("ipv4     2 icmp     1 29 src=10.0.0.2 dst=1.1.1.1 type=8 code=0 id=11238 [UNREPLIED] src=1.1.1.1 dst=10.0.0.2 type=0 code=0 id=11238 mark=0 use=1").unwrap();
        assert_eq!((c.proto, &*c.state, c.sport, c.dport, c.sent, c.got), (1, "", None, None, 0, 0));
        for bad in ["", "ipv4", "conntrack v1.4.8 (conntrack-tools): 3 flow entries have been shown.", "ipv4 2 tcp 6 9 ESTABLISHED src=x dst=y", "ipv4 2 unknown 47 5 src=1.1.1.1"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_busiest_come_first_and_bars_never_divide_by_zero() {
        assert_eq!(top(["b", "a", "c", "c", "a", "c"].into_iter()), [("c", 3), ("a", 2), ("b", 1)]);
        assert_eq!(top(0..50).len(), 10);
        assert!(!bars(&[], 30_000_000).into_string().contains("NaN"));
        assert!(bars(&[(30_000_000, 5), (29_999_990, 1), (1, 9)], 30_000_000).into_string().contains("Il minuto peggiore: 5 pacchetti"));
    }
}
