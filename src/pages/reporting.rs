//! Charts of the machine and of its traffic, and who uses the line.
use crate::{charts::chart, config::{Cidr, Net}, gui::{Ctx, bytes, frame, num, table}, health::{Span, history}, sys};
use maud::{Html, html};
use serde_json::Value;
use std::{collections::HashMap, net::Ipv4Addr};

const DAY: (&str, &str) = ("24 ore fa", "adesso");

/// Interfaces with a job, WAN first and management last: what to call them, and their Linux name.
pub fn named(cx: &Ctx) -> Result<Vec<(String, String, Value)>, String> {
    let mut all = cx.e.ifaces(&cx.e.view().running)?;
    all.sort_by_key(|i| match i["role"].as_str() { Some("wan" | "wan 2") => 0, Some("lan") => 1, Some("mgmt") => 3, _ => 2 });
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    Ok(all.into_iter().filter(|i| i["role"] != "").map(|i| (format!("{} ({})", text(&i["role"]).to_uppercase(), text(&i["name"])), text(&i["name"]), i)).collect())
}

pub fn health(cx: &Ctx) -> Html {
    let ifaces = named(cx);
    let h = history();
    let draw = |title: &str, unit: &str, lines: &[(&str, String)]| {
        let data: Vec<_> = lines.iter().map(|(label, name)| (*label, h.series(Span::Day, name))).collect();
        html! { section.box { (chart(title, unit, DAY, &data.iter().map(|(label, d)| (*label, d.as_slice())).collect::<Vec<_>>())) } }
    };
    let sensors = h.names(Span::Day, "temp/");
    html! {
        section.box { p.count { "Un campione al minuto, per 24 ore. I numeri stanno in memoria: quando il servizio riparte, i grafici ricominciano da zero." } }
        div.widgets {
            (draw("Processore", "%", &[("In uso", "cpu".into())]))
            (draw("Memoria e disco", "%", &[("Memoria", "memory".into()), ("Disco", "disk".into())]))
            (draw("Carico", "processi", &[("1 minuto", "load/1".into()), ("5 minuti", "load/5".into()), ("15 minuti", "load/15".into())]))
            @for some in sensors.chunks(4) { (draw("Temperatura", "°C", &some.iter().map(|n| (*n, format!("temp/{n}"))).collect::<Vec<_>>())) }
            @if sensors.is_empty() { section.box { h2 { "Temperatura" } p.empty { "Il kernel non mostra nessun sensore. Su un PC serve il modulo " code { "coretemp" } " (o " code { "k10temp" } " su AMD), in una macchina virtuale di solito non c'è." } } }
            (draw("Connessioni", "stati", &[("Aperte", "states".into())]))
            @match &ifaces {
                Ok(list) => @for (title, dev, _) in list { (draw(&format!("Pacchetti {title}"), "pacchetti/s", &[("Ricevuti", format!("rxp/{dev}")), ("Inviati", format!("txp/{dev}"))])) },
                Err(e) => section.box { h2 { "Pacchetti" } p.warn { (e) } },
            }
        }
    }
}

pub fn traffic_live(cx: &Ctx) -> Html {
    let ifaces = match named(cx) { Ok(l) => l, Err(e) => return html! { p.warn { "Interfacce non leggibili. " (e) } } };
    let h = history();
    html! { div.widgets { @for (title, dev, _) in &ifaces {
        (chart(title, "bit/s", ("5 minuti fa", "adesso"), &[("Ricevuti", &h.series(Span::Live, &format!("rx/{dev}"))), ("Inviati", &h.series(Span::Live, &format!("tx/{dev}")))]))
    } } }
}

#[derive(Default, PartialEq, Debug)]
struct Talker {
    down: u64,
    up: u64,
    conns: u64,
}

/// Bytes per device out of `conntrack -L`. `inside`: our own address and the network of every inside interface.
/// None: there are connections, but the kernel does not count their bytes.
fn talkers(text: &str, inside: &[(Ipv4Addr, Net)]) -> Option<Vec<(Ipv4Addr, Talker)>> {
    let mut found: HashMap<Ipv4Addr, Talker> = HashMap::new();
    let mut counted = text.trim().is_empty();
    for line in text.lines() {
        // Every line has two halves: the side that opened the connection, then the answers.
        let all = |key: &str| line.split_whitespace().filter_map(|w| w.strip_prefix(key)).collect::<Vec<_>>();
        let (src, sent) = (all("src="), all("bytes="));
        let (&[a, b, ..], &[from_a, from_b, ..]) = (&src[..], &sent[..]) else { continue };
        counted = true;
        for (ip, up, down) in [(a, from_a, from_b), (b, from_b, from_a)] {
            let (Ok(ip), Ok(up), Ok(down)) = (ip.parse::<Ipv4Addr>(), up.parse::<u64>(), down.parse::<u64>()) else { continue };
            if inside.iter().any(|(own, net)| net.has(ip) && *own != ip) {
                let t = found.entry(ip).or_default();
                (t.up, t.down, t.conns) = (t.up + up, t.down + down, t.conns + 1);
                break;
            }
        }
    }
    let mut list: Vec<_> = found.into_iter().collect();
    list.sort_by_key(|(ip, t)| (std::cmp::Reverse(t.up + t.down), *ip));
    counted.then_some(list)
}

pub fn traffic(cx: &Ctx) -> Html {
    let found = named(cx).and_then(|ifaces| {
        let inside: Vec<_> = ifaces.iter().filter(|i| !["wan", "wan 2", "mgmt"].iter().any(|r| i.2["role"] == *r)).flat_map(|i| i.2["addr"].as_array().into_iter().flatten())
            .filter_map(|a| a.as_str()?.parse::<Cidr>().ok()).map(|a| (a.0, a.net())).collect();
        let text = sys::run(&["conntrack", "-L", "-f", "ipv4"])?;
        talkers(&text, &inside).ok_or("il kernel non conta i byte delle connessioni: net.netfilter.nf_conntrack_acct è 0. Il servizio lo accende quando carica le regole, e vale per le connessioni nuove".into())
    });
    let leases = cx.e.leases();
    let name = |ip: &Ipv4Addr| leases.iter().find(|l| l["ip"] == ip.to_string()).and_then(|l| l["name"].as_str()).unwrap_or_default().to_string();
    html! {
        section.box { h2 { "Dal vivo" } (frame("traffic", "high")) }
        section.box {
            h2 { "Chi parla di più" }
            @match &found {
                Ok(list) => {
                    @let most = list.first().map_or(1, |(_, t)| (t.up + t.down).max(1));
                    (table(&["Dispositivo", "Indirizzo", "Scaricati", "Inviati", "Connessioni", ""], &list.iter().take(20).map(|(ip, t)| vec![
                        html! { @let n = name(ip); @if n.is_empty() { span.none { "senza nome" } } @else { bdi { (n) } } }, html! { (ip) }, html! { (bytes(t.down as f64)) }, html! { (bytes(t.up as f64)) }, html! { (num(t.conns)) },
                        html! { meter min="0" max=(most) value=(t.up + t.down) aria-label="Rispetto al primo" {} },
                    ]).collect::<Vec<_>>()))
                    p.count { "Contano solo le connessioni aperte in questo momento: quando una finisce, i suoi byte spariscono dalla classifica. Ricarica la pagina per aggiornarla." }
                }
                Err(e) => p.warn { b { "Classifica non disponibile. " } @if e.starts_with(sys::MISSING) { "Manca il programma " code { "conntrack" } ", del pacchetto conntrack-tools." } @else { (e) "." } },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn talkers_count_both_directions() {
        let text = "tcp      6 431999 ESTABLISHED src=10.92.0.2 dst=9.9.9.9 sport=5 dport=443 packets=5 bytes=300 src=9.9.9.9 dst=10.91.0.1 sport=443 dport=5 packets=3 bytes=9000 [ASSURED] mark=0 use=1
udp      17 20 src=10.92.0.2 dst=10.92.0.1 sport=5 dport=53 packets=1 bytes=60 [UNREPLIED] src=10.92.0.1 dst=10.92.0.2 sport=53 dport=5 packets=0 bytes=0 mark=0 use=1
tcp      6 9 ESTABLISHED src=8.8.8.8 dst=10.91.0.1 sport=7 dport=8080 packets=5 bytes=100 src=10.92.0.7 dst=8.8.8.8 sport=80 dport=7 packets=3 bytes=20000 [ASSURED] mark=0 use=1
udp      17 20 src=10.91.0.1 dst=1.1.1.1 sport=5 dport=53 packets=1 bytes=60 src=1.1.1.1 dst=10.91.0.1 sport=53 dport=5 packets=1 bytes=90 mark=0 use=1
garbage src=x bytes=1 src=10.92.0.9 bytes=-1";
        let lan: Cidr = "10.92.0.1/24".parse().unwrap();
        let ip = |n| Ipv4Addr::new(10, 92, 0, n);
        let want = vec![(ip(7), Talker { down: 100, up: 20000, conns: 1 }), (ip(2), Talker { down: 9000, up: 360, conns: 2 })];
        assert_eq!(talkers(text, &[(lan.0, lan.net())]), Some(want));
        assert_eq!(talkers("", &[]), Some(vec![]));
        assert_eq!(talkers("tcp 6 9 src=10.92.0.2 dst=1.1.1.1 src=1.1.1.1 dst=10.91.0.1", &[(lan.0, lan.net())]), None);
    }
}
