use crate::{audit, dns, engine::Engine, gui::{Ctx, Pairs, Reply, ago, bytes, get, num, table}, jobs, lists, memes, sys};
use maud::{Html, html};
use std::{collections::HashMap, fs, time::Duration};

/// How often each thing was seen, the most frequent first.
type Top = Vec<(String, u64)>;

/// Names asked, clients that asked, names refused. `own`: the local domain, where an unknown name is not a blocked one.
fn read_log(text: &str, own: &str) -> [Top; 3] {
    let mut seen: [HashMap<&str, u64>; 3] = Default::default();
    let mut add = |n: usize, what| *seen[n].entry(what).or_default() += 1;
    for line in text.lines() {
        // Dec 29 13:40:01 dnsmasq[7]: query[A] example.com from 10.0.0.2
        let Some((_, what)) = line.split_once("]: ") else { continue };
        if let Some((name, from)) = what.strip_prefix("query[").and_then(|w| w.split_once("] ")).and_then(|(_, w)| w.rsplit_once(" from ")) {
            add(0, name);
            add(1, from);
        } else if let Some(name) = what.strip_prefix("config ").and_then(|w| w.strip_suffix(" is NXDOMAIN")) {
            if name != own && !name.strip_suffix(own).is_some_and(|n| n.ends_with('.')) { add(2, name) }
        }
    }
    seen.map(|m| {
        let mut top: Top = m.into_iter().map(|(k, n)| (k.to_string(), n)).collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top
    })
}

pub fn report(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    if !cfg.dns.log {
        return html! { section.box {
            p { b { "Il registro delle domande è spento. " } "Si accende in " a href="/services/dns/general" { "Servizi: DNS e DHCP: Generale" } ", alla voce «Registra le domande»." }
            p { "Dice chi visita cosa: prima avvisa chi usa la rete." }
        } };
    }
    let files = dns::logs(&cx.e.settings);
    let text: String = files.iter().map(|f| String::from_utf8_lossy(&fs::read(f).unwrap_or_default()).into_owned()).collect();
    let [names, clients, refused] = read_log(&text, &cfg.dns.domain);
    let known = known(&cx.e);
    let rows = |top: &Top| top.iter().take(20).map(|(k, n)| vec![html! { bdi { (k) } }, html! { (num(*n)) }]).collect::<Vec<_>>();
    html! {
        @if !files[1].exists() { section.box { p.warn { b { "Manca " (files[1].display()) ". " } "dnsmasq non ha ancora scritto niente." } } }
        div.widgets {
            section.box { h2 { "Domini più chiesti" } (table(&["Dominio", "Domande"], &rows(&names))) }
            section.box { h2 { "Chi chiede di più" } (table(&["Dispositivo", "Nome", "Domande"], &clients.iter().take(20)
                .map(|(ip, n)| vec![html! { bdi { (ip) } }, html! { bdi { (known.get(ip).map_or("", String::as_str)) } }, html! { (num(*n)) }]).collect::<Vec<_>>())) }
            section.box { h2 { "Domini bloccati più chiesti" } (table(&["Dominio", "Rifiuti"], &rows(&refused))) }
        }
        p.count { "Domande nel registro: " (num(clients.iter().map(|c| c.1).sum())) ", " (bytes(text.len() as f64)) ". Le più vecchie si cancellano da sole, e il registro sparisce se lo spegni." }
    }
}

/// Names of the devices by address: the ones you gave, then the ones they gave themselves.
fn known(e: &Engine) -> HashMap<String, String> {
    let given = e.view().running.hosts.into_iter().filter(|h| h.on).map(|h| (h.ip.to_string(), h.host.to_string()));
    e.leases().iter().map(|l| (l["ip"].as_str().unwrap_or_default().to_string(), l["name"].as_str().unwrap_or_default().to_string())).chain(given).collect()
}

pub fn general(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    let count = |what| dns::stats(what).and_then(|v| v.first()?.parse().ok()).map_or("?".into(), num);
    let servers = dns::stats("servers");
    html! { section.box {
        h2 { "Stato" }
        p { "dnsmasq: " @match dns::state().as_deref() {
            Ok("active") => span.pass { "▶ acceso" },
            Ok(_) if !cfg.dns.on => span.none { "spento, come da configurazione" },
            Ok(s) => span.block { "✖ non gira (" (s) ")" },
            Err(e) => span.block { "stato sconosciuto. " (e) },
        } }
        @if cfg.dns.on && cfg.dhcp.iter().all(|d| !d.on) { p.warn { b { "Nessun intervallo DHCP attivo. " } "I dispositivi non ricevono un indirizzo da qui: " a href="/services/dns/dhcp?edit=new" { "aggiungi un intervallo" } "." } }
        @if cfg.dns.on && cfg.dns.upstream.is_empty() { p.warn { b { "Nessun server DNS. " } "Rispondono solo i nomi locali." } }
        @if let Some(servers) = servers {
            (table(&["Dall'ultimo riavvio", "Quante"], &[("Risposte date da qui: cache, host, blocklist", "hits"), ("Domande girate ai server DNS", "misses"), ("Risposte messe in cache", "insertions"), ("Buttate prima del tempo per fare posto", "evictions"), ("Posti in cache", "cachesize")]
                .map(|(label, what)| vec![html! { (label) }, html! { (count(what)) }])))
            (table(&["Server DNS", "Domande", "Senza risposta"], &servers.iter().map(|s| s.split(' ').map(|w| html! { (w.trim_end_matches("#53")) }).collect()).collect::<Vec<_>>()))
        } @else if cfg.dns.on { p.warn { b { "dnsmasq non risponde. " } "Le statistiche arrivano da lui, all'indirizzo 127.0.0.1." } }
        form method="post" action=(cx.path) { p.buttons { button name="do" value="restart" disabled[!cfg.dns.on] { "Riavvia DNS e DHCP" } } }
        p.hint { "Per qualche secondo la rete interna resta senza nomi. Gli indirizzi già assegnati restano." }
    } }
}

pub fn general_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    if get(form, "do") != "restart" {
        return Err("Questo pulsante non esiste".into());
    }
    if !cx.e.view().running.dns.on {
        return Err("DNS e DHCP sono spenti".into());
    }
    dns::restart()?;
    audit::log(&cx.who, "Riavviati DNS e DHCP");
    Ok(Reply::Go(cx.path.clone()))
}

pub fn blocklists(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    let total = fs::read(dns::blocked_file()).map(|t| t.iter().filter(|&&b| b == b'\n').count());
    let rows: Vec<_> = cfg.json["blocklists"].as_array().into_iter().flatten().filter(|l| l["on"] == true).map(|l| {
        let i = lists::info(l["url"].as_str().unwrap_or_default());
        vec![html! { bdi { (l["name"].as_str().unwrap_or_default()) } }, html! { bdi { (l["url"].as_str().unwrap_or_default()) } }, html! { (num(i.count as u64)) },
            html! { @match i.age { Some(age) => { (ago(age)) " fa" }, None => "mai" } @if let Some(e) = &i.error { " " span.block { "✖ " (e) } } }]
    }).collect();
    html! { section.box {
        h2 { "Liste in uso" }
        (table(&["Descrizione", "Indirizzo", "Domini", "Scaricata"], &rows))
        p { @match total {
            Ok(n) => { "Domini bloccati, senza doppioni e senza quelli sempre permessi: " b { (num(n as u64)) } "." },
            Err(_) => { "Manca " (dns::blocked_file().display()) ": non è bloccato niente." },
        } " Un dominio bloccato non esiste più per la rete interna, insieme ai suoi sottodomini. Le eccezioni stanno in " a href="/services/dns/general" { "Generale" } "." }
        p.hint { "Chi usa un DNS cifrato dentro il browser passa accanto alle liste." }
        @if jobs::busy() { p.warn { b { "Download in corso. " } a href=(cx.path) { "Ricarica" } " per vedere com'è andato." } }
        form method="post" action=(cx.path) { p.buttons { button name="do" value="update" disabled[rows.is_empty()] { "Aggiorna adesso" } } }
    } }
}

pub fn blocklists_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    if get(form, "do") != "update" {
        return Err("Questo pulsante non esiste".into());
    }
    if jobs::busy() {
        return Err("C'è già un download in corso: riprova tra poco".into());
    }
    // Short lists are there when the page comes back.
    let _ = jobs::start(&cx.e, &cx.who, "lists").recv_timeout(Duration::from_secs(5));
    Ok(Reply::Go(cx.path.clone()))
}

/// The same device always gets the same number. It means nothing.
fn citizen(mac: &str) -> u32 {
    mac.bytes().fold(40, |h: u32, b| (h ^ u32::from(b)).wrapping_mul(16_777_619)) % 101
}

pub fn leases(cx: &Ctx) -> Html {
    let (cfg, file) = (cx.e.view().running, &cx.e.settings.leases);
    let text = |s: &serde_json::Value| s.as_str().unwrap_or_default().to_string();
    let rows: Vec<_> = cx.e.leases().iter().map(|l| {
        let (mac, until) = (text(&l["mac"]), l["until"].as_u64().unwrap_or(0));
        let fixed = cfg.hosts.iter().find(|h| h.on && h.mac.as_ref().is_some_and(|m| m.eq_ignore_ascii_case(&mac)));
        vec![html! { bdi { (text(&l["name"])) } }, html! { (text(&l["ip"])) }, html! { (mac) }, html! { @if until == 0 { "mai" } @else { (sys::date(until)) } },
            html! { @if let Some(h) = fixed { "Fisso, " bdi { (h.host) } } @else { a href="/services/dns/hosts?edit=new" { "Rendi fisso" } } }, html! { (citizen(&mac)) " su 100. " i { (memes::CITIZEN[citizen(&mac) as usize % memes::CITIZEN.len()]) } }]
    }).collect();
    html! { section.box {
        @if !file.exists() { p.warn { b { "Manca " (file.display()) ". " } "dnsmasq non ha ancora assegnato indirizzi." } }
        (table(&["Nome", "Indirizzo IP", "Indirizzo MAC", "Scade", "Indirizzo fisso", "Cittadino modello (inventato)"], &rows))
        p.hint { "I nomi li scrivono i dispositivi: possono mentire. Per l'indirizzo fisso copia IP e MAC nel modulo degli host." }
        p.hint { "«Cittadino modello» è uno scherzo sul motto del 40C3, Model Citizens: il punteggio esce dall'indirizzo MAC, non misura niente e non cambia niente." }
    } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_log() {
        let log = "Dec 29 13:40:01 dnsmasq[7]: started, version 2.91 cachesize 10000
Dec 29 13:40:01 dnsmasq[7]: query[A] example.com from 10.0.0.2
Dec 29 13:40:01 dnsmasq[7]: forwarded example.com to 9.9.9.9
Dec 29 13:40:01 dnsmasq[7]: reply example.com is 1.2.3.4
Dec 29 13:40:02 dnsmasq[7]: query[AAAA] example.com from 10.0.0.2
Dec 29 13:40:02 dnsmasq[7]: query[A] x from 9.9.9.9 from 10.0.0.3
Dec 29 13:40:03 dnsmasq[7]: query[A] ads.example from 10.0.0.3
Dec 29 13:40:03 dnsmasq[7]: config ads.example is NXDOMAIN
Dec 29 13:40:03 dnsmasq[7]: config nobody.lan is NXDOMAIN
Dec 29 13:40:04 dnsmasq-dhcp[7]: DHCPACK(l0) 10.0.0.3 aa:bb:cc:dd:ee:ff ]: query[A
query[";
        let top = |v: &[(&str, u64)]| v.iter().map(|(k, n)| (k.to_string(), *n)).collect::<Top>();
        assert_eq!(read_log(log, "lan"), [top(&[("example.com", 2), ("ads.example", 1), ("x from 9.9.9.9", 1)]), top(&[("10.0.0.2", 2), ("10.0.0.3", 2)]), top(&[("ads.example", 1)])]);
    }
}
