//! Rules, chaos, intrusion detection and counters.
use crate::{audit, config::{Action, Ids}, engine::Engine, gui::{Ctx, Pairs, Reply, ago, category, frame, get, num, table}, memes, nft, sys};
use maud::{Html, html};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv6Addr};

pub fn rules(cx: &Ctx) -> Html {
    let v = cx.e.view();
    html! {
        section.box {
            h2 { "Come si legge" }
            ul {
                li { "Dall'alto: vale la prima regola che corrisponde. Se nessuna corrisponde, dalle reti interne verso Internet vale la regola finale (" a href="/firewall/settings" { "LAN: " @if v.draft.lan_default == Action::Accept { "passa" } @else { "blocca" } } ", le altre in " a href="/interfaces/networks" { "Interfacce: Reti" } ")." }
                li { "«Passa» senza destinazione vuol dire verso Internet. Le reti interne non si parlano tra loro, salvo una regola che nomina la destinazione." }
                li { "Regole che nessuno può togliere da qui: SSH da Management è sempre aperto, Management non è raggiungibile da nessun'altra rete, da Internet è chiuso tutto quello che non apri." }
                li { "Un nuovo blocco non chiude le connessioni già aperte: si tagliano in " a href="/firewall/diag/states" { "Diagnostica: Stati" } "." }
                @if v.draft.ipv6.on { li { b { "IPv6 è acceso. " } "Una regola che blocca un indirizzo IPv4 ferma tutto l'IPv6 della sua rete, e da Internet in IPv6 non entra niente: " a href="/interfaces/ipv6" { "quali sono e perché" } "." } }
                @else { li { a href="/interfaces/ipv6" { "IPv6" } " è spento: non viene instradato." } }
                @if v.draft.chaos > 0 { li { b { "Il caos è al " (v.draft.chaos) " %: un blocco non è una garanzia." } " " a href="/firewall/chaos" { "Cambialo" } } }
            }
        }
        section.box { h2 { "Pacchetti contati dalle regole in vigore" } (frame("hits", "h-s")) }
    }
}

pub fn forwards(_cx: &Ctx) -> Html {
    html! { section.box { ul {
        li { "Ogni riga mette quel server davanti a tutta Internet, o alla sorgente che scrivi." }
        li { "Se togli una riga, le connessioni già aperte restano aperte finché non le tagli in " a href="/firewall/diag/states" { "Diagnostica: Stati" } "." }
        li { "Una regola di blocco sull'interfaccia WAN vale prima del port forward: serve a tenere fuori un alias." }
    } } }
}

pub fn outbound(_cx: &Ctx) -> Html {
    html! { section.box { p { "Senza righe, tutto quello che esce verso Internet prende l'indirizzo della WAN. Le righe qui sopra vengono prima, dall'alto." } } }
}

pub fn hits(cx: &Ctx) -> Html {
    let (v, hits) = (cx.e.view(), nft::hits().unwrap_or_default());
    let rows = |key: &str, letter: &str, what: &str| -> Vec<Html> {
        v.running.json[key].as_array().into_iter().flatten().enumerate().filter_map(|(n, r)| {
            let count = hits.get(&format!("{letter}{n}"))?;
            Some(html! { li { (what) " " (n + 1) " " bdi { (r["name"].as_str().unwrap_or_default()) } " " @if let Some(c) = r["category"].as_str().filter(|c| !c.is_empty()) { (category(&v.running, c)) " " } b { (num(*count)) } } })
        }).collect()
    };
    html! { ul.counts {
        @for r in rows("rules", "r", "Regola") { (r) }
        @for r in rows("forwards", "f", "Port forward") { (r) }
        li { "Finale LAN " b { (num(hits.get("default").copied().unwrap_or(0))) } }
        li { "Bloccati da Internet " b { (num(["wan_drop", "honeypot", "scan", "banned", "bogon"].iter().filter_map(|id| hits.get(*id)).sum())) } }
        li { "Decisi dal caos " b { (num(hits.get("chaos").copied().unwrap_or(0))) } }
    } }
}

pub fn stats(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let name = |id: &str| -> String {
        let row = |key: &str, what: &str| id[1..].parse::<usize>().ok().map(|n| format!("{what} {} «{}»", n + 1, v.running.json[key][n]["name"].as_str().unwrap_or_default()));
        match id {
            "default" => Some("Regola finale della LAN".into()),
            "wan_drop" => Some("Da Internet, non richiesti".into()),
            "inside_drop" => Some("Tra reti interne, senza una regola".into()),
            "honeypot" => Some("Porte trappola".into()),
            "scan" => Some("Scansioni".into()),
            "banned" => Some("Da indirizzi bannati".into()),
            "bogon" => Some("Reti private dalla WAN".into()),
            "chaos" => Some("Decisi dal caos".into()),
            _ if id.starts_with("default_") => Some(format!("Regola finale di {}", &id[8..])),
            "ipsec" => Some("IPsec dalle altre sedi".into()),
            "ipsec_leak" => Some("Per un'altra sede, ma fuori dal tunnel".into()),
            "bgp" => Some("BGP dai vicini".into()),
            "ospf" => Some("OSPF dai router vicini".into()),
            _ if id.starts_with("wg_") => Some(format!("WireGuard {}", &id[3..])),
            _ if id.starts_with('r') => row("rules", "Regola"),
            _ if id.starts_with('f') => row("forwards", "Port forward"),
            _ if id.starts_with('o') => row("outbound", "NAT in uscita"),
            _ => None,
        }.unwrap_or(id.into())
    };
    let hits = nft::hits().unwrap_or_default();
    let mut rows: Vec<_> = hits.iter().collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.1));
    html! { section.box {
        p { "Pacchetti contati da quando le regole sono state caricate. Per una connessione conta solo il primo pacchetto: gli altri passano perché la connessione è già aperta." }
        (table(&["Regola", "Pacchetti"], &rows.iter().map(|(id, n)| vec![html! { bdi { (name(id)) } }, html! { (num(**n)) }]).collect::<Vec<_>>()))
        p { "Connessioni aperte adesso: " b { (num(crate::engine::conns())) } }
    } }
}

pub fn chaos(cx: &Ctx) -> Html {
    let v = cx.e.view();
    html! {
        section.box {
            form method="post" {
                fieldset.levels {
                    legend { "Quante connessioni nuove ricevono il verdetto opposto" }
                    @for (n, (motto, line)) in memes::LEVELS.iter().enumerate() {
                        label.level { input type="radio" name="chaos" value=(n) checked[v.draft.chaos as usize == n]; b { (n) " %" } span { (motto) } small { (line) } }
                    }
                }
                p.warn { b { "Con il caos sopra 0 un blocco non è una garanzia." } " Quello che blocchi ogni tanto passa, e chi riprova ha più probabilità di passare. Se un blocco ti serve davvero, scegli 0." }
                p.buttons { button.main name="do" value="save" { "Salva" } }
            }
        }
        section.box {
            h2 { "Cosa fa davvero" }
            ul {
                li { "Solo le connessioni nuove tirano il dado. Un tentativo scartato di solito viene ripetuto da solo, quindi quasi sempre è un secondo di ritardo." }
                li { "Con UDP tira il dado ogni pacchetto finché non arriva una risposta: un blocco UDP perde più facilmente." }
                li { "Può far passare solo dalle reti interne verso Internet. Dalla WAN può solo scartare. Non tocca SSH da Management, i ban, le regole verso il firewall, quelle tra reti interne quelle tra due sedi unite con IPsec e i router di BGP e OSPF." }
                li { "Per la conformità ISO 27001 deve stare a 0." }
            }
            p { "Decisioni prese dal caos da quando girano queste regole: " b { (num(nft::hits().unwrap_or_default().get("chaos").copied().unwrap_or(0))) } }
        }
    }
}

pub fn chaos_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    cx.e.change(|draft| { draft["chaos"] = json!(get(form, "chaos")); Ok(()) })?;
    Ok(Reply::Go(cx.path.clone()))
}

pub fn ids(cx: &Ctx) -> Html {
    let mut banned = nft::banned();
    banned.sort_by_key(|b| std::cmp::Reverse(b.1));
    let ips = cx.e.view().running.ids == Ids::Ips;
    html! {
        section.box { h2 { "Allarmi dell'ultima ora" } (frame("alerts", "h-m")) }
        section.box {
            h2 { "Hausverbot: indirizzi bannati" }
            @if !ips { p.warn { b { "La modalità IPS è spenta" } ": questi ban non fermano nessuno finché non la accendi." } }
            form method="post" {
                (table(&["Indirizzo", "Ancora per", "Motivo ufficiale", "Comandi"], &banned.iter().take(200).map(|(ip, left)| vec![
                    html! { (ip) }, html! { (ago(*left)) }, html! { i { (memes::pick(memes::BAN)) } },
                    html! { button.icon name="do" value={ "unban:" (ip) } { "Perdona" } },
                ]).collect::<Vec<_>>()))
                @if banned.len() > 200 { p.count { "Altri " (banned.len() - 200) " non mostrati" } }
            }
            form.toolbar method="post" { label { "Indirizzo " input name="ip" placeholder="203.0.113.66" autocomplete="off"; } button name="do" value="ban" { "Banna subito" } }
            p.hint { "Un indirizzo sorgente si può falsificare: qualcuno può far bannare un tuo visitatore. Le connessioni già aperte e le risposte alle tue richieste continuano a passare. Un ban tolto o messo a mano vale subito e non passa da Applica." }
        }
        section.box { h2 { "Cosa non è" } p { "Conta chi tocca le porte trappola e chi bussa a troppe porte chiuse, e dentro i pacchetti non guarda. Per quello c'è " a href="/services/suricata" { "Suricata" } ", che confronta il traffico con le firme delle " a href="/services/suricata/rulesets" { "raccolte" } @if cx.e.view().running.suricata.on { "." } @else { ": adesso è spento." } } }
    }
}

pub fn ids_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let (does, ip) = get(form, "do").split_once(':').unwrap_or((get(form, "do"), get(form, "ip")));
    let ip: IpAddr = ip.trim().trim_end_matches("/64").parse().map_err(|_| "Serve un indirizzo IP".to_string())?;
    // Whoever has one IPv6 address has its whole /64.
    let (set, element) = match ip {
        IpAddr::V4(ip) => ("banned", format!("{{ {ip} }}")),
        IpAddr::V6(ip) => ("banned6", format!("{{ {} }}", Ipv6Addr::from(ip.to_bits() >> 64 << 64))),
    };
    if does == "ban" && ip.is_ipv6() && !cx.e.view().running.ipv6.on {
        return Err("IPv6 è spento: da lì non entra nessuno".into());
    }
    match does {
        "ban" => {
            let own = cx.e.ifaces(&cx.e.view().running)?.iter().flat_map(|i| i["addr"].as_array().cloned().unwrap_or_default()).any(|a| a.as_str().and_then(|a| a.split('/').next()) == Some(&ip.to_string()));
            if own || ip.is_loopback() || ip.is_unspecified() {
                return Err("Questo indirizzo è del firewall".into());
            }
            sys::run(&["nft", "add", "element", "inet", "slopwall", set, &element])?;
            audit::log(&cx.who, &format!("Bannato a mano {ip}"));
        }
        "unban" => {
            sys::run(&["nft", "delete", "element", "inet", "slopwall", set, &element])?;
            audit::log(&cx.who, &format!("Tolto il ban a {ip}"));
        }
        _ => return Err("Questo pulsante non esiste".into()),
    }
    Ok(Reply::Go(cx.path.clone()))
}

pub fn alerts(_cx: &Ctx) -> Html {
    let seen = Engine::alerts();
    let line = |a: &Value| html! {
        b { (a["ip"].as_str().unwrap_or("?")) }
        @match a["port"].as_u64() { Some(p) => { " ha toccato la porta trappola " (p) }, None => " ha bussato a troppe porte chiuse" }
        ", " (ago(a["ago"].as_u64().unwrap_or(0))) " fa"
    };
    html! {
        @if seen.is_empty() { p.empty { b { "Nessun allarme nell'ultima ora. " } (memes::pick(memes::EMPTY)) "." } }
        ul.events { @for a in seen.iter().take(50) { li { (line(a)) } } }
        @if seen.len() > 50 { p.count { "Altri " (seen.len() - 50) " non mostrati" } }
    }
}
