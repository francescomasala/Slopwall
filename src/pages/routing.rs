//! Routing: BGP and OSPF.
use crate::{audit, gui::{Ctx, Pairs, Reply, ago, frame, get, num, table}, routing};
use maud::{Html, html};

pub fn general(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let rows = v.draft.bgp_peers.iter().any(|p| p.on) || v.draft.ospf_ifaces.iter().any(|i| i.on);
    html! { section.box {
        h2 { "Come funziona" }
        @if v.draft.routing.on && !rows { p.warn { b { "Acceso, ma non fa niente. " } "Serve almeno un " a href="/routing/bgp/neighbors" { "vicino BGP" } " o un'" a href="/routing/ospf/interfaces" { "interfaccia OSPF" } "." } }
        ul {
            li { "I router vicini raccontano quali reti raggiungono, e slopwall racconta le sue. Parla FRR, solo in IPv4, solo con chi ha una riga." }
            li { b { "Quello che dice un vicino non è fidato. " } "Entra solo una rete scritta tra quelle accettate, ed esce solo una rete scritta tra quelle annunciate. Elenco vuoto vuol dire niente." }
            li { "Nessun vicino può toccare Management, le reti interne, gli indirizzi del firewall, WireGuard, IPsec, le rotte scritte a mano e quelle del sistema. Vale anche per una rete più grande che le contiene e per un pezzo più piccolo: se accetti 10.0.0.0/8 e la LAN sta lì dentro, passa tutto il resto e 10.0.0.0/8 intera no." }
            li { b { "Una rotta imparata non apre niente. " } "Decidono le " a href="/firewall/rules" { "regole" } ": tra reti interne serve sempre una riga, anche per una rete dietro un router della LAN." }
            li { "Una rete dietro un router interno va su Internet come il resto della LAN: il controllo del mittente segue le rotte imparate, e il NAT la traduce." }
            li { "Metti il router vicino su " a href="/interfaces/networks" { "una rete sua" } ", non in mezzo ai computer della LAN: altrimenti le risposte vanno dritte dal router al computer, il firewall vede mezza conversazione e la chiude." }
            li { "Il caos non tocca BGP e OSPF: qui le rotte ballano già da sole." }
            li { "Cambiare una riga fa ripartire tutte le sessioni, per qualche secondo. Se FRR si ferma o si pianta, le sue rotte spariscono con lui, e regole e SSH da Management restano come sono." }
        }
        p { "Un esempio, anche con un Cisco dall'altra parte, è in docs/routing.md. Non è mai stato provato con un Cisco vero." }
    } }
}

pub fn neighbors(_cx: &Ctx) -> Html {
    html! { section.box {
        h2 { "Da sapere" }
        ul {
            li { "La porta TCP 179 si apre solo per l'indirizzo del vicino e solo sulla sua interfaccia. Una regola che lo blocca vince." }
            li { "Un vicino collegato direttamente deve avere anche lui la «TTL security»: su FRR e Cisco è " code { "neighbor … ttl-security hops 1" } ". Con iBGP di solito non serve scriverla. Se il provider non la vuole, spunta «Non è collegato direttamente»." }
            li { "Le reti accettate passano sempre dal vicino che le ha dette, anche se lui indica un altro router." }
            li { "Le password non si rivedono più e non sono nella configurazione: su una macchina nuova si riscrivono. MD5 è vecchio, ma BGP di solito offre quello." }
            li { "Con la " a href="/interfaces/wan2" { "WAN di riserva" } " accesa, «WAN» qui è solo la prima, e nessun vicino può dare la rotta predefinita. Se il sistema ne ha già una, per esempio dal DHCP, vince quella." }
        }
        p { "Se funziona si vede in " a href="/routing/status" { "Routing: Stato" } "." }
    } }
}

pub fn ospf(_cx: &Ctx) -> Html {
    html! { section.box {
        h2 { "Da sapere" }
        ul {
            li { "OSPF si parla solo sulle " a href="/routing/ospf/interfaces" { "interfacce" } " accese, e mai su Management. Accendi solo dove c'è davvero un altro router." }
            li { "Dentro un'area tutti i router vedono la stessa mappa: slopwall la ripete ai vicini com'è, OSPF funziona così. I filtri decidono quali rotte usa lui e quali reti aggiunge." }
            li { "Una rete da annunciare esce solo se c'è già una rotta identica, collegata o scritta a mano." }
            li { "Senza chiave, chiunque sia collegato a quella rete può dire la sua. Le reti accettate limitano i danni, la chiave li evita." }
            li { "In WireGuard serve un'istanza con un peer solo, che tra gli indirizzi permessi abbia anche 224.0.0.5/32. Non è mai stato provato. Nei tunnel IPsec non si può." }
        }
    } }
}

pub fn status(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    let peers: Vec<_> = cfg.bgp_peers.iter().filter(|p| cfg.routing.on && p.on).collect();
    let ospf = cfg.routing.on && cfg.ospf_ifaces.iter().any(|i| i.on);
    html! {
        section.box { h2 { "Adesso" } (frame("routing", "high")) }
        @if !peers.is_empty() || ospf { section.box {
            h2 { "Comandi" }
            form method="post" action=(cx.path) { p.buttons {
                @for p in &peers { button name="do" value={ "restart:" (p.name) } { "Riavvia la sessione con " (p.name) } " " }
                @if ospf { button name="do" value="restart:ospf" { "Riavvia i vicini OSPF" } }
            } }
            p.hint { "Le rotte di quel vicino spariscono per qualche secondo. Serve anche per riaprire una sessione chiusa perché aveva mandato troppe rotte." }
        } }
    }
}

pub fn status_live(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    let (bgp, ospf) = (cfg.routing.on && cfg.bgp_peers.iter().any(|p| p.on), cfg.routing.on && cfg.ospf_ifaces.iter().any(|i| i.on));
    if !bgp && !ospf {
        return html! { p.empty { b { "Spento. " } "Le rotte sono solo quelle scritte a mano e quelle del sistema." } };
    }
    let silent = |e: String| html! { p.warn role="alert" { b { "FRR non risponde: " } (e) "." } };
    let bgp = bgp.then(|| routing::bgp().map(|now| cfg.bgp_peers.iter().filter(|p| p.on).map(|p| {
        let n = &now[p.addr.to_string()];
        let up = n["bgpState"] == "Established";
        let count = |key: &str| num(n["addressFamilyInfo"]["ipv4Unicast"][key].as_u64().unwrap_or(0));
        vec![html! { b { (p.name) } br; (p.addr) }, html! { (p.asn) },
            html! { @if up { span.pass { "▶ collegato" } " da " (ago(n["bgpTimerUpMsec"].as_u64().unwrap_or(0) / 1000)) } @else { span.block { "✖ scollegato" } " (" (n["bgpState"].as_str().unwrap_or("assente")) ")" } },
            html! { (count("acceptedPrefixCounter")) " su " (num(p.max.into())) }, html! { (count("sentPrefixCounter")) },
            html! { @match routing::why(n) { Some(w) => (w), None => span.none { "–" } } }]
    }).collect::<Vec<_>>()));
    let ospf = ospf.then(|| routing::ospf().map(|now| now.iter().map(|[id, dev, addr, state, up]| vec![html! { b { (id) } }, html! { (dev) }, html! { code { (addr) } },
        html! { @if state.starts_with("Full") { span.pass { "▶ " (state) } } @else { (state) } }, html! { (ago(up.parse().unwrap_or(0))) }]).collect::<Vec<_>>()));
    let text = |r: &serde_json::Value, key: &str| r[key].as_str().unwrap_or_default().to_string();
    let learned = routing::learned();
    html! {
        @match bgp { None => {}, Some(Err(e)) => (silent(e)), Some(Ok(rows)) => { h3 { "Vicini BGP" } (table(&["Vicino", "AS", "Stato", "Rotte accettate", "Annunciate", "Ultimo problema"], &rows)) } }
        @match ospf { None => {}, Some(Err(e)) => (silent(e)), Some(Ok(rows)) => { h3 { "Vicini OSPF" } (table(&["Router ID", "Interfaccia", "Indirizzo", "Stato", "Da"], &rows)) } }
        h3 { "Rotte imparate, in uso: " (num(learned.len() as u64)) }
        (table(&["Rete", "Passa da", "Interfaccia", "Da chi"], &learned.iter().take(200).map(|r| vec![html! { b { (if text(r, "dst") == "default" { "0.0.0.0/0 (predefinita)".into() } else { text(r, "dst") }) } }, html! { (text(r, "gateway")) }, html! { (text(r, "dev")) }, html! { (routing::origin(&text(r, "protocol")).unwrap_or_default()) }]).collect::<Vec<_>>()))
        @if learned.len() > 200 { p.hint { "Solo le prime 200. Tutte: Sistema: Rotte: Stato." } }
    }
}

pub fn status_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let what = get(form, "do").strip_prefix("restart:").ok_or("Questo pulsante non esiste")?;
    let done = routing::restart(&cx.e.view().running, what);
    audit::log(&cx.who, &format!("Riavvia la sessione di routing «{}»{}", what.chars().take(12).collect::<String>(), if done.is_ok() { "" } else { ": non riuscito" }));
    done.map(|()| Reply::Go(cx.path.clone()))
}
