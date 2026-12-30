//! VPN: IPsec.
use crate::{audit, gui::{Ctx, Pairs, Reply, ago, bytes, frame, get, table}, ipsec};
use maud::{Html, html};
use serde_json::Value;

pub fn tunnels(cx: &Ctx) -> Html {
    let weak = cx.e.view().draft.ipsec.iter().any(|t| t.on && t.suite == "vecchia");
    html! { section.box {
        h2 { "Come funziona" }
        @if weak { p.warn { b { "Un tunnel usa la cifratura per ASA vecchi. " } "SHA-1 e il gruppo 5 sono sotto gli standard di oggi. Tienila solo finché l'altro apparato non sa fare di meglio." } }
        ul {
            li { "Solo IKEv2 con chiave precondivisa. Le due sedi devono avere la stessa chiave, la stessa cifratura e le stesse reti, scritte a rovescio." }
            li { "Il tunnel nasce chiuso: dall'altra sede risponde solo il firewall, e solo al ping, e nemmeno dalla LAN si va di là. Servono righe in " a href="/firewall/rules" { "Firewall: Regole" } ": per andare, interfaccia LAN e destinazione la rete remota; per far entrare, interfaccia con il nome del tunnel." }
            li { "La WAN si apre solo per l'indirizzo dell'altra sede: UDP 500, UDP 4500 ed ESP. Management resta fuori, da tutte e due le parti." }
            li { "Nel tunnel non c'è NAT. Il caos non lo tocca: tra le due sedi una regola è una regola. I limiti di banda nemmeno: valgono solo verso Internet." }
            li { "Cambiare una riga fa ripartire tutti i tunnel IPsec, per un paio di secondi." }
            li { "La chiave resta in un file che legge solo root. Non è nella configurazione, nel backup, nel registro o in quello che vede l'agente: su una macchina nuova si riscrive." }
        }
        p { "Se funziona si vede in " a href="/vpn/ipsec/status" { "VPN: IPsec: Stato" } ". La configurazione per un Cisco ASA è in docs/ipsec.md, mai provata su uno vero." }
    } }
}

pub fn status(cx: &Ctx) -> Html {
    let on: Vec<_> = cx.e.view().running.ipsec.into_iter().filter(|t| t.on).collect();
    html! {
        section.box { h2 { "Adesso" } (frame("ipsec", "mid")) }
        @if !on.is_empty() { section.box {
            h2 { "Comandi" }
            form method="post" action=(cx.path) { (table(&["Tunnel", "Altra sede", "Comandi"], &on.iter().map(|t| vec![html! { b { (t.name) } }, html! { code { (t.peer) } }, html! {
                button name="do" value={ "connect:" (t.name) } aria-label={ "Collega " (t.name) } { "Collega" } " "
                button name="do" value={ "disconnect:" (t.name) } aria-label={ "Scollega " (t.name) } { "Scollega" }
            }]).collect::<Vec<_>>())) }
            p.hint { "Collega aspetta fino a 15 secondi. Scollega dura fino al prossimo pacchetto per l'altra sede: per chiudere davvero, spegni la riga in " a href="/vpn/ipsec/tunnels" { "Site-to-Site" } "." }
        } }
    }
}

pub fn status_live(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    if cfg.ipsec.iter().all(|t| !t.on) {
        return table(&["Tunnel"], &[]);
    }
    let sas = match ipsec::sas() {
        Ok(s) => s,
        Err(e) => return html! { p.warn role="alert" { b { "strongSwan non risponde: " } (e) "." } },
    };
    let mut trouble = ipsec::trouble();
    let num = |v: &Value| v.as_str().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let mut rows = vec![];
    for t in cfg.ipsec.iter().filter(|t| t.on) {
        let mine: Vec<_> = sas.iter().filter(|s| s.0 == *t.name).map(|s| &s.1).collect();
        let why = if ipsec::addresses(t).is_empty() { Some(ipsec::UNKNOWN) } else { trouble.remove(&*t.name) };
        let last = || html! { @match why { Some(w) => span.block { (w) }, None => span.none { "–" } } };
        if mine.is_empty() {
            rows.push(vec![html! { b { (t.name) } }, html! { code { (t.peer) } }, html! { "scollegato" }, html! { span.none { "–" } }, html! {}, html! {}, html! {}, last()]);
        }
        for sa in mine {
            let children: Vec<_> = sa["child-sas"].as_object().into_iter().flatten().map(|c| c.1).collect();
            let up = sa["state"] == "ESTABLISHED";
            let ike = html! {
                @if up { span.pass { "▶ collegato" } " da " (ago(num(&sa["established"]))) }
                @else if sa["state"] == "CONNECTING" { "sta chiamando" } @else { (text(&sa["state"]).to_lowercase()) }
                @if up { br; small { (text(&sa["encr-alg"])) " " (text(&sa["encr-keysize"])) ", " (text(&sa["dh-group"])) } }
            };
            let who = html! { code { (text(&sa["remote-host"])) } };
            if children.is_empty() {
                rows.push(vec![html! { b { (t.name) } }, who.clone(), ike.clone(), html! { span.block { "nessuna rete collegata" } }, html! {}, html! {}, html! {}, last()]);
            }
            for c in children {
                rows.push(vec![html! { b { (t.name) } }, who.clone(), ike.clone(),
                    html! { (text(&c["local-ts"])) " ⇄ " (text(&c["remote-ts"])) @if c["state"] != "INSTALLED" { " (" (text(&c["state"]).to_lowercase()) ")" } },
                    html! { (bytes(num(&c["bytes-in"]) as f64)) }, html! { (bytes(num(&c["bytes-out"]) as f64)) }, html! { (ago(num(&c["install-time"]))) }, last()]);
            }
        }
    }
    html! {
        (table(&["Tunnel", "Altra sede", "IKE", "Reti (ESP)", "Ricevuti", "Inviati", "Chiavi da", "Ultimo problema"], &rows))
        @if let Some(w) = trouble.get("") { p.warn { b { "Una chiamata respinta: " } (w) "." } }
    }
}

pub fn status_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let (act, name) = get(form, "do").split_once(':').unwrap_or_default();
    let cfg = cx.e.view().running;
    if !cfg.ipsec.iter().any(|t| t.on && *t.name == *name) {
        return Err("Questo tunnel non è in funzione: ricarica la pagina".into());
    }
    let (what, done) = match act {
        "connect" => ("Collega", ipsec::connect(&cfg, name)),
        "disconnect" => ("Scollega", ipsec::disconnect(name)),
        _ => return Err("Questo pulsante non esiste".into()),
    };
    audit::log(&cx.who, &format!("{what} il tunnel IPsec «{name}»{}", if done.is_ok() { "" } else { ": non riuscito" }));
    done.map(|()| Reply::Go(cx.path.clone()))
}
