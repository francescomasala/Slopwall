//! The pages. No JavaScript: every button submits the one big form, and live data sits in iframes that reload themselves.
use crate::{config::{Draft, DraftForward, DraftRule}, engine::{Engine, View, state_dir}, memes};
use maud::{DOCTYPE, Html, html};
use serde_json::{Value, json};
use std::{fs, sync::Arc, thread, time::Duration};

const ACTIONS: &[(&str, &str)] = &[("accept", "Passa"), ("drop", "Blocca")];
const PROTOS: &[(&str, &str)] = &[("any", "Tutti"), ("tcp", "TCP"), ("udp", "UDP"), ("icmp", "ICMP")];

fn shell(title: &str, refresh: Option<u8>, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="it" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                @if let Some(s) = refresh { meta http-equiv="refresh" content=(s); }
                title { (title) }
                link rel="stylesheet" href="/style.css";
            }
            (body)
        }
    }
}

/// Browsers leave out unticked boxes, so every row starts with a marker and the fields after it belong to that row.
fn parse(pairs: Vec<(String, String)>) -> Value {
    let mut form = json!({"rules": [], "forwards": []});
    let mut list = String::new();
    for (k, v) in pairs {
        if k == "row" {
            if let Some(rows) = form.get_mut(&v).and_then(Value::as_array_mut) {
                rows.push(json!({}));
            }
            list = v;
        } else if let Some(row) = form.get_mut(&list).and_then(Value::as_array_mut).and_then(|rows| rows.last_mut()) {
            row[&k] = if k == "on" { true.into() } else { v.into() };
        } else {
            form[k] = v.into();
        }
    }
    form
}

/// Does what the pressed button says. Returns where to go next, or a page that says what went wrong.
pub fn submit(e: &Arc<Engine>, pairs: Vec<(String, String)>) -> Result<String, Html> {
    let form = parse(pairs);
    let calm = form["calm"] == "on";
    let text = |key: &str| form[key].as_str().unwrap_or_default();
    let number = |key: &str| text(key).parse().unwrap_or(0);
    let Ok(mut d) = serde_json::from_value::<Draft>(form.clone()) else {
        return Err(page(e, None, Some("Modulo incompleto."), calm));
    };
    let (what, n) = text("do").split_once(':').unwrap_or((text("do"), ""));
    let n = n.parse().unwrap_or(usize::MAX);
    let mut place = "lan".to_string();
    let mut done = Ok(());
    match what {
        // About rules that already run: whatever happened to the draft must not get in the way.
        "confirm" => done = e.confirm(Some(number("applied"))),
        "rollback" => e.rollback(Some(number("applied"))),
        "discard" => d = e.view().running,
        "add_rule" => {
            place = format!("r{}", d.rules.len());
            d.rules.push(DraftRule { on: true, action: "drop".into(), proto: "any".into(), ..Default::default() });
        }
        "add_forward" => {
            place = format!("f{}", d.forwards.len());
            d.forwards.push(DraftForward { on: true, proto: "tcp".into(), ..Default::default() });
        }
        "up" if (1..d.rules.len()).contains(&n) => {
            place = format!("r{}", n - 1);
            d.rules.swap(n, n - 1);
        }
        "down" if n < d.rules.len() - 1 => {
            place = format!("r{}", n + 1);
            d.rules.swap(n, n + 1);
        }
        "del_rule" if n < d.rules.len() => {
            d.rules.remove(n);
        }
        "del_forward" if n < d.forwards.len() => {
            place = "wan".into();
            d.forwards.remove(n);
        }
        _ => {}
    }
    if !e.edit(&d, number("seen")) {
        let why = "Mentre scrivevi, l'agente o un client MCP ha cambiato la bozza. Questa è la tua versione: se vai avanti sostituisce la sua.";
        return Err(page(e, Some(d), Some(why), calm));
    }
    if what == "apply" {
        place = "changes".into();
        done = e.apply(&d);
    }
    done.map(|()| format!("/{}#{place}", if calm { "?calm" } else { "" })).map_err(|why| page(e, None, Some(&why), calm))
}

fn or<'a>(text: &'a str, empty: &'a str) -> &'a str {
    if text.is_empty() { empty } else { text }
}

/// Rows in words, forwards first. The name comes last, isolated: right-to-left tricks in it cannot rewrite the facts.
fn lines(d: &Draft) -> Vec<String> {
    let end = |on: bool, name: &str| {
        let name = if name.is_empty() { String::new() } else { format!(" «\u{2068}{name}\u{2069}»") };
        format!("{}{name}", if on { "" } else { " (spenta)" })
    };
    let mut out: Vec<_> = d.forwards.iter().map(|f| format!("Porta aperta da Internet: {} {} → {} porta {}{}",
        f.proto.to_uppercase(), f.port, f.to, f.to_port, end(f.on, &f.name))).collect();
    out.extend(d.rules.iter().map(|r| {
        let what = if r.proto == "any" { "tutto".into() } else { format!("{} {}", r.proto.to_uppercase(), r.port) };
        format!("{} {}, da {} a {}{}", if r.action == "accept" { "Passa" } else { "Blocca" }, what.trim_end(),
            or(&r.src, "tutta la LAN"), or(&r.dst, "ovunque"), end(r.on, &r.name))
    }));
    out.push(format!("Tutto il resto dalla LAN: {}", if d.lan_default == "accept" { "passa" } else { "bloccato" }));
    out
}

/// Computed here and shown next to the buttons: a proposal must not hide an open port among harmless edits.
fn changes(from: &Draft, to: &Draft) -> Html {
    let (old, new) = (lines(from), lines(to));
    let common = |a: &[String], b: &[String]| a.iter().filter(|l| b.contains(l)).cloned().collect::<Vec<_>>();
    html! { ul.diff {
        @for l in new.iter().filter(|l| !old.contains(l)) { li.add.open[l.starts_with("Porta")] { b { "Aggiunge." } " " (l) } }
        @for l in old.iter().filter(|l| !new.contains(l)) { li.del { b { "Toglie." } " " (l) } }
        @if common(&old, &new) != common(&new, &old) { li { b { "Riordina" } " le regole: vale la prima che corrisponde." } }
    } }
}

fn text(label: &str, name: &str, value: &str, placeholder: &str) -> Html {
    html! { label { (label) input name=(name) value=(value) placeholder=(placeholder); } }
}

fn pick(label: &str, name: &str, value: &str, options: &[(&str, &str)]) -> Html {
    html! { label { (label) select name=(name) {
        @for (v, t) in options { option value=(v) selected[*v == value] { (t) } }
    } } }
}

/// The start of every row: marker, checkbox, name.
fn row(list: &str, on: bool, name: &str, changed: bool) -> Html {
    html! {
        input type="hidden" name="row" value=(list);
        label.on { span.vh { "Attiva" } input type="checkbox" name="on" checked[on]; }
        label { "Nome" @if changed { " " mark { "modificata" } } input name="name" value=(name) placeholder="Senza nome"; }
    }
}

fn icon(does: &str, n: usize, label: &str, sign: &str, disabled: bool) -> Html {
    let label = format!("{label} {}", n + 1);
    html! { button name="do" value={ (does) ":" (n) } aria-label=(label) title=(label) disabled[disabled] { (sign) } }
}

fn heading(title: &str, sign: &str, slogan: &str) -> Html {
    html! { h2 { (title) " " span aria-hidden="true" { (sign) } small { (slogan) } } }
}

fn assistant() -> Html {
    html! { p.note { b { "Assistente inutile" } " " (memes::pick(memes::ASSISTANT)) "." } }
}

/// `typed`: what the person sent, when it could not become the draft.
pub fn page(e: &Engine, typed: Option<Draft>, error: Option<&str>, calm: bool) -> Html {
    let v = e.view();
    let d = typed.as_ref().unwrap_or(&v.draft);
    let (applied, waiting, dirty) = (v.pending.map_or(0, |p| p.0), v.pending.is_some(), *d != v.running);
    shell("slopwall ✨", None, html! { body { form method="post" action="/" autocomplete="off" {
        // Enter in a text field presses the first submit button, and nobody applies a firewall by accident.
        // On a checkbox Chrome skips the disabled one, so the next only saves the draft.
        button hidden disabled {}
        button hidden name="do" value="save" {}
        input type="hidden" name="seen" value=(v.proposals);
        input type="hidden" name="applied" value=(applied);
        (header(calm))
        iframe.live src="/live/ports/0/0" title="Porte e traffico, dal vivo" tabindex="-1" {}
        div.bar.hold[waiting].dirty[dirty && !waiting].error[error.is_some()] {
            div.wait {
                @if let Some(why) = error { p role="alert" { b { "Non fatto. " } (why) " " a href="/" { "Mostra la bozza salvata" } } }
                iframe.count src={ "/live/bar/" (v.proposals) "/" (applied) } title="Stato delle modifiche, dal vivo" {}
                @if waiting { p { "Prova ad aprire una nuova sessione SSH. Se non confermi, tornano le regole di prima." } }
            }
            // Conferma is not where Applica was: a double click must not skip the trial.
            @if waiting {
                button.main name="do" value="confirm" { "Conferma" }
                button name="do" value="rollback" { "Annulla" }
            } @else {
                button name="do" value="discard" { "Scarta" }
                button.main name="do" value="apply" { "Applica" }
            }
        }
        @if let Some(why) = &v.broken {
            section role="alert" {
                (heading("Girano le regole di fabbrica", "🏭", "La configurazione salvata non è utilizzabile"))
                p { (why) }
                p { "La prossima conferma la sovrascrive: se vuoi recuperarla, copia prima " code { (state_dir().join("config.json").display()) } "." }
            }
        }
        @if waiting || dirty {
            section id="changes" {
                @if waiting {
                    (heading("Cosa stai per confermare", "⏳", "Già in vigore, ma con la ricevuta in mano"))
                    (changes(&v.active, &v.running))
                    @if dirty { p.warn { b { "La bozza qui sotto è diversa." } " Conferma non la riguarda: dopo, dovrai applicarla." } }
                } @else {
                    (heading("Cosa cambia se applichi", "🔍", "Rispetto a prima. Prima era diverso"))
                    (changes(&v.running, d))
                    p { "È la bozza all'ultimo pulsante premuto: quello che hai scritto dopo si aggiunge quando premi Applica, e lo rivedi qui prima di confermare." }
                }
            }
        }
        section id="lan" {
            (heading("Dalla LAN a Internet", "🧱", "Ogni pacchetto è un viaggio. Alcuni finiscono subito."))
            p { "Si legge dall'alto: vale la prima regola che corrisponde. Un nuovo blocco non chiude le connessioni già aperte." }
            @for (n, r) in d.rules.iter().enumerate() { (rule(n, r, d.rules.len(), !v.running.rules.contains(r))) }
            @if d.rules.is_empty() { p.empty { b { "Nessuna regola. " } (memes::pick(memes::EMPTY)) "." } }
            input type="hidden" name="row" value="";
            div.row.last role="group" aria-label="Regola finale" {
                p { strong { "Tutto il resto" } ", se nessuna regola corrisponde" }
                (pick("Azione", "lan_default", &d.lan_default, ACTIONS))
            }
            button name="do" value="add_rule" { "Aggiungi regola" }
            (assistant())
        }
        section id="wan" {
            (heading("Da Internet a un tuo server", "🌐", "Apri una porta. Apri possibilità. Apri un ticket."))
            p { "Tutto quello che arriva da Internet è bloccato, tranne le porte che apri qui. Se ne chiudi una, le connessioni già aperte restano aperte." }
            @for (n, f) in d.forwards.iter().enumerate() { (forward(n, f, !v.running.forwards.contains(f))) }
            @if d.forwards.is_empty() { p.empty { b { "Nessuna porta aperta. " } (memes::pick(memes::EMPTY)) "." } }
            input type="hidden" name="row" value="";
            button name="do" value="add_forward" { "Apri una porta" }
            h3 { "Pacchetti contati dalle regole in vigore" }
            iframe.hits src="/live/hits/0/0" title="Pacchetti contati dalle regole in vigore" {}
        }
        (devices(e))
        (love())
        footer {
            p { "Sei il visitatore numero " span.odometer { "0000001" } }
            p { "Questo sito non usa cookie, ma ne accetterebbe uno " span aria-hidden="true" { "🍪" } }
            p { "Fatto con gradienti e nessuna supervisione. I pacchetti, invece, li blocca davvero." }
            p { "Se un riquadro smette di aggiornarsi è caduto il tunnel SSH: riaprilo e ricarica la pagina." }
        }
    } } })
}

fn header(calm: bool) -> Html {
    html! { header {
        div.marquee { div { @for copy in 0..2 { p aria-hidden=[(copy == 1).then_some("true")] { @for m in memes::MARQUEE { span { "✨ " (m) } } } } } }
        div.hero {
            div {
                p.pill { "✨ Novità: abbiamo aggiunto questa pillola" }
                h1 { "slopwall" }
                p.claim { "Il firewall AI-native, Web3-ready e quantum-curious che trasforma i tuoi pacchetti in sinergie. E qualche volta li blocca." }
                a.go href="#lan" { "Inizia gratis, è già acceso " span aria-hidden="true" { "🚀" } }
                label.calm { input type="checkbox" id="calm" name="calm" checked[calm]; "Ferma le animazioni" }
            }
            div.scene aria-hidden="true" { div.cube { @for face in ["🔥", "🚀", "✨", "🤖", "💜", "🧱"] { i { (face) } } } }
            ul.badges aria-label="Certificazioni inutili" { @for b in memes::BADGES { li { (b) } } }
        }
    } }
}

fn rule(n: usize, r: &DraftRule, count: usize, changed: bool) -> Html {
    html! { div.row.rule.changed[changed] id={ "r" (n) } role="group" aria-label={ "Regola " (n + 1) } {
        (row("rules", r.on, &r.name, changed))
        (pick("Azione", "action", &r.action, ACTIONS))
        (text("Da", "src", &r.src, "Tutta la LAN"))
        (text("A", "dst", &r.dst, "Ovunque"))
        (pick("Protocollo", "proto", &r.proto, PROTOS))
        (text("Porta", "port", &r.port, "Tutte"))
        div.tools {
            (icon("up", n, "Sposta su la regola", "↑", n == 0))
            (icon("down", n, "Sposta giù la regola", "↓", n + 1 == count))
            (icon("del_rule", n, "Elimina la regola", "×", false))
        }
    } }
}

fn forward(n: usize, f: &DraftForward, changed: bool) -> Html {
    html! { div.row.fwd.changed[changed] id={ "f" (n) } role="group" aria-label={ "Porta aperta " (n + 1) } {
        (row("forwards", f.on, &f.name, changed))
        (pick("Protocollo", "proto", &f.proto, &PROTOS[1..3]))
        (text("Porta WAN", "port", &f.port, "443"))
        (text("Server interno", "to", &f.to, "192.168.10.20"))
        (text("Sua porta", "to_port", &f.to_port, "443"))
        div.tools { (icon("del_forward", n, "Elimina la porta aperta", "×", false)) }
    } }
}

fn devices(e: &Engine) -> Html {
    let leases = e.leases();
    let cell = |l: &Value, key: &str| l[key].as_str().unwrap_or_default().to_string();
    html! { section id="devices" {
        (heading("Dispositivi in LAN", "🖨️", "La tua community, che tu lo voglia o no"))
        @if leases.is_empty() { p.empty { b { "Nessun dispositivo ha chiesto un indirizzo. " } (memes::pick(memes::EMPTY)) "." } }
        @else {
            table {
                thead { tr { th scope="col" { "Nome" } th scope="col" { "Indirizzo" } th scope="col" { "MAC" } } }
                tbody { @for l in &leases { tr { td { bdi { (or(&cell(l, "name"), "Senza nome")) } } td { (cell(l, "ip")) } td { (cell(l, "mac")) } } } }
            }
            (assistant())
        }
    } }
}

fn love() -> Html {
    let first = memes::pick(memes::TESTIMONIALS);
    html! { section id="love" {
        (heading("Lo amano tutti quelli che abbiamo inventato", "💜", "Opinioni autentiche, scritte da noi"))
        div.proof {
            @for (quote, who) in memes::TESTIMONIALS.iter().cycle().skip_while(|t| **t != first).take(3).filter_map(|t| t[1..].split_once("\" ")) {
                @let (name, role) = who.split_once(", ").unwrap_or((who, ""));
                figure.quote {
                    div.stars role="img" aria-label="6 stelle su 5" { "★★★★★★" }
                    blockquote { (quote) }
                    figcaption { strong { (name) } br; (role) }
                }
            }
            figure.quad {
                div.plot { span { "slopwall 🚀" } span { "un sasso" } span { "gli altri" } span { "una porta" br; "chiusa a chiave" } }
                figcaption { strong { "Il Quadrante Viola." } " Asse X: quanto è viola. Asse Y: anche. Fonte: noi." }
            }
        }
    } }
}

/// The small pages inside the iframes.
pub fn live(e: &Engine, name: &str, seen: u64, applied: u64) -> Option<Html> {
    let (title, every, body) = match name {
        "bar" => ("Stato", 1, bar(&e.view(), seen, applied)),
        "ports" => ("Porte e traffico", 2, e.status().map_or_else(trouble, |s| ports(&s))),
        "hits" => ("Contatori", 5, e.status().map_or_else(trouble, |s| hits(&e.view().running, &s["hits"]))),
        _ => return None,
    };
    Some(shell(title, Some(every), html! { body.frame tabindex="0" { (body) } }))
}

fn trouble(why: String) -> Html {
    html! { p.total role="alert" { b { "Il firewall non risponde come dovrebbe. " } (why) } }
}

fn bar(v: &View, seen: u64, applied: u64) -> Html {
    let link = |text| html! { a href="/" target="_top" { (text) } };
    html! { p.secs { @match v.pending {
        Some((id, secs)) if id == applied => { "Regole attive, conferma entro " b { (secs) } " secondi" }
        Some((_, secs)) => { "Ci sono altre regole in prova, ancora per " b { (secs) } " secondi. " (link("Vai a vederle")) }
        None if applied > 0 => { "Tempo scaduto: sono tornate le regole di prima. " (link("Ricarica")) }
        None if v.proposals != seen => { "C'è una nuova proposta nella bozza. " (link("Mostrala")) }
        None if v.draft != v.running => "Hai modifiche non applicate.",
        None => "Tutto applicato. Quello che scrivi vale solo quando premi Applica.",
    } } }
}

fn num(n: &Value) -> String {
    let digits = n.as_u64().unwrap_or(0).to_string();
    digits.as_bytes().rchunks(3).rev().map(String::from_utf8_lossy).collect::<Vec<_>>().join(".")
}

fn rate(bytes: f64) -> String {
    let (n, unit) = match bytes * 8.0 {
        b if b >= 1e9 => (b / 1e9, "Gbit/s"),
        b if b >= 1e6 => (b / 1e6, "Mbit/s"),
        b => (b / 1e3, "kbit/s"),
    };
    format!("{n:.1} {unit}").replace('.', ",")
}

fn ports(s: &Value) -> Html {
    let ports = [("LAN", "lan"), ("Management", "mgmt"), ("Internet", "wan")]
        .map(|(title, role)| (title, s["ifaces"].as_array().into_iter().flatten().find(|i| i["role"] == role)));
    let count = || ports.map(|(_, i)| ["rx", "tx"].map(|way| {
        let name = i.and_then(|i| i["name"].as_str()).unwrap_or_default();
        fs::read_to_string(format!("/sys/class/net/{name}/statistics/{way}_bytes")).ok().and_then(|n| n.trim().parse::<f64>().ok()).unwrap_or(0.0)
    }));
    let before = count();
    thread::sleep(Duration::from_secs(1));
    let after = count();
    html! {
        div.ports { @for (n, (title, i)) in ports.iter().enumerate() {
            div.port.up[i.is_some_and(|i| i["up"] == true)] {
                h3 { (title) }
                @if let Some(i) = i {
                    @let addr: Vec<_> = i["addr"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                    p { (i["name"].as_str().unwrap_or_default()) ", " (or(&addr.join(", "), "nessun indirizzo")) }
                    p { @if i["up"] == true { "Riceve " (rate(after[n][0] - before[n][0])) ", invia " (rate(after[n][1] - before[n][1])) } @else { "Cavo scollegato" } }
                } @else { p { "Interfaccia non trovata" } }
            }
        } }
        p.total { (num(&s["conns"])) " connessioni aperte, " (num(&s["hits"]["wan_drop"])) " pacchetti da Internet bloccati" }
    }
}

fn hits(running: &Draft, hits: &Value) -> Html {
    let rules = running.rules.iter().enumerate().map(|(n, r)| (format!("r{n}"), format!("Regola {}", n + 1), &r.name));
    let forwards = running.forwards.iter().enumerate().map(|(n, f)| (format!("f{n}"), format!("Porta {} {}", f.proto.to_uppercase(), f.port), &f.name));
    html! { ul.counts {
        @for (key, what, name) in rules.chain(forwards).filter(|(key, ..)| hits.get(key).is_some()) { li { (what) " " bdi { (name) } " " b { (num(&hits[&key])) } } }
        li { "Tutto il resto dalla LAN " b { (num(&hits["default"])) } }
    } }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(form: &str) -> Vec<(String, String)> {
        form.split('&').map(|p| p.split_once('=').unwrap()).map(|(k, v)| (k.into(), v.into())).collect()
    }

    #[test]
    fn an_unticked_box_does_not_shift_the_rows() {
        let form = parse(pairs("do=apply&row=rules&name=a&src=10.0.0.1&row=rules&on=on&name=b&row=&lan_default=drop&row=forwards&on=on&port=80&row=&chaos=2"));
        let d: Draft = serde_json::from_value(form.clone()).unwrap();
        assert_eq!((d.rules[0].on, d.rules[0].src.as_str(), d.rules[1].on, d.rules[1].src.as_str()), (false, "10.0.0.1", true, ""));
        assert_eq!((d.lan_default.as_str(), d.chaos.as_str(), d.forwards[0].port.as_str()), ("drop", "2", "80"));
        assert_eq!(form["do"], "apply");
    }

    #[test]
    fn changes_name_every_difference() {
        let rule = |name: &str, action: &str| DraftRule { on: true, name: name.into(), action: action.into(), proto: "any".into(), ..Default::default() };
        let open = DraftForward { on: true, name: "stampante, <b>innocua</b>".into(), proto: "tcp".into(), port: "40022".into(), to: "10.92.0.2".into(), to_port: "22".into() };
        let old: Draft = serde_json::from_value(json!({"lan_default": "drop", "rules": [rule("a", "drop"), rule("b", "accept")], "forwards": []})).unwrap();
        let mut new = old.clone();
        new.rules.swap(0, 1);
        new.forwards.push(open);
        new.lan_default = "accept".into();
        let page = changes(&old, &new).into_string();
        let place = |text: &str| page.find(text).unwrap_or_else(|| panic!("{text} not in {page}"));
        assert!(place("TCP 40022 → 10.92.0.2 porta 22") < place("Tutto il resto dalla LAN: passa"));
        place("Toglie.</b> Tutto il resto dalla LAN: bloccato");
        place("Riordina");
        place("&lt;b&gt;innocua");
        assert_eq!(changes(&old, &old).into_string().matches("<li").count(), 0);
    }
}
