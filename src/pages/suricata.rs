//! Suricata: does it run, what does it read, what did it find. Its log holds text written by whoever sent the packets: cut and escaped here.
use crate::{audit, engine::state_dir, gui::{Ctx, Pairs, Reply, ago, get, num, table}, jobs, pages::{fwlog::enc, system}, rulesets, suricata, sys};
use maud::{Html, html};
use serde_json::{Value, json};
use std::{collections::HashMap, fs, io::{Read, Seek, SeekFrom}, ops::Range, time::Duration};

const UNIT: &str = "slopwall-suricata";
/// The filters look at this many alerts, a page shows this many.
const READ: usize = 2000;
const SHOWN: usize = 200;

/// Is the service up? Not the same as being on in the config.
pub fn runs() -> bool {
    sys::run(&["systemctl", "is-active", "slopwall-suricata.service"]).is_ok()
}

/// The last counters Suricata wrote. They start from 0 with it.
pub fn stats() -> Option<Value> {
    const TAIL: u64 = 4_000_000;
    let mut f = fs::File::open(state_dir().join("suricata/eve.json")).ok()?;
    let (size, mut tail) = (f.metadata().ok()?.len(), vec![]);
    f.seek(SeekFrom::Start(size.saturating_sub(TAIL))).ok()?;
    f.take(TAIL).read_to_end(&mut tail).ok()?;
    String::from_utf8_lossy(&tail).lines().rev().filter(|l| l.contains("\"stats\"")).find_map(|l| serde_json::from_str::<Value>(l).ok().filter(|e| e["event_type"] == "stats"))
}

/// Rules that Suricata loaded, and those it refused.
pub fn loaded(stats: &Value) -> Option<(u64, u64)> {
    let e = &stats["stats"]["detect"]["engines"][0];
    Some((e["rules_loaded"].as_u64()?, e["rules_failed"].as_u64()?))
}

/// 2026-12-29T14:10:04.123456+0100 is already local time.
fn when(e: &Value) -> String {
    let part = |r: Range<usize>| e["timestamp"].as_str().and_then(|t| t.get(r)).unwrap_or("?");
    format!("{}/{}/{} {}", part(8..10), part(5..7), part(0..4), part(11..19))
}

fn cut(v: &Value, max: usize) -> String {
    let s = v.as_str().unwrap_or_default();
    let short: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
    if s.chars().nth(max).is_some() { short + "…" } else { short }
}

/// Starts the download of the rules and gives it a moment, so that the page that opens next already shows how it went.
fn update(cx: &Ctx) -> Result<Reply, String> {
    if jobs::busy() {
        return Err("C'è già un download in corso: riprova tra poco".into());
    }
    let _ = jobs::start(&cx.e, &cx.who, "lists").recv_timeout(Duration::from_secs(5));
    Ok(Reply::Go(cx.path.clone()))
}

fn working(cx: &Ctx) -> Html {
    html! { @if jobs::busy() { p.warn { b { "Download in corso. " } a href=(cx.path) { "Ricarica" } " per vedere com'è andato." } } }
}

pub fn admin(cx: &Ctx) -> Html {
    let c = cx.e.view().running.suricata;
    let version = sys::run(&["timeout", "5", "suricata", "-V"]);
    let stats = stats();
    let count = |path: &str| stats.as_ref().and_then(|s| s["stats"].pointer(path)?.as_u64()).map_or("?".into(), num);
    html! {
        section.box {
            h2 { "Stato" }
            @if let Err(why) = &version { p.warn role="alert" {
                @if why.starts_with(sys::MISSING) { b { "Suricata non è installato. " } "Su NixOS lo porta il modulo di slopwall, su Omarchy si prende dall'AUR: " code { "yay -S suricata" } "." } @else { b { "Suricata non risponde. " } (why) }
            } }
            (system::units_table(&[UNIT]))
            @if !c.on { p { "Suricata è spento, come da configurazione: nessuno guarda dentro il traffico." } }
            dl.facts {
                dt { "Versione" } dd { (version.as_deref().map_or("sconosciuta", |v| v.trim().trim_start_matches("This is Suricata version ").trim_end_matches(" RELEASE"))) }
                @match &stats {
                    Some(s) => {
                        @let (good, failed) = loaded(s).unwrap_or_default();
                        dt { "Regole caricate" } dd { b { (num(good)) } @if failed > 0 { ", " span.block { "rifiutate da Suricata: " (num(failed)) } } }
                        dt { "Pacchetti visti" } dd { (count("/decoder/pkts")) }
                        dt { "Pacchetti scartati" } dd { (count("/ips/blocked")) }
                        dt { "Avvisi" } dd { (count("/detect/alert")) ", " a href="/services/suricata/alerts" { "guardali" } }
                        dt { "Contati fino a" } dd { (when(s)) }
                    }
                    None => { dt { "Contatori" } dd { "Suricata non ne ha ancora scritti" } }
                }
            }
            (working(cx))
            form method="post" action=(cx.path) { p.buttons {
                button name="do" value="update" { "Aggiorna le regole adesso" } " "
                button name="do" value="restart" disabled[!c.on] { "Riavvia Suricata" }
            } }
            p.hint { "I contatori ripartono da zero a ogni riavvio. Mentre Suricata riparte la rete continua a funzionare, ma per un minuto o due nessuno guarda dentro il traffico." }
        }
        section.box {
            h2 { "Prima di accenderlo" }
            p.warn { b { "Vuole circa 2 GB di RAM liberi, e con tutte le raccolte anche di più. " } "Su una CPU vecchia la connessione rallenta: provala con Suricata acceso e spento. Se la RAM non basta il kernel ferma Suricata: il firewall resta su, ma senza ispezione." }
            h3 { "Cosa può fare" }
            ul {
                li { "Confronta il traffico con le regole delle " a href="/services/suricata/rulesets" { "raccolte" } " e con le " a href="/services/suricata/sigs" { "tue" } ", e scrive un " a href="/services/suricata/alerts" { "avviso" } " per ogni corrispondenza." }
                li { "In modalità IPS scarta quello che corrisponde a una raccolta su «Blocca». In modalità IDS non ferma niente." }
            }
            h3 { "Cosa non può fare" }
            ul {
                li { "Aprire qualcosa. Vede solo il traffico che le regole del firewall fanno già passare, e può solo scartarlo." }
                li { "Leggere il traffico cifrato, cioè quasi tutto. Di HTTPS vede gli indirizzi, di solito il nome del sito e poco altro. Dentro WireGuard e le altre VPN non vede niente." }
                li { "Riconoscere quello che nessuna regola descrive. Zero avvisi non vuol dire zero problemi." }
                li { "Fermare la rete quando non gira: il traffico passa senza ispezione. Le regole del firewall valgono comunque." }
                li { "Guardare Management, che non passa mai da qui, o il traffico tra due dispositivi della stessa rete, che non passa dal firewall." }
            }
        }
    }
}

pub fn admin_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    match get(form, "do") {
        "update" => update(cx),
        "restart" if !cx.e.view().running.suricata.on => Err("Suricata è spento".into()),
        "restart" => {
            // It reads all the rules before it is ready.
            sys::run(&["systemctl", "restart", "--no-block", "slopwall-suricata.service"])?;
            audit::log(&cx.who, "Riavviato Suricata");
            Ok(Reply::Go(cx.path.clone()))
        }
        _ => Err("Questo pulsante non esiste".into()),
    }
}

/// They need a contract or an account. Names from the index of the Suricata project, plus the one written for Snort.
const PAID: &[&str] = &["ET Pro (Proofpoint)", "Secureworks CTU: enhanced, malware, security", "Stamus Networks: domini registrati di recente", "Snort Subscriber (Cisco Talos)"];

pub fn rulesets(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let state = |url: &str| html! { @match v.draft.rulesets.iter().find(|r| *r.url == *url) {
        Some(r) if r.on => span.pass { "✔ accesa" },
        Some(_) => span.none { "spenta" },
        None => span.block { "manca" },
    } };
    let news = |url: &str| {
        let i = rulesets::info(url);
        [html! { (num(i.rules as u64)) }, html! { @match i.age { Some(age) => { (ago(age)) " fa" }, None => "mai" } @if let Some(why) = &i.error { " " span.block { "✖ " } bdi { (why) } @if i.age.is_some() { ". Resta in uso la copia di prima" } } }]
    };
    let mut rows: Vec<_> = rulesets::CATALOG.iter().map(|s| {
        let [rules, last] = news(s.url);
        vec![html! { b { (s.name) } }, state(s.url), html! { (s.about) }, html! { (s.license) }, rules, last]
    }).collect();
    // The ones a person added.
    rows.extend(v.draft.json["rulesets"].as_array().into_iter().flatten().filter_map(|r| r["url"].as_str().filter(|u| rulesets::CATALOG.iter().all(|s| s.url != *u)).map(|u| {
        let [rules, last] = news(u);
        vec![html! { bdi { (r["name"].as_str().unwrap_or_default()) } }, state(u), html! { "Aggiunta a mano" }, html! { span.none { "–" } }, rules, last]
    })));
    let missing = missing(&v.draft.json).len();
    html! {
        section.box {
            h2 { "Raccolte gratuite" }
            (table(&["Raccolta", "Nella bozza", "A cosa serve", "Licenza", "Regole", "Scaricata"], &rows))
            (working(cx))
            form method="post" action=(cx.path) { p.buttons {
                button.main name="do" value="add" disabled[missing == 0] { "Aggiungi tutte quelle gratuite" } " "
                button name="do" value="update" { "Aggiorna adesso" }
            } }
            p.hint { @if missing == 0 { "Le raccolte gratuite che conosciamo sono già tutte nella bozza. " } @else { "Ne mancano " (missing) ": il pulsante le aggiunge alla bozza su «Avvisa». " } "Si scaricano da sole dopo l'applicazione." }
            p.hint { "Le regole le scrivono altri e ogni tanto sbagliano: tieni una raccolta su «Avvisa» per qualche giorno, spegni quello che dà falsi allarmi, poi passa a «Blocca»." }
        }
        section.box {
            h2 { "Raccolte in abbonamento" }
            p { "Per queste servono un contratto o un account presso chi le scrive, quindi qui non ci sono:" }
            ul { @for name in PAID { li { (name) } } }
            p.hint { "Se hai un abbonamento con un indirizzo di download tutto tuo, aggiungilo come raccolta. Attenzione: l'indirizzo contiene il codice e finisce nella configurazione, nei backup e nello storico." }
        }
    }
}

/// Free collections that the draft does not have.
fn missing(draft: &Value) -> Vec<Value> {
    rulesets::rows().into_iter().filter(|r| draft["rulesets"].as_array().is_none_or(|l| l.iter().all(|x| x["url"] != r["url"]))).collect()
}

pub fn rulesets_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    match get(form, "do") {
        "update" => update(cx),
        "add" => {
            cx.e.change(|draft| { let new = missing(draft); draft["rulesets"].as_array_mut().unwrap().extend(new); Ok(()) })?;
            Ok(Reply::Go(cx.path.clone()))
        }
        _ => Err("Questo pulsante non esiste".into()),
    }
}

/// Shown to be copied. Checked with `suricata -T` by tests/suripages.sh.
pub const EXAMPLES: [(&str, &str); 2] = [
    ("Avvisa quando un dispositivo della rete chiede un dominio, o un suo sottodominio:",
        r#"alert dns $HOME_NET any -> any any (msg:"Dominio sospetto"; dns.query; dotprefix; content:".cattivo.example"; nocase; endswith; classtype:bad-unknown; sid:4030001; rev:1;)"#),
    ("Scarta le connessioni cifrate verso un sito, riconosciuto dal nome (scarta solo in modalità IPS):",
        r#"drop tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Sito vietato"; tls.sni; dotprefix; content:".vietato.example"; nocase; endswith; classtype:policy-violation; sid:4030002; rev:1;)"#),
];

pub fn sigs(_cx: &Ctx) -> Html {
    html! {
        section.box {
            h2 { "Come si scrive una regola" }
            @for (what, rule) in EXAMPLES { p { (what) } pre.output tabindex="0" { (rule) } }
            ul {
                li { "Una regola sta su una riga: azione, protocollo, sorgente, direzione, destinazione, poi le opzioni tra parentesi." }
                li { b { "alert" } " avvisa, " b { "drop" } " scarta, " b { "reject" } " scarta e lo dice a chi chiama, " b { "pass" } " smette di guardare. Nessuna può far passare quello che il firewall blocca." }
                li { b { "sid" } " è il numero della regola e deve essere unico. Da 4030000 a 4039999 sono liberi per le tue. Quando cambi una regola, aumenta " b { "rev" } "." }
                li { code { "$HOME_NET" } " sono le reti interne, " code { "$EXTERNAL_NET" } " tutto il resto." }
            }
        }
        section.box {
            h2 { "Spegnere una regola delle raccolte" }
            p { "Una riga di qui prende il posto della regola con lo stesso sid nelle raccolte. Se la riga è spenta, quella regola non esiste più, anche dopo gli aggiornamenti. Il modo comodo è il pulsante «Spegni» negli " a href="/services/suricata/alerts" { "Avvisi" } ": per riaverla, elimina la riga." }
        }
    }
}

pub fn alerts(cx: &Ctx) -> Html {
    let q = |key| get(&cx.query, key);
    let query = ["priority", "addr", "text"].map(|k| format!("{k}={}", enc(q(k)))).join("&");
    html! { section.box {
        form.toolbar method="get" action=(cx.path) {
            label { "Priorità " select name="priority" { @for (value, text) in [("", "Tutte"), ("1", "Alta"), ("2", "Media"), ("3", "Bassa")] { option value=(value) selected[value == q("priority")] { (text) } } } }
            label { "Indirizzo " input name="addr" value=(q("addr")) size="15" autocomplete="off"; }
            label { "Testo " input name="text" value=(q("text")) size="16" autocomplete="off"; }
            span { button.main { "Filtra" } " " a.button href=(cx.path) { "Togli i filtri" } }
        }
        iframe.live.h-l src={ "/live/suricata?" (query) } title="Avvisi di Suricata, dal vivo" tabindex="-1" {}
        p.hint { "«Avvisato» vuol dire che il traffico è passato, «Scartato» che è stato fermato. Si cerca negli ultimi " (num(READ as u64)) " avvisi e se ne vedono al massimo " (SHOWN) "." }
        p.hint { "Un avviso non è una condanna: le regole sbagliano, e parte del testo la scrive chi manda i pacchetti. «Spegni» mette nella bozza una riga spenta in " a href="/services/suricata/sigs" { "Regole personali" } ": quella regola smette di avvisare e di bloccare quando applichi." }
    } }
}

fn sid(rule: &str) -> Option<u64> {
    rule.rsplit_once("sid:")?.1.split(';').next()?.trim().parse().ok()
}

/// Collection and text of these rules, out of the file that Suricata reads.
fn rules(sids: &[u64]) -> HashMap<u64, (String, String)> {
    let text = fs::read(state_dir().join("suricata/slopwall.rules")).unwrap_or_default();
    let (mut from, mut found) = (String::new(), HashMap::new());
    for line in String::from_utf8_lossy(&text).lines() {
        match line.strip_prefix("# ") {
            Some(name) => from = name.chars().take(60).collect(),
            None => if let Some(sid) = sid(line).filter(|s| sids.contains(s)) { found.insert(sid, (from.clone(), line.to_string())); },
        }
    }
    found
}

fn passes(cx: &Ctx, e: &Value) -> bool {
    let q = |key| get(&cx.query, key).trim().to_lowercase();
    let (priority, addr, text, a) = (q("priority"), q("addr"), q("text"), &e["alert"]);
    let has = |v: &Value, what: &str| v.as_str().unwrap_or_default().to_lowercase().contains(what);
    (priority.is_empty() || a["severity"].to_string() == priority) && (has(&e["src_ip"], &addr) || has(&e["dest_ip"], &addr))
        && (has(&a["signature"], &text) || has(&a["category"], &text) || has(&e["proto"], &text) || has(&e["app_proto"], &text) || a["signature_id"].to_string() == text)
}

pub fn alerts_live(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let list: Vec<_> = suricata::alerts(READ).into_iter().filter(|e| passes(cx, e)).take(SHOWN).collect();
    let known = rules(&list.iter().filter_map(|e| e["alert"]["signature_id"].as_u64()).collect::<Vec<_>>());
    let off: Vec<_> = v.draft.sigs.iter().filter(|s| !s.on).filter_map(|s| sid(&s.rule)).collect();
    let end = |ip: &Value, port: &Value| html! { bdi { (cut(ip, 45)) } @if let Some(p) = port.as_u64() { " : " (p) } };
    let rows: Vec<_> = list.iter().map(|e| {
        let (a, id) = (&e["alert"], e["alert"]["signature_id"].as_u64().unwrap_or(0));
        vec![
            html! { (when(e)) },
            html! { @match a["severity"].as_u64() { Some(1) => span.block { "▲ Alta" }, Some(2) => b { "Media" }, Some(3) => "Bassa", n => (n.map_or("?".into(), |n| n.to_string())) } },
            html! { bdi { (cut(&a["signature"], 160)) } },
            html! { bdi { (cut(&a["category"], 60)) } },
            end(&e["src_ip"], &e["src_port"]),
            end(&e["dest_ip"], &e["dest_port"]),
            html! { (cut(&e["proto"], 12)) @if let Some(app) = e["app_proto"].as_str().filter(|p| *p != "failed") { ", " (app.chars().take(12).collect::<String>()) } },
            if a["action"] == "blocked" { html! { span.block { "✖ Scartato" } } } else { html! { span.pass { "▶ Avvisato" } } },
            html! { (id) @if let Some((from, _)) = known.get(&id) { br; bdi { (from) } } },
            html! { @if off.contains(&id) { "Spenta nella bozza" } @else if known.contains_key(&id) { button name="do" value={ "off:" (id) } aria-label={ "Spegni la regola " (id) } { "Spegni" } } @else { span.none { "–" } } },
        ]
    }).collect();
    html! {
        @if !v.running.suricata.on { p.warn { b { "Suricata è spento: " } "non arrivano avvisi nuovi." } }
        // The answer is a whole page: it must not open in here.
        form method="post" action={ "/services/suricata/alerts?" (["priority", "addr", "text"].map(|k| format!("{k}={}", enc(get(&cx.query, k)))).join("&")) } target="_top" {
            (table(&["Quando", "Priorità", "Messaggio", "Categoria", "Da", "A", "Protocollo", "Esito", "Regola", "Comandi"], &rows))
        }
    }
}

pub fn alerts_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let id: u64 = get(form, "do").strip_prefix("off:").and_then(|n| n.parse().ok()).ok_or("Questo pulsante non esiste")?;
    let (_, rule) = rules(&[id]).remove(&id).ok_or(format!("La regola {id} non è più tra quelle in uso"))?;
    // The whole rule, not only its number: whoever turns the row on gets back what was there.
    let rule: String = rule.trim().chars().map(|c| if (' '..='~').contains(&c) { c } else { '?' }).collect();
    let name = rule.split_once("msg:\"").and_then(|r| r.1.split('"').next()).unwrap_or_default();
    cx.e.change(|draft| {
        let list = draft["sigs"].as_array_mut().unwrap();
        match list.iter_mut().find(|r| r["rule"].as_str().and_then(sid) == Some(id)) {
            Some(r) => r["on"] = json!(false),
            None => list.push(json!({"on": false, "name": name, "rule": rule})),
        }
        Ok(())
    })?;
    Ok(Reply::Go(cx.path.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_events_neither_crash_nor_grow() {
        assert_eq!(when(&json!({"timestamp": "2026-12-29T14:10:04.123456+0100"})), "29/12/2026 14:10:04");
        for t in [json!({}), json!({"timestamp": 7}), json!({"timestamp": "è̀è̀è̀è̀è̀è̀è̀"})] { when(&t); }
        assert_eq!([cut(&json!("a\u{7}b\nc"), 9), cut(&json!("èèèè"), 3), cut(&json!(5), 3)], ["abc", "èèè…", ""]);
    }

    #[test]
    fn number_of_a_rule() {
        assert_eq!(sid(EXAMPLES[0].1), Some(4030001));
        assert_eq!(sid(r#"alert tcp any any -> any any (msg:"x"; content:"sid:9;"; sid: 12 ; rev:1;)"#), Some(12));
        assert_eq!([sid("# niente"), sid("alert (sid:x;)")], [None, None]);
    }
}
