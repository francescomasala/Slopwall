use crate::{audit, chain::{self, Block}, config::{Config, read}, engine::{initial, state_dir}, gui::{Ctx, Pairs, Reply, ago, changes, get, num, table}, sys};
use maud::{Html, html};
use serde_json::{Value, json};

/// Audit line of a download: the compliance page looks for it.
pub const COPIED: &str = "Scaricata una copia della configurazione";

/// 2026-12-29, for file names.
pub fn day() -> String {
    let d = sys::date(sys::now());
    format!("{}-{}-{}", &d[6..10], &d[3..5], &d[..2])
}

fn short(hash: &str) -> Html {
    html! { code title=(hash) { (hash.chars().take(12).collect::<String>()) "…" } }
}

/// Puts a whole config in the draft. What it changes is in the banner of the next page.
fn draft(cx: &Ctx, cfg: Value) -> Result<Reply, String> {
    cx.e.change(|d| { *d = cfg; Ok(()) })?;
    Ok(Reply::Go(format!("{}#banner", cx.path)))
}

// ---------------------------------------------------------------- SlopChain

pub fn history(cx: &Ctx) -> Html {
    let chain = chain::read(&state_dir());
    let lines = audit::verify().0;
    let confirms = audit::confirms(&lines);
    let by = |b: &Block| confirms.iter().rev().find(|c| c.1 == b.config && c.0.time <= b.time).map_or(("sconosciuto", ""), |c| (&c.0.who, c.2));
    let rows: Vec<_> = chain.blocks.iter().rev().take(200).map(|b| { let (who, why) = by(b); vec![
        html! { (b.index) }, html! { (sys::date(b.time)) }, html! { bdi { (who) } }, html! { @if why.is_empty() { span.none { "nessun motivo" } } @else { bdi { (why) } } },
        short(&b.hash), short(&b.prev), html! { (num(b.nonce)) }, html! { (b.meme) },
        html! { a.button href={ "?blocco=" (b.index) } { "Confronta" } " " button name="do" value={ "restore:" (b.config) } { "Riporta in bozza" } },
    ] }).collect();
    let chosen = get(&cx.query, "blocco").parse().ok().and_then(|n: u64| chain.blocks.iter().find(|b| b.index == n));
    html! {
        section.box {
            h2 { "SlopChain: siamo ufficialmente Web3" }
            p { "Ogni configurazione confermata diventa un blocco con l'hash del blocco prima. Un nodo solo, nessuna rete, nessuna moneta, nessun wallet. Il consenso è unanime: vota lui." }
            @match chain.broken {
                Some(n) => p.warn role="alert" { b { "Catena rotta alla riga " (n + 1) " di chain.jsonl. " } "Il file è stato modificato fuori da slopwall, o è mancata la corrente mentre scriveva. Da quella riga in poi questo storico non prova più niente." },
                None if chain.blocks.is_empty() => p { b { "Nessun blocco. " } "Il primo nasce alla prima conferma." },
                None => p { b.pass { "✔ Catena integra. " } "Blocchi verificati, dal primo all'ultimo: " (num(chain.blocks.len() as u64)) "." },
            }
            p.hint { "La catena mostra le modifiche ai blocchi vecchi, non le impedisce: chi è root può riscriverla tutta, e i blocchi tolti dalla fine qui non si notano." }
        }
        @if let Some(b) = chosen { (block(cx, b, by(b))) }
        section.box { form method="post" action=(cx.path) { (table(&["Blocco", "Data", "Autore", "Motivo", "Hash", "Precedente", "Nonce", "Meme", "Comandi"], &rows)) }
            @if chain.blocks.len() > rows.len() { p.count { "Gli ultimi " (rows.len()) " di " (chain.blocks.len()) } } }
    }
}

fn block(cx: &Ctx, b: &Block, (who, why): (&str, &str)) -> Html {
    let running = cx.e.view().running;
    html! { section.box {
        h2 { "Blocco " (b.index) }
        (table(&["Voce", "Valore"], &[
            ("Data", sys::date(b.time)), ("Autore", who.into()), ("Motivo", if why.is_empty() { "nessuno".into() } else { why.into() }), ("Hash", b.hash.clone()), ("Precedente", b.prev.clone()),
            ("SHA-256 della configurazione", b.config.clone()), ("Nonce", b.nonce.to_string()), ("Meme", b.meme.clone()),
        ].map(|(k, v)| vec![html! { (k) }, html! { bdi { (v) } }])))
        h2 { "Se la riporti in bozza e la applichi" }
        @match past(&b.config) {
            Err(why) => p.warn role="alert" { b { "Non si può. " } (why) },
            Ok(cfg) if cfg == running => p { "Non cambia niente: è la configurazione che gira adesso." },
            Ok(cfg) => { (changes(&running, &cfg)) form method="post" action=(cx.path) { button.main name="do" value={ "restore:" (b.config) } { "Riporta in bozza" } } },
        }
    } }
}

fn past(sha: &str) -> Result<Config, String> {
    Config::new(&read(audit::old(sha)?.as_bytes())?)
}

pub fn history_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let sha = get(form, "do").strip_prefix("restore:").ok_or("Questo pulsante non esiste")?;
    let cfg = past(sha)?;
    let done = draft(cx, cfg.json)?;
    audit::log(&cx.who, &format!("Riportata in bozza la configurazione {sha}"));
    Ok(done)
}

// ---------------------------------------------------------------- backup, defaults

/// The saved config: the same bytes that are on disk, so its SHA-256 is the one in the last block.
fn saved(cx: &Ctx) -> String {
    cx.e.view().active.text()
}

pub fn backup(cx: &Ctx) -> Html {
    let last = audit::read("").0.into_iter().find(|l| l.what == COPIED);
    html! {
        section.box {
            h2 { "Scarica" }
            p { "Un file JSON con la configurazione salvata: regole, nomi e indirizzi della tua rete. Tienilo su un'altra macchina: se resta solo qui, sparisce insieme al firewall." }
            p { "Non contiene le chiavi private di WireGuard, la chiave dell'agente AI e la password della copia esterna. Su una macchina nuova vanno rifatte." }
            p { "Per mandarla fuori da sola, cifrata, c'è la " a href="/system/config/offsite" { "Copia esterna" } "." }
            p { @match &last { Some(l) => { "Ultima copia: " (ago(sys::now().saturating_sub(l.time))) " fa, scaricata da " bdi { b { (l.who) } } "." }, None => b { "Nessuna copia è mai stata scaricata." } } }
            p.hint { "SHA-256 del file: " code { (audit::sha256(saved(cx).as_bytes())) } }
            form method="post" { button.main name="do" value="download" { "Scarica la copia" } }
        }
        section.box {
            h2 { "Ripristina" }
            p { "Incolla qui una copia. Va nella bozza al posto di quello che c'è adesso, e in cima alla pagina vedi l'elenco di cosa cambia. Finché non applichi e confermi, il firewall non se ne accorge." }
            p { "Le sezioni che mancano nella copia tornano ai valori di fabbrica." }
            form method="post" {
                p { textarea name="json" rows="12" cols="80" required spellcheck="false" autocomplete="off" aria-label="Copia da ripristinare" placeholder="{ \"rules\": [ ... ] }" {} }
                button name="do" value="restore" { "Riporta in bozza" }
            }
        }
    }
}

pub fn backup_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    match get(form, "do") {
        "download" => {
            audit::log(&cx.who, COPIED);
            Ok(Reply::File(format!("slopwall-{}.json", day()), saved(cx).into_bytes()))
        }
        "restore" => {
            let done = draft(cx, read(get(form, "json").as_bytes())?)?;
            audit::log(&cx.who, "Riportata in bozza una copia incollata a mano");
            Ok(done)
        }
        _ => Err("Questo pulsante non esiste".into()),
    }
}

pub fn defaults(cx: &Ctx) -> Html {
    let (v, new) = (cx.e.view(), initial(&cx.e.settings).unwrap_or_default());
    html! { section.box {
        p { "Riporta la bozza a com'era il firewall appena tirato fuori dalla scatola: " b { "sparisce tutto quello che hai configurato" } ", regole, reti, VPN, DNS. Storico, registro di audit e chiavi restano." }
        @if v.running == new { p { "Girano già i valori di fabbrica." } } @else { p { "Rispetto a quello che gira adesso:" } (changes(&v.running, &new)) }
        p { "Non succede niente finché non applichi e confermi. Prima, magari, " a href="/system/config/backup" { "scarica una copia" } "." }
        form method="post" { button.main name="do" value="defaults" disabled[v.draft == new] { "Riporta la bozza ai valori di fabbrica" } }
    } }
}

pub fn defaults_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    if get(form, "do") != "defaults" {
        return Err("Questo pulsante non esiste".into());
    }
    draft(cx, initial(&cx.e.settings).unwrap_or_default().json)
}

// ---------------------------------------------------------------- wizard

/// Checked on 29 December 2026: all four answer, one domain per line or hosts format.
const LISTS: &[(&str, &str, &str)] = &[
    ("HaGeZi Light", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt", "pubblicità e tracciatori, senza rompere i siti"),
    ("OISD small", "https://small.oisd.nl/domainswild2", "soprattutto pubblicità"),
    ("StevenBlack", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", "pubblicità e malware, un classico"),
    ("Phishing Filter", "https://malware-filter.gitlab.io/malware-filter/phishing-filter-domains.txt", "siti che si fingono altri siti"),
];

pub fn wizard(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let d = &v.draft.json;
    let now = |key: &str| d[key].as_str().unwrap_or_default().to_string();
    let lan = |r: &&Value| r["iface"] == "lan" && r["on"] == true;
    let range = d["dhcp"].as_array().into_iter().flatten().find(lan).cloned().unwrap_or(Value::Null);
    let addr = cx.e.ifaces(&v.running).unwrap_or_default().iter().find(|i| i["role"] == "lan").and_then(|i| i["addr"][0].as_str().map(String::from));
    let hint = |last: &str| addr.as_deref().and_then(|a| a.rsplit_once('.')).map(|(net, _)| format!("{net}.{last}"));
    let pick = |key: &str, of: &[(&str, &str)]| html! { select id={ "w-" (key) } name=(key) { @for (value, text) in of { option value=(value) selected[now(key) == *value] { (text) } } } };
    html! { section.box {
        p { "Sei domande e la bozza è pronta. Questa pagina " b { "non applica niente" } ": alla fine vedi cosa cambia e decidi tu." }
        form.edit method="post" {
            div.field { label for="w-lan_default" { "Dalla LAN verso Internet" } div { (pick("lan_default", &[("accept", "Passa tutto quello che nessuna regola vieta"), ("drop", "Passa solo quello che una regola permette")])) p.hint { "Con la seconda, senza regole, dalla LAN non si naviga" } } }
            div.field { label for="w-chaos" { "Caos (%)" } div { input id="w-chaos" type="number" name="chaos" min="0" max="5" required value=(now("chaos")); p.hint { "0 = le regole valgono sempre. Sopra 0 una parte delle connessioni riceve il verdetto opposto, e un blocco non è più una garanzia" } } }
            div.field { label for="w-ids" { "Rilevamento intrusioni" } div { (pick("ids", &[("off", "Spento"), ("ids", "IDS: registra e basta"), ("ips", "IPS: registra e banna")])) p.hint { "Conta chi bussa dove non deve, sulla WAN. Non guarda dentro i pacchetti" } } }
            div.field { label for="w-upstream" { "Server DNS" } div { textarea id="w-upstream" name="upstream" rows="2" required spellcheck="false" { (d["dns"]["upstream"].as_str().unwrap_or_default()) } p.hint { "A chi girare le domande, un IP per riga" } } }
            div.field { span.label id="w-dhcp" { "Indirizzi automatici in LAN" } div role="group" aria-labelledby="w-dhcp" {
                @for (key, text, last) in [("from", "Dal", "100"), ("to", "Al", "200")] { p { label { (text) br; input name=(key) value=(range[key].as_str().unwrap_or_default()) placeholder=[hint(last)]; } } }
                p.hint { "Vuoti = niente DHCP in LAN." @if let Some(a) = &addr { " Il firewall in LAN è " (a) "." } }
            } }
            div.field { span.label id="w-lists" { "Blocklist DNS" } div role="group" aria-labelledby="w-lists" {
                @for (name, url, what) in LISTS { p { label { input type="checkbox" name="list" value=(url) checked[d["blocklists"].as_array().into_iter().flatten().any(|r| r["url"] == *url && r["on"] == true)]; " " b { (name) } ", " (what) } } }
                p.hint { "Le mantengono altri, e le scarica il firewall. Se un sito smette di funzionare, il sospetto numero uno è qui" }
            } }
            p.buttons { button.main name="do" value="wizard" { "Prepara la bozza" } }
        }
    } }
}

pub fn wizard_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    if get(form, "do") != "wizard" {
        return Err("Questo pulsante non esiste".into());
    }
    cx.e.change(|d| {
        for key in ["lan_default", "chaos", "ids"] { d[key] = json!(get(form, key)) }
        d["dns"]["upstream"] = json!(get(form, "upstream"));
        let (from, to) = (get(form, "from").trim(), get(form, "to").trim());
        let ranges = d["dhcp"].as_array_mut().unwrap();
        let old = ranges.iter().position(|r| r["iface"] == "lan" && r["on"] == true);
        match old {
            Some(n) if from.is_empty() && to.is_empty() => ranges[n]["on"] = json!(false),
            Some(n) => (ranges[n]["from"], ranges[n]["to"]) = (json!(from), json!(to)),
            None if from.is_empty() && to.is_empty() => {}
            None => ranges.push(json!({"iface": "lan", "from": from, "to": to})),
        }
        let lists = d["blocklists"].as_array_mut().unwrap();
        for (name, url, _) in LISTS {
            let want = form.iter().any(|p| p.0 == "list" && p.1 == *url);
            match lists.iter().position(|r| r["url"] == *url) {
                Some(n) => lists[n]["on"] = json!(want),
                None if want => lists.push(json!({"name": name, "url": url})),
                None => {}
            }
        }
        Ok(())
    })?;
    Ok(Reply::Go(format!("{}#banner", cx.path)))
}

// ---------------------------------------------------------------- audit log

pub fn audit(cx: &Ctx) -> Html {
    let q = get(&cx.query, "q");
    let (lines, all, good) = audit::read(q);
    let last = if q.is_empty() { lines.first() } else { None };
    html! {
        section.box {
            @match &good {
                Err(at) => p.warn role="alert" { b { "Registro alterato: " (at) ". " } "Quella riga non è quella che slopwall ha scritto, oppure prima ne manca una. Da lì in poi il registro non prova più niente." },
                Ok(()) => p { b.pass { "✔ Registro integro. " } "Righe verificate: " (num(all as u64)) "." },
            }
            @if let Some(l) = last { p.hint { "Ultimo hash: " code { (l.hash) } ". Annotalo fuori da qui, o accendi il " a href="/system/settings/syslog" { "log remoto" } ": righe tolte dalla fine, da qui, non si notano." } }
        }
        section.box {
            div.toolbar { form action=(cx.path) { input type="search" name="q" value=(q) placeholder="Chi, cosa o quando" aria-label="Filtra il registro"; " " button { "Filtra" } } }
            (table(&["Data", "Chi", "Cosa", "Hash"], &lines.iter().take(500).map(|l| vec![html! { (sys::date(l.time)) }, html! { bdi { (l.who) } }, html! { bdi { (l.what) } }, short(&l.hash)]).collect::<Vec<_>>()))
            p.count { "Righe " (num(lines.len().min(500) as u64)) " di " (num(all as u64)) @if lines.len() > 500 { ": usa il filtro per vedere le altre" } }
        }
    }
}
