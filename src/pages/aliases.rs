//! Lists of URL aliases, what is in an alias, and the scheduled jobs.
use crate::{config::AliasKind, gui::{Ctx, Pairs, Reply, ago, get, num, output, table}, jobs, lists, nft, sys};
use maud::{Html, html};
use serde_json::Value;
use std::{net::Ipv4Addr, time::Duration};

/// Starts a job and gives it a moment, so that the page that opens next already shows how it went.
fn start(cx: &Ctx, what: &str) -> Result<Reply, String> {
    if jobs::busy() {
        return Err("C'è già un lavoro in corso: riprova tra poco".into());
    }
    let _ = jobs::start(&cx.e, &cx.who, what.into(), sys::now()).recv_timeout(Duration::from_secs(5));
    Ok(Reply::Go(cx.path.clone()))
}

fn working(cx: &Ctx) -> Html {
    html! { @if jobs::busy() { p.warn { b { "Lavoro in corso. " } a href=(cx.path) { "Ricarica" } " per vedere com'è andato." } } }
}

pub fn cron(cx: &Ctx) -> Html {
    let runs: Vec<_> = jobs::runs().iter().map(|r| {
        let how = match r["ok"].as_bool() {
            Some(true) => html! { span.pass { "Fatto" } },
            Some(false) => html! { span.block { "Non riuscito" } },
            None => html! { "Non finito" },
        };
        vec![html! { (sys::date(r["time"].as_u64().unwrap_or(0))) }, html! { (jobs::label(r["what"].as_str().unwrap_or_default())) }, html! { bdi { (r["who"].as_str().unwrap_or_default()) } }, how, html! { bdi { (r["result"].as_str().unwrap_or_default()) } }]
    }).collect();
    html! {
        section.box {
            h2 { "Esegui ora" }
            (working(cx))
            form method="post" action=(cx.path) {
                button name="do" value="run:lists" { (jobs::label("lists")) } " " button name="do" value="run:dns" { (jobs::label("dns")) }
                " " a.button href="/power/reboot" { (jobs::label("reboot")) }
            }
            p.hint { "Le pianificazioni partono dopo la conferma, all'ora locale del firewall: adesso sono le " (&sys::date(sys::now())[11..16]) "." }
        }
        section.box { h2 { "Ultime esecuzioni" } (table(&["Quando", "Cosa", "Chi", "Esito", "Dettagli"], &runs)) }
    }
}

pub fn cron_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    match get(form, "do") {
        "run:lists" => start(cx, "lists"),
        "run:dns" => start(cx, "dns"),
        _ => Err("Questo pulsante non esiste".into()),
    }
}

pub fn lists(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let rows: Vec<_> = v.running.aliases.iter().filter(|a| a.kind == AliasKind::Url).flat_map(|a| a.content.lines().map(move |url| {
        let i = lists::info(url);
        vec![html! { bdi { (a.name) } }, html! { bdi { (url) } }, html! { (num(i.count as u64)) },
            html! { @if let Some(age) = i.age { (ago(age)) " fa" } @else { b { "Mai: questa parte dell'alias è vuota" } } },
            html! { @if let Some(why) = &i.error { span.block { "Non riuscito. " } bdi { (why) } @if i.age.is_some() { ". Resta in uso la copia di prima" } } @else if i.tried > 0 { span.pass { "Riuscito" } } @else { "In attesa" } }]
    })).collect();
    html! { section.box {
        h2 { "Liste da URL" }
        (working(cx))
        (table(&["Alias", "Indirizzo", "Voci", "Scaricata", "Ultimo tentativo"], &rows))
        form method="post" action=(cx.path) { p.buttons { button name="do" value="update" disabled[rows.is_empty()] { "Aggiorna ora" } } }
        p.hint { "Un alias nuovo si scarica entro 15 secondi da quando lo applichi. Se il download fallisce si riprova dopo 5 minuti." }
    } }
}

pub fn lists_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    match get(form, "do") {
        "update" => start(cx, "lists"),
        _ => Err("Questo pulsante non esiste".into()),
    }
}

/// One element of a set as nft prints it in JSON.
fn element(v: &Value) -> String {
    let plain = |v: &Value| v.as_str().map_or(v.to_string(), String::from);
    match (&v["prefix"], &v["range"]) {
        (Value::Object(p), _) => format!("{}/{}", plain(&p["addr"]), p["len"]),
        (_, Value::Array(r)) => r.iter().map(plain).collect::<Vec<_>>().join(" - "),
        _ => plain(v),
    }
}

pub fn diag(cx: &Ctx) -> Html {
    const SHOWN: usize = 1000;
    let v = cx.e.view();
    let (name, ip) = (get(&cx.query, "alias"), get(&cx.query, "ip").trim());
    let kernel = sys::run(&["nft", "-t", "list", "table", "inet", "slopwall"]);
    html! {
        @if kernel.is_err() { section.box { (output(&kernel)) } }
        section.box {
            h2 { "Quali alias contengono un indirizzo?" }
            form action=(cx.path) { label { "Indirizzo IPv4 " input name="ip" value=(ip) autocomplete="off"; } " " button.main { "Cerca" } }
            @if !ip.is_empty() { @match ip.parse::<Ipv4Addr>() {
                Err(_) => p.warn role="alert" { b { "Non riuscito. " } "«" bdi { (ip) } "» non è un indirizzo IPv4" },
                Ok(ip) => {
                    @let hits: Vec<_> = v.running.aliases.iter().filter(|a| matches!(a.kind, AliasKind::Net | AliasKind::Url) && sys::run(&["nft", "get", "element", "inet", "slopwall", &format!("a_{}", a.name), &format!("{{ {ip} }}")]).is_ok()).collect();
                    @if kernel.is_ok() { p { b { (ip) } @if hits.is_empty() { " non è in nessun alias." } @else { " è in: " @for (n, a) in hits.iter().enumerate() { @if n > 0 { ", " } a href={ (cx.path) "?alias=" (a.name) } { (a.name) } } "." } } }
                }
            } }
        }
        section.box {
            h2 { "Cosa c'è in un alias" }
            form action=(cx.path) {
                label { "Alias " select name="alias" { @for a in &v.running.aliases { option value=(a.name) selected[&*a.name == name] { (a.name) } } } } " " button.main disabled[v.running.aliases.is_empty()] { "Mostra" }
            }
            @if let Some(a) = v.running.aliases.iter().find(|a| &*a.name == name) {
                @let all = nft::elements(&format!("a_{}", a.name));
                (table(&["Voce"], &all.iter().take(SHOWN).map(|(e, _)| vec![html! { (element(e)) }]).collect::<Vec<_>>()))
                p.count { "Voci caricate nel kernel: " (num(all.len() as u64)) @if all.len() > SHOWN { ". Qui ci sono le prime " (num(SHOWN as u64)) } ". Le reti vicine o sovrapposte vengono unite." }
            } @else if !name.is_empty() { p.warn role="alert" { b { "Non riuscito. " } "Tra le regole in uso non c'è un alias «" bdi { (name) } "»" } }
            @else if v.running.aliases.is_empty() { p.empty { b { "Nessun alias. " } "Tre indirizzi fermi a discutere non sono un alias, sono un capannello." } }
        }
    }
}
