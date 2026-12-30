//! The web interface: menu, grids and forms, all drawn from the config schema. No JavaScript: buttons submit forms, and live data
//! sits in small iframes that reload themselves, so a refresh never eats what the user is typing.
use crate::{config::{Config, Field, Kind, Name, SECTIONS, Secret, Section, clean_row, named, section, uses}, engine::{Engine, View, tag}, ipsec, memes, pages, rulesets, suricata};
use maud::{DOCTYPE, Html, html};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, sync::{Arc, LazyLock}};

pub type Pairs = Vec<(String, String)>;

/// One request.
pub struct Ctx {
    pub e: Arc<Engine>,
    pub who: String,
    pub path: String,
    pub query: Pairs,
}

pub enum Reply {
    Page(Html),
    /// The same page with an error, and with what the person typed.
    Bad(Html),
    Missing(Html),
    /// Inside an iframe of ours.
    Frame(Html),
    Go(String),
    /// Download: name and content.
    File(String, Vec<u8>),
}

pub fn get<'a>(pairs: &'a Pairs, key: &str) -> &'a str {
    pairs.iter().find(|p| p.0 == key).map_or("", |p| &p.1)
}

/// What a page of the menu is.
pub enum Show {
    /// The rows of a section, with add, edit, clone, move and delete.
    Grid(&'static str),
    /// Some settings of a section that is not a list (no keys: all of them).
    Form(&'static str, &'static [&'static str]),
    Page,
}

pub struct Item {
    pub path: &'static str,
    /// Place in the menu and title.
    pub title: &'static str,
    pub icon: &'static str,
    pub show: Show,
    /// The page, or what comes under the grid or form.
    pub more: Option<fn(&Ctx) -> Html>,
    /// Buttons of its own. An error comes back on the same page.
    pub post: Option<fn(&Ctx, &Pairs) -> Result<Reply, String>>,
}

/// Small pages inside iframes: name, title, seconds between reloads.
pub struct Frame {
    pub name: &'static str,
    pub title: &'static str,
    pub every: u32,
    pub body: fn(&Ctx) -> Html,
}

/// An iframe with one of `pages::FRAMES`. `class` sets its height.
pub fn frame(name: &str, class: &str) -> Html {
    let title = pages::FRAMES.iter().find(|f| f.name == name).map_or("", |f| f.title);
    html! { iframe class={ "live " (class) } src={ "/live/" (name) } title={ (title) ", dal vivo" } {} }
}

pub fn answer(cx: &Ctx, posted: Option<Pairs>) -> Reply {
    if let Some(name) = cx.path.strip_prefix("/live/") {
        return live(cx, name);
    }
    if cx.path == "/cerca" {
        return search(cx);
    }
    let Some(item) = pages::MENU.iter().find(|i| i.path == cx.path) else {
        return Reply::Missing(page(cx, "Pagina 404", None, None, html! { section.box { p { b { "Qui non c'è niente. " } (memes::pick(memes::EMPTY)) "." } p { a href="/" { "Torna al cruscotto" } } } }));
    };
    let Some(form) = posted else { return Reply::Page(show(cx, item, None, None)) };
    let done = match get(&form, "do") {
        "apply" => cx.e.apply(&cx.who, get(&form, "why"), get(&form, "seen")).map(|()| Reply::Go(format!("{}#banner", cx.path))),
        "confirm" => cx.e.confirm(&cx.who, Some(get(&form, "id").parse().unwrap_or(0))).map(|()| Reply::Go(cx.path.clone())),
        "rollback" => { cx.e.rollback(&cx.who, get(&form, "id").parse().ok()); Ok(Reply::Go(cx.path.clone())) }
        "discard" => cx.e.discard(get(&form, "seen")).map(|()| Reply::Go(cx.path.clone())),
        what => match item.show {
            Show::Grid(key) if what.starts_with("row-") => row_action(cx, section(key), &form),
            Show::Form(key, keys) if what == "row-save" => save_form(cx, section(key), keys, &form),
            _ => item.post.map_or(Err("Questo pulsante non esiste".into()), |post| post(cx, &form)),
        },
    };
    done.unwrap_or_else(|why| Reply::Bad(show(cx, item, Some(&form), Some(&why))))
}

fn search(cx: &Ctx) -> Reply {
    let q = get(&cx.query, "q").to_lowercase();
    let hits: Vec<_> = pages::MENU.iter().filter(|i| q.split_whitespace().all(|w| i.title.to_lowercase().contains(w))).collect();
    if let Some(i) = hits.iter().find(|i| i.title.to_lowercase() == q).or(if hits.len() == 1 { hits.first() } else { None }) {
        return Reply::Go(i.path.into());
    }
    Reply::Page(page(cx, "Ricerca", None, None, html! { section.box {
        @if hits.is_empty() { p { b { "Nessuna pagina con questo nome. " } (memes::pick(memes::EMPTY)) "." } }
        ul { @for i in hits { li { a href=(i.path) { (i.title) } } } }
    } }))
}

fn live(cx: &Ctx, name: &str) -> Reply {
    // The banner needs to know what the page around it showed.
    if let Some((id, seen)) = name.strip_prefix("banner/").and_then(|r| r.split_once('/')) {
        return Reply::Frame(shell("Stato delle modifiche", Some(1), html! { body.frame { (countdown(&cx.e.view(), id.parse().unwrap_or(0), seen)) } }));
    }
    match pages::FRAMES.iter().find(|f| f.name == name) {
        Some(f) => Reply::Frame(shell(f.title, Some(f.every), html! { body.frame.congress[pages::congress::today(&cx.e.view().running).is_some()] { ((f.body)(cx)) } })),
        None => Reply::Missing(shell("Manca", None, html! { body.frame { "Riquadro sconosciuto" } })),
    }
}

// ---------------------------------------------------------------- page around the content

/// The browser keeps the style sheet, or every reload of an iframe would flash: a new sheet needs a new address.
static STYLE: LazyLock<String> = LazyLock::new(|| format!("/style.css?{}", tag(&json!(include_str!("style.css")))));

fn shell(title: &str, refresh: Option<u32>, body: Html) -> Html {
    html! { (DOCTYPE) html lang="it" {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1";
            @if let Some(every) = refresh { meta http-equiv="refresh" content=(every); }
            title { (title) }
            link rel="stylesheet" href=(*STYLE);
        }
        (body)
    } }
}

fn show(cx: &Ctx, item: &Item, typed: Option<&Pairs>, error: Option<&str>) -> Html {
    let v = cx.e.view();
    let editing = !get(&cx.query, "edit").is_empty() || typed.is_some_and(|t| get(t, "do") == "row-save");
    let body = match item.show {
        Show::Grid(key) if editing => html! { (edit(cx, &v, section(key), typed)) },
        Show::Grid(key) => html! { (grid(cx, &v, section(key))) @if let Some(more) = item.more { (more(cx)) } },
        // Another form of the page has none of these fields: it must not empty them.
        Show::Form(key, keys) => html! { (settings(&v, section(key), keys, typed.filter(|_| editing))) @if let Some(more) = item.more { (more(cx)) } },
        Show::Page => item.more.map_or(html! {}, |more| more(cx)),
    };
    page(cx, item.title, Some(item), error, body)
}

pub fn page(cx: &Ctx, title: &str, item: Option<&Item>, error: Option<&str>, body: Html) -> Html {
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let v = cx.e.view();
    // Next to real checks for an auditor, a joke certificate looks like a claim.
    let badges = if cx.path == "/system/compliance" { &[] } else { memes::BADGES };
    let congress = pages::congress::today(&v.running);
    let lines = if congress.is_some() { memes::CONGRESS } else { memes::MARQUEE };
    shell(&format!("{title} | slopwall ✨"), None, html! { body.congress[congress.is_some()] {
        a.skip.button href="#main" { "Vai al contenuto" }
        header.top {
            a.brand href="/" { "slopwall" span aria-hidden="true" { "✨" } }
            label.burger for="nav" { "☰ Menu" }
            // Twice, so that the loop has no seam.
            div.marquee aria-hidden="true" { p { @for _ in 0..2 { span { @for line in lines { (line) " ✨ " } } } } }
            span.who { (cx.who) "@" (host.trim()) }
            a.led.bad[!v.problems.is_empty() || v.broken.is_some()] href="/system/diag/services" { @if v.problems.is_empty() && v.broken.is_none() { "Tutto acceso" } @else { "C'è un problema" } }
            form.quick action="/cerca" { input type="search" name="q" list="pages" placeholder="Cerca una pagina" aria-label="Cerca una pagina"; datalist id="pages" { @for i in pages::MENU { option value=(i.title) {} } } }
        }
        input.vh type="checkbox" id="nav";
        nav aria-label="Menu" { (menu(item.map_or("", |i| i.title))) }
        main id="main" {
            header.head {
                h1 { (title) }
                @if item.is_some() { a.manual href=(pages::manual::link(title)) { "Come si usa" } }
                @if let Some((_, slogan)) = memes::TAGLINES.iter().find(|t| t.0 == title) { p.tagline { (slogan) } }
                ul.badges aria-hidden="true" { @for b in badges.iter().filter(|b| !b.contains('*')).cycle().skip(title.len()).take(2) { li { (b) } } }
            }
            @if let Some((day, line)) = &congress { p.today { b { (day) } span { (line) "." } } }
            (banner(cx, &v, error))
            (body)
            p.note { b { "🤖 Assistente inutile. " } (memes::note(title)) "." }
            footer { ul.badges aria-hidden="true" { @for b in badges { li { (b) } } } p { "slopwall " (env!("CARGO_PKG_VERSION")) ". " (memes::pick(lines)) "." } p { "Se un riquadro smette di aggiornarsi è caduto il tunnel SSH: riaprilo e ricarica la pagina." } }
        }
    } })
}

fn menu(current: &str) -> Html {
    let parts = |t: &'static str| t.split(": ").collect::<Vec<_>>();
    let here: Vec<_> = current.split(": ").collect();
    let link = |i: &Item, name: &str| html! { a href=(i.path) aria-current=[(i.title == current).then_some("page")] { (name) } };
    let mut tops: Vec<&str> = vec![];
    for i in pages::MENU {
        let top = parts(i.title)[0];
        if !tops.contains(&top) { tops.push(top) }
    }
    html! { @for top in tops {
        @let items: Vec<_> = pages::MENU.iter().filter(|i| parts(i.title)[0] == top).collect();
        details name="menu" open[here.first() == Some(&top)] {
            summary { span aria-hidden="true" { (items[0].icon) } " " (top) }
            @let mut groups: Vec<&str> = vec![];
            @for i in &items {
                @let p = parts(i.title);
                @if p.len() == 2 { (link(i, p[1])) }
                @else if p.len() == 3 && !groups.contains(&p[1]) {
                    @let _ = groups.push(p[1]);
                    details name="submenu" open[here.len() == 3 && here[0] == top && here[1] == p[1]] {
                        summary { (p[1]) }
                        @for j in &items { @let q = parts(j.title); @if q.len() == 3 && q[1] == p[1] { (link(j, q[2])) } }
                    }
                }
            }
        }
    } }
}

/// What is not saved yet, and the way to save it. It is on every page.
fn banner(cx: &Ctx, v: &View, error: Option<&str>) -> Html {
    let dirty = v.draft != v.running;
    let id = v.pending.as_ref().map_or(0, |p| p.0);
    // The frame tells later how the trial ended: it needs the rules on trial, not the draft.
    let seen = tag(if id > 0 { &v.running.json } else { &v.draft.json });
    html! {
        @if let Some(why) = error { div.banner.error role="alert" { p { b { "Non fatto. " } (why) } } }
        @if let Some(why) = &v.broken { div.banner.error role="alert" { p { b { "Girano le regole di fabbrica: la configurazione salvata non è utilizzabile. " } (why) } p { "La prossima conferma la sovrascrive: se vuoi recuperarla, copia prima " code { (crate::engine::state_dir().join("config.json").display()) } "." } } }
        @for p in &v.problems { div.banner.error role="alert" { p { b { "Non tutto funziona. " } (p) } } }
        div.banner.hold[id > 0].dirty[dirty && id == 0].quiet[!dirty && id == 0] id="banner" {
            iframe.countdown src={ "/live/banner/" (id) "/" (seen) } title="Stato delle modifiche, dal vivo" tabindex="-1" {}
            @if let Some((_, _, by)) = &v.pending {
                p { "Applicate da " b { (by) } ". Prova ad aprire una nuova sessione SSH: se non confermi, tornano le regole di prima." }
                @if suricata::loading() { p { b { "Suricata sta ancora caricando le regole. " } "Quello che fermano si vedrà solo dopo, forse a prova già finita." } }
                (changes(&v.active, &v.running))
                // Conferma is not where Applica was: a double click must not skip the trial.
                form method="post" action=(cx.path) { input type="hidden" name="id" value=(id); button.main name="do" value="confirm" { "Conferma" } " " button name="do" value="rollback" { "Annulla" } }
                @if dirty { p { b { "La bozza è di nuovo diversa." } " Conferma non la riguarda: dopo, dovrai applicarla." } }
            } @else if dirty {
                (changes(&v.running, &v.draft))
                form.right method="post" action=(cx.path) {
                    button hidden disabled {}
                    input type="hidden" name="seen" value=(seen);
                    label { "Motivo" input name="why" maxlength="200" placeholder="Per il registro, facoltativo"; }
                    button name="do" value="discard" { "Scarta" } " " button.main name="do" value="apply" { "Applica le modifiche" }
                }
            }
        }
    }
}

fn countdown(v: &View, id: u64, seen: &str) -> Html {
    let link = |text| html! { a href="/" target="_top" { (text) } };
    html! { p.secs[v.pending.as_ref().is_some_and(|p| p.0 == id)] { @match &v.pending {
        Some((now, secs, _)) if *now == id => { "Regole in prova: conferma entro " b { (secs) } " secondi" }
        Some((_, secs, _)) => { "Ci sono altre regole in prova, ancora per " b { (secs) } " secondi. " (link("Vai a vederle")) }
        None if id > 0 && tag(&v.active.json) == seen => { "Confermate: sono le regole salvate. " (link("Ricarica")) }
        None if id > 0 => { "Prova finita senza conferma: sono tornate le regole di prima. " (link("Ricarica")) }
        None if tag(&v.draft.json) != seen => { "La bozza è cambiata altrove. " (link("Ricarica")) }
        None if v.draft != v.running => "La configurazione è cambiata. Le modifiche non hanno effetto finché non le applichi.",
        None => "Tutto applicato.",
    } } }
}

// ---------------------------------------------------------------- what changes

/// Value of a field the way a person reads it.
fn words(f: &Field, v: &Value) -> String {
    let s = v.as_str().unwrap_or_default();
    let label = |of: &[(&str, &str)], s: &str| of.iter().find(|c| c.0 == s).map(|c| c.1.to_string());
    match &f.kind {
        Kind::Bool => if v == true { "sì".into() } else { "no".into() },
        Kind::Pick(of) | Kind::Ref(_, of) => label(of, s).unwrap_or(s.into()),
        Kind::Many(of) => s.split(',').filter_map(|p| label(of, p)).collect::<Vec<_>>().join(", "),
        Kind::Lines => s.lines().collect::<Vec<_>>().join(", "),
        // Enough to see that it is another one.
        Kind::Secret => if s.is_empty() { "manca".into() } else { format!("nascosta ({})", s.chars().skip(4).take(6).collect::<String>()) },
        _ if s.is_empty() && matches!(f.kind, Kind::Addr | Kind::Ports) => "tutti".into(),
        _ if s.is_empty() => "vuoto".into(),
        _ => s.into(),
    }
}

/// The columns of the grid, and whatever else is not at its default: an inverted source must not read like a plain one.
pub fn describe(sec: &Section, row: &Value) -> Html {
    let default = |f: &Field| row[f.key].as_str().map_or(row[f.key].to_string() == f.default, |s| s == f.default);
    let shown = |f: &&Field| sec.cols.contains(&f.key) || !default(f) && !matches!(f.key, "on" | "name" | "note");
    html! {
        @if row["on"] == false { "(spenta) " }
        @for (n, f) in sec.fields.iter().filter(shown).enumerate() { @if n > 0 { ", " } (f.label) " " bdi { b { (words(f, &row[f.key])) } } }
        @for key in ["name", "host", "domain", "note"] { @if let Some(name) = row[key].as_str().filter(|s| !s.is_empty() && !sec.cols.contains(&key)) { " «" bdi { (name) } "»" } }
    }
}

/// The row without the texts that change nothing.
fn bare(sec: &Section, row: &Value) -> Vec<Value> {
    sec.fields.iter().filter(|f| !matches!(f.kind, Kind::Text) && f.key != "category").map(|f| row[f.key].clone()).collect()
}

/// Does the change let in more of the Internet?
fn opens(sec: &Section, new: &Value) -> bool {
    new["on"] == true && (matches!(sec.key, "forwards" | "onetoone" | "wg" | "peers" | "ipsec")
        || matches!(sec.key, "bgp_peers" | "ospf_ifaces") && new["iface"] == "wan" || sec.key == "rules" && new["action"] == "accept" && (new["iface"] == "wan" || new["iface"] == "any"))
}

/// Does going from `old` to `new` open something or switch off a protection? Those lines stand out: a proposal must not hide them.
fn weakens(sec: &Section, old: &Value, new: &Value) -> bool {
    let on = |r: &Value| !r.is_null() && r["on"] != false;
    match sec.key {
        // A mark on every new name would hide the lines that count.
        _ if bare(sec, old) == bare(sec, new) => false,
        "forwards" | "onetoone" | "wg" | "peers" | "ipsec" | "networks" | "routes" | "vips" | "hosts" | "neighbors" | "bgp_peers" | "ospf_ifaces" => on(new),
        // Who we believe about the roads, and what we tell about ours.
        "routing" | "bgp" | "ospf" => true,
        // One more road to the Internet, and to it our rules with an IPv4 address are no use.
        "ipv6" => new["on"] != false,
        // One more way in, probes to strangers, or no spare line any more.
        "wan2" => new["failures"].is_null() && new["back"].is_null(),
        "rules" => on(new) && new["action"] == "accept" || on(old) && old["action"] != "accept",
        "blocklists" => on(old),
        // Whoever writes a collection decides what goes through. We know those of the catalog.
        "rulesets" => on(old) || on(new) && rulesets::CATALOG.iter().all(|s| new["url"] != s.url),
        "suricata" => {
            let hours = |v: &Value| v["hours"].as_str().and_then(|h| h.parse::<u32>().ok());
            new["on"] == false || new["mode"] == "ids" || new["zones"] == "wan" || hours(new) > hours(old)
        }
        "domains" => on(old) || on(new) && new["to"] != "",
        "syslog" | "notify" => on(old) || on(new),
        // Where the config goes, and who can open it. Each field comes here on its own.
        "offsite" => new["at"].is_null(),
        "cron" => on(new) && new["what"] == "reboot",
        "aliases" | "schedules" | "sysctl" | "outbound" | "dns" | "sigs" => true,
        "" => sec.fields.iter().any(|f| {
            let (a, b) = (&old[f.key], &new[f.key]);
            let n = |v: &Value| v.as_str().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            let guard = |v: &Value| ["off", "ids", "ips"].iter().position(|m| v == m);
            a != b && match f.key {
                "chaos" | "scan_rate" => n(b) > n(a),
                "ban_minutes" => n(b) < n(a),
                "ids" => guard(b) < guard(a),
                "lan_default" => b == "accept",
                "log_default" | "block_bogons" | "four_eyes" => b == false,
                "trusted" => b != "",
                "trap_ports" | "reflection" => true,
                _ => false,
            }
        }),
        _ => false,
    }
}

/// Computed here and shown next to the buttons: a proposal must not hide an open port among harmless edits.
pub fn changes(from: &Config, to: &Config) -> Html {
    // Marked, open to the Internet, text.
    let mut out: Vec<(bool, bool, Html)> = vec![];
    for sec in SECTIONS {
        let (a, b) = if sec.key.is_empty() { (&from.json, &to.json) } else { (&from.json[sec.key], &to.json[sec.key]) };
        if a == b && !sec.key.is_empty() {
            continue;
        }
        let lines = |a: &Value, b: &Value| { let b: HashSet<_> = b.as_str().unwrap_or_default().lines().collect(); a.as_str().unwrap_or_default().lines().filter(|l| !b.contains(l)).collect::<Vec<_>>().join(", ") };
        let fields = |a: &Value, b: &Value| html! { @for (n, f) in sec.fields.iter().filter(|f| a[f.key] != b[f.key]).enumerate() { @if n > 0 { "; " } (f.label) ": "
            @if let Kind::Lines = f.kind { "toglie [" bdi { (lines(&a[f.key], &b[f.key])) } "], aggiunge [" bdi { b { (lines(&b[f.key], &a[f.key])) } } "]" }
            @else { bdi { (words(f, &a[f.key])) } " → " bdi { b { (words(f, &b[f.key])) } } } } };
        if sec.one.is_empty() {
            for f in sec.fields.iter().filter(|f| a[f.key] != b[f.key]) {
                let one = |v: &Value| json!({ f.key: v[f.key] });
                out.push((weakens(sec, &one(a), &one(b)), false, html! { (sec.title) ". " (fields(&one(a), &one(b))) }));
            }
            continue;
        }
        let (old, new) = (a.as_array().unwrap(), b.as_array().unwrap());
        let without = |a: &[Value], b: &[Value]| a.iter().cloned().enumerate().filter(|(_, r)| !b.contains(r)).collect::<Vec<_>>();
        let (gone, added) = (without(old, new), without(new, old));
        // The same rows in the same places: show what changed inside them.
        if old.len() == new.len() && gone.len() == added.len() && old.iter().zip(new).filter(|(x, y)| x != y).count() == gone.len() && !gone.is_empty() {
            for (n, (x, y)) in old.iter().zip(new).enumerate().filter(|(_, (x, y))| x != y) {
                out.push((weakens(sec, x, y), opens(sec, y), html! { (sec.title) ". " b { "Cambia" } " riga " (n + 1) " (" (describe(sec, x)) "): " (fields(x, y)) }));
            }
            continue;
        }
        let (was, is): (Vec<_>, Vec<_>) = (old.iter().map(|r| bare(sec, r)).collect(), new.iter().map(|r| bare(sec, r)).collect());
        out.extend(added.iter().map(|(n, r)| (weakens(sec, &Value::Null, r) && !was.contains(&is[*n]), opens(sec, r), html! { (sec.title) ". " b { "Aggiunge" } " riga " (n + 1) ": " (describe(sec, r)) })));
        out.extend(gone.iter().map(|(n, r)| (weakens(sec, r, &Value::Null) && !is.contains(&was[*n]), false, html! { (sec.title) ". " b { "Toglie" } " riga " (n + 1) ": " (describe(sec, r)) })));
        let kept = |a: &[Vec<Value>], b: &[Vec<Value>]| a.iter().filter(|r| b.contains(r)).cloned().collect::<Vec<_>>();
        if kept(&was, &is) != kept(&is, &was) {
            out.push((matches!(sec.key, "rules" | "outbound" | "forwards" | "rulesets"), false, html! { (sec.title) ". " b { "Riordina" } " le righe: vale la prima che corrisponde" }));
        }
    }
    out.sort_by_key(|l| (!l.0, !l.1));
    html! { ul.diff { @for (open, _, line) in out { li.open[open] { (line) "." @if open { " " mark { "Controlla bene" } } } } } }
}

// ---------------------------------------------------------------- grids

fn rows(json: &Value, sec: &Section) -> Vec<Value> {
    json[sec.key].as_array().cloned().unwrap_or_default()
}

fn cell(f: &Field, v: &Value) -> Html {
    let text = words(f, v);
    match (&f.kind, v.as_str().unwrap_or_default()) {
        (Kind::Pick(_), "accept") => html! { span.pass { "▶ " (text) } },
        (Kind::Pick(_), "drop") => html! { span.block { "✖ " (text) } },
        (Kind::Pick(_), "reject") => html! { span.block { "↩ " (text) } },
        (Kind::Bool, _) => html! { (text) },
        (Kind::Addr | Kind::Ports, "") => html! { "*" },
        (Kind::Lines, s) if s.lines().count() > 4 => html! { bdi { (s.lines().take(3).collect::<Vec<_>>().join(", ")) } " e altri " (s.lines().count() - 3) },
        (_, "") => html! { span.none { "–" } },
        _ => html! { bdi { (text) } },
    }
}

const TICKED: &str = "M4 4h16v16H4zM8 12l3 3 5-7";
const EMPTY: &str = "M4 4h16v16H4z";

/// Line drawing, 24 by 24.
fn icon(path: &str) -> Html {
    html! { svg viewBox="0 0 24 24" aria-hidden="true" { path d=(path); } }
}

/// Is the row in the open tab, and does it match the search?
fn passes(cx: &Ctx, sec: &Section, r: &Value) -> bool {
    let (q, iface) = (get(&cx.query, "q").to_lowercase(), get(&cx.query, "iface"));
    (q.is_empty() || sec.fields.iter().any(|f| !matches!(f.kind, Kind::Bool) && words(f, &r[f.key]).to_lowercase().contains(&q))) && (iface.is_empty() || r["iface"] == iface || r["iface"] == "any")
}

fn grid(cx: &Ctx, v: &View, sec: &Section) -> Html {
    let iface = get(&cx.query, "iface");
    let all = rows(&v.draft.json, sec);
    let running = rows(&v.running.json, sec);
    let on = sec.fields.iter().any(|f| f.key == "on");
    let name = sec.fields.iter().find(|f| f.key == "name");
    let cols: Vec<_> = sec.fields.iter().filter(|f| sec.cols.contains(&f.key)).collect();
    let shown: Vec<_> = all.iter().enumerate().filter(|(_, r)| passes(cx, sec, r)).collect();
    let (first, last) = (shown.first().map(|s| s.0), shown.last().map(|s| s.0));
    let button = |does: &str, n: usize, r: &Value, label: &str, sign: &str, off: bool| html! { button.icon name="do" value={ "row-" (does) ":" (n) ":" (tag(r)) } title={ (label) " riga " (n + 1) } aria-label={ (label) " riga " (n + 1) } disabled[off] { (icon(sign)) } };
    html! {
        @if sec.key == "rules" {
            nav.tabs aria-label="Interfaccia" {
                a href=(cx.path) aria-current=[iface.is_empty().then_some("true")] { "Tutte" }
                @for (z, label) in [("lan", "LAN"), ("wan", "WAN")].into_iter().map(|(a, b)| (a.to_string(), b.to_string())).chain(v.draft.networks.iter().map(|n| (n.name.to_string(), n.name.to_string()))).chain(v.draft.wg.iter().map(|w| (w.name.to_string(), w.name.to_string()))).chain(v.draft.ipsec.iter().map(|t| (t.name.to_string(), t.name.to_string()))) {
                    a href={ (cx.path) "?iface=" (z) } aria-current=[(iface == z).then_some("true")] { (label) }
                }
            }
        }
        section.box {
            div.toolbar {
                a.button.main href=(link(cx, "edit=new")) { "+ Aggiungi " (sec.one) }
                form action=(cx.path) { @if !iface.is_empty() { input type="hidden" name="iface" value=(iface); } input type="search" name="q" value=(get(&cx.query, "q")) placeholder="Cerca" aria-label="Cerca nelle righe"; }
            }
            form method="post" action=(back(cx)) { div.scroll { table.grid.cards {
                thead { tr { @if on { th scope="col" { "Attiva" } } @if name.is_some() { th scope="col" { (name.unwrap().label) } } @for f in &cols { th scope="col" { (f.label) } } @if named(sec.key) { th scope="col" { "Dove è usato" } } th scope="col" { "Comandi" } } }
                tbody {
                    @for (n, r) in &shown {
                        tr id={ "r" (n) } .off[r["on"] == false].changed[!running.contains(r)] {
                            @if on { td data-label="Attiva" { (button(if r["on"] == true { "off" } else { "on" }, *n, r, if r["on"] == true { "Spegni" } else { "Accendi" }, if r["on"] == true { TICKED } else { EMPTY }, false)) } }
                            @if let Some(name) = name { td data-label=(name.label) { bdi { (r["name"].as_str().unwrap_or_default()) } @if let Some(c) = r["category"].as_str().filter(|c| !c.is_empty()) { " " (category(&v.draft, c)) } @if !running.contains(r) { " " mark { "non applicata" } } } }
                            @for f in &cols { td data-label=(f.label) { @if r[format!("{}_not", f.key)] == true { "! " } (cell(f, &r[f.key])) } }
                            @if named(sec.key) { td data-label="Dove è usato" {
                                @let used = places(&v.draft.json, sec, &r["name"]);
                                @if used.is_empty() { span.none { "Da nessuna parte" } }
                                @else if used.len() > 2 { details { summary { "In " (used.len()) " posti" } @for (at, to) in &used { a.place href=(to) { (at) } } } }
                                @else { @for (at, to) in &used { a.place href=(to) { (at) } } }
                            } }
                            td.commands data-label="Comandi" {
                                (button("up", *n, r, "Sposta su", "M12 20V4M5 11l7-7 7 7", Some(*n) == first)) (button("down", *n, r, "Sposta giù", "M12 4v16M5 13l7 7 7-7", Some(*n) == last))
                                a.icon href=(link(cx, &format!("edit={n}"))) title={ "Modifica riga " (n + 1) } aria-label={ "Modifica riga " (n + 1) } { (icon("M4 20l1-5L16 4l4 4L9 19zM14 6l4 4")) }
                                a.icon href=(link(cx, &format!("edit=clone:{n}"))) title={ "Copia riga " (n + 1) } aria-label={ "Copia riga " (n + 1) } { (icon("M9 9h11v11H9zM6 15H4V4h11v2")) }
                                (button("del", *n, r, "Elimina", "M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5", false))
                            }
                        }
                    }
                }
            } } }
            @if shown.is_empty() { p.empty { b { @if all.is_empty() { "Nessuna riga. " } @else { "Nessuna riga con questi filtri. " } } (memes::pick(memes::EMPTY)) "." } }
            @else { p.count { "Righe " (shown.len()) " di " (all.len()) } }
        }
    }
}

pub fn category(cfg: &Config, name: &str) -> Html {
    let color = cfg.json["categories"].as_array().into_iter().flatten().find(|c| c["name"] == name).and_then(|c| c["color"].as_str().map(String::from)).unwrap_or_default();
    html! { span class={ "cat " (color) } { (name) } }
}

/// Page, row and address of each place that names this row.
fn places(json: &Value, sec: &Section, name: &Value) -> Vec<(String, String)> {
    let page = |s: &Section, f: &Field| pages::MENU.iter().find(|i| match i.show { Show::Grid(k) => k == s.key, Show::Form(k, keys) => k == s.key && (keys.is_empty() || keys.contains(&f.key)), Show::Page => false });
    uses(json, sec.key, name.as_str().unwrap_or_default()).into_iter().map(|(s, n, f)| {
        let (title, path) = page(s, f).map_or((s.title, ""), |i| (i.title, i.path));
        match n { Some(n) => (format!("{title}, riga {}", n + 1), format!("{path}?edit={n}")), None => (format!("{title}, {}", f.label), path.into()) }
    }).collect()
}

/// A name that other rows use can neither go nor change under them.
fn free(json: &Value, sec: &Section, name: &Value) -> Result<(), String> {
    let used = places(json, sec, name);
    if !named(sec.key) || used.is_empty() { return Ok(()) }
    let list = used.iter().take(5).map(|u| u.0.as_str()).collect::<Vec<_>>().join("; ");
    let more = if used.len() > 5 { format!(" e in altri {} posti", used.len() - 5) } else { String::new() };
    Err(format!("«{}» è in uso in {list}{more}. Prima cambia quelle righe, poi elimina o rinomina questa", name.as_str().unwrap_or_default()))
}

/// The row a button or a form was drawn for, wherever it is now.
fn find(list: &[Value], n: usize, seen: &str) -> Option<usize> {
    if list.get(n).is_some_and(|r| tag(r) == seen) { Some(n) } else { list.iter().position(|r| tag(r) == seen) }
}

fn row_action(cx: &Ctx, sec: &Section, form: &Pairs) -> Result<Reply, String> {
    let what = get(form, "do");
    if what == "row-save" {
        return save_row(cx, sec, form);
    }
    let mut it = what["row-".len()..].splitn(3, ':');
    let (does, n, seen) = (it.next().unwrap_or_default(), it.next().and_then(|n| n.parse().ok()).unwrap_or(usize::MAX), it.next().unwrap_or_default());
    let mut at = 0;
    cx.e.change(|draft| {
        let list = draft[sec.key].as_array_mut().unwrap();
        let n = find(list, n, seen).ok_or("Questa riga è cambiata nel frattempo: guarda l'elenco aggiornato")?;
        match does {
            "on" | "off" => list[n]["on"] = json!(does == "on"),
            "del" => {
                free(draft, sec, &draft[sec.key][n]["name"])?;
                draft[sec.key].as_array_mut().unwrap().remove(n);
                at = n.min(draft[sec.key].as_array().unwrap().len().saturating_sub(1));
                return Ok(());
            }
            // Past the next row the person can see, or nothing seems to happen.
            "up" | "down" => if let Some(to) = if does == "up" { (0..n).rfind(|&i| passes(cx, sec, &list[i])) } else { (n + 1..list.len()).find(|&i| passes(cx, sec, &list[i])) } {
                let row = list.remove(n);
                list.insert(to, row);
                at = to;
                return Ok(());
            },
            _ => {}
        }
        at = n.min(list.len().saturating_sub(1));
        Ok(())
    })?;
    // Back to the row, with the keyboard too: the next Tab starts from there.
    Ok(Reply::Go(format!("{}#r{at}", back(cx))))
}

/// This page with the tab and the search that are open, and `more`.
fn link(cx: &Ctx, more: &str) -> String {
    let mut url = format!("{}?{more}", cx.path);
    for key in ["iface", "q"] {
        let value = get(&cx.query, key);
        let value = if key == "iface" && value.parse::<Name>().is_err() { String::new() } else { pages::fwlog::enc(value) };
        if !value.is_empty() { url += &format!("{}{key}={value}", if url.ends_with('?') { "" } else { "&" }) }
    }
    url.trim_end_matches('?').into()
}

fn back(cx: &Ctx) -> String {
    link(cx, "")
}

// ---------------------------------------------------------------- forms

/// Fields of a section out of a submitted form. A box that is not ticked is not sent.
fn typed_row(fields: &[&Field], form: &Pairs) -> Map<String, Value> {
    fields.iter().map(|f| (f.key.to_string(), match f.kind {
        Kind::Bool => json!(!get(form, f.key).is_empty()),
        Kind::Many(_) => json!(form.iter().filter(|p| p.0 == f.key).map(|p| p.1.as_str()).collect::<Vec<_>>().join(",")),
        Kind::Secret if !get(form, &format!("{}-drop", f.key)).is_empty() => json!(""),
        // Left empty: the one it had.
        Kind::Secret if get(form, f.key).is_empty() => json!(get(form, &format!("{}-kept", f.key))),
        _ => json!(get(form, f.key)),
    })).collect()
}

fn save_row(cx: &Ctx, sec: &Section, form: &Pairs) -> Result<Reply, String> {
    let mut row = Value::from(typed_row(&sec.fields.iter().collect::<Vec<_>>(), form));
    for f in sec.fields.iter().filter(|f| matches!(f.kind, Kind::Secret)) {
        if let Some(key) = row[f.key].as_str().filter(|s| !s.is_empty() && s.parse::<Secret>().is_err()) {
            row[f.key] = json!(ipsec::seal(key, match sec.key { "bgp_peers" => 1..=80, "ospf_ifaces" => 1..=16, _ => 8..=128 })?);
        }
    }
    // The way the draft keeps it, or a second click would not find what the first one left.
    let row = clean_row(sec, &row, "").unwrap_or(row);
    let (n, seen) = (get(form, "row"), get(form, "seen"));
    cx.e.change(|draft| {
        let list = draft[sec.key].as_array_mut().unwrap();
        if n == "new" {
            // A double click sends the form twice.
            if list.last() != Some(&row) { list.push(row) }
            return Ok(());
        }
        let n = n.parse().unwrap_or(usize::MAX);
        match find(list, n, seen) {
            Some(n) => {
                let old = list[n]["name"].clone();
                if old != row["name"] { free(draft, sec, &old)? }
                draft[sec.key][n] = row;
            }
            None if list.get(n) == Some(&row) => {}
            None => return Err("Questa riga è cambiata o sparita mentre scrivevi. Torna all'elenco e riaprila".to_string()),
        }
        Ok(())
    })?;
    Ok(Reply::Go(back(cx)))
}

fn save_form(cx: &Ctx, sec: &Section, keys: &[&str], form: &Pairs) -> Result<Reply, String> {
    let row = typed_row(&chosen(sec, keys), form);
    cx.e.change(|draft| {
        let to = if sec.key.is_empty() { draft } else { &mut draft[sec.key] };
        for (k, v) in row { to[&k] = v }
        Ok(())
    })?;
    Ok(Reply::Go(cx.path.clone()))
}

fn chosen<'a>(sec: &'a Section, keys: &[&str]) -> Vec<&'a Field> {
    sec.fields.iter().filter(|f| keys.is_empty() || keys.contains(&f.key)).collect()
}

fn settings(v: &View, sec: &Section, keys: &[&str], typed: Option<&Pairs>) -> Html {
    let fields = chosen(sec, keys);
    let row = match typed {
        Some(t) => typed_row(&fields, t).into(),
        None if sec.key.is_empty() => v.draft.json.clone(),
        None => v.draft.json[sec.key].clone(),
    };
    html! { section.box { form.edit method="post" { button hidden disabled {} (inputs(v, &fields, &row)) p.buttons { button.main name="do" value="row-save" { "Salva" } } } } }
}

fn edit(cx: &Ctx, v: &View, sec: &Section, typed: Option<&Pairs>) -> Html {
    let all = rows(&v.draft.json, sec);
    let fields: Vec<_> = sec.fields.iter().collect();
    let (n, row, seen) = match (typed, get(&cx.query, "edit")) {
        (Some(t), _) => (get(t, "row").to_string(), typed_row(&fields, t).into(), get(t, "seen").to_string()),
        (None, which) => match which.strip_prefix("clone:").unwrap_or(which).parse().ok().and_then(|n: usize| all.get(n)) {
            Some(r) if which.starts_with("clone:") => ("new".into(), r.clone(), String::new()),
            Some(r) => (which.into(), r.clone(), tag(r)),
            None => {
                let mut r: Map<String, Value> = fields.iter().map(|f| (f.key.into(), if let Kind::Bool = f.kind { json!(f.default == "true") } else { json!(f.default) })).collect();
                // A link may fill in the form. Nothing is saved until somebody presses the button.
                for f in fields.iter().filter(|f| !get(&cx.query, f.key).is_empty()) {
                    let given = get(&cx.query, f.key);
                    r.insert(f.key.into(), if let Kind::Bool = f.kind { json!(given == "true") } else { json!(given) });
                }
                ("new".into(), r.into(), String::new())
            }
        },
    };
    html! { section.box {
        h2 { @if n == "new" { "Aggiungi " (sec.one) } @else { "Modifica " (sec.one) } }
        form.edit method="post" action=(back(cx)) {
            // Enter in a text field presses the first button.
            button hidden name="do" value="row-save" {}
            input type="hidden" name="row" value=(n);
            input type="hidden" name="seen" value=(seen);
            (inputs(v, &fields, &row))
            p.buttons { button.main name="do" value="row-save" { "Salva" } " " a.button href=(back(cx)) { "Annulla" } }
        }
    } }
}

/// One line per field: label, input, help. The help shows with "Aiuto completo".
fn inputs(v: &View, fields: &[&Field], row: &Value) -> Html {
    let options = |list: Vec<(String, String)>, now: &str| html! { @for (value, text) in list { option value=(value) selected[value == now] { (text) } } };
    html! {
        label.help { input type="checkbox" checked; " Aiuto completo" }
        @if fields.iter().any(|f| matches!(f.kind, Kind::Addr)) { datalist id="addrs" { option value="firewall" {} @for a in &v.draft.aliases { option value=(a.name) {} } } }
        @for f in fields {
            @let id = format!("f-{}", f.key);
            @let now = row[f.key].as_str().unwrap_or_default();
            div.field {
                @if let Kind::Many(_) = f.kind { span.label id=(id) { (f.label) } } @else { label for=(id) { (f.label) } }
                div {
                    @match &f.kind {
                        Kind::Bool => input type="checkbox" id=(id) name=(f.key) checked[row[f.key] == true];,
                        Kind::Pick(of) => select id=(id) name=(f.key) { (options(of.iter().map(|c| (c.0.into(), c.1.into())).collect(), now)) },
                        Kind::Ref(to, of) => select id=(id) name=(f.key) { (options(of.iter().map(|c| (c.0.into(), c.1.into())).chain(to.iter().flat_map(|t| v.draft.json[*t].as_array().into_iter().flatten().filter_map(|r| r["name"].as_str().map(|n| (n.into(), n.into()))))).collect(), now)) },
                        Kind::Many(of) => div.many role="group" aria-labelledby=(id) { @for (value, text) in *of { label { input type="checkbox" name=(f.key) value=(value) checked[now.split(',').any(|n| n == *value)]; " " (text) } } },
                        Kind::Lines => textarea id=(id) name=(f.key) rows="6" spellcheck="false" { (now) },
                        Kind::Num(a, b) | Kind::OptNum(a, b) => input type="number" id=(id) name=(f.key) value=(now) min=(a) max=(b);,
                        Kind::Port | Kind::OptPort => input type="number" id=(id) name=(f.key) value=(now) min="1" max="65535";,
                        Kind::Secret => {
                            // What was typed never comes back, not even with an error.
                            @let kept = if now.parse::<Secret>().is_ok() { now } else { "" };
                            input type="password" id=(id) name=(f.key) autocomplete="new-password" placeholder=[(!kept.is_empty()).then_some("Già scritta. Vuoto = resta questa")];
                            input type="hidden" name={ (f.key) "-kept" } value=(kept);
                            // An IPsec tunnel cannot do without.
                            @if !kept.is_empty() && f.key != "psk" { label { input type="checkbox" name={ (f.key) "-drop" }; " Togli quella che c'è" } }
                        }
                        Kind::Clock => input type="time" id=(id) name=(f.key) value=(now);,
                        k => input id=(id) name=(f.key) value=(now) list=[matches!(k, Kind::Addr).then_some("addrs")] autocomplete="off" spellcheck="false";,
                    }
                    @if !f.help.is_empty() { p.hint { (f.help) } }
                }
            }
        }
    }
}

// ---------------------------------------------------------------- small things pages share

/// 12.345
pub fn num(n: u64) -> String {
    let digits = n.to_string();
    digits.chars().enumerate().map(|(i, c)| if i > 0 && (digits.len() - i) % 3 == 0 { format!(".{c}") } else { c.to_string() }).collect()
}

/// 1,5 GB
pub fn bytes(n: f64) -> String {
    let units = ["B", "kB", "MB", "GB", "TB"];
    let step = (0..4).find(|&i| n < 1000f64.powi(i + 1)).unwrap_or(4);
    let x = n / 1000f64.powi(step);
    format!("{} {}", if step == 0 || x >= 100.0 { format!("{x:.0}") } else { format!("{x:.1}") }.replace('.', ","), units[step as usize])
}

/// 3 giorni, 4 ore, 12 minuti, 5 secondi: the biggest unit only.
pub fn ago(secs: u64) -> String {
    let (n, one, many) = match secs {
        0..60 => (secs, "secondo", "secondi"),
        60..3600 => (secs / 60, "minuto", "minuti"),
        3600..86400 => (secs / 3600, "ora", "ore"),
        _ => (secs / 86400, "giorno", "giorni"),
    };
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Table out of rows of cells.
pub fn table(head: &[&str], rows: &[Vec<Html>]) -> Html {
    html! { div.scroll { table.grid {
        thead { tr { @for h in head { th scope="col" { (h) } } } }
        tbody { @for r in rows { tr { @for c in r { td { (c) } } } } }
    } } @if rows.is_empty() { p.empty { b { "Niente da mostrare. " } (memes::pick(memes::EMPTY)) "." } } }
}

/// Output of a command.
pub fn output(text: &Result<String, String>) -> Html {
    match text {
        Ok(t) => html! { pre.output tabindex="0" { (t) } },
        Err(e) => html! { p.warn role="alert" { b { "Non riuscito. " } (e) } },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changes_name_every_difference() {
        let cfg = |v: Value| Config::new(&v).unwrap();
        let old = cfg(json!({"rules": [{"name": "stampante", "src": "10.0.0.9"}, {"name": "b"}]}));
        let new = cfg(json!({"chaos": 0, "rules": [{"name": "b"}, {"name": "stampante", "src": "10.0.0.9"}], "forwards": [{"name": "innocuo", "port": 3389, "to": "10.0.0.9"}]}));
        let text = changes(&old, &new).into_string();
        for part in ["Riordina", "3389", "innocuo", "Caos (%): <bdi>1</bdi> → <bdi><b>0</b>"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(text.find("3389").unwrap() < text.find("Riordina").unwrap() || text.contains("class=\"open\""));
        assert!(!changes(&old, &old).into_string().contains("<li"));
        let edited = cfg(json!({"rules": [{"name": "stampante", "src": "10.0.0.8"}, {"name": "b"}]}));
        assert!(changes(&old, &edited).into_string().contains("Cambia"));
        for (from, to, alarm) in [(json!({"chaos": 1}), json!({"chaos": 5}), true), (json!({"chaos": 5}), json!({"chaos": 0}), false), (json!({"ids": "ips"}), json!({"ids": "off"}), true),
            (json!({}), json!({"wan2": {"on": true, "iface": "x"}}), true), (json!({}), json!({"wan2": {"back": 90}}), false), (json!({}), json!({"ipv6": {"on": true}}), true), (json!({"ipv6": {"on": true}}), json!({}), false), (json!({}), json!({"ids": "ips"}), false), (json!({}), json!({"routing": {"on": true}}), true), (json!({}), json!({"bgp": {"asn": 65001}, "bgp_peers": [{"name": "a", "addr": "10.0.0.2", "asn": 65002}]}), true), (json!({}), json!({"offsite": {"user": "ada"}}), true), (json!({}), json!({"offsite": {"at": "05:00"}}), false), (json!({"four_eyes": true}), json!({}), true), (json!({"suricata": {"on": true, "mode": "ips"}}), json!({"suricata": {"on": true}}), true), (json!({}), json!({"suricata": {"on": true, "mode": "ips"}}), false),
            (json!({"rulesets": [{"url": "https://a.example/a.rules", "action": "drop"}]}), json!({"rulesets": []}), true), (json!({"rules": [{"action": "drop"}]}), json!({"rules": [{"action": "drop", "on": false}]}), true)] {
            assert_eq!(changes(&cfg(from), &cfg(to)).into_string().contains("Controlla bene"), alarm);
        }
    }

    #[test]
    fn numbers_and_times() {
        assert_eq!([num(0), num(999), num(1000), num(1234567)], ["0", "999", "1.000", "1.234.567"]);
        assert_eq!([bytes(0.0), bytes(1500.0), bytes(2.5e9)], ["0 B", "1,5 kB", "2,5 GB"]);
        assert_eq!([ago(1), ago(119), ago(7200)], ["1 secondo", "1 minuto", "2 ore"]);
    }

    #[test]
    fn the_menu_has_no_duplicates_and_every_grid_exists() {
        for (n, i) in pages::MENU.iter().enumerate() {
            assert!(pages::MENU[..n].iter().all(|j| j.path != i.path && j.title != i.title), "{}", i.path);
            assert!((2..=3).contains(&i.title.split(": ").count()), "{}", i.title);
            match i.show {
                Show::Grid(k) => assert_eq!(section(k).title, i.title),
                Show::Form(k, keys) => assert!(keys.iter().all(|key| section(k).fields.iter().any(|f| f.key == *key))),
                Show::Page => assert!(i.more.is_some()),
            }
        }
    }
}
