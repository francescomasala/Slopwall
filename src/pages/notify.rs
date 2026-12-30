use crate::{audit, config::{Notify, Via}, engine::{View, tag}, gui::{Ctx, Pairs, Reply, ago, get, table}, notify, sys};
use maud::{Html, html};

/// Rows of the draft with their fingerprint: a test must go where the page said.
fn rows(v: &View) -> Vec<(String, &Notify)> {
    v.draft.json["notify"].as_array().into_iter().flatten().map(tag).zip(&v.draft.notify).collect()
}

pub fn page(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let rows = rows(&v);
    let list: Vec<_> = rows.iter().map(|(tag, r)| {
        let (waiting, last) = notify::state(r);
        vec![
            html! { bdi { (r.url) } @if let Some(room) = &r.room { @if r.kind == Via::Matrix { " " bdi { (room) } } } },
            html! { @match notify::token(&r.url) { Ok(Some(_)) => "c'è", Ok(None) if r.kind == Via::Ntfy => "nessuno", Ok(None) => span.block { "✖ manca" }, Err(e) => span.block { (e) } } },
            html! { @match last { None => "mai", Some((at, how)) => { (ago(sys::now().saturating_sub(at))) " fa: " @match how { Ok(()) => span.pass { "▶ riuscito" }, Err(e) => span.block { "✖ " (e) } } } } },
            html! { @if !r.on { "spenta" } @else if !v.active.notify.contains(r) { "non confermata" } @else { (waiting) } },
            html! { button name="do" value={ "test:" (tag) } { "Manda una prova" } },
        ]
    }).collect();
    html! {
        section.box {
            h2 { "Come va" }
            form method="post" action=(cx.path) { (table(&["Destinazione", "Token", "Ultimo invio", "Righe in attesa", "Prova"], &list)) }
            p.hint { "Partono solo le righe confermate, al massimo un messaggio al minuto per destinazione. Se il server non risponde si riprova per circa cinque ore, poi il messaggio si perde. Si perde anche quello che aspetta quando il servizio si riavvia." }
        }
        @if !rows.is_empty() { section.box {
            h2 { "Token" }
            form.edit method="post" action=(cx.path) {
                div.field { label for="n-url" { "Destinazione" } div { select id="n-url" name="url" { @for (_, r) in &rows { option value=(r.url) { (r.url) } } } } }
                div.field { label for="n-token" { "Token" } div {
                    input id="n-token" name="token" type="password" autocomplete="off" spellcheck="false";
                    p.hint { "Matrix lo vuole sempre: usa un utente fatto apposta. ntfy solo per gli argomenti protetti" }
                } }
                p.buttons { button.main name="do" value="token" { "Salva il token" } " " button name="do" value="forget" { "Dimentica il token" } }
            }
            p { "Il token vale subito, senza applicare. Resta su questo firewall: non è nella configurazione, nel backup o nel registro, l'agente AI non lo vede e nessuna pagina lo mostra. È legato all'indirizzo: se lo cambi, o togli la riga, il token va riscritto." }
        } }
        section.box {
            h2 { "Cosa esce, e verso chi" }
            p { "Ogni destinazione accesa riceve data e ora più queste righe, solo quelle scelte:" }
            ul {
                li { b { "Problemi: " } "quale parte non va e quando torna a posto, per esempio «Suricata» o «Disco quasi pieno». I dettagli restano nel cruscotto." }
                li { b { "Regole applicate: " } "il nome utente di chi ha applicato, non cosa è cambiato." }
                li { b { "Regole non confermate: " } "che sono tornate quelle di prima." }
                li { b { "Indirizzi bannati: " } "gli indirizzi IP, al massimo cinque per volta e poi il numero." }
                li { b { "WAN persa e tornata: " } "si legge quando torna, a meno che il server sia in casa. Guarda il cavo e l'indirizzo: se il provider si ferma dietro il suo router se ne accorge solo con la " a href="/interfaces/wan2" { "WAN di riserva" } " accesa, e allora dice anche quando si passa dall'una all'altra." }
            }
            p { "Nomi dei dispositivi, righe di log e configurazione non partono mai. Chi gestisce il server legge i messaggi e vede il tuo indirizzo pubblico. In una stanza Matrix cifrata arrivano in chiaro." }
            p.warn { b { "Su un server ntfy pubblico il nome dell'argomento è la password: " } "chi lo indovina legge tutto e può scriverti messaggi falsi. Il nome sta nella configurazione, quindi lo vede anche l'agente AI. Con un indirizzo http:// messaggi e token viaggiano in chiaro." }
        }
    }
}

pub fn post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let v = cx.e.view();
    let (rows, what) = (rows(&v), get(form, "do"));
    if let Some(seen) = what.strip_prefix("test:") {
        let (_, row) = rows.iter().find(|r| r.0 == seen).ok_or("Questa riga è cambiata nel frattempo: guarda l'elenco aggiornato")?;
        notify::test(&cx.who, row)?;
    } else {
        let token = match what {
            "token" if get(form, "token").trim().is_empty() => return Err("Scrivi prima il token".into()),
            "token" => get(form, "token").trim(),
            "forget" => "",
            _ => return Err("Questo pulsante non esiste".into()),
        };
        let (_, row) = rows.iter().find(|r| *r.1.url == *get(form, "url")).ok_or("Questa destinazione non c'è più: ricarica la pagina")?;
        notify::set_token(&row.url, token)?;
        audit::log(&cx.who, &format!("Token delle notifiche per {}: {}", notify::host(row), if token.is_empty() { "tolto" } else { "salvato" }));
    }
    Ok(Reply::Go(cx.path.clone()))
}
