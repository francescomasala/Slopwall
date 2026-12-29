//! The encrypted copy that leaves the firewall: settings, password, how to open it again.
use crate::{audit, gui::{Ctx, Pairs, Reply, ago, get}, jobs, offsite::{self, account}, pages::{aliases::{start, working}, history::COPIED}, sys};
use maud::{Html, html};

pub fn page(cx: &Ctx) -> Html {
    let (v, l) = (cx.e.view(), offsite::last());
    let (c, now) = (&v.active.offsite, sys::now());
    let (url, user) = account(&v.draft);
    html! {
        section.box {
            h2 { "Ultima copia" }
            (working(cx))
            @match offsite::missing(&v.active) {
                Some(why) => p.warn { b { "Non parte niente. " } (why) "." },
                None => p { "Parte entro 15 secondi da ogni conferma, e ogni giorno alle " (format!("{:02}:{:02}", c.at / 60, c.at % 60)) ". Se non riesce, riprova da sola." },
            }
            @if let Some(why) = l.error.as_ref().filter(|_| !jobs::busy()) { p.warn role="alert" { b { "L'ultimo tentativo non è riuscito, " (ago(now.saturating_sub(l.tried))) " fa. " } bdi { (why) } "." } }
            p { @match l.good { Some(t) => { "Ultima caricata: " b { (ago(now.saturating_sub(t))) " fa" } ", " code { (l.name) } "." }, None => "Nessuna copia è mai stata caricata." } }
            form method="post" { p.buttons {
                button.main name="do" value="run" disabled[offsite::missing(&v.active).is_some()] { "Esegui adesso" } " "
                button name="do" value="download" disabled[c.recipient.is_none()] { "Scarica la copia cifrata" }
            } }
            p.hint { "Contiene la configurazione confermata, non la bozza. Ogni file ha data e ora nel nome: slopwall non cancella quelli vecchi, sul server ci pensi tu." }
        }
        section.box {
            h2 { "Password del server" }
            @if user.is_empty() || url.is_empty() { p { "Prima salva qui sopra indirizzo e utente." } } @else {
                p { @if offsite::has_password((url, user)) { b.pass { "✔ C'è. " } } @else { b { "Manca. " } } "Vale solo per l'utente " b { bdi { (user) } } " su " code { (url) } ": se cambi uno dei due va riscritta." }
                form.edit method="post" {
                    input type="hidden" name="url" value=(url);
                    input type="hidden" name="user" value=(user);
                    div.field { label for="o-password" { "Password" } div {
                        input type="password" id="o-password" name="password" maxlength="500" autocomplete="new-password";
                        p.hint { "Su Nextcloud crea una password per le app, non usare quella con cui entri. Vuota = dimentica quella che c'è" }
                    } }
                    p.buttons { button name="do" value="password" { "Salva la password" } }
                }
                p.hint { "Resta in un file che legge solo root. Non passa dalla bozza: non è nella configurazione, nei backup, nello storico, e l'agente non la vede." }
            }
        }
        section.box {
            h2 { "Fare la chiave" }
            p { "Su un altro computer, non qui. Serve il programma " a href="https://age-encryption.org" rel="noreferrer" { "age" } "." }
            pre.output tabindex="0" { "age-keygen -o chiave-slopwall.txt" }
            p { "Stampa la chiave pubblica, quella che inizia con " code { "age1" } ": copiala nel primo campo di questa pagina, poi applica e conferma. Il file invece è la chiave privata e sul firewall non deve arrivare mai." }
            p.warn { b { "Fai una seconda copia di quel file e mettila al sicuro. " } "Se lo perdi, le copie non le apre più nessuno." }
        }
        section.box {
            h2 { "Ripristinare" }
            ol {
                li { "Scarica dal server la copia che ti serve, sul computer dove tieni la chiave privata." }
                li { "Aprila:" pre.output tabindex="0" { "age -d -i chiave-slopwall.txt -o copia.json slopwall-DATA-ORA.json.age" } }
                li { "Incolla il testo di " code { "copia.json" } " in " a href="/system/config/backup" { "Backup: Ripristina" } ", controlla cosa cambia, applica e conferma." }
                li { "Cancella " code { "copia.json" } ": quella è in chiaro." }
            }
            p { "Fai la prova adesso, non il giorno in cui ti serve. Su una macchina nuova vanno rifatte le chiavi private di WireGuard, la chiave dell'agente AI e questa password: non sono nella copia." }
        }
    }
}

pub fn post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let v = cx.e.view();
    match get(form, "do") {
        "run" => match offsite::missing(&v.active) {
            Some(why) => Err(why.into()),
            None => start(cx, jobs::OFFSITE),
        },
        "download" => {
            let key = v.active.offsite.recipient.as_ref().ok_or("Nella configurazione confermata manca la chiave pubblica")?;
            let file = offsite::encrypt(&v.active, key)?;
            audit::log(&cx.who, COPIED);
            Ok(Reply::File(offsite::name(), file))
        }
        "password" => {
            // The address the person saw: a proposal may have changed the draft since then.
            let to = (get(form, "url"), get(form, "user"));
            if to != account(&v.draft) || to.1.is_empty() {
                return Err("Indirizzo o utente sono cambiati mentre scrivevi: guardali, poi riscrivi la password".into());
            }
            offsite::set_password(to, get(form, "password"), account(&v.active))?;
            audit::log(&cx.who, &format!("{} la password della copia esterna per {}", if get(form, "password").is_empty() { "Tolta" } else { "Salvata" }, to.0));
            Ok(Reply::Go(cx.path.clone()))
        }
        _ => Err("Questo pulsante non esiste".into()),
    }
}
