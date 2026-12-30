use crate::{agent, audit, engine::Engine, gui::{Ctx, Pairs, Reply, ago, frame, get, table}, memes, sys, tools::Daemon};
use maud::{Html, html};
use serde_json::Value;
use std::{sync::{Arc, Mutex}, thread};

/// The last question, and its answer when there is one.
struct Run {
    who: String,
    asked: String,
    since: u64,
    answer: Option<Result<String, String>>,
}

static LAST: Mutex<Option<Run>> = Mutex::new(None);

/// What the agent can touch: the draft, in the name of who asked.
struct Draft(Arc<Engine>, String);

impl Daemon for Draft {
    fn state(&self) -> Result<Value, String> {
        self.0.status()
    }
    fn propose(&self, sections: &Value) -> Result<(), String> {
        self.0.propose(&self.1, sections)
    }
}

const SET_KEY: &str = "sudo install -D -m600 /dev/stdin /etc/credstore/slopwall.api-key\nsudo systemctl restart slopwall-gui";

pub fn agent(cx: &Ctx) -> Html {
    let s = &cx.e.settings;
    html! {
        section.box {
            @if agent::has_key() {
                form.edit method="post" {
                    div.field {
                        label for="f-text" { "Cosa vuoi cambiare?" }
                        div {
                            textarea id="f-text" name="text" rows="4" maxlength="2000" required placeholder="Blocca la stampante dalle 22 alle 7" {}
                            p.hint { "Puoi anche fare una domanda. L'agente scrive solo nella bozza: applichi e confermi tu" }
                        }
                    }
                    p.buttons { button.main name="do" value="ask" { "✨ Chiedi all'agente" } }
                }
            } @else {
                p.warn { b { "Manca la chiave dell'API di Claude. " } "Creane una nella Console di Claude (si paga a consumo), poi sul firewall:" }
                pre.output tabindex="0" { (SET_KEY) }
                p { "Il primo comando aspetta la chiave: incollala, premi Invio, poi Ctrl+D. Così non resta nella cronologia della shell. Il file lo legge solo root, e systemd lo passa a slopwall quando parte." }
            }
            p { b { "Cosa esce di casa. " } "A ogni richiesta la configurazione, lo stato della rete e i nomi dei dispositivi della LAN vengono inviati all'API di Claude (" code { (s.api_url) } ", modello " code { (s.model) } "). "
                "Le chiavi private di WireGuard, quelle precondivise di IPsec, le password di BGP, le chiavi di OSPF, la password della copia esterna e i token delle notifiche non sono nella configurazione e non partono. Il nome di un argomento ntfy sì. Se l'indirizzo di una lista contiene una password, parte anche quella." }
        }
        section.box { h2 { "Risposta" } (frame("agent", "mid")) }
    }
}

pub fn agent_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let asked = get(form, "text").trim().to_string();
    if asked.is_empty() {
        return Err("Scrivi prima cosa vuoi cambiare".into());
    }
    if !agent::has_key() {
        return Err("Manca la chiave dell'API di Claude: qui sotto c'è scritto come aggiungerla".into());
    }
    let mut last = LAST.lock().unwrap();
    if last.as_ref().is_some_and(|r| r.answer.is_none()) {
        return Err("L'agente sta già lavorando a un'altra richiesta: aspetta la risposta".into());
    }
    audit::log(&cx.who, &format!("Chiesto all'agente: {}", asked.chars().filter(|c| !c.is_control()).take(200).collect::<String>()));
    *last = Some(Run { who: cx.who.clone(), asked: asked.clone(), since: sys::now(), answer: None });
    let draft = Draft(cx.e.clone(), format!("{} (agente)", cx.who));
    thread::spawn(move || {
        let answer = agent::run(&draft.0.settings.model, &draft.0.settings.api_url, &asked, &draft);
        LAST.lock().unwrap().as_mut().unwrap().answer = Some(answer);
    });
    Ok(Reply::Go(cx.path.clone()))
}

pub fn agent_live(cx: &Ctx) -> Html {
    let last = LAST.lock().unwrap();
    let Some(run) = &*last else { return html! { p { b { "Nessuna domanda finora. " } "L'agente fissa un cavo e la chiama formazione." } } };
    let cut = |s: &str| s.chars().take(2000).collect::<String>();
    let v = cx.e.view();
    html! {
        p { b { (run.who) } " ha chiesto: " bdi { (cut(&run.asked)) } }
        @if let Some(answer) = &run.answer {
            p { b { "Risposta scritta da un'AI. " } "Può essere sbagliata: fa fede solo l'elenco delle modifiche." }
            @match answer {
                Ok(text) => blockquote { @for line in cut(text).lines() { p { (line) } } },
                Err(why) => p.warn { b { "Non riuscito. " } (cut(why)) },
            }
            @if v.draft == v.running { p { "La bozza è uguale a quello che gira: niente da applicare." } }
            // Another page: a link to the one around this frame would only scroll.
            @else { p { a href="/#banner" target="_top" { "Guarda cosa cambia" } ". Il firewall è ancora quello di prima." } }
        } @else {
            p { b { "L'agente lavora da " (ago(sys::now().saturating_sub(run.since))) ". " } (memes::pick(memes::AGENT)) "." }
        }
    }
}

pub fn mcp(_cx: &Ctx) -> Html {
    let row = |name: &str, does: &str| vec![html! { code { (name) } }, html! { (does) }];
    html! {
        section.box {
            p { "Collega Claude Code, o un altro client MCP, al firewall. Legge e propone, passando da SSH. Dal tuo computer:" }
            pre.output tabindex="0" { "claude mcp add slopwall -- ssh admin@192.168.99.1 slopwall mcp" }
            p { "Cambia utente e indirizzo se i tuoi sono diversi. Poi chiedigli qualcosa, e guarda la bozza qui prima di applicarla." }
            (table(&["Strumento", "Cosa fa"], &[
                row("get_status", "Legge interfacce, contatori, lease, ban e allarmi"),
                row("get_config", "Legge la configurazione in uso e la bozza"),
                row("propose_config", "Scrive nella bozza. Applicare, confermare e annullare non esistono: quello lo fa una persona, qui"),
            ]))
            p { b { "Cosa esce di casa. " } "Quello che legge, nomi dei dispositivi della LAN compresi, arriva al modello del tuo client." }
        }
        section.box {
            h2 { "Dagli una chiave SSH tutta sua" }
            p { "Con la tua chiave, il programma che la usa può aprire una shell sul firewall e fare tutto quello che puoi fare tu, " b { "anche applicare" } ". Con questa può solo avviare " code { "slopwall mcp" } "." }
            ol {
                li { "Sul tuo computer, crea la chiave:" pre.output tabindex="0" { "ssh-keygen -t ed25519 -N '' -f ~/.ssh/slopwall-mcp" } }
                li { "Sul firewall, aggiungi questa riga a " code { "~/.ssh/authorized_keys" } " (su NixOS anche in " code { "users.users.admin.openssh.authorizedKeys.keys" } "), con il contenuto di " code { "slopwall-mcp.pub" } " al posto dei puntini:"
                    pre.output tabindex="0" { "restrict,command=\"slopwall mcp\" ssh-ed25519 AAAA..." } }
                li { "Collega il client con quella chiave e nessun'altra:" pre.output tabindex="0" { "claude mcp add slopwall -- ssh -i ~/.ssh/slopwall-mcp -o IdentitiesOnly=yes admin@192.168.99.1 slopwall mcp" } }
            }
        }
    }
}
