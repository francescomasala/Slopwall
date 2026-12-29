//! Slop Score: a number that means nothing, out of the config that runs and the days it was confirmed. It says so.
use crate::{chain, config::Config, engine::state_dir, gui::{Ctx, table}, sys};
use maud::{Html, html};

/// What it is for, the points it can give, whether it gives them.
type Item = (&'static str, u32, bool);

/// `hours`: of the day, one for each confirmed config.
fn items(c: &Config, hours: &[usize]) -> Vec<Item> {
    let rows = |key: &str| c.json[key].as_array().cloned().unwrap_or_default();
    let names: Vec<String> = ["rules", "forwards", "aliases", "networks", "wg", "peers"].iter().flat_map(|k| rows(k)).map(|r| r["name"].as_str().unwrap_or_default().to_lowercase()).collect();
    let rules = rows("rules");
    vec![
        ("Il caos è acceso: ogni tanto decide il dado", 15, c.chaos > 0),
        ("Almeno una configurazione è in blockchain, come chiedeva nessuno", 10, !hours.is_empty()),
        ("Dieci blocchi nella SlopChain: ormai è un ecosistema", 10, hours.len() >= 10),
        ("Una conferma tra mezzanotte e le sei: decisione presa a mente fresca", 15, hours.iter().any(|h| *h < 6)),
        ("Suricata legge regole scritte da sconosciuti", 10, c.suricata.on),
        ("Qualcosa si chiama test, prova, tmp o pippo, ed è in produzione", 10, names.iter().any(|n| ["test", "prova", "tmp", "pippo"].iter().any(|w| n.contains(w)))),
        ("Una regola spenta che nessuno osa cancellare", 10, rules.iter().any(|r| r["on"] == false)),
        ("Una regola senza descrizione: chi deve sapere, sa", 5, rules.iter().any(|r| r["name"] == "")),
        ("Più di dieci regole: nessuno le rilegge più", 5, rules.len() > 10),
        ("WireGuard: un tunnel verso casa per controllare il tunnel verso casa", 5, c.wg.iter().any(|w| w.on)),
        ("Quattro occhi, due dei quali chiusi", 5, c.four_eyes),
    ]
}

fn total(items: &[Item]) -> u32 {
    items.iter().filter(|i| i.2).map(|i| i.1).sum()
}

fn title(score: u32) -> &'static str {
    match score {
        0..20 => "Persona Seria, purtroppo",
        20..40 => "Apprendista Sloppatore",
        40..60 => "Sloppatore Semplice",
        60..80 => "Architetto di Soluzioni Discutibili",
        80..100 => "Chief Slop Officer",
        _ => "Slop Assoluto, con lode e abbraccio della commissione",
    }
}

fn now(cx: &Ctx) -> Vec<Item> {
    let hours: Vec<_> = chain::read(&state_dir()).blocks.iter().map(|b| sys::weekday_minute(b.time).1 as usize / 60).collect();
    items(&cx.e.view().running, &hours)
}

pub fn score(cx: &Ctx) -> u32 {
    total(&now(cx))
}

pub fn page(cx: &Ctx) -> Html {
    let items = now(cx);
    let score = total(&items);
    html! {
        section.box {
            p.warn { b { "Questo numero non dice se la rete è sicura. " } "Misura solo quanto è sloppata: un voto alto non è un merito e uno basso non è un difetto. Per le cose serie c'è " a href="/system/compliance" { "la pagina ISO 27001" } "." }
        }
        section.box.diploma {
            p.stars aria-hidden="true" { "✨ 🚀 ✨" }
            h2 { "Certificato di Slop" }
            p { "La commissione, riunita davanti alla macchinetta del mate, attesta che il firewall" }
            p.honor { bdi { (std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim()) } }
            p { "ha ottenuto il punteggio di" }
            p.score { b { (score) } "/100" }
            p { "e può fregiarsi del titolo di" }
            p.honor { (title(score)) }
            p.count { "Rilasciato il " (sys::date(sys::now())) ". Valido fino alla prossima conferma. Firmato: mio cugino, che ci capisce. Valore legale: zero, come quello di mercato." }
        }
        section.box {
            h2 { "Come si arriva a cento" }
            (table(&["", "Perché", "Punti"], &items.iter().map(|(why, n, got)| vec![html! { @if *got { span.pass { "✔ preso" } } @else { span.none { "manca" } } }, html! { (why) }, html! { @if *got { b { (n) } } @else { "0 su " (n) } }]).collect::<Vec<_>>()))
            p.hint { "Con la stampa del browser esce solo il certificato, da appendere in assembly." }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn from_nothing_to_a_hundred() {
        let cfg = |j| Config::new(&j).unwrap();
        let dull = items(&cfg(json!({"chaos": 0, "rules": []})), &[]);
        assert_eq!((total(&dull), dull.iter().map(|i| i.1).sum::<u32>()), (0, 100));
        let mut rules = vec![json!({"on": false, "name": "Test del 2019", "action": "drop"})];
        rules.resize(11, json!({"action": "drop"}));
        let all = items(&cfg(json!({"chaos": 1, "four_eyes": true, "rules": rules, "suricata": {"on": true}, "wg": [{"name": "casa", "addr": "10.40.0.1/24"}]})), &[3; 10]);
        assert_eq!((total(&all), title(total(&all))), (100, title(100)), "{all:?}");
    }
}
