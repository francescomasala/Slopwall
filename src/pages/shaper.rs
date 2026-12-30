use crate::{gui::{Ctx, bytes, num, table}, shaper::{ROOT, classes, wanted}};
use maud::{Html, html};

pub fn status(cx: &Ctx) -> Html {
    let (cfg, s) = (cx.e.view().running, &cx.e.settings);
    let (want, wans) = (wanted(&cfg, s), cfg.wans(s));
    let (mut rows, mut errors, mut plain) = (vec![], vec![], false);
    for (dev, pipes) in &want {
        let found = classes(dev).unwrap_or_else(|e| { errors.push(e); Default::default() });
        for n in pipes.keys() {
            let mut row = vec![html! { b { (cfg.pipes[n - 1].name) } }, html! { @if wans.contains(dev) { "Upload" } @else { "Download" } }, html! { code { (dev) } }];
            match found.get(n) {
                Some(c) => {
                    plain |= !c.fq_codel;
                    row.extend([html! { (num(c.mbit.into())) " Mbit/s" }, html! { (bytes(c.bytes as f64)) }, html! { (num(c.packets)) }, html! { (num(c.drops)) }, html! { (num(c.queued)) },
                        html! { code { (ROOT) (format!("{n:x}")) } }, html! { @if c.fq_codel { "fq_codel" } @else { "semplice" } }]);
                }
                None => {
                    row.push(html! { span.block { "Non attivo" } });
                    row.extend((0..6).map(|_| html! { "–" }));
                }
            }
            rows.push(row);
        }
    }
    let idle: Vec<_> = cfg.pipes.iter().enumerate().filter(|(i, _)| want.values().all(|p| !p.contains_key(&(i + 1)))).map(|(_, p)| p.name.to_string()).collect();
    let shared = (1..=cfg.pipes.len()).any(|n| want.iter().filter(|(dev, p)| !wans.contains(dev) && p.contains_key(&n)).count() > 1);
    html! {
        section.box {
            h2 { "Tubi in funzione" }
            @for e in &errors { p.warn role="alert" { b { "Dati mancanti. " } (e) } }
            (table(&["Tubo", "Verso", "Interfaccia", "Limite", "Passati", "Pacchetti", "Scartati", "In coda", "Classe", "Coda"], &rows))
            @if rows.is_empty() { p { "Nessun limite: tutto il traffico va alla velocità che trova. Servono un " a href="/firewall/shaper/pipes" { "tubo" } " e una " a href="/firewall/shaper/rules" { "regola" } " che ci mandi il traffico." } }
            @if !idle.is_empty() { p { "Tubi che nessuna regola attiva usa: " b { (idle.join(", ")) } "." } }
            @if plain { p.warn { b { "Manca fq_codel in questo kernel. " } "I limiti funzionano, ma con una coda semplice: quando un tubo è pieno chi ci passa aspetta di più." } }
            @if shared { p.warn { b { "Un tubo serve più reti interne. " } "L'upload è in comune, il download no: ogni rete ha per sé tutto quello del tubo." } }
            p.hint { "Contano dall'ultima modifica dei tubi. Qualche pacchetto scartato è normale: è così che chi spedisce capisce di rallentare. Quello che nessuna regola cattura non passa di qui e non ha limiti." }
            p.hint { "L'idraulico è passato: i tubi tengono, la pressione è tutta psicologica." }
        }
    }
}
