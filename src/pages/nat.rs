//! Every translation in one place, in the order of the chains in nft.rs: whoever changes one changes the other.
use crate::{config::{Addr, Cidr, Ports, Proto}, gui::Ctx, pages::MENU};
use maud::{Html, html};
use serde_json::Value;
use std::net::Ipv4Addr;

const WAN: &str = "Indirizzo della WAN";
const INSIDE: &str = "Reti interne";

/// Kind, original source, destination and service, translated interface, address and service, and the row it comes from.
struct Row([String; 7], Option<(&'static str, usize)>);

fn service(proto: Proto, ports: &Ports) -> String {
    let proto = match proto { Proto::Any => return "Tutti".into(), Proto::Both => "TCP e UDP".into(), p => p.to_string().to_uppercase() };
    if *ports == Ports::Any { proto } else { format!("{proto} {ports}") }
}

fn who(a: &Addr, all: &str) -> String {
    if *a == Addr::Any { all.into() } else { a.to_string() }
}

/// Before the route is chosen, and on the way out.
fn rows(cx: &Ctx) -> (Vec<Row>, Vec<Row>) {
    let c = cx.e.view().running;
    let ifaces = cx.e.ifaces(&c).unwrap_or_default();
    let toward = |ip: Ipv4Addr| ifaces.iter().find(|i| i["addr"].as_array().into_iter().flatten().filter_map(|a| a.as_str()?.parse::<Cidr>().ok()).any(|a| a.net().has(ip)))
        .and_then(|i| i["role"].as_str()).filter(|r| !r.is_empty()).map_or("Secondo le rotte".to_string(), str::to_uppercase);
    let (mut first, mut last) = (vec![], vec![]);
    for (n, f) in c.forwards.iter().enumerate().filter(|(_, f)| f.on) {
        let to = |kind: &str, src: String, dst: &str| [kind.into(), src, dst.into(), service(f.proto, &f.port), toward(f.to), f.to.to_string(), f.to_port.map_or(service(f.proto, &f.port), |p| service(f.proto, &Ports::List(vec![(p, p)])))];
        first.push(Row(to("Port forward", who(&f.src, "Tutta Internet"), "Firewall, dalla WAN"), Some(("forwards", n))));
        if c.reflection {
            first.push(Row(to("Implicita: reflection", if f.src == Addr::Any { INSIDE.into() } else { format!("{INSIDE}, solo {}", f.src) }, "Firewall, dall'interno"), Some(("forwards", n))));
        }
    }
    let all = || "Tutti".to_string();
    for (n, o) in c.onetoone.iter().enumerate().filter(|(_, o)| o.on) {
        first.push(Row(["Uno a uno, chi entra".into(), "Tutta Internet".into(), o.ext.to_string(), all(), toward(o.int), o.int.to_string(), all()], Some(("onetoone", n))));
        last.push(Row(["Uno a uno, chi esce".into(), o.int.to_string(), "Internet".into(), all(), "WAN".into(), o.ext.to_string(), all()], Some(("onetoone", n))));
    }
    for (n, o) in c.outbound.iter().enumerate().filter(|(_, o)| o.on) {
        let how = match (o.nonat, o.to) { (true, _) => "Non tradotto: tiene il suo".into(), (_, Some(ip)) => ip.to_string(), _ => WAN.into() };
        last.push(Row([if o.nonat { "Esente" } else { "In uscita" }.into(), who(&o.src, INSIDE), who(&o.dst, "Internet"), service(o.proto, &o.port), "WAN".into(), how, "La stessa".into()], Some(("outbound", n))));
    }
    last.push(Row(["Implicita".into(), INSIDE.into(), "Internet".into(), all(), "WAN".into(), WAN.into(), "La stessa".into()], None));
    if !c.tunnels().is_empty() {
        last.push(Row(["Implicita".into(), "Altre sedi, dai tunnel IPsec".into(), "Internet".into(), all(), "WAN".into(), WAN.into(), "La stessa".into()], None));
    }
    if c.reflection {
        last.push(Row(["Implicita: reflection".into(), INSIDE.into(), "Server di un port forward".into(), all(), "Quella del server".into(), "Indirizzo del firewall in quella rete".into(), "La stessa".into()], None));
    }
    (first, last)
}

pub fn page(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let (first, last) = rows(cx);
    // The numbers are those of the running rules: in the draft the same row may have moved.
    let edit = |from: Option<(&'static str, usize)>| {
        let Some((key, n)) = from else { return html! { span.none { "Sempre attiva" } } };
        let path = MENU.iter().find(|i| matches!(i.show, crate::gui::Show::Grid(k) if k == key)).map_or("", |i| i.path);
        let (row, draft) = (&v.running.json[key][n], v.draft.json[key].as_array().map_or(&[][..], Vec::as_slice));
        let name = row["name"].as_str().filter(|n| !n.is_empty());
        let label = html! { "Riga " (n + 1) @if let Some(name) = name { ": " bdi { (name) } } };
        html! { @match draft.iter().position(|r: &Value| r == row) { Some(n) => a href={ (path) "?edit=" (n) } { (label) }, None => { a href=(path) { (label) } " (cambiata nella bozza)" } } }
    };
    let list = |title: &str, rows: Vec<Row>| html! { section.box {
        h2 { (title) }
        div.scroll { table.grid.cards.plain {
            thead {
                tr { th rowspan="2" scope="col" { "N." } th rowspan="2" scope="col" { "Tipo" } th colspan="3" scope="colgroup" { "Originale" } th colspan="3" scope="colgroup" { "Tradotto" } th rowspan="2" scope="col" { "Dove si cambia" } }
                tr { @for h in ["Sorgente", "Destinazione", "Servizio", "Interfaccia", "Indirizzo", "Servizio"] { th scope="col" { (h) } } }
            }
            tbody { @for (n, Row(cells, from)) in rows.into_iter().enumerate() { tr {
                td data-label="N." { (n + 1) }
                @for (label, cell) in ["Tipo", "Originale: sorgente", "Originale: destinazione", "Originale: servizio", "Tradotto: interfaccia", "Tradotto: indirizzo", "Tradotto: servizio"].iter().zip(&cells) { td data-label=(label) { bdi { (cell) } } }
                td data-label="Dove si cambia" { (edit(from)) }
            } } }
        } }
        @if title.starts_with("1") && !v.running.forwards.iter().any(|f| f.on) && !v.running.onetoone.iter().any(|o| o.on) { p.empty { b { "Nessuna traduzione in entrata. " } "Da Internet non entra nessuno, nemmeno per chiedere un cavo." } }
    } };
    html! {
        section.box {
            p { "Sono le traduzioni in vigore adesso, nell'ordine in cui le guarda il kernel. In ognuno dei due passi vale la prima riga che corrisponde, e conta solo il primo pacchetto di una connessione: gli altri lo seguono. Le righe spente non ci sono." }
            p { "Per aggiungerne: " a href="/firewall/nat/forward?edit=new" { "port forward" } ", " a href="/firewall/nat/onetoone?edit=new" { "uno a uno" } ", " a href="/firewall/nat/outbound?edit=new" { "in uscita" } "." }
        }
        (list("1. Prima delle regole: cambia la destinazione", first))
        (list("2. Dopo le regole, in uscita: cambia la sorgente", last))
        section.box {
            h2 { "Da sapere" }
            ul {
                li { "Le " a href="/firewall/rules" { "regole" } " stanno in mezzo: vedono già la destinazione tradotta e ancora la sorgente originale." }
                li { "Un port forward fa entrare da solo chi corrisponde, a meno che una regola sulla WAN lo blocchi prima. Uno a uno no: serve una regola sulla WAN che lasci passare." }
                li { "Management non viene mai tradotta, perché non attraversa il firewall. Tra reti interne non si traduce niente, tranne con la " a href="/firewall/settings" { "NAT reflection" } "." }
                @if v.running.routing.on { li { "Una rete dietro un router vicino, imparata con " a href="/routing/status" { "BGP o OSPF" } ", segue le stesse righe: verso Internet viene tradotta come le reti interne, tra reti interne no." } }
                @if let Some(spare) = v.running.spare() { li { "«WAN» qui è quella in uso, la prima o la riserva (" (**spare) "). Uno a uno e le righe in uscita con un indirizzo scritto a mano valgono solo sulla prima: dalla riserva si esce con l'indirizzo della riserva." } }
                @if v.running.chaos > 0 { li { "Il caos è al " (v.running.chaos) " %: ogni tanto anche una connessione a un port forward viene scartata. " a href="/firewall/chaos" { "Cambialo" } } }
            }
        }
    }
}
