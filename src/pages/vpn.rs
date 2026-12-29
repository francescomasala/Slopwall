use crate::{audit, config::{Config, Wg}, engine::state_dir, gui::{Ctx, Pairs, Reply, ago, bytes, get, page, table}, pages::MENU, sys, wireguard};
use maud::{Html, html};
use qrcode::{Color, EcLevel, QrCode};
use serde_json::json;
use std::net::Ipv4Addr;

pub fn instances(cx: &Ctx) -> Html {
    let v = cx.e.view();
    let live = wireguard::dump();
    let rows: Vec<_> = v.draft.wg.iter().map(|w| {
        let up = live.as_ref().is_ok_and(|l| l.iter().any(|r| r.len() == 5 && r[0] == w.dev()));
        let key = wireguard::private(&w.name).and_then(|k| k.map(|k| wireguard::public(&k)).transpose());
        vec![
            html! { (w.name) }, html! { code { (w.dev()) } },
            html! { @if up { span.pass { "▶ in funzione" } } @else if !w.on { "spenta" } @else if v.running.wg.iter().all(|r| r.name != w.name || !r.on) { "non applicata" } @else { span.block { "✖ ferma" } } },
            html! { @match key { Ok(Some(k)) => code { (k) }, Ok(None) => "nasce quando applichi", Err(e) => span.block { (e) } } },
        ]
    }).collect();
    html! { section.box {
        h2 { "Chiavi pubbliche" }
        @if let Err(e) = &live { p.warn role="alert" { b { "Stato sconosciuto: " } (e) "." } }
        (table(&["Istanza", "Interfaccia", "Stato", "Chiave pubblica"], &rows))
        ul {
            li { "La chiave privata nasce qui, resta qui e nessuna pagina la mostra. È legata al nome: se rinomini l'istanza cambia, e i client vanno rifatti. Il backup della configurazione non la contiene: sta in " code { (state_dir().join("wg").display()) } "." }
            li { "Chi entra nel tunnel può usare il DNS e, se la regola finale lo permette, uscire su Internet. Per arrivare alla LAN serve una riga in " a href="/firewall/rules" { "Firewall: Regole" } "." }
            li { "Un peer con 0.0.0.0/0 può mandare di tutto, ma questo firewall continua a uscire dalla WAN." }
        }
    } }
}

/// Every peer of the running config, and whether it is there.
pub fn sessions(cx: &Ctx) -> Html {
    let cfg = cx.e.view().running;
    if cfg.wg.iter().all(|w| !w.on) {
        return html! { p.empty { b { "Nessuna istanza WireGuard accesa. " } "I tunnel si fanno prima in due, poi in galleria." } };
    }
    let live = match wireguard::dump() {
        Ok(rows) => rows,
        Err(e) => return html! { p.warn role="alert" { b { "Stato sconosciuto: " } (e) "." } },
    };
    let rows: Vec<_> = cfg.peers.iter().enumerate().filter(|(_, p)| p.on).filter_map(|(n, p)| {
        let w = cfg.wg.iter().find(|w| w.on && w.name == p.wg)?;
        let mut cells = vec![html! { (w.name) }, html! { bdi { (cfg.json["peers"][n]["name"].as_str().unwrap_or_default()) } }];
        match live.iter().find(|r| r.len() == 9 && r[0] == w.dev() && r[1] == *p.key) {
            None => cells.extend([html! { span.block { "✖ non caricato" } }, html! {}, html! {}, html! {}, html! {}]),
            Some(r) => {
                let (last, size) = (r[5].parse().unwrap_or(0), |n: &String| bytes(n.parse().unwrap_or(0.0)));
                let age = sys::now().saturating_sub(last);
                cells.extend([
                    // WireGuard makes new keys every two minutes while packets flow, and gives up after three.
                    html! { @if last == 0 { "mai visto" } @else if age < 180 { span.pass { "▶ collegato" } } @else { "silenzioso" } },
                    html! { @if last == 0 { "mai" } @else { (ago(age)) " fa" } },
                    html! { @if r[3] == "(none)" { "–" } @else { code { (r[3]) } } }, html! { (size(&r[6])) }, html! { (size(&r[7])) },
                ]);
            }
        }
        Some(cells)
    }).collect();
    table(&["Istanza", "Peer", "Stato", "Ultimo handshake", "Da dove chiama", "Ricevuti", "Inviati"], &rows)
}

pub fn status(cx: &Ctx) -> Html {
    html! { section.box {
        (sessions(cx))
        p { "Silenzioso non vuol dire rotto: senza traffico WireGuard tace, come un condomino che ha capito l'assemblea. " a href=(cx.path) { "Aggiorna" } }
    } }
}

pub fn generator(cx: &Ctx) -> Html {
    let v = cx.e.view();
    html! { section.box {
        @if v.draft.wg.is_empty() { p { b { "Prima serve un'istanza. " } a href="/vpn/wireguard/instances?edit=new" { "Creane una" } } }
        @else {
            p { "Crea le chiavi per un telefono o un portatile, lo aggiunge ai peer con il primo indirizzo libero e ti dà la configurazione da importare nell'app WireGuard." }
            form.edit method="post" {
                div.field { label for="wg" { "Istanza" } div { select id="wg" name="wg" { @for w in &v.draft.wg { option value=(w.name) { (w.name) } } } } }
                div.field { label for="name" { "Nome del dispositivo" } div { input id="name" name="name" required maxlength="60" autocomplete="off"; p.hint { "Per ritrovarlo fra i peer: «telefono di Pina»" } } }
                p.buttons { button.main name="do" value="generate" { "Genera" } }
            }
        }
    } }
}

/// The first address of the tunnel that nobody has.
fn free(cfg: &Config, w: &Wg) -> Option<Ipv4Addr> {
    // Wider networks are what a peer may send from, not its address.
    let taken: Vec<_> = cfg.peers.iter().filter(|p| p.wg == w.name).flat_map(|p| &p.ips).filter(|n| n.1 > w.addr.1).collect();
    let last = (1u64 << (32 - w.addr.1)) - 1;
    (1..last as u32).map(|n| Ipv4Addr::from(w.addr.net().0.to_bits() + n)).find(|ip| *ip != w.addr.0 && !taken.iter().any(|n| n.has(*ip)))
}

pub fn generator_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let name = get(form, "name").trim();
    if name.is_empty() {
        return Err("Dai un nome al dispositivo: fra un mese vorrai sapere di chi è".into());
    }
    let running = cx.e.view().running;
    let (ip, client) = cx.e.change(|draft| {
        let cfg = Config::new(draft)?;
        let w = cfg.wg.iter().find(|w| *w.name == *get(form, "wg")).ok_or("Questa istanza non esiste più: ricarica la pagina")?;
        let host = w.endpoint.as_ref().ok_or(format!("L'istanza «{}» non ha un nome pubblico e il client non saprebbe chi chiamare: scrivilo in VPN: WireGuard: Istanze", w.name))?;
        let server = wireguard::public(&wireguard::key(&w.name)?)?;
        let private = wireguard::new_key()?;
        let public = wireguard::public(&private)?;
        let peers = draft["peers"].as_array_mut().unwrap();
        // A double click, or a page closed too early: the device that was never applied gets the new key.
        let ip = match peers.iter_mut().find(|p| p["wg"] == *w.name && p["name"] == name) {
            Some(p) if running.json["peers"].as_array().unwrap().contains(p) => return Err(format!("C'è già un peer «{name}»: scegli un altro nome, o elimina il vecchio e applica")),
            Some(p) => { p["key"] = json!(public); p["ips"].as_str().unwrap_or_default().to_string() }
            None => {
                let ip = free(&cfg, w).ok_or(format!("Nel tunnel {} non ci sono più indirizzi liberi", w.addr))?.to_string();
                peers.push(json!({"on": true, "name": name, "wg": w.name.to_string(), "key": public, "ips": ip}));
                ip
            }
        };
        let dns = if cfg.dns.on { w.addr.0.to_string() } else { cfg.dns.upstream.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>().join(", ") };
        let client = format!("[Interface]\nPrivateKey = {private}\nAddress = {ip}/32\nDNS = {dns}\n\n[Peer]\nPublicKey = {server}\nEndpoint = {host}:{}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n", w.port);
        Ok((ip, client))
    })?;
    audit::log(&cx.who, &format!("Generate le chiavi per un peer di «{}», indirizzo {ip}", get(form, "wg")));
    let item = MENU.iter().find(|i| i.path == cx.path);
    Ok(Reply::Page(page(cx, "VPN: WireGuard: Generatore di peer", item, None, html! { section.box {
        h2 { "Configurazione di " bdi { (name) } }
        p.warn role="status" { b { "La chiave privata si vede solo adesso. " } "slopwall non la conserva: se chiudi questa pagina prima di averla copiata, rigenera." }
        p { "Il peer è nella bozza con l'indirizzo " code { (ip) } ": funziona quando applichi e confermi." }
        (qr(&client))
        pre.output tabindex="0" { (client) }
        p { "Tutto il traffico IPv4 del dispositivo passerà di qui. IPv6 no: se la sua rete ce l'ha, quello esce per conto suo." }
        p { a href=(cx.path) { "Un altro dispositivo" } }
    } })))
}

/// Dark on white whatever the theme, with the empty border scanners need.
fn qr(text: &str) -> Html {
    let Ok(code) = QrCode::with_error_correction_level(text, EcLevel::L) else { return html! { p.warn { "Configurazione troppo lunga per un QR code: copia il testo." } } };
    let (w, dots) = (code.width(), code.to_colors());
    let path: String = (0..w * w).filter(|&i| dots[i] == Color::Dark).map(|i| format!("M{} {}h1v1h-1z", i % w + 4, i / w + 4)).collect();
    html! { svg width="320" height="320" viewBox={ "0 0 " (w + 8) " " (w + 8) } role="img" aria-label="QR code della configurazione" {
        rect width="100%" height="100%" fill="#fff" {}
        path fill="#000" shape-rendering="crispEdges" d=(path) {}
    } }
}
