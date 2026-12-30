//! The packet tracer page. The packet is in the address of the page, so a trace can be linked: every field is parsed into its type,
//! and nothing goes on the wire.
use super::diag::{choice, field, ifaces, text};
use crate::{config::{Config, Ids, Mac as Address, section}, gui::{Ctx, Pairs, describe, get, table}, memes, nflog::Entry, nft, pages::fwlog::{at, enc}, routing, tracer::{self, Act, Kernel, Mac, Packet, Trace}};
use maud::{Html, html};
use std::net::Ipv4Addr;

pub const PATH: &str = "/firewall/diag/tracer";

/// The tracer filled in with a packet of the log. Nothing for what it cannot answer: IPv6, other protocols, fragments.
pub fn link(e: &Entry) -> Html {
    let proto = match e.proto { 1 => "icmp", 6 => "tcp", 17 => "udp", _ => "" };
    let port = |p: Option<u16>| p.map_or(String::new(), |p| p.to_string());
    html! { @if !proto.is_empty() && !e.iif.is_empty() && e.src.is_ipv4() && (proto == "icmp" || e.dport.is_some()) {
        a href={ (PATH) "?" ([("iface", &e.iif), ("proto", &proto.to_string()), ("src", &e.src.to_string()), ("sport", &port(e.sport)), ("dst", &e.dst.to_string()), ("dport", &port(e.dport))].map(|(k, v)| format!("{k}={}", enc(v))).join("&")) }
            target="_top" title="Rifai la strada di questo pacchetto con le regole di adesso" { "🧭 Traccia" }
    } }
}

fn form(cx: &Ctx, q: &Pairs) -> Html {
    let list: Vec<_> = ifaces(cx).into_iter().map(|(name, dev)| (format!("{} ({dev})", name.to_uppercase()), name)).collect();
    let port = |id, label| field(id, label, "", html! { input type="number" id=(id) name=(id) value=(get(q, id)) min="1" max="65535"; });
    html! { section.box {
        p { "Scrivi un pacchetto e guarda dove finirebbe, tappa per tappa, e chi lo decide. " b { "Non parte niente sulla rete. " } "Vale per le connessioni nuove: quelle già aperte passano senza rifare la strada." }
        form.edit method="get" action=(PATH) {
            (choice(q, "iface", "Entra da", &list.iter().map(|(text, name)| (name.as_str(), text.as_str())).collect::<Vec<_>>()))
            (choice(q, "proto", "Protocollo", &[("tcp", "TCP"), ("udp", "UDP"), ("icmp", "ICMP (ping)")]))
            (text(q, "src", "Mittente", "Un indirizzo IPv4"))
            (port("sport", "Porta del mittente"))
            (text(q, "dst", "Destinazione", "Un indirizzo IPv4. Per un port forward è quello pubblico del firewall"))
            (port("dport", "Porta di destinazione"))
            (text(q, "mac", "MAC del mittente", "Serve solo se una regola usa un alias MAC. Vuoto: quello che il firewall conosce già"))
            (choice(q, "rules", "Regole", &[("running", "In funzione"), ("draft", "Bozza")]))
            p.buttons { button.main { "Traccia" } }
        }
    } }
}

fn packet(cx: &Ctx, q: &Pairs) -> Result<Packet, String> {
    let shown = |key| get(q, key).trim().chars().take(60).collect::<String>();
    let ip = |key, label: &str| shown(key).parse::<Ipv4Addr>().map_err(|_| format!("{label}: «{}» non va bene, serve un indirizzo IPv4", shown(key)));
    let iif = ifaces(cx).into_iter().find(|i| i.0 == get(q, "iface")).map(|i| i.1).ok_or("Entra da: scegli una voce dell'elenco")?;
    let proto = ["tcp", "udp", "icmp"].into_iter().find(|p| *p == get(q, "proto")).ok_or("Protocollo: scegli una voce dell'elenco")?;
    let port = |key, label: &str| if proto == "icmp" { Ok(0) } else { shown(key).parse().ok().filter(|p| *p > 0).ok_or(format!("{label}: serve un numero da 1 a 65535")) };
    let (src, dst) = (ip("src", "Mittente")?, ip("dst", "Destinazione")?);
    if dst.is_multicast() || dst.is_broadcast() || dst.octets()[0] == 0 || src.octets()[0] == 0 {
        return Err("Qui si prova un pacchetto da una macchina a un'altra: niente multicast, broadcast o indirizzi che cominciano per 0".into());
    }
    let mac = match shown("mac").as_str() {
        "" => Mac::Unknown,
        mac => Mac::Is(mac.to_ascii_lowercase().replace('-', ":").parse::<Address>().map_err(|()| "MAC del mittente: serve un MAC tipo 02:1a:4b:00:7e:11")?.to_string()),
    };
    Ok(Packet { iif, proto, src, sport: port("sport", "Porta del mittente")?, dst, dport: port("dport", "Porta di destinazione")?, mac })
}

#[derive(Clone, Copy, PartialEq)]
enum Sign { Yes, No, Dice, Off, Never }

/// Name, sign, reason, where it is decided.
type Stage = (&'static str, Sign, Html, Option<(String, &'static str)>);

/// The sign on its piece of road. The shape says the same as the colour.
fn draw(sign: Sign) -> Html {
    let (class, label, shape) = match sign {
        Sign::Yes => ("yes", "Passa", html! { circle cx="24" cy="24" r="17" {} path d="M15 25l6 7 12-15" {} }),
        Sign::No => ("no", "Fermato", html! { path d="M16 6h16l10 10v16l-10 10h-16l-10-10v-16z" {} path d="M17 17l14 14M31 17l-14 14" {} }),
        Sign::Dice => ("dice", "Dipende", html! { rect x="8" y="8" width="32" height="32" rx="6" transform="rotate(-8 24 24)" {} path d="M17 18h.1M31 16h.1M24 24h.1M18 32h.1M32 30h.1" {} }),
        Sign::Off => ("off", "Non c'entra", html! { circle cx="24" cy="24" r="12" {} path d="M19 24h10" {} }),
        Sign::Never => ("never", "Non ci arriva", html! { circle cx="24" cy="24" r="7" {} }),
    };
    html! { svg.stage.(class) viewBox="0 0 48 48" preserveAspectRatio="xMinYMid" role="img" aria-label=(label) { line x1="-10" y1="24" x2="2000" y2="24" {} (shape) } }
}

fn times(n: u32) -> String {
    format!("{n} {} su 100", if n == 1 { "volta" } else { "volte" })
}

struct Reasons<'a> { cfg: &'a Config, draft: &'a Config, wans: Vec<String> }

impl Reasons<'_> {
    /// The row on its page. The pages show the draft, where it may be somewhere else or gone.
    fn row(&self, key: &str, path: &str, n: usize) -> String {
        let at = self.draft.json[key].as_array().and_then(|l| if l.get(n) == self.cfg.json[key].get(n) { Some(n) } else { l.iter().position(|r| *r == self.cfg.json[key][n]) });
        at.map_or(path.into(), |n| format!("{path}#r{n}"))
    }

    fn numbered(&self, id: &str, letter: char, key: &'static str, path: &'static str, what: &str) -> Option<(Html, Option<(String, &'static str)>)> {
        let n: usize = id.strip_prefix(letter)?.parse().ok()?;
        let row = self.cfg.json[key].get(n)?;
        Some((html! { (what) " " b { (n + 1) } ": " (describe(section(key), row)) "." }, Some((self.row(key, path, n), "Vai alla riga"))))
    }

    /// Who gave the verdict of the rules.
    fn rule(&self, t: &Trace, p: &Packet) -> (Html, Option<(String, &'static str)>) {
        let id = t.verdict.1.as_str();
        if let Some(found) = self.numbered(id, 'r', "rules", "/firewall/rules", "Decide la regola") {
            return (html! { (found.0) @if let Some(s) = id[1..].parse::<usize>().ok().and_then(|n| self.cfg.rules[n].schedule.as_ref()) { " Adesso è nel suo orario, «" (**s) "»." } }, found.1);
        }
        let settings = || Some(("/firewall/settings".to_string(), "Impostazioni"));
        if let Some(name) = id.strip_prefix("wg_") {
            let n = self.cfg.wg.iter().position(|w| *w.name == *name).unwrap_or(0);
            return (html! { "È la porta della VPN «" (name) "», che da Internet è aperta." }, Some((self.row("wg", "/vpn/wireguard/instances", n), "Vai alla riga")));
        }
        if let Some(name) = id.strip_prefix("default").map(|n| n.trim_start_matches('_')) {
            let place = |key: &str, path: &str, n: usize| Some((self.row(key, path, n), "Vai alla riga"));
            let to = match (self.cfg.networks.iter().position(|n| *n.name == *name), self.cfg.wg.iter().position(|w| *w.name == *name)) {
                (Some(n), _) => place("networks", "/interfaces/networks", n),
                (_, Some(n)) => place("wg", "/vpn/wireguard/instances", n),
                _ => settings(),
            };
            return (html! { "Nessuna regola corrisponde: vale la regola finale della rete " b { (if name.is_empty() { "lan" } else { name }.to_uppercase()) } "." }, to);
        }
        let rules = Some(("/firewall/rules".to_string(), "Regole"));
        match id {
            "wan_drop" => (html! { "Nessuna regola lo fa entrare, e da Internet quello che nessuno ha chiesto si ferma." }, rules),
            "honeypot" => (html! { "Nessuna regola lo fa entrare, e la " b { "porta " (p.dport) " è una trappola" } "." @if t.bans { " Con IPS il mittente viene bandito per " (self.cfg.ban_minutes) " minuti." } @else { " Con IDS si registra e basta." } }, Some(("/services/ids".into(), "Porte trappola"))),
            "inside_drop" => (html! { "Le reti interne si parlano solo se una regola nomina la destinazione, e qui non c'è." }, rules),
            "forwarded" => (html! { "Nessuna regola lo ferma, e il port forward basta per entrare." }, None),
            "ipsec" => (html! { "Viene dall'altra sede di un tunnel IPsec, e su questa porta si mettono d'accordo." }, Some(("/vpn/ipsec/tunnels".into(), "Tunnel"))),
            "ipsec_leak" => (html! { "È per l'altra sede di un tunnel IPsec, ma il tunnel non c'è: uscire in chiaro su Internet non può." }, Some(("/vpn/ipsec/status".into(), "Stato"))),
            "bgp" => (html! { "È un vicino BGP, e questa porta è aperta solo per lui." }, Some(("/routing/bgp/neighbors".into(), "Vicini"))),
            "ssh" => (html! { "SSH dalla rete di management entra sempre, prima di ogni altro controllo." }, None),
            "dhcp" => (html! { "Le richieste DHCP dalle reti interne entrano sempre." }, None),
            "ping" => (html! { "Al ping il firewall risponde sempre. Le regole per il firewall vengono dopo, quindi non lo fermano." }, None),
            "dns" => (html! { "Le domande DNS dalle reti interne entrano, se nessuna regola le ferma." }, None),
            "mgmt" => (html! { "La rete di management non si attraversa, né per entrare né per uscire." }, None),
            _ => (html! { "È diretto al firewall, e nessuna regola apre questa porta." }, rules),
        }
    }

    fn stages(&self, p: &Packet, t: &Trace, name: &dyn Fn(&str) -> String) -> Vec<Stage> {
        use Sign::*;
        let cfg = self.cfg;
        let id = t.verdict.1.as_str();
        let mut out: Vec<Stage> = vec![];

        let changed = t.dst != (p.dst, p.dport);
        out.push(match &t.dnat {
            Some(rule) => {
                let (why, to) = self.numbered(rule, 'f', "forwards", "/firewall/nat/forward", "Riga").or_else(|| self.numbered(rule, 'b', "onetoone", "/firewall/nat/onetoone", "NAT uno a uno, riga")).unwrap_or_default();
                ("Port forward e NAT uno a uno", Yes, html! { (why) @if changed { " La destinazione diventa " b { (at(t.dst.0.into(), (p.proto != "icmp").then_some(t.dst.1))) } "." } }, to)
            }
            None => ("Port forward e NAT uno a uno", Off, html! { "Nessuna riga corrisponde: la destinazione resta quella." }, None),
        });

        let site = |dev: &str| cfg.tunnels().iter().any(|i| i.1 == dev);
        let way = match &t.way {
            Err(why) => {
                let why = if why == tracer::NO_PEER { if site(&p.iif) { html! { "IPsec lo scarta appena arriva: in " (name(&p.iif)) " non è previsto traffico da " b { (p.src) } " a " (p.dst) "." } } else { html! { "WireGuard lo scarta appena arriva: in " (name(&p.iif)) " nessun peer può avere l'indirizzo " b { (p.src) } "." } } }
                    else if why.contains("nreachable") || why.contains("No route") { html! { "Nessuna rotta porta a " (t.dst.0) "." } }
                    else if why.contains("cross-device") { html! { "Il kernel lo scarta: le risposte a " (p.src) " uscirebbero da un'altra interfaccia." } }
                    else if why.contains("Invalid argument") { html! { "Il kernel lo scarta prima delle regole: un mittente " (p.src) " verso " (t.dst.0) " non può arrivare da qui. Succede con gli indirizzi del firewall, 127.0.0.0/8 e il multicast." } }
                    else { html! { "Il kernel non trova una strada: " (why) "." } };
                (No, why)
            }
            Ok(tracer::Way { dev: None, .. }) => (Yes, html! { (t.dst.0) " è un indirizzo del firewall: il pacchetto si ferma qui, non attraversa." }),
            Ok(tracer::Way { dev: Some(dev), via }) => (Yes, html! { "Si esce da " b { (name(dev)) } @if let Some(ip) = via { ", passando da " (ip) } "." @if cfg.spare().is_some_and(|w| **w == **dev) { " È la WAN di riserva." } @if let Some(who) = routing::whose(t.dst.0) { " È una rotta imparata con " (who) "." } }),
        };
        let peers = |dev: &str| Some(if site(dev) { ("/vpn/ipsec/tunnels".to_string(), "Tunnel") } else { ("/vpn/wireguard/peers".to_string(), "Peer") });
        out.push(("Rotta", way.0, way.1, if t.way.as_ref().is_err_and(|e| e == tracer::NO_PEER) { peers(&p.iif) } else { Some(("/system/routes/status".into(), "Rotte")) }));
        let routed = t.way.is_ok();

        // The checks in the order of the chains. Whoever decides stops the rest.
        let inside = t.way.as_ref().is_ok_and(|w| w.dev.is_none());
        let before = !routed || id == "mgmt";
        let wan = self.wans.contains(&p.iif);
        let never = || html! { "Non ci arriva." };
        let done = |names: &[&str]| names.contains(&id);
        out.push(match () {
            _ if before => ("Mittente", Never, never(), None),
            _ if inside && done(&["ssh", "dhcp"]) => ("Mittente", Off, html! { "Questo servizio risponde prima del controllo." }, None),
            _ if id == "source" => ("Mittente", No, html! { "Le risposte a " b { (p.src) } " non tornerebbero da " (name(&p.iif)) ": il mittente è falso, o manca una rotta." }, Some(("/system/routes".into(), "Rotte"))),
            _ => ("Mittente", Yes, html! { "Le risposte a " (p.src) " tornano da " (name(&p.iif)) ", da dove è entrato." }, None),
        });
        let before = before || done(&["source", "ssh", "dhcp"]);
        let ids = Some(("/services/ids".to_string(), "Rilevamento intrusioni"));
        out.push(match () {
            _ if before => ("Ban e trappole", Never, never(), None),
            _ if !wan => ("Ban e trappole", Off, html! { "Guarda solo chi arriva da Internet." }, None),
            _ if id == "banned" => ("Ban e trappole", No, html! { b { (p.src) } " è al bando." }, ids),
            _ => ("Ban e trappole", if cfg.ids == Ids::Ips { Yes } else { Off }, html! { @match cfg.ids {
                Ids::Ips => { (p.src) " non è al bando." }
                Ids::Ids => "In modalità IDS non si bandisce nessuno.",
                Ids::Off => "Spento.",
            } }, ids),
        });
        let before = before || id == "banned";
        let settings = Some(("/firewall/settings".to_string(), "Impostazioni"));
        out.push(match () {
            _ if before => ("Indirizzi impossibili", Never, never(), None),
            _ if !wan => ("Indirizzi impossibili", Off, html! { "Guarda solo chi arriva da Internet." }, None),
            _ if id == "bogon" => ("Indirizzi impossibili", No, html! { "Da Internet nessuno può avere l'indirizzo " b { (p.src) } ": è di una rete privata o riservata." }, settings),
            _ if !cfg.block_bogons => ("Indirizzi impossibili", Off, html! { "Controllo spento." }, settings),
            _ => ("Indirizzi impossibili", Yes, html! { (p.src) " è un indirizzo che su Internet può esistere." }, settings),
        });
        let before = !routed || done(&["source", "banned", "bogon"]);
        let accepted = t.verdict.0 == Act::Accept;
        out.push(if before { ("Regole", Never, never(), None) } else {
            let (why, to) = self.rule(t, p);
            ("Regole", if accepted { Yes } else { No }, html! { b { (match t.verdict.0 { Act::Accept => "Passa. ", Act::Drop => "Bloccato in silenzio. ", Act::Reject => "Rifiutato, e il mittente lo viene a sapere. " }) } (why) }, to)
        });

        let chaos = Some(("/firewall/chaos".to_string(), "Caos"));
        let against: u32 = t.dice.iter().filter(|d| (d.1 == Act::Accept) != accepted).map(|d| d.0).sum();
        out.push(match () {
            _ if before => ("Caos", Never, never(), None),
            _ if cfg.chaos == 0 => ("Caos", Off, html! { "È a 0: nessun dado." }, chaos),
            _ if against == 0 => ("Caos", Off, html! { "Qui il dado non si tira." }, chaos),
            _ => ("Caos", if t.pass == 0 { No } else if t.pass == 100 { Yes } else { Dice }, html! { b { (times(against)) } " il dado fa il contrario: " (if accepted { "lo blocca." } else { "lo lascia passare." }) @if against < 100 && !accepted { " Chi riprova tira di nuovo. Le tappe dopo valgono solo se vince." } }, chaos),
        });

        // From here on it only goes who got through, by right or by luck.
        let gone = t.pass == 0;
        let nothing: Stage = ("Suricata", Never, never(), None);
        out.push(if gone { nothing } else if !cfg.suricata.on { ("Suricata", Off, html! { "Spento." }, Some(("/services/suricata".into(), "Suricata"))) }
            else if !t.suricata { ("Suricata", Off, html! { "Questo traffico non lo guarda." }, Some(("/services/suricata".into(), "Suricata"))) }
            else if cfg.suricata.mode == Ids::Ips { ("Suricata", Dice, html! { "Lo guarda, e può fermarlo per quello che c'è dentro. Il suo verdetto non si può prevedere." }, Some(("/services/suricata".into(), "Suricata"))) }
            else { ("Suricata", Yes, html! { "Lo guarda e, se non le piace, avvisa. Non ferma niente." }, Some(("/services/suricata".into(), "Suricata"))) });
        if inside {
            out.push(("Uscita", if gone { Never } else { Yes }, if gone { never() } else { html! { "Arriva al firewall. Se su quella porta non ascolta nessuno, riceve comunque un no." } }, None));
            return out;
        }
        let lost = matches!(t.snat, Some((_, None)));
        out.push(match &t.snat {
            _ if gone => ("NAT in uscita", Never, never(), None),
            None => ("NAT in uscita", Off, html! { "Nessuna traduzione: il mittente resta " (p.src) "." }, None),
            Some((_, None)) => ("NAT in uscita", No, html! { "Il firewall non ha un indirizzo da usare come mittente, e il kernel lo scarta." }, Some(("/interfaces/overview".into(), "Interfacce"))),
            Some((rule, Some(ip))) => {
                let (why, to) = self.numbered(rule, 'o', "outbound", "/firewall/nat/outbound", "Riga").or_else(|| self.numbered(rule, 'b', "onetoone", "/firewall/nat/onetoone", "NAT uno a uno, riga")).unwrap_or((html! { "Nessuna riga: vale la traduzione automatica." }, None));
                let same = *ip == p.src;
                ("NAT in uscita", Yes, html! { (why) @if same { " Il mittente resta " b { (ip) } "." } @else { " Fuori si vede " b { (ip) } "." @if p.proto != "icmp" { " La porta resta " (p.sport) ", se è libera." } } }, to)
            }
        });
        out.push(match &t.shaper {
            _ if gone || lost => ("Shaper", Never, never(), None),
            None => ("Shaper", Off, html! { "Nessun limite di banda." }, None),
            Some(rule) => { let (why, to) = self.numbered(rule, 's', "shaper", "/firewall/shaper/rules", "Riga").unwrap_or_default(); ("Shaper", Yes, why, to) }
        });
        out.push(match &t.way {
            Ok(tracer::Way { dev: Some(dev), .. }) if !gone && !lost && t.nobody => ("Uscita", No, html! { "Si ferma sulla porta del tunnel: in " b { (name(dev)) } @if site(dev) { " non è previsto traffico da " (p.src) " a " (t.dst.0) ", e IPsec lo scarta." } @else { " nessun peer ha l'indirizzo " (t.dst.0) ", e WireGuard lo scarta." } }, peers(dev)),
            Ok(tracer::Way { dev: Some(dev), via }) if !gone && !lost => ("Uscita", Yes, html! { "Esce da " b { (name(dev)) } " verso " (via.unwrap_or(t.dst.0)) ". Se dall'altra parte c'è qualcuno, da qui non si vede." }, None),
            _ => ("Uscita", Never, never(), None),
        });
        out
    }
}

fn run(cx: &Ctx, q: &Pairs) -> Result<Html, String> {
    let mut p = packet(cx, q)?;
    let (v, s) = (cx.e.view(), &cx.e.settings);
    let draft = match get(q, "rules") { "running" | "" => false, "draft" => true, _ => return Err("Regole: scegli una voce dell'elenco".into()) };
    let cfg = if draft { &v.draft } else { &v.running };
    let kernel = Kernel::new()?;
    if cfg.wg.iter().chain(&v.running.wg).any(|w| w.dev() == p.iif) || cfg.tunnels().iter().chain(&v.running.tunnels()).any(|t| t.1 == p.iif) {
        p.mac = Mac::Without;
    } else if p.mac == Mac::Unknown {
        p.mac = kernel.mac(p.src, &p.iif).map_or(Mac::Unknown, Mac::Is);
    }
    let t = tracer::trace(cfg, s, &kernel, &p)?;
    if let Err(kind) = &t.way && matches!(kind.as_str(), "broadcast" | "multicast" | "anycast") {
        return Err(format!("Destinazione: {} è l'indirizzo di tutta una rete, qui si prova un pacchetto verso una macchina sola", t.dst.0));
    }
    let known = ifaces(cx);
    let name = |dev: &str| known.iter().find(|i| i.1 == dev).map_or(dev.to_string(), |i| format!("{} ({dev})", i.0.to_uppercase()));
    let stages = Reasons { cfg, draft: &v.draft, wans: cfg.wans(s) }.stages(&p, &t, &name);
    let lost = matches!(t.snat, Some((_, None)));
    let pass = if lost || t.nobody { 0 } else { t.pass };
    let judge = cfg.suricata.mode == Ids::Ips && t.suricata && pass > 0;
    let out = t.way.as_ref().ok().and_then(|w| w.dev.clone());
    let ports = p.proto != "icmp";
    let sender = t.snat.as_ref().and_then(|n| n.1).unwrap_or(p.src);
    // Networks of the draft are not in the kernel yet.
    let moved = draft && ["networks", "vips", "routes", "wg", "peers", "ipsec", "wan2", "routing", "bgp", "bgp_peers", "ospf", "ospf_ifaces"].iter().any(|k| v.draft.json[k] != v.running.json[k]);
    Ok(html! { section.box {
        h2 { "Il verdetto" }
        p.verdict { data id="esito" value={ (pass) " " (out.as_deref().unwrap_or("firewall")) " " (sender) " " (t.dst.0) " " (t.dst.1) " " (t.verdict.1) } { @match pass { 0 => "Bloccato", 100 if judge => "Passa le regole, poi decide Suricata", 100 => "Passa", _ => "Dipende dal dado" } } }
        @if pass > 0 && pass < 100 { p { b { "Passa " (times(pass)) ". " } "Il caos è al " (cfg.chaos) " %: qui nessuno può prometterti come va." @if judge { " Se passa, poi può fermarlo Suricata." } } }
        (table(&["Tratto", "Interfaccia", "Mittente", "Destinazione"], &[
            vec![html! { "Entra" }, html! { (name(&p.iif)) }, html! { (at(p.src.into(), ports.then_some(p.sport))) }, html! { (at(p.dst.into(), ports.then_some(p.dport))) }],
            vec![html! { "Esce" }, html! { @if pass == 0 { "Da nessuna parte" } @else { (out.as_deref().map_or("Resta sul firewall".into(), &name)) } }, html! { @if pass > 0 { (at(sender.into(), ports.then_some(p.sport))) } }, html! { @if pass > 0 { (at(t.dst.0.into(), ports.then_some(t.dst.1))) } }],
        ]))
        h2 { "Le tappe" }
        ol.trace { @for (title, sign, why, to) in &stages { li {
            (draw(*sign))
            b { (title) }
            p { (why) @if let Some((url, label)) = to { " " a href=(url) { (label) } } }
        } } }
        @if moved { p.warn { b { "La bozza cambia reti, indirizzi o rotte. " } "Qui valgono ancora quelli di adesso: dopo averla applicata, riprova." } }
        @if !draft && !nft::intact() { p.warn { b { "Le regole nel kernel non sono quelle che slopwall ha caricato. " } "La risposta vale per le regole di slopwall, che al massimo tra 15 secondi tornano al loro posto." } }
        p.hint { "Le tappe seguono l'ordine del kernel. Regole, orari e ban sono quelli di questo momento, le rotte le ha dette il kernel. Le regole di altri programmi, come Docker, qui non si vedono." }
        p.joke { (memes::pick(memes::TRACE)) "." }
    } })
}

pub fn page(cx: &Ctx) -> Html {
    let mut q = cx.query.clone();
    // The log knows the interface by its Linux name.
    if let Some(field) = q.iter_mut().find(|f| f.0 == "iface") && let Some(known) = ifaces(cx).into_iter().find(|i| i.1 == field.1) { field.1 = known.0 }
    html! {
        @if !q.is_empty() { @match run(cx, &q) {
            Ok(answer) => (answer),
            Err(why) => section.box { p.warn role="alert" { b { "Traccia non fatta. " } (why) "." } },
        } }
        (form(cx, &q))
    }
}
