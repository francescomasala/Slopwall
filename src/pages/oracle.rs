//! The Oracle: a horoscope for a blocked packet, and next to it the true reason. The packet comes in the address of the page,
//! where every field is parsed into its type: nothing else of the address is shown.
use crate::{config::{Action, Config, Ids, Iface, Name, section}, engine::tag, gui::{Ctx, describe, get, num, table}, memes, nflog::{self, Entry}, nft, pages::{fwlog::{at, enc, trouble}, tracer}, sys};
use maud::{Html, html};
use serde_json::json;

pub const PATH: &str = "/firewall/log/oracle";

/// Name of the page for this packet, to put next to it.
pub fn link(e: &Entry) -> Html {
    let (verdict, id) = e.prefix.split_once(' ').unwrap_or((&e.prefix, ""));
    let port = |p: Option<u16>| p.map_or(String::new(), |p| p.to_string());
    let url = [("esito", verdict), ("regola", id), ("riga", &e.row), ("ora", &e.time.to_string()), ("da", &e.src.to_string()), ("a", &e.dst.to_string()), ("proto", &e.proto.to_string()), ("sport", &port(e.sport)), ("dport", &port(e.dport)),
        ("in", &e.iif), ("out", &e.oif), ("byte", &e.len.to_string()), ("flag", &e.flags)].map(|(k, v)| format!("{k}={}", enc(v))).join("&");
    // Out of the frame, if it is in one.
    html! { a href={ (PATH) "?" (url) } target="_top" title="Oroscopo del pacchetto e motivo vero del blocco" { "🔮 Perché?" } }
}

/// None if there is something that no link of ours has.
fn packet(cx: &Ctx) -> Option<Entry> {
    let q = |key| get(&cx.query, key);
    let port = |key| Some(q(key)).filter(|p| !p.is_empty()).map(str::parse::<u16>).transpose().ok();
    let dev = |key| if q(key).is_empty() { Some(String::new()) } else { q(key).parse::<Iface>().ok().map(|i| i.to_string()) };
    let id: Name = q("regola").parse().ok()?;
    let rule = nflog::name(&id, q("riga")).unwrap_or_default();
    Some(Entry {
        prefix: format!("{} {id}", Some(q("esito")).filter(|v| matches!(*v, "drop" | "reject"))?),
        time: q("ora").parse().ok()?, src: q("da").parse().ok()?, dst: q("a").parse().ok()?, proto: q("proto").parse().ok()?, sport: port("sport")?, dport: port("dport")?,
        iif: dev("in")?, oif: dev("out")?, len: q("byte").parse().ok()?, flags: Some(q("flag")).filter(|f| f.len() <= 8 && f.chars().all(|c| "FSRPAUEW".contains(c)))?.into(), rule, row: String::new(),
    })
}

/// Blocked packets with a link each.
pub fn latest(max: usize) -> Html {
    table(&["Quando", "Oracolo", "Da", "A", "Protocollo", "Regola"], &nflog::recent(max, |e| e.verdict() != "accept").iter()
        .map(|e| vec![html! { (sys::date(e.time / 1000)) }, link(e), html! { (at(e.src, e.sport)) }, html! { (at(e.dst, e.dport)) }, html! { (e.protocol()) }, html! { bdi { (e.rule) } }]).collect::<Vec<_>>())
}

pub fn page(cx: &Ctx) -> Html {
    let asked = !cx.query.is_empty();
    let found = packet(cx);
    html! {
        @if let Some(e) = &found { (truth(cx, e)) (horoscope(e)) }
        @else if asked { section.box { p.warn role="alert" { b { "L'Oracolo non capisce questo indirizzo. " } "Manca un pezzo, o c'è qualcosa che un pacchetto bloccato non può avere. Scegline uno qui sotto." } } }
        section.box {
            h2 { @if found.is_some() { "Altri in sala d'attesa" } @else { "Chi vuole un consulto?" } }
            p { "Gli ultimi pacchetti bloccati. Per ognuno: il motivo vero, in parole semplici, e un oroscopo che non vale niente." }
            (trouble())
            p.hint { "Qui arriva solo quello che finisce nel registro: le regole con «Registra» acceso e, se lo dicono le " a href="/firewall/settings" { "impostazioni" } ", i blocchi automatici da Internet. Il blocco di base di una rete interna, un ban e il caos non lasciano righe." }
            (latest(20))
        }
    }
}

fn truth(cx: &Ctx, e: &Entry) -> Html {
    let (cfg, s) = (cx.e.view().running, &cx.e.settings);
    let zone = |dev: &str| match dev {
        "" => "il firewall stesso".to_string(),
        d if *d == *s.wan => format!("Internet ({d})"),
        d if cfg.spare().is_some_and(|w| *d == **w) => format!("Internet, dalla WAN di riserva ({d})"),
        d => cfg.inside(s).iter().find(|i| i.1 == d).map(|i| format!("la rete {} ({d})", i.0))
            .or_else(|| cfg.tunnels().iter().find(|t| t.1 == d).map(|t| format!("l'altra sede del tunnel IPsec {} ({d})", t.0))).unwrap_or(d.into()),
    };
    let port = e.dport.map_or("nessuna: il protocollo non ne ha, o era un pezzo di un pacchetto più grande".into(), |p| p.to_string());
    html! { section.box {
        h2 { "Il motivo vero" }
        (reason(&cfg, e))
        (table(&["Voce", "Valore"], &[
            ("Quando", html! { (sys::date(e.time / 1000)) }),
            ("Entrato da", html! { (if e.iif.is_empty() { "un'interfaccia che non c'è più".into() } else { zone(&e.iif) }) }),
            ("Voleva andare verso", html! { (zone(&e.oif)) }),
            ("Mittente", html! { (at(e.src, e.sport)) " " a href={ "/firewall/log/live?addr=" (enc(&e.src.to_string())) } { "Tutte le sue righe nel registro" } }),
            ("Destinatario", html! { (at(e.dst, e.dport)) }),
            ("Protocollo", html! { (e.protocol()) ". " (protocol(e.proto)) }),
            ("Porta", html! { b { (port) } @if let Some(p) = e.dport { ". " (service(p, e.proto)) } }),
            ("Byte", html! { (num(e.len.into())) }),
        ].map(|(k, v)| vec![html! { (k) }, v])))
        @if e.proto == 6 && !e.flags.is_empty() && !e.flags.contains('S') {
            p { b { "Non cominciava una connessione " } "(flag TCP: " (e.flags) "). Di solito è la coda di una conversazione che il firewall considera già chiusa. Se succede ogni tanto è normale." }
        }
        @if let Some(p) = e.sport.filter(|p| *p < 1024 && e.dport.is_some_and(|d| d >= 1024)) {
            p { "Parte dalla porta " (p) ", una porta da server: può essere una risposta arrivata tardi, o a una domanda mai fatta. La " (p) ": " (service(p, e.proto)) }
        }
        @let trace = tracer::link(e);
        @if !trace.clone().into_string().is_empty() { p { (trace) " nel Packet Tracer: tappa per tappa, con le regole di adesso." } }
        p.hint { "Il mittente di un pacchetto si può falsificare: l'indirizzo qui sopra è quello dichiarato. I dati vengono dal link nel registro, le spiegazioni dalla configurazione in funzione adesso." }
    } }
}

/// Which line of the ruleset wrote this entry, and what it means.
fn reason(cfg: &Config, e: &Entry) -> Html {
    let id = e.prefix.split_once(' ').map_or("", |p| p.1);
    let n = id.strip_prefix('r').and_then(|n| n.parse::<usize>().ok());
    let how = if e.verdict() == "reject" { "Rifiutato: al mittente è stato risposto subito di no." } else { "Bloccato in silenzio: il mittente non riceve risposta e aspetta." };
    let trap = e.proto == 6 && e.dport.is_some_and(|p| cfg.trap_ports.has(p)) && cfg.ids != Ids::Off;
    html! {
        p { b.block { (how) } }
        @if id == "wan_drop" {
            p { b { "Nessuna regola lo ha fermato: è mancata una regola che lo facesse passare. " } "È arrivato da Internet senza che da dentro qualcuno lo avesse chiesto, e non corrisponde a nessun port forward e a nessuna regola WAN che lascia passare. In quel caso slopwall chiude, sempre." }
            @if trap {
                p { "Ha toccato una " a href="/services/ids" { "porta trappola" } ". " @if cfg.ids == Ids::Ips { "In modalità IPS l'indirizzo viene bandito per " (cfg.ban_minutes) " minuti, se non è tra i «Mai bannati»." } @else { "In modalità IDS finisce tra gli allarmi e basta, se non è tra i «Mai bannati»." } }
            }
            @if !cfg.tunnels().is_empty() && (e.proto == 50 || e.proto == 17 && matches!(e.dport, Some(500 | 4500))) {
                p { "È traffico IPsec, ma non dall'altra sede: quella porta è aperta solo per l'indirizzo scritto nella riga del " a href="/vpn/ipsec/tunnels" { "tunnel" } "." }
            }
            @if cfg.routing.on && (e.proto == 89 || e.proto == 6 && e.dport == Some(179)) {
                p { "Vuole parlare di rotte. BGP risponde solo all'indirizzo dei " a href="/routing/bgp/neighbors" { "vicini" } " accesi, OSPF solo sulle " a href="/routing/ospf/interfaces" { "interfacce" } " accese." }
            }
            p { b { "Cosa fare: " } "di solito niente, da Internet bussano tutto il giorno a tutti. "
                @if e.src.is_ipv6() { "Se invece aspettavi questa connessione, falla arrivare in IPv4: da Internet in IPv6 qui non entra nessuno, e nessuna regola può aprirgli." }
                @else { "Se invece aspettavi questa connessione, serve un " a href="/firewall/nat/forward" { "port forward" } " verso il server giusto." } }
        } @else if let Some((n, row)) = n.and_then(|n| Some((n, cfg.json["rules"].get(n)?))).filter(|(n, _)| !e.rule.is_empty() && cfg.rules[*n].action != Action::Accept) {
            p { b { "Lo ha fermato una delle tue regole: " bdi { (e.rule) } ". " } "Adesso dice: " (describe(section("rules"), row)) "." }
            @if e.src.is_ipv6() && nft::blind(cfg, &cfg.rules[n]) { p { "Il pacchetto è IPv6 e la regola nomina un indirizzo IPv4: in IPv6 non può riconoscerlo, quindi lì blocca qualsiasi indirizzo." } }
            p { b { "Cosa fare: " } "se doveva passare, in " a href="/firewall/rules" { "Firewall: Regole" } " spegni la regola " (n + 1) ", oppure mettine sopra una più precisa che lo lascia passare: vale la prima che corrisponde. Se non ne corrisponde nessuna decide il verdetto di base, e da Internet di solito è un blocco: lì spegnerla non basta." }
        } @else if n.is_some() {
            p { b { "Lo ha fermato una regola che non è più quella di allora. " } "Dopo quel pacchetto le regole sono state cambiate o riordinate: il testo di prima è nello " a href="/system/config/history" { "storico" } "." }
        } @else {
            p { b { "Lo ha fermato un blocco che questa pagina non conosce: " (id) ". " } "Le regole intere sono in " a href="/firewall/diag/stats" { "Firewall: Diagnostica: Statistiche" } "." }
        }
        @if cfg.chaos > 0 { p { "Il caos non c'entra: i pacchetti che ferma il dado non finiscono nel registro." } }
    }
}

fn protocol(n: u8) -> &'static str {
    match n {
        1 => "Messaggi di servizio della rete: ping, «non raggiungibile» e simili",
        2 => "Iscrizioni al multicast, quasi sempre TV e domotica",
        6 => "Una conversazione con conferma di ricezione: web, posta, SSH",
        17 => "Messaggi singoli senza conferma: DNS, chiamate, giochi, QUIC",
        41 => "IPv6 dentro IPv4: un tunnel",
        47 => "Un tunnel GRE, usato anche dalle vecchie VPN PPTP",
        50 | 51 => "Traffico IPsec, una VPN",
        58 => "I messaggi di servizio di IPv6",
        89 => "OSPF: router che si scambiano le rotte",
        112 => "VRRP o CARP: due router che si danno il cambio",
        132 => "Usato dalla telefonia, raro altrove",
        _ => "Poco comune su una rete di casa o d'ufficio",
    }
}

/// Port, protocol (0 = both), what it usually is.
const PORTS: &[(u16, u8, &str)] = &[
    (20, 6, "FTP, il canale dei dati"),
    (21, 6, "FTP: trasferimento file, password in chiaro. Chi bussa da fuori prova password"),
    (22, 6, "SSH: la porta di chi amministra server, e di chi prova password tutto il giorno"),
    (23, 6, "Telnet: accesso remoto in chiaro. Da Internet sono quasi sempre bot che cercano telecamere e vecchi router"),
    (25, 6, "SMTP: posta tra server. Se parte da un tuo dispositivo che non è un server di posta, potrebbe essere spam"),
    (53, 0, "DNS: traduce i nomi in indirizzi"),
    (67, 17, "DHCP, lato server: qualcuno chiede un indirizzo"),
    (68, 17, "DHCP, lato client"),
    (69, 17, "TFTP: file senza password, per avviare telefoni e apparati"),
    (80, 6, "HTTP: siti web in chiaro"),
    (80, 17, "HTTP usa TCP: su UDP qui non c'è niente di standard"),
    (110, 6, "POP3: scaricare la posta, in chiaro"),
    (111, 0, "Portmapper, il centralino di NFS. Da fuori è una sonda"),
    (123, 17, "NTP: l'ora esatta"),
    (135, 6, "RPC di Windows. Da Internet è una sonda"),
    (137, 17, "NetBIOS: vecchi nomi di Windows"),
    (138, 17, "NetBIOS: vecchi annunci di Windows"),
    (139, 6, "Condivisione file di Windows, versione antica"),
    (143, 6, "IMAP: leggere la posta"),
    (161, 17, "SNMP: controllo di stampanti e apparati. Da fuori cercano la password «public»"),
    (179, 6, "BGP: router di operatori che si parlano"),
    (389, 0, "LDAP: elenco utenti di un'azienda"),
    (443, 6, "HTTPS: siti web cifrati"),
    (443, 17, "QUIC: HTTP/3, i siti web cifrati su UDP. Se è bloccato, di solito il browser ripiega su TCP"),
    (445, 6, "SMB: cartelle condivise di Windows. Da Internet è un classico dei malware, non va mai aperta"),
    (465, 6, "Invio della posta, cifrato"),
    (500, 17, "IKE: qualcuno apre una VPN IPsec"),
    (514, 17, "Syslog: log mandati a un altro server"),
    (554, 6, "RTSP: video delle telecamere"),
    (587, 6, "Invio della posta dai programmi"),
    (631, 0, "IPP: stampanti"),
    (853, 0, "DNS cifrato (DoT o DoQ). Dalla LAN: un dispositivo che salta il DNS del firewall"),
    (993, 6, "IMAP cifrato: leggere la posta"),
    (995, 6, "POP3 cifrato: scaricare la posta"),
    (1194, 0, "OpenVPN"),
    (1433, 6, "Microsoft SQL Server: un database"),
    (1723, 6, "PPTP: una VPN vecchia e insicura"),
    (1883, 6, "MQTT: messaggi della domotica, in chiaro"),
    (1900, 17, "SSDP: UPnP, dispositivi che si annunciano. Da fuori serve ad amplificare attacchi"),
    (2049, 0, "NFS: cartelle condivise di Unix"),
    (2375, 6, "Docker senza password: chi entra comanda la macchina"),
    (3128, 6, "Un proxy web, spesso Squid"),
    (3306, 6, "MySQL o MariaDB: un database"),
    (3389, 0, "RDP: desktop remoto di Windows. Da Internet sono quasi sempre tentativi di accesso"),
    (3478, 0, "STUN o TURN: videochiamate che cercano la strada attraverso il NAT"),
    (4500, 17, "IPsec attraverso il NAT"),
    (5060, 0, "SIP: telefonia. Da fuori cercano centralini da cui chiamare a spese altrui"),
    (5222, 6, "XMPP: messaggistica"),
    (5353, 17, "mDNS: dispositivi che si cercano per nome nella stessa rete"),
    (5355, 0, "LLMNR: Windows che cerca nomi nella stessa rete"),
    (5432, 6, "PostgreSQL: un database"),
    (5555, 6, "ADB: telefoni e TV Android in modalità sviluppo. Da fuori è un bot"),
    (5900, 6, "VNC: desktop remoto"),
    (6379, 6, "Redis: un database che spesso non ha password. Da fuori è una sonda"),
    (6667, 6, "IRC: chat storica, amata al Congress e anche da qualche botnet"),
    (6881, 0, "BitTorrent"),
    (7547, 6, "TR-069: gli operatori ci configurano i modem, i bot ci provano"),
    (8080, 6, "Web alternativo: pannelli di amministrazione e proxy"),
    (8443, 6, "HTTPS alternativo: pannelli di amministrazione"),
    (8883, 6, "MQTT cifrato: messaggi della domotica"),
    (9100, 6, "Stampa diretta su stampanti di rete, o le metriche di Prometheus"),
    (9200, 6, "Elasticsearch: un database di ricerca"),
    (11211, 0, "Memcached: una cache. Da fuori serve ad amplificare attacchi"),
    (25565, 0, "Minecraft. La galleria l'hai cominciata tu?"),
    (27017, 6, "MongoDB: un database, celebre per quelli lasciati aperti"),
    (51820, 17, "WireGuard, la porta di serie"),
];

fn service(port: u16, proto: u8) -> &'static str {
    match PORTS.iter().find(|p| p.0 == port && (p.1 == 0 || p.1 == proto)) {
        Some(p) => p.2,
        None if port < 1024 => "Una porta riservata ai servizi di sistema, ma non una di quelle comuni",
        // Where Linux and the others take the port of who starts a connection.
        None if port >= 32768 => "Una porta alta, di quelle prese a caso da chi apre una connessione: da sola non dice che servizio è",
        None => "Nessun servizio comune: può essere un gioco, un programma con una porta sua o una scansione",
    }
}

fn horoscope(e: &Entry) -> Html {
    // One hash for each answer: rotations of a single one would come out in step.
    let of = |n: u32| u64::from_str_radix(&tag(&json!([n, e.time, nflog::text(&Entry { rule: String::new(), ..e.clone() })])), 16).unwrap_or(0);
    let ((sign, nature), (rising, _)) = (memes::fixed(memes::SIGNS, of(0)), memes::fixed(memes::SIGNS, of(1)));
    html! { section.box.oracle {
        h2 { "L'oroscopo, inventato di sana pianta" }
        p.stars aria-hidden="true" { "🌙 🔮 ⭐" }
        p.sign { (sign) }
        p { "ascendente " b { (rising) } @if sign == rising { ", che è una fissazione" } }
        p { i { (nature) "." } }
        dl.facts {
            dt { "Amore" } dd { (memes::fixed(memes::LOVE, of(2))) "." }
            dt { "Lavoro" } dd { (memes::fixed(memes::WORK, of(3))) "." }
            dt { "Salute" } dd { (memes::fixed(memes::HEALTH, of(4))) "." }
            dt { "Consiglio" } dd { (memes::fixed(memes::ADVICE, of(5))) "." }
        }
        p.count { "Calcolato con tutta la serietà di un hash: lo stesso pacchetto riceve sempre lo stesso destino. Il motivo vero è nel riquadro sopra." }
    } }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_packet_has_its_own_fate() {
        let fates: std::collections::HashSet<_> = (0..50).map(|n| horoscope(&Entry { time: 1_798_584_000_000 + n * 977, prefix: "drop wan_drop".into(), iif: "wan0".into(), oif: String::new(), src: [192, 0, 2, 7].into(), dst: [192, 0, 2, 1].into(),
            proto: 6, sport: Some(40_000 + n as u16), dport: Some(23), len: 60, flags: "S".into(), rule: String::new(), row: String::new() }).into_string().split("<dt>Lavoro").next().unwrap().to_string()).collect();
        assert!(fates.len() > 40, "{}", fates.len());
    }

    #[test]
    fn ports_are_known_by_protocol_and_listed_once() {
        for (n, p) in PORTS.iter().enumerate() {
            assert!(PORTS[..n].iter().all(|q| q.0 != p.0 || (q.1 != p.1 && q.1 != 0 && p.1 != 0)), "{}", p.0);
        }
        assert!(service(443, 17).starts_with("QUIC") && service(443, 6).starts_with("HTTPS") && service(53, 17) == service(53, 6));
        assert!(service(23, 17).contains("riservata") && service(65535, 6).contains("caso") && service(1024, 6).contains("Nessun"));
    }
}
