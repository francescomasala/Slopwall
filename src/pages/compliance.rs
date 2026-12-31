//! Evidence for some controls of ISO/IEC 27001:2022, Annex A. It checks this machine now, not the organisation, and it certifies nothing.
use crate::{audit, chain, config::{Action, Ids, OnMatch, Ports, Proto}, engine::state_dir, gui::{Ctx, Pairs, Reply, ago, get, table}, nft, offsite, pages::history::{COPIED, day}, rulesets, suricata, sys};
use maud::{Html, html};
use std::{fs, net::TcpStream, path::Path, sync::mpsc, thread, time::Duration};

const DAY: u64 = 86400;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum State { Bad, Warn, Good }
use State::*;

struct Check { control: &'static str, title: &'static str, state: State, text: String }

/// What a check found, or why it could not look. Not knowing is never "ok".
type Found = Result<(State, String), String>;

fn good(text: impl Into<String>) -> Found { Ok((Good, text.into())) }
fn warn(text: impl Into<String>) -> Found { Ok((Warn, text.into())) }
fn bad(text: impl Into<String>) -> Found { Ok((Bad, text.into())) }

/// A page must not hang on a slow command.
fn ask(cmd: &[&str]) -> Result<String, String> {
    sys::run(&[&["timeout", "5"], cmd].concat()).map(|o| o.trim().to_string()).map_err(|e| e.trim_start_matches("timeout: ").to_string())
}

/// Epoch of a date in a file: only date characters reach the command.
fn epoch(date: &str) -> Result<u64, String> {
    let ok = date.starts_with(|c: char| c.is_ascii_digit()) && date.bytes().all(|b| b.is_ascii_digit() || b"-:+T".contains(&b));
    if !ok { return Err("data non leggibile".into()) }
    ask(&["date", "-d", date, "+%s"])?.parse().map_err(|_| "data non leggibile".into())
}

fn modified(path: &Path) -> Option<u64> {
    // Not through the link: on NixOS everything it points to is from 1970.
    Some(fs::symlink_metadata(path).ok()?.modified().ok()?.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs())
}

/// Members of wheel, by either way in. Not root: that name says nothing about who it was.
fn admins() -> Result<Vec<String>, String> {
    let read = |p: &str| fs::read_to_string(p).map_err(|e| format!("{p}: {e}"));
    let (groups, users) = (read("/etc/group")?, read("/etc/passwd")?);
    let wheel: Vec<_> = groups.lines().find(|l| l.starts_with("wheel:")).ok_or("il gruppo wheel non esiste")?.split(':').collect();
    let mut all: Vec<String> = wheel.get(3).unwrap_or(&"").split(',').map(String::from).collect();
    all.extend(users.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.get(3) == wheel.get(2)).map(|f| f[0].to_string()));
    all.retain(|n| !n.is_empty() && n != "root");
    all.sort();
    all.dedup();
    Ok(all)
}

/// Keys and values of `sshd -T`. Newer versions print the keys with capitals.
fn sshd(conf: &Result<String, String>, key: &str) -> Result<String, String> {
    let text = conf.as_ref().map_err(String::clone)?;
    text.lines().filter_map(|l| l.split_once(' ')).find(|(k, _)| k.eq_ignore_ascii_case(key)).map(|(_, v)| v.trim().to_lowercase()).ok_or(format!("sshd non dice {key}"))
}

fn answers(host: &str, port: u16) -> bool {
    let (tx, rx) = mpsc::channel();
    let host = host.to_string();
    thread::spawn(move || tx.send(TcpStream::connect((host.as_str(), port)).is_ok()));
    rx.recv_timeout(Duration::from_secs(2)).unwrap_or(false)
}

fn checks(cx: &Ctx) -> Vec<Check> {
    let (v, s, now) = (cx.e.view(), &cx.e.settings, sys::now());
    let c = &v.running;
    let (lines, intact) = audit::verify();
    let confirms = audit::confirms(&lines);
    let chain = chain::read(&state_dir());
    let ssh = ask(&["sshd", "-T"]);
    let admins = admins();
    let nixos = modified(Path::new("/nix/var/nix/profiles/system"));
    let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let mut out = vec![];
    let mut check = |control, title, found: Found| {
        let (state, text) = found.unwrap_or_else(|e| (Warn, format!("Controllo non eseguito: {}.", e.trim_end_matches('.'))));
        out.push(Check { control, title, state, text });
    };

    check("8.20", "Caos spento", match c.chaos {
        0 => good("Il caos è a 0: un blocco è un blocco."),
        n => bad(format!("Caos al {n}%: una regola di blocco può lasciare passare. Nessun blocco è garantito.")),
    });
    let table = nft::table().unwrap_or_default();
    let closed = |hook: &str| table["nftables"].as_array().into_iter().flatten().any(|o| o["chain"]["hook"] == hook && o["chain"]["policy"] == "drop");
    check("8.20", "Regole caricate", if closed("input") && closed("forward") { good("Le regole sono caricate e quello che nessuna regola permette viene bloccato.") }
        else { bad("Le regole non sono caricate, o il criterio di base lascia passare.") });
    check("8.20", "Porte aperte da Internet", {
        let what = |p: &Ports| if *p == Ports::Any { "tutte".to_string() } else { p.to_string() };
        let rules: Vec<_> = c.rules.iter().filter(|r| r.on && r.action == Action::Accept && &*r.iface == "wan").collect();
        let mut open: Vec<String> = c.forwards.iter().filter(|f| f.on).map(|f| format!("porta {}", what(&f.port))).collect();
        open.extend(rules.iter().map(|r| format!("regola WAN, porte {}", what(&r.port))));
        open.extend(c.wg.iter().filter(|w| w.on).map(|w| format!("WireGuard {}", w.port)));
        open.extend(c.bgp_peers.iter().filter(|p| c.routing.on && p.on && &*p.iface == "wan").map(|p| format!("BGP da {}", p.addr)));
        open.extend(c.ospf_ifaces.iter().filter(|i| c.routing.on && i.on && !i.passive && &*i.iface == "wan").map(|_| "OSPF".to_string()));
        open.extend(c.ipsec.iter().filter(|t| t.on).map(|t| format!("IPsec da {}", t.peer)));
        let risky = [23, 445, 3389, 5900].into_iter().find(|&p| c.forwards.iter().any(|f| f.on && f.port.has(p)) || rules.iter().any(|r| r.port.has(p)));
        match (risky, open.len()) {
            (Some(p), _) => bad(format!("La porta {p} è aperta da Internet: per l'accesso remoto usate la VPN.")),
            (None, 0) => good("Nessuna porta aperta da Internet."),
            (None, n) => warn(format!("Aperture da Internet: {n} ({}). Ognuna deve avere un motivo scritto.", open.join(", "))),
        }
    });
    check("8.21", "Servizi in ascolto", ask(&["ss", "-Hltnup"]).and_then(|text| {
        let mut odd = vec![];
        for f in text.lines().map(|l| l.split_whitespace().collect::<Vec<_>>()).filter(|f| f.len() > 5) {
            let (addr, port) = f[4].rsplit_once(':').unwrap_or((f[4], ""));
            let who = f.get(6).and_then(|p| p.split('"').nth(1)).unwrap_or("sconosciuto");
            if addr.starts_with("127.") || addr == "[::1]" { continue }
            if who.starts_with("slopwall") && f[0] == "tcp" { return bad("La GUI risponde su una porta TCP, e non ha un login.") }
            let known = match (f[0], port) {
                ("tcp", "22") => who == "sshd" || who == "systemd",
                (_, "53") | ("udp", "67" | "547") => who == "dnsmasq",
                ("udp", "68" | "546") => ["dhcpcd", "systemd-network", "dhclient", "NetworkManager"].contains(&who),
                ("tcp", "179") if c.routing.on => who == "bgpd",
                ("udp", "500" | "4500") if !c.tunnels().is_empty() => who == "charon-systemd",
                ("udp", p) => c.wg.iter().any(|w| w.on && w.port.to_string() == p),
                _ => false,
            };
            let line = format!("{who} sulla porta {port}/{}", f[0]);
            if !known && !odd.contains(&line) { odd.push(line) }
        }
        if odd.is_empty() { good("In ascolto ci sono solo i servizi previsti.") } else { warn(format!("Servizio non previsto: {}.", odd.join(", "))) }
    }));
    check("8.22", "Rete di gestione separata", if s.mgmt == s.wan || s.mgmt == s.lan { bad("La gestione non è separata dalle altre reti.") } else {
        cx.e.ifaces(c).and_then(|all| match all.iter().find(|i| i["name"] == *s.mgmt) {
            Some(i) if i["addr"].as_array().is_some_and(|a| !a.is_empty()) => good(format!("La gestione ha una rete sua: {}.", s.mgmt)),
            _ => warn(format!("L'interfaccia di gestione {} non c'è o non ha un indirizzo.", s.mgmt)),
        })
    });
    check("8.23", "Filtro DNS", {
        let on: Vec<_> = c.blocklists.iter().filter(|b| b.on).collect();
        // Next to each list, how its last download went.
        let age = |url: &str| serde_json::from_slice::<serde_json::Value>(&fs::read(state_dir().join("lists").join(format!("{}.json", audit::sha256(url.as_bytes())))).ok()?).ok()?["good"].as_u64().map(|t| now.saturating_sub(t));
        let ages: Option<Vec<u64>> = on.iter().map(|b| age(&b.url)).collect();
        match ages.map(|a| a.into_iter().max()) {
            Some(None) => warn("Nessuna blocklist attiva: se filtrate altrove, scrivetelo."),
            _ if !c.dns.on => warn("Il DNS del firewall è spento, quindi le blocklist non filtrano niente."),
            None => warn("Una blocklist è accesa ma non è mai stata scaricata."),
            Some(Some(old)) if old > 7 * DAY => warn(format!("Blocklist vecchie di {}.", ago(old))),
            Some(Some(old)) => good(format!("Blocklist attive: {}, scaricate al massimo {} fa.", on.len(), ago(old))),
        }
    });
    check("8.16", "Rilevamento sul lato Internet", match c.ids {
        Ids::Off => bad("Rilevamento spento: le scansioni da Internet non vengono registrate."),
        i => good(format!("Porte esca e scansioni sorvegliate in modalità {}.", i.to_string().to_uppercase())),
    });
    let look = suricata::stats();
    let (looks, rules) = (c.suricata.on && look.running, look.loaded);
    // Each collection that is on, with the age of the copy in use: its rules count only if there is one.
    let sets: Vec<_> = c.rulesets.iter().filter(|r| r.on).map(|r| (r.action, rulesets::info(&r.url).age)).collect();
    let missing = sets.iter().filter(|s| s.1.is_none()).count();
    check("8.16", "Ispezione del traffico", match c.suricata.on {
        false => warn("Suricata è spento: nessuno guarda dentro il traffico."),
        _ if !looks => bad("Suricata è acceso nella configurazione ma non gira: il traffico passa senza ispezione."),
        _ if rules == 0 => bad("Suricata gira ma non risulta nessuna regola caricata: non riconosce niente."),
        _ if missing == sets.len() => warn("Suricata gira, ma senza nemmeno una raccolta: riconosce solo quello che descrivono le firme di slopwall e le vostre."),
        _ if missing > 0 => warn(format!("Suricata gira, ma mancano raccolte accese e mai scaricate: {missing} su {}.", sets.len())),
        _ => match sets.iter().filter_map(|s| s.1).max() {
            Some(old) if old > (7 * DAY).max(u64::from(c.suricata.hours) * 7200) => warn(format!("Suricata gira, ma una raccolta è vecchia di {}: non conosce le minacce più recenti.", ago(old))),
            _ => good(format!("Suricata gira in modalità {}. Regole caricate: {rules}. Il traffico cifrato non lo legge.", c.suricata.mode.to_string().to_uppercase())),
        },
    });
    // Never "ok": this is no antivirus, whatever is on.
    check("8.7", "Malware nel traffico", {
        let drops = sets.iter().filter(|s| s.0 == OnMatch::Drop && s.1.is_some()).count();
        let does = match (looks && rules > 0, c.suricata.mode, drops) {
            (false, ..) => "Niente cerca malware nel traffico".to_string(),
            (_, Ids::Ips, 1..) => format!("Suricata scarta il traffico riconosciuto dalle raccolte su «Blocca» ({drops})"),
            _ => "Suricata avvisa quando riconosce traffico di malware, ma non lo ferma".into(),
        };
        warn(format!("{does}. Non c'è un antivirus: la protezione sui dispositivi tocca a voi."))
    });
    check("8.15", "Registro di audit integro", match &intact {
        Err(at) => bad(format!("Il registro è stato alterato: {at}.")),
        Ok(()) if lines.is_empty() => warn("Il registro è ancora vuoto."),
        Ok(()) => good(format!("Registro integro. Righe verificate: {}.", lines.len())),
    });
    check("8.15", "Copia dei log altrove", {
        let to: Vec<_> = c.syslog.iter().filter(|l| l.on).collect();
        let list = to.iter().map(|l| l.host.to_string()).collect::<Vec<_>>().join(", ");
        match to.iter().find(|l| l.proto == Proto::Tcp && !answers(&l.host, l.port)) {
            Some(l) => bad(format!("Il server di log {} non risponde adesso.", l.host)),
            None if to.is_empty() => warn("I log restano solo su questa macchina: chi ha i privilegi di root può cancellarli."),
            None if to.iter().any(|l| l.proto == Proto::Udp) => warn(format!("I log vanno anche a {list}, ma con UDP l'arrivo non si può verificare: guardate su quel server, o usate TCP.")),
            None => good(format!("I log vanno anche a {list}.")),
        }
    });
    check("8.15", "Log su disco", fs::read_to_string("/etc/machine-id").map_err(|e| format!("/etc/machine-id: {e}")).and_then(|id| {
        if !Path::new("/var/log/journal").join(id.trim()).exists() { return bad("I log stanno in memoria e spariscono al riavvio.") }
        let first = ask(&["journalctl", "-q", "-n", "+1", "-o", "json", "--output-fields=MESSAGE", "--no-pager"])?;
        let first: serde_json::Value = serde_json::from_str(&first).map_err(|_| "il journal è vuoto")?;
        let since = first["__REALTIME_TIMESTAMP"].as_str().and_then(|t| t.parse::<u64>().ok()).ok_or("il journal non dice da quando")? / 1_000_000;
        let days = now.saturating_sub(since) / DAY;
        if days < 90 { warn(format!("I log sono su disco ma coprono solo {days} giorni.")) } else { good(format!("I log sono su disco e coprono {days} giorni.")) }
    }));
    check("8.17", "Orologio sincronizzato", {
        const LOST: &str = "L'orologio non è sincronizzato: gli orari nei log non sono affidabili.";
        if ask(&["systemctl", "is-active", "chronyd.service"]).is_ok() {
            ask(&["chronyc", "-c", "tracking"]).and_then(|t| match (t.split(',').next(), t.split(',').next_back()) {
                (Some("7F7F0101"), _) => warn("L'orologio segue solo sé stesso."),
                (_, Some("Normal")) => good("L'orologio segue un server di rete."),
                _ => bad(LOST),
            })
        } else {
            ask(&["timedatectl", "show", "-p", "NTPSynchronized", "--value"]).and_then(|t| if t == "yes" { good("L'orologio segue un server di rete.") } else { bad(LOST) })
        }
    });
    check("8.5", "SSH solo con chiave", ["passwordauthentication", "kbdinteractiveauthentication", "permitemptypasswords"].iter().map(|k| sshd(&ssh, k)).collect::<Result<Vec<_>, _>>()
        .and_then(|a| if a.iter().all(|v| v == "no") { good("SSH accetta solo chiavi.") } else { bad("SSH accetta le password.") }));
    check("5.16", "Niente accesso diretto come root", sshd(&ssh, "permitrootlogin").and_then(|v| match v.as_str() {
        "no" => good("root non entra via SSH: ognuno usa la propria utenza."),
        "yes" => bad("root può entrare con la password."),
        _ => warn("root può entrare con una chiave: nel registro non si vede quale persona era."),
    }));
    check("5.17", "Password vuote", fs::read_to_string("/etc/shadow").map_err(|e| format!("/etc/shadow: {e}")).and_then(|t| {
        let empty: Vec<_> = t.lines().filter_map(|l| { let mut f = l.split(':'); Some((f.next()?, f.next()?)) }).filter(|f| f.1.is_empty()).map(|f| f.0).collect();
        if empty.is_empty() { good("Nessuna utenza ha la password vuota.") } else { bad(format!("Utenze con password vuota: {}.", empty.join(", "))) }
    }));
    check("8.2", "Amministratori", admins.clone().and_then(|a| match a.len() {
        0 => bad("Nessun amministratore con un nome: le modifiche risultano fatte da root."),
        1 => warn(format!("Un solo amministratore: {}. Se manca, nessuno lo sostituisce.", a[0])),
        n @ 2..=5 => good(format!("{n} amministratori: {}. Controllate che debbano esserlo tutti ancora.", a.join(", "))),
        n => warn(format!("{n} amministratori: sono tanti, rivedete l'elenco ({}).", a.join(", "))),
    }));
    check("5.18", "Peer WireGuard fermi", if !c.peers.iter().any(|p| p.on) { good("Nessun peer WireGuard.") } else {
        ask(&["wg", "show", "all", "latest-handshakes"]).and_then(|t| {
            let old: Vec<_> = t.lines().filter_map(|l| { let f: Vec<_> = l.split_whitespace().collect(); (now.saturating_sub(f.get(2)?.parse().ok()?) > 90 * DAY).then(|| f[1].to_string()) }).map(|key| {
                c.json["peers"].as_array().into_iter().flatten().find(|p| p["key"] == key).and_then(|p| p["name"].as_str()).filter(|n| !n.is_empty()).map_or(key.clone(), String::from)
            }).collect();
            if t.is_empty() { warn("Nella configurazione ci sono dei peer, ma WireGuard non ne ha nessuno.") }
            else if old.is_empty() { good("Tutti i peer WireGuard si sono collegati negli ultimi 90 giorni.") }
            else { warn(format!("Peer che non si collegano da 90 giorni, o dall'ultimo avvio: {}. Se non servono più, toglieteli.", old.join(", "))) }
        })
    });
    check("5.3", "Quattro occhi", match (c.four_eyes, admins.map_or(0, |a| a.len())) {
        (true, 0 | 1) => warn("Quattro occhi acceso, ma non ci sono due amministratori: nessuno può confermare."),
        (true, _) => good("Chi applica una modifica non può confermarla."),
        (false, _) => warn("Chi applica una modifica può confermarla da solo."),
    });
    check("8.32", "Motivo delle modifiche", {
        let recent: Vec<_> = confirms.iter().filter(|l| l.0.time > now.saturating_sub(90 * DAY)).collect();
        match (recent.iter().filter(|l| l.2.is_empty()).count(), recent.len()) {
            (_, 0) => good("Nessuna modifica negli ultimi 90 giorni."),
            (0, _) => good("Tutte le modifiche degli ultimi 90 giorni hanno un motivo scritto."),
            (n, all) if n == all => bad("Nessuna modifica degli ultimi 90 giorni ha un motivo scritto."),
            (n, all) => warn(format!("Modifiche senza un motivo scritto: {n} su {all}, negli ultimi 90 giorni.")),
        }
    });
    let saved = fs::read(state_dir().join("config.json")).map(|t| audit::sha256(&t)).ok();
    check("8.9", "Configurazione come confermata", match (chain.broken, saved, chain.blocks.last()) {
        (Some(n), ..) => bad(format!("Lo storico è stato alterato alla riga {}.", n + 1)),
        (_, None, None) => warn("Nessuna configurazione ancora confermata: girano i valori di fabbrica."),
        (_, Some(sha), Some(b)) if b.config == sha => good(format!("La configurazione è l'ultima confermata e lo storico è integro. Blocchi: {}.", chain.blocks.len())),
        (_, Some(sha), _) if confirms.last().is_some_and(|l| l.1 == sha) => warn("L'ultimo blocco non è ancora scritto: riprovate tra poco."),
        _ => bad("La configurazione salvata non è l'ultima confermata: è cambiata fuori da slopwall."),
    });
    let sent = offsite::last();
    let went = sent.good.map_or("mai".to_string(), |t| format!("{} fa", ago(now.saturating_sub(t))));
    check("8.13", "Copia della configurazione", if v.active.offsite.recipient.is_some() && v.active.offsite.url.is_some() { match (offsite::missing(&v.active), &sent.error, sent.good) {
        (Some(why), ..) => bad(format!("La copia esterna è impostata ma non parte. {why}.")),
        (_, Some(why), _) => bad(format!("L'ultima copia esterna non è partita: {}. Ultima riuscita: {went}.", why.trim_end_matches('.'))),
        (_, _, Some(t)) if sent.sha == audit::sha256(v.active.text().as_bytes()) && t + 2 * DAY > now => good(format!("Copia cifrata caricata su un altro server {went}, dopo l'ultima modifica. Provate anche a ripristinarla.")),
        _ => warn(format!("La copia esterna di questa configurazione non è ancora partita. Ultima riuscita: {went}.")),
    } } else { match (lines.iter().rfind(|l| l.what == COPIED), confirms.last()) {
        (None, _) => bad("Nessuna copia è mai stata scaricata."),
        (Some(l), Some(last)) if last.0.time > l.time => warn("La configurazione è cambiata dopo l'ultima copia."),
        (Some(l), _) if l.time + 30 * DAY < now => warn(format!("L'ultima copia è di {} fa.", ago(now - l.time))),
        (Some(l), _) => good(format!("Ultima copia scaricata {} fa, dopo l'ultima modifica. Provate anche a ripristinarla.", ago(now.saturating_sub(l.time)))),
    } });
    check("8.8", "Aggiornamenti", updated(nixos).and_then(|(when, reboot)| match now.saturating_sub(when) / DAY {
        days if days > 90 => bad(format!("Nessun aggiornamento da {days} giorni.")),
        _ if reboot => warn("Il nuovo kernel è installato ma non in uso: serve un riavvio."),
        days if days > 30 => warn(format!("Ultimo aggiornamento {days} giorni fa.")),
        _ => good(format!("Ultimo aggiornamento {} fa. Non vuol dire che non ci siano vulnerabilità note.", ago(now.saturating_sub(when)))),
    }));
    let field = |key: &str| release.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).map(|v| v.trim_matches('"').to_string());
    check("8.8", "Fine del supporto", match field("SUPPORT_END") {
        Some(end) => epoch(&end).and_then(|t| {
            let date = sys::date(t)[..10].to_string();
            if t < now { bad(format!("Il supporto è finito il {date}: non arrivano più correzioni.")) }
            else if t < now + 60 * DAY { warn(format!("Il supporto finisce il {date}.")) }
            else { good(format!("Supportato fino al {date}.")) }
        }),
        None if field("ID").as_deref() == Some("arch") => good("Arch non ha una data di fine supporto: contano gli aggiornamenti."),
        None => Err("il sistema non dice fino a quando è supportato".into()),
    });
    let foreign = if nixos.is_some() { ask(&["nix-env", "-q"]) } else {
        // pacman ends with 1 and prints nothing when there are none.
        ask(&["pacman", "-Qmq"]).or_else(|e| if e == "non riuscito" { Ok(String::new()) } else { Err(e) })
    };
    check("8.19", "Software estraneo", foreign.and_then(|t| if t.is_empty() { good("Nessun software installato fuori dal sistema previsto.") }
        else { warn(format!("Installati a parte: {}. Nessuno li aggiorna per voi.", t.split_whitespace().collect::<Vec<_>>().join(", "))) }));
    check("8.24", "Disco cifrato", ask(&["findmnt", "-no", "SOURCE", "/"]).and_then(|dev| {
        let dev = dev.split('[').next().unwrap_or_default().to_string();
        if !dev.starts_with("/dev/") { return Err(format!("la radice sta su «{dev}»")) }
        let tree = ask(&["lsblk", "-sJo", "NAME,TYPE", &dev])?;
        if tree.contains("\"crypt\"") { good("Il disco di sistema è cifrato.") } else { warn("Il disco di sistema non è cifrato: chi porta via la macchina legge configurazione e chiavi.") }
    }));
    check("8.6", "Spazio e connessioni", ask(&["df", "--output=pcent", "/var"]).and_then(|t| {
        let disk: u64 = t.lines().last().and_then(|l| l.trim().trim_end_matches('%').parse().ok()).ok_or("df non risponde come previsto")?;
        let read = |name: &str| fs::read_to_string(format!("/proc/sys/net/netfilter/{name}")).ok().and_then(|n| n.trim().parse::<u64>().ok()).ok_or(format!("{name} non si legge"));
        let conns = read("nf_conntrack_count")? * 100 / read("nf_conntrack_max")?.max(1);
        let text = format!("Disco al {disk}%, tabella delle connessioni al {conns}%");
        match disk.max(conns) { 96.. => bad(format!("{text}: i log o le nuove connessioni possono andare persi.")), 81.. => warn(format!("{text}: manca poco.")), _ => good(format!("{text}.")) }
    }));
    out.sort_by_key(|c| c.state);
    out
}

/// When the system was last updated, and whether a new kernel waits for a reboot.
fn updated(nixos: Option<u64>) -> Result<(u64, bool), String> {
    if let Some(when) = nixos {
        let kernel = |of: &str| fs::canonicalize(format!("/run/{of}/kernel")).ok();
        return Ok((when, kernel("booted-system") != kernel("current-system")));
    }
    let log = fs::read("/var/log/pacman.log").map_err(|_| "non è NixOS e non è Arch, non so dove guardare")?;
    let log = String::from_utf8_lossy(&log);
    let line = log.lines().rev().find(|l| l.contains("starting full system upgrade")).ok_or("nel registro di pacman non c'è nessun aggiornamento completo")?;
    let kernel = ask(&["uname", "-r"])?;
    Ok((epoch(line.trim_start_matches('[').split(']').next().unwrap_or_default())?, !Path::new("/usr/lib/modules").join(kernel).exists()))
}

const PLAIN: [&str; 2] = [
    "Questa pagina controlla il firewall, non la vostra organizzazione.",
    "slopwall non è certificato ISO 27001 e nessun prodotto può esserlo: il certificato riguarda il sistema di gestione di un'organizzazione. Tutto verde vuol dire che questi controlli sono passati adesso, non che siete conformi.",
];
const LIMITS: &str = "Le soglie (7, 30 e 90 giorni, 5 amministratori) sono di slopwall, non della norma. Le vostre le decidete voi.";
const YOURS: &[&str] = &[
    "Analisi dei rischi, politiche, Dichiarazione di applicabilità, audit interni e riesame della direzione.",
    "Persone e sede: chi entra, chi se ne va, chi ha la chiave della sala.",
    "Rivedere a scadenze fisse amministratori, regole e porte aperte. Un motivo scritto non è un'approvazione.",
    "Un server di log separato, i tempi di conservazione, e qualcuno che legga.",
    "Tenere le copie altrove e provare davvero un ripristino.",
    "Malware sui dispositivi, fuga di dati, ridondanza: slopwall non li copre. Suricata riconosce solo traffico già noto e non cifrato.",
    "Se usate l'agente AI: configurazione e nomi dei dispositivi vanno a un fornitore esterno, valutatelo.",
    "Se usate le notifiche: chi gestisce quel server legge nomi utente e indirizzi bannati.",
    "L'hardware: una macchina fuori dal supporto del produttore è un rischio da scrivere nella vostra analisi.",
];

fn label(s: State) -> &'static str {
    match s { Bad => "non conforme", Warn => "attenzione", Good => "ok" }
}

fn counts(all: &[Check]) -> String {
    let n = |s| all.iter().filter(|c| c.state == s).count();
    format!("Non conforme: {}. Attenzione: {}. Ok: {}.", n(Bad), n(Warn), n(Good))
}

pub fn page(cx: &Ctx) -> Html {
    let all = checks(cx);
    html! {
        section.box {
            p { b { (PLAIN[0]) } " " (PLAIN[1]) }
            p { b { (counts(&all)) } }
            form method="post" { button.main name="do" value="report" { "Scarica il rapporto (testo)" } }
        }
        section.box {
            h2 { "Controlli eseguiti adesso" }
            (table(&["Controllo", "Cosa", "Esito", "Cosa si vede"], &all.iter().map(|c| vec![html! { (c.control) }, html! { (c.title) },
                match c.state { Bad => html! { span.block { "✖ " (label(Bad)) } }, Warn => html! { mark { (label(Warn)) } }, Good => html! { span.pass { "✔ " (label(Good)) } } },
                html! { bdi { (c.text) } }]).collect::<Vec<_>>()))
            p.hint { "I numeri sono quelli dell'Allegato A di ISO/IEC 27001:2022. " (LIMITS) }
        }
        section.box { h2 { "Cosa resta a voi" } ul { @for y in YOURS { li { (y) } } } }
    }
}

pub fn post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    if get(form, "do") != "report" {
        return Err("Questo pulsante non esiste".into());
    }
    let text = report(cx);
    audit::log(&cx.who, "Scaricato il rapporto dei controlli ISO 27001");
    Ok(Reply::File(format!("slopwall-iso27001-{}.txt", day()), text.into_bytes()))
}

/// Everything an auditor can keep: the checks, who changed what and why, and the raw log with its hashes.
fn report(cx: &Ctx) -> String {
    let all = checks(cx);
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let (lines, _) = audit::verify();
    let chain = chain::read(&state_dir());
    let mut t = format!("SLOPWALL {}: CONTROLLI PER ISO/IEC 27001:2022, ALLEGATO A\n\nMacchina: {}\nData: {}\nScaricato da: {}\n\n{}\n{}\n\n{}\n\n",
        env!("CARGO_PKG_VERSION"), host.trim(), sys::date(sys::now()), cx.who, PLAIN[0], PLAIN[1], counts(&all));
    for c in &all {
        t += &format!("[{}] {} {}\n    {}\n", label(c.state), c.control, c.title, c.text);
    }
    t += &format!("\n{LIMITS}\n\nCOSA RESTA ALL'ORGANIZZAZIONE\n\n");
    for y in YOURS { t += &format!("- {y}\n") }
    t += "\nMODIFICHE CONFERMATE (data, chi, SHA-256 della configurazione, motivo)\n\n";
    for (l, sha, why) in audit::confirms(&lines) { t += &format!("{}  {}  {sha}  {}\n", sys::date(l.time), l.who, if why.is_empty() { "nessun motivo" } else { why }) }
    t += "\nSLOPCHAIN, UNA RIGA PER BLOCCO\n\n";
    for b in &chain.blocks { t += &format!("{}\n", serde_json::to_string(b).unwrap()) }
    t += "\nREGISTRO DI AUDIT, UNA RIGA PER EVENTO\nhash = SHA-256 dell'elenco JSON [prev, time, who, what] senza spazi; prev = hash della riga prima.\n\n";
    for l in &lines { t += &format!("{}\n", serde_json::to_string(l).unwrap()) }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sshd_keys_in_any_case_and_dates() {
        let conf = Ok("PasswordAuthentication no\npermitrootlogin prohibit-password".to_string());
        assert_eq!((sshd(&conf, "passwordauthentication"), sshd(&conf, "PermitRootLogin")), (Ok("no".into()), Ok("prohibit-password".into())));
        assert!(sshd(&conf, "permitemptypasswords").is_err() && sshd(&Err("x".into()), "permitrootlogin").is_err());
        assert_eq!(epoch("2026-12-01T10:00:00+0000"), Ok(1796119200));
        assert!(epoch("--set=now").is_err() && epoch("").is_err());
    }
}
