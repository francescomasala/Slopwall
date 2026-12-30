//! Sistema, Ora di rete, Alimentazione: what the Linux under the firewall is and does.
use crate::{audit, config::{Kind, section}, engine, gui::{Ctx, Pairs, Reply, ago, bytes, frame, get, num, output, table}, pages, suricata, sys};
use maud::{Html, html};
use std::{collections::HashMap, fs, os::unix::fs::MetadataExt, path::{Path, PathBuf}, sync::Mutex, thread, time::Duration};

pub fn read(path: impl AsRef<Path>) -> String {
    String::from_utf8_lossy(&fs::read(path).unwrap_or_default()).trim().to_string()
}

fn uptime() -> f64 {
    read("/proc/uptime").split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0.0)
}

// ---------------------------------------------------------------- Accesso

/// Brings the GUI to the browser of whoever is reading.
pub fn tunnel(cx: &Ctx) -> String {
    let host = cx.e.ifaces(&cx.e.view().running).ok().and_then(|l| Some(l.iter().find(|i| i["role"] == "mgmt")?["addr"][0].as_str()?.split('/').next()?.to_string()));
    format!("ssh -L 8080:{} {}@{}", engine::socket().display(), cx.who, host.unwrap_or("INDIRIZZO-DI-MGMT".into()))
}

pub fn access(cx: &Ctx) -> Html {
    let fields = |path: &str| read(path).lines().map(|l| l.split(':').map(String::from).collect()).filter(|f: &Vec<_>| f.len() > 3).collect::<Vec<_>>();
    let (groups, users) = (fields("/etc/group"), fields("/etc/passwd"));
    // Whoever may open the socket is an admin, whatever its group is called.
    let socket = fs::metadata(engine::socket()).ok();
    let group = groups.iter().find(|g| socket.as_ref().map_or(g[0] == "wheel", |s| g[2] == s.gid().to_string()));
    let (name, gid) = group.map_or(("?", "?"), |g| (&g[0], &g[2]));
    let mut who: Vec<&str> = users.iter().filter(|u| u[2] == "0" || u[3] == gid).map(|u| u[0].as_str()).collect();
    who.extend(group.iter().flat_map(|g| g[3].split(',')).filter(|m| !m.is_empty()));
    who.sort();
    who.dedup();
    let rows: Vec<_> = who.iter().map(|n| {
        let shell = users.iter().find(|u| u[0] == *n).and_then(|u| u.get(6)).map_or("", String::as_str);
        vec![html! { b { (n) } @if *n == cx.who { " (sei tu)" } }, html! { @if *n == "root" { "è root" } @else { "è nel gruppo " (name) } }, html! { @if shell.is_empty() { span.none { "non è in /etc/passwd" } } @else { code { (shell) } } }]
    }).collect();
    html! {
        section.box {
            h2 { "Chi può amministrare" }
            p { "Sei collegato come " b { (cx.who) } ". Chi può aprire " code { (engine::socket().display()) } " può fare tutto: "
                @if let Some(s) = &socket { "gruppo " b { (name) } ", modo " code { (format!("{:o}", s.mode() & 0o777)) } "." } @else { "ora però quel socket non si legge." } }
            (table(&["Utente", "Perché", "Shell"], &rows))
            p.hint { "Una shell come nologin non basta a tenere fuori qualcuno: il tunnel SSH si apre lo stesso. Va tolto dal gruppo." }
            @if who.iter().filter(|n| **n != "root").count() < 2 { p.warn { "C'è meno di due amministratori oltre a root. Con «Quattro occhi» acceso chi applica non può confermare, quindi tornerebbero sempre le regole di prima." } }
            p { "«Quattro occhi» serve contro la fretta, non contro un collega con sudo: da root si può confermare anche il proprio lavoro." }
        }
        section.box {
            h2 { "Aggiungere o togliere qualcuno" }
            p { "Gli utenti sono quelli di Linux. Su NixOS si scrivono nella configurazione, poi " code { "sudo nixos-rebuild switch" } ":" }
            pre.output tabindex="0" { "users.users.NOME = {\n  isNormalUser = true;\n  extraGroups = [ \"wheel\" ];\n  openssh.authorizedKeys.keys = [ \"ssh-ed25519 ...\" ];\n};" }
            p { "Su Arch e Omarchy:" }
            pre.output tabindex="0" { "sudo usermod -aG wheel NOME   # aggiunge\nsudo gpasswd -d NOME wheel    # toglie" }
            p.hint { "Chi viene tolto resta dentro finché non chiude la sessione SSH." }
        }
        section.box {
            h2 { "Come si arriva qui" }
            pre.output tabindex="0" { (tunnel(cx)) }
            p { "Poi apri " code { "http://localhost:8080" } " finché la sessione SSH è aperta. SSH risponde solo sull'interfaccia di management." }
            p { b { "Qui non c'è una password, apposta. " } "La GUI non ascolta sulla rete: prima ti riconosce SSH, poi decide il gruppo. Una password in meno da scrivere sul post-it." }
        }
    }
}

// ---------------------------------------------------------------- Firmware

pub fn firmware(_cx: &Ctx) -> Html {
    let os = read("/etc/os-release");
    let field = |key: &str| os.lines().find_map(|l| l.strip_prefix(key)).unwrap_or_default().trim_matches('"');
    let first = |cmd: &[&str]| match sys::run(cmd) {
        Ok(o) => html! { (o.lines().next().unwrap_or_default()) },
        Err(e) => html! { span.block { (e) } },
    };
    let kernel = read("/proc/sys/kernel/osrelease");
    let row = |name: &str, what: Html| vec![html! { b { (name) } }, what];
    html! {
        section.box {
            h2 { "Cosa gira" }
            (table(&["Componente", "Versione"], &[
                row("slopwall", html! { (env!("CARGO_PKG_VERSION")) }),
                row("Sistema", html! { @if os.is_empty() { span.block { "manca /etc/os-release" } } @else { (field("PRETTY_NAME=")) } }),
                row("Kernel", html! { (kernel) }),
                row("nftables", first(&["nft", "--version"])),
                row("systemd", first(&["systemctl", "--version"])),
            ]))
            p { "Da qui non si aggiorna niente e niente si aggiorna da solo: i comandi qui sotto si danno via SSH. Il pulsante «Aggiorna tutto» era pronto, poi ci siamo voluti bene." }
        }
        @if field("ID=") == "nixos" { (nixos()) }
        @else if field("ID=") == "arch" || field("ID_LIKE=").contains("arch") { (arch(&kernel)) }
        @else { section.box { p.warn { "slopwall è pensato per NixOS e per Arch o Omarchy. Per questo sistema non conosciamo i comandi di aggiornamento." } } }
    }
}

fn nixos() -> Html {
    let real = |p: &str| fs::canonicalize(p).ok();
    let (now, booted, next) = (real("/run/current-system"), real("/run/booted-system"), real("/nix/var/nix/profiles/system"));
    let mut all: Vec<(u32, PathBuf, u64)> = fs::read_dir("/nix/var/nix/profiles").into_iter().flatten().flatten().filter_map(|f| {
        let n = f.file_name().to_str()?.strip_prefix("system-")?.strip_suffix("-link")?.parse().ok()?;
        Some((n, fs::canonicalize(f.path()).ok()?, f.metadata().ok()?.mtime() as u64))
    }).collect();
    all.sort_by_key(|g| std::cmp::Reverse(g.0));
    let version = |p: &Option<PathBuf>| p.as_ref().map_or("non leggibile".into(), |p| read(p.join("nixos-version")));
    let same = |a: &Option<PathBuf>, p: &Path| a.as_deref() == Some(p);
    let rows: Vec<_> = all.iter().map(|(n, p, made)| vec![html! { b { (n) } }, html! { (sys::date(*made)) }, html! { (read(p.join("nixos-version"))) },
        html! { @if same(&now, p) { mark { "in uso" } " " } @if same(&booted, p) { mark { "avviata" } " " } @if same(&next, p) { mark { "al prossimo avvio" } } }]).collect();
    let kernel = |s: &Option<PathBuf>| s.as_ref().and_then(|p| fs::canonicalize(p.join("kernel")).ok());
    let there = |p: &str| Path::new("/etc/nixos").join(p).exists();
    let update = if there("flake.nix") {
        "sudo nix flake update --flake /etc/nixos\nsudo nixos-rebuild switch"
    } else if !there("configuration.nix") && there("slopwall/flake.nix") {
        // The way host.nix tells people to install.
        "sudo nix flake update --flake /etc/nixos/slopwall\nsudo nixos-rebuild switch --flake /etc/nixos/slopwall#asa"
    } else {
        "sudo nixos-rebuild switch --upgrade"
    };
    html! {
        section.box {
            h2 { "Generazioni di NixOS" }
            p { "In uso " b { (version(&now)) } ", avviata con " b { (version(&booted)) } "." }
            @if kernel(&now) != kernel(&booted) { p.warn { b { "Serve un riavvio: " } "il kernel installato non è quello che sta girando." } }
            (table(&["Generazione", "Creata", "Versione", "Stato"], &rows))
        }
        section.box {
            h2 { "Aggiornare" }
            pre.output tabindex="0" { (update) }
            h2 { "Tornare indietro" }
            pre.output tabindex="0" { "sudo nixos-rebuild switch --rollback" }
            p { "Se non si avvia più, scegli una generazione più vecchia nel menu di avvio, anche dalla console seriale. Regole e impostazioni di slopwall stanno in " code { (engine::state_dir().display()) } " e non tornano indietro con la generazione: per quelle c'è " a href="/system/config/history" { "lo storico" } "." }
        }
    }
}

fn arch(kernel: &str) -> Html {
    let log = read("/var/log/pacman.log");
    // [2026-12-29T13:37:00+0100] [PACMAN] starting full system upgrade
    let last = log.lines().rev().find(|l| l.contains("starting full system upgrade")).and_then(|l| l.get(1..17)).map(|t| t.replace('T', " "));
    html! {
        section.box {
            h2 { "Pacchetti" }
            @if log.is_empty() { p.warn { "Manca /var/log/pacman.log: non si sa quando è stato fatto l'ultimo aggiornamento." } }
            @else { p { "Ultimo aggiornamento completo: " b { (last.unwrap_or("mai registrato".into())) } "." } }
            @if !Path::new("/usr/lib/modules").join(kernel).exists() { p.warn { b { "Serve un riavvio: " } "i moduli del kernel che sta girando non ci sono più, e le regole nuove potrebbero non caricarsi." } }
        }
        section.box {
            h2 { "Aggiornare" }
            pre.output tabindex="0" { "omarchy update      # Omarchy: fa anche uno snapshot\nsudo pacman -Syu    # Arch senza Omarchy" }
            h2 { "Tornare indietro" }
            pre.output tabindex="0" { "omarchy snapshot list\nomarchy snapshot restore NUMERO\n\n# Arch senza Omarchy, un pacchetto alla volta:\nsudo pacman -U /var/cache/pacman/pkg/PACCHETTO-VERSIONE-x86_64.pkg.tar.zst" }
            p { "Regole e impostazioni di slopwall stanno in " code { (engine::state_dir().display()) } ": per tornare indietro solo con quelle c'è " a href="/system/config/history" { "lo storico" } "." }
        }
    }
}

// ---------------------------------------------------------------- Servizi

/// Unit, what it does, what a person may do to it. No other name ever reaches systemctl or journalctl.
const UNITS: &[(&str, &str, &[(&str, &str)])] = &[
    ("slopwall-load", "Mette le regole nel kernel prima che parta la rete", &[]),
    ("slopwall-gui", "Questa interfaccia, le regole in prova, orari e pianificazioni", &[("restart", "Riavvia")]),
    ("slopwall-dns", "DNS e DHCP per le reti interne", &[("start", "Avvia"), ("stop", "Ferma"), ("restart", "Riavvia")]),
    ("slopwall-suricata", "Suricata, che guarda dentro il traffico", &[("restart", "Riavvia")]),
    ("slopwall-ipsec", "strongSwan, i tunnel IPsec verso le altre sedi", &[("restart", "Riavvia")]),
    ("slopwall-routing", "FRR, che parla BGP e OSPF con gli altri router", &[("restart", "Riavvia")]),
    ("sshd", "SSH, l'unica strada per arrivare qui", &[("restart", "Riavvia")]),
    ("systemd-networkd", "Indirizzi e rotte", &[]),
    ("NetworkManager", "Indirizzi e rotte", &[]),
    ("systemd-timesyncd", "Ora di rete", &[]),
    ("chronyd", "Ora di rete", &[]),
];

type Unit = (&'static (&'static str, &'static str, &'static [(&'static str, &'static str)]), HashMap<String, String>);

/// Those of the list that this system has.
fn units() -> Result<Vec<Unit>, String> {
    let mut cmd = vec!["systemctl", "show", "-p", "LoadState,ActiveState,SubState,StateChangeTimestampMonotonic,MemoryCurrent"];
    cmd.extend(UNITS.iter().map(|u| u.0));
    let out = sys::run(&cmd)?;
    Ok(UNITS.iter().zip(out.split("\n\n").map(|b| b.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect::<HashMap<String, String>>()))
        .filter(|(_, p)| p.get("LoadState").is_some_and(|s| s != "not-found")).collect())
}

pub fn services_live(_cx: &Ctx) -> Html {
    let list = match units() {
        Ok(l) => l,
        Err(e) => return html! { (output(&Err(e))) },
    };
    let up = uptime();
    let rows: Vec<_> = list.iter().map(|((name, ..), p)| {
        let get = |k: &str| p.get(k).map_or("", String::as_str);
        let since = get("StateChangeTimestampMonotonic").parse::<f64>().ok().filter(|t| *t > 0.0).map(|t| ago((up - t / 1e6).max(0.0) as u64));
        vec![html! { b { (name) } }, match (get("ActiveState"), get("SubState")) {
            ("active", "exited") => html! { span.pass { "✔ fatto" } },
            ("active", _) if *name == "slopwall-suricata" && !suricata::awake() => html! { "si sta avviando, non guarda ancora" },
            ("active", _) => html! { span.pass { "▶ in funzione" } },
            ("failed", _) => html! { span.block { "✖ guasto" } },
            ("inactive", _) => html! { span.none { "■ fermo" } },
            (_, "auto-restart") => html! { span.block { "✖ cade e riparte" } },
            (state, _) => html! { (state) },
        }, html! { (since.unwrap_or("mai partito".into())) }, html! { (get("MemoryCurrent").parse::<f64>().ok().filter(|b| *b < 1e15).map_or("–".into(), bytes)) }]
    }).collect();
    table(&["Servizio", "Stato", "Da", "Memoria"], &rows)
}

pub fn services(cx: &Ctx) -> Html {
    html! {
        (asked())
        section.box { h2 { "Stato" } (frame("services", "h-l")) }
        section.box {
            h2 { "Comandi" }
            @match units() {
                Err(e) => { (output(&Err(e))) p { "Senza systemd i servizi non si possono né vedere né comandare da qui." } }
                Ok(list) => form method="post" action=(cx.path) { (table(&["Servizio", "A cosa serve", "Comandi"], &list.iter().map(|((unit, what, acts), _)| vec![
                    html! { b { (unit) } " " a href={ "/system/log/general?unit=" (unit) } { "log" } }, html! { (what) },
                    html! { @for (act, label) in *acts { button name="do" value={ (act) ":" (unit) } aria-label={ (label) " " (unit) } { (label) } " " } @if acts.is_empty() { span.none { "–" } } },
                ]).collect::<Vec<_>>())) }
            }
            ul {
                li { b { "slopwall-gui: " } "al riavvio la bozza si perde e le regole non ancora confermate tornano quelle di prima. Il tunnel SSH resta aperto." }
                li { b { "slopwall-dns: " } "vince la configurazione: se DNS e DHCP sono accesi, entro 15 secondi ripartono da soli. Per spegnerli davvero c'è " a href="/services/dns/general" { "Servizi: DNS e DHCP: Generale" } ". Senza, in casa si dirà che non va internet." }
                li { b { "sshd: " } "le sessioni già aperte restano aperte. Tienine una finché non hai provato ad aprirne un'altra." }
            }
        }
    }
}

pub fn services_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let (act, unit) = get(form, "do").split_once(':').unwrap_or_default();
    let (unit, _, acts) = UNITS.iter().find(|u| u.0 == unit).ok_or("Questo servizio non è nell'elenco")?;
    let (act, label) = acts.iter().find(|a| a.0 == act).ok_or(format!("Questo comando per {unit} non c'è"))?;
    if *unit == "slopwall-gui" {
        return Ok(later(cx, "Riavvio della GUI", &["systemctl", "restart", "--no-block", "slopwall-gui"]));
    }
    if *unit == "slopwall-suricata" {
        return pages::suricata::restart(cx);
    }
    audit::log(&cx.who, &format!("{label} {unit}"));
    sys::run(&["systemctl", act, unit])?;
    Ok(Reply::Go(cx.path.clone()))
}

// ---------------------------------------------------------------- Attività

/// Name, CPU ticks used so far and memory, out of /proc/PID/stat.
fn stat(line: &str) -> Option<(String, u64, u64)> {
    // The name is in parentheses and may contain anything, parentheses too.
    let (name, rest) = (line.get(line.find('(')? + 1..line.rfind(')')?)?, line.get(line.rfind(')')? + 2..)?);
    let f: Vec<u64> = rest.split(' ').map(|n| n.parse().unwrap_or(0)).collect();
    // Pages are 4 kB on x86.
    Some((name.into(), f.get(11)? + f.get(12)?, f.get(21)? * 4096))
}

fn processes() -> HashMap<u32, (String, u64, u64)> {
    fs::read_dir("/proc").into_iter().flatten().flatten().filter_map(|d| Some((d.file_name().to_str()?.parse().ok()?, stat(&read(d.path().join("stat")))?))).collect()
}

fn ticks() -> (u64, usize) {
    let stat = read("/proc/stat");
    let total = stat.lines().next().unwrap_or_default().split_whitespace().skip(1).take(8).filter_map(|n| n.parse::<u64>().ok()).sum();
    (total, stat.lines().filter(|l| l.starts_with("cpu")).count().saturating_sub(1))
}

pub fn activity(cx: &Ctx) -> Html {
    let (before, (start, _)) = (processes(), ticks());
    thread::sleep(Duration::from_millis(300));
    let (after, (end, cores)) = (processes(), ticks());
    let passed = end.saturating_sub(start).max(1) as f64;
    let mut list: Vec<_> = after.iter().map(|(pid, (name, cpu, mem))| (pid, name, cpu.saturating_sub(before.get(pid).map_or(*cpu, |b| b.1)) as f64 * 100.0 / passed, *mem)).collect();
    let mem = read("/proc/meminfo");
    let kb = |key: &str| mem.lines().find_map(|l| l.strip_prefix(key)?.split_whitespace().next()?.parse::<f64>().ok()).unwrap_or(0.0) * 1024.0;
    let load = read("/proc/loadavg");
    let mut top = |by_memory: bool| {
        list.sort_by(|a, b| if by_memory { b.3.cmp(&a.3) } else { b.2.total_cmp(&a.2).then(b.3.cmp(&a.3)) });
        let rows: Vec<_> = list.iter().take(12).map(|(pid, name, cpu, mem)| {
            let user = fs::metadata(format!("/proc/{pid}")).map_or("–".into(), |m| sys::user(m.uid()));
            vec![html! { (pid) }, html! { bdi { (name) } }, html! { (user) }, html! { (format!("{cpu:.1} %").replace('.', ",")) }, html! { (bytes(*mem as f64)) }]
        }).collect();
        table(&["PID", "Processo", "Utente", "CPU", "Memoria"], &rows)
    };
    html! {
        section.box {
            p { "Acceso da " b { (ago(uptime() as u64)) } ". Carico " b { (load.split(' ').take(3).collect::<Vec<_>>().join("  ").replace('.', ",")) } " (1, 5 e 15 minuti) su " (cores) " core. Memoria " b { (bytes(kb("MemTotal:") - kb("MemAvailable:"))) } " su " (bytes(kb("MemTotal:"))) ". Processi " b { (num(after.len() as u64)) } "." }
            p.hint { "La CPU è misurata per 0,3 secondi, in percentuale di tutti i core insieme. Un carico più alto del numero di core vuol dire che c'è la fila." }
            a.button href=(cx.path) { "Misura di nuovo" }
        }
        section.box { h2 { "Chi usa la CPU" } (top(false)) }
        section.box { h2 { "Chi usa la memoria" } (top(true)) }
    }
}

// ---------------------------------------------------------------- File di log

fn journal(cx: &Ctx, boot: bool) -> Html {
    let (unit, q) = (get(&cx.query, "unit"), get(&cx.query, "q").trim());
    let known = UNITS.iter().map(|u| u.0).find(|u| *u == unit);
    // shortcut: searches 10000 lines and not the whole journal, use --grep if people need older ones.
    let mut cmd = vec!["journalctl", "--no-pager", "-o", "short-iso", "-n", if boot { "+10000" } else { "10000" }];
    if boot { cmd.push("-b") }
    if unit == "kernel" { cmd.push("-k") }
    if let Some(u) = known { cmd.extend(["-u", u]) }
    let out = sys::run(&cmd);
    let hits: Vec<&str> = out.as_deref().unwrap_or_default().lines().filter(|l| !l.starts_with("-- ") && l.to_lowercase().contains(&q.to_lowercase())).collect();
    let shown: Vec<&str> = if boot { hits.iter().take(1000).copied().collect() } else { hits.iter().rev().take(200).copied().collect() };
    html! { section.box {
        form.toolbar action=(cx.path) {
            select name="unit" aria-label="Da chi" {
                option value="" { "Tutto" }
                option value="kernel" selected[unit == "kernel"] { "Kernel" }
                @for u in UNITS { option value=(u.0) selected[unit == u.0] { (u.0) } }
            }
            input type="search" name="q" value=(q) placeholder="Cerca nel testo" aria-label="Cerca nel testo";
            button { "Filtra" }
        }
        @if let Err(e) = &out { (output(&Err(e.clone()))) }
        @if shown.is_empty() {
            p.empty { @if q.is_empty() { "Il journal non ha niente da mostrare" } @else { "Nessuna riga con questo testo" } @if known.is_some() { " per " (unit) } "." }
            @if out.is_err() || q.is_empty() && known.is_none() {
                p { "Un sistema acceso scrive sempre qualcosa, quindi il journal non si legge. Via SSH controlla:" }
                pre.output tabindex="0" { "systemctl status systemd-journald\nsudo journalctl -n 20\nls -ld /var/log/journal /run/log/journal" }
                p { "Il servizio slopwall-gui legge il journal come root. Se " code { "sudo journalctl" } " funziona e questa pagina no, è la sandbox del servizio che nasconde i file." }
            }
        } @else {
            p.count { @if boot { "Le prime " (num(shown.len() as u64)) " righe di questo avvio, in ordine" } @else { "Le ultime " (num(shown.len() as u64)) " righe, le più recenti in alto" } @if !q.is_empty() { ", cercate tra 10.000" } "." }
            pre.output tabindex="0" { (shown.join("\n")) }
        }
    } }
}

pub fn log_general(cx: &Ctx) -> Html {
    journal(cx, false)
}

pub fn log_boot(cx: &Ctx) -> Html {
    journal(cx, true)
}

// ---------------------------------------------------------------- Ora di rete, parametri

pub fn ntp(_cx: &Ctx) -> Html {
    let show = |what: &str| sys::run(&["timedatectl", what]).map(|o| o.lines().filter_map(|l| l.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>());
    let base = show("show");
    let sync = show("show-timesync").unwrap_or_default();
    // Prints a table for people, and the offset is nowhere else.
    let offset = sys::run(&["timedatectl", "timesync-status"]).ok().and_then(|o| o.lines().find_map(|l| Some(l.trim().strip_prefix("Offset:")?.trim().to_string())));
    let chrony = sys::run(&["chronyc", "-n", "tracking"]).ok();
    let server = [sync.get("ServerName"), sync.get("ServerAddress")].into_iter().flatten().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(", ");
    let known = ["LinkNTPServers", "SystemNTPServers", "FallbackNTPServers"].iter().filter_map(|k| sync.get(*k)).filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" ");
    let row = |name: &str, what: Html| vec![html! { b { (name) } }, what];
    let or = |s: String| html! { @if s.is_empty() { span.none { "non si sa" } } @else { (s) } };
    html! {
        section.box {
            h2 { "Che ore sono" }
            @match &base {
                Err(e) => { (output(&Err(e.clone()))) p { "Ora di questo apparecchio: " b { (sys::date(sys::now())) } "." } }
                Ok(b) => (table(&["Voce", "Valore"], &[
                    row("Ora di questo apparecchio", html! { (sys::date(sys::now())) }),
                    row("Fuso orario", or(b.get("Timezone").cloned().unwrap_or_default())),
                    row("Sincronizzazione accesa", html! { @if b.get("NTP").is_some_and(|v| v == "yes") { span.pass { "sì" } } @else { span.block { "no" } } }),
                    row("Orologio sincronizzato", html! { @if b.get("NTPSynchronized").is_some_and(|v| v == "yes") { span.pass { "sì" } } @else { span.block { "no" } } }),
                    row("Server in uso", or(server)),
                    row("Server configurati", or(known)),
                    row("Scarto", or(offset.unwrap_or_default())),
                ]))
            }
            @if let Some(t) = chrony { h2 { "chrony" } (output(&Ok(t))) (output(&sys::run(&["chronyc", "-n", "sources"]))) }
            p { "Orari, pianificazioni, log e registro di audit usano quest'ora: se è sbagliata, sbagliano tutti insieme e con grande sicurezza." }
        }
        section.box {
            h2 { "Cambiare server" }
            p { "Su NixOS, nella configurazione:" }
            pre.output tabindex="0" { "networking.timeServers = [ \"ntp1.inrim.it\" \"ntp2.inrim.it\" ];" }
            p { "Su Arch e Omarchy, in " code { "/etc/systemd/timesyncd.conf" } ":" }
            pre.output tabindex="0" { "[Time]\nNTP=ntp1.inrim.it ntp2.inrim.it" }
            pre.output tabindex="0" { "sudo timedatectl set-ntp true\nsudo systemctl restart systemd-timesyncd" }
            p { "slopwall non distribuisce l'ora alla LAN: i dispositivi la chiedono a Internet, ognuno al suo oracolo." }
        }
    }
}

pub fn sysctl(cx: &Ctx) -> Html {
    let sec = section("sysctl").fields.iter().find(|f| f.key == "key").map(|f| &f.kind);
    let Some(Kind::Pick(keys)) = sec else { return html! {} };
    let wanted = cx.e.view().running.sysctl;
    let rows: Vec<_> = keys.iter().map(|(key, _)| {
        let now = read(Path::new("/proc/sys").join(key.replace('.', "/")));
        let want = wanted.iter().rev().find(|s| s.on && s.key == *key).map(|s| s.value.to_string());
        vec![html! { code { (key) } }, html! { @if now.is_empty() { span.none { "questo kernel ora non ce l'ha" } } @else { b { (now) } } },
            html! { @match &want { None => span.none { "non lo tocca" }, Some(w) if *w == now => span.pass { (w) }, Some(w) => span.block { (w) " (non è in vigore)" } } }]
    }).collect();
    html! { section.box {
        h2 { "Valori in questo momento" }
        (table(&["Parametro", "Nel kernel", "Chiesto da slopwall"], &rows))
        p.hint { "Si possono cambiare solo questi: un nome libero permetterebbe a una proposta di spegnere le protezioni." }
    } }
}

// ---------------------------------------------------------------- Alimentazione

/// The last thing asked of systemd that stops us too. A restart empties it, so it cannot lie about the past.
static ASKED: Mutex<Option<String>> = Mutex::new(None);

fn asked() -> Html {
    html! { @if let Some(text) = &*ASKED.lock().unwrap() { section.box { p.warn role="status" { (text) } } } }
}

/// The answer has to leave before systemd stops this process.
fn later(cx: &Ctx, what: &'static str, cmd: &'static [&'static str]) -> Reply {
    audit::log(&cx.who, what);
    *ASKED.lock().unwrap() = Some(format!("{what}: chiesto da {} il {}. Se tra un minuto leggi ancora questa riga, non è successo niente.", cx.who, sys::date(sys::now())));
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(1));
        if let Err(e) = sys::run(cmd) {
            audit::log("sistema", &format!("{what} non riuscito: {e}"));
            *ASKED.lock().unwrap() = Some(format!("{what} non riuscito. {e}"));
        }
    });
    Reply::Go(cx.path.clone())
}

fn power(cx: &Ctx, truth: &str, button: &str, joke: &str) -> Html {
    let v = cx.e.view();
    html! {
        (asked())
        section.box {
            p.warn { b { (truth) } }
            @if v.pending.is_some() || v.draft != v.running { p.warn { "La bozza e le regole che nessuno ha confermato si perdono." } }
            form method="post" action=(cx.path) {
                p { label { input type="checkbox" name="sure" value="yes" required; " Ho capito: la rete si ferma per tutti" } }
                p { button.main name="do" value="go" { (button) } }
            }
            p.hint { (joke) }
        }
    }
}

fn sure(form: &Pairs) -> Result<(), String> {
    if get(form, "sure") == "yes" { Ok(()) } else { Err("Prima spunta la casella: la rete si ferma per tutti".into()) }
}

pub fn reboot(cx: &Ctx) -> Html {
    power(cx, "Internet, DNS, DHCP e VPN si fermano finché l'apparecchio non è ripartito. Di solito pochi minuti; se non riparte serve qualcuno davanti alla console.", "Riavvia adesso", "Le ventole chiedono se è per qualcosa che hanno detto.")
}

pub fn reboot_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    sure(form).map(|()| later(cx, "Riavvio del firewall", &["systemctl", "reboot"]))
}

pub fn off(cx: &Ctx) -> Html {
    power(cx, "L'apparecchio si spegne e non si riaccende da solo: serve qualcuno che prema il pulsante. Fino ad allora niente Internet, DNS, DHCP e VPN.", "Spegni adesso", "Quando le ventole tacciono si sente il frigo, e il frigo ha molte cose da dire.")
}

pub fn off_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    sure(form).map(|()| later(cx, "Spegnimento del firewall", &["systemctl", "poweroff"]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_with_odd_names_are_read() {
        let line = "42 (a) b (c) S 1 42 42 0 -1 4194304 85 0 0 0 7 5 0 0 20 0 1 0 478403 2928640 3 18446744073709551615 1 1";
        assert_eq!(stat(line), Some(("a) b (c".into(), 12, 12288)));
        assert_eq!(stat(""), None);
        assert!(processes()[&std::process::id()].2 > 0);
    }
}
