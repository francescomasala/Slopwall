//! Diagnostics. Commands only get values that were parsed first, run without the engine lock, and are stopped after a fixed time.
use super::MENU;
use crate::{audit, config::{Host, Mac, Net}, engine::tag, gui::{self, Ctx, Pairs, Reply, get, output, table}, sys};
use maud::{Html, html};
use serde_json::Value;
use std::{env, io, net::{IpAddr, SocketAddr, ToSocketAddrs}, process::{Command, Stdio}, time::{Duration, Instant}};
use tokio::{net::{TcpSocket, UdpSocket}, runtime::Handle, time::timeout};

// ---------------------------------------------------------------- what the tools share

fn missing(tool: &str) -> Option<String> {
    let found = env::split_paths(&env::var_os("PATH").unwrap_or_default()).any(|d| d.join(tool).is_file());
    let package = match tool { "dig" => "bind", "ping" | "tracepath" => "iputils", "ip" | "ss" => "iproute2", "stdbuf" => "coreutils", _ => tool };
    (!found).then(|| format!("Manca il comando {tool}: su NixOS lo porta il modulo di slopwall, su Arch il pacchetto {package}"))
}

/// Runs a tool for `secs` at most. What it printed counts even when it fails: a ping nobody answers is a result too.
fn tool(secs: u32, cmd: &[&str]) -> Result<Vec<u8>, String> {
    if let Some(why) = missing(cmd[0]) {
        return Err(why);
    }
    // --preserve-status: tcpdump ends well when it is stopped.
    // shortcut: a tcpdump that changes user (Debian) can only be stopped with CAP_KILL, so a unit that limits capabilities must keep it.
    let out = Command::new("timeout").args(["--preserve-status", "-k", "2", &secs.to_string()]).args(cmd).stdin(Stdio::null()).output().map_err(|e| format!("timeout: {e}"))?;
    if !out.status.success() && out.stdout.is_empty() {
        let why: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect();
        return Err(if why.is_empty() { format!("{}: nessun risultato in {secs} secondi", cmd[0]) } else { why });
    }
    Ok(out.stdout)
}

fn shown(out: Vec<u8>) -> Html {
    output(&Ok(String::from_utf8_lossy(&out).into_owned()))
}

/// The page after a POST: the form as it was sent, then the result or what is wrong.
fn again(cx: &Ctx, form: Html, done: Result<Html, String>) -> Reply {
    let item = MENU.iter().find(|i| i.path == cx.path);
    let page = |error, body| gui::page(cx, item.map_or("", |i| i.title), item, error, body);
    match done {
        Ok(out) => Reply::Page(page(None, html! { (form) section.box { h2 { "Risultato" } (out) } })),
        Err(why) => Reply::Bad(page(Some(&why), form)),
    }
}

/// Name and Linux interface of every network. Forms send the name, so a command only ever gets an interface from this list.
pub fn ifaces(cx: &Ctx) -> Vec<(String, String)> {
    let (cfg, s) = (cx.e.view().running, &cx.e.settings);
    let inside = cfg.inside(s).into_iter().map(|(name, dev, _)| (name, dev));
    [("wan".to_string(), s.wan.to_string())].into_iter().chain(cfg.spare().map(|w| ("wan 2".to_string(), w.to_string()))).chain(inside).chain(cfg.tunnels()).chain([("mgmt".to_string(), s.mgmt.to_string())]).collect()
}

/// None: the routing table decides.
fn iface(cx: &Ctx, form: &Pairs) -> Result<Option<String>, String> {
    match get(form, "iface") {
        "" => Ok(None),
        name => ifaces(cx).into_iter().find(|i| i.0 == name).map(|i| Some(i.1)).ok_or("Interfaccia: scegli una voce dell'elenco".into()),
    }
}

/// A name or an address. Neither can have spaces, or a "-" in front that a command would take for an option.
fn target(form: &Pairs, key: &str, label: &str) -> Result<String, String> {
    let s = get(form, key).trim();
    let s = s.strip_suffix('.').unwrap_or(s);
    if s.parse::<IpAddr>().is_ok() || s.parse::<Host>().is_ok() { return Ok(s.into()) }
    Err(format!("{label}: «{}» non va bene, serve un nome tipo nas.lan o un indirizzo IP", s.chars().take(60).collect::<String>()))
}

fn number(form: &Pairs, key: &str, label: &str, min: u32, max: u32) -> Result<u32, String> {
    get(form, key).trim().parse().ok().filter(|n| (min..=max).contains(n)).ok_or(format!("{label}: serve un numero da {min} a {max}"))
}

fn or<'a>(form: &'a Pairs, key: &str, default: &'a str) -> &'a str {
    if form.is_empty() { default } else { get(form, key) }
}

pub fn field(id: &str, label: &str, hint: &str, input: Html) -> Html {
    html! { div.field { label for=(id) { (label) } div { (input) @if !hint.is_empty() { p.hint { (hint) } } } } }
}

pub fn text(form: &Pairs, id: &str, label: &str, hint: &str) -> Html {
    field(id, label, hint, html! { input id=(id) name=(id) value=(get(form, id)) maxlength="253" autocomplete="off" spellcheck="false"; })
}

fn numeric(form: &Pairs, id: &str, label: &str, hint: &str, default: &str, min: u32, max: u32) -> Html {
    field(id, label, hint, html! { input type="number" id=(id) name=(id) value=(or(form, id, default)) min=(min) max=(max); })
}

pub fn choice(form: &Pairs, id: &str, label: &str, of: &[(&str, &str)]) -> Html {
    field(id, label, "", html! { select id=(id) name=(id) { @for (value, text) in of { option value=(value) selected[*value == get(form, id)] { (text) } } } })
}

fn iface_field(cx: &Ctx, form: &Pairs, any: Option<&str>) -> Html {
    let list: Vec<_> = ifaces(cx).into_iter().map(|(name, dev)| (format!("{} ({dev})", name.to_uppercase()), name)).collect();
    let of: Vec<_> = any.map(|text| ("", text)).into_iter().chain(list.iter().map(|(text, name)| (name.as_str(), text.as_str()))).collect();
    choice(form, "iface", "Interfaccia", &of)
}

fn tool_form(needs: Option<String>, intro: &str, fields: Html, buttons: &[(&str, &str)]) -> Html {
    html! { section.box {
        p { (intro) }
        @if let Some(why) = needs { p.warn { b { (why) } "." } }
        form.edit method="post" { (fields) p.buttons { @for (n, (what, label)) in buttons.iter().enumerate() { button.main[n == 0] name="do" value=(what) { (label) } " " } } }
    } }
}

// ---------------------------------------------------------------- DNS lookup

const RECORDS: &[&str] = &["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "SRV", "PTR", "CAA", "DS", "DNSKEY", "HTTPS", "TLSA", "ANY"];

fn dns_form(form: &Pairs) -> Html {
    let types: Vec<_> = RECORDS.iter().map(|r| (*r, *r)).collect();
    tool_form(missing("dig"), "Chiedi un nome, ricevi un numero: come in posta, ma si litiga meno per il turno.", html! {
        (text(form, "host", "Nome o indirizzo", "Con un indirizzo cerca il suo nome, qualunque sia il tipo di record"))
        (choice(form, "type", "Tipo di record", &types))
        (text(form, "server", "Server", "Vuoto: quello che usa il firewall"))
    }, &[("dns", "Cerca")])
}

fn dns_run(form: &Pairs) -> Result<Html, String> {
    let host = target(form, "host", "Nome")?;
    let kind = RECORDS.iter().find(|r| **r == get(form, "type")).ok_or("Tipo di record: scegli una voce dell'elenco")?;
    let at = if get(form, "server").trim().is_empty() { None } else { Some(format!("@{}", target(form, "server", "Server")?)) };
    let mut cmd = vec!["dig", "+time=2", "+tries=2"];
    cmd.extend(at.as_deref());
    // -q: a name like "mx" would otherwise be read as a record type.
    if host.parse::<IpAddr>().is_ok() { cmd.extend(["-x", &host]) } else { cmd.extend(["-t", kind, "-q", &host]) }
    tool(20, &cmd).map(shown)
}

pub fn dns(_cx: &Ctx) -> Html {
    dns_form(&vec![])
}

pub fn dns_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    Ok(again(cx, dns_form(form), dns_run(form)))
}

// ---------------------------------------------------------------- ping

fn ping_form(cx: &Ctx, form: &Pairs) -> Html {
    tool_form(missing("ping"), "Un pacchetto bussa e scappa. Se nessuno risponde, può darsi che in casa ci sia qualcuno che ignora gli ICMP.", html! {
        (text(form, "host", "Nome o indirizzo", ""))
        (numeric(form, "count", "Pacchetti", "Da 1 a 10, uno al secondo", "3", 1, 10))
        (iface_field(cx, form, Some("Decide la tabella di routing")))
    }, &[("ping", "Ping")])
}

fn ping_run(cx: &Ctx, form: &Pairs) -> Result<Html, String> {
    let (host, count, dev) = (target(form, "host", "Nome")?, number(form, "count", "Pacchetti", 1, 10)?.to_string(), iface(cx, form)?);
    let mut cmd = vec!["ping", "-n", "-W", "2", "-c", &count];
    if let Some(dev) = &dev { cmd.extend(["-I", dev]) }
    cmd.push(&host);
    tool(25, &cmd).map(shown)
}

pub fn ping(cx: &Ctx) -> Html {
    ping_form(cx, &vec![])
}

pub fn ping_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    Ok(again(cx, ping_form(cx, form), ping_run(cx, form)))
}

// ---------------------------------------------------------------- TCP port

const PATIENCE: Duration = Duration::from_secs(3);

fn port_form(cx: &Ctx, form: &Pairs) -> Html {
    tool_form(None, "Apre una connessione TCP dal firewall e riattacca. Dice se la porta risponde al firewall, non se le regole lasciano passare le altre macchine. Una alla volta: sul provarle tutte, il regolamento di rete dell'End Summer Camp dice «sì, lo fanno tutti, ma è illegale».", html! {
        (text(form, "host", "Nome o indirizzo", ""))
        (numeric(form, "port", "Porta", "", "443", 1, 65535))
        (iface_field(cx, form, Some("Decide la tabella di routing")))
    }, &[("port", "Prova")])
}

async fn connect(to: SocketAddr, dev: Option<&str>) -> io::Result<()> {
    let s = if to.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
    if dev.is_some() { s.bind_device(dev.map(str::as_bytes))? }
    timeout(PATIENCE, s.connect(to)).await.unwrap_or(Err(io::ErrorKind::TimedOut.into())).map(drop)
}

fn port_run(cx: &Ctx, form: &Pairs) -> Result<Html, String> {
    let (host, port, dev) = (target(form, "host", "Nome")?, number(form, "port", "Porta", 1, 65535)?, iface(cx, form)?);
    let to: Vec<_> = (host.as_str(), port as u16).to_socket_addrs().map_err(|e| format!("{host}: nome non trovato ({e})"))?.take(4).collect();
    Ok(table(&["Indirizzo", "Esito"], &to.into_iter().map(|to| {
        let start = Instant::now();
        let done = Handle::current().block_on(connect(to, dev.as_deref()));
        vec![html! { (to) }, match done {
            Ok(()) => html! { span.pass { "▶ Aperta" } ", ha risposto in " (start.elapsed().as_millis()) " ms" },
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => html! { span.block { "✖ Chiusa" } ", qualcuno ha risposto di no" },
            Err(e) if e.kind() == io::ErrorKind::TimedOut => html! { span.block { "✖ Nessuna risposta" } " in " (PATIENCE.as_secs()) " secondi: la porta è filtrata, o lì non c'è nessuno" },
            Err(e) => html! { span.block { "✖ Non raggiungibile" } ": " (e) },
        }]
    }).collect::<Vec<_>>()))
}

pub fn port(cx: &Ctx) -> Html {
    port_form(cx, &vec![])
}

pub fn port_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    Ok(again(cx, port_form(cx, form), port_run(cx, form)))
}

// ---------------------------------------------------------------- traceroute

fn trace_form(cx: &Ctx, form: &Pairs) -> Html {
    tool_form(missing("traceroute").and(missing("tracepath")), "Ogni riga è un router che ci tiene a dire la sua. Gli asterischi sono quelli timidi.", html! {
        (text(form, "host", "Nome o indirizzo", "Può durare fino a 30 secondi"))
        (iface_field(cx, form, Some("Decide la tabella di routing")))
    }, &[("trace", "Segui")])
}

fn trace_run(cx: &Ctx, form: &Pairs) -> Result<Html, String> {
    let (host, dev) = (target(form, "host", "Nome")?, iface(cx, form)?);
    let mut cmd = vec!["traceroute", "-n", "-q", "1", "-w", "2", "-m", "20"];
    if let Some(why) = missing("traceroute") {
        if dev.is_some() { return Err(format!("Per scegliere l'interfaccia serve traceroute. {why}")) }
        if let Some(why) = missing("tracepath") { return Err(why) }
        // Line by line: it can take longer than we wait, and what is still in its buffer would be lost.
        cmd = vec!["stdbuf", "-oL", "tracepath", "-n", "-m", "20"];
    }
    if let Some(dev) = &dev { cmd.extend(["-i", dev]) }
    cmd.push(&host);
    tool(30, &cmd).map(shown)
}

pub fn trace(cx: &Ctx) -> Html {
    trace_form(cx, &vec![])
}

pub fn trace_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    Ok(again(cx, trace_form(cx, form), trace_run(cx, form)))
}

// ---------------------------------------------------------------- packet capture

fn capture_form(cx: &Ctx, form: &Pairs) -> Html {
    html! {
        (tool_form(missing("tcpdump"), "I pacchetti così come passano, prima che abbiano il tempo di pettinarsi.", html! {
            (iface_field(cx, form, None))
            (choice(form, "proto", "Protocollo", &[("", "Tutti"), ("tcp", "TCP"), ("udp", "UDP"), ("icmp", "ICMP"), ("arp", "ARP")]))
            (text(form, "host", "Indirizzo o rete", "Un IPv4 o una rete tipo 10.0.0.0/24, sorgente o destinazione. Vuoto: tutti"))
            (field("port", "Porta", "Sorgente o destinazione. Vuoto: tutte", html! { input type="number" id="port" name="port" value=(get(form, "port")) min="1" max="65535"; }))
            (numeric(form, "count", "Pacchetti", "Si ferma dopo questi, al massimo 1000", "100", 1, 1000))
            (numeric(form, "secs", "Secondi", "Si ferma comunque dopo questi, al massimo 20. La pagina aspetta la fine", "10", 1, 20))
        }, &[("show", "Cattura e mostra"), ("pcap", "Cattura e scarica .pcap")]))
        p.warn { "Una cattura contiene traffico di altre persone: usala solo su reti tue e cancella il file quando hai finito. Chi cattura, e dove, finisce nel registro di audit." }
    }
}

fn capture_run(cx: &Ctx, form: &Pairs) -> Result<(String, Vec<u8>), String> {
    let dev = iface(cx, form)?.ok_or("Interfaccia: scegli una voce dell'elenco")?;
    let (count, secs) = (number(form, "count", "Pacchetti", 1, 1000)?.to_string(), number(form, "secs", "Secondi", 1, 20)?);
    let proto = ["", "tcp", "udp", "icmp", "arp"].into_iter().find(|p| *p == get(form, "proto")).ok_or("Protocollo: scegli una voce dell'elenco")?;
    let mut filter = vec![];
    if !proto.is_empty() { filter.push(proto.to_string()) }
    if !get(form, "host").trim().is_empty() {
        let net: Net = get(form, "host").trim().parse().map_err(|()| "Indirizzo: serve un IPv4 o una rete tipo 10.0.0.0/24")?;
        filter.push(format!("net {}/{}", net.0, net.1));
    }
    if !get(form, "port").trim().is_empty() {
        if matches!(proto, "icmp" | "arp") { return Err("Porta: ICMP e ARP non ne hanno".into()) }
        filter.push(format!("port {}", number(form, "port", "Porta", 1, 65535)?));
    }
    let filter = filter.join(" and ");
    audit::log(&cx.who, &format!("Cattura pacchetti su {dev}{}{filter}", if filter.is_empty() { "" } else { ": " }));
    let mut cmd = vec!["tcpdump", "-n", "-i", &dev, "-c", &count];
    if get(form, "do") == "pcap" { cmd.extend(["-w", "-"]) }
    if !filter.is_empty() { cmd.push(&filter) }
    tool(secs, &cmd).map(|out| (dev, out))
}

pub fn capture(cx: &Ctx) -> Html {
    capture_form(cx, &vec![])
}

pub fn capture_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let pcap = get(form, "do") == "pcap";
    // A file without packets is a header of 24 bytes. A text without packets is an empty line.
    let nothing = |out: &[u8]| if pcap { out.len() <= 24 } else { out.trim_ascii().is_empty() };
    let done = match capture_run(cx, form) {
        Ok((_, out)) if nothing(&out) => Ok(html! { p { b { "Nessun pacchetto con questi filtri." } " Il cavo giura di aver fatto il possibile." } }),
        Ok((dev, out)) if pcap => return Ok(Reply::File(format!("cattura-{dev}.pcap"), out)),
        done => done.map(|(_, out)| shown(out)),
    };
    Ok(again(cx, capture_form(cx, form), done))
}

// ---------------------------------------------------------------- ARP table and sockets

fn state(s: &str) -> &str {
    match s {
        "REACHABLE" => "Raggiungibile",
        "STALE" => "Non sentito di recente",
        "DELAY" | "PROBE" => "In verifica",
        "INCOMPLETE" => "In attesa di risposta",
        "FAILED" => "Non risponde",
        "PERMANENT" => "Fisso",
        s => s,
    }
}

pub fn arp(cx: &Ctx) -> Html {
    let (leases, ports) = (cx.e.leases(), ifaces(cx));
    let all = sys::json(&["ip", "-j", "neigh"]);
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let rows = |all: &Value| all.as_array().into_iter().flatten().map(|n| {
        let dev = text(&n["dev"]);
        let name = leases.iter().find(|l| l["ip"] == n["dst"] || l["mac"] == n["lladdr"]).map(|l| text(&l["name"]));
        vec![html! { (text(&n["dst"])) }, html! { (text(&n["lladdr"])) }, html! { bdi { (name.unwrap_or_default()) } },
            html! { @if let Some(p) = ports.iter().find(|p| p.1 == dev) { (p.0.to_uppercase()) " " } "(" (dev) ")" }, html! { (state(n["state"][0].as_str().unwrap_or_default())) }]
    }).collect::<Vec<_>>();
    html! { section.box {
        p { "Chi il firewall ha visto da vicino. I nomi vengono dai lease DHCP: li scelgono i dispositivi, quindi non provano niente." }
        @match &all { Ok(all) => (table(&["Indirizzo", "MAC", "Nome", "Interfaccia", "Stato"], &rows(all))), Err(e) => (output(&Err(e.clone()))) }
    } }
}

/// Program and process out of users:(("nc",pid=12,fd=3),("nc",pid=12,fd=4)).
fn programs(users: &str) -> String {
    let mut all: Vec<_> = users.split("(\"").skip(1).filter_map(|p| p.split_once("\",pid=")).map(|(name, rest)| format!("{name} ({})", rest.split(',').next().unwrap_or_default())).collect();
    all.dedup();
    all.join(", ")
}

pub fn netstat(_cx: &Ctx) -> Html {
    let listening = |out: &String| out.lines().filter_map(|l| {
        let f: Vec<_> = l.split_whitespace().collect();
        Some(vec![html! { (f.first()?.to_uppercase()) }, html! { (f.get(4)?) }, html! { (f.get(2)?) }, html! { bdi { (programs(l)) } }])
    }).collect::<Vec<_>>();
    let counters = |out: &String| out.lines().skip_while(|l| !l.starts_with("Transport")).skip(1).map(|l| l.split_whitespace().map(|c| html! { (c) }).collect::<Vec<_>>()).filter(|r| r.len() == 4).collect::<Vec<_>>();
    let show = |cmd: &[&str], head: &[&str], rows: &dyn Fn(&String) -> Vec<Vec<Html>>| match sys::run(cmd) { Ok(out) => table(head, &rows(&out)), Err(e) => output(&Err(e)) };
    html! {
        section.box { h2 { "In ascolto" } p { "Porte aperte dai programmi del firewall. Da fuori ci arriva solo chi passa le regole." }
            (show(&["ss", "-H", "-tulnp"], &["Protocollo", "Indirizzo e porta", "In coda", "Programma"], &listening)) }
        section.box { h2 { "Socket per protocollo" } (show(&["ss", "-s"], &["Protocollo", "Totale", "IPv4", "IPv6"], &counters)) }
    }
}

// ---------------------------------------------------------------- wake on LAN

/// Six times FF, then sixteen times the MAC, to everybody on that network.
fn wake(dev: &str, mac: &Mac) -> io::Result<()> {
    let mac: Vec<u8> = mac.split(':').filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
    let packet = [vec![0xff; 6], mac.repeat(16)].concat();
    Handle::current().block_on(async {
        let s = UdpSocket::bind("0.0.0.0:0").await?;
        s.bind_device(Some(dev.as_bytes()))?;
        s.set_broadcast(true)?;
        s.send_to(&packet, "255.255.255.255:9").await.map(drop)
    })
}

pub fn wol(cx: &Ctx) -> Html {
    let rows = cx.e.view().draft.json["wol"].as_array().cloned().unwrap_or_default();
    html! { section.box {
        h2 { "Sveglia" }
        p { "Un pacchetto magico nella rete della macchina. Funziona se la sveglia è attiva nel BIOS e il cavo è attaccato: il caffè non è incluso. Non serve applicare la bozza." }
        form method="post" action=(cx.path) { @for r in &rows { button name="do" value={ "wake:" (tag(r)) } { "⏰ Sveglia " bdi { (r["name"].as_str().filter(|n| !n.is_empty()).or(r["mac"].as_str()).unwrap_or_default()) } } " " } }
        @if rows.is_empty() { p.empty { "Nessuna macchina da svegliare: aggiungine una qui sopra." } }
    } }
}

pub fn wol_post(cx: &Ctx, form: &Pairs) -> Result<Reply, String> {
    let rows = cx.e.view().draft.json["wol"].as_array().cloned().unwrap_or_default();
    let row = get(form, "do").strip_prefix("wake:").and_then(|t| rows.iter().find(|r| tag(r) == t)).ok_or("Questa macchina è cambiata nel frattempo: guarda l'elenco aggiornato")?;
    let (name, net) = (row["name"].as_str().unwrap_or_default(), row["iface"].as_str().unwrap_or_default());
    let dev = ifaces(cx).into_iter().find(|i| i.0 == net).map(|i| i.1).ok_or(format!("La rete {net} non è ancora attiva: applica la bozza, poi riprova"))?;
    let mac: Mac = row["mac"].as_str().unwrap_or_default().parse().map_err(|()| "Indirizzo MAC non valido")?;
    wake(&dev, &mac).map_err(|e| format!("Pacchetto magico non spedito su {dev}: {e}"))?;
    Ok(again(cx, wol(cx), Ok(html! { p { b { "Pacchetto magico spedito" } " a " bdi { (name) } " (" (*mac) ") su " (net.to_uppercase()) " (" (dev) "). Nessuno risponde a un pacchetto magico: se si è svegliata lo dice il ping." } p { a href=(cx.path) { "Torna all'elenco" } } })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(host: &str) -> Pairs {
        vec![("host".into(), host.into())]
    }

    #[test]
    fn a_target_can_never_be_an_option() {
        for good in ["nas.lan", "10.0.0.1", "example.com.", "_sip._tcp.example.com", "2001:db8::1", " a "] {
            assert!(target(&form(good), "host", "Nome").is_ok(), "{good}");
        }
        for bad in ["", "-f", "--help", "-x.lan", "a b", "a\nb", "\"a\"", "a;id", "$(id)", "@1.1.1.1", "+short", "a..b", "a.-b", "%0a", "."] {
            assert!(target(&form(bad), "host", "Nome").is_err(), "{bad}");
        }
        for bad in ["", "0", "11", "-1", "1e9", "99999999999999999999", "1 -f"] {
            assert!(number(&form(bad), "host", "Pacchetti", 1, 10).is_err(), "{bad}");
        }
    }

    #[test]
    fn programs_of_a_socket() {
        assert_eq!(programs(r#"tcp LISTEN 0 1 *:22 *:* users:(("nc",pid=12,fd=3),("nc",pid=12,fd=4),("a b",pid=7,fd=1))"#), "nc (12), a b (7)");
        assert_eq!(programs("udp UNCONN 0 0 *:53 *:*"), "");
    }
}
