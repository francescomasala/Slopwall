//! The config. One table, `SECTIONS`, describes every field: the forms, the checks, the API and the MCP schema all come from it.
//! Text is parsed into typed values, and only typed values reach nft and the other tools.
use crate::{ipsec, routing, rulesets};
use serde::{Deserialize, Deserializer, Serialize, de::{DeserializeOwned, Error}};
use serde_json::{Map, Value, json};
use std::{collections::HashSet, env, fmt, net::{Ipv4Addr, Ipv6Addr}, path::PathBuf, str::FromStr};

// ---------------------------------------------------------------- typed values

macro_rules! words {
    ($($(#[$m:meta])* $t:ident { $($v:ident),* })*) => {$(
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
        #[serde(rename_all = "lowercase")]
        pub enum $t { $($v),* }
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                self.serialize(f)
            }
        }
    )*};
}
words! {
    Action { Accept, Drop, Reject }
    Proto { Any, Tcp, Udp, Both, Icmp }
    Ids { Off, Ids, Ips }
    AliasKind { Net, Port, Mac, Url }
    /// When the pages wear the theme of the congress. Auto: from 26 to 31 December.
    Congress { Auto, Always, Never }
    /// What a match of a ruleset does.
    OnMatch { Alert, Drop }
    Via { Ntfy, Matrix }
}

/// Typed value from the text in the JSON.
macro_rules! from_text {
    ($($t:ty),*) => {$(impl<'de> Deserialize<'de> for $t {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            String::deserialize(d)?.parse().map_err(|_| D::Error::custom("bad value"))
        }
    })*};
}
from_text!(Net, Net6, Cidr, Addr, Ports, Name, Mac, Host, Iface, Key, Url, Sig, Recipient, Https, Login, Room, Secret, Ident);

/// An IPv4 network. Host bits are cleared, so 10.0.0.7/24 becomes 10.0.0.0/24.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Net(pub Ipv4Addr, pub u32);

fn mask(bits: u32) -> u32 {
    u32::MAX.checked_shl(32 - bits).unwrap_or(0)
}

impl FromStr for Net {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (addr, bits) = s.split_once('/').unwrap_or((s, "32"));
        let (addr, bits) = (addr.parse::<Ipv4Addr>().map_err(drop)?, bits.parse().map_err(drop)?);
        if bits > 32 { Err(()) } else { Ok(Net((addr.to_bits() & mask(bits)).into(), bits)) }
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.1 == 32 { write!(f, "{}", self.0) } else { write!(f, "{}/{}", self.0, self.1) }
    }
}

impl Net {
    pub fn has(&self, ip: Ipv4Addr) -> bool {
        ip.to_bits() & mask(self.1) == self.0.to_bits()
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.has(other.0) || other.has(self.0)
    }

    /// The network with this many bits that contains it.
    pub fn wider(&self, bits: u32) -> Net {
        Net((self.0.to_bits() & mask(bits)).into(), bits)
    }
}

/// An IPv6 network of the public Internet, big enough for a /64. Also the address of the firewall in one of its /64.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Net6(pub Ipv6Addr, pub u32);

impl FromStr for Net6 {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (addr, bits) = s.split_once('/').ok_or(())?;
        let (addr, bits) = (addr.parse::<Ipv6Addr>().map_err(drop)?, bits.parse::<u32>().map_err(drop)?);
        if !(16..=64).contains(&bits) || addr.segments()[0] >> 13 != 1 { return Err(()) }
        Ok(Net6((addr.to_bits() & u128::MAX << (128 - bits)).into(), bits))
    }
}

impl fmt::Display for Net6 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.0, self.1)
    }
}

impl Net6 {
    /// The first address of its /64 number `n`, if it has that many.
    pub fn router(&self, n: u64) -> Option<Net6> {
        (u128::from(n) < 1 << (64 - self.1)).then(|| Net6((self.0.to_bits() | u128::from(n) << 64 | 1).into(), 64))
    }
}

/// The address of an interface, with its prefix: 192.168.20.1/24.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Cidr(pub Ipv4Addr, pub u32);

impl FromStr for Cidr {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (addr, bits) = s.split_once('/').ok_or(())?;
        let bits = bits.parse().ok().filter(|b| (1..=32).contains(b)).ok_or(())?;
        Ok(Cidr(addr.parse().map_err(drop)?, bits))
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.0, self.1)
    }
}

impl Cidr {
    pub fn net(&self) -> Net {
        Net((self.0.to_bits() & mask(self.1)).into(), self.1)
    }
}

/// Text that is safe as a name in nft, tc and file names, because of what it may contain.
macro_rules! checked_text {
    ($($(#[$m:meta])* $t:ident: $ok:expr;)*) => {$(
        $(#[$m])*
        #[derive(Clone, PartialEq, Eq, Hash, Debug)]
        pub struct $t(String);
        impl FromStr for $t {
            type Err = ();
            fn from_str(s: &str) -> Result<Self, ()> {
                let ok: fn(&str) -> bool = $ok;
                if ok(s) { Ok($t(s.to_string())) } else { Err(()) }
            }
        }
        impl fmt::Display for $t {
            fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl std::ops::Deref for $t {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }
    )*};
}
checked_text! {
    /// What other rows refer to. Short enough for an interface name with a prefix (15 characters in Linux).
    Name: |s| s.len() <= 12 && s.starts_with(|c: char| c.is_ascii_lowercase()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    Iface: |s| (1..=15).contains(&s.len()) && !s.starts_with(['.', '-']) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
    Mac: |s| s.len() == 17 && s.split(':').count() == 6 && s.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    /// A DNS name, or an address.
    Host: |s| (1..=253).contains(&s.len()) && s.split('.').all(|l| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    /// A WireGuard key: 32 bytes in base64.
    Key: |s| s.len() == 44 && s.ends_with('=') && s[..43].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    /// Stands for a secret that is kept in a file: see `ipsec::seal`.
    Secret: |s| s.len() == 36 && s.strip_prefix("psk-").is_some_and(|h| h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    /// How a VPN peer calls itself: an address, a name, user@name.
    Ident: |s| (1..=100).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_@".contains(&b));
    Url: |s| s.len() <= 300 && (s.starts_with("https://") || s.starts_with("http://")) && s.bytes().all(|b| b.is_ascii_graphic() && !b"\"'<>\\`{}".contains(&b));
    /// A public key of age: post-quantum, which age-keygen makes by itself since 1.4, or X25519. The checksum in it is for age to check.
    Recipient: |s| [("age1pq1", 1959), ("age1", 62)].iter().find_map(|(head, len)| s.strip_prefix(head).filter(|_| s.len() == *len)).is_some_and(|r| r.bytes().all(|b| b"qpzry9x8gf2tvdw0s3jn54khce6mua7l".contains(&b)));
    /// A folder to upload to. A password in the address would end up in the config.
    /// Whole and with a real port: ureq goes to 443 when it cannot read one.
    Https: |s| s.parse::<Url>().is_ok() && !s.contains(['?', '#']) && s.strip_prefix("https://").and_then(|r| r.split('/').next()).is_some_and(|to| {
        let (host, port) = to.split_once(':').unwrap_or((to, "443"));
        host.parse::<Host>().is_ok() && port.parse::<u16>().is_ok_and(|p| p > 0)
    });
    /// User of a web server. HTTP puts a colon between it and the password.
    Login: |s| (1..=100).contains(&s.chars().count()) && !s.contains(':') && !s.contains(odd);
    /// The id of a Matrix room: !abc:example.org, or without the server in the newer rooms.
    Room: |s| (2..=255).contains(&s.len()) && s.starts_with('!') && s.bytes().all(|b| b.is_ascii_graphic());
}

/// Characters that a rule may not have: they break the line, or show it to a person in another order.
pub fn odd(c: char) -> bool {
    c.is_control() && c != '\t' || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

checked_text! {
    /// One Suricata rule. It only ever goes into a rules file, and Suricata checks the rest.
    Sig: |s| s.len() <= rulesets::MAX_RULE && !s.contains(odd) && ["alert ", "drop ", "reject ", "pass "].iter().any(|a| s.starts_with(a)) && s.ends_with(')') && s.contains("sid:");
}

/// Source or destination of a rule.
#[derive(Clone, PartialEq, Debug)]
pub enum Addr {
    Any,
    /// This firewall.
    Me,
    Net(Net),
    Alias(Name),
}

impl FromStr for Addr {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        Ok(match s {
            "" => Addr::Any,
            "firewall" => Addr::Me,
            _ => match s.parse() {
                Ok(net) => Addr::Net(net),
                Err(()) => Addr::Alias(s.parse()?),
            },
        })
    }
}

impl fmt::Display for Addr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Addr::Any => Ok(()),
            Addr::Me => f.write_str("firewall"),
            Addr::Net(n) => n.fmt(f),
            Addr::Alias(a) => a.fmt(f),
        }
    }
}

/// 443, 80,443, 8000-8100 or the name of an alias.
#[derive(Clone, PartialEq, Debug)]
pub enum Ports {
    Any,
    List(Vec<(u16, u16)>),
    Alias(Name),
}

impl FromStr for Ports {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        if s.is_empty() {
            return Ok(Ports::Any);
        }
        if let Ok(name) = s.parse() {
            return Ok(Ports::Alias(name));
        }
        let one = |p: &str| p.trim().parse::<u16>().ok().filter(|&n| n > 0).ok_or(());
        let range = |p: &str| match p.split_once('-') {
            Some((a, b)) => Ok((one(a)?, one(b)?)).and_then(|(a, b)| if a <= b { Ok((a, b)) } else { Err(()) }),
            None => one(p).map(|p| (p, p)),
        };
        let mut list = s.split([',', ' ']).filter(|p| !p.is_empty()).map(range).collect::<Result<Vec<_>, ()>>()?;
        list.sort_unstable();
        // nft refuses overlaps.
        if list.is_empty() || list.len() > 100 || list.windows(2).any(|w| w[0].1 >= w[1].0) { Err(()) } else { Ok(Ports::List(list)) }
    }
}

impl fmt::Display for Ports {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Ports::Any => Ok(()),
            Ports::Alias(a) => a.fmt(f),
            Ports::List(l) => f.write_str(&l.iter().map(|(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") }).collect::<Vec<_>>().join(",")),
        }
    }
}

impl Ports {
    pub fn has(&self, port: u16) -> bool {
        matches!(self, Ports::List(l) if l.iter().any(|&(a, b)| (a..=b).contains(&port)))
    }
}

/// "HH:MM" as minutes since midnight.
fn clock(s: &str) -> Option<u16> {
    let (h, m) = s.split_once(':')?;
    let (h, m) = (h.parse::<u16>().ok()?, m.parse::<u16>().ok()?);
    (h < 24 && m < 60).then_some(h * 60 + m)
}

// ---------------------------------------------------------------- the schema

pub type Choices = &'static [(&'static str, &'static str)];

pub enum Kind {
    Bool,
    /// Free text on one line, only ever shown.
    Text,
    /// What other rows use to refer to this one.
    Name,
    Pick(Choices),
    /// Zero or more of these, separated by commas.
    Many(Choices),
    /// A row of another section by name, or one of the fixed choices.
    Ref(&'static [&'static str], Choices),
    Num(u32, u32),
    OptNum(u32, u32),
    Addr,
    Ip,
    OptIp,
    Net,
    OptNet6,
    Cidr,
    Port,
    OptPort,
    Ports,
    Mac,
    OptMac,
    Host,
    OptHost,
    Iface,
    OptIface,
    Key,
    /// The name of a secret. Forms take the secret itself and never show it again.
    Secret,
    OptIdent,
    Url,
    OptRoom,
    Sig,
    OptRecipient,
    OptHttps,
    OptLogin,
    Clock,
    /// A list in a text area. What it may hold is checked by `Config::new`.
    Lines,
}

pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub default: &'static str,
    pub help: &'static str,
}

const fn f(key: &'static str, label: &'static str, kind: Kind, default: &'static str, help: &'static str) -> Field {
    Field { key, label, kind, default, help }
}

pub struct Section {
    /// Key in the JSON. The settings have none: their fields sit at the top level.
    pub key: &'static str,
    /// Where it is in the menu, and what the errors call it.
    pub title: &'static str,
    /// One row, for buttons: "regola". Empty for a section that is not a list.
    pub one: &'static str,
    /// Columns of the grid, next to on/off and the name.
    pub cols: &'static [&'static str],
    pub fields: &'static [Field],
}

pub const ACTIONS: Choices = &[("accept", "Passa"), ("drop", "Blocca"), ("reject", "Rifiuta")];
const VERDICTS: Choices = &[("accept", "Passa"), ("drop", "Blocca")];
const PROTOS: Choices = &[("any", "Tutti"), ("tcp", "TCP"), ("udp", "UDP"), ("both", "TCP e UDP"), ("icmp", "ICMP")];
const PORT_PROTOS: Choices = &[("tcp", "TCP"), ("udp", "UDP"), ("both", "TCP e UDP")];
const DAYS: Choices = &[("mon", "Lun"), ("tue", "Mar"), ("wed", "Mer"), ("thu", "Gio"), ("fri", "Ven"), ("sat", "Sab"), ("sun", "Dom")];
const COLORS: Choices = &[("viola", "Viola"), ("rosa", "Rosa"), ("verde", "Verde 40C3"), ("giallo", "Giallo"), ("ciano", "Ciano"), ("grigio", "Grigio enterprise")];
const INSIDE: &[&str] = &["networks", "wg"];
/// The other end of a tunnel is no network of ours: it gets only what a rule names.
const RULES: &[&str] = &["networks", "wg", "ipsec"];
const LAN: Choices = &[("lan", "LAN")];
const LAN_WAN: Choices = &[("lan", "LAN"), ("wan", "WAN")];
const ZONES: Choices = &[("lan", "LAN"), ("wan", "WAN"), ("any", "Tutte (fluttuante)")];

const ON: Field = f("on", "Attiva", Kind::Bool, "true", "Spenta resta nell'elenco ma non fa niente");
const NAME: Field = f("name", "Descrizione", Kind::Text, "", "Solo per te. Il firewall non la legge, l'agente sì");
const ID: Field = f("name", "Nome", Kind::Name, "", "Lettere minuscole, cifre e _, massimo 12. Le altre pagine la chiamano così");
const NOTE: Field = f("note", "Descrizione", Kind::Text, "", "Solo per te");
const CATEGORY: Field = f("category", "Categoria", Kind::Ref(&["categories"], &[("", "Nessuna")]), "", "Un'etichetta colorata per ritrovarla");
const LOG: Field = f("log", "Registra", Kind::Bool, "false", "I pacchetti finiscono in Firewall: File di log: Dal vivo");
const SRC: Field = f("src", "Sorgente", Kind::Addr, "", "IP, rete (10.0.0.0/24) o nome di un alias. Vuoto = tutti");
const DST: Field = f("dst", "Destinazione", Kind::Addr, "", "IP, rete, nome di un alias o «firewall» per questo apparecchio. Vuoto = Internet");
const PORT: Field = f("port", "Porta", Kind::Ports, "", "443, un elenco 80,443, un intervallo 8000-8100 o un alias. Vuoto = tutte");

pub const SECTIONS: &[Section] = &[
    Section { key: "", title: "Firewall: Impostazioni", one: "", cols: &[], fields: &[
        f("lan_default", "Regola finale della LAN", Kind::Pick(VERDICTS), "accept", "Per le connessioni dalla LAN verso Internet che nessuna regola nomina"),
        f("chaos", "Caos (%)", Kind::Num(0, 5), "1", "Quante connessioni nuove ricevono il verdetto opposto"),
        f("ids", "Rilevamento intrusioni", Kind::Pick(&[("off", "Spento"), ("ids", "IDS: registra e basta"), ("ips", "IPS: registra e banna")]), "ids", "Lavora sulla WAN con nftables. Non guarda dentro i pacchetti"),
        f("trap_ports", "Porte trappola", Kind::Ports, "23,445,3389,5900", "Chi le tocca da Internet finisce nel registro. Quelle che inoltri a un server non contano"),
        f("scan_rate", "Soglia di scansione", Kind::Num(5, 1000), "20", "Pacchetti al minuto verso porte chiuse, dallo stesso indirizzo"),
        f("ban_minutes", "Durata del ban (minuti)", Kind::Num(1, 10080), "60", "Vale per i ban nuovi"),
        f("trusted", "Mai bannati", Kind::Addr, "", "IP, rete o alias che l'IPS lascia stare"),
        f("log_default", "Registra i blocchi automatici", Kind::Bool, "true", "Quello che arriva da Internet e nessuno ha chiesto, al massimo 50 righe al secondo"),
        f("block_bogons", "Blocca reti private dalla WAN", Kind::Bool, "false", "Accendilo solo se la WAN ha un indirizzo pubblico, non dietro un altro router"),
        f("reflection", "NAT reflection", Kind::Bool, "false", "I dispositivi interni raggiungono i port forward anche con l'indirizzo pubblico"),
        f("mss_clamp", "Adatta MSS alla WAN", Kind::Bool, "true", "Evita i siti che non finiscono mai di caricarsi su PPPoE e tunnel"),
        f("max_states", "Connessioni massime", Kind::OptNum(1000, 10_000_000), "", "Vuoto = decide il kernel in base alla RAM"),
        f("four_eyes", "Quattro occhi", Kind::Bool, "false", "Chi applica non può confermare: serve un altro utente"),
        f("congress", "Modalità Congress", Kind::Pick(&[("auto", "Dal 26 al 31 dicembre"), ("always", "Sempre"), ("never", "Mai")]), "auto", "Cambia solo l'aspetto della GUI. Il giorno lo decide l'orologio del firewall"),
    ] },
    Section { key: "rules", title: "Firewall: Regole", one: "regola", cols: &["action", "iface", "proto", "src", "dst", "port", "schedule"], fields: &[
        ON, NAME,
        f("action", "Azione", Kind::Pick(ACTIONS), "drop", "Blocca tace, Rifiuta risponde subito di no"),
        f("iface", "Interfaccia", Kind::Ref(RULES, ZONES), "lan", "Da dove arriva la connessione. Una regola fluttuante che fa passare vale solo per le reti interne: per aprire da Internet scegli WAN. Management non c'è: SSH da lì è sempre aperto"),
        f("proto", "Protocollo", Kind::Pick(PROTOS), "any", ""),
        f("src_not", "Inverti sorgente", Kind::Bool, "false", "Tutti tranne questa sorgente"), SRC,
        f("dst_not", "Inverti destinazione", Kind::Bool, "false", "Tutte tranne questa destinazione. Una regola che fa passare vale solo verso Internet"), DST, PORT, LOG,
        f("schedule", "Orario", Kind::Ref(&["schedules"], &[("", "Sempre")]), "", "Fuori orario la regola non esiste"), CATEGORY,
    ] },
    Section { key: "forwards", title: "Firewall: NAT: Port forward", one: "port forward", cols: &["proto", "src", "port", "to", "to_port"], fields: &[
        ON, NAME, f("proto", "Protocollo", Kind::Pick(PORT_PROTOS), "tcp", ""),
        f("src", "Sorgente", Kind::Addr, "", "Chi può entrare: IP, rete o alias. Vuoto = tutta Internet, bot compresi"),
        f("port", "Porta WAN", Kind::Ports, "", "443 o un intervallo 8000-8100"),
        f("to", "Server interno", Kind::Ip, "", "L'indirizzo del server nella tua rete"),
        f("to_port", "Porta del server", Kind::OptPort, "", "Vuoto = la stessa"), LOG, CATEGORY,
    ] },
    Section { key: "onetoone", title: "Firewall: NAT: Uno a uno", one: "traduzione", cols: &["ext", "int"], fields: &[
        ON, NAME, f("ext", "Indirizzo pubblico", Kind::Ip, "", "Deve essere un IP virtuale sulla WAN"),
        f("int", "Host interno", Kind::Ip, "", "Riceve tutto quello che arriva all'indirizzo pubblico, se una regola WAN lo lascia passare"),
    ] },
    Section { key: "outbound", title: "Firewall: NAT: In uscita", one: "regola NAT", cols: &["proto", "src", "dst", "port", "to"], fields: &[
        ON, NAME, f("proto", "Protocollo", Kind::Pick(PROTOS), "any", ""), SRC, f("dst", "Destinazione", Kind::Addr, "", "IP, rete o alias. Vuoto = tutte"), PORT,
        f("to", "Esce come", Kind::OptIp, "", "Un IP virtuale sulla WAN. Vuoto = l'indirizzo della WAN"),
        f("nonat", "Non tradurre", Kind::Bool, "false", "Esce con il suo indirizzo"),
    ] },
    Section { key: "aliases", title: "Firewall: Alias", one: "alias", cols: &["kind", "content", "note"], fields: &[
        ID, f("kind", "Tipo", Kind::Pick(&[("net", "Host e reti"), ("port", "Porte"), ("mac", "Indirizzi MAC"), ("url", "Lista da URL (IP)")]), "net", ""),
        f("content", "Contenuto", Kind::Lines, "", "Uno per riga. Per una lista da URL, un indirizzo https:// per riga"),
        f("hours", "Aggiorna ogni (ore)", Kind::Num(1, 720), "24", "Solo per le liste da URL"), NOTE,
    ] },
    Section { key: "categories", title: "Firewall: Categorie", one: "categoria", cols: &["color", "note"], fields: &[ID, f("color", "Colore", Kind::Pick(COLORS), "viola", ""), NOTE] },
    Section { key: "schedules", title: "Firewall: Orari", one: "orario", cols: &["days", "from", "to", "note"], fields: &[
        ID, f("days", "Giorni", Kind::Many(DAYS), "mon,tue,wed,thu,fri", ""), f("from", "Dalle", Kind::Clock, "08:00", ""),
        f("to", "Alle", Kind::Clock, "18:00", "Se viene prima dell'inizio, passa la mezzanotte"), NOTE,
    ] },
    Section { key: "pipes", title: "Firewall: Shaper: Tubi", one: "tubo", cols: &["down", "up", "note"], fields: &[
        ID, f("down", "Download (Mbit/s)", Kind::Num(1, 100_000), "10", "Banda in totale per tutto quello che passa nel tubo"), f("up", "Upload (Mbit/s)", Kind::Num(1, 100_000), "2", ""), NOTE,
    ] },
    Section { key: "shaper", title: "Firewall: Shaper: Regole", one: "regola", cols: &["iface", "proto", "src", "port", "pipe"], fields: &[
        ON, NAME, f("iface", "Interfaccia", Kind::Ref(INSIDE, LAN), "lan", ""), f("proto", "Protocollo", Kind::Pick(PROTOS), "any", ""), SRC,
        f("port", "Porta remota", Kind::Ports, "", "Vuoto = tutte"), f("pipe", "Tubo", Kind::Ref(&["pipes"], &[]), "", ""),
    ] },
    Section { key: "networks", title: "Interfacce: Reti", one: "rete", cols: &["port", "tag", "addr", "verdict", "note"], fields: &[
        ON, ID, f("port", "Porta fisica", Kind::Iface, "", "Come la chiama Linux: enp4s0"), f("tag", "Tag VLAN", Kind::OptNum(1, 4094), "", "Vuoto = la porta intera, senza VLAN"),
        f("addr", "Indirizzo del firewall", Kind::Cidr, "", "192.168.20.1/24"), f("verdict", "Regola finale verso Internet", Kind::Pick(VERDICTS), "accept", "Le reti interne non si parlano tra loro, salvo una regola"), NOTE,
    ] },
    Section { key: "wan2", title: "Interfacce: WAN di riserva", one: "", cols: &[], fields: &[
        f("on", "Accesa", Kind::Bool, "false", "Quando la prima WAN non risponde si esce da questa. Regole, port forward e difese della WAN valgono subito per tutte e due"),
        f("iface", "Porta fisica", Kind::OptIface, "", "Come la chiama Linux: enp7s0. Indirizzo e gateway li dà il sistema, di solito con il DHCP del provider"),
        f("probe", "Indirizzi da provare", Kind::Lines, "9.9.9.9\n1.1.1.1", "Da 1 a 4 IP su Internet, uno per riga. Ricevono un ping ogni 5 secondi da tutte e due le WAN: basta che ne risponda uno"),
        f("failures", "Prove fallite prima di passare", Kind::Num(1, 60), "3", "Una prova ogni 5 secondi circa"),
        f("back", "Secondi prima di tornare", Kind::Num(5, 86400), "60", "Per quanto la prima WAN deve rispondere senza interruzioni prima che si torni a usarla"),
    ] },
    Section { key: "ipv6", title: "Interfacce: IPv6", one: "", cols: &[], fields: &[
        f("on", "Acceso", Kind::Bool, "false", "LAN e altre reti escono su Internet anche in IPv6. Da fuori non entra niente di nuovo. Le regole che bloccano un IPv4 fermano tutto l'IPv6 della loro rete: l'elenco è qui sotto"),
        f("prefix", "Prefisso a mano", Kind::OptNet6, "", "Vuoto = quello che il provider assegna da solo (DHCPv6-PD, con systemd-networkd). Altrimenti la rete che ti ha dato, tipo 2001:db8:40c3::/56"),
    ] },
    Section { key: "vips", title: "Interfacce: IP virtuali", one: "IP virtuale", cols: &["iface", "addr"], fields: &[ON, NAME, f("iface", "Interfaccia", Kind::Ref(&["networks"], LAN_WAN), "wan", ""), f("addr", "Indirizzo", Kind::Cidr, "", "203.0.113.10/32")] },
    Section { key: "neighbors", title: "Interfacce: Vicini", one: "vicino", cols: &["iface", "ip", "mac"], fields: &[ON, NAME, f("iface", "Interfaccia", Kind::Ref(&["networks"], LAN_WAN), "lan", ""), f("ip", "Indirizzo IP", Kind::Ip, "", ""), f("mac", "Indirizzo MAC", Kind::Mac, "", "")] },
    Section { key: "routes", title: "Sistema: Rotte: Configurazione", one: "rotta", cols: &["net", "via"], fields: &[ON, NAME, f("net", "Rete", Kind::Net, "", "10.20.0.0/16"), f("via", "Gateway", Kind::Ip, "", "Deve stare in una rete collegata")] },
    Section { key: "dns", title: "Servizi: DNS e DHCP: Generale", one: "", cols: &[], fields: &[
        f("on", "Acceso", Kind::Bool, "true", "Spento, la rete interna resta senza DNS e senza indirizzi automatici"),
        f("upstream", "Server DNS", Kind::Lines, "9.9.9.9\n149.112.112.112", "A chi girare le domande, un IP per riga"),
        f("domain", "Dominio locale", Kind::Host, "lan", "I dispositivi rispondono a nome.lan"),
        f("log", "Registra le domande", Kind::Bool, "false", "Serve a Rapporti: DNS. Dice chi visita cosa: avvisa chi usa la rete"),
        f("allow", "Domini sempre permessi", Kind::Lines, "", "Vincono sulle blocklist, uno per riga"),
    ] },
    Section { key: "dhcp", title: "Servizi: DNS e DHCP: Intervalli DHCP", one: "intervallo", cols: &["iface", "from", "to", "hours"], fields: &[
        ON, f("iface", "Interfaccia", Kind::Ref(&["networks"], LAN), "lan", ""), f("from", "Dal", Kind::Ip, "", "192.168.10.100"), f("to", "Al", Kind::Ip, "", "192.168.10.200"),
        f("hours", "Durata (ore)", Kind::Num(1, 720), "12", ""), NOTE,
    ] },
    Section { key: "hosts", title: "Servizi: DNS e DHCP: Host", one: "host", cols: &["host", "ip", "mac", "note"], fields: &[
        ON, f("host", "Nome", Kind::Host, "", "nas risponde anche a nas.lan"), f("ip", "Indirizzo IP", Kind::Ip, "", ""), f("mac", "Indirizzo MAC", Kind::OptMac, "", "Se c'è, il DHCP gli dà sempre questo indirizzo"), NOTE,
    ] },
    Section { key: "domains", title: "Servizi: DNS e DHCP: Domini", one: "dominio", cols: &["domain", "to", "note"], fields: &[
        ON, f("domain", "Dominio", Kind::Host, "", "Vale anche per i sottodomini"), f("to", "Server DNS", Kind::OptIp, "", "Vuoto = il dominio non esiste più"), NOTE,
    ] },
    Section { key: "blocklists", title: "Servizi: DNS e DHCP: Blocklist", one: "blocklist", cols: &["url"], fields: &[ON, NAME, f("url", "Indirizzo", Kind::Url, "", "Un file con un dominio per riga, oppure in formato hosts")] },
    Section { key: "wg", title: "VPN: WireGuard: Istanze", one: "istanza", cols: &["port", "addr", "verdict", "endpoint"], fields: &[
        ON, ID, f("port", "Porta UDP", Kind::Port, "51820", "Si apre da sola sulla WAN"), f("addr", "Indirizzo nel tunnel", Kind::Cidr, "10.40.3.1/24", ""),
        f("verdict", "Regola finale verso Internet", Kind::Pick(VERDICTS), "accept", "Per arrivare alla LAN serve una regola"),
        f("endpoint", "Nome pubblico", Kind::OptHost, "", "Come i client trovano questo firewall. Serve al generatore"),
    ] },
    Section { key: "peers", title: "VPN: WireGuard: Peer", one: "peer", cols: &["wg", "ips", "host"], fields: &[
        ON, NAME, f("wg", "Istanza", Kind::Ref(&["wg"], &[]), "", ""), f("key", "Chiave pubblica", Kind::Key, "", ""), f("ips", "Indirizzi permessi", Kind::Lines, "", "Una rete per riga: 10.40.3.2/32"),
        f("host", "Endpoint", Kind::OptHost, "", "Solo se è questo firewall a chiamare"), f("port", "Porta endpoint", Kind::OptPort, "", ""), f("keepalive", "Keepalive (secondi)", Kind::OptNum(1, 3600), "", ""),
    ] },
    Section { key: "ipsec", title: "VPN: IPsec: Site-to-Site", one: "tunnel", cols: &["peer", "local", "remote", "suite", "start"], fields: &[
        ON, ID, f("peer", "Altra sede", Kind::Host, "", "Indirizzo pubblico o nome dell'altro apparato. Solo lui può bussare alle porte IPsec della WAN"),
        f("psk", "Chiave precondivisa", Kind::Secret, "", "La stessa sulle due sedi, da 8 a 128 caratteri senza spazi. Meglio 32 a caso"),
        f("local", "Reti di questa sede", Kind::Lines, "", "Una per riga: 192.168.10.0/24. Le stesse che l'altra sede ha scritto come remote"),
        f("remote", "Reti dell'altra sede", Kind::Lines, "", "Una per riga. Non devono sovrapporsi alle tue"),
        f("suite", "Cifratura", Kind::Pick(&[("gcm256", "AES-256-GCM, SHA-384, gruppo 20"), ("gcm128", "AES-128-GCM, SHA-256, gruppo 19"), ("cbc256", "AES-256-CBC, SHA-256, gruppo 14"), ("vecchia", "Più debole, per ASA vecchi: AES-256-CBC, SHA-1, gruppo 5")]), "gcm256", "Uguale di là, per IKE e per i dati. Le prime tre vanno bene"),
        f("start", "Si collega", Kind::Pick(&[("start", "Subito, e resta su"), ("trap", "Quando c'è traffico")]), "start", ""),
        f("own_id", "Identità di questa sede", Kind::OptIdent, "", "Vuota = l'indirizzo della WAN. Dietro un altro router scrivi quello pubblico"),
        f("peer_id", "Identità dell'altra sede", Kind::OptIdent, "", "Vuota = quello che c'è in «Altra sede»"), NOTE,
    ] },
    Section { key: "routing", title: "Routing: Generale", one: "", cols: &[], fields: &[
        f("on", "Acceso", Kind::Bool, "false", "Accende BGP e OSPF, con le righe delle pagine qui sotto. Senza righe accese non parte niente"),
        f("router_id", "Router ID", Kind::OptIp, "", "Il nome di questo router per gli altri, scritto come un IPv4. Vuoto = uno dei suoi indirizzi"),
    ] },
    Section { key: "bgp", title: "Routing: BGP: Generale", one: "", cols: &[], fields: &[
        f("asn", "Numero di AS", Kind::OptNum(1, 4_294_967_294), "", "Il tuo, anche a 4 byte. Per uso privato: da 64512 a 65534, o da 4200000000 a 4294967294"),
        f("announce", "Reti da annunciare", Kind::Lines, "", "Una per riga: 203.0.113.0/24. Da sole non escono: ogni vicino riceve solo quelle scritte nella sua riga"),
    ] },
    Section { key: "bgp_peers", title: "Routing: BGP: Vicini", one: "vicino", cols: &["iface", "addr", "asn", "accept", "announce"], fields: &[
        ON, ID, f("iface", "Interfaccia", Kind::Ref(INSIDE, LAN_WAN), "lan", "Da dove risponde. La porta di BGP si apre solo qui, e solo per lui"),
        f("addr", "Indirizzo", Kind::Ip, "", "10.0.0.2"), f("asn", "AS remoto", Kind::Num(1, 4_294_967_294), "", "Uguale al tuo = stesso AS, cioè iBGP"),
        f("password", "Password", Kind::Secret, "", "TCP MD5, la stessa dalle due parti, al massimo 80 caratteri senza spazi. Vuota = nessuna"),
        f("accept", "Reti accettate", Kind::Lines, "", "Una per riga, comprese le più piccole che contiene. Vuoto = nessuna. Da /8 in giù. 0.0.0.0/0 vuol dire solo la rotta predefinita, e vale solo da un vicino sulla WAN"),
        f("announce", "Reti annunciate", Kind::Lines, "", "Quali reti di Routing: BGP: Generale dire a lui. Vuoto = nessuna"),
        f("max", "Massimo di rotte accettate", Kind::Num(1, 100_000), "100", "Se ne manda di più la sessione si chiude, e resta chiusa finché non la riavvii"),
        f("multihop", "Non è collegato direttamente", Kind::Bool, "false", "Spento, il firewall ascolta solo chi sta sullo stesso cavo: se l'AS è un altro anche di là serve «ttl-security hops 1». Acceso, il vicino può stare dietro altri router"), NOTE,
    ] },
    Section { key: "ospf", title: "Routing: OSPF: Generale", one: "", cols: &[], fields: &[
        f("accept", "Reti accettate", Kind::Lines, "", "Una per riga, comprese le più piccole che contiene. Vuoto = nessuna. La rotta predefinita da OSPF non si prende"),
        f("announce", "Reti da annunciare", Kind::Lines, "", "Una per riga, scritte come in Sistema: Rotte: Stato. Le reti delle interfacce accese in OSPF escono da sole. 0.0.0.0/0 = «per Internet passate da me»"),
    ] },
    Section { key: "ospf_ifaces", title: "Routing: OSPF: Interfacce", one: "interfaccia", cols: &["iface", "area", "cost", "passive"], fields: &[
        ON, f("iface", "Interfaccia", Kind::Ref(INSIDE, LAN_WAN), "lan", "Management non c'è, apposta"), f("area", "Area", Kind::Num(0, u32::MAX), "0", "La dorsale è la 0. 0.0.0.1 si scrive 1"),
        f("cost", "Costo", Kind::OptNum(1, 65535), "", "Vuoto = lo decide la velocità della porta"),
        f("passive", "Passiva", Kind::Bool, "false", "La sua rete viene annunciata, ma lì non si parla con nessuno"),
        f("key", "Chiave", Kind::Secret, "", "MD5 con numero 1, la stessa su tutti i router di quella rete, al massimo 16 caratteri senza spazi. Vuota = nessuna"), NOTE,
    ] },
    Section { key: "suricata", title: "Servizi: Suricata: Amministrazione", one: "", cols: &[], fields: &[
        f("on", "Acceso", Kind::Bool, "false", "Guarda dentro il traffico che il firewall ha già fatto passare. Con tutte le raccolte vuole circa 3 GB di RAM"),
        f("mode", "Modalità", Kind::Pick(&[("ids", "IDS: avvisa e basta"), ("ips", "IPS: le raccolte su «Blocca» scartano il traffico")]), "ids", "Può solo scartare: non apre mai niente"),
        f("zones", "Cosa guarda", Kind::Pick(&[("wan", "Il traffico con Internet e le domande al DNS"), ("all", "Anche quello tra le reti interne")]), "wan", "Management non viene mai guardata"),
        f("hours", "Aggiorna le raccolte ogni (ore)", Kind::Num(1, 720), "24", ""),
    ] },
    Section { key: "rulesets", title: "Servizi: Suricata: Raccolte", one: "raccolta", cols: &["url", "action"], fields: &[
        ON, NAME, f("action", "Effetto", Kind::Pick(&[("alert", "Avvisa"), ("drop", "Blocca in IPS")]), "alert", "Blocca vale solo in modalità IPS. Provala prima con Avvisa: le regole sbagliano"),
        f("url", "Indirizzo", Kind::Url, "", "Un file .rules o un archivio .tar.gz"),
    ] },
    Section { key: "sigs", title: "Servizi: Suricata: Regole personali", one: "firma", cols: &["rule"], fields: &[ON, NAME, f("rule", "Regola", Kind::Sig, "", "Una riga nella lingua di Suricata, con un sid tutto suo tra 4030100 e 4039999")] },
    Section { key: "syslog", title: "Sistema: Impostazioni: Log remoto", one: "destinazione", cols: &["host", "port", "proto", "what"], fields: &[
        ON, NAME, f("host", "Server", Kind::Host, "", "Nome o IP del server syslog"), f("port", "Porta", Kind::Port, "514", ""), f("proto", "Trasporto", Kind::Pick(&[("udp", "UDP"), ("tcp", "TCP")]), "udp", "Viaggia in chiaro: usa una rete fidata o WireGuard"),
        f("what", "Cosa mandare", Kind::Pick(&[("audit", "Solo audit"), ("all", "Audit e firewall")]), "audit", ""),
    ] },
    Section { key: "offsite", title: "Sistema: Configurazione: Copia esterna", one: "", cols: &[], fields: &[
        f("recipient", "Chiave pubblica age", Kind::OptRecipient, "", "Inizia con age1, e se inizia con age1pq1 è lunghissima: va copiata tutta. Vuota = non esce niente. Quella privata non va mai messa qui"),
        f("url", "Cartella WebDAV", Kind::OptHttps, "", "Deve esistere già. Su Nextcloud: https://cloud.example.org/remote.php/dav/files/UTENTE/firewall"),
        f("user", "Utente", Kind::OptLogin, "", "La password si scrive più in basso. Vuoto = il server non chiede l'accesso"),
        f("at", "Ora della copia giornaliera", Kind::Clock, "03:40", "Oltre a quella che parte dopo ogni conferma"),
    ] },
    Section { key: "notify", title: "Sistema: Impostazioni: Notifiche", one: "destinazione", cols: &["kind", "url", "what"], fields: &[
        ON, NAME, f("kind", "Tipo", Kind::Pick(&[("ntfy", "ntfy"), ("matrix", "Matrix")]), "ntfy", ""),
        f("url", "Indirizzo", Kind::Url, "", "ntfy: il server con l'argomento, https://ntfy.sh/nome-difficile. Matrix: il server, https://matrix.example.org. Il token non va qui, si scrive sotto l'elenco"),
        f("room", "Stanza", Kind::OptRoom, "", "Solo per Matrix: l'ID interno, che inizia con !. L'utente del token deve essere già entrato"),
        f("what", "Cosa mandare", Kind::Many(&[("problem", "Problemi"), ("apply", "Regole applicate"), ("rollback", "Regole non confermate"), ("ban", "Indirizzi bannati"), ("wan", "WAN persa e tornata")]), "problem,rollback,wan", ""),
    ] },
    Section { key: "cron", title: "Sistema: Impostazioni: Pianificazioni", one: "pianificazione", cols: &["days", "at", "what"], fields: &[
        ON, NAME, f("days", "Giorni", Kind::Many(DAYS), "sun", ""), f("at", "Ora", Kind::Clock, "04:20", ""),
        f("what", "Cosa fare", Kind::Pick(&[("lists", "Aggiorna alias e blocklist"), ("dns", "Riavvia DNS e DHCP"), ("reboot", "Riavvia il firewall")]), "lists", ""),
    ] },
    Section { key: "sysctl", title: "Sistema: Impostazioni: Parametri del kernel", one: "parametro", cols: &["key", "value", "note"], fields: &[
        ON, f("key", "Parametro", Kind::Pick(SYSCTLS), "net.ipv4.tcp_syncookies", ""), f("value", "Valore", Kind::Num(0, 1_000_000_000), "1", ""), NOTE,
    ] },
    Section { key: "wol", title: "Servizi: Wake on LAN", one: "macchina", cols: &["iface", "mac"], fields: &[NAME, f("iface", "Interfaccia", Kind::Ref(&["networks"], LAN), "lan", ""), f("mac", "Indirizzo MAC", Kind::Mac, "", "")] },
];

/// Only these: a free text key would let a proposal switch off protections.
const SYSCTLS: Choices = &[
    ("net.ipv4.tcp_syncookies", "tcp_syncookies"), ("net.ipv4.tcp_max_syn_backlog", "tcp_max_syn_backlog"), ("net.core.somaxconn", "somaxconn"),
    ("net.core.netdev_max_backlog", "netdev_max_backlog"), ("net.core.netdev_budget", "netdev_budget"), ("net.core.rmem_max", "rmem_max"), ("net.core.wmem_max", "wmem_max"),
    ("net.netfilter.nf_conntrack_tcp_timeout_established", "nf_conntrack_tcp_timeout_established"), ("net.netfilter.nf_conntrack_udp_timeout", "nf_conntrack_udp_timeout"),
    ("net.netfilter.nf_conntrack_udp_timeout_stream", "nf_conntrack_udp_timeout_stream"), ("net.ipv4.neigh.default.gc_thresh3", "neigh.gc_thresh3"),
];

pub fn section(key: &str) -> &'static Section {
    SECTIONS.iter().find(|s| s.key == key).unwrap()
}

/// Canonical form of one value, or what is wrong with it.
fn clean(kind: &Kind, value: &Value) -> Result<Value, String> {
    if let Kind::Bool = kind {
        return match value {
            Value::Bool(b) => Ok(json!(b)),
            Value::String(s) if s == "true" || s == "false" => Ok(json!(s == "true")),
            _ => Err("serve true o false".into()),
        };
    }
    let given = match value {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => String::new(),
        // JSON clients may send lists as lists.
        Value::Array(a) => a.iter().map(|v| v.as_str().map_or(v.to_string(), String::from)).collect::<Vec<_>>().join(if matches!(kind, Kind::Lines) { "\n" } else { "," }),
        _ => return Err("valore non valido".into()),
    };
    let s = given.as_str();
    fn typed<T: FromStr + ToString>(s: &str, why: &str) -> Result<String, String> {
        s.parse::<T>().map(|v| v.to_string()).map_err(|_| if s.is_empty() { why.to_string() } else { format!("«{}»: {why}", s.chars().take(60).collect::<String>()) })
    }
    fn number(s: &str, min: u32, max: u32) -> Result<String, String> {
        s.parse::<u32>().ok().filter(|n| (min..=max).contains(n)).map(|n| n.to_string()).ok_or(format!("serve un numero da {min} a {max}"))
    }
    Ok(json!(match kind {
        Kind::Bool => unreachable!(),
        Kind::OptNum(..) | Kind::OptIp | Kind::OptPort | Kind::OptMac | Kind::OptHost | Kind::OptRecipient | Kind::OptHttps | Kind::OptLogin | Kind::OptRoom | Kind::OptIface | Kind::OptNet6 | Kind::OptIdent | Kind::Secret if s.is_empty() => String::new(),
        Kind::Text => s.chars().filter(|c| !c.is_control()).take(60).collect(),
        Kind::Name => typed::<Name>(s, "servono da 1 a 12 lettere minuscole, cifre o _, e una lettera all'inizio")?,
        Kind::Pick(of) => of.iter().find(|c| c.0 == s).map(|c| c.0.to_string()).ok_or("scelta non valida")?,
        Kind::Many(of) => {
            let given: Vec<&str> = s.split(',').map(str::trim).filter(|p| !p.is_empty()).collect();
            if given.is_empty() || given.iter().any(|g| of.iter().all(|c| c.0 != *g)) {
                return Err("scelta non valida".into());
            }
            of.iter().map(|c| c.0).filter(|c| given.contains(c)).collect::<Vec<_>>().join(",")
        }
        Kind::Ref(_, fixed) if fixed.iter().any(|c| c.0 == s) => s.to_string(),
        Kind::Ref(..) => typed::<Name>(s, "scegli una voce")?,
        Kind::Num(min, max) | Kind::OptNum(min, max) => number(s, *min, *max)?,
        Kind::Addr => typed::<Addr>(s, "non è un IPv4, una rete tipo 10.0.0.0/24 o il nome di un alias")?,
        Kind::Ip | Kind::OptIp => typed::<Ipv4Addr>(s, "serve un IPv4")?,
        Kind::Net => typed::<Net>(s, "serve una rete tipo 10.0.0.0/24")?,
        Kind::OptNet6 => typed::<Net6>(s, "serve una rete IPv6 pubblica da /16 a /64, tipo 2001:db8:40c3::/56")?,
        Kind::Cidr => typed::<Cidr>(s, "serve un indirizzo con la rete, tipo 192.168.20.1/24")?,
        Kind::Port | Kind::OptPort => number(s, 1, 65535)?,
        Kind::Ports => typed::<Ports>(s, "servono porte da 1 a 65535: 443, 80,443 o 8000-8100, senza sovrapposizioni")?,
        Kind::Mac | Kind::OptMac => typed::<Mac>(&s.to_ascii_lowercase().replace('-', ":"), "serve un MAC tipo 02:1a:4b:00:7e:11")?,
        Kind::Host | Kind::OptHost => typed::<Host>(&s.to_ascii_lowercase(), "serve un nome tipo nas.lan")?,
        Kind::Iface | Kind::OptIface => typed::<Iface>(s, "serve il nome di una porta, tipo enp4s0")?,
        Kind::Key => typed::<Key>(s, "serve una chiave WireGuard di 44 caratteri")?,
        // Somebody may have sent the secret itself: the error does not repeat it.
        Kind::Secret => s.parse::<Secret>().map(|s| s.to_string()).map_err(|()| "qui la configurazione tiene solo un riferimento. La chiave vera si scrive nel modulo della GUI")?,
        Kind::OptIdent => typed::<Ident>(s, "serve un indirizzo o un nome, tipo sede.example")?,
        Kind::Url => typed::<Url>(s, "serve un indirizzo che inizia con https://, o con http:// se ti fidi di tutta la strada")?,
        Kind::OptRoom => typed::<Room>(s, "serve l'ID di una stanza Matrix, che inizia con !")?,
        Kind::Sig => typed::<Sig>(s, "serve una regola di Suricata su una riga: alert tcp any any -> any 23 (msg:\"...\"; sid:4030100; rev:1;)")?,
        // The refused text is not repeated: it may be the private key.
        Kind::OptRecipient => s.parse::<Recipient>().map_err(|()| "serve la chiave pubblica di age, tutta intera: 1959 caratteri se inizia con age1pq1, altrimenti 62 e inizia con age1. Se hai incollato quella privata (AGE-SECRET-KEY), qui non deve arrivare")?.to_string(),
        Kind::OptHttps => typed::<Https>(s, "serve l'indirizzo di una cartella che inizia con https://, con una porta che esiste se la scrivi, senza password e senza ? o #")?,
        Kind::OptLogin => typed::<Login>(s, "massimo 100 caratteri, senza due punti")?,
        Kind::Clock => clock(s).map(|m| format!("{:02}:{:02}", m / 60, m % 60)).ok_or("serve un'ora tipo 08:30")?,
        Kind::Lines => {
            let lines: Vec<&str> = s.split(['\n', ',', ' ', '\r', '\t', ';']).map(str::trim).filter(|l| !l.is_empty()).collect();
            if lines.len() > 5000 { return Err("troppe righe (massimo 5000)".into()) }
            lines.join("\n")
        }
    }))
}

/// A row with every field present and canonical. `at` says where, for the errors.
pub fn clean_row(sec: &Section, row: &Value, at: &str) -> Result<Value, String> {
    let row = row.as_object().ok_or(format!("{at}: serve un oggetto JSON"))?;
    let mut out = Map::new();
    for f in sec.fields {
        let value = row.get(f.key).cloned().unwrap_or(json!(f.default));
        let kind = if f.key == "chaos" { &Kind::Num(0, chaos_max()) } else { &f.kind };
        out.insert(f.key.into(), clean(kind, &value).map_err(|e| format!("{at}, {}: {e}", f.label))?);
    }
    Ok(out.into())
}

// ---------------------------------------------------------------- the typed config

fn num<'de, D: Deserializer<'de>, T: FromStr>(d: D) -> Result<T, D::Error> {
    String::deserialize(d)?.parse().map_err(|_| D::Error::custom("bad value"))
}

fn opt<'de, D: Deserializer<'de>, T: FromStr>(d: D) -> Result<Option<T>, D::Error> {
    let s = String::deserialize(d)?;
    if s.is_empty() { Ok(None) } else { s.parse().map(Some).map_err(|_| D::Error::custom("bad value")) }
}

fn lines<'de, D: Deserializer<'de>, T: FromStr>(d: D) -> Result<Vec<T>, D::Error> {
    String::deserialize(d)?.lines().map(|l| l.parse().map_err(|_| D::Error::custom(format!("«{}» non è valido", l.chars().take(60).collect::<String>())))).collect()
}

fn minutes<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    clock(&String::deserialize(d)?).ok_or(D::Error::custom("bad value"))
}

#[derive(Deserialize, Clone, Debug)]
pub struct Rule {
    pub on: bool,
    pub action: Action,
    pub iface: Name,
    pub proto: Proto,
    pub src_not: bool,
    pub src: Addr,
    pub dst_not: bool,
    pub dst: Addr,
    pub port: Ports,
    pub log: bool,
    #[serde(deserialize_with = "opt")]
    pub schedule: Option<Name>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Forward {
    pub on: bool,
    pub proto: Proto,
    pub src: Addr,
    pub port: Ports,
    pub to: Ipv4Addr,
    #[serde(deserialize_with = "opt")]
    pub to_port: Option<u16>,
    pub log: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct OneToOne {
    pub on: bool,
    pub ext: Ipv4Addr,
    pub int: Ipv4Addr,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Outbound {
    pub on: bool,
    pub proto: Proto,
    pub src: Addr,
    pub dst: Addr,
    pub port: Ports,
    #[serde(deserialize_with = "opt")]
    pub to: Option<Ipv4Addr>,
    pub nonat: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Alias {
    pub name: Name,
    pub kind: AliasKind,
    pub content: String,
    #[serde(deserialize_with = "num")]
    pub hours: u32,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Schedule {
    pub name: Name,
    pub days: String,
    #[serde(deserialize_with = "minutes")]
    pub from: u16,
    #[serde(deserialize_with = "minutes")]
    pub to: u16,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Pipe {
    pub name: Name,
    #[serde(deserialize_with = "num")]
    pub down: u32,
    #[serde(deserialize_with = "num")]
    pub up: u32,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Shape {
    pub on: bool,
    pub iface: Name,
    pub proto: Proto,
    pub src: Addr,
    pub port: Ports,
    pub pipe: Name,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Network {
    pub on: bool,
    pub name: Name,
    pub port: Iface,
    #[serde(deserialize_with = "opt")]
    pub tag: Option<u16>,
    pub addr: Cidr,
    pub verdict: Action,
}

impl Network {
    pub fn dev(&self) -> String {
        match self.tag {
            Some(tag) => format!("{}.{tag}", &self.port[..self.port.len().min(10)]),
            None => self.port.to_string(),
        }
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct Wan2 {
    pub on: bool,
    #[serde(deserialize_with = "opt")]
    pub iface: Option<Iface>,
    #[serde(deserialize_with = "lines")]
    pub probe: Vec<Ipv4Addr>,
    #[serde(deserialize_with = "num")]
    pub failures: u32,
    #[serde(deserialize_with = "num")]
    pub back: u64,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Ipv6 {
    pub on: bool,
    #[serde(deserialize_with = "opt")]
    pub prefix: Option<Net6>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Vip {
    pub on: bool,
    pub iface: Name,
    pub addr: Cidr,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Neighbor {
    pub on: bool,
    pub iface: Name,
    pub ip: Ipv4Addr,
    pub mac: Mac,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Route {
    pub on: bool,
    pub net: Net,
    pub via: Ipv4Addr,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Dns {
    pub on: bool,
    #[serde(deserialize_with = "lines")]
    pub upstream: Vec<Ipv4Addr>,
    pub domain: Host,
    pub log: bool,
    #[serde(deserialize_with = "lines")]
    pub allow: Vec<Host>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Dhcp {
    pub on: bool,
    pub iface: Name,
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    #[serde(deserialize_with = "num")]
    pub hours: u32,
}

#[derive(Deserialize, Clone, Debug)]
pub struct HostRow {
    pub on: bool,
    pub host: Host,
    pub ip: Ipv4Addr,
    #[serde(deserialize_with = "opt")]
    pub mac: Option<Mac>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Domain {
    pub on: bool,
    pub domain: Host,
    #[serde(deserialize_with = "opt")]
    pub to: Option<Ipv4Addr>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Blocklist {
    pub on: bool,
    pub url: Url,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Wg {
    pub on: bool,
    pub name: Name,
    #[serde(deserialize_with = "num")]
    pub port: u16,
    pub addr: Cidr,
    pub verdict: Action,
    #[serde(deserialize_with = "opt")]
    pub endpoint: Option<Host>,
}

impl Wg {
    pub fn dev(&self) -> String {
        format!("wg-{}", self.name)
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct Peer {
    pub on: bool,
    pub wg: Name,
    pub key: Key,
    #[serde(deserialize_with = "lines")]
    pub ips: Vec<Net>,
    #[serde(deserialize_with = "opt")]
    pub host: Option<Host>,
    #[serde(deserialize_with = "opt")]
    pub port: Option<u16>,
    #[serde(deserialize_with = "opt")]
    pub keepalive: Option<u16>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Ipsec {
    pub on: bool,
    pub name: Name,
    pub peer: Host,
    #[serde(deserialize_with = "opt")]
    pub psk: Option<Secret>,
    #[serde(deserialize_with = "lines")]
    pub local: Vec<Net>,
    #[serde(deserialize_with = "lines")]
    pub remote: Vec<Net>,
    pub suite: String,
    pub start: String,
    #[serde(deserialize_with = "opt")]
    pub own_id: Option<Ident>,
    #[serde(deserialize_with = "opt")]
    pub peer_id: Option<Ident>,
}

impl Ipsec {
    pub fn dev(&self) -> String {
        format!("xf-{}", self.name)
    }
}

#[derive(Deserialize, Clone, Debug)]
pub struct Routing {
    pub on: bool,
    #[serde(deserialize_with = "opt")]
    pub router_id: Option<Ipv4Addr>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Bgp {
    #[serde(deserialize_with = "opt")]
    pub asn: Option<u32>,
    #[serde(deserialize_with = "lines")]
    pub announce: Vec<Net>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct BgpPeer {
    pub on: bool,
    pub name: Name,
    pub iface: Name,
    pub addr: Ipv4Addr,
    #[serde(deserialize_with = "num")]
    pub asn: u32,
    #[serde(deserialize_with = "opt")]
    pub password: Option<Secret>,
    #[serde(deserialize_with = "lines")]
    pub accept: Vec<Net>,
    #[serde(deserialize_with = "lines")]
    pub announce: Vec<Net>,
    #[serde(deserialize_with = "num")]
    pub max: u32,
    pub multihop: bool,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Ospf {
    #[serde(deserialize_with = "lines")]
    pub accept: Vec<Net>,
    #[serde(deserialize_with = "lines")]
    pub announce: Vec<Net>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct OspfIface {
    pub on: bool,
    pub iface: Name,
    #[serde(deserialize_with = "num")]
    pub area: u32,
    #[serde(deserialize_with = "opt")]
    pub cost: Option<u32>,
    pub passive: bool,
    #[serde(deserialize_with = "opt")]
    pub key: Option<Secret>,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Suricata {
    pub on: bool,
    pub mode: Ids,
    pub zones: String,
    #[serde(deserialize_with = "num")]
    pub hours: u32,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Ruleset {
    pub on: bool,
    pub url: Url,
    pub action: OnMatch,
}

#[derive(Deserialize, Clone, Debug)]
pub struct SigRow {
    pub on: bool,
    pub rule: Sig,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Syslog {
    pub on: bool,
    pub host: Host,
    #[serde(deserialize_with = "num")]
    pub port: u16,
    pub proto: Proto,
    pub what: String,
}

#[derive(Deserialize, Clone, PartialEq, Debug)]
pub struct Notify {
    pub on: bool,
    pub kind: Via,
    pub url: Url,
    #[serde(deserialize_with = "opt")]
    pub room: Option<Room>,
    pub what: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Offsite {
    #[serde(deserialize_with = "opt")]
    pub recipient: Option<Recipient>,
    #[serde(deserialize_with = "opt")]
    pub url: Option<Https>,
    #[serde(deserialize_with = "opt")]
    pub user: Option<Login>,
    #[serde(deserialize_with = "minutes")]
    pub at: u16,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Cron {
    pub on: bool,
    pub days: String,
    #[serde(deserialize_with = "minutes")]
    pub at: u16,
    pub what: String,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Sysctl {
    pub on: bool,
    pub key: String,
    #[serde(deserialize_with = "num")]
    pub value: u32,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    pub lan_default: Action,
    #[serde(deserialize_with = "num")]
    pub chaos: u8,
    pub ids: Ids,
    pub trap_ports: Ports,
    #[serde(deserialize_with = "num")]
    pub scan_rate: u32,
    #[serde(deserialize_with = "num")]
    pub ban_minutes: u32,
    pub trusted: Addr,
    pub log_default: bool,
    pub block_bogons: bool,
    pub reflection: bool,
    pub mss_clamp: bool,
    #[serde(deserialize_with = "opt")]
    pub max_states: Option<u32>,
    pub four_eyes: bool,
    pub congress: Congress,
    pub rules: Vec<Rule>,
    pub forwards: Vec<Forward>,
    pub onetoone: Vec<OneToOne>,
    pub outbound: Vec<Outbound>,
    pub aliases: Vec<Alias>,
    pub schedules: Vec<Schedule>,
    pub pipes: Vec<Pipe>,
    pub shaper: Vec<Shape>,
    pub networks: Vec<Network>,
    pub wan2: Wan2,
    pub ipv6: Ipv6,
    pub vips: Vec<Vip>,
    pub neighbors: Vec<Neighbor>,
    pub routes: Vec<Route>,
    pub dns: Dns,
    pub dhcp: Vec<Dhcp>,
    pub hosts: Vec<HostRow>,
    pub domains: Vec<Domain>,
    pub blocklists: Vec<Blocklist>,
    pub wg: Vec<Wg>,
    pub peers: Vec<Peer>,
    pub ipsec: Vec<Ipsec>,
    pub routing: Routing,
    pub bgp: Bgp,
    pub bgp_peers: Vec<BgpPeer>,
    pub ospf: Ospf,
    pub ospf_ifaces: Vec<OspfIface>,
    pub suricata: Suricata,
    pub rulesets: Vec<Ruleset>,
    pub sigs: Vec<SigRow>,
    pub syslog: Vec<Syslog>,
    pub offsite: Offsite,
    pub notify: Vec<Notify>,
    pub cron: Vec<Cron>,
    pub sysctl: Vec<Sysctl>,
    /// The canonical text form of all this: what is saved, shown, compared and sent.
    #[serde(skip)]
    pub json: Value,
}

/// Only tests raise it, to prove what chaos can never open.
fn chaos_max() -> u32 {
    env::var("SLOPWALL_CHAOS_MAX").ok().and_then(|v| v.parse().ok()).unwrap_or(5)
}

impl Config {
    /// Checks everything. Missing sections and fields get their defaults, unknown ones are refused: a typo must not change the meaning quietly.
    pub fn new(given: &Value) -> Result<Config, String> {
        let map = given.as_object().ok_or("Configurazione: serve un oggetto JSON")?;
        let known = |k: &String| SECTIONS.iter().any(|s| s.key == k.as_str()) || section("").fields.iter().any(|f| f.key == k.as_str());
        if let Some(k) = map.keys().find(|k| k.is_empty() || !known(k)) {
            return Err(format!("Configurazione: «{}» non esiste", k.chars().take(60).collect::<String>()));
        }
        let mut out = Map::new();
        for sec in SECTIONS {
            let at = |n: usize| format!("{}, riga {}", sec.title, n + 1);
            if sec.key.is_empty() {
                out.extend(clean_row(sec, given, sec.title)?.as_object().unwrap().clone());
            } else if sec.one.is_empty() {
                let row = map.get(sec.key).cloned().unwrap_or(json!({}));
                unknown(sec, &row, sec.title)?;
                out.insert(sec.key.into(), clean_row(sec, &row, sec.title)?);
            } else {
                // Nobody chose any rulesets yet: all the free ones.
                let free = if sec.key == "rulesets" { rulesets::rows() } else { vec![] };
                let rows = map.get(sec.key).map_or(Ok(&free[..]), |v| v.as_array().map(Vec::as_slice).ok_or(format!("{}: serve una lista", sec.title)))?;
                if rows.len() > 500 {
                    return Err(format!("{}: massimo 500 righe", sec.title));
                }
                let mut clean = vec![];
                for (n, row) in rows.iter().enumerate() {
                    unknown(sec, row, &at(n))?;
                    clean.push(clean_row(sec, row, &at(n))?);
                }
                out.insert(sec.key.into(), clean.into());
            }
        }
        let json = Value::from(out);
        references(&json)?;
        let mut cfg: Config = serde_json::from_value(json.clone()).map_err(|e| format!("Configurazione: {e}"))?;
        cfg.json = json;
        cfg.cross_checks()?;
        Ok(cfg)
    }

    fn cross_checks(&self) -> Result<(), String> {
        if let Addr::Me = self.trusted {
            return Err("Firewall: Impostazioni, Mai bannati: serve un indirizzo, non il firewall".into());
        }
        for a in &self.aliases {
            // An empty address is shown as "tutti".
            if ["firewall", "tutti"].contains(&&*a.name) {
                return Err(format!("Firewall: Alias: «{}» è un nome riservato", a.name));
            }
            let bad = |l: &str| match a.kind {
                AliasKind::Net => l.parse::<Net>().is_err(),
                AliasKind::Port => !matches!(l.parse(), Ok(Ports::List(_))),
                AliasKind::Mac => l.parse::<Mac>().is_err(),
                AliasKind::Url => l.parse::<Url>().is_err(),
            };
            if let Some(l) = a.content.lines().find(|l| bad(l)) {
                return Err(format!("Firewall: Alias, «{}»: «{}» non va bene per questo tipo", a.name, l.chars().take(60).collect::<String>()));
            }
        }
        // No schedule is shown as "Sempre".
        if self.schedules.iter().any(|s| &*s.name == "sempre") {
            return Err("Firewall: Orari: «sempre» è un nome riservato".into());
        }
        let addr = |at: &str, a: &Addr| match a {
            Addr::Alias(n) if !self.aliases.iter().any(|x| x.name == *n && x.kind != AliasKind::Port) => Err(format!("{at}: non c'è un alias di indirizzi «{n}»")),
            _ => Ok(()),
        };
        let dst = |at: &str, a: &Addr| match a {
            Addr::Alias(n) if self.aliases.iter().any(|x| x.name == *n && x.kind == AliasKind::Mac) => Err(format!("{at}: un alias MAC vale solo come sorgente")),
            _ => addr(at, a),
        };
        let port = |at: &str, p: &Ports, proto: Proto| match p {
            Ports::Any => Ok(()),
            _ if matches!(proto, Proto::Any | Proto::Icmp) => Err(format!("{at}: per indicare una porta scegli TCP o UDP")),
            Ports::Alias(n) if !self.aliases.iter().any(|x| x.name == *n && x.kind == AliasKind::Port) => Err(format!("{at}: non c'è un alias di porte «{n}»")),
            _ => Ok(()),
        };
        addr("Firewall: Impostazioni, Mai bannati", &self.trusted)?;
        port("Firewall: Impostazioni, Porte trappola", &self.trap_ports, Proto::Tcp)?;
        for (n, r) in self.rules.iter().enumerate() {
            let at = format!("Firewall: Regole, riga {}", n + 1);
            addr(&at, &r.src)?;
            dst(&at, &r.dst)?;
            port(&at, &r.port, r.proto)?;
            if r.src == Addr::Me {
                return Err(format!("{at}: il firewall non può essere la sorgente"));
            }
            if (r.src_not && r.src == Addr::Any) || (r.dst_not && matches!(r.dst, Addr::Any | Addr::Me)) {
                return Err(format!("{at}: per invertire serve un indirizzo"));
            }
            // Without a destination it would open every host behind the firewall.
            if &*r.iface == "wan" && r.action == Action::Accept && (r.dst == Addr::Any || r.dst_not) {
                return Err(format!("{at}: una regola che fa passare da Internet deve dire verso quale destinazione"));
            }
        }
        let mut taken = HashSet::new();
        for (n, w) in self.forwards.iter().enumerate() {
            let at = format!("Firewall: NAT: Port forward, riga {}", n + 1);
            addr(&at, &w.src)?;
            port(&at, &w.port, w.proto)?;
            if w.port == Ports::Any || w.src == Addr::Me {
                return Err(format!("{at}: servono la porta WAN e una sorgente diversa dal firewall"));
            }
            if w.to_port.is_some() && !matches!(&w.port, Ports::List(l) if l.len() == 1 && l[0].0 == l[0].1) {
                return Err(format!("{at}: la porta del server si può cambiare solo con una porta WAN singola"));
            }
            for proto in [Proto::Tcp, Proto::Udp] {
                if w.on && (w.proto == proto || w.proto == Proto::Both) && !taken.insert((proto, w.port.to_string(), w.src.to_string())) {
                    return Err(format!("{at}: {} {} è già inoltrata", proto.to_string().to_uppercase(), w.port));
                }
            }
        }
        for (n, o) in self.outbound.iter().enumerate() {
            let at = format!("Firewall: NAT: In uscita, riga {}", n + 1);
            addr(&at, &o.src)?;
            dst(&at, &o.dst)?;
            port(&at, &o.port, o.proto)?;
            if o.src == Addr::Me || o.dst == Addr::Me {
                return Err(format!("{at}: qui servono indirizzi, non il firewall"));
            }
        }
        for (n, s) in self.shaper.iter().enumerate() {
            let at = format!("Firewall: Shaper: Regole, riga {}", n + 1);
            addr(&at, &s.src)?;
            port(&at, &s.port, s.proto)?;
            if s.src == Addr::Me {
                return Err(format!("{at}: qui serve un indirizzo, non il firewall"));
            }
        }
        let mut devs = HashSet::new();
        for w in &self.networks {
            if ["lan", "wan", "mgmt", "any"].contains(&&*w.name) {
                return Err(format!("Interfacce: Reti: «{}» è un nome riservato", w.name));
            }
            if !devs.insert(w.dev()) {
                return Err(format!("Interfacce: Reti: {} è usata due volte", w.dev()));
            }
        }
        if let Some(w) = self.wg.iter().find(|w| ["lan", "wan", "mgmt", "any"].contains(&&*w.name) || self.networks.iter().any(|n| n.name == w.name)) {
            return Err(format!("VPN: WireGuard: Istanze: il nome «{}» è già preso", w.name));
        }
        if self.wan2.on && (self.wan2.iface.is_none() || !(1..=4).contains(&self.wan2.probe.len())) {
            return Err("Interfacce: WAN di riserva: servono la porta fisica e da 1 a 4 indirizzi da provare".into());
        }
        ipsec::check(self)?;
        routing::check(self)?;
        if let Some(d) = self.dhcp.iter().find(|d| d.from > d.to) {
            return Err(format!("Servizi: DNS e DHCP: Intervalli DHCP: {} viene dopo {}", d.from, d.to));
        }
        for (n, w) in self.notify.iter().enumerate() {
            let at = format!("Sistema: Impostazioni: Notifiche, riga {}", n + 1);
            // This text goes to the agent and into the history: no place for a password.
            if w.url.contains(['@', '?', '#']) {
                return Err(format!("{at}: nell'indirizzo non vanno password e parametri, il token si scrive sotto l'elenco"));
            }
            if w.kind == Via::Ntfy && w.url.splitn(4, '/').nth(3).is_none_or(|topic| topic.is_empty() || topic.ends_with('/')) {
                return Err(format!("{at}: manca l'argomento, tipo https://ntfy.sh/nome-difficile"));
            }
            if w.kind == Via::Matrix && w.room.is_none() {
                return Err(format!("{at}: per Matrix serve la stanza"));
            }
        }
        Ok(())
    }

    /// The bytes of the saved file and of its copies.
    pub fn text(&self) -> String {
        serde_json::to_string_pretty(&self.json).unwrap()
    }

    /// Checks that need to know the real interfaces.
    pub fn fits(&self, s: &Settings) -> Result<(), String> {
        for n in self.networks.iter().filter(|n| n.on) {
            let taken = [&s.wan, &s.lan, &s.mgmt].iter().any(|i| ***i == n.dev());
            if taken || (n.tag.is_none() && n.port == s.mgmt) {
                return Err(format!("Interfacce: Reti, «{}»: la porta {} ha già un altro lavoro", n.name, n.dev()));
            }
        }
        if let Some(w) = self.spare() && ([&s.wan, &s.mgmt].contains(&w) || &**w == "lo" || self.inside(s).iter().any(|i| *i.1 == **w)) {
            return Err(format!("Interfacce: WAN di riserva: la porta {w} ha già un altro lavoro"));
        }
        Ok(())
    }

    /// The card of the second WAN, if it is on.
    pub fn spare(&self) -> Option<&Iface> {
        self.wan2.iface.as_ref().filter(|_| self.wan2.on)
    }

    /// Interfaces towards the Internet, the first WAN first.
    pub fn wans(&self, s: &Settings) -> Vec<String> {
        [&s.wan].into_iter().chain(self.spare()).map(|w| w.to_string()).collect()
    }

    /// The Linux interface behind a name used in a rule.
    pub fn dev(&self, s: &Settings, name: &str) -> Option<String> {
        match name {
            "lan" => Some(s.lan.to_string()),
            "wan" => Some(s.wan.to_string()),
            _ => self.networks.iter().find(|n| n.on && *n.name == *name).map(Network::dev).or_else(|| self.wg.iter().find(|w| w.on && *w.name == *name).map(Wg::dev))
                .or_else(|| self.tunnels().into_iter().find(|t| t.0 == name).map(|t| t.1)),
        }
    }

    /// Other sites behind IPsec: name, interface. Not among the inside networks: no DNS, no DHCP, no Internet unless a rule says so.
    pub fn tunnels(&self) -> Vec<(String, String)> {
        self.ipsec.iter().filter(|t| t.on).map(|t| (t.name.to_string(), t.dev())).collect()
    }

    /// Inside networks: name, interface, final rule.
    pub fn inside(&self, s: &Settings) -> Vec<(String, String, Action)> {
        let mut all = vec![("lan".to_string(), s.lan.to_string(), self.lan_default)];
        all.extend(self.networks.iter().filter(|n| n.on).map(|n| (n.name.to_string(), n.dev(), n.verdict)));
        all.extend(self.wg.iter().filter(|w| w.on).map(|w| (w.name.to_string(), w.dev(), w.verdict)));
        all
    }
}

impl Default for Config {
    fn default() -> Self {
        Config::new(&json!({})).unwrap()
    }
}

impl PartialEq for Config {
    fn eq(&self, other: &Self) -> bool {
        self.json == other.json
    }
}

fn unknown(sec: &Section, row: &Value, at: &str) -> Result<(), String> {
    match row.as_object().into_iter().flat_map(|m| m.keys()).find(|k| sec.fields.iter().all(|f| f.key != k.as_str())) {
        Some(k) => Err(format!("{at}: «{}» non esiste", k.chars().take(60).collect::<String>())),
        None => Ok(()),
    }
}

/// Names are unique in their section, and every name used exists.
fn references(json: &Value) -> Result<(), String> {
    let names = |key: &str| json[key].as_array().into_iter().flatten().filter_map(|r| r["name"].as_str());
    for sec in SECTIONS.iter().filter(|s| !s.one.is_empty()) {
        if sec.fields.iter().any(|f| f.key == "name" && matches!(f.kind, Kind::Name)) {
            let mut seen = HashSet::new();
            if let Some(twice) = names(sec.key).find(|n| !seen.insert(*n)) {
                return Err(format!("{}: «{twice}» c'è due volte", sec.title));
            }
        }
        for f in sec.fields {
            let Kind::Ref(to, fixed) = f.kind else { continue };
            for (n, row) in json[sec.key].as_array().into_iter().flatten().enumerate() {
                let name = row[f.key].as_str().unwrap_or_default();
                if fixed.iter().all(|c| c.0 != name) && !to.iter().any(|t| names(t).any(|x| x == name)) {
                    return Err(format!("{}, riga {}, {}: «{name}» non esiste", sec.title, n + 1, f.label));
                }
            }
        }
    }
    Ok(())
}

/// Rows in other places that name this row: page, row if the page has rows, and field.
pub fn uses(json: &Value, key: &str, name: &str) -> Vec<(&'static Section, Option<usize>, &'static Field)> {
    let points = |f: &&Field| match f.kind { Kind::Ref(to, _) => to.contains(&key), Kind::Addr | Kind::Ports => key == "aliases", _ => false };
    SECTIONS.iter().flat_map(|sec| {
        let at = if sec.key.is_empty() { json } else { &json[sec.key] };
        let rows = at.as_array().map_or(std::slice::from_ref(at), Vec::as_slice);
        rows.iter().enumerate().filter_map(|(n, row)| Some((sec, (!sec.one.is_empty()).then_some(n), sec.fields.iter().filter(points).find(|f| row[f.key] == name)?))).collect::<Vec<_>>()
    }).collect()
}

/// Can other rows name the rows of this section?
pub fn named(key: &str) -> bool {
    key == "aliases" || SECTIONS.iter().flat_map(|s| s.fields).any(|f| matches!(f.kind, Kind::Ref(to, _) if to.contains(&key)))
}

pub fn read<T: DeserializeOwned>(json: &[u8]) -> Result<T, String> {
    serde_json::from_slice(json).map_err(|e| format!("JSON non leggibile: {e}"))
}

/// Written by the NixOS module, or by hand on Arch.
#[derive(Deserialize)]
pub struct Settings {
    pub wan: Iface,
    pub lan: Iface,
    pub mgmt: Iface,
    pub leases: PathBuf,
    /// Used until someone confirms a config, and in place of a broken one.
    #[serde(default)]
    pub initial: Map<String, Value>,
    #[serde(default = "model")]
    pub model: String,
    #[serde(default = "api_url")]
    pub api_url: String,
}

fn model() -> String {
    "claude-sonnet-5-6".into()
}

fn api_url() -> String {
    "https://api.anthropic.com".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_values() {
        for (given, want) in [("10.0.0.7/24", "10.0.0.0/24"), ("10.0.0.7", "10.0.0.7"), ("10.0.0.7/32", "10.0.0.7"), ("1.2.3.4/0", "0.0.0.0/0")] {
            assert_eq!(given.parse::<Net>().unwrap().to_string(), want);
        }
        for bad in ["", "10.0.0", "10.0.0.0/33", "10.0.0.0/", "1.1.1.1 accept; #", "10.0.0.0/24/8"] {
            assert!(bad.parse::<Net>().is_err(), "{bad}");
        }
        for (given, want) in [("443", "443"), ("443, 80", "80,443"), ("8000-8100", "8000-8100"), ("web", "web"), ("", "")] {
            assert_eq!(given.parse::<Ports>().unwrap().to_string(), want);
        }
        for bad in ["0", "65536", "9-8", "80,80", "80-90,85", "80;accept", "-", "Web", "80 }"] {
            assert!(bad.parse::<Ports>().is_err(), "{bad}");
        }
        for bad in ["1.1.1.1 accept", "a b", "a\"", "Nome", "x{", "nome_molto_lungo", "1a"] {
            assert!(bad.parse::<Addr>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_config_survives_the_trip_through_json() {
        let old = json!({"lan_default": "drop", "chaos": 0, "ids": "ips",
            "rules": [{"on": true, "name": "x\u{7}", "action": "drop", "src": "10.0.0.9/8", "dst": null, "proto": "tcp", "port": 443}],
            "forwards": [{"on": true, "name": "", "proto": "udp", "port": 53, "to": "10.0.0.2", "to_port": 5353}]});
        let first = Config::new(&old).unwrap();
        assert_eq!(first.json["rules"][0]["src"], "10.0.0.0/8");
        assert_eq!(first.json["rules"][0]["name"], "x");
        assert_eq!(first, Config::new(&first.json).unwrap());
    }

    #[test]
    fn who_uses_a_name() {
        let cfg = Config::new(&json!({"trusted": "amici", "trap_ports": "finte", "categories": [{"name": "amici"}], "schedules": [{"name": "notte"}], "networks": [{"name": "ospiti", "port": "e4", "addr": "10.0.20.1/24"}],
            "aliases": [{"name": "amici", "content": "1.1.1.1"}, {"name": "finte", "kind": "port", "content": "23"}, {"name": "solo"}],
            "rules": [{}, {"src": "amici", "dst": "amici", "category": "amici", "schedule": "notte", "iface": "ospiti"}], "dhcp": [{"iface": "ospiti", "from": "10.0.20.2", "to": "10.0.20.9"}]})).unwrap();
        let of = |key, name| uses(&cfg.json, key, name).iter().map(|(s, n, f)| format!("{}{}.{}", s.key, n.map_or(String::new(), |n| n.to_string()), f.key)).collect::<Vec<_>>().join(" ");
        assert_eq!([of("aliases", "amici"), of("aliases", "finte"), of("aliases", "solo"), of("categories", "amici"), of("schedules", "notte"), of("networks", "ospiti")],
            [".trusted rules1.src", ".trap_ports", "", "rules1.category", "rules1.schedule", "rules1.iface dhcp0.iface"]);
        assert!(["aliases", "categories", "schedules", "networks", "wg", "pipes"].iter().all(|k| named(k)) && !named("rules"));
    }

    #[test]
    fn nonsense_is_refused() {
        let rule = |k: &str, v: Value| {
            let mut r = json!({"action": "drop", "iface": "lan"});
            r[k] = v;
            json!({"rules": [r]})
        };
        for bad in [json!([]), json!({"rulez": []}), json!({"": 1}), json!({"rules": {}}), json!({"chaos": 6}), json!({"chaos": -1}), json!({"dns": {"upstream": "1.1.1.1\nx y"}}),
            rule("srk", json!("1.1.1.1")), rule("src", json!("nessuno")), rule("port", json!(443)), rule("schedule", json!("mai")), rule("iface", json!("mgmt")), rule("action", json!("maybe")),
            json!({"rules": [{"action": "accept", "iface": "wan"}]}), json!({"aliases": [{"name": "a", "content": "x\"y"}]}), json!({"aliases": [{"name": "a"}, {"name": "a"}]}),
            json!({"networks": [{"name": "wan", "port": "x", "addr": "1.1.1.1/24"}]}), json!({"forwards": [{"port": "80-90", "to": "10.0.0.2", "to_port": 1}]}),
            json!({"notify": [{"url": "https://ntfy.sh"}]}), json!({"notify": [{"url": "https://ntfy.sh/"}]}), json!({"notify": [{"url": "https://io:segreto@ntfy.sh/a"}]}), json!({"notify": [{"url": "https://ntfy.sh/a?auth=x"}]}),
            json!({"notify": [{"kind": "matrix", "url": "https://m.example"}]}), json!({"notify": [{"kind": "matrix", "url": "https://m.example", "room": "#casa:m.example"}]}), json!({"notify": [{"url": "https://ntfy.sh/a", "token": "x"}]}),
            json!({"wan2": {"on": true}}), json!({"wan2": {"on": true, "iface": "x", "probe": ""}}), json!({"wan2": {"iface": "x y"}}), json!({"wan2": {"probe": "casa"}}),
            json!({"ipv6": {"on": true, "prefix": "2001:db8::"}}), json!({"ipv6": {"prefix": "fd00::/48"}}), json!({"ipv6": {"prefix": "2001:db8::/65"}}), json!({"ipv6": {"prefix": "10.0.0.0/8"}}),
            json!({"trusted": "nessuno"}), json!({"trap_ports": "nessuno"}), json!({"trap_ports": "a", "aliases": [{"name": "a", "content": "10.0.0.2"}]}),
            json!({"offsite": {"url": "http://a.example/dav"}}), json!({"offsite": {"url": "https://u:p@a.example/dav"}}), json!({"offsite": {"url": "https:///dav"}}), json!({"offsite": {"url": "https://a.example:84430/dav"}}), json!({"offsite": {"url": "https://a.example:/dav"}}), json!({"offsite": {"user": "a:b"}}),
            json!({"offsite": {"recipient": "AGE-SECRET-KEY-1QQQQ"}}), json!({"offsite": {"recipient": format!("age1{}", "-".repeat(58))}}),
            json!({"outbound": [{"dst": "m"}], "aliases": [{"name": "m", "kind": "mac", "content": "02:00:00:00:00:01"}]})] {
            assert!(Config::new(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn both_kinds_of_age_key() {
        let fits = |head: &str, len: usize| format!("{head}{}", "q".repeat(len - head.len())).parse::<Recipient>().is_ok();
        assert_eq!([("age1", 62), ("age1pq1", 1959), ("age1pq1", 62), ("age1", 1959), ("age1", 61)].map(|(h, l)| fits(h, l)), [true, true, false, false, false]);
    }

    #[test]
    fn the_second_wan_has_a_card_of_its_own() {
        let s: Settings = serde_json::from_value(json!({"wan": "w", "lan": "l", "mgmt": "m", "leases": "x"})).unwrap();
        let fits = |card: &str, on: bool| Config::new(&json!({"wan2": {"on": on, "iface": card}, "networks": [{"name": "a", "port": "p", "addr": "10.0.0.1/24"}], "wg": [{"name": "b"}]})).unwrap().fits(&s).is_ok();
        assert_eq!(["w", "l", "m", "p", "wg-b", "lo", "x"].map(|c| fits(c, true)), [false, false, false, false, false, false, true]);
        assert!(fits("p", false));
    }
}
