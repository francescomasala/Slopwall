//! The config. Text comes in as a `Draft`, typed values come out as a `Config`, and only typed values reach nft.
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::DeserializeOwned};
use std::{collections::HashSet, env, fmt, net::Ipv4Addr, path::PathBuf, str::FromStr};

#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Drop,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Any,
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ids {
    Ids,
    Ips,
}

impl Action {
    pub fn opposite(self) -> Self {
        if self == Action::Accept { Action::Drop } else { Action::Accept }
    }
}

macro_rules! display_as_serde {
    ($($t:ty),*) => {$(impl fmt::Display for $t {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            self.serialize(f)
        }
    })*};
}
display_as_serde!(Action, Proto, Ids);

/// An IPv4 network. Host bits are cleared, so 10.0.0.7/24 becomes 10.0.0.0/24.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Net(Ipv4Addr, u32);

impl FromStr for Net {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let (addr, bits) = s.split_once('/').unwrap_or((s, "32"));
        let (addr, bits) = (addr.parse::<Ipv4Addr>().map_err(drop)?, bits.parse().map_err(drop)?);
        let host = 32u32.checked_sub(bits).ok_or(())?;
        Ok(Net((addr.to_bits() & u32::MAX.checked_shl(host).unwrap_or(0)).into(), bits))
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.1 == 32 { write!(f, "{}", self.0) } else { write!(f, "{}/{}", self.0, self.1) }
    }
}

pub struct Rule {
    pub on: bool,
    pub name: String,
    pub action: Action,
    pub src: Option<Net>,
    pub dst: Option<Net>,
    pub proto: Proto,
    pub port: Option<u16>,
}

pub struct Forward {
    pub on: bool,
    pub name: String,
    pub proto: Proto,
    pub port: u16,
    pub to: Ipv4Addr,
    pub to_port: u16,
}

pub struct Config {
    pub lan_default: Action,
    pub chaos: u8,
    pub ids: Ids,
    pub rules: Vec<Rule>,
    pub forwards: Vec<Forward>,
}

/// The config as typed by a person, a model or a JSON client: any field can hold nonsense until `check`.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Draft {
    #[serde(deserialize_with = "text")]
    pub lan_default: String,
    #[serde(default = "one", deserialize_with = "text", serialize_with = "number")]
    pub chaos: String,
    #[serde(default = "ids", deserialize_with = "text")]
    pub ids: String,
    pub rules: Vec<DraftRule>,
    pub forwards: Vec<DraftForward>,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DraftRule {
    pub on: bool,
    #[serde(deserialize_with = "text")]
    pub name: String,
    #[serde(deserialize_with = "text")]
    pub action: String,
    #[serde(deserialize_with = "text")]
    pub src: String,
    #[serde(deserialize_with = "text")]
    pub dst: String,
    #[serde(deserialize_with = "text")]
    pub proto: String,
    #[serde(deserialize_with = "text", serialize_with = "number")]
    pub port: String,
}

#[derive(Clone, PartialEq, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DraftForward {
    pub on: bool,
    #[serde(deserialize_with = "text")]
    pub name: String,
    #[serde(deserialize_with = "text")]
    pub proto: String,
    #[serde(deserialize_with = "text", serialize_with = "number")]
    pub port: String,
    #[serde(deserialize_with = "text")]
    pub to: String,
    #[serde(deserialize_with = "text", serialize_with = "number")]
    pub to_port: String,
}

fn one() -> String {
    "1".into()
}

fn ids() -> String {
    "ids".into()
}

/// JSON clients send ports as numbers and empty fields as null.
fn text<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Any {
        Text(String),
        Number(serde_json::Number),
        Null(()),
    }
    Ok(match Any::deserialize(d)? {
        Any::Text(s) => s,
        Any::Number(n) => n.to_string(),
        Any::Null(()) => String::new(),
    })
}

fn number<S: Serializer>(s: &str, ser: S) -> Result<S::Ok, S::Error> {
    match s.parse::<u16>() {
        Ok(n) => ser.serialize_u16(n),
        Err(_) if s.is_empty() => ser.serialize_none(),
        Err(_) => ser.serialize_str(s),
    }
}

fn one_of<T: DeserializeOwned>(s: &str, what: &str) -> Result<T, String> {
    serde_json::from_value(s.into()).map_err(|_| format!("{what}: valore non valido"))
}

fn port(s: &str, what: &str) -> Result<u16, String> {
    s.trim().parse().ok().filter(|&n| n > 0).ok_or(format!("{what}: la porta deve essere tra 1 e 65535"))
}

fn net(s: &str, what: &str) -> Result<Option<Net>, String> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(None);
    }
    s.parse().map(Some).map_err(|()| format!("{what}: '{s}' non è un IPv4 o una rete tipo 10.0.0.0/24"))
}

fn short(name: &str) -> String {
    name.trim().chars().filter(|c| !c.is_control()).take(60).collect()
}

/// Only tests raise it, to prove what chaos can never open.
fn chaos_max() -> u8 {
    env::var("SLOPWALL_CHAOS_MAX").ok().and_then(|v| v.parse().ok()).unwrap_or(5)
}

impl Draft {
    pub fn check(&self) -> Result<Config, String> {
        if self.rules.len() + self.forwards.len() > 500 {
            return Err("Troppe regole (massimo 500)".into());
        }
        let max = chaos_max();
        let chaos = self.chaos.trim().parse().ok().filter(|&c| c <= max).ok_or(format!("Caos: scegli una percentuale da 0 a {max}"))?;
        let mut rules = vec![];
        for (n, r) in self.rules.iter().enumerate() {
            let w = format!("Regola {}", n + 1);
            let proto = one_of(&r.proto, &format!("{w}, protocollo"))?;
            let has_port = !r.port.trim().is_empty();
            if has_port && !matches!(proto, Proto::Tcp | Proto::Udp) {
                return Err(format!("{w}: per indicare una porta scegli TCP o UDP"));
            }
            rules.push(Rule {
                on: r.on,
                name: short(&r.name),
                action: one_of(&r.action, &format!("{w}, azione"))?,
                src: net(&r.src, &format!("{w}, sorgente"))?,
                dst: net(&r.dst, &format!("{w}, destinazione"))?,
                proto,
                port: if has_port { Some(port(&r.port, &w)?) } else { None },
            });
        }
        let mut forwards = vec![];
        let mut seen = HashSet::new();
        for (n, f) in self.forwards.iter().enumerate() {
            let w = format!("Port forward {}", n + 1);
            let row = Forward {
                on: f.on,
                name: short(&f.name),
                proto: match f.proto.as_str() {
                    "tcp" => Proto::Tcp,
                    "udp" => Proto::Udp,
                    _ => return Err(format!("{w}, protocollo: valore non valido")),
                },
                port: port(&f.port, &w)?,
                to: f.to.trim().parse().map_err(|_| format!("{w}: indica l'IPv4 del server interno"))?,
                to_port: port(&f.to_port, &w)?,
            };
            if row.on && !seen.insert((row.proto, row.port)) {
                return Err(format!("{w}: {} {} è già inoltrata", f.proto.to_uppercase(), row.port));
            }
            forwards.push(row);
        }
        Ok(Config { lan_default: one_of(&self.lan_default, "Regola finale")?, chaos, ids: one_of(&self.ids, "IDS")?, rules, forwards })
    }
}

impl From<&Config> for Draft {
    fn from(c: &Config) -> Self {
        fn text(v: &Option<impl ToString>) -> String {
            v.as_ref().map(ToString::to_string).unwrap_or_default()
        }
        Draft {
            lan_default: c.lan_default.to_string(),
            chaos: c.chaos.to_string(),
            ids: c.ids.to_string(),
            rules: c.rules.iter().map(|r| DraftRule {
                on: r.on,
                name: r.name.clone(),
                action: r.action.to_string(),
                src: text(&r.src),
                dst: text(&r.dst),
                proto: r.proto.to_string(),
                port: text(&r.port),
            }).collect(),
            forwards: c.forwards.iter().map(|f| DraftForward {
                on: f.on,
                name: f.name.clone(),
                proto: f.proto.to_string(),
                port: f.port.to_string(),
                to: f.to.to_string(),
                to_port: f.to_port.to_string(),
            }).collect(),
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config { lan_default: Action::Accept, chaos: 1, ids: Ids::Ids, rules: vec![], forwards: vec![] }
    }
}

/// Written by the NixOS module.
#[derive(Deserialize)]
pub struct Settings {
    pub wan: Iface,
    pub lan: Iface,
    pub mgmt: Iface,
    pub leases: PathBuf,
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

#[derive(Deserialize, PartialEq)]
#[serde(try_from = "String")]
pub struct Iface(String);

impl TryFrom<String> for Iface {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        let ok = (1..=15).contains(&s.len()) && s.chars().all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
        if ok { Ok(Iface(s)) } else { Err(format!("bad interface name: {s}")) }
    }
}

impl fmt::Display for Iface {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nets() {
        for (given, want) in [("10.0.0.7/24", "10.0.0.0/24"), ("10.0.0.7", "10.0.0.7"), ("10.0.0.7/32", "10.0.0.7"), ("1.2.3.4/0", "0.0.0.0/0")] {
            assert_eq!(given.parse::<Net>().unwrap().to_string(), want);
        }
        for bad in ["", "10.0.0", "10.0.0.0/33", "10.0.0.0/", "1.1.1.1 accept; #", "10.0.0.0/24/8"] {
            assert!(bad.parse::<Net>().is_err(), "{bad}");
        }
    }

    #[test]
    fn a_config_survives_the_trip_through_json() {
        let json = r#"{"lan_default":"drop","chaos":0,"ids":"ips",
            "rules":[{"on":true,"name":"x","action":"drop","src":"10.0.0.9/8","dst":null,"proto":"tcp","port":"443"}],
            "forwards":[{"on":true,"name":"","proto":"udp","port":53,"to":"10.0.0.2","to_port":5353}]}"#;
        let first: Draft = serde_json::from_str(json).unwrap();
        let saved = serde_json::to_string(&Draft::from(&first.check().unwrap())).unwrap();
        assert!(saved.contains(r#""src":"10.0.0.0/8","dst":"","proto":"tcp","port":443"#), "{saved}");
        let again: Draft = serde_json::from_str(&saved).unwrap();
        assert_eq!(again, Draft::from(&again.check().unwrap()));
    }
}
