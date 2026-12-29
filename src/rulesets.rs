//! Rule collections for Suricata: which ones exist, how they are downloaded and turned into one file.
use crate::config::Config;
use serde_json::{Value, json};

pub struct Source {
    pub name: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub about: &'static str,
}

/// The free ones that work with Suricata 7 and 8.
pub const CATALOG: &[Source] = &[
    Source { name: "ET Open", url: "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz", license: "MIT", about: "La raccolta generale più usata" },
];

/// The catalog as rows of the config.
pub fn rows() -> Vec<Value> {
    CATALOG.iter().map(|s| json!({"on": true, "name": s.name, "url": s.url, "action": "alert"})).collect()
}

/// Downloads what is old (or all of it). Says what happened, in Italian.
pub fn fetch(_cfg: &Config, _all: bool) -> Result<String, String> {
    Ok(String::new())
}

/// Writes $STATE_DIRECTORY/suricata/slopwall.rules from the downloaded files and the personal rules. True if it changed.
pub fn compile(_cfg: &Config) -> Result<bool, String> {
    Ok(false)
}

pub struct Info {
    /// Seconds since the last good download.
    pub age: Option<u64>,
    pub rules: usize,
    pub error: Option<String>,
}

pub fn info(_url: &str) -> Info {
    Info { age: None, rules: 0, error: None }
}
