//! Suricata: looks inside the traffic that the rules already let through. It can only drop, never open.
use crate::config::{Config, Settings};

pub fn activate(_cfg: &Config, _s: &Settings) -> Result<(), String> {
    Ok(())
}

/// Chain for the nftables ruleset.
pub fn chain(_cfg: &Config, _s: &Settings) -> String {
    String::new()
}

/// The newest alerts first, as Suricata wrote them (EVE JSON).
pub fn alerts(_max: usize) -> Vec<serde_json::Value> {
    vec![]
}

#[derive(Default)]
pub struct Stats {
    /// It answers: the rules are loaded and it looks at the traffic.
    pub running: bool,
    /// What it is busy with: "si sta avviando", "controlla le regole", "ricarica le regole".
    pub phase: Option<&'static str>,
    pub error: Option<String>,
    pub version: String,
    pub packets: u64,
    pub drops: u64,
    /// Bytes of RAM.
    pub memory: u64,
    /// Rules that Suricata took, and those it did not understand.
    pub loaded: u64,
    pub failed: u64,
    /// Unix time.
    pub since: u64,
}

pub fn stats() -> Stats {
    Stats::default()
}
