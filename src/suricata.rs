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
