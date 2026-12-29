//! Lists of addresses and domains downloaded from the web, for URL aliases and DNS blocklists.
//! Stub: the lists branch has the real one, with the same files and signatures.
use crate::{config::{Host, Net}, engine::state_dir, sys};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

#[derive(serde::Deserialize, Default)]
pub struct Info {
    #[serde(skip)]
    pub age: Option<u64>,
    pub count: usize,
    pub error: Option<String>,
    pub tried: u64,
}

fn file(url: &str) -> PathBuf {
    state_dir().join("lists").join(Sha256::digest(url).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// Addresses of a list that was downloaded before. Empty if it never was.
pub fn nets(_url: &str) -> Vec<Net> {
    vec![]
}

pub fn domains(url: &str) -> Vec<Host> {
    fs::read_to_string(file(url)).unwrap_or_default().lines().filter_map(|l| l.trim().parse().ok()).collect()
}

pub fn info(url: &str) -> Info {
    let mut i: Info = fs::read(file(url).with_extension("json")).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default();
    i.age = file(url).exists().then(|| sys::now().saturating_sub(i.tried));
    i
}
