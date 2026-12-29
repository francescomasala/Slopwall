//! Who did what and when.
use crate::{engine::state_dir, sys};
use serde_json::json;
use std::{fs::OpenOptions, io::Write};

pub fn log(who: &str, what: &str) {
    eprintln!("audit: {who}: {what}");
    let line = json!({"time": sys::now(), "who": who, "what": what});
    let done = OpenOptions::new().create(true).append(true).open(state_dir().join("audit.jsonl")).and_then(|mut f| writeln!(f, "{line}"));
    if let Err(e) = done {
        eprintln!("audit log: {e}");
    }
}

/// A config was confirmed and is on disk.
pub fn saved(_who: &str, _note: &str, _config: &str) {}
