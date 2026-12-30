mod agent;
mod audit;
mod chain;
mod charts;
mod config;
mod dns;
mod engine;
mod failover;
mod gui;
mod health;
mod ipsec;
mod ipv6;
mod jobs;
mod lists;
mod mcp;
mod memes;
mod net;
mod nflog;
mod nft;
mod offsite;
mod notify;
mod pages;
mod panel;
mod routing;
mod rulesets;
mod shaper;
mod suricata;
mod sys;
mod syslog;
mod tools;
mod tracer;
mod web;
mod wireguard;

use std::{env, fs, process::exit};

const USAGE: &str = "slopwall: nftables firewall with a web GUI on a Unix socket

  slopwall load SETTINGS   load the saved rules (boot, and after the GUI stops)
  slopwall gui SETTINGS    serve the GUI on $RUNTIME_DIRECTORY/gui.sock
  slopwall routing DIR     run FRR from DIR with the files that the GUI wrote (its unit does it)
  slopwall mcp             MCP server on stdio, for an AI client: it reads, and proposes drafts";

fn settings(path: &str) -> Result<config::Settings, String> {
    let json = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_slice(&json).map_err(|e| format!("{path}: {e}"))
}

fn main() {
    // By default glibc gives every busy thread a heap of its own and keeps it: sixty pages at once would hold a gigabyte for good.
    // SAFETY: a plain setting, made before the first thread.
    unsafe { libc::mallopt(libc::M_ARENA_MAX, 2) };
    let args: Vec<String> = env::args().skip(1).collect();
    let done = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["load", path] => settings(path).and_then(|s| engine::load(&s).map(drop)),
        ["gui", path] => settings(path).and_then(engine::Engine::start).and_then(|e| web::serve(e).map_err(|e| e.to_string())),
        ["routing", "flush"] => routing::flush(),
        ["routing", dir] => routing::supervise(dir),
        ["mcp"] => mcp::serve().map_err(|e| e.to_string()),
        _ => Err(USAGE.into()),
    };
    if let Err(e) = done {
        eprintln!("{e}");
        exit(1);
    }
}
