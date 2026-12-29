//! Suricata: looks inside the traffic that the rules already let through. It can only drop, never open.
use crate::{config::{Config, Net, Settings}, engine::state_dir, rulesets, sys};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::{BufRead, BufReader, Read, Seek, SeekFrom, Write}, os::unix::net::UnixStream, path::{Path, PathBuf}, process::Command, sync::{Condvar, Mutex, MutexGuard}, thread, time::Duration};

const UNIT: &str = "slopwall-suricata.service";
/// The unit listens on the same ones: one for each core of the Xeon X3430.
const QUEUES: &str = "40-43";
/// Two files of alerts at most, this one and the one before.
const EVE_MAX: u64 = 20_000_000;

fn dir() -> PathBuf {
    state_dir().join("suricata")
}

/// Loading 50000 rules takes a minute: a thread does it, and `activate` waits only for the quick part.
struct Work {
    /// The config and its HOME_NET.
    want: Option<(Config, String)>,
    busy: bool,
    phase: Option<&'static str>,
    error: Option<String>,
}
static WORK: Mutex<Work> = Mutex::new(Work { want: None, busy: false, phase: None, error: None });
static DONE: Condvar = Condvar::new();

fn work() -> MutexGuard<'static, Work> {
    WORK.lock().unwrap()
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let home = if cfg.suricata.on { home(cfg, s)? } else { String::new() };
    let mut w = work();
    let new = w.want.as_ref().is_none_or(|(old, _)| old.json != cfg.json);
    w.want = Some((cfg.clone(), home));
    if w.busy && !new {
        return Ok(());
    }
    if !w.busy {
        w.busy = true;
        thread::spawn(|| loop {
            let (cfg, home) = work().want.clone().unwrap();
            let done = bring_up(&cfg, &home);
            let mut w = work();
            // Something else may have been applied in the meantime.
            if w.want.as_ref().is_some_and(|(want, _)| want.json == cfg.json) {
                (w.busy, w.phase, w.error) = (false, None, done.err());
                DONE.notify_all();
                return;
            }
        });
    }
    let (w, late) = DONE.wait_timeout_while(w, Duration::from_secs(4), |w| w.busy).unwrap();
    if late.timed_out() { Ok(()) } else { w.error.clone().map_or(Ok(()), Err) }
}

fn phase(now: &'static str) {
    work().phase = Some(now);
}

fn unit(property: &str) -> Result<String, String> {
    sys::run(&["systemctl", "show", "-P", property, UNIT]).map(|s| s.trim().to_string())
}

fn bring_up(cfg: &Config, home: &str) -> Result<(), String> {
    let (dir, io) = (dir(), |e: std::io::Error| format!("{}: {e}", dir().display()));
    if cfg.suricata.on {
        fs::create_dir_all(dir.join("test")).map_err(io)?;
        fs::write(dir.join("threshold.config"), "").map_err(io)?; // without it Suricata logs an error at every start
        rulesets::compile(cfg)?;
    }
    let now = match unit("ActiveState") {
        Ok(now) => now,
        // No systemd at all: a container, where there is no unit to start either.
        Err(_) if !Path::new("/run/systemd/system").exists() => return Ok(()),
        Err(e) => return Err(e),
    };
    if !cfg.suricata.on {
        return if ["inactive", "failed"].contains(&now.as_str()) { Ok(()) } else { sys::run(&["systemctl", "stop", UNIT]).map(drop) };
    }
    let yaml = render(&dir, home);
    let rules = fs::read(dir.join("slopwall.rules")).map_err(io)?;
    // What the running one was started with, and what it was told to load since. HOME_NET counts as rules: a reload reads it again.
    let (fixed, loaded) = (hash(&[render(&dir, "").as_bytes()]), hash(&[yaml.as_bytes(), &rules]));
    let before = fs::read_to_string(dir.join("loaded")).unwrap_or_default();
    if now == "active" && before == format!("{fixed} {loaded}") {
        return rotate(&dir).map_err(io);
    }
    phase("controlla le regole");
    sys::save(&dir.join("suricata.yaml"), yaml.as_bytes()).map_err(io)?;
    // The personal ones first and alone: quick, and one mistake there is for the person who wrote it.
    let mut wrong = None;
    let own: String = cfg.sigs.iter().filter(|r| r.on).map(|r| format!("{}\n", r.rule)).collect();
    if !own.is_empty() {
        fs::write(dir.join("test/personal.rules"), own).map_err(io)?;
        if let Err(e) = test(&dir, "test/personal.rules", true) {
            let e = format!("Regole personali: {e}");
            if now == "active" {
                return Err(e);
            }
            // After an upgrade or a reboot one bad rule must not keep all the others out: `compile` leaves it out.
            wrong = Some(e);
        }
    }
    test(&dir, "slopwall.rules", false)?;
    if now == "active" && before.starts_with(&fixed) && ask("ruleset-reload-nonblocking").is_some() {
        phase("ricarica le regole");
    } else {
        phase("si sta avviando");
        let _ = fs::remove_file(dir.join("command.sock"));
        // After five crashes systemd refuses to start it for ten minutes, also when a person asks. This one fails when there is nothing to reset.
        let _ = sys::run(&["systemctl", "reset-failed", UNIT]);
        sys::run(&["systemctl", "restart", "--no-block", UNIT])?;
    }
    // The socket is there once the rules are loaded.
    for _ in 0..1200 {
        thread::sleep(Duration::from_millis(250));
        if ask("uptime").is_some() {
            sys::save(&dir.join("loaded"), format!("{fixed} {loaded}").as_bytes()).map_err(io)?;
            return wrong.map_or(Ok(()), Err);
        }
        if ["inactive", "failed"].contains(&unit("ActiveState")?.as_str()) {
            break;
        }
    }
    Err("non parte: il motivo è in Sistema: File di log: Generale. Il traffico passa senza essere guardato".into())
}

fn hash(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Suricata reads a rules file without touching the one that runs. `strict`: every rule has to be good.
/// Of 50000 downloaded ones some always want what this version does not have: those are skipped and counted.
fn test(dir: &Path, rules: &str, strict: bool) -> Result<(), String> {
    // The settings only make the check itself quicker.
    let out = Command::new("nice").args(["timeout", "900", "suricata", "-T", "--set=detect.profile=low", "--set=detect.sgh-mpm-context=single", "--set=mpm-algo=ac-ks"]).args((!strict).then_some("--set=engine.init-failure-fatal=no")).arg("-c").arg(dir.join("suricata.yaml"))
        .arg("-S").arg(dir.join(rules)).arg("-l").arg(dir.join("test")).output().map_err(|e| format!("nice: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    if out.status.code() == Some(127) {
        return Err(format!("{} suricata", sys::MISSING));
    }
    let said = [out.stdout, out.stderr].concat();
    let said = String::from_utf8_lossy(&said);
    let why = said.lines().find_map(|l| l.split_once("Error: ").or(l.split_once("E: "))).map_or("Suricata non accetta queste regole", |l| l.1);
    Err(why.chars().take(300).collect())
}

/// The networks to protect: what the inside interfaces really have, and the address on the WAN.
fn home(cfg: &Config, s: &Settings) -> Result<String, String> {
    let inside: Vec<_> = cfg.inside(s).into_iter().map(|i| i.1).collect();
    let mut nets = vec![];
    for i in sys::json(&["ip", "-j", "-4", "addr"])?.as_array().into_iter().flatten() {
        let name = i["ifname"].as_str().unwrap_or_default();
        let wan = name == &*s.wan;
        if !wan && !inside.iter().any(|d| d == name) {
            continue;
        }
        nets.extend(i["addr_info"].as_array().into_iter().flatten().filter_map(|a| format!("{}/{}", a["local"].as_str()?, if wan { 32 } else { a["prefixlen"].as_u64()? }).parse::<Net>().ok()).map(|n| n.to_string()));
    }
    nets.sort();
    nets.dedup();
    Ok(if nets.is_empty() { "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16".into() } else { nets.join(",") })
}

/// For Suricata 7 and 8. The limits leave room on a machine with 8 GB.
fn render(dir: &Path, home: &str) -> String {
    let d = dir.display();
    let servers: String = ["HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "DC_SERVERS", "DNP3_SERVER", "DNP3_CLIENT", "MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER"]
        .iter().map(|v| format!("    {v}: \"$HOME_NET\"\n")).collect();
    // The names that rules refer to. Where the package puts them: Nix next to the program, the others in /etc.
    let program = std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).find_map(|d| d.join("suricata").canonicalize().ok()));
    let near = program.and_then(|p| Some(p.parent()?.parent()?.join("etc/suricata"))).into_iter().chain([PathBuf::from("/etc/suricata")]).find(|d| d.join("classification.config").exists());
    let names = near.map_or(String::new(), |n| format!("classification-file: {0}/classification.config\nreference-config-file: {0}/reference.config\n", n.display()));
    format!("%YAML 1.1
---
# Written by slopwall: changes here are lost.
vars:
  address-groups:
    HOME_NET: \"[{home}]\"
    EXTERNAL_NET: \"!$HOME_NET\"
    AIM_SERVERS: \"$EXTERNAL_NET\"
{servers}  port-groups:
    HTTP_PORTS: \"80\"
    SHELLCODE_PORTS: \"!80\"
    ORACLE_PORTS: 1521
    SSH_PORTS: 22
    DNP3_PORTS: 20000
    MODBUS_PORTS: 502
    FILE_DATA_PORTS: \"[$HTTP_PORTS,110,143]\"
    FTP_PORTS: 21
    GENEVE_PORTS: 6081
    VXLAN_PORTS: 4789
    TEREDO_PORTS: 3544
    SIP_PORTS: \"[5060, 5061]\"
{names}threshold-file: {d}/threshold.config
default-rule-path: {d}
rule-files: [slopwall.rules]
default-log-dir: {d}
logging:
  default-log-level: notice
  outputs:
    - console: {{enabled: yes}}
stats: {{enabled: yes, interval: 5}}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - drop: {{alerts: yes, flows: start}}
unix-command: {{enabled: yes, filename: {d}/command.sock}}
nfq: {{mode: accept, batchcount: 20, fail-open: yes}}
runmode: workers
# Only a rule may drop: connections older than Suricata and full memory go on.
exception-policy: ignore
stream:
  memcap: 128mb
  drop-invalid: no
  reassembly: {{memcap: 384mb, depth: 1mb}}
flow: {{memcap: 128mb, hash-size: 65536, prealloc: 10000}}
defrag: {{memcap: 32mb}}
host: {{memcap: 32mb}}
# Rules come from the Internet: they get no files and no scripts.
datasets: {{rules: {{allow-write: no, allow-absolute-filenames: no}}}}
security: {{lua: {{allow-rules: no}}}}
detect: {{profile: medium, sgh-mpm-caching: yes, sgh-mpm-caching-path: {d}/cache}}
")
}

fn rotate(dir: &Path) -> std::io::Result<()> {
    let eve = dir.join("eve.json");
    if fs::metadata(&eve).is_ok_and(|m| m.len() > EVE_MAX) {
        fs::rename(&eve, dir.join("eve.old.json"))?;
        ask("reopen-log-files");
    }
    Ok(())
}

/// One question on Suricata's own socket. It answers only once the rules are loaded.
fn ask(command: &str) -> Option<Value> {
    let mut sock = UnixStream::connect(dir().join("command.sock")).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut lines = BufReader::new(sock.try_clone().ok()?).lines();
    let mut say = |v: Value| {
        // In one piece: Suricata takes a newline that comes alone for an empty command and hangs up.
        sock.write_all(format!("{v}\n").as_bytes()).ok()?;
        serde_json::from_str::<Value>(&lines.next()?.ok()?).ok().filter(|r| r["return"] == "OK")
    };
    say(json!({"version": "0.2"}))?;
    say(json!({"command": command})).map(|mut r| r["message"].take())
}

/// Chains for the nftables ruleset.
pub fn chain(cfg: &Config, s: &Settings) -> String {
    let mut out = String::new();
    if !cfg.suricata.on {
        return out;
    }
    // After the filter, so it only sees what the rules let through. With "bypass" the network goes on without Suricata.
    for (hook, sides) in [("input", &["iifname"][..]), ("forward", &["iifname", "oifname"]), ("output", &["oifname"])] {
        out += &format!("  chain suricata_{hook} {{\n    type filter hook {hook} priority filter + 10;\n");
        for side in sides {
            out += &format!("    {side} {{ \"lo\", \"{}\" }} return\n", &*s.mgmt);
        }
        let which: Vec<_> = if cfg.suricata.zones == "all" { vec![String::new()] } else { sides.iter().map(|side| format!("{side} \"{}\" ", &*s.wan)).collect() };
        for m in which {
            out += &format!("    {m}queue flags bypass to {QUEUES}\n");
        }
        out += "  }\n";
    }
    out
}

/// The newest alerts first, as Suricata wrote them (EVE JSON).
pub fn alerts(max: usize) -> Vec<Value> {
    let mut found = vec![];
    for file in ["eve.json", "eve.old.json"] {
        // shortcut: the last 2 MB of each file, about 2000 alerts, more when a page wants to go further back.
        let tail = fs::File::open(dir().join(file)).and_then(|mut f| {
            let from = f.metadata()?.len().saturating_sub(2_000_000);
            f.seek(SeekFrom::Start(from))?;
            let mut text = vec![];
            f.read_to_end(&mut text).map(|_| text)
        }).unwrap_or_default();
        found.extend(tail.rsplit(|b| *b == b'\n').filter_map(|l| serde_json::from_slice::<Value>(l).ok()).filter(|e| e["event_type"] == "alert").take(max - found.len()));
    }
    found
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
    let (phase, error) = { let w = work(); (w.phase, w.error.clone()) };
    let Some(up) = ask("uptime") else { return Stats { phase, error, ..Stats::default() } };
    let (count, rules) = (ask("dump-counters").unwrap_or_default(), ask("ruleset-stats").unwrap_or_default());
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    let status = unit("MainPID").ok().and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok()).unwrap_or_default();
    Stats {
        running: true,
        phase,
        error,
        version: ask("version").and_then(|v| Some(v.as_str()?.split(' ').next()?.to_string())).unwrap_or_default(),
        packets: n(&count["decoder"]["pkts"]),
        drops: n(&count["ips"]["blocked"]) + n(&count["ips"]["rejected"]),
        memory: status.lines().find_map(|l| l.strip_prefix("VmRSS:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok()).unwrap_or(0) * 1024,
        loaded: n(&rules[0]["rules_loaded"]),
        failed: n(&rules[0]["rules_failed"]),
        since: sys::now().saturating_sub(n(&up)),
    }
}
