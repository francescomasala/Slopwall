//! Suricata: looks inside the traffic that the rules already let through. It can only drop, never open.
use crate::{config::{Config, Ids, Net, OnMatch, Settings}, engine::state_dir, rulesets, sys};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, io::{BufRead, BufReader, Read, Seek, SeekFrom, Write}, os::unix::{fs::OpenOptionsExt, net::UnixStream}, path::{Path, PathBuf}, process::Output, sync::{Condvar, Mutex, MutexGuard}, thread, time::Duration};

const UNIT: &str = "slopwall-suricata.service";
/// The unit listens on the same ones: one for each core of the Xeon X3430.
const QUEUES: &str = "40-43";
/// Two files of alerts at most, this one and the one before.
const EVE_MAX: u64 = 20_000_000;

/// A start that failed is tried again by itself after an hour: five tries with all the rules keep a core busy for a long time.
const AGAIN: u64 = 3600;

/// Everything that Suricata only reads.
fn dir() -> PathBuf {
    state_dir().join("suricata")
}

/// The only place where Suricata writes. It reads what strangers send: nothing in here is to be trusted.
fn out() -> PathBuf {
    dir().join("run")
}

/// Loading all the collections takes minutes: a thread does it, and `activate` waits only for the quick part.
struct Work {
    /// The config and its HOME_NET.
    want: Option<(Config, String)>,
    busy: bool,
    phase: Option<&'static str>,
    error: Option<String>,
    /// What went wrong, for which rules and settings, and when.
    failed: Option<(String, u64, String)>,
}
static WORK: Mutex<Work> = Mutex::new(Work { want: None, busy: false, phase: None, error: None, failed: None });
static DONE: Condvar = Condvar::new();

fn work() -> MutexGuard<'static, Work> {
    WORK.lock().unwrap()
}

/// Whether two configs want the same from Suricata.
fn same(a: &Config, b: &Config) -> bool {
    ["suricata", "rulesets", "sigs"].iter().all(|k| a.json[k] == b.json[k])
}

/// Another config came while this one was loading.
fn old_news(cfg: &Config) -> bool {
    work().want.as_ref().is_some_and(|(want, _)| !same(want, cfg))
}

pub fn activate(cfg: &Config, s: &Settings) -> Result<(), String> {
    let home = if cfg.suricata.on { home(cfg, s)? } else { String::new() };
    let mut w = work();
    let new = w.want.as_ref().is_none_or(|(old, _)| !same(old, cfg));
    w.want = Some((cfg.clone(), home));
    if cfg.suricata.on {
        thread::spawn(rotate);
        // The thread may need minutes before it gets there.
        if w.busy { let_go(cfg)? }
    }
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
            if w.want.as_ref().is_some_and(|(want, _)| same(want, &cfg)) {
                (w.busy, w.phase, w.error) = (false, None, done.err());
                DONE.notify_all();
                return;
            }
        });
    }
    let (w, late) = DONE.wait_timeout_while(w, Duration::from_secs(4), |w| w.busy).unwrap();
    if late.timed_out() { Ok(()) } else { w.error.clone().map_or(Ok(()), Err) }
}

/// For a person who wants it started again: whatever it has loaded, and however often it failed.
pub fn forget() {
    work().failed = None;
    let _ = fs::remove_file(dir().join("loaded"));
}

/// What can make Suricata drop (+) and what holds it back (-), one per line.
fn drops(cfg: &Config) -> String {
    let ips = cfg.suricata.mode == Ids::Ips;
    let lists = cfg.rulesets.iter().filter(|r| ips && r.on && r.action == OnMatch::Drop).map(|r| format!("+{}\n", &*r.url));
    let own = cfg.sigs.iter().filter(|_| ips).filter_map(|r| match r.rule.split(' ').next()? {
        "drop" | "reject" if r.on => Some(format!("+{}\n", &*r.rule)),
        // One with a number of its own warns next to the others. With the number of a downloaded rule it takes its place.
        "alert" if r.on && rulesets::sid(&r.rule).is_some_and(|n| (4_030_100..4_040_000).contains(&n)) => None,
        _ => Some(format!("-{}\n", &*r.rule)),
    });
    lists.chain(own).collect()
}

/// Whether what runs could drop something that the new config lets pass. Both as `drops` writes them.
fn gentler(old: &str, new: &str) -> bool {
    let has = |text: &str, line: &str| text.lines().any(|l| l == line);
    old.lines().any(|l| l.starts_with('+')) && (old.lines().any(|l| l.starts_with('+') && !has(new, l)) || new.lines().any(|l| l.starts_with('-') && !has(old, l)))
}

/// Loading rules takes minutes. Until then what runs must not go on dropping what `cfg` lets pass, above all after a rollback: better nobody looks.
fn let_go(cfg: &Config) -> Result<(), String> {
    let marker = dir().join("drops");
    if gentler(&fs::read_to_string(&marker).unwrap_or_default(), &drops(cfg)) {
        sys::run(&["systemctl", "stop", "--no-block", UNIT])?;
        let _ = (fs::remove_file(dir().join("loaded")), fs::remove_file(marker));
    }
    Ok(())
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
        fs::create_dir_all(out()).map_err(io)?;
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
    // The key of the rules stands for the rules: 100 MB are a lot to read every 15 seconds.
    let rules = fs::read(dir.join("compiled")).map_err(io)?;
    // What the running one was started with, and what it was told to load since. HOME_NET counts as rules: a reload reads it again.
    let fixed = hash(&[render(&dir, "").as_bytes()]);
    let want = format!("{fixed} {}", hash(&[yaml.as_bytes(), &rules]));
    let before = fs::read_to_string(dir.join("loaded")).unwrap_or_default();
    let failed = work().failed.clone().filter(|f| f.0 == want);
    // After a crash systemd starts it again by itself.
    let runs = ["active", "activating"].contains(&now.as_str());
    if let Some((_, _, why)) = failed.filter(|f| runs && before == want || sys::now() < f.1 + AGAIN) {
        return Err(why);
    }
    if runs && before == want {
        return Ok(());
    }
    let done = start(cfg, &yaml, now == "active" && before.starts_with(&fixed), now == "active", &want);
    if let Err(why) = &done {
        work().failed = Some((want, sys::now(), why.clone()));
    }
    done
}

/// Checks the rules and has them loaded: by the one that runs if it can `reload`, or by a new one.
fn start(cfg: &Config, yaml: &str, reload: bool, active: bool, want: &str) -> Result<(), String> {
    let (dir, io) = (dir(), |e: std::io::Error| format!("{}: {e}", dir().display()));
    phase("controlla le regole");
    sys::save(&dir.join("suricata.yaml"), yaml.as_bytes()).map_err(io)?;
    // The personal ones first and alone: quick, and one mistake there is for the person who wrote it.
    let mut wrong = None;
    let own: String = cfg.sigs.iter().filter(|r| r.on).map(|r| format!("{}\n", r.rule)).collect();
    if !own.is_empty() {
        fs::write(dir.join("personal.rules"), own).map_err(io)?;
        if let Err(e) = test("personal.rules", true) {
            let e = format!("Regole personali: {e}");
            if active {
                return Err(e);
            }
            // After an upgrade or a reboot one bad rule must not keep all the others out: `compile` leaves it out.
            wrong = Some(e);
        }
    }
    let_go(cfg)?;
    test("slopwall.rules", false)?;
    let reload = {
        // From here on what `cfg` drops may be dropped: `let_go` has to know. The lock keeps it from looking in between.
        let w = work();
        if w.want.as_ref().is_some_and(|(want, _)| !same(want, cfg)) {
            return Ok(());
        }
        fs::write(dir.join("drops"), drops(cfg)).map_err(io)?;
        // Gone if `let_go` stopped it.
        fs::remove_file(dir.join("loaded")).is_ok() && reload
    };
    let last = ask("ruleset-reload-time").filter(|_| reload);
    if last.is_some() && ask("ruleset-reload-nonblocking").is_some() {
        phase("ricarica le regole");
    } else {
        phase("si sta avviando");
        let _ = fs::remove_file(out().join("command.sock"));
        // After five crashes systemd refuses to start it for ten minutes, also when a person asks. This one fails when there is nothing to reset.
        let _ = sys::run(&["systemctl", "reset-failed", UNIT]);
        sys::run(&["systemctl", "restart", "--no-block", UNIT])?;
    }
    // Half an hour, for all the rules on an old CPU. The socket is there once they are loaded, and the time of the last reload changes when it is over.
    let mut dead = 0;
    for n in 1..7200 {
        thread::sleep(Duration::from_millis(250));
        if old_news(cfg) {
            return Ok(());
        }
        if ask("ruleset-reload-time").is_some_and(|t| last.as_ref() != Some(&t)) {
            sys::save(&dir.join("loaded"), want.as_bytes()).map_err(io)?;
            return wrong.map_or(Ok(()), Err);
        }
        if n % 8 == 0 {
            // Between the end of the old one and the start of the new one it is inactive too.
            dead = if ["inactive", "failed"].contains(&unit("ActiveState")?.as_str()) { dead + 1 } else { 0 };
            if dead == 2 {
                break;
            }
        }
    }
    Err("non parte: il motivo è in Sistema: File di log: Generale. Il traffico passa senza essere guardato".into())
}

fn hash(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn program() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).find_map(|d| d.join("suricata").canonicalize().ok()))
}

/// Suricata reads a rules file of its folder, without touching the one that runs, and says which rules it does not take.
/// They come from the web and we are root: under systemd it runs like the real one, as nobody and without most of the machine.
pub fn trial(rules: &str, strict: bool) -> Result<Output, String> {
    let (root, dir, program) = (state_dir().display().to_string(), dir(), program().ok_or(format!("{} suricata", sys::MISSING))?);
    let [yaml, rules, program] = [dir.join("suricata.yaml"), dir.join(rules), program].map(|p| p.display().to_string());
    let (hidden, seen) = (format!("TemporaryFileSystem=/run:ro {root}:ro"), format!("BindReadOnlyPaths={}", dir.display()));
    let mut cmd = vec!["nice", "-n", "19"];
    if Path::new("/run/systemd/system").exists() {
        cmd = vec!["systemd-run", "--quiet", "--wait", "--pipe", "--collect"];
        for p in ["DynamicUser=yes", "Group=wheel", &hidden, &seen, "CapabilityBoundingSet=", "PrivateNetwork=yes", "MemoryMax=75%", "MemorySwapMax=0", "OOMScoreAdjust=1000", "Nice=19", "RuntimeMaxSec=900"] {
            cmd.extend(["-p", p]);
        }
    }
    // The settings only make the check itself quicker: 8 seconds instead of 32 for 53.000 rules, and less memory.
    cmd.extend([&*program, "-T", "-c", &yaml, "-S", &rules, "-l", "/tmp", "--set", "detect.profile=low", "--set", "detect.sgh-mpm-context=single", "--set", "mpm-algo=ac-ks"]);
    if !strict {
        cmd.extend(["--set", "engine.init-failure-fatal=no"]);
    }
    sys::output(&cmd, "", Duration::from_secs(930))
}

/// `strict`: every rule has to be good. Of 50000 downloaded ones some always want what this version does not have: those are skipped and counted.
fn test(rules: &str, strict: bool) -> Result<(), String> {
    let out = trial(rules, strict)?;
    if out.status.success() {
        return Ok(());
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
    let near = program().and_then(|p| Some(p.parent()?.parent()?.join("etc/suricata"))).into_iter().chain([PathBuf::from("/etc/suricata")]).find(|d| d.join("classification.config").exists());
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
default-log-dir: {d}/run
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
unix-command: {{enabled: yes, filename: {d}/run/command.sock}}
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
detect: {{profile: medium, sgh-mpm-caching: yes, sgh-mpm-caching-path: {d}/run/cache}}
")
}

/// Every 15 seconds, also while rules are loading.
fn rotate() {
    static ONE: Mutex<()> = Mutex::new(());
    let Ok(_one) = ONE.try_lock() else { return };
    let (eve, old) = (out().join("eve.json"), out().join("eve.old.json"));
    if fs::symlink_metadata(&eve).is_ok_and(|m| m.len() > EVE_MAX) {
        let _ = fs::rename(&eve, &old);
    }
    // Until somebody tells it, Suricata goes on writing to the file that it has open.
    if !eve.exists() && old.exists() {
        ask("reopen-log-files");
    }
}

/// One question on Suricata's own socket. It answers only once the rules are loaded.
fn ask(command: &str) -> Option<Value> {
    let mut sock = UnixStream::connect(out().join("command.sock")).ok()?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    sock.set_write_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut lines = BufReader::new(sock.try_clone().ok()?.take(10_000_000)).lines();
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
        // Not through a link, and without waiting for what is no file.
        let tail = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(out().join(file)).and_then(|mut f| {
            let from = f.metadata()?.len().saturating_sub(2_000_000);
            f.seek(SeekFrom::Start(from))?;
            let mut text = vec![];
            f.take(2_000_000).read_to_end(&mut text).map(|_| text)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_no_longer_drops_is_let_go() {
        let cfg = |mode: &str, list: &str, sigs: Value| drops(&Config::new(&json!({"suricata": {"on": true, "mode": mode}, "rulesets": [{"url": "https://a.example/a.rules", "action": list}], "sigs": sigs})).unwrap());
        let sig = |on: bool, action: &str, n: u32| json!({"on": on, "rule": format!("{action} tcp any any -> any any (msg:\"x\"; sid:{n}; rev:1;)")});
        let (ids, ips) = (cfg("ids", "drop", json!([])), cfg("ips", "drop", json!([])));
        // Stricter, or only one more warning: what runs may stay until the new rules are in.
        for new in [&ips, &cfg("ips", "drop", json!([sig(true, "drop", 4030100)])), &cfg("ips", "drop", json!([sig(true, "alert", 4030100)]))] {
            assert!(!gentler(&ids, new) && !gentler(&ips, new), "{new}");
        }
        for new in [&ids, &cfg("ips", "alert", json!([])), &cfg("ips", "drop", json!([sig(false, "alert", 2000001)])), &cfg("ips", "drop", json!([sig(true, "pass", 4030100)])), &cfg("ips", "drop", json!([sig(true, "alert", 2000001)]))] {
            assert!(gentler(&ips, new), "{new}");
        }
    }
}
