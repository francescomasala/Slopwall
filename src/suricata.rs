//! Suricata: looks inside the traffic that the rules already let through. All we ask of it is to drop, never to open.
//! The queue needs CAP_NET_ADMIN, and whoever took over the process could change the firewall with it and read the keys of WireGuard: see `Engine::tend`.
use crate::{audit, config::{Config, Ids, Net, Net6, OnMatch, Settings}, engine::state_dir, health, nft, rulesets, sys};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, io::{BufRead, BufReader, Read, Seek, SeekFrom, Write}, os::{fd::FromRawFd, unix::{ffi::OsStrExt, net::UnixStream}}, path::{Path, PathBuf}, process::Output, sync::{Condvar, Mutex, MutexGuard, atomic::{AtomicU64, Ordering}}, thread, time::{Duration, Instant}};

const UNIT: &str = "slopwall-suricata.service";
/// The unit listens on the same ones: one for each core of the Xeon X3430.
const QUEUES: &str = "40-43";
/// Two files of alerts at most, this one and the one before.
const EVE_MAX: u64 = 20_000_000;

/// A start that failed is tried again by itself after an hour: five tries with all the rules keep a core busy for a long time.
const AGAIN: u64 = 3600;
/// Seconds that all the rules may need on an old CPU, and then some.
const PATIENCE: u32 = 1800;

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
        thread::spawn(|| { rotate(); unstick() });
    }
    // The thread may need minutes before it gets there.
    if w.busy && !cfg.suricata.on {
        sys::run(&["systemctl", "stop", "--no-block", UNIT])?;
    } else if w.busy {
        let_go(cfg)?;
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

/// Whether rules are on their way in. With all the collections that takes longer than a trial.
pub fn loading() -> bool {
    work().busy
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
/// True if it was stopped.
fn let_go(cfg: &Config) -> Result<bool, String> {
    let marker = dir().join("drops");
    let stop = gentler(&fs::read_to_string(&marker).unwrap_or_default(), &drops(cfg));
    if stop {
        sys::run(&["systemctl", "stop", "--no-block", UNIT])?;
        let _ = (fs::remove_file(dir().join("loaded")), fs::remove_file(marker));
    }
    Ok(stop)
}

fn phase(now: &'static str) {
    work().phase = Some(now);
}

fn unit(property: &str) -> Result<String, String> {
    sys::run(&["systemctl", "show", "-P", property, UNIT]).map(|s| s.trim().to_string())
}

fn bring_up(cfg: &Config, home: &str) -> Result<(), String> {
    let (dir, io) = (dir(), |e: std::io::Error| format!("{}: {e}", dir().display()));
    let now = match unit("ActiveState") {
        Ok(now) => now,
        // No systemd at all: a container, where there is no unit to start either.
        Err(_) if !Path::new("/run/systemd/system").exists() => return if cfg.suricata.on { rulesets::compile(cfg).map(drop) } else { Ok(()) },
        Err(e) => return Err(e),
    };
    if !cfg.suricata.on {
        return if ["inactive", "failed"].contains(&now.as_str()) { Ok(()) } else { sys::run(&["systemctl", "stop", UNIT]).map(drop) };
    }
    // Made here, so that the group may write in it: at boot systemd gives everything in the state folder to root, and one that Suricata made would be closed to it.
    fs::create_dir_all(out().join("cache")).map_err(io)?;
    let yaml = render(home, cfg.suricata.mode);
    // What the running one was started with, and what it was told to load since. HOME_NET counts as rules: a reload reads it again.
    let want = format!("{} {}", hash(&render("", cfg.suricata.mode)), hash(&(yaml.clone() + &rulesets::key(cfg))));
    // In the second line what was wrong with it, if anything.
    let loaded = fs::read_to_string(dir.join("loaded")).unwrap_or_default();
    let (before, wrong) = loaded.split_once('\n').unwrap_or((&loaded, ""));
    // After a crash systemd starts it again by itself.
    if ["active", "activating"].contains(&now.as_str()) && before == want {
        return if wrong.is_empty() { Ok(()) } else { Err(wrong.into()) };
    }
    if let Some((_, _, why)) = work().failed.clone().filter(|f| f.0 == want && sys::now() < f.1 + AGAIN) {
        return Err(why);
    }
    let done = start(cfg, &yaml, &want, now == "active", before.split(' ').next().unwrap_or_default());
    if let Err(why) = &done {
        work().failed = Some((want, sys::now(), why.clone()));
    }
    done.and_then(|wrong| wrong.map_or(Ok(()), Err))
}

/// Has the rules loaded: by the one that runs, if it was started `with` the same settings, or by a new one. Says what is wrong with them, if anything.
fn start(cfg: &Config, yaml: &str, want: &str, active: bool, with: &str) -> Result<Option<String>, String> {
    let (dir, io) = (dir(), |e: std::io::Error| format!("{}: {e}", dir().display()));
    program().ok_or(format!("{} suricata", sys::MISSING))?;
    phase("prepara le regole");
    if !let_go(cfg)? {
        // From here on the files are not those of the one that runs, also if we die in between.
        sys::save(&dir.join("loaded"), with.as_bytes()).map_err(io)?;
    }
    sys::save(&dir.join("suricata.yaml"), yaml.as_bytes()).map_err(io)?;
    fs::write(dir.join("threshold.config"), "").map_err(io)?; // without it Suricata logs an error at every start
    // Good when it was applied, but Suricata may be another one now. The others go in all the same, and every page says it.
    let wrong = personal(cfg, "personal.rules").err();
    rulesets::compile(cfg)?;
    let (settings, mark) = (want.split(' ').next().unwrap_or_default(), dir.join("loaded"));
    let reload = {
        // From here on what `cfg` drops may be dropped: `let_go` has to know. The lock keeps it from looking in between.
        let w = work();
        if w.want.as_ref().is_some_and(|(want, _)| !same(want, cfg)) {
            return Ok(None);
        }
        fs::write(dir.join("drops"), drops(cfg)).map_err(io)?;
        // The mark is gone if `let_go` stopped it.
        // A reload holds the old rules and the new ones. Where both do not fit it starts anew, before the kernel stops it halfway.
        let fits = health::memory(&health::read("/proc/meminfo")).is_none_or(|(_, whole)| memory() as f64 * 1.8 < whole * 0.75);
        active && fits && fs::read_to_string(&mark).is_ok_and(|m| m == settings)
    };
    // The time of the last reload changes when the next one is over.
    let mut last = None;
    for _ in 0..PATIENCE {
        if !reload || last.is_some() || ask("uptime").is_none() || old_news(cfg) {
            break;
        }
        phase("ricarica le regole");
        last = ask("ruleset-reload-time");
        // It refuses while another reload is running.
        if ask("ruleset-reload-nonblocking").is_none() {
            last = None;
            thread::sleep(Duration::from_secs(1));
        }
    }
    if last.is_none() && !old_news(cfg) {
        phase("si sta avviando");
        let _ = (fs::remove_file(&mark), fs::remove_file(out().join("command.sock")));
        // After five crashes systemd refuses to start it for ten minutes, also when a person asks. This one fails when there is nothing to reset.
        let _ = sys::run(&["systemctl", "reset-failed", UNIT]);
        sys::run(&["systemctl", "restart", "--no-block", UNIT])?;
    }
    let mut dead = 0;
    for n in 1..PATIENCE * 4 {
        thread::sleep(Duration::from_millis(250));
        if old_news(cfg) {
            return Ok(None);
        }
        // The socket is there once the rules are loaded.
        if ask("ruleset-reload-time").is_some_and(|t| last.as_ref() != Some(&t)) {
            sys::save(&mark, format!("{want}\n{}", wrong.clone().unwrap_or_default()).as_bytes()).map_err(io)?;
            return Ok(wrong);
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

/// Before an apply changes anything: whether Suricata is there, and whether it takes the personal rules, also while it is off:
/// many write them first and switch it on later. Those that run already are not tried again.
pub fn consider(cfg: &Config, running: &Config) -> Result<(), String> {
    let same = cfg.json["sigs"] == running.json["sigs"];
    if program().is_none() && cfg.suricata.on && !(same && running.suricata.on) {
        return Err(format!("Suricata: {} suricata", sys::MISSING));
    }
    if program().is_none() || same && (running.suricata.on || !cfg.suricata.on) {
        return Ok(());
    }
    personal(cfg, "draft.rules").map_err(|e| format!("Suricata: {e}"))
}

fn hash(text: &str) -> String {
    Sha256::digest(text).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn program() -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|p| std::env::split_paths(&p).find_map(|d| d.join("suricata").canonicalize().ok()))
}

/// Suricata reads a rules file of its folder, without touching the one that runs, and says which rules it does not take. `strict`: one of them is enough to fail.
/// They come from the web and we are root: under systemd it runs like the real one, as nobody and without most of the machine.
fn trial(rules: &str, strict: bool, patience: u64) -> Result<Output, String> {
    let (root, dir, program) = (state_dir().display().to_string(), dir(), program().ok_or(format!("{} suricata", sys::MISSING))?);
    let yaml = dir.join("trial.yaml");
    let text = render(ANYWHERE, Ids::Ids);
    if fs::read_to_string(&yaml).unwrap_or_default() != text {
        fs::create_dir_all(&dir).and_then(|()| sys::save(&yaml, text.as_bytes())).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let [yaml, rules, program] = [yaml, dir.join(rules), program].map(|p| p.display().to_string());
    let nix = if Path::new("/nix/var").exists() { "/nix/var:ro" } else { "" };
    let (hidden, seen, end) = (format!("TemporaryFileSystem=/run:ro /var/log:ro {root}:ro {nix}"), format!("BindReadOnlyPaths={}", dir.display()), format!("RuntimeMaxSec={patience}"));
    let mut cmd = vec!["nice", "-n", "19"];
    if Path::new("/run/systemd/system").exists() {
        cmd = vec!["systemd-run", "--quiet", "--wait", "--pipe", "--collect"];
        for p in ["DynamicUser=yes", "Group=wheel", &hidden, &seen, "CapabilityBoundingSet=", "PrivateNetwork=yes", "MemoryMax=2G", "MemorySwapMax=0", "OOMScoreAdjust=1000", "Nice=19", &end] {
            cmd.extend(["-p", p]);
        }
    }
    // The last settings only make it quicker, and with few rules smaller too.
    cmd.extend([&*program, "-T", "-c", &yaml, "-S", &rules, "-l", "/tmp", "--set", "detect.profile=low", "--set", "detect.sgh-mpm-context=single", "--set", "mpm-algo=ac-ks"]);
    if !strict {
        cmd.extend(["--set", "engine.init-failure-fatal=no"]);
    }
    sys::output(&cmd, "", Duration::from_secs(patience + 5))
}

/// The first thing that Suricata did not like.
fn complaint(out: &Output) -> String {
    let said = String::from_utf8_lossy(&[&out.stdout[..], &out.stderr].concat()).into_owned();
    let why = said.lines().find_map(|l| l.split_once("Error: ").or(l.split_once("E: "))).map_or("si è fermata senza dire perché, forse non c'era abbastanza memoria", |l| l.1);
    why.trim_end_matches('.').chars().take(300).collect()
}

/// Which lines of a rules file, counted from 0, it did not take. `text` is what is in the file.
fn bad_lines(out: &Output, text: &str) -> Vec<usize> {
    let (said, lines) = (String::from_utf8_lossy(&[&out.stdout[..], &out.stderr].concat()).into_owned(), text.lines().collect::<Vec<_>>());
    said.lines().filter_map(|l| {
        let rest = l.split_once("error parsing signature \"")?.1;
        // Version 7 cuts long messages, and a rule may say "at line 1" itself: only its own text counts.
        let n = rest.rsplit_once(" at line ").and_then(|r| r.1.parse::<usize>().ok()?.checked_sub(1)).filter(|n| lines.get(*n).is_some_and(|l| rest.starts_with(l)));
        n.or_else(|| lines.iter().position(|l| l.starts_with(rest)))
    }).collect()
}

/// The rules of a file that Suricata does not take, counted from 0.
pub fn refused(file: &str, text: &str) -> Result<Vec<usize>, String> {
    let out = trial(file, false, 600)?;
    if out.status.success() { Ok(bad_lines(&out, text)) } else { Err(complaint(&out)) }
}

/// The personal rules alone, each of them has to be good. An apply and the thread that loads may ask at the same time: each has a `file` of its own.
fn personal(cfg: &Config, file: &str) -> Result<(), String> {
    let row = |n: usize| format!("Regole personali, riga {} «{}»", n + 1, cfg.json["sigs"][n]["name"].as_str().unwrap_or_default());
    let (mut text, mut rows, mut sids) = (String::new(), vec![], HashMap::new());
    for (n, r) in cfg.sigs.iter().enumerate().filter(|(_, r)| r.on) {
        text += &(rulesets::personal(&r.rule).map_err(|why| format!("{}: {why}", row(n)))? + "\n");
        rows.push(n);
        if let Some(first) = sids.insert(rulesets::sid(&r.rule), n) {
            return Err(format!("{}: il suo sid c'è già nella riga {}", row(n), first + 1));
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(dir()).and_then(|()| fs::write(dir().join(file), &text)).map_err(|e| format!("{}: {e}", dir().display()))?;
    let out = trial(file, true, 30)?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!("{}: {}", bad_lines(&out, &text).first().map_or("Regole personali".into(), |n| row(rows[*n])), complaint(&out)))
}

const ANYWHERE: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16";

/// The networks to protect: what the inside interfaces really have, and the addresses on the WANs.
fn home(cfg: &Config, s: &Settings) -> Result<String, String> {
    let (wans, inside): (_, Vec<_>) = (cfg.wans(s), cfg.inside(s).into_iter().map(|i| i.1).collect());
    let mut nets = vec![];
    // Only the addresses that the Internet can see: the others are the same on every interface.
    let six = if cfg.ipv6.on { sys::json(&["ip", "-j", "-6", "addr", "show", "scope", "global"])? } else { Value::Null };
    for i in six.as_array().into_iter().flatten().filter(|i| wans.iter().chain(&inside).any(|d| i["ifname"] == **d)) {
        nets.extend(i["addr_info"].as_array().into_iter().flatten().filter_map(|a| {
            let ip = a["local"].as_str()?;
            let net = format!("{ip}/{}", a["prefixlen"]).parse::<Net6>().ok().filter(|_| inside.iter().any(|d| i["ifname"] == **d));
            Some(net.map_or(format!("{ip}/128"), |n| n.to_string()))
        }));
    }
    for i in sys::json(&["ip", "-j", "-4", "addr"])?.as_array().into_iter().flatten() {
        let name = i["ifname"].as_str().unwrap_or_default();
        let wan = wans.iter().any(|w| w == name);
        if !wan && !inside.iter().any(|d| d == name) {
            continue;
        }
        nets.extend(i["addr_info"].as_array().into_iter().flatten().filter_map(|a| format!("{}/{}", a["local"].as_str()?, if wan { 32 } else { a["prefixlen"].as_u64()? }).parse::<Net>().ok()).map(|n| n.to_string()));
    }
    nets.sort();
    nets.dedup();
    Ok(if nets.is_empty() { ANYWHERE.into() } else { nets.join(",") })
}

/// For Suricata 7 and 8. The limits leave room on a machine with 8 GB.
fn render(home: &str, mode: Ids) -> String {
    let (dir, inline) = (dir(), if mode == Ids::Ips { "yes" } else { "no" });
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
# A collection must not fill the places for the alerts of a packet and push out those of the others.
packet-alert-max: 255
# Only a rule may drop: connections older than Suricata and full memory go on.
exception-policy: ignore
stream:
  memcap: 128mb
  drop-invalid: no
  # On a queue it is on by itself, and puts back what a sender changes when it repeats something. In IDS mode nothing may be changed.
  inline: {inline}
  # Connections older than Suricata are looked at too.
  midstream: yes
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
    let full = health::disk().is_some_and(|(used, whole)| whole - used < health::ROOM);
    let size = fs::symlink_metadata(&eve).map_or(0, |m| m.len());
    if size > if full { EVE_MAX / 10 } else { EVE_MAX } {
        let _ = fs::rename(&eve, &old);
    }
    // Until somebody tells it, Suricata goes on writing to the file that it has open.
    if !eve.exists() && old.exists() {
        ask("reopen-log-files");
    }
    if full {
        let _ = fs::remove_file(&old);
    }
}

/// When a queue was last seen full: what comes then passes without being looked at.
static BEHIND: AtomicU64 = AtomicU64::new(0);

/// Seconds since Suricata could not keep up, if that happened.
pub fn behind() -> Option<u64> {
    Some(BEHIND.load(Ordering::Relaxed)).filter(|t| *t > 0).map(|t| sys::now().saturating_sub(t))
}

/// Packets wait for Suricata, so one that hangs would stop the network. If some wait and none got through in 10 seconds, it has to go:
/// systemd starts another one, and without any the packets pass.
fn unstick() {
    static LAST: Mutex<(Option<Instant>, Vec<(u64, u64)>)> = Mutex::new((None, vec![]));
    let mut last = LAST.lock().unwrap();
    if last.0.is_some_and(|t| t.elapsed() < Duration::from_secs(10)) {
        return;
    }
    // Number of the queue, who reads it, packets that wait, ..., number of the last packet.
    let text = fs::read_to_string("/proc/net/netfilter/nfnetlink_queue").unwrap_or_default();
    let now: Vec<_> = text.lines().filter_map(|l| {
        let f: Vec<u64> = l.split_whitespace().filter_map(|n| n.parse().ok()).collect();
        if f.len() >= 8 && f[2] >= 4000 {
            BEHIND.store(sys::now(), Ordering::Relaxed);
        }
        (f.len() >= 8 && (40..=43).contains(&f[0]) && f[2] > 0).then(|| (f[0], f[7] - f[2].min(f[7])))
    }).collect();
    if now.iter().any(|q| last.1.contains(q)) {
        let _ = sys::run(&["systemctl", "kill", "--signal=KILL", UNIT]);
        audit::log("sistema", "Suricata era bloccata e teneva fermo il traffico: fermata, riparte da sola");
    }
    *last = (Some(Instant::now()), now);
}

/// Like UnixStream::connect, which would wait for ever for a Suricata that hangs.
fn dial(path: &Path) -> Option<UnixStream> {
    let path = path.as_os_str().as_bytes();
    // SAFETY: a zeroed sockaddr_un is valid, the path fits with a zero behind it, and from the start only `sock` owns the descriptor.
    let sock = unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0);
        let sock = (fd >= 0).then(|| UnixStream::from_raw_fd(fd))?;
        let mut to: libc::sockaddr_un = std::mem::zeroed();
        to.sun_family = libc::AF_UNIX as _;
        if path.len() >= to.sun_path.len() {
            return None;
        }
        to.sun_path.iter_mut().zip(path).for_each(|(a, b)| *a = *b as _);
        (libc::connect(fd, (&raw const to).cast(), size_of::<libc::sockaddr_un>() as _) == 0).then_some(sock)?
    };
    sock.set_nonblocking(false).ok()?;
    Some(sock)
}

/// One question on Suricata's own socket. It answers only once the rules are loaded.
fn ask(command: &str) -> Option<Value> {
    let mut sock = dial(&out().join("command.sock"))?;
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
        let which: Vec<_> = if cfg.suricata.zones == "all" { vec![String::new()] } else { sides.iter().map(|side| format!("{side} {} ", nft::names(&cfg.wans(s)))).collect() };
        for m in which {
            out += &format!("    {m}queue flags bypass to {QUEUES}\n");
        }
        // The firewall asks the Internet in its own name, and not at all for what it knows already: only here one sees which device wants to know.
        if cfg.suricata.zones != "all" && hook != "forward" {
            out += &format!("    meta l4proto {{ tcp, udp }} th {} 53 queue flags bypass to {QUEUES}\n", if hook == "input" { "dport" } else { "sport" });
        }
        out += "  }\n";
    }
    out
}

/// Whether it looks at the traffic now.
pub fn awake() -> bool {
    ask("uptime").is_some()
}

/// The newest alerts first, as Suricata wrote them (EVE JSON), without a gap.
pub fn alerts(max: usize) -> Vec<Value> {
    let mut found = vec![];
    for file in ["eve.json", "eve.old.json"] {
        // shortcut: the last 2 MB of each file, about 2000 alerts, more when a page wants to go further back.
        let (tail, whole) = sys::peek(&out().join(file)).and_then(|mut f| {
            let from = f.metadata()?.len().saturating_sub(2_000_000);
            f.seek(SeekFrom::Start(from))?;
            let mut text = vec![];
            f.take(2_000_000).read_to_end(&mut text).map(|_| (text, from == 0))
        }).unwrap_or((vec![], true));
        found.extend(tail.rsplit(|b| *b == b'\n').filter_map(|l| serde_json::from_slice::<Value>(l).ok()).filter(|e| e["event_type"] == "alert").take(max - found.len()));
        // What comes before is not in the other file.
        if !whole { break }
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

/// Bytes of RAM that it has now.
fn memory() -> u64 {
    let status = unit("MainPID").ok().and_then(|pid| fs::read_to_string(format!("/proc/{pid}/status")).ok()).unwrap_or_default();
    status.lines().find_map(|l| l.strip_prefix("VmRSS:")?.trim().strip_suffix(" kB")?.parse::<u64>().ok()).unwrap_or(0) * 1024
}

pub fn stats() -> Stats {
    let (phase, error) = { let w = work(); (w.phase, w.error.clone()) };
    let Some(up) = ask("uptime") else { return Stats { phase, error, ..Stats::default() } };
    let (count, rules) = (ask("dump-counters").unwrap_or_default(), ask("ruleset-stats").unwrap_or_default());
    let n = |v: &Value| v.as_u64().unwrap_or(0);
    Stats {
        running: true,
        phase,
        error,
        version: ask("version").and_then(|v| Some(v.as_str()?.split(' ').next()?.to_string())).unwrap_or_default(),
        packets: n(&count["decoder"]["pkts"]),
        drops: n(&count["ips"]["blocked"]) + n(&count["ips"]["rejected"]),
        memory: memory(),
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
