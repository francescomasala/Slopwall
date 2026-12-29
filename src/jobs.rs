//! Work that runs by itself: downloading lists, uploading the encrypted copy, and the rows of "Pianificazioni".
use crate::{audit, config::{AliasKind, Config, Kind, section}, engine::{Engine, state_dir}, lists, offsite, rulesets, sys};
use serde_json::{Value, json};
use std::{fs, path::PathBuf, sync::{Arc, Mutex, mpsc::{Receiver, channel}}, thread};

const SCHEDULER: &str = "pianificazione";
pub const OFFSITE: &str = "offsite";

/// Held while something runs: never two at a time.
static WORK: Mutex<()> = Mutex::new(());

pub fn busy() -> bool {
    WORK.try_lock().is_err()
}

/// Called every 15 seconds.
pub fn tick(e: &Arc<Engine>) {
    let v = e.view();
    // Only confirmed rows: a reboot during a trial would end it.
    let rows = due_rows(&v.active);
    let copy = offsite::due(&v.active);
    if rows.is_empty() && !copy && !wanted(&v.running).iter().any(due) && !rulesets::due(&v.running) {
        return;
    }
    let e = e.clone();
    thread::spawn(move || {
        for (what, time) in rows {
            job(&e, SCHEDULER, &what, time);
        }
        if copy && !busy() {
            job(&e, SCHEDULER, OFFSITE, sys::now());
        }
        // Not lock(): during a slow download every tick would leave a thread waiting here.
        if let Ok(_one) = WORK.try_lock() && let Err(why) = update(&e, false) {
            eprintln!("lists: {why}");
        }
    });
}

/// Rows whose minute came since the last call, and that minute.
fn due_rows(cfg: &Config) -> Vec<(String, u64)> {
    static LAST: Mutex<u64> = Mutex::new(0);
    let (mut last, now) = (LAST.lock().unwrap(), sys::now() / 60);
    // A tick may come a little late. A longer gap means that we just started or that the clock was set: those minutes are gone.
    let from = if (1..=5).contains(&now.wrapping_sub(*last)) || now == *last { *last + 1 } else { now };
    *last = now;
    (from..=now).flat_map(|m| {
        let (day, minute) = sys::weekday_minute(m * 60);
        let day = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"][day];
        cfg.cron.iter().filter(move |c| c.on && c.at == minute && c.days.split(',').any(|d| d == day)).map(move |c| (c.what.clone(), m * 60))
    }).collect()
}

/// Runs a job on its own thread. The receiver ends when the job does.
pub fn start(e: &Arc<Engine>, who: &str, what: &'static str) -> Receiver<()> {
    let ((over, wait), e, who) = (channel(), e.clone(), who.to_string());
    thread::spawn(move || {
        job(&e, &who, what, sys::now());
        drop(over);
    });
    wait
}

fn job(e: &Engine, who: &str, what: &str, time: u64) {
    let _one = WORK.lock().unwrap();
    let mut runs = runs();
    // Two rows for the same thing, or this program started again within the same minute.
    if who == SCHEDULER && runs.iter().any(|r| r["what"] == what && r["time"] == time) {
        return;
    }
    // Two rounds may both have seen that it was time.
    if who == SCHEDULER && what == OFFSITE && !offsite::due(&e.view().active) {
        return;
    }
    runs.insert(0, json!({"time": time, "what": what, "who": who}));
    runs.truncate(50);
    let save = |runs: &[Value]| sys::save(&file(), json!(runs).to_string().as_bytes()).map_err(|e| format!("{}: {e}", file().display()));
    audit::log(who, &format!("Avvia: {}", label(what)));
    // Written down first: a reboot nobody remembers would start again right after the reboot.
    let done = save(&runs).and_then(|()| match what {
        "lists" => update(e, true),
        // Only what somebody confirmed: during a trial that is still the old one.
        OFFSITE => offsite::run(&e.view().active),
        "dns" => sys::run(&["systemctl", "restart", "slopwall-dns.service"]).map(|_| "Riavviati".into()),
        _ => sys::run(&["systemctl", "reboot"]).map(|_| "Riavvio in corso".into()),
    });
    runs[0]["ok"] = json!(done.is_ok());
    let result = done.unwrap_or_else(|e| e);
    audit::log(who, &format!("{}: {result}", label(what)));
    runs[0]["result"] = json!(result);
    if let Err(e) = save(&runs) {
        eprintln!("jobs: {e}");
    }
}

fn file() -> PathBuf {
    state_dir().join("jobs.json")
}

/// The last ones first: time, what, who, ok, result.
pub fn runs() -> Vec<Value> {
    fs::read(file()).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
}

pub fn label(what: &str) -> &'static str {
    if what == OFFSITE { return "Copia esterna cifrata" }
    let Some(Kind::Pick(of)) = section("cron").fields.iter().find(|f| f.key == "what").map(|f| &f.kind) else { return "" };
    of.iter().find(|c| c.0 == what).map_or("", |c| c.1)
}

/// Every list a config uses: address, hours between downloads, whether it holds domains.
fn wanted(cfg: &Config) -> Vec<(String, u64, bool)> {
    let mut all: Vec<_> = cfg.aliases.iter().filter(|a| a.kind == AliasKind::Url).flat_map(|a| a.content.lines().map(|url| (url.to_string(), a.hours.into(), false)))
        .chain(cfg.blocklists.iter().filter(|b| b.on).map(|b| (b.url.to_string(), 24, true))).collect();
    all.sort();
    all.dedup_by(|a, b| a.0 == b.0);
    all
}

fn due((url, hours, _): &(String, u64, bool)) -> bool {
    lists::stale(&lists::info(url), *hours)
}

/// Downloads the lists that are due, or all of them, and hands what changed to the kernel and to dnsmasq.
fn update(e: &Engine, all: bool) -> Result<String, String> {
    let (mut good, mut changed, mut failed) = (0, [false; 2], vec![]);
    for l in wanted(&e.view().running).iter().filter(|l| all || due(l)) {
        match lists::fetch(&l.0, l.2) {
            Ok(new) => {
                good += 1;
                changed[l.2 as usize] |= new;
                if new { audit::log("sistema", &format!("Lista {}: scaricata una versione nuova, voci {}", l.0, lists::info(&l.0).count)) }
            }
            Err(why) => failed.push(format!("{}: {why}", l.0)),
        }
    }
    if changed[0] { e.refresh()? }
    if changed[1] { e.refresh_dns()? }
    let v = e.view();
    let rules = if v.running.suricata.on && (all || rulesets::due(&v.running)) {
        let done = rulesets::fetch(&v.running, all);
        // Also after a failure: the other collections may have changed.
        e.refresh_suricata()?;
        // Not the same line again every few minutes when a list is gone: this log tells who did what.
        static SAID: Mutex<String> = Mutex::new(String::new());
        let said = done.clone().unwrap_or_else(|e| e);
        if *SAID.lock().unwrap() != said {
            audit::log("sistema", &format!("Suricata: {said}"));
            *SAID.lock().unwrap() = said;
        }
        done.map(|said| format!(". {said}"))
    } else { Ok(String::new()) };
    lists::keep(&[&v.active, &v.running, &v.draft].into_iter().flat_map(|c| wanted(c).into_iter().map(|l| l.0).chain(c.rulesets.iter().map(|r| r.url.to_string()))).collect::<Vec<_>>());
    if !failed.is_empty() { return Err(format!("Liste scaricate: {good}, non riuscite: {}. {}", failed.len(), failed.join(". "))) }
    rules.map(|said| format!("Liste scaricate: {good}{said}"))
}
