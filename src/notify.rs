//! Notifications to ntfy and Matrix, collected and sent at most once a minute per row. The engine only leaves its news here, a thread of its own sends them.
//! They say what happened and nothing written by strangers: names of devices, log lines and the details of a problem stay here.
use crate::{audit::{self, sha256}, config::{Notify, Via}, engine::{Engine, state_dir}, failover, nft, pages::fwlog::enc, sys};
use std::{collections::{BTreeSet, HashSet, VecDeque}, fs, io::ErrorKind, mem::take, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::PathBuf, sync::{Arc, Mutex}, thread, time::{Duration, Instant}};

/// Lines of one message, and lines that wait: ntfy makes a file out of more than 4096 bytes, or refuses it.
const LINES: usize = 25;
const EVERY: Duration = Duration::from_secs(60);
/// With waits that double up to half an hour this is about five hours.
const TRIES: u32 = 14;

// ---------------------------------------------------------------- tokens

fn dir() -> PathBuf {
    state_dir().join("notify")
}

/// By address: a proposal that sends a row somewhere else must not take the token along.
fn file(url: &str) -> PathBuf {
    dir().join(sha256(url.as_bytes()))
}

pub fn token(url: &str) -> Result<Option<String>, String> {
    match fs::read_to_string(file(url)) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        r => r.map(Some).map_err(|e| format!("Token non leggibile: {e}")),
    }
}

/// Empty: forget it.
pub fn set_token(url: &str, token: &str) -> Result<(), String> {
    if token.len() > 2000 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("Il token non va bene: servono lettere, cifre e simboli, senza spazi".into());
    }
    let file = file(url);
    let done = if token.is_empty() {
        fs::remove_file(&file).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(e) })
    } else {
        // The directory is closed before the token is written, so nobody can read it in between.
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir()).and_then(|()| sys::save(&file, token.as_bytes())).and_then(|()| fs::set_permissions(&file, fs::Permissions::from_mode(0o600)))
    };
    done.map_err(|e| format!("Token non salvato: {e}"))
}

// ---------------------------------------------------------------- what happens

static EVENTS: Mutex<Vec<(&str, String)>> = Mutex::new(vec![]);

/// `kind`: one of the choices of "Cosa mandare". Returns at once, the next round of `tick` hands it out.
pub fn event(kind: &'static str, text: String) {
    let mut all = EVENTS.lock().unwrap();
    if all.len() < 1000 {
        all.push((kind, format!("{} {text}", sys::date(sys::now()))));
    }
}

/// What the last round found.
struct Seen {
    problems: BTreeSet<String>,
    wan: bool,
    /// Whether the traffic takes the second WAN.
    reserve: bool,
    banned: Option<HashSet<String>>,
}

impl Seen {
    const NOTHING: Seen = Seen { problems: BTreeSet::new(), wan: true, reserve: false, banned: None };

    fn problems(&mut self, all: &[String]) {
        // Only the name of the part: the rest may quote what a program read from the network.
        let now: BTreeSet<String> = all.iter().filter_map(|p| p.split(": ").next()).map(String::from).collect();
        for p in now.difference(&self.problems) { event("problem", format!("Problema: {p}")) }
        for p in self.problems.difference(&now) { event("problem", format!("Risolto: {p}")) }
        self.problems = now;
    }

    fn banned(&mut self, now: HashSet<String>) {
        let mut new: Vec<_> = self.banned.as_ref().map_or(vec![], |old| now.difference(old).cloned().collect());
        new.sort();
        if !new.is_empty() {
            event("ban", format!("Indirizzi bannati: {}{}", new[..new.len().min(5)].join(", "), if new.len() > 5 { format!(" e altri {}", new.len() - 5) } else { String::new() }));
        }
        self.banned = Some(now);
    }
}

/// Called every 15 seconds.
// shortcut: what waits is only in memory, a restart loses it; keep it in a file if someone misses news of a reboot.
pub fn tick(e: &Arc<Engine>) {
    static SEEN: Mutex<Seen> = Mutex::new(Seen::NOTHING);
    // Before the config is read: a token saved from here on may belong to a row that is not in it yet.
    let tokens: Vec<_> = fs::read_dir(dir()).into_iter().flatten().flatten().map(|f| f.path()).collect();
    let (v, mut seen, mut back) = (e.view(), SEEN.lock().unwrap(), false);
    // Only confirmed rows, or a trial could send the news somewhere else.
    let live: Vec<&Notify> = v.active.notify.iter().filter(|r| r.on).collect();
    if live.is_empty() {
        *seen = Seen::NOTHING;
    } else {
        seen.problems(&v.problems);
        // shortcut: sees the cable and the address, not a provider that is down behind its own router, unless there is a second WAN; ask the DNS servers if that matters.
        if let Ok(all) = e.ifaces(&v.running) {
            let wan = all.iter().any(|i| i["role"] == "wan" && i["up"] == true && i["addr"].as_array().is_some_and(|a| !a.is_empty()));
            if wan != seen.wan {
                event("wan", if wan { "WAN tornata" } else { "WAN persa: manca il collegamento o l'indirizzo" }.into());
                (seen.wan, back) = (wan, wan);
            }
        }
        let reserve = failover::now().is_some_and(|n| n.0);
        if reserve != seen.reserve {
            event("wan", if reserve { "La prima WAN non risponde: si esce dalla riserva" } else { "Si torna alla prima WAN" }.into());
            // Another line: what did not get through may do so now.
            (seen.reserve, back) = (reserve, true);
        }
        if live.iter().any(|r| wants(r, "ban")) {
            seen.banned(nft::banned().into_iter().map(|b| b.0.to_string()).collect());
        } else {
            seen.banned = None;
        }
    }
    drop(seen);

    let news = take(&mut *EVENTS.lock().unwrap());
    let mut queues = QUEUES.lock().unwrap();
    let known: Vec<&Notify> = [&v.active, &v.running, &v.draft].into_iter().flat_map(|c| &c.notify).collect();
    queues.retain(|q| known.contains(&&q.to));
    for to in &live {
        let q = queue(&mut queues, to);
        for (kind, text) in &news {
            if wants(to, kind) { q.add(text.clone()) }
        }
        if back { q.wan_back() }
    }
    for q in queues.iter_mut().filter(|q| !live.contains(&&q.to)) {
        (q.waiting, q.going) = (VecDeque::new(), None);
    }
    if queues.iter().any(Queue::due) {
        thread::spawn(deliver);
    }
    // With a broken config the rows are gone, but not on purpose.
    if v.broken.is_none() {
        let keep: Vec<_> = known.iter().map(|r| file(&r.url)).collect();
        for f in tokens.iter().filter(|f| !keep.contains(&f.with_extension(""))) {
            let _ = fs::remove_file(f);
        }
    }
}

fn wants(r: &Notify, kind: &str) -> bool {
    r.what.split(',').any(|w| w == kind)
}

// ---------------------------------------------------------------- on the way

struct Queue {
    to: Notify,
    waiting: VecDeque<String>,
    lost: usize,
    /// Id and text of the message that is on its way. It stays the same at every attempt: Matrix knows by the id that it has it already.
    going: Option<(String, String)>,
    /// How many news are lost with it, those it only counts included.
    news: usize,
    tries: u32,
    next: Option<Instant>,
    /// When the last attempt was and how it went.
    last: Option<(u64, Result<(), String>)>,
}

static QUEUES: Mutex<Vec<Queue>> = Mutex::new(vec![]);

fn queue<'a>(all: &'a mut Vec<Queue>, to: &Notify) -> &'a mut Queue {
    let n = all.iter().position(|q| q.to == *to).unwrap_or(all.len());
    if n == all.len() {
        all.push(Queue { to: to.clone(), waiting: VecDeque::new(), lost: 0, going: None, news: 0, tries: 0, next: None, last: None });
    }
    &mut all[n]
}

impl Queue {
    fn add(&mut self, text: String) {
        // The oldest goes: the newest says how things are now.
        if self.waiting.len() == LINES {
            self.waiting.pop_front();
            self.lost += 1;
        }
        self.waiting.push_back(text);
    }

    fn wan_back(&mut self) {
        // Only what did not get through: after a success the minute still counts.
        if self.tries > 0 { (self.next, self.tries) = (None, 0) }
    }

    fn due(&self) -> bool {
        (self.going.is_some() || !self.waiting.is_empty()) && self.next.is_none_or(|t| Instant::now() >= t)
    }

    fn message(&mut self) -> (String, String) {
        self.going.get_or_insert_with(|| {
            let mut lines: Vec<_> = self.waiting.drain(..).collect();
            let lost = take(&mut self.lost);
            self.news = lines.len() + lost;
            if lost > 0 { lines.insert(0, format!("Altre notizie andate perse: {lost}")) }
            (id(), lines.join("\n"))
        }).clone()
    }

    fn done(&mut self, result: Result<(), String>) {
        let mut wait = EVERY;
        match &result {
            Ok(()) => (self.going, self.tries) = (None, 0),
            Err(why) => {
                self.tries += 1;
                if self.tries == 1 { eprintln!("notify {}: {why}", host(&self.to)) }
                wait *= 1 << (self.tries - 1).min(5);
                if self.tries == TRIES {
                    self.lost += self.news;
                    (self.going, self.tries) = (None, 0);
                }
            }
        }
        (self.next, self.last) = (Some(Instant::now() + wait), Some((sys::now(), result)));
    }
}

/// Never the same twice, not even after a restart.
fn id() -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    format!("slopwall-{}-{}-{}", sys::now(), std::process::id(), N.fetch_add(1, Ordering::Relaxed))
}

/// One at a time, and the lock of the queues is free while a server thinks.
fn deliver() {
    static ONE: Mutex<()> = Mutex::new(());
    let Ok(_one) = ONE.try_lock() else { return };
    let due: Vec<_> = QUEUES.lock().unwrap().iter_mut().filter(|q| q.due()).map(|q| (q.to.clone(), q.message())).collect();
    for (to, (id, text)) in due {
        let result = send(&to, &id, &text);
        if let Some(q) = QUEUES.lock().unwrap().iter_mut().find(|q| q.to == to) { q.done(result) }
    }
}

/// The server of a row, for logs: the name of an ntfy topic is half a password.
pub fn host(r: &Notify) -> &str {
    r.url.split('/').nth(2).unwrap_or_default()
}

/// Sends now, whatever waits. The result also stays for the page.
pub fn test(who: &str, to: &Notify) -> Result<(), String> {
    let result = send(to, &id(), "Messaggio di prova. Se lo leggi, le notifiche arrivano fin qui");
    audit::log(who, &format!("Notifica di prova verso {}: {}", host(to), result.as_ref().map_or_else(|e| e.as_str(), |()| "inviata")));
    queue(&mut QUEUES.lock().unwrap(), to).last = Some((sys::now(), result.clone()));
    result
}

/// Lines that wait, and how the last attempt went.
pub fn state(to: &Notify) -> (usize, Option<(u64, Result<(), String>)>) {
    QUEUES.lock().unwrap().iter().find(|q| q.to == *to).map_or((0, None), |q| (q.waiting.len() + q.going.as_ref().map_or(0, |g| g.1.lines().count()), q.last.clone()))
}

fn send(to: &Notify, id: &str, text: &str) -> Result<(), String> {
    let bearer = token(&to.url)?.map(|t| format!("Bearer {t}"));
    // A redirect would carry the message, and maybe the token, to another host.
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(15))).http_status_as_error(false).max_redirects(0).max_redirects_will_error(false).build().into();
    let sent = match to.kind {
        Via::Ntfy => {
            let ask = agent.post(&*to.url).header("Title", "slopwall");
            if let Some(b) = &bearer { ask.header("Authorization", b) } else { ask }.send(text)
        }
        Via::Matrix => {
            let room = enc(to.room.as_deref().unwrap_or_default());
            agent.put(format!("{}/_matrix/client/v3/rooms/{room}/send/m.room.message/{id}", to.url.trim_end_matches('/')))
                .header("Authorization", bearer.as_ref().ok_or("Manca il token")?).send_json(serde_json::json!({"msgtype": "m.text", "body": text}))
        }
    };
    // Not a word of the answer: strangers wrote it.
    match sent.map(|r| r.status().as_u16()) {
        Ok(200..=299) => Ok(()),
        Ok(n @ (401 | 403)) => Err(format!("Il server ha risposto {n}: il token manca, è sbagliato o non può scrivere lì")),
        Ok(n @ 300..=399) => Err(format!("Il server ha risposto {n}, cioè vuole mandarci altrove: scrivi l'indirizzo definitivo")),
        Ok(n) => Err(format!("Il server ha risposto con l'errore {n}")),
        Err(ureq::Error::Timeout(_)) => Err("Il server non ha risposto in tempo".into()),
        Err(e) => Err(format!("Invio non riuscito: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new() -> Queue {
        let mut all = vec![];
        let to = Notify { on: true, kind: Via::Ntfy, url: "https://ntfy.example/x".parse().unwrap(), room: None, what: "ban".into() };
        queue(&mut all, &to);
        all.remove(0)
    }

    #[test]
    fn messages_are_short_and_an_attempt_repeats_the_same_one() {
        let mut q = new();
        for n in 0..LINES + 7 { q.add(format!("29/12/2026 13:05:09 Indirizzi bannati: {}255.255.255.255 e altri 65531 riga {n}", "255.255.255.255, ".repeat(4))) }
        let first = q.message();
        assert_eq!((first.1.lines().count(), first.1.lines().next()), (LINES + 1, Some("Altre notizie andate perse: 7")));
        assert!(first.1.ends_with(&format!("riga {}", LINES + 6)) && first.1.len() <= 4096, "{}", first.1.len());
        q.done(Err("no".into()));
        q.add("dopo".into());
        assert!(!q.due() && q.message() == first);
        q.done(Ok(()));
        assert!(q.message().1 == "dopo" && q.message().0 != first.0);
    }

    #[test]
    fn a_wan_that_comes_and_goes_does_not_break_the_minute() {
        let mut q = new();
        q.done(Ok(()));
        q.add("a".into());
        q.wan_back();
        assert!(!q.due());
        q.message();
        q.done(Err("no".into()));
        q.wan_back();
        assert!(q.due());
    }

    #[test]
    fn it_gives_up_and_says_so() {
        let mut q = new();
        for _ in 0..LINES + 3 { q.add("a".into()) }
        for _ in 0..TRIES { q.message(); q.done(Err("no".into())) }
        assert!(q.going.is_none() && !q.due());
        q.next = None;
        assert!(!q.due());
        q.add("b".into());
        assert!(q.due() && q.message().1 == format!("Altre notizie andate perse: {}\nb", LINES + 3));
    }

    #[test]
    fn only_news_and_no_details() {
        let mut seen = Seen::NOTHING;
        seen.problems(&["Suricata: <b>da un estraneo</b>".into()]);
        seen.problems(&["Suricata: altro".into()]);
        seen.problems(&[]);
        let set = |all: &[&str]| all.iter().map(|s| s.to_string()).collect();
        seen.banned(set(&["192.0.2.1"]));
        seen.banned(set(&["192.0.2.1", "192.0.2.2"]));
        seen.banned(set(&["192.0.2.2"]));
        let got: Vec<_> = take(&mut *EVENTS.lock().unwrap()).into_iter().map(|(k, t)| (k, t[20..].to_string())).collect();
        assert_eq!(got, [("problem", "Problema: Suricata"), ("problem", "Risolto: Suricata"), ("ban", "Indirizzi bannati: 192.0.2.2")].map(|(k, t)| (k, t.to_string())));
    }
}
