//! Who did what and when. Every line carries the hash of the line before it, so an edited or missing line shows.
//! It shows, it does not prevent: root can rewrite the whole file, and lines cut from the end leave no trace here. Remote syslog is for that.
use crate::{chain, engine::state_dir, sys};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs::{self, OpenOptions}, io::{self, Read, Write}, os::unix::fs::{DirBuilderExt, OpenOptionsExt}, path::{Path, PathBuf}, thread};

const ROTATE: usize = if cfg!(test) { 2_000 } else { 5_000_000 };
const SAVED: &str = "Confermata e salvata la configurazione ";

// An extra field would be an edit that the hash does not see.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub time: u64,
    pub who: String,
    pub what: String,
    pub prev: String,
    pub hash: String,
}

impl Line {
    fn digest(&self) -> String {
        sha256(serde_json::json!((&self.prev, self.time, &self.who, &self.what)).to_string().as_bytes())
    }
}

pub fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Oldest first: audit-1.jsonl, audit-2.jsonl... and the one in use.
// shortcut: old files stay forever, 5 MB for some 20,000 lines; delete the oldest ones when a disk gets tight.
fn files(dir: &Path) -> Vec<PathBuf> {
    let old = (1..).map(|n| dir.join(format!("audit-{n}.jsonl"))).take_while(|p| p.exists());
    old.chain([dir.join("audit.jsonl")]).collect()
}

pub fn log(who: &str, what: &str) {
    eprintln!("audit: {who}: {what}");
    if let Err(e) = add(&state_dir(), who, what) {
        eprintln!("audit log: {e}");
    }
}

fn add(dir: &Path, who: &str, what: &str) -> io::Result<()> {
    let path = dir.join("audit.jsonl");
    let open = || OpenOptions::new().read(true).append(true).create(true).mode(0o600).open(&path);
    // The file of the lock never moves: the log itself does, when it rotates.
    let lock = OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("audit.lock"))?;
    lock.lock()?;
    let (mut file, mut data) = (open()?, vec![]);
    file.read_to_end(&mut data)?;
    let mut write = |who: &str, what: &str, data: &mut Vec<u8>| {
        let prev = last(data).or_else(|| files(dir).iter().rev().nth(1).and_then(|f| last(&fs::read(f).ok()?))).unwrap_or("0".repeat(64));
        let mut line = Line { time: sys::now(), who: who.into(), what: what.chars().take(2000).collect(), prev, hash: String::new() };
        line.hash = line.digest();
        let text = format!("{}\n", serde_json::to_string(&line)?);
        file.write_all(text.as_bytes()).and_then(|()| file.sync_data()).inspect_err(|_| { let _ = file.set_len(data.len() as u64); })?;
        data.extend(text.as_bytes());
        io::Result::Ok(())
    };
    // A power cut leaves half a line. It was never whole, so it goes, but not quietly.
    if !data.is_empty() && !data.ends_with(b"\n") {
        let start = data.iter().rposition(|&c| c == b'\n').map_or(0, |n| n + 1);
        let half = data.split_off(start);
        OpenOptions::new().write(true).open(&path)?.set_len(data.len() as u64)?;
        write("sistema", &format!("L'ultima riga del registro era a metà, di solito è mancata la corrente. Tolta: {}", String::from_utf8_lossy(&half)), &mut data)?;
    }
    write(who, what, &mut data)?;
    if data.len() > ROTATE {
        fs::rename(&path, dir.join(format!("audit-{}.jsonl", files(dir).len())))?;
    }
    Ok(())
}

/// Hash that the next line has to carry.
fn last(data: &[u8]) -> Option<String> {
    let line = data.strip_suffix(b"\n").unwrap_or(data).rsplit(|&c| c == b'\n').next().filter(|l| !l.is_empty())?;
    // After a line that is no longer a line the log goes on. The check stays broken there.
    Some(serde_json::from_slice::<Line>(line).map_or_else(|_| sha256(line), |l| l.hash))
}

/// The whole log, oldest first. `Err`: the first line that is not what was written.
pub fn verify() -> (Vec<Line>, Result<(), String>) {
    check(&state_dir())
}

fn check(dir: &Path) -> (Vec<Line>, Result<(), String>) {
    // Without the lock we can see half of the line that add() is writing.
    let _lock = fs::File::open(dir.join("audit.lock")).and_then(|f| f.lock_shared().map(|()| f));
    let (mut lines, mut prev, mut good) = (Vec::<Line>::new(), "0".repeat(64), Ok(()));
    for path in files(dir) {
        let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let data = match fs::read(&path) {
            Ok(data) => data,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => { good = good.and(Err(format!("{name} non si legge: {e}"))); continue }
        };
        for (n, text) in data.split_inclusive(|&c| c == b'\n').enumerate() {
            let line = text.strip_suffix(b"\n").and_then(|t| serde_json::from_slice::<Line>(t).ok());
            if !line.as_ref().is_some_and(|l| l.prev == prev && l.hash == l.digest()) {
                good = good.and(Err(format!("riga {} di {name}", n + 1)));
            }
            prev = line.as_ref().map_or_else(|| sha256(text.strip_suffix(b"\n").unwrap_or(text)), |l| l.hash.clone());
            lines.extend(line);
        }
    }
    (lines, good)
}

/// Lines with all these words, newest first, how many lines there are in all, and the check of all of them.
pub fn read(filter: &str) -> (Vec<Line>, usize, Result<(), String>) {
    let words: Vec<_> = filter.to_lowercase().split_whitespace().map(String::from).collect();
    let (mut lines, good) = verify();
    let all = lines.len();
    lines.retain(|l| { let text = format!("{} {} {}", sys::date(l.time), l.who, l.what).to_lowercase(); words.iter().all(|w| text.contains(w)) });
    lines.reverse();
    (lines, all, good)
}

/// The newest lines first, without the check of the whole log: for a page that reloads itself.
pub fn recent(max: usize) -> Vec<Line> {
    files(&state_dir()).iter().rev().flat_map(|f| fs::read(f).unwrap_or_default().rsplit(|&c| c == b'\n').filter_map(|l| serde_json::from_slice(l).ok()).take(max).collect::<Vec<Line>>()).take(max).collect()
}

/// A config was confirmed and is on disk. Its block is mined in a thread of its own: nobody waits for a joke.
pub fn saved(who: &str, note: &str, config: &str) {
    let sha = sha256(config.as_bytes());
    log(who, &format!("{SAVED}{sha}{}{note}", if note.is_empty() { "" } else { ": " }));
    let config = config.to_string();
    thread::spawn(move || {
        if let Err(e) = keep(&sha, &config).and_then(|()| chain::append(&state_dir(), &config)) {
            log("sistema", &format!("Il blocco della SlopChain non è stato scritto: {e}"));
        }
    });
}

fn keep(sha: &str, config: &str) -> io::Result<()> {
    let dir = state_dir().join("history");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    sys::save(&dir.join(format!("{sha}.json")), config.as_bytes())?;
    let mut all: Vec<_> = fs::read_dir(&dir)?.flatten().filter_map(|f| Some((f.metadata().ok()?.modified().ok()?, f.path()))).collect();
    all.sort();
    for (_, old) in all.iter().rev().skip(200) {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// The confirms: line, hash of the config, reason.
pub fn confirms(lines: &[Line]) -> Vec<(&Line, &str, &str)> {
    lines.iter().filter_map(|l| {
        let rest = l.what.strip_prefix(SAVED)?;
        Some((l, rest.get(..64)?, rest.get(64..)?.strip_prefix(": ").unwrap_or_default()))
    }).collect()
}

/// A config of the past, if it is still the one that was saved.
pub fn old(sha: &str) -> Result<String, String> {
    if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("Blocco sconosciuto".into());
    }
    let text = fs::read_to_string(state_dir().join("history").join(format!("{sha}.json"))).map_err(|_| "Di questo blocco resta solo l'hash: si tengono le ultime 200 configurazioni")?;
    if sha256(text.as_bytes()) != sha {
        return Err("Il file di questo blocco è stato modificato: non lo uso".into());
    }
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("slopwall-audit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn any_edit_shows_even_in_a_rotated_file() {
        let d = dir("edit");
        for n in 0..12 {
            add(&d, "a", &format!("riga {n}: \"caffè\"\n")).unwrap();
        }
        assert_eq!((files(&d).len(), check(&d).0.len(), check(&d).1), (2, 12, Ok(())));
        for path in files(&d) {
            let good = fs::read_to_string(&path).unwrap();
            let lines: Vec<_> = good.lines().collect();
            for n in 0..lines.len() {
                for bad in [lines[n].replace("riga", "Riga"), lines[n].replace("\"a\"", "\"b\""), lines[n].replacen("\"time\":1", "\"time\":2", 1), format!("{{\"x\":1,{}", &lines[n][1..]), lines[n][..20].into(), String::new()] {
                    assert_ne!(bad, lines[n]);
                    let mut now = lines.clone();
                    now[n] = &bad;
                    fs::write(&path, now.join("\n") + "\n").unwrap();
                    let why = check(&d).1.unwrap_err();
                    assert_eq!(why, format!("riga {} di {}", n + 1, path.file_name().unwrap().to_str().unwrap()));
                }
            }
            // One that was taken away, unless it is the last of all: only a copy elsewhere can tell.
            for n in 0..lines.len() - 1 {
                let mut now = lines.clone();
                now.remove(n);
                fs::write(&path, now.join("\n") + "\n").unwrap();
                assert!(check(&d).1.is_err(), "line {n} removed");
            }
            fs::write(&path, &good).unwrap();
        }
        // The log goes on after an edit, and the check stays broken there.
        let path = d.join("audit-1.jsonl");
        fs::write(&path, fs::read_to_string(&path).unwrap().replacen("riga 0", "riga 9", 1)).unwrap();
        add(&d, "a", "dopo").unwrap();
        assert_eq!((check(&d).0.len(), check(&d).1), (13, Err("riga 1 di audit-1.jsonl".into())));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn a_line_cut_by_a_power_loss_is_reported_and_does_not_break_the_log() {
        let d = dir("cut");
        for start in 0..2 {
            for _ in 0..start { add(&d, "a", "intera").unwrap() }
            OpenOptions::new().append(true).create(true).open(d.join("audit.jsonl")).unwrap().write_all(b"{\"time\":17,\"wh").unwrap();
            assert!(check(&d).1.is_err());
            add(&d, "a", "dopo").unwrap();
            let (lines, good) = check(&d);
            assert_eq!(good, Ok(()));
            assert!(lines[lines.len() - 2].what.contains("{\"time\":17,\"wh"));
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn confirms_carry_hash_and_reason() {
        let sha = sha256(b"{}");
        let line = |what: String| Line { time: 1, who: "a".into(), what, prev: String::new(), hash: String::new() };
        let lines = [line(format!("{SAVED}{sha}: porta: per il nas")), line(format!("{SAVED}{sha}")), line("altro".into())];
        assert_eq!(confirms(&lines).iter().map(|c| (c.1, c.2)).collect::<Vec<_>>(), [(sha.as_str(), "porta: per il nas"), (&sha, "")]);
    }
}
