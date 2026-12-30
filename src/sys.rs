//! Small helpers around Linux: commands, files, the clock.
use serde_json::Value;
use std::{fs, io::{ErrorKind, Read, Write}, os::unix::{fs::OpenOptionsExt, process::{CommandExt, ExitStatusExt}}, path::Path, process::{Command, Output, Stdio}, sync::mpsc::{RecvTimeoutError, channel}, thread, time::{Duration, Instant, SystemTime, UNIX_EPOCH}};

/// More than nft needs for the longest lists. The engine waits for these commands, and so does the rollback: one that hangs has to end.
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });

/// How the error starts when a tool is not installed.
pub const MISSING: &str = "manca il programma";

/// Runs a command to its end. The error is what it printed.
pub fn run(cmd: &[&str]) -> Result<String, String> {
    run_with(cmd, "")
}

fn missing(tool: &str) -> String {
    format!("{MISSING} {tool}")
}

pub fn run_with(cmd: &[&str], input: &str) -> Result<String, String> {
    let out = output(cmd, input, PATIENCE)?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let why: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect();
    Err(format!("{}: {}", cmd[0], if why.is_empty() { "non riuscito" } else { &why }))
}

/// What a command printed, whether it liked its work or not. For those that need more patience than the engine has.
pub fn output(cmd: &[&str], input: &str, patience: Duration) -> Result<Output, String> {
    let mut child = Command::new(cmd[0]).args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn()
        .map_err(|e| if e.kind() == ErrorKind::NotFound { missing(cmd[0]) } else { format!("{}: {e}", cmd[0]) })?;
    let start = Instant::now();
    let (group, (done, over)) = (-(child.id() as libc::pid_t), channel::<()>());
    // The whole group: a child of the command could hold on to our pipes.
    // SAFETY: a signal to a group that this function still waits for.
    thread::spawn(move || if over.recv_timeout(patience) == Err(RecvTimeoutError::Timeout) { unsafe { libc::kill(group, libc::SIGKILL) }; });
    // If it dies early the write fails, and its own message says more than "broken pipe".
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().map_err(|e| format!("{}: {e}", cmd[0]))?;
    drop(done);
    if out.status.signal() == Some(libc::SIGKILL) {
        return Err(if start.elapsed() >= patience { format!("{}: fermato, non ha finito in {} secondi", cmd[0], patience.as_secs()) } else { format!("{}: fermato dal sistema, forse non c'era abbastanza memoria", cmd[0]) });
    }
    if let (["timeout", _, tool, ..], Some(127)) = (cmd, out.status.code()) {
        return Err(missing(tool));
    }
    Ok(out)
}

pub fn json(cmd: &[&str]) -> Result<Value, String> {
    let out = run(cmd)?;
    // iproute2 prints nothing at all for an empty list.
    if out.trim().is_empty() { Ok(Value::Array(vec![])) } else { serde_json::from_str(&out).map_err(|e| format!("{}: {e}", cmd[0])) }
}

/// Old file or new file, never half a file, not even after a power cut.
pub fn save(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let done = fs::File::create(&tmp).and_then(|mut f| f.write_all(text).and_then(|()| f.sync_all())).and_then(|()| fs::rename(&tmp, path));
    if done.is_err() {
        // On a full disk it would keep the last bytes for itself.
        let _ = fs::remove_file(&tmp);
    }
    done?;
    fs::File::open(path.parent().unwrap())?.sync_all()
}

/// Opens a file in a folder where a program writes that reads what strangers send. If somebody took it over
/// there may be a link to a file of ours, or something that never answers.
pub fn peek(path: &Path) -> std::io::Result<fs::File> {
    let f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    if f.metadata()?.is_file() { Ok(f) } else { Err(ErrorKind::InvalidInput.into()) }
}

/// The text of such a file, at most the first `max` bytes. Empty if there is none.
pub fn glance(path: &Path, max: u64) -> String {
    let mut text = vec![];
    let _ = peek(path).and_then(|f| f.take(max).read_to_end(&mut text));
    String::from_utf8_lossy(&text).into_owned()
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn local(time: u64) -> libc::tm {
    let t = time as libc::time_t;
    // SAFETY: both pointers are valid for the call, and an all-zero tm is a valid value.
    unsafe {
        let mut tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    }
}

/// Day of the week (0 = Monday) and minutes since midnight, local time.
pub fn weekday_minute(time: u64) -> (usize, u16) {
    let tm = local(time);
    ((tm.tm_wday as usize + 6) % 7, (tm.tm_hour * 60 + tm.tm_min) as u16)
}

/// 29/12/2026 13:05:09, local time.
pub fn date(time: u64) -> String {
    let t = local(time);
    format!("{:02}/{:02}/{} {:02}:{:02}:{:02}", t.tm_mday, t.tm_mon + 1, i64::from(t.tm_year) + 1900, t.tm_hour, t.tm_min, t.tm_sec)
}

/// Unix time out of 2026-12-29T14:10:04.123456+0100.
pub fn epoch(t: &str) -> Option<u64> {
    let n = |r: std::ops::Range<usize>| t.get(r)?.parse::<i32>().ok();
    let zone = t.get(t.len().checked_sub(5)?..)?.parse::<i32>().ok()?;
    // SAFETY: an all-zero tm is a valid value, and the pointer is valid for the call.
    let secs = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec) = (n(0..4)? - 1900, n(5..7)? - 1, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
        libc::timegm(&mut tm)
    };
    u64::try_from(secs - i64::from(zone / 100 * 60 + zone % 100) * 60).ok()
}

/// Name of a Unix user.
pub fn user(uid: u32) -> String {
    let id = uid.to_string();
    fs::read_to_string("/etc/passwd").unwrap_or_default().lines()
        .find_map(|l| { let f: Vec<_> = l.split(':').collect(); (f.get(2) == Some(&id.as_str())).then(|| f[0].to_string()) })
        .unwrap_or(format!("uid {uid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_date_is_too_far() {
        for time in [0, 67_768_036_191_600_000, u64::MAX / 2, u64::MAX] {
            assert!(date(time).contains(':'));
        }
    }

    #[test]
    fn a_command_that_hangs_is_stopped_with_its_children() {
        let start = SystemTime::now();
        // Neither reads its input nor lets go of the pipes.
        let e = run_with(&["sh", "-c", "sleep 1000 & wait"], &"x".repeat(1_000_000)).unwrap_err();
        assert!(e.contains("non ha finito") && start.elapsed().unwrap() < PATIENCE * 3, "{e}");
        assert_eq!(run(&["echo", "ciao"]).unwrap(), "ciao\n");
    }

    #[test]
    fn times_with_a_zone_become_unix_time() {
        assert_eq!([epoch("2026-12-29T14:10:04.123456+0100"), epoch("2026-12-29T08:40:04.123456-0430"), epoch("1970-01-01T00:00:00.000000+0000")], [Some(1798549804), Some(1798549804), Some(0)]);
        assert_eq!([epoch(""), epoch("+0100"), epoch("è̀è̀è̀è̀è̀è̀è̀"), epoch("2026-12-29T14:10:04Z")], [None; 4]);
    }

    #[test]
    fn only_real_files_are_opened() {
        let dir = std::env::temp_dir().join(format!("slopwall-peek-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let [file, link, pipe] = ["file", "link", "pipe"].map(|n| dir.join(n));
        fs::write(&file, "x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        run(&["mkfifo", &pipe.display().to_string()]).unwrap();
        let got = [&file, &link, &pipe].map(|p| peek(p).is_ok());
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, [true, false, false]);
    }

    #[test]
    fn a_missing_tool_is_named() {
        let want = Err("manca il programma no-such-tool".to_string());
        assert_eq!((run(&["no-such-tool"]), run(&["timeout", "5", "no-such-tool", "-x"])), (want.clone(), want));
    }
}
