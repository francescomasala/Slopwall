//! Small helpers around Linux: commands, files, the clock.
use serde_json::Value;
use std::{fs, io::Write, os::unix::process::CommandExt, path::Path, process::{Command, Stdio}, sync::mpsc::{RecvTimeoutError, channel}, thread, time::{Duration, SystemTime, UNIX_EPOCH}};

/// The engine holds its lock while a command runs, so one that hangs would also stop the timer that drops unconfirmed rules.
const PATIENCE: Duration = Duration::from_secs(20);

/// Runs a command to its end. The error is what it printed.
pub fn run(cmd: &[&str]) -> Result<String, String> {
    run_with(cmd, "")
}

pub fn run_with(cmd: &[&str], input: &str) -> Result<String, String> {
    let mut child = Command::new(cmd[0]).args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn().map_err(|e| format!("{}: {e}", cmd[0]))?;
    let (group, (over, wait)) = (-(child.id() as i32), channel::<()>());
    let late = thread::spawn(move || {
        let late = wait.recv_timeout(PATIENCE) == Err(RecvTimeoutError::Timeout);
        // SAFETY: only sends a signal. The group is that of the child, which nobody has waited for yet.
        if late { unsafe { libc::kill(group, libc::SIGKILL); } }
        late
    });
    // If it dies early the write fails, and its own message says more than "broken pipe".
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output();
    drop(over);
    if late.join().unwrap() {
        return Err(format!("{}: nessuna risposta in {} secondi, interrotto", cmd[0], PATIENCE.as_secs()));
    }
    let out = out.map_err(|e| format!("{}: {e}", cmd[0]))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let why: String = String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect();
    Err(format!("{}: {}", cmd[0], if why.is_empty() { "non riuscito" } else { &why }))
}

pub fn json(cmd: &[&str]) -> Result<Value, String> {
    let out = run(cmd)?;
    // iproute2 prints nothing at all for an empty list.
    if out.trim().is_empty() { Ok(Value::Array(vec![])) } else { serde_json::from_str(&out).map_err(|e| format!("{}: {e}", cmd[0])) }
}

/// Old file or new file, never half a file, not even after a power cut.
pub fn save(path: &Path, text: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(text)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    fs::File::open(path.parent().unwrap())?.sync_all()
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
    format!("{:02}/{:02}/{} {:02}:{:02}:{:02}", t.tm_mday, t.tm_mon + 1, t.tm_year + 1900, t.tm_hour, t.tm_min, t.tm_sec)
}

/// Name of a Unix user.
pub fn user(uid: u32) -> String {
    let id = uid.to_string();
    fs::read_to_string("/etc/passwd").unwrap_or_default().lines()
        .find_map(|l| { let f: Vec<_> = l.split(':').collect(); (f.get(2) == Some(&id.as_str())).then(|| f[0].to_string()) })
        .unwrap_or(format!("uid {uid}"))
}
