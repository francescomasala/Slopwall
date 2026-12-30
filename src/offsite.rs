//! Encrypted copy of the saved config on somebody else's disk: `age` closes it, HTTP PUT takes it there.
//! Only the public key is here, so not even this firewall can open its own copies.
use crate::{audit, config::{Config, Recipient}, engine::state_dir, sys};
use base64::{Engine, prelude::BASE64_STANDARD};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{env, fs, os::unix::fs::{DirBuilderExt, PermissionsExt}, path::PathBuf, time::Duration};
use ureq::tls::{PemItem, RootCerts, TlsConfig, parse_pem};

/// How the last upload went.
#[derive(Serialize, Deserialize, Default)]
pub struct Last {
    /// Of the config that was sent.
    pub sha: String,
    pub tried: u64,
    pub good: Option<u64>,
    /// File name of the last good one.
    pub name: String,
    pub error: Option<String>,
    fails: u32,
    /// SHA-256 of the password it went with, in the same closed folder: a new one is tried at once.
    password: String,
}

/// Not in the config, which goes to the API, the history, the plain backup and the agent. It belongs to one address and one user:
/// a proposal that changes the address must not take the password there.
#[derive(Serialize, Deserialize, Default)]
struct Secret {
    url: String,
    user: String,
    password: String,
}

fn dir() -> PathBuf {
    state_dir().join("offsite")
}

fn read<T: DeserializeOwned + Default>(name: &str) -> T {
    fs::read(dir().join(name)).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default()
}

fn save(name: &str, what: &impl Serialize) -> Result<(), String> {
    let file = dir().join(name);
    // The directory is closed before the file is written, so nobody can read it in between.
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir())
        .and_then(|()| sys::save(&file, &serde_json::to_vec(what).unwrap()))
        .and_then(|()| fs::set_permissions(&file, fs::Permissions::from_mode(0o600)))
        .map_err(|e| format!("{}: {e}", file.display()))
}

pub fn last() -> Last {
    read("last.json")
}

/// Address and user of a config, as the password remembers them.
pub fn account(cfg: &Config) -> (&str, &str) {
    (cfg.offsite.url.as_deref().unwrap_or_default(), cfg.offsite.user.as_deref().unwrap_or_default())
}

fn password((url, user): (&str, &str)) -> Option<String> {
    read::<Vec<Secret>>("password.json").into_iter().find(|s| s.url == url && s.user == user).map(|s| s.password)
}

pub fn has_password(of: (&str, &str)) -> bool {
    password(of).is_some()
}

/// `active`: the account of the confirmed config. It keeps its password while a new server is only in the draft, which may never be confirmed.
pub fn set_password((url, user): (&str, &str), password: &str, active: (&str, &str)) -> Result<(), String> {
    let mut all: Vec<Secret> = read("password.json");
    all.retain(|s| (&*s.url, &*s.user) == active && active != (url, user));
    if !password.is_empty() {
        all.push(Secret { url: url.into(), user: user.into(), password: password.into() });
    }
    save("password.json", &all)
}

/// What keeps the copies from leaving, if anything.
pub fn missing(cfg: &Config) -> Option<&'static str> {
    let to = account(cfg);
    if cfg.offsite.recipient.is_none() { Some("Nella configurazione confermata manca la chiave pubblica") }
    else if to.0.is_empty() { Some("Nella configurazione confermata manca l'indirizzo") }
    else if !to.1.is_empty() && !has_password(to) { Some("Manca la password per questo indirizzo e questo utente") }
    else { None }
}

/// The last time the clock showed this minute of the day.
fn latest(at: u16, now: u64) -> u64 {
    let ago = (sys::weekday_minute(now).1 + 1440 - at) % 1440;
    (now / 60).saturating_sub(ago.into()) * 60
}

fn stamp(cfg: &Config) -> String {
    audit::sha256(password(account(cfg)).unwrap_or_default().as_bytes())
}

/// Whether the saved config is not up there yet, or today's copy is still to be made.
pub fn due(cfg: &Config) -> bool {
    if missing(cfg).is_some() {
        return false;
    }
    let (l, now) = (last(), sys::now());
    if l.sha != audit::sha256(cfg.text().as_bytes()) || l.password != stamp(cfg) {
        return true;
    }
    match l.error {
        // Less and less often, at most every five hours or so.
        Some(_) => !(l.tried..l.tried + (300 << l.fails.saturating_sub(1).min(6))).contains(&now),
        None => !l.good.is_some_and(|t| (latest(cfg.offsite.at, now)..=now).contains(&t)),
    }
}

pub fn encrypt(cfg: &Config, key: &Recipient) -> Result<Vec<u8>, String> {
    let out = sys::output(&["age", "-r", key], &cfg.text(), Duration::from_secs(30))?;
    if !out.status.success() || !out.stdout.starts_with(b"age-encryption.org/") {
        return Err(format!("age non ha cifrato la copia: {}", String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>()));
    }
    Ok(out.stdout)
}

/// slopwall-2026-12-29-130509.json.age: with the time, so that no copy takes the place of an older one.
pub fn name() -> String {
    let d = sys::date(sys::now());
    format!("slopwall-{}-{}-{}-{}.json.age", &d[6..10], &d[3..5], &d[..2], d[11..].replace(':', ""))
}

/// Uploads now. It waits for the network: never call it with the engine locked.
pub fn run(cfg: &Config) -> Result<String, String> {
    if let Some(why) = missing(cfg) {
        return Err(why.into());
    }
    let mut l = Last { sha: audit::sha256(cfg.text().as_bytes()), tried: sys::now(), password: stamp(cfg), ..last() };
    // Written before it starts: what takes this program down must not do it again right after the restart.
    (l.error, l.fails) = (Some("L'invio non è arrivato in fondo".into()), l.fails + 1);
    save("last.json", &l)?;
    let name = name();
    let done = encrypt(cfg, cfg.offsite.recipient.as_ref().unwrap()).and_then(|body| put(account(cfg), &name, &body));
    match &done {
        Ok(()) => (l.good, l.name, l.error, l.fails) = (Some(l.tried), name.clone(), None, 0),
        Err(e) => l.error = Some(e.clone()),
    }
    save("last.json", &l)?;
    done.map(|()| format!("Caricata {name}"))
}

fn put(to: (&str, &str), name: &str, body: &[u8]) -> Result<(), String> {
    let failed = |e: ureq::Error| match e {
        ureq::Error::Timeout(_) => "Il server non ha risposto in tempo".to_string(),
        e => format!("Caricamento non riuscito: {e}"),
    };
    // The usual variable for a certificate authority of one's own. Without it: the public ones that are in the binary.
    let tls = match env::var_os("SSL_CERT_FILE") {
        Some(file) => {
            let pem = fs::read(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let certs: Vec<_> = parse_pem(&pem).filter_map(|i| if let Ok(PemItem::Certificate(c)) = i { Some(c) } else { None }).collect();
            TlsConfig::builder().root_certs(RootCerts::new_with_certs(&certs)).build()
        }
        None => TlsConfig::default(),
    };
    let mut req = ureq::put(format!("{}/{name}", to.0.trim_end_matches('/'))).config()
        .https_only(true).tls_config(tls).http_status_as_error(false)
        // A redirect would carry the password to another host.
        .max_redirects(0).max_redirects_will_error(false)
        .timeout_connect(Some(Duration::from_secs(10))).timeout_global(Some(Duration::from_secs(120)))
        .build().header("Content-Type", "application/octet-stream");
    if let Some(password) = password(to) {
        req = req.header("Authorization", format!("Basic {}", BASE64_STANDARD.encode(format!("{}:{password}", to.1))));
    }
    match req.send(body).map_err(failed)?.status().as_u16() {
        200 | 201 | 204 => Ok(()),
        n => Err(format!("Il server ha risposto con l'errore {n}{}", match n {
            300..=399 => ": l'indirizzo porta altrove, scrivi quello definitivo",
            401 | 403 => ": utente o password non vanno bene, o lì non può scrivere",
            404 | 405 | 409 => ": la cartella non esiste, o l'indirizzo non è di una cartella WebDAV",
            507 => ": lo spazio è finito",
            _ => "",
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_time_of_an_hour() {
        let now = 1_798_000_000;
        let minute = sys::weekday_minute(now).1;
        assert_eq!(latest(minute, now), now / 60 * 60);
        assert_eq!(latest((minute + 1439) % 1440, now), now / 60 * 60 - 60);
        assert_eq!(latest((minute + 1) % 1440, now), now / 60 * 60 - 1439 * 60);
    }
}
