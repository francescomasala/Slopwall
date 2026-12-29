//! Load, apply, confirm, roll back. Rules nobody confirms go away.
use crate::{config::{Config, Draft, Settings}, nft};
use serde_json::{Value, json};
use std::{env, fs, io::{self, Write}, path::PathBuf, sync::{Arc, Mutex, MutexGuard}, thread, time::{Duration, Instant}};

pub fn state_dir() -> PathBuf {
    env::var_os("STATE_DIRECTORY").unwrap_or("/var/lib/slopwall".into()).into()
}

pub fn socket() -> PathBuf {
    PathBuf::from(env::var_os("RUNTIME_DIRECTORY").unwrap_or("/run/slopwall".into())).join("gui.sock")
}

fn saved() -> Result<Config, String> {
    let json = match fs::read(state_dir().join("config.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Config::default()),
        r => r.map_err(|e| e.to_string())?,
    };
    serde_json::from_slice::<Draft>(&json).map_err(|e| e.to_string())?.check()
}

/// Puts the saved rules in the kernel. If they are unusable the defaults go in: never boot without a firewall.
/// The second value says what was wrong with them.
pub fn load(s: &Settings) -> Result<(Config, Option<String>), String> {
    match saved().and_then(|cfg| nft::activate(&cfg, s).map(|()| cfg)) {
        Ok(cfg) => Ok((cfg, None)),
        Err(e) => {
            eprintln!("saved config unusable, loading the defaults: {e}");
            nft::activate(&Config::default(), s)?;
            Ok((Config::default(), Some(e)))
        }
    }
}

pub struct Engine {
    pub settings: Settings,
    confirm: Duration,
    state: Mutex<State>,
}

struct State {
    active: Config,
    pending: Option<Pending>,
    applies: u64,
}

struct Pending {
    cfg: Config,
    until: Instant,
    id: u64,
}

impl Engine {
    /// Also reloads the saved rules, so unconfirmed ones never survive a crash.
    pub fn start(settings: Settings) -> Result<Arc<Self>, String> {
        let (active, _) = load(&settings)?;
        let confirm = Duration::from_secs(env::var("SLOPWALL_CONFIRM_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
        Ok(Arc::new(Engine { settings, confirm, state: Mutex::new(State { active, pending: None, applies: 0 }) }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn apply(self: &Arc<Self>, draft: &Draft) -> Result<(), String> {
        let cfg = draft.check()?;
        let mut st = self.lock();
        nft::activate(&cfg, &self.settings)?;
        st.applies += 1;
        let id = st.applies;
        st.pending = Some(Pending { cfg, until: Instant::now() + self.confirm, id });
        let me = self.clone();
        thread::spawn(move || {
            thread::sleep(me.confirm);
            me.rollback(Some(id));
        });
        Ok(())
    }

    pub fn confirm(&self) -> Result<(), String> {
        let mut st = self.lock();
        let Some(p) = &st.pending else {
            return Err("Tempo scaduto: sono tornate le regole di prima".into());
        };
        save(&serde_json::to_string_pretty(&Draft::from(&p.cfg)).unwrap()).map_err(|e| format!("Configurazione non salvata: {e}"))?;
        st.active = st.pending.take().unwrap().cfg;
        Ok(())
    }

    /// `only`: the timer of an older apply must not touch a newer one.
    pub fn rollback(&self, only: Option<u64>) {
        let mut st = self.lock();
        if st.pending.as_ref().is_some_and(|p| only.is_none_or(|id| id == p.id)) {
            if let Err(e) = nft::activate(&st.active, &self.settings) {
                eprintln!("rollback failed, restarting: {e}");
                std::process::exit(1); // systemd then loads the saved rules
            }
            st.pending = None;
        }
    }

    pub fn status(&self) -> Result<Value, String> {
        let s = &self.settings;
        let mut ifaces = vec![];
        for i in nft::run_json(&["ip", "-j", "-s", "addr"])?.as_array().into_iter().flatten() {
            let name = i["ifname"].as_str().unwrap_or_default();
            if name == "lo" {
                continue;
            }
            let role = [("wan", &s.wan), ("lan", &s.lan), ("mgmt", &s.mgmt)].into_iter().find(|(_, i)| i.to_string() == name).map_or("", |r| r.0);
            let addr: Vec<_> = i["addr_info"].as_array().into_iter().flatten().filter(|a| a["family"] == "inet")
                .map(|a| format!("{}/{}", a["local"].as_str().unwrap_or_default(), a["prefixlen"])).collect();
            ifaces.push(json!({"name": name, "up": i["operstate"] == "UP", "role": role, "addr": addr,
                "rx": i["stats64"]["rx"]["bytes"], "tx": i["stats64"]["tx"]["bytes"]}));
        }
        let leases: Vec<_> = fs::read_to_string(&s.leases).unwrap_or_default().lines()
            .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
                [first, mac, ip, name, ..] if first != "duid" => Some(json!({"mac": mac, "ip": ip, "name": if name == "*" { "" } else { name }})),
                _ => None,
            }).collect();
        let conns: u64 = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count").ok().and_then(|n| n.trim().parse().ok()).unwrap_or(0);
        let hits = nft::hits()?;
        let st = self.lock();
        let cfg = Draft::from(st.pending.as_ref().map_or(&st.active, |p| &p.cfg));
        let pending = st.pending.as_ref().map(|p| p.until.saturating_duration_since(Instant::now()).as_secs_f32().round());
        Ok(json!({"config": cfg, "pending": pending, "ifaces": ifaces, "hits": hits, "leases": leases, "conns": conns}))
    }
}

/// Old file or new file, never half a file, not even after a power cut.
fn save(json: &str) -> io::Result<()> {
    let dir = state_dir();
    let mut tmp = fs::File::create(dir.join("config.tmp"))?;
    tmp.write_all(json.as_bytes())?;
    tmp.sync_all()?;
    fs::rename(dir.join("config.tmp"), dir.join("config.json"))?;
    fs::File::open(dir)?.sync_all()
}
