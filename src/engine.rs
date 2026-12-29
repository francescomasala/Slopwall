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
    draft: Draft,
    /// Counts the changes that did not come from the GUI, so that a page can tell that it is stale.
    proposals: u64,
    broken: Option<String>,
}

/// What a page shows.
pub struct View {
    pub active: Draft,
    pub running: Draft,
    pub draft: Draft,
    pub proposals: u64,
    /// Id and seconds left of the rules that wait for a confirm.
    pub pending: Option<(u64, u64)>,
    /// Why the saved config was unusable.
    pub broken: Option<String>,
}

struct Pending {
    cfg: Config,
    until: Instant,
    id: u64,
}

impl Engine {
    /// Also reloads the saved rules, so unconfirmed ones never survive a crash.
    pub fn start(settings: Settings) -> Result<Arc<Self>, String> {
        let (active, broken) = load(&settings)?;
        let confirm = Duration::from_secs(env::var("SLOPWALL_CONFIRM_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
        Ok(Arc::new(Engine { settings, confirm, state: Mutex::new(State { draft: Draft::from(&active), active, pending: None, applies: 0, proposals: 0, broken }) }))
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
        st.draft = Draft::from(&cfg);
        st.pending = Some(Pending { cfg, until: Instant::now() + self.confirm, id });
        let me = self.clone();
        thread::spawn(move || {
            thread::sleep(me.confirm);
            me.rollback(Some(id));
        });
        Ok(())
    }

    /// `only`: the id of the rules a person saw, or the timer that ran out. Newer rules are not theirs to decide on.
    pub fn confirm(&self, only: Option<u64>) -> Result<(), String> {
        let mut st = self.lock();
        let Some(p) = &st.pending else {
            return Err("Tempo scaduto: sono tornate le regole di prima".into());
        };
        if only.is_some_and(|id| id != p.id) {
            return Err("Nel frattempo sono state applicate altre regole: guardale, poi conferma".into());
        }
        // Someone may have run `slopwall load` in the meantime.
        nft::activate(&p.cfg, &self.settings)?;
        save(&serde_json::to_string_pretty(&Draft::from(&p.cfg)).unwrap()).map_err(|e| format!("Configurazione non salvata: {e}"))?;
        st.active = st.pending.take().unwrap().cfg;
        st.broken = None;
        Ok(())
    }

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

    /// From MCP or the agent. It never touches the running rules.
    pub fn propose(&self, draft: &Draft) -> Result<(), String> {
        let draft = Draft::from(&draft.check()?);
        let mut st = self.lock();
        st.draft = draft;
        st.proposals += 1;
        Ok(())
    }

    /// From the GUI. False if a proposal arrived after the page was drawn: neither version may vanish silently.
    pub fn edit(&self, draft: &Draft, proposals: u64) -> bool {
        let mut st = self.lock();
        let fresh = st.proposals == proposals;
        if fresh {
            st.draft = draft.clone();
        }
        fresh
    }

    pub fn view(&self) -> View {
        let st = self.lock();
        let active = Draft::from(&st.active);
        View {
            running: st.pending.as_ref().map_or(active.clone(), |p| Draft::from(&p.cfg)),
            active,
            draft: st.draft.clone(),
            proposals: st.proposals,
            pending: st.pending.as_ref().map(|p| (p.id, p.until.saturating_duration_since(Instant::now()).as_secs_f32().round() as u64)),
            broken: st.broken.clone(),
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
        let conns: u64 = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count").ok().and_then(|n| n.trim().parse().ok()).unwrap_or(0);
        let v = self.view();
        Ok(json!({"config": v.running, "draft": v.draft, "pending": v.pending.map(|p| p.1), "ifaces": ifaces, "hits": nft::hits()?, "leases": self.leases(), "conns": conns}))
    }

    /// The names are written by the devices: untrusted text, not always UTF-8.
    pub fn leases(&self) -> Vec<Value> {
        String::from_utf8_lossy(&fs::read(&self.settings.leases).unwrap_or_default()).lines()
            .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
                [first, mac, ip, name, ..] if first != "duid" => Some(json!({"mac": mac, "ip": ip, "name": if name == "*" { "" } else { name }})),
                _ => None,
            }).collect()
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
