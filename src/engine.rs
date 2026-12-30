//! Load, apply, confirm, roll back. Rules nobody confirms go away.
use crate::{audit, config::{Config, Settings, read}, dns, failover, health, ipsec, ipv6, jobs, net, nflog, nft, notify, routing, shaper, sys, suricata, syslog, wireguard};
use serde_json::{Value, json};
use std::{env, fs, io, path::PathBuf, sync::{Arc, Mutex, MutexGuard}, thread, time::{Duration, Instant}};

pub fn state_dir() -> PathBuf {
    env::var_os("STATE_DIRECTORY").unwrap_or("/var/lib/slopwall".into()).into()
}

pub fn socket() -> PathBuf {
    PathBuf::from(env::var_os("RUNTIME_DIRECTORY").unwrap_or("/run/slopwall".into())).join("gui.sock")
}

fn saved(s: &Settings) -> Result<Config, String> {
    let given = match fs::read(state_dir().join("config.json")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return initial(s),
        r => read(&r.map_err(|e| e.to_string())?)?,
    };
    let cfg = Config::new(&given)?;
    cfg.fits(s).map(|()| cfg)
}

/// What runs until someone confirms something.
pub fn initial(s: &Settings) -> Result<Config, String> {
    let cfg = Config::new(&s.initial.clone().into())?;
    cfg.fits(s).map(|()| cfg)
}

/// Puts the saved rules in the kernel. If they are unusable the defaults go in: never boot without a firewall.
/// The second value says what was wrong with them. The rest of the config needs the network: the daemon brings it up.
pub fn load(s: &Settings) -> Result<(Config, Option<String>), String> {
    let up = |cfg: Config| nft::activate(&cfg, s).map(|()| cfg);
    let (cfg, broken) = match saved(s).and_then(up) {
        Ok(cfg) => (cfg, None),
        Err(e) => {
            eprintln!("saved config unusable, loading the defaults: {e}");
            (initial(s).and_then(up).or_else(|_| up(Config::default()))?, Some(e))
        }
    };
    if let Err(e) = dns::write(&cfg, s) {
        eprintln!("dns: {e}");
    }
    Ok((cfg, broken))
}

/// Everything besides the rules. Each one brings Linux to what the config says, does nothing when it is already there,
/// and may be called at any time: interfaces come and go.
type Part = (&'static str, fn(&Config, &Settings) -> Result<(), String>);
const PARTS: &[Part] = &[("WireGuard", wireguard::activate), ("Interfacce", net::activate), ("WAN di riserva", failover::activate), ("IPv6", ipv6::activate), ("IPsec", ipsec::activate), ("Routing", routing::activate), ("Shaper", shaper::activate), ("DNS e DHCP", dns::activate),
    ("Log remoto", syslog::activate), ("Registro del firewall", nflog::activate), ("Suricata", suricata::activate)];

fn parts(cfg: &Config, s: &Settings) -> Vec<String> {
    PARTS.iter().filter_map(|(name, f)| f(cfg, s).err().map(|e| format!("{name}: {e}"))).collect()
}

/// The same for a new config. Gives back the problems that are still there, and stops at one that is not among them.
/// An earlier part may need what a later one gives up, like the route of a site that moves from IPsec to WireGuard: so there is a
/// second round. Not after a command that hangs: until this ends nobody can confirm, and nothing rolls back.
fn settle(cfg: &Config, s: &Settings, known: &[String]) -> Result<Vec<String>, String> {
    let start = Instant::now();
    for last in [false, true] {
        let (mut found, mut again) = (vec![], false);
        for (name, part) in PARTS {
            let Err(e) = part(cfg, s) else { continue };
            let e = format!("{name}: {e}");
            if !known.contains(&e) {
                if last || start.elapsed() > Duration::from_secs(3) { return Err(e) }
                again = true;
            }
            found.push(e);
        }
        if !again { return Ok(found) }
    }
    unreachable!("the last round has no other end")
}

pub struct Engine {
    pub settings: Settings,
    confirm: Duration,
    state: Mutex<State>,
}

struct State {
    active: Config,
    pending: Option<Pending>,
    /// Id of the last apply. It starts from the clock: a page may outlive a restart, and must not confirm the rules of another run.
    applies: u64,
    draft: Config,
    broken: Option<String>,
    problems: Vec<String>,
    schedules: Vec<bool>,
}

struct Pending {
    cfg: Config,
    until: Instant,
    id: u64,
    by: String,
    note: String,
}

/// What a page shows.
pub struct View {
    pub active: Config,
    pub running: Config,
    pub draft: Config,
    /// Id, seconds left and author of the rules that wait for a confirm.
    pub pending: Option<(u64, u64, String)>,
    /// Why the saved config was unusable.
    pub broken: Option<String>,
    /// Parts of the running config that Linux did not take.
    pub problems: Vec<String>,
}

/// Short fingerprint of a piece of config: tells whether what a person saw is still what is there.
pub fn tag(v: &Value) -> String {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut h = DefaultHasher::new();
    v.to_string().hash(&mut h);
    format!("{:016x}", h.finish())
}

impl State {
    fn running(&self) -> &Config {
        self.pending.as_ref().map_or(&self.active, |p| &p.cfg)
    }

    /// `seen`: the tag of the draft the person was looking at.
    fn unchanged(&self, seen: &str) -> Result<(), String> {
        if seen == tag(&self.draft.json) { Ok(()) } else { Err("La bozza è cambiata mentre guardavi: ricontrolla cosa cambia, poi decidi".into()) }
    }
}

impl Engine {
    /// Also reloads the saved rules, so unconfirmed ones never survive a crash.
    pub fn start(settings: Settings) -> Result<Arc<Self>, String> {
        let (active, broken) = load(&settings)?;
        let factory = broken.is_some() || !state_dir().join("config.json").exists();
        let confirm = Duration::from_secs(env::var("SLOPWALL_CONFIRM_SECONDS").ok().and_then(|v| v.parse().ok()).unwrap_or(60));
        let problems = parts(&active, &settings);
        // No schedules yet: one may have changed since the rules went in, so the first round loads them again.
        let e = Arc::new(Engine { settings, confirm, state: Mutex::new(State { draft: active.clone(), active, pending: None, applies: sys::now() * 1000, broken, problems, schedules: vec![] }) });
        audit::log("sistema", if factory { "Servizio avviato, regole di fabbrica caricate" } else { "Servizio avviato, regole salvate caricate" });
        health::start();
        failover::start(&e);
        let me = e.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(15));
            me.tend();
            jobs::tick(&me);
            notify::tick(&me);
        });
        Ok(e)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Schedules that start or end, interfaces that came back.
    fn tend(&self) {
        let mut st = self.lock();
        let now = nft::schedules(st.running());
        let mut gone = None;
        // A `nft flush ruleset` by someone else takes our rules away too, and whoever takes over Suricata may slip one in.
        let intact = nft::intact();
        if now != st.schedules || !intact {
            match nft::activate(st.running(), &self.settings) {
                Ok(()) => {
                    st.schedules = now;
                    if !intact { audit::log("sistema", "Le regole nel kernel non erano più quelle della configurazione: rimesse a posto") }
                }
                Err(e) => gone = Some(format!("Regole non caricate: {e}")),
            }
        }
        st.problems = parts(st.running(), &self.settings);
        st.problems.extend(gone);
        st.problems.extend(failover::trouble());
        let lost = routing::trouble(st.running(), &self.settings);
        st.problems.extend(lost);
        let six = ipv6::trouble(st.running(), &self.settings);
        st.problems.extend(six);
        if let Some(left) = health::disk().map(|(used, whole)| whole - used).filter(|left| *left < health::ROOM) {
            st.problems.push(format!("Disco quasi pieno: restano {} MB. Quando finiscono non si può più confermare niente", (left / 1e6) as u64));
        }
    }

    /// Loads the running rules again, for lists that were just downloaded.
    pub fn refresh(&self) -> Result<(), String> {
        nft::activate(self.lock().running(), &self.settings)
    }

    /// The same for DNS blocklists. The lock keeps it from running next to the one in `tend`.
    pub fn refresh_dns(&self) -> Result<(), String> {
        dns::activate(self.lock().running(), &self.settings)
    }

    pub fn refresh_wan(&self) -> Result<(), String> {
        let st = self.lock();
        failover::activate(st.running(), &self.settings).and(ipv6::activate(st.running(), &self.settings))
    }

    pub fn refresh_suricata(&self) -> Result<(), String> {
        suricata::activate(self.lock().running(), &self.settings)
    }

    /// Changes the draft. Whatever `f` does, the result has to be a valid config.
    pub fn change<R>(&self, f: impl FnOnce(&mut Value) -> Result<R, String>) -> Result<R, String> {
        let mut st = self.lock();
        let mut json = st.draft.json.clone();
        let r = f(&mut json)?;
        let cfg = Config::new(&json)?;
        cfg.fits(&self.settings)?;
        st.draft = cfg;
        Ok(r)
    }

    pub fn discard(&self, seen: &str) -> Result<(), String> {
        let mut st = self.lock();
        st.unchanged(seen)?;
        st.draft = st.running().clone();
        Ok(())
    }

    /// From MCP or the agent: the sections it names, whole. It never touches the running rules.
    pub fn propose(&self, who: &str, given: &Value) -> Result<(), String> {
        let sections = given.as_object().ok_or("Configurazione: serve un oggetto JSON")?;
        self.change(|draft| {
            for (k, v) in sections {
                draft[k] = v.clone();
            }
            Ok(())
        })?;
        audit::log(who, &format!("Bozza proposta: {}", sections.keys().cloned().collect::<Vec<_>>().join(", ")));
        Ok(())
    }

    pub fn apply(self: &Arc<Self>, who: &str, note: &str, seen: &str) -> Result<(), String> {
        let mut st = self.lock();
        st.unchanged(seen)?;
        let cfg = st.draft.clone();
        cfg.fits(&self.settings)?;
        suricata::consider(&cfg, st.running())?;
        // Read before the rules go in: one that changes from here on is for the next round of `tend`.
        let schedules = nft::schedules(&cfg);
        nft::activate(&cfg, &self.settings)?;
        // What did not work before is no reason to refuse: this may be the way out, or have nothing to do with it.
        let known = settle(&cfg, &self.settings, &st.problems).inspect_err(|_| self.back_to(st.running()))?;
        st.applies += 1;
        let id = st.applies;
        (st.schedules, st.problems) = (schedules, known);
        let note: String = note.trim().chars().filter(|c| !c.is_control()).take(200).collect();
        audit::log(who, &format!("Applicata la bozza in prova{}{note}", if note.is_empty() { "" } else { ": " }));
        st.pending = Some(Pending { cfg, until: Instant::now() + self.confirm, id, by: who.into(), note });
        // Without the note: free text stays here.
        notify::event("apply", format!("Regole applicate in prova da {who}"));
        let me = self.clone();
        thread::spawn(move || {
            thread::sleep(me.confirm);
            me.rollback("sistema", Some(id));
        });
        Ok(())
    }

    /// Without it nobody knows what the kernel is doing: systemd then restarts us with the saved rules.
    fn back_to(&self, cfg: &Config) {
        if let Err(e) = nft::activate(cfg, &self.settings) {
            eprintln!("rollback failed, restarting: {e}");
            std::process::exit(1);
        }
        for e in parts(cfg, &self.settings) {
            eprintln!("rollback: {e}");
        }
    }

    /// `only`: the id of the rules a person saw, or the timer that ran out. Newer rules are not theirs to decide on.
    pub fn confirm(&self, who: &str, only: Option<u64>) -> Result<(), String> {
        let mut st = self.lock();
        let Some(p) = &st.pending else {
            return Err("Tempo scaduto: sono tornate le regole di prima".into());
        };
        if only.is_some_and(|id| id != p.id) {
            return Err("Nel frattempo sono state applicate altre regole: guardale, poi conferma".into());
        }
        if st.active.four_eyes && p.by == who {
            return Err(format!("Quattro occhi: ha applicato {who}, quindi deve confermare un altro utente"));
        }
        // Someone may have run `slopwall load` in the meantime.
        nft::activate(&p.cfg, &self.settings)?;
        let text = p.cfg.text();
        let file = state_dir().join("config.json");
        let before = fs::read(&file);
        if let Err(e) = sys::save(&file, text.as_bytes()) {
            // The new file may be in place already, and the next boot would load what is about to be rolled back.
            let _ = match before {
                Ok(old) => sys::save(&file, &old),
                Err(e) if e.kind() == io::ErrorKind::NotFound => fs::remove_file(&file),
                Err(e) => Err(e),
            };
            return Err(format!("Configurazione non salvata: {e}"));
        }
        audit::saved(who, &p.note, &text);
        st.active = st.pending.take().unwrap().cfg;
        st.broken = None;
        Ok(())
    }

    pub fn rollback(&self, who: &str, only: Option<u64>) {
        let mut st = self.lock();
        if st.pending.as_ref().is_some_and(|p| only.is_none_or(|id| id == p.id)) {
            st.schedules = nft::schedules(&st.active);
            self.back_to(&st.active);
            st.pending = None;
            audit::log(who, "Tornate le regole di prima");
            // By hand it is no news to anybody.
            if who == "sistema" { notify::event("rollback", "Nessuno ha confermato: tornate le regole di prima".into()) }
        }
    }

    pub fn view(&self) -> View {
        let st = self.lock();
        View {
            running: st.running().clone(),
            active: st.active.clone(),
            draft: st.draft.clone(),
            pending: st.pending.as_ref().map(|p| (p.id, p.until.saturating_duration_since(Instant::now()).as_secs_f32().round() as u64, p.by.clone())),
            broken: st.broken.clone(),
            problems: st.problems.clone(),
        }
    }

    /// Who touched the traps in the last hour, newest first.
    pub fn alerts() -> Vec<Value> {
        let ages = |set: &str| nft::elements(set).into_iter().map(|(v, left)| (v, 3600u64.saturating_sub(left))).collect::<Vec<_>>();
        let mut alerts: Vec<_> = ages("honeypot").into_iter().chain(ages("honeypot6")).map(|(v, ago)| json!({"ip": v["concat"][0], "port": v["concat"][1], "ago": ago})).collect();
        alerts.extend(ages("scanner").into_iter().chain(ages("scanner6")).map(|(ip, ago)| json!({"ip": ip, "port": null, "ago": ago})));
        alerts.sort_by_key(|a| a["ago"].as_u64());
        alerts
    }

    pub fn status(&self) -> Result<Value, String> {
        let v = self.view();
        let banned: Vec<_> = nft::banned().into_iter().map(|(ip, secs)| json!({"ip": ip, "secs": secs})).collect();
        Ok(json!({"config": v.running.json, "draft": v.draft.json, "pending": v.pending.map(|p| p.1), "ifaces": self.ifaces(&v.running)?, "hits": nft::hits()?,
            "leases": self.leases(), "conns": conns(), "banned": banned, "alerts": Self::alerts(), "problems": v.problems}))
    }

    pub fn ifaces(&self, cfg: &Config) -> Result<Vec<Value>, String> {
        let s = &self.settings;
        let mut roles = vec![("wan".to_string(), s.wan.to_string()), ("mgmt".into(), s.mgmt.to_string())];
        // A name with a space: no network can have it.
        roles.extend(cfg.spare().map(|w| ("wan 2".into(), w.to_string())));
        roles.extend(cfg.inside(s).into_iter().map(|(name, dev, _)| (name, dev)));
        roles.extend(cfg.tunnels());
        let mut found = vec![];
        for i in sys::json(&["ip", "-j", "-s", "addr"])?.as_array().into_iter().flatten() {
            let name = i["ifname"].as_str().unwrap_or_default();
            if name == "lo" {
                continue;
            }
            let role = roles.iter().find(|r| r.1 == name).map_or("", |r| &r.0);
            let addr: Vec<_> = i["addr_info"].as_array().into_iter().flatten().filter(|a| a["family"] == "inet" || a["scope"] == "global")
                .map(|a| format!("{}/{}", a["local"].as_str().unwrap_or_default(), a["prefixlen"])).collect();
            // WireGuard links have no carrier and call themselves UNKNOWN.
            let up = i["operstate"] == "UP" || i["operstate"] == "UNKNOWN" && i["flags"].as_array().is_some_and(|f| f.iter().any(|f| f == "LOWER_UP"));
            found.push(json!({"name": name, "up": up, "role": role, "addr": addr, "mac": i["address"], "mtu": i["mtu"],
                "rx": i["stats64"]["rx"]["bytes"], "tx": i["stats64"]["tx"]["bytes"], "errors": i["stats64"]["rx"]["errors"], "dropped": i["stats64"]["rx"]["dropped"]}));
        }
        Ok(found)
    }

    /// The names are written by the devices: untrusted text, not always UTF-8.
    pub fn leases(&self) -> Vec<Value> {
        sys::glance(self.settings.leases.as_ref(), 10_000_000).lines()
            .filter_map(|l| match l.split_whitespace().collect::<Vec<_>>()[..] {
                [until, mac, ip, name, ..] if until != "duid" => Some(json!({"mac": mac, "ip": ip, "name": if name == "*" { "" } else { name }, "until": until.parse::<u64>().unwrap_or(0)})),
                _ => None,
            }).collect()
    }
}

pub fn conns() -> u64 {
    fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count").ok().and_then(|n| n.trim().parse().ok()).unwrap_or(0)
}
