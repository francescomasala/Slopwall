//! Rule collections for Suricata: which ones exist, how they are downloaded and turned into one file.
//! The downloads sit next to the other lists, as they came. `compile` reads them again every time something changed.
use crate::{config::{Config, Ids, OnMatch}, engine::state_dir, lists, suricata, sys};
use flate2::read::MultiGzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, HashMap, HashSet}, fs, io::Read, path::PathBuf, sync::Mutex};

const MAX_BYTES: u64 = 60_000_000;
/// All the files of an archive together: the largest one that exists holds 70 MB.
const MAX_UNPACKED: u64 = 250_000_000;
const OWN: &str = include_str!("../rules/slopwall.rules");

pub struct Source {
    pub name: &'static str,
    pub url: &'static str,
    pub license: &'static str,
    pub about: &'static str,
}

/// The free ones that work with Suricata 7 and 8.
pub const CATALOG: &[Source] = &[
    Source { name: "ET Open", url: "https://rules.emergingthreats.net/open/suricata-8.0.7/emerging.rules.tar.gz", license: "MIT", about: "La raccolta generale più usata: malware, exploit, scansioni, server di comando. 53.000 regole" },
    Source { name: "PAW Patrules", url: "https://rules.pawpatrules.fr/suricata/paw-patrules.tar.gz", license: "CC-BY-SA-4.0", about: "Browser vecchi, strumenti di attacco, domini sospetti, phishing, Tor. 21.000 regole" },
    Source { name: "Antiphishing", url: "https://raw.githubusercontent.com/julioliraup/Antiphishing/refs/heads/main/antiphishing.tar.gz", license: "GPL-3.0", about: "Indirizzi e domini di phishing, rifatta ogni giorno. 57.000 regole" },
    Source { name: "malware-filter: phishing", url: "https://malware-filter.gitlab.io/malware-filter/phishing-filter-suricata.rules", license: "CC-BY-SA-4.0", about: "Siti di phishing da OpenPhish, PhishTank e IPThreat, rifatta due volte al giorno. 38.000 regole" },
    Source { name: "malware-filter: botnet", url: "https://malware-filter.gitlab.io/malware-filter/botnet-filter-suricata.rules", license: "CC0-1.0, MIT", about: "Indirizzi IP di botnet da una decina di elenchi, rifatta due volte al giorno. 54.000 regole" },
    Source { name: "abuse.ch SSLBL: certificati", url: "https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.tar.gz", license: "CC0-1.0", about: "Certificati TLS usati dai server di comando dei malware. 11.000 regole" },
    Source { name: "abuse.ch SSLBL: JA3", url: "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.tar.gz", license: "CC0-1.0", about: "Impronte TLS di malware. Può scambiare un programma innocuo per uno cattivo" },
    Source { name: "abuse.ch Feodo Tracker", url: "https://feodotracker.abuse.ch/downloads/feodotracker.tar.gz", license: "CC0-1.0", about: "Server di comando di Emotet, QakBot e simili ancora attivi: pochi, ma sicuri" },
    Source { name: "IPFire DBL", url: "https://dbl.ipfire.org/lists/suricata.tar.gz", license: "CC-BY-SA-4.0", about: "Siti per categoria: malware, phishing, pubblicità, azzardo, porno, social, VPN. Avvisa anche per i siti normali" },
    Source { name: "PT Open", url: "https://ptrules.com/files/ptopen.rules.tar.gz", license: "MIT", about: "Attacchi, strumenti e malware, dal gruppo di ricerca di Positive Technologies" },
    Source { name: "Stamus: movimenti laterali", url: "https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz", license: "GPL-3.0", about: "Chi passa da un PC Windows all'altro via SMB e DCERPC. Serve se guardi anche le reti interne" },
    Source { name: "Travis Green: hunting", url: "https://github.com/travisbgreen/hunting-rules/archive/refs/heads/master.tar.gz", license: "GPL-3.0", about: "Indizi da controllare a mano: estensioni del browser, domini strani, dati personali. Rumorosa" },
    Source { name: "Quadrant", url: "https://raw.githubusercontent.com/quadrantsec/suricata-rules/main/quadrant-suricata.rules", license: "GPL-2.0", about: "Log4j, exploit recenti e strumenti di attacco" },
    Source { name: "OISF Traffic ID", url: "https://openinfosecfoundation.org/rules/trafficid/trafficid.rules", license: "MIT", about: "Riconosce i servizi più comuni nel traffico TLS. Non è un allarme, è un'etichetta" },
    Source { name: "Nmap", url: "https://raw.githubusercontent.com/aleksibovellan/opnsense-suricata-nmaps/main/local.rules", license: "MIT", about: "Scansioni fatte con Nmap, anche quelle lente" },
    Source { name: "The Hunters Ledger", url: "https://the-hunters-ledger.com/feeds/suricata/hunters-ledger.rules", license: "CC-BY-4.0", about: "Campagne di malware analizzate di recente" },
    Source { name: "Echap: stalkerware", url: "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/suricata.rules", license: "CC-BY-4.0", about: "Telefoni con un'app spia che chiama casa" },
    Source { name: "OffSeq Mirage", url: "https://feeds.offseq.com/mirage-feed/latest/suricata/mirage.tar.gz", license: "CC-BY-4.0", about: "Indirizzi, percorsi e programmi visti da una rete di honeypot" },
    Source { name: "Pb-22", url: "https://raw.githubusercontent.com/Pb-22/Network_Detections/main/feed/suricata/pb22.rules", license: "BSD-3-Clause", about: "Poche regole, ognuna provata con una cattura vera" },
    Source { name: "Etnetera", url: "https://security.etnetera.cz/feeds/etn_aggressive.rules", license: "MIT", about: "Indirizzi IP aggressivi visti da Etnetera" },
    Source { name: "CGTI Lite", url: "https://github.com/Senturkselim/CGTI-for-OpenClaw/archive/refs/heads/main.tar.gz", license: "AGPL-3.0", about: "Minacce agli agenti AI: skill cattive, MCP esposti, furto di dati" },
    Source { name: "Daffainfo: web", url: "https://github.com/daffainfo/suricata-rules/archive/refs/heads/main.tar.gz", license: "Apache-2.0", about: "Attacchi contro applicazioni web note, per CVE e per prodotto" },
    Source { name: "OPNsense: social", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.social_media.rules", license: "BSD-2-Clause", about: "Riconosce i social network. Con «Blocca» li chiude" },
    Source { name: "OPNsense: messaggi", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.messaging.rules", license: "BSD-2-Clause", about: "Riconosce le app di messaggi. Con «Blocca» le chiude" },
    Source { name: "OPNsense: streaming", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.media_streaming.rules", license: "BSD-2-Clause", about: "Riconosce video e musica in streaming. Con «Blocca» li chiude" },
    Source { name: "OPNsense: file", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.file_transfer.rules", license: "BSD-2-Clause", about: "Riconosce i servizi per scambiare file. Con «Blocca» li chiude" },
    Source { name: "OPNsense: posta", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.mail.rules", license: "BSD-2-Clause", about: "Riconosce le webmail. Con «Blocca» le chiude" },
    Source { name: "OPNsense: adulti", url: "https://raw.githubusercontent.com/opnsense/rules/master/src/opnsense.adult.rules", license: "BSD-2-Clause", about: "Riconosce i siti per adulti. Con «Blocca» li chiude" },
];

/// The catalog as rows of the config.
pub fn rows() -> Vec<Value> {
    CATALOG.iter().map(|s| json!({"on": true, "name": s.name, "url": s.url, "action": "alert"})).collect()
}

fn dir() -> PathBuf {
    state_dir().join("suricata")
}

fn hex(data: impl AsRef<[u8]>) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Files of a download by name, without their folder. A .rules file on its own has no name.
fn unpack(raw: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    if !raw.starts_with(&[0x1f, 0x8b]) {
        return Ok(vec![(".rules".into(), raw.to_vec())]);
    }
    let (mut tar, mut files) = (vec![], vec![]);
    MultiGzDecoder::new(raw).take(MAX_UNPACKED + 1).read_to_end(&mut tar).map_err(|e| format!("Archivio rotto: {e}"))?;
    if tar.len() as u64 > MAX_UNPACKED {
        return Err(format!("L'archivio aperto supera i {} MB", MAX_UNPACKED / 1_000_000));
    }
    let mut rest = &tar[..];
    while let Some((head, body)) = rest.split_at_checked(512).filter(|(h, _)| h[0] != 0) {
        let text = |r: std::ops::Range<usize>| String::from_utf8_lossy(&head[r]).trim_matches(['\0', ' ']).to_string();
        let size = usize::from_str_radix(&text(124..136), 8).ok().filter(|n| *n <= body.len()).ok_or("Archivio rotto: non è un .tar.gz")?;
        if matches!(head[156], b'0' | 0) {
            files.push((text(0..100).rsplit('/').next().unwrap().to_string(), body[..size].to_vec()));
        }
        rest = body.get(size.next_multiple_of(512)..).unwrap_or(&[]);
    }
    Ok(files)
}

/// The rules in use of a file: action and the rest. Those commented out stay out.
fn rules(text: &str) -> Vec<(String, String)> {
    text.replace("\\\r\n", "").replace("\\\n", "").lines().filter_map(|l| {
        let (action, rest) = l.trim().split_once(char::is_whitespace)?;
        (["alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "pass"].contains(&action) && rest.ends_with(')')).then(|| (action.into(), rest.trim_start().into()))
    }).collect()
}

/// `key: value` pairs between the brackets. A ; inside a value has a \ before it.
fn options(rest: &str) -> Vec<(&str, &str)> {
    let (Some(from), Some(to)) = (rest.find('('), rest.rfind(')')) else { return vec![] };
    let (body, mut at, mut escaped, mut out) = (&rest[from + 1..to], 0, false, vec![]);
    for (n, c) in body.char_indices() {
        if c == ';' && !escaped {
            let (key, value) = body[at..n].split_once(':').unwrap_or((&body[at..n], &body[n..n]));
            out.push((key.trim(), value.trim()));
            at = n + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    out
}

/// The number of a rule.
pub fn sid(rule: &str) -> Option<u32> {
    options(rule).into_iter().rfind(|o| o.0.eq_ignore_ascii_case("sid"))?.1.parse().ok()
}

/// The option of a rule that may not be used here. A rule warns, drops or, a personal one, lets pass: it runs no programs,
/// writes no files, changes no packets and does not make Suricata look away. To Suricata BYPASS and bypass are the same.
pub fn forbidden(rule: &str) -> Option<&str> {
    options(rule).into_iter().find(|(key, value)| match &*key.to_ascii_lowercase() {
        "replace" | "bypass" | "nfq_set_mark" | "config" => true,
        "dataset" => value.split(',').any(|part| ["save ", "state "].iter().any(|w| part.trim_start().starts_with(w))),
        k => k.starts_with("lua"),
    }).map(|o| o.0)
}

/// As long as a personal rule may be. The longest that exists has 4500 characters.
pub const MAX_RULE: usize = 8000;

/// Why rules were left out, and how many.
#[derive(Default)]
struct Out { double: usize, pass: usize, barred: usize, refused: usize }

/// What changes the result, a new version of this file included: only then is there work to do.
fn key(cfg: &Config) -> String {
    let refused = fs::read(dir().join("refused")).unwrap_or_default();
    let of = |r: &crate::config::Ruleset| format!("{} {} {:?}\n", &*r.url, r.action, fs::metadata(lists::file(&r.url)).and_then(|m| m.modified()).ok());
    let sigs: String = cfg.sigs.iter().map(|r| format!("{} {}\n", r.on, &*r.rule)).collect();
    hex([hex(OWN), hex(include_str!("rulesets.rs")), cfg.suricata.mode.to_string(), cfg.rulesets.iter().filter(|r| r.on).map(of).collect(), sigs, hex(refused)].join("\n"))
}

impl Config {
    fn suricata_sigs(&self) -> impl Iterator<Item = &str> {
        self.sigs.iter().filter(|r| r.on).map(|r| &*r.rule)
    }
}

/// The rules that Suricata did not take the last time.
fn refused() -> HashSet<String> {
    fs::read_to_string(dir().join("refused")).unwrap_or_default().lines().map(Into::into).collect()
}

/// All the rules in one text, without the `refused` ones, and the lists that they load.
fn merge(cfg: &Config, refused: &HashSet<String>) -> (String, BTreeMap<String, Vec<u8>>, Out, usize) {
    let (ips, mut seen, mut text, mut files, mut out, mut count) = (cfg.suricata.mode == Ids::Ips, HashSet::new(), String::new(), BTreeMap::new(), Out::default(), 0);
    // Personal rules first: they win over a download with the same sid.
    let personal = cfg.suricata_sigs().collect::<Vec<_>>().join("\n");
    // A personal row that is off takes the downloaded rule with its sid away: that is how a person silences one for good.
    let off: HashSet<u32> = cfg.sigs.iter().filter(|r| !r.on).filter_map(|r| sid(&r.rule)).collect();
    let mut all = vec![("", None, vec![(".rules".to_string(), personal.into_bytes())]), ("slopwall", Some(false), vec![(".rules".to_string(), OWN.as_bytes().to_vec())])];
    all.extend(cfg.rulesets.iter().filter(|r| r.on).filter_map(|r| {
        let raw = fs::read(lists::file(&r.url)).ok()?;
        Some((&*r.url, Some(ips && r.action == OnMatch::Drop), unpack(&raw).ok()?))
    }));
    for (from, block, content) in all {
        // The alerts page reads here which collection a rule came from.
        if !from.is_empty() { text += &format!("# {from}\n") }
        let id = hex(from)[..8].to_string();
        let lists: HashMap<&str, &Vec<u8>> = content.iter().map(|(n, d)| (n.as_str(), d)).collect();
        for (action, mut rest) in content.iter().filter(|(n, _)| n.ends_with(".rules")).flat_map(|(_, d)| rules(&String::from_utf8_lossy(d))) {
            let (mut sid, mut quiet, mut wants, mut unusable) = (None, false, vec![], rest.len() > MAX_RULE || forbidden(&rest).is_some());
            // Where the name of a list is in the rule.
            let mut want = |f: &str| wants.push((f.as_ptr() as usize - rest.as_ptr() as usize, f.to_string()));
            for (key, value) in options(&rest) {
                match &*key.to_ascii_lowercase() {
                    "sid" => sid = value.parse::<u32>().ok(),
                    "noalert" => quiet = true,
                    "flowbits" => quiet |= value == "noalert",
                    "filemd5" | "filesha1" | "filesha256" => want(value.trim_start_matches('!')),
                    "dataset" | "datarep" => value.split(',').filter_map(|part| part.trim().strip_prefix("load ")).for_each(|f| want(f.trim())),
                    _ => {}
                }
            }
            // A stranger may not switch off the rules of the others.
            if action == "pass" && block.is_some() { out.pass += 1; continue }
            // From the last one: the places of the others stay right.
            for (at, f) in wants.into_iter().rev() {
                let name = f.rsplit('/').next().unwrap();
                match lists.get(name) {
                    Some(data) if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) => {
                        let local = format!("{id}-{name}");
                        rest.replace_range(at..at + f.len(), &dir().join("lists").join(&local).display().to_string());
                        files.entry(local).or_insert_with(|| (*data).clone());
                    }
                    _ => unusable = true,
                }
            }
            let Some(sid) = sid.filter(|_| !unusable) else { out.barred += 1; continue };
            if !seen.insert(sid) || block.is_some() && off.contains(&sid) { out.double += 1; continue }
            // A rule that only takes note for another one must not drop in silence. In IDS mode nothing drops.
            let action = match block { None if ips || action == "pass" => action.as_str(), Some(true) if !quiet => "drop", _ => "alert" };
            let line = format!("{action} {rest}");
            if refused.contains(&hex(&line)) { out.refused += 1; continue }
            text += &line;
            text.push('\n');
            count += 1;
        }
    }
    (text, files, out, count)
}

/// Two at a time would write the same files.
static WORK: Mutex<()> = Mutex::new(());

fn put_lists(files: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    files.iter().try_for_each(|(name, data)| put(&format!("lists/{name}"), data))
}

fn put(name: &str, data: &[u8]) -> Result<(), String> {
    let path = dir().join(name);
    if fs::read(&path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    fs::create_dir_all(path.parent().unwrap()).and_then(|()| sys::save(&path, data)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes $STATE_DIRECTORY/suricata/slopwall.rules from the downloaded files and the personal rules. True if it changed.
/// Costs nothing when there is nothing new. Suricata itself skips a rule it does not like: `check` finds those later, without holding up an apply.
pub fn compile(cfg: &Config) -> Result<bool, String> {
    let _one = WORK.lock().unwrap();
    let key = key(cfg);
    if fs::read_to_string(dir().join("compiled")).is_ok_and(|k| k == key) && dir().join("slopwall.rules").exists() {
        return Ok(false);
    }
    let (text, files, ..) = merge(cfg, &refused());
    put_lists(&files)?;
    put("slopwall.rules", text.as_bytes())?;
    put("compiled", key.as_bytes())?;
    for f in fs::read_dir(dir().join("lists")).into_iter().flatten().flatten().filter(|f| !files.contains_key(&*f.file_name().to_string_lossy())) {
        let _ = fs::remove_file(f.path());
    }
    // Not only when the rules differ: a list that they load may be new.
    Ok(true)
}

/// Asks Suricata which rules it refuses, and remembers them for the next `compile`. It takes a while: never call it with the engine locked.
fn check(cfg: &Config) -> Result<String, String> {
    let key = key(cfg);
    if !dir().join("suricata.yaml").exists() || fs::read_to_string(dir().join("checked")).is_ok_and(|k| k == key) {
        return Ok(String::new());
    }
    let one = WORK.lock().unwrap();
    // Those refused before get another try: Suricata may be newer now, and the list does not grow for ever.
    let (text, files, ..) = merge(cfg, &HashSet::new());
    put_lists(&files)?;
    put("trial.rules", text.as_bytes())?;
    // An apply must not wait for Suricata.
    drop(one);
    let compiled = || fs::read(dir().join("compiled")).ok();
    let before = compiled();
    let run = suricata::trial("trial.rules", true);
    let _ = fs::remove_file(dir().join("trial.rules"));
    let run = run?;
    if compiled() != before {
        // An apply took away lists that this run needed: what it says means nothing. The next round tries again.
        return Ok(String::new());
    }
    let said = String::from_utf8_lossy(&run.stderr).into_owned() + &String::from_utf8_lossy(&run.stdout);
    let lines: Vec<&str> = text.lines().collect();
    let bad: Vec<&str> = said.lines().filter(|l| l.contains("error parsing signature"))
        .filter_map(|l| l.rsplit_once(" at line ")?.1.split(|c: char| !c.is_ascii_digit()).next()?.parse::<usize>().ok()).filter_map(|n| lines.get(n - 1).copied()).collect();
    if bad.is_empty() && !run.status.success() {
        return Err(format!("Suricata non ha potuto provare le regole: {}", said.lines().filter(|l| l.contains("rror") || l.starts_with("E:")).next_back().unwrap_or("non dice perché").chars().take(300).collect::<String>()));
    }
    put("refused", bad.iter().map(|l| hex(l) + "\n").collect::<String>().as_bytes())?;
    put("checked", self::key(cfg).as_bytes())?;
    let (_, _, out, count) = merge(cfg, &refused());
    let mine: Vec<&str> = cfg.suricata_sigs().filter(|s| bad.iter().any(|b| b.split_once(' ').map(|x| x.1) == s.split_once(' ').map(|x| x.1.trim_start()))).collect();
    let mine = if mine.is_empty() { String::new() } else { format!(". Regole personali rifiutate da Suricata: {}", mine.join(" ")) };
    Ok(format!("Regole in uso: {count}. Lasciate fuori: {} doppie o spente a mano, {} che spegnono le altre, {} che qui non si possono usare, {} rifiutate da Suricata{mine}", out.double, out.pass, out.barred, out.refused))
}

fn stale(url: &str, hours: u32) -> bool {
    lists::stale(&lists::info(url), hours.into())
}

/// Something to download, or rules that Suricata has not seen yet.
pub fn due(cfg: &Config) -> bool {
    cfg.suricata.on && (cfg.rulesets.iter().any(|r| r.on && stale(&r.url, cfg.suricata.hours))
        || dir().join("suricata.yaml").exists() && fs::read_to_string(dir().join("checked")).map_or(true, |k| k != key(cfg)))
}

/// Downloads what is old (or all of it). Says what happened, in Italian.
pub fn fetch(cfg: &Config, all: bool) -> Result<String, String> {
    let (mut good, mut failed) = (0, vec![]);
    for r in cfg.rulesets.iter().filter(|r| r.on && (all || stale(&r.url, cfg.suricata.hours))) {
        let done = lists::fetch_if(&r.url, MAX_BYTES, |new| {
            let count = unpack(new)?.iter().filter(|(n, _)| n.ends_with(".rules")).map(|(_, d)| rules(&String::from_utf8_lossy(d)).len()).sum();
            if count == 0 { Err("Nella raccolta non c'è nemmeno una regola".into()) } else { Ok(count) }
        });
        match done {
            Ok(_) => good += 1,
            Err(why) => failed.push(format!("{}: {why}", &*r.url)),
        }
    }
    let said = [format!("Raccolte scaricate: {good}"), check(cfg)?].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(". ");
    if failed.is_empty() { Ok(said) } else { Err(format!("{said}. Non riuscite: {}. {}", failed.len(), failed.join(". "))) }
}

pub struct Info {
    /// Seconds since the last good download.
    pub age: Option<u64>,
    pub rules: usize,
    pub error: Option<String>,
}

pub fn info(url: &str) -> Info {
    let i = lists::info(url);
    Info { age: i.age, rules: i.count, error: i.error }
}
