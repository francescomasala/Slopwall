//! Rule collections for Suricata: which ones exist, how they are downloaded, checked and turned into one file.
//! The downloads sit next to the other lists, as they came. Whoever writes them is a stranger: a rule is taken apart
//! and written again from its parts, so that Suricata cannot read in it what this code did not see.
use crate::{config::{Config, Ids, OnMatch}, engine::state_dir, lists, suricata, sys};
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::{HashMap, HashSet}, fs, io::{BufWriter, Read, Write}, ops::Range, path::{Path, PathBuf}, sync::{Mutex, atomic::{AtomicBool, Ordering}}};

const MAX_BYTES: u64 = 60_000_000;
/// All the files of an archive together: the largest one that exists holds 70 MB.
const MAX_UNPACKED: u64 = 150_000_000;
/// The largest collection has 57.000.
const MAX_RULES: usize = 200_000;
/// As long as a rule may be. The longest that exists has 4500 bytes, and Suricata reads a line in pieces of 8191.
pub const MAX_RULE: usize = 8000;
/// Rules that Suricata checks at once. For 20.000 it needs half a GB, for all of them together more than 6.
const PORTION: usize = 20_000;
/// A check that failed is tried again after an hour: maybe the memory was short.
const AGAIN: u64 = 3600;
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

/// A new version of this file may read or write the rules in another way.
fn version() -> &'static str {
    static HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    HASH.get_or_init(|| hex([OWN, include_str!("rulesets.rs")].concat()))
}

/// What marks the files, lists and names of a collection.
fn id(url: &str) -> String {
    hex(url)[..8].into()
}

/// The files of a download: one piece of memory, and where in it each of them is.
struct Files {
    all: Vec<u8>,
    /// Names come without their folder. A .rules file on its own has none.
    at: Vec<(String, Range<usize>)>,
}

impl Files {
    fn open(raw: Vec<u8>) -> Result<Self, String> {
        if !raw.starts_with(&[0x1f, 0x8b]) {
            return Ok(Files { at: vec![(".rules".into(), 0..raw.len())], all: raw });
        }
        let mut all = vec![];
        MultiGzDecoder::new(&raw[..]).take(MAX_UNPACKED + 1).read_to_end(&mut all).map_err(|e| format!("Archivio rotto: {e}"))?;
        if all.len() as u64 > MAX_UNPACKED {
            return Err(format!("L'archivio aperto supera i {} MB", MAX_UNPACKED / 1_000_000));
        }
        let (mut at, mut here) = (vec![], 0);
        while let Some(head) = all.get(here..here + 512).filter(|h| h[0] != 0) {
            let text = |r: Range<usize>| String::from_utf8_lossy(&head[r]).trim_matches(['\0', ' ']).to_string();
            let from = here + 512;
            let size = usize::from_str_radix(&text(124..136), 8).ok().filter(|n| *n <= all.len() - from).ok_or("Archivio rotto: non è un .tar.gz")?;
            if matches!(head[156], b'0' | 0) {
                at.push((text(0..100).rsplit('/').next().unwrap().to_string(), from..from + size));
            }
            if at.len() > 10_000 {
                return Err("L'archivio ha troppi file".into());
            }
            here = from + size.next_multiple_of(512);
        }
        Ok(Files { all, at })
    }

    fn get(&self, name: &str) -> Option<&[u8]> {
        self.at.iter().find(|f| f.0 == name).map(|f| &self.all[f.1.clone()])
    }

    /// Hands over the lines that hold a rule. Those commented out stay out.
    fn each(&self, mut f: impl FnMut(&str) -> Result<(), String>) -> Result<(), String> {
        for (_, at) in self.at.iter().filter(|f| f.0.ends_with(".rules")) {
            let mut text = String::from_utf8_lossy(&self.all[at.clone()]);
            // A rule may go on in the next line.
            if text.contains("\\\n") || text.contains("\\\r\n") {
                text = Cow::Owned(text.replace("\\\r\n", "").replace("\\\n", ""));
            }
            text.lines().map(str::trim).filter(|l| l.split(BLANK).next().is_some_and(|a| ACTIONS.contains(&a))).try_for_each(&mut f)?;
        }
        Ok(())
    }

    fn count(&self) -> usize {
        let mut n = 0;
        let _ = self.each(|_| { n += 1; Ok(()) });
        n
    }
}

const BLANK: [char; 2] = [' ', '\t'];
const ACTIONS: [&str; 7] = ["alert", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth", "pass"];

/// The parts of a rule, cut where Suricata cuts them.
struct Rule<'a> {
    action: &'a str,
    /// Protocol, source, port, direction, destination, port.
    head: Vec<&'a str>,
    /// Without the number, which may change.
    options: Vec<(&'a str, &'a str)>,
    sid: u32,
}

impl<'a> Rule<'a> {
    fn parse(line: &'a str) -> Result<Self, String> {
        let form = || "serve la forma: azione protocollo sorgente porta -> destinazione porta (opzioni)".to_string();
        if line.len() > MAX_RULE {
            return Err(format!("è più lunga di {MAX_RULE} caratteri"));
        }
        // At a zero byte Suricata stops reading.
        if line.contains(|c: char| c.is_control() && c != '\t') {
            return Err("contiene caratteri che non si vedono".into());
        }
        let (action, mut rest) = line.trim().split_once(BLANK).filter(|r| ACTIONS.contains(&r.0)).ok_or_else(form)?;
        let mut head = vec![];
        for _ in 0..6 {
            rest = rest.trim_start_matches(BLANK);
            // A list in square brackets may have blanks.
            let mut depth = 0;
            let end = rest.find(|c| { depth += (c == '[') as i32 - (c == ']') as i32; depth <= 0 && BLANK.contains(&c) }).ok_or_else(form)?;
            head.push(&rest[..end]);
            rest = &rest[end..];
        }
        // Without the bracket Suricata would take what follows for options all the same.
        if head.iter().any(|w| w.contains(['(', ')', ';', '"', '\\'])) || !rest.trim_start_matches(BLANK).starts_with('(') {
            return Err(form());
        }
        let mut rest = rest.trim_matches([' ', '\t', '(', ')']);
        let (mut options, mut sids) = (vec![], vec![]);
        while !rest.is_empty() {
            // A ; ends the option unless there is a \ right before it, whatever comes before that.
            let end = rest.match_indices(';').map(|m| m.0).find(|n| !rest[..*n].ends_with('\\')).ok_or("dopo ogni opzione serve un ;")?;
            let (key, value) = rest[..end].split_once(':').unwrap_or((&rest[..end], ""));
            let (key, value) = (key.trim_matches(BLANK), value.trim_matches(BLANK));
            // Without the blank that stood there it would hide the ;
            if key.ends_with('\\') || value.ends_with('\\') {
                return Err("un'opzione finisce con \\".into());
            }
            if key.eq_ignore_ascii_case("sid") { sids.push(value) } else { options.push((key, value)) }
            rest = rest[end + 1..].trim_start_matches(BLANK);
        }
        // "sid:7 rev:1;": 14.000 rules of a well known collection forget the ; in between, and Suricata would take none of them.
        let sid = match sids[..] { [one] => one.split(BLANK).next().unwrap().parse().ok().filter(|n| *n > 0), _ => None }.ok_or("serve un sid, uno solo")?;
        Ok(Rule { action, head, options, sid })
    }

    /// To Suricata the case of a name does not matter.
    fn option(&self, name: &str) -> Option<&'a str> {
        self.options.iter().find(|o| o.0.eq_ignore_ascii_case(name)).map(|o| o.1)
    }

    fn msg(&self) -> &'a str {
        self.option("msg").unwrap_or_default().trim_matches('"')
    }

    /// It only takes note of something for another rule.
    fn quiet(&self) -> bool {
        self.options.iter().any(|(k, v)| k.eq_ignore_ascii_case("noalert") || k.eq_ignore_ascii_case("flowbits") && *v == "noalert")
    }

    /// The option that may not be used here, if there is one. A rule warns, drops or, a personal one, lets pass: it runs no programs,
    /// writes no files, changes no packets and does not make Suricata look away.
    fn forbidden(&self) -> Option<&'a str> {
        self.options.iter().find(|(key, value)| match &*key.to_ascii_lowercase() {
            "replace" | "bypass" | "nfq_set_mark" | "config" => true,
            "dataset" => value.split(',').any(|part| ["save", "state"].contains(&part.trim().split(BLANK).next().unwrap())),
            k => k.starts_with("lua"),
        }).map(|o| o.0)
    }

    /// The files that it loads.
    fn lists(&self) -> Vec<&'a str> {
        self.options.iter().flat_map(|(key, value)| match &*key.to_ascii_lowercase() {
            "filemd5" | "filesha1" | "filesha256" => vec![value.trim_start_matches(['!', ' '])],
            "dataset" | "datarep" => value.split(',').filter_map(|part| part.trim().strip_prefix("load ")).map(str::trim).collect(),
            _ => vec![],
        }).collect()
    }

    /// The same for the same rule, whatever its action and its number.
    fn print(&self) -> String {
        hex(format!("{:?} {:?}", self.head, self.options))[..16].into()
    }

    /// As a line for Suricata. Lists are in `folder`, their names and those of the datasets start with the mark of the collection:
    /// to Suricata a dataset with the name of another one is the other one.
    fn write(&self, action: &str, sid: u32, folder: &Path, id: &str) -> String {
        let list = |f: &str| folder.join(format!("{id}-{}", f.rsplit('/').next().unwrap())).display().to_string();
        let mut line = format!("{action} {} (", self.head.join(" "));
        for (key, value) in &self.options {
            line += key;
            if !value.is_empty() {
                line.push(':');
                line += &match &*key.to_ascii_lowercase() {
                    "filemd5" | "filesha1" | "filesha256" => { let f = value.trim_start_matches(['!', ' ']); format!("{}{}", if value.starts_with('!') { "!" } else { "" }, list(f)) }
                    k @ ("dataset" | "datarep") => value.split(',').map(str::trim).enumerate().map(|(n, part)| match part.strip_prefix("load ") {
                        Some(f) => format!("load {}", list(f.trim())),
                        None if n == (k == "dataset") as usize => format!("{id}-{}", &hex(part)[..16]),
                        None => part.into(),
                    }).collect::<Vec<_>>().join(","),
                    _ => value.to_string(),
                };
            }
            line += "; ";
        }
        line + &format!("sid:{sid};)")
    }
}

/// The number of a rule.
pub fn sid(rule: &str) -> Option<u32> {
    Rule::parse(rule).ok().map(|r| r.sid)
}

/// What a rule says when it warns.
pub fn msg(rule: &str) -> String {
    Rule::parse(rule).map(|r| r.msg().to_string()).unwrap_or_default()
}

/// A personal rule as Suricata will get it, or why it will not.
pub fn personal(rule: &str) -> Result<String, String> {
    let r = Rule::parse(rule)?;
    if let Some(what) = r.forbidden() {
        return Err(format!("«{what}» qui non si può usare: una regola avvisa, scarta o lascia stare, non cambia i pacchetti e non lancia programmi"));
    }
    if r.action.starts_with("reject") {
        return Err("qui Suricata non può rispondere a chi chiama: usa «drop» al posto di «reject»".into());
    }
    // The lists of the collections are fine: a rule that the button «Spegni» copied has one, and the collection has the rule.
    if r.lists().iter().any(|f| !Path::new(f).starts_with(dir().join("lists"))) {
        return Err("una regola personale non può caricare una lista: metti regola e lista in un archivio .tar.gz e aggiungilo alle raccolte".into());
    }
    Ok(r.write(r.action, r.sid, Path::new(""), "mia"))
}

/// What Suricata said about the copy of a collection that is in use.
#[derive(Serialize, Deserialize, Default)]
struct Vetted {
    key: String,
    time: u64,
    error: Option<String>,
    refused: HashSet<String>,
}

fn vetted_file(url: &str) -> PathBuf {
    dir().join("vetted").join(id(url))
}

/// Another copy, another Suricata or another slopwall: check it again.
fn vet_key(url: &str) -> Option<String> {
    let of = |p: &Path| fs::metadata(p).map(|m| (m.len(), m.modified().ok())).ok();
    let program = suricata::program();
    Some(hex(format!("{:?} {program:?} {:?} {}", of(&lists::file(url))?, program.as_deref().map(of), version())))
}

/// None: there is no copy, or Suricata has not seen it yet.
fn vetted(url: &str) -> Option<Vetted> {
    let v: Vetted = serde_json::from_slice(&fs::read(vetted_file(url)).ok()?).ok()?;
    (v.key == vet_key(url)? && (v.error.is_none() || sys::now() < v.time + AGAIN)).then_some(v)
}

/// Suricata tries the rules of a collection, and says which ones it does not take. All of them take minutes: never call it with the engine locked.
fn vet(url: &str) -> Result<HashSet<String>, String> {
    let files = Files::open(fs::read(lists::file(url)).map_err(|e| e.to_string())?)?;
    let (folder, id) = (dir().join("trial"), id(url));
    let _ = fs::remove_dir_all(&folder);
    let write = |name: &str, data: &[u8]| fs::create_dir_all(&folder).and_then(|()| fs::write(folder.join(name), data)).map_err(|e| format!("{}: {e}", folder.display()));
    let (mut refused, mut lines, mut prints) = (HashSet::new(), String::new(), vec![]);
    let mut portion = |lines: &mut String, prints: &mut Vec<String>| {
        write("trial.rules", lines.as_bytes())?;
        for n in suricata::refused("trial/trial.rules", lines)? {
            refused.insert(std::mem::take(&mut prints[n]));
        }
        lines.clear();
        prints.clear();
        Ok::<_, String>(())
    };
    let mut written = HashSet::new();
    let done = files.each(|line| {
        let Ok(rule) = Rule::parse(line) else { return Ok(()) };
        if rule.action == "pass" || rule.forbidden().is_some() || !put_lists(&rule, &files, &mut written, |name, data| write(&format!("{id}-{name}"), data))? {
            return Ok(());
        }
        lines += &rule.write("alert", prints.len() as u32 + 1, &folder, &id);
        lines.push('\n');
        prints.push(rule.print());
        if prints.len() == PORTION { portion(&mut lines, &mut prints) } else { Ok(()) }
    }).and_then(|()| if prints.is_empty() { Ok(()) } else { portion(&mut lines, &mut prints) });
    let _ = fs::remove_dir_all(&folder);
    done.map(|()| refused)
}

/// Writes the lists that a rule loads, each of them once. False if one of them did not come with the collection.
fn put_lists(rule: &Rule, files: &Files, written: &mut HashSet<String>, mut put: impl FnMut(&str, &[u8]) -> Result<(), String>) -> Result<bool, String> {
    for f in rule.lists() {
        let name = f.rsplit('/').next().unwrap();
        let good = !name.is_empty() && name.len() <= 100 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
        let Some(data) = files.get(name).filter(|_| good) else { return Ok(false) };
        if written.insert(name.to_string()) {
            put(name, data)?;
        }
    }
    Ok(true)
}

/// Why rules were left out, and how many.
#[derive(Default)]
struct Out { double: usize, pass: usize, barred: usize, refused: usize }

/// Writes every rule that `cfg` wants, and the lists that they load. Says how many there are.
fn merge(cfg: &Config, to: &mut impl Write) -> Result<(String, HashSet<String>), String> {
    let (ips, folder, io) = (cfg.suricata.mode == Ids::Ips, dir().join("lists"), |e: std::io::Error| format!("{}: {e}", dir().display()));
    fs::create_dir_all(&folder).map_err(io)?;
    let (mut out, mut count, mut lists) = (Out::default(), 0, HashSet::new());
    // Personal rules come first: they win over a download with the same sid.
    let mut mine = HashSet::new();
    for r in cfg.sigs.iter().filter(|r| r.on) {
        match Rule::parse(&r.rule).ok().filter(|r| r.forbidden().is_none() && r.lists().is_empty()) {
            Some(r) if mine.insert(r.sid) => {
                // In IDS mode nothing drops.
                let action = match r.action { "pass" => "pass", "alert" => "alert", _ if ips => "drop", _ => "alert" };
                writeln!(to, "{}", r.write(action, r.sid, &folder, "mia")).map_err(io)?;
                count += 1;
            }
            Some(_) => out.double += 1,
            None => out.barred += 1,
        }
    }
    // A personal row that is off takes the downloaded rule with its sid away: that is how a person silences one for good.
    let off: HashSet<u32> = cfg.sigs.iter().filter(|r| !r.on).filter_map(|r| sid(&r.rule)).collect();
    // Numbers in use, with a hash of the message.
    let mut seen: HashMap<u32, String> = HashMap::new();
    let mut known = HashSet::new();
    for url in std::iter::once("slopwall").chain(cfg.rulesets.iter().filter(|r| r.on).map(|r| &*r.url)).filter(|u| known.insert(u.to_string())) {
        let (files, refused) = if url == "slopwall" { (Files::open(OWN.into()), HashSet::new()) } else {
            // What Suricata has not seen yet waits: it could take the running one down.
            let Some(v) = vetted(url).filter(|v| v.error.is_none()) else { continue };
            (fs::read(lists::file(url)).map_err(io).and_then(Files::open), v.refused)
        };
        let Ok(files) = files else { continue };
        // The same address in two rows: the stricter one counts.
        let drops = ips && cfg.rulesets.iter().any(|r| r.on && *r.url == *url && r.action == OnMatch::Drop);
        // The alerts page reads here which collection a rule came from.
        writeln!(to, "# {url}").map_err(io)?;
        let (id, mut written) = (id(url), HashSet::new());
        files.each(|line| {
            let Ok(rule) = Rule::parse(line) else { out.barred += 1; return Ok(()) };
            // A stranger may not switch off the rules of the others.
            if rule.action == "pass" { out.pass += 1; return Ok(()) }
            if refused.contains(&rule.print()) { out.refused += 1; return Ok(()) }
            if rule.forbidden().is_some() || !put_lists(&rule, &files, &mut written, |name, data| put(&format!("lists/{id}-{name}"), data))? { out.barred += 1; return Ok(()) }
            // Two collections may use the same number for different rules: the second one gets another, always the same one.
            let msg = hex(rule.msg())[..16].to_string();
            let other = 3_000_000_000 + u32::from_str_radix(&hex(format!("{url} {}", rule.sid))[..8], 16).unwrap() % 1_000_000_000;
            let sid = match seen.get(&rule.sid) {
                None => rule.sid,
                Some(m) if *m == msg => { out.double += 1; return Ok(()) }
                Some(_) => (other..).find(|n| !seen.contains_key(n)).unwrap(),
            };
            seen.insert(sid, msg);
            if mine.contains(&rule.sid) || [sid, other].iter().any(|n| mine.contains(n) || off.contains(n)) { out.double += 1; return Ok(()) }
            // A rule that only takes note for another one must not drop in silence.
            let line = rule.write(if drops && !rule.quiet() { "drop" } else { "alert" }, sid, &folder, &id);
            if line.len() > 8190 { out.barred += 1; return Ok(()) }
            count += 1;
            writeln!(to, "{line}").map_err(io)
        })?;
        lists.extend(written.into_iter().map(|name| format!("{id}-{name}")));
    }
    Ok((format!("Regole in uso: {count}. Lasciate fuori: {} doppie o spente a mano, {} che spegnono le altre, {} che qui non si possono usare, {} rifiutate da Suricata", out.double, out.pass, out.barred, out.refused), lists))
}

fn put(name: &str, data: &[u8]) -> Result<(), String> {
    let path = dir().join(name);
    if fs::read(&path).is_ok_and(|old| old == data) {
        return Ok(());
    }
    fs::create_dir_all(path.parent().unwrap()).and_then(|()| sys::save(&path, data)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Set while collections come in and are checked: until the last one is done the rules stay as they are. Otherwise a collection
/// would be out until Suricata has seen the new copy, and every 15 seconds all the rules would load again.
static FETCHING: AtomicBool = AtomicBool::new(false);

/// What changes the result: only then is there work to do.
pub fn key(cfg: &Config) -> String {
    // The last answer, and for which rows.
    static LAST: Mutex<(String, String)> = Mutex::new((String::new(), String::new()));
    let rows = hex(format!("{} {} {}", cfg.json["suricata"]["mode"], cfg.json["rulesets"], cfg.json["sigs"]));
    let mut last = LAST.lock().unwrap();
    if !FETCHING.load(Ordering::SeqCst) || last.0 != rows {
        *last = (rows, fresh_key(cfg));
    }
    last.1.clone()
}

fn fresh_key(cfg: &Config) -> String {
    let of = |r: &crate::config::Ruleset| format!("{} {} {}\n", &*r.url, r.action, vetted(&r.url).filter(|v| v.error.is_none()).map_or(String::new(), |v| v.key));
    let sigs: String = cfg.sigs.iter().map(|r| format!("{} {}\n", r.on, &*r.rule)).collect();
    hex([version().into(), cfg.suricata.mode.to_string(), cfg.rulesets.iter().filter(|r| r.on).map(of).collect(), sigs].join("\n"))
}

/// Writes $STATE_DIRECTORY/suricata/slopwall.rules, if something changed. Says what is in it.
pub fn compile(cfg: &Config) -> Result<String, String> {
    // Two at a time would write the same files.
    static WORK: Mutex<()> = Mutex::new(());
    let _one = WORK.lock().unwrap();
    let (rules, state, key, io) = (dir().join("slopwall.rules"), dir().join("compiled"), key(cfg), |e: std::io::Error| format!("{}: {e}", dir().display()));
    // The key alone says nothing about a file that was cut or a folder that is gone.
    let there = || format!("{} {}", fs::metadata(&rules).map_or(0, |m| m.len()), fs::read_dir(dir().join("lists")).map_or(0, |d| d.count()));
    let before = fs::read_to_string(&state).unwrap_or_default();
    if let [k, t, said] = before.splitn(3, '\n').collect::<Vec<_>>()[..] && k == key && t == there() {
        return Ok(said.into());
    }
    // From here on the file and its key do not belong together, also if we die in between.
    let _ = fs::remove_file(&state);
    fs::create_dir_all(dir()).map_err(io)?;
    let tmp = dir().join("slopwall.tmp");
    let done = fs::File::create(&tmp).map_err(io).and_then(|f| {
        let mut f = BufWriter::new(f);
        let done = merge(cfg, &mut f)?;
        f.into_inner().map_err(|e| io(e.into_error()))?.sync_all().and_then(|()| fs::rename(&tmp, &rules)).map_err(io)?;
        Ok(done)
    });
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    let (said, lists) = done?;
    for f in fs::read_dir(dir().join("lists")).into_iter().flatten().flatten().filter(|f| !lists.contains(&*f.file_name().to_string_lossy())) {
        let _ = fs::remove_file(f.path());
    }
    put("compiled", format!("{key}\n{}\n{said}", there()).as_bytes())?;
    // SAFETY: hands free memory back to the system. Otherwise 400 MB would stay with us for nothing.
    unsafe { libc::malloc_trim(0) };
    Ok(said)
}

fn wanted(cfg: &Config) -> Vec<&str> {
    let mut known = HashSet::new();
    cfg.rulesets.iter().filter(|r| r.on).map(|r| &*r.url).filter(|u| known.insert(*u)).collect()
}

fn stale(url: &str, hours: u32) -> bool {
    lists::stale(&lists::info(url), hours.into())
}

/// Something to download, or something that Suricata has not seen yet.
pub fn due(cfg: &Config) -> bool {
    cfg.suricata.on && wanted(cfg).iter().any(|u| stale(u, cfg.suricata.hours) || lists::file(u).exists() && vetted(u).is_none())
}

/// Downloads what is old (or all of it) and has Suricata check what is new. Says what happened, in Italian.
pub fn fetch(cfg: &Config, all: bool) -> Result<String, String> {
    key(cfg);
    FETCHING.store(true, Ordering::SeqCst);
    let done = take_in(cfg, all);
    FETCHING.store(false, Ordering::SeqCst);
    let ((good, failed), rules) = (done?, compile(cfg)?);
    let said = format!("Raccolte scaricate: {good}. {rules}");
    if failed.is_empty() { Ok(said) } else { Err(format!("{said}. Non riuscite: {}. {}", failed.len(), failed.join(". "))) }
}

/// How many came in, and what went wrong with the others.
fn take_in(cfg: &Config, all: bool) -> Result<(usize, Vec<String>), String> {
    let (mut good, mut failed, hours) = (0, vec![], cfg.suricata.hours);
    // One that is due takes along those that would be due soon: a day costs one load of all the rules, not many. A second try after a failure does not count.
    let hours = if wanted(cfg).iter().any(|u| stale(u, hours) && lists::info(u).error.is_none()) { hours.div_ceil(2) } else { hours };
    for url in wanted(cfg) {
        if all || stale(url, hours) {
            match lists::fetch_if(url, MAX_BYTES, |new| match Files::open(new.to_vec())?.count() {
                0 => Err("Nella raccolta non c'è nemmeno una regola".into()),
                n if n > MAX_RULES => Err(format!("La raccolta ha {n} regole, il massimo è {MAX_RULES}")),
                n => Ok(n),
            }) {
                Ok(_) => good += 1,
                Err(why) => failed.push(format!("{url}: {why}")),
            }
        }
        if let (Some(key), None) = (vet_key(url), vetted(url)) {
            let done = vet(url);
            let v = Vetted { key, time: sys::now(), error: done.clone().err(), refused: done.unwrap_or_default() };
            if let Some(why) = &v.error { failed.push(format!("{url}: Suricata non ha potuto provare le regole: {why}")) }
            put(&format!("vetted/{}", id(url)), &serde_json::to_vec(&v).unwrap())?;
        }
    }
    Ok((good, failed))
}

pub struct Info {
    /// Seconds since the last good download.
    pub age: Option<u64>,
    pub rules: usize,
    pub error: Option<String>,
}

pub fn info(url: &str) -> Info {
    let i = lists::info(url);
    Info { age: i.age, rules: i.count, error: i.error.or_else(|| vetted(url)?.error.map(|e| format!("Suricata non ha potuto provare le regole: {e}"))) }
}
