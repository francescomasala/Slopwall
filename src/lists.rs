//! Lists of addresses and domains downloaded from the web, for URL aliases and DNS blocklists.
//! `$STATE_DIRECTORY/lists/<sha256 of the URL>` is the last good copy, the same name with .json tells how the last attempt went.
use crate::{config::{Host, Net}, engine::state_dir, sys};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, net::{IpAddr, Ipv4Addr}, path::PathBuf, time::Duration};

const MAX_BYTES: u64 = 20_000_000;
// shortcut: with 200.000 addresses nft needs up to ten seconds, and every apply and rollback waits for it. Raise it once a set can be updated on its own.
const MAX_NETS: usize = 200_000;
// shortcut: every apply waits while the names are sorted and dnsmasq reads them again: with 2.5 million a debug build held the GUI for 30 seconds. Raise it for faster machines.
const MAX_DOMAINS: usize = 500_000;

#[derive(Serialize, Deserialize, Default)]
pub struct Info {
    /// Seconds since the copy in use was downloaded. None: there is no copy.
    #[serde(skip)]
    pub age: Option<u64>,
    pub count: usize,
    /// What went wrong the last time, if anything.
    pub error: Option<String>,
    pub tried: u64,
    good: Option<u64>,
    /// How often in a row it went wrong.
    #[serde(default)]
    fails: u32,
}

/// Where the last good copy of a download is.
pub fn file(url: &str) -> PathBuf {
    state_dir().join("lists").join(Sha256::digest(url).iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn text(url: &str) -> String {
    String::from_utf8_lossy(&fs::read(file(url)).unwrap_or_default()).into_owned()
}

/// Addresses of a list that was downloaded before. Empty if it never was.
pub fn nets(url: &str) -> Vec<Net> {
    parse_nets(&text(url))
}

pub fn domains(url: &str) -> Vec<Host> {
    parse_domains(&text(url))
}

pub fn info(url: &str) -> Info {
    let mut i: Info = fs::read(file(url).with_extension("json")).ok().and_then(|t| serde_json::from_slice(&t).ok()).unwrap_or_default();
    i.age = i.good.filter(|_| file(url).exists()).map(|t| sys::now().saturating_sub(t));
    i
}

/// Whether it is time to download it again.
pub fn stale(i: &Info, hours: u64) -> bool {
    // After a failure, for example with the WAN still down at boot, not hours but minutes. A list that is gone for good is asked less and less often.
    let wait = if i.error.is_some() || i.age.is_none() { (300 << i.fails.saturating_sub(1).min(9)).min(hours * 3600) } else { hours * 3600 };
    !(i.tried..i.tried + wait).contains(&sys::now())
}

fn parse_nets(text: &str) -> Vec<Net> {
    let mut all: Vec<Net> = text.lines().filter_map(|l| l.split(['#', ';']).next()?.split_whitespace().next()?.parse().ok())
        // A typo in someone else's file must not cut off half of the Internet.
        .filter(|n: &Net| n.1 >= 8 && n.0.octets()[0] != 0).collect();
    all.sort_unstable_by_key(|n| (n.0, n.1));
    all.dedup();
    all
}

fn parse_domains(text: &str) -> Vec<Host> {
    let mut all: Vec<Host> = text.lines().flat_map(|l| {
        // "example.com##.banner" is about a piece of a page: only a # after a space starts a comment.
        let words: Vec<&str> = l.split_whitespace().take_while(|w| !w.starts_with('#')).collect();
        match words[..] {
            [one] => vec![one.strip_prefix("||").and_then(|w| w.strip_suffix('^')).unwrap_or(one)],
            // The hosts format: an address that leads nowhere, then names.
            [ip, ref names @ ..] if ip.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified()) => names.to_vec(),
            _ => vec![],
        }
    })
    // A name without a dot would block a whole top level domain.
    .filter(|w| w.contains('.') && w.parse::<Ipv4Addr>().is_err() && *w != "localhost.localdomain")
    .filter_map(|w| w.to_ascii_lowercase().parse().ok()).collect();
    all.sort_unstable_by(|a, b| a.cmp(b));
    all.dedup();
    all
}

fn download(url: &str, max: u64) -> Result<Vec<u8>, String> {
    let why = |e: ureq::Error| match e {
        ureq::Error::StatusCode(n) => format!("Il server ha risposto con l'errore {n}"),
        ureq::Error::Timeout(_) => "Il server non ha risposto in tempo".into(),
        ureq::Error::BodyExceedsLimit(_) => format!("La lista supera i {} MB", max / 1_000_000),
        e => format!("Download non riuscito: {e}"),
    };
    let agent: ureq::Agent = ureq::Agent::config_builder().timeout_connect(Some(Duration::from_secs(10))).timeout_global(Some(Duration::from_secs(120))).build().into();
    agent.get(url).call().and_then(|mut r| r.body_mut().with_config().limit(max).read_to_vec()).map_err(why)
}

/// Downloads a list of domains or addresses.
pub fn fetch(url: &str, domains: bool) -> Result<bool, String> {
    fetch_if(url, MAX_BYTES, |new| {
        let text = String::from_utf8_lossy(new);
        let count = if domains { parse_domains(&text).len() } else { parse_nets(&text).len() };
        if count == 0 {
            return Err(format!("Nella lista non c'è nemmeno un {} valido", if domains { "dominio" } else { "indirizzo IPv4" }));
        }
        let (max, what) = if domains { (MAX_DOMAINS, "domini") } else { (MAX_NETS, "indirizzi") };
        if count > max { Err(format!("La lista ha {count} {what}, il massimo è {max}")) } else { Ok(count) }
    })
}

/// Downloads what `check` finds usable: it returns how many entries there are. True if it differs from the copy we had, which stays when the new one is unusable.
pub fn fetch_if(url: &str, max: u64, check: impl Fn(&[u8]) -> Result<usize, String>) -> Result<bool, String> {
    let (path, mut i) = (file(url), info(url));
    i.tried = sys::now();
    // Written before the list is read: one that takes this program down must not do it again right after the restart.
    i.fails += 1;
    let save = |i: &Info| fs::create_dir_all(path.parent().unwrap()).and_then(|()| sys::save(&path.with_extension("json"), &serde_json::to_vec(i).unwrap()));
    let _ = save(&i);
    let done = download(url, max).and_then(|new| {
        if String::from_utf8_lossy(&new[..new.len().min(200)]).trim_start_matches('\u{feff}').trim_start().starts_with('<') {
            return Err("Il server ha risposto con una pagina web, non con una lista".into());
        }
        let count = check(&new)?;
        let changed = fs::read(&path).ok().as_ref() != Some(&new);
        if changed {
            fs::create_dir_all(path.parent().unwrap()).and_then(|()| sys::save(&path, &new)).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        (i.count, i.good) = (count, Some(i.tried));
        Ok(changed)
    });
    i.error = done.clone().err();
    if done.is_ok() {
        i.fails = 0;
    }
    let saved = save(&i);
    done.and_then(|changed| saved.map(|()| changed).map_err(|e| format!("{}: {e}", path.display())))
}

/// Deletes the copies of every other list.
pub fn keep(urls: &[String]) {
    let known: Vec<_> = urls.iter().map(|u| file(u)).collect();
    for f in fs::read_dir(state_dir().join("lists")).into_iter().flatten().flatten().map(|f| f.path()) {
        if !known.contains(&f.with_extension("")) {
            let _ = fs::remove_file(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_come_out_clean() {
        let got = parse_nets("# lista\n1.2.3.4\n 1.2.3.4 # due volte\n10.0.0.7/24 ; SBL1\n5.6.7.8\t3\r\n\n0.0.0.0/0\n128.0.0.0/1\n0.0.0.0\n0.0.0.0/8\n2001:db8::/32\n1.2.3.4/33\n1.2.3.4}; flush ruleset\n999.1.1.1\nciao\n9.0.0.0/8");
        assert_eq!(got.iter().map(|n| n.to_string()).collect::<Vec<_>>(), ["1.2.3.4", "5.6.7.8", "9.0.0.0/8", "10.0.0.0/24"]);
    }

    #[test]
    fn a_list_that_is_gone_is_asked_less_often() {
        let gone = |fails, ago| stale(&Info { error: Some("404".into()), tried: sys::now() - ago, fails, ..Info::default() }, 24);
        assert_eq!([gone(1, 290), gone(1, 310), gone(4, 2300), gone(4, 2500), gone(99, 86000), gone(99, 86500)], [false, true, false, true, false, true]);
    }

    #[test]
    fn domains_come_out_clean() {
        let got = parse_domains("[Adblock Plus 2.0]\n! commento\n# commento\nADS.example.com\nads.example.com # due volte\n||tracker.example^\n||solo.terzi.example^$third-party\n@@||buono.example^\n\
            sito.example##.banner\nsito.example#@#.banner\n0.0.0.0 a.example b.example # c.example\n127.0.0.1 localhost localhost.localdomain\n0.0.0.0 0.0.0.0\n::1 ip6-localhost\n93.184.216.34 vero.example\n1.2.3.4\ncom\n-x.example\ny.example/\naddress=/z.example/");
        assert_eq!(got.iter().map(|h| h.to_string()).collect::<Vec<_>>(), ["a.example", "ads.example.com", "b.example", "tracker.example"]);
    }
}
