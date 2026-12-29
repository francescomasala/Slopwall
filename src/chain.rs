//! SlopChain: one node, no coin, no network, no wallet.
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::memes;

const FILE: &str = "chain.jsonl";

// An extra field would be an edit that the hash does not see.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub index: u64,
    pub time: u64,
    pub prev: String,
    pub config: String,
    pub meme: String,
    pub nonce: u64,
    pub hash: String,
}

pub struct Chain {
    pub blocks: Vec<Block>,
    /// First bad line, counted from 0.
    pub broken: Option<usize>,
}

impl Block {
    fn digest(&self) -> String {
        // A JSON array quotes and separates the fields, so two different blocks never give the same bytes.
        let fields = (self.index, self.time, &self.prev, &self.config, &self.meme, self.nonce);
        sha256(serde_json::json!(fields).to_string().as_bytes())
    }
}

fn sha256(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Index and previous hash that the block after `last` must have.
fn next(last: Option<&Block>) -> (u64, String) {
    match last {
        // Saturating: an edited index can be u64::MAX.
        Some(b) => (b.index.saturating_add(1), b.hash.clone()),
        None => (0, "0".repeat(64)),
    }
}

/// Also for the chain of somebody else: whatever is in there, it only gets read.
pub fn parse(data: &[u8]) -> Chain {
    let mut chain = Chain { blocks: Vec::new(), broken: None };
    for (n, line) in data.split_inclusive(|&c| c == b'\n').enumerate() {
        let block = serde_json::from_slice::<Block>(line).ok();
        let good = block.as_ref().is_some_and(|b| {
            (b.index, b.prev.clone()) == next(chain.blocks.last()) && b.hash.starts_with("000") && b.hash == b.digest()
        });
        if !good {
            chain.broken.get_or_insert(n);
        }
        chain.blocks.extend(block);
    }
    chain
}

/// Mines and appends one block. Blocking: call it after the config is saved, off the async threads.
pub fn append(dir: &Path, config_json: &str) -> io::Result<()> {
    let mut file = File::options().read(true).append(true).create(true).open(dir.join(FILE))?;
    // Two confirms in a row must not mine on the same previous block.
    file.lock()?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    let (index, prev) = next(parse(&data).blocks.last());
    let mut block = Block {
        index,
        time: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        prev,
        config: sha256(config_json.as_bytes()),
        meme: memes::pick(memes::BLOCK).to_string(),
        nonce: 0,
        hash: String::new(),
    };
    block.hash = block.digest();
    while !block.hash.starts_with("000") {
        block.nonce += 1;
        block.hash = block.digest();
    }
    // A write cut short by a power loss leaves no newline: do not glue the new block to it.
    let glue = if data.is_empty() || data.ends_with(b"\n") { "" } else { "\n" };
    let line = format!("{glue}{}\n", serde_json::to_string(&block)?);
    // On a full disk, half a block would leave the chain broken for good.
    file.write_all(line.as_bytes()).and_then(|()| file.sync_data()).inspect_err(|_| {
        let _ = file.set_len(data.len() as u64);
    })
}

/// The file as it is, to download. Empty if there is none yet.
pub fn raw(dir: &Path) -> io::Result<Vec<u8>> {
    let data = File::open(dir.join(FILE)).and_then(|mut file| {
        // Without the lock a reader can see half of the block that append() is writing.
        file.lock_shared()?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        Ok(data)
    });
    match data {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        data => data,
    }
}

pub fn read(dir: &Path) -> Chain {
    raw(dir).map_or(Chain { blocks: Vec::new(), broken: Some(0) }, |data| parse(&data))
}

impl Chain {
    /// How many blocks are the same in both, from the first one on. The hash covers everything else in a block.
    pub fn shared(&self, other: &Chain) -> usize {
        self.blocks.iter().zip(&other.blocks).take_while(|(a, b)| a.hash == b.hash).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("slopwall-chain-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).unwrap();
        dir
    }

    /// A chain of three good blocks, as lines.
    fn three(dir: &Path) -> Vec<Vec<u8>> {
        for i in 0..3 {
            append(dir, &format!("{{\"chaos\":{i}}}")).unwrap();
        }
        let data = fs::read(dir.join(FILE)).unwrap();
        data.strip_suffix(b"\n").unwrap().split(|&c| c == b'\n').map(<[u8]>::to_vec).collect()
    }

    #[test]
    fn good_chain() {
        let d = dir("good");
        assert_eq!((read(&d).blocks.len(), read(&d).broken), (0, None));
        assert_eq!(three(&d).len(), 3);
        let c = read(&d);
        assert_eq!((c.blocks.len(), c.broken), (3, None));
        assert!(c.blocks.iter().all(|b| b.hash.starts_with("000")));
        assert_eq!(c.blocks[1].prev, c.blocks[0].hash);
        assert_eq!(c.blocks[1].config, sha256(b"{\"chaos\":1}"));
        assert_eq!(sha256(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn any_edit_breaks_the_chain_and_append_does_not_repair_it() {
        let d = dir("edit");
        let lines = three(&d);
        let check = |lines: &[Vec<u8>], broken: usize, blocks: usize, what: &str| {
            fs::write(d.join(FILE), [lines.join(&b'\n'), b"\n".to_vec()].concat()).unwrap();
            let c = read(&d);
            assert_eq!((c.broken, c.blocks.len()), (Some(broken), blocks), "{what}");
            append(&d, "{}").unwrap();
            let c = read(&d);
            assert_eq!((c.broken, c.blocks.len()), (Some(broken), blocks + 1), "{what}, after append");
        };
        for n in 0..3 {
            for field in ["index", "time", "prev", "config", "meme", "nonce", "hash"] {
                let mut v: serde_json::Value = serde_json::from_slice(&lines[n]).unwrap();
                v[field] = if v[field].is_u64() { u64::MAX.into() } else { "000x".into() };
                let mut l = lines.clone();
                l[n] = v.to_string().into_bytes();
                check(&l, n, 3, &format!("{field} of block {n}"));
            }
            let cut = &lines[n][..lines[n].len() / 2];
            let extra = [b"{\"x\":1,", &lines[n][1..]].concat();
            for bad in [&b""[..], b"boh", b"\xff\xfe", b"null", cut, &extra] {
                let mut l = lines.clone();
                l[n] = bad.to_vec();
                check(&l, n, 2, &format!("{:?} as block {n}", String::from_utf8_lossy(bad)));
            }
        }
        check(&[lines[0].clone(), lines[2].clone()], 1, 2, "block removed");
        check(&[lines[0].clone(), lines[2].clone(), lines[1].clone()], 1, 3, "blocks swapped");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn append_after_a_cut_write() {
        let d = dir("cut");
        let data = [three(&d).join(&b'\n'), b"\n{\"index\":3,\"ti".to_vec()].concat();
        fs::write(d.join(FILE), data).unwrap();
        append(&d, "{}").unwrap();
        let c = read(&d);
        assert_eq!((c.blocks.len(), c.broken), (4, Some(3)));
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn valid_hash_without_work_or_index_is_broken() {
        let mut b = Block {
            index: 0,
            time: 0,
            prev: "0".repeat(64),
            config: String::new(),
            meme: String::new(),
            nonce: 0,
            hash: String::new(),
        };
        let broken = |b: &Block| parse(&serde_json::to_vec(b).unwrap()).broken;
        b.hash = b.digest();
        assert!(!b.hash.starts_with("000"));
        assert_eq!(broken(&b), Some(0));
        for (index, expected) in [(0, None), (1, Some(0))] {
            b.index = index;
            while !b.digest().starts_with("000") {
                b.nonce += 1;
            }
            b.hash = b.digest();
            assert_eq!(broken(&b), expected);
        }
    }

    #[test]
    fn concurrent_appends_stay_linked() {
        let d = dir("threads");
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| append(&d, "{}").unwrap());
            }
        });
        let c = read(&d);
        assert_eq!((c.blocks.len(), c.broken), (4, None));
        fs::remove_dir_all(d).unwrap();
    }
}
