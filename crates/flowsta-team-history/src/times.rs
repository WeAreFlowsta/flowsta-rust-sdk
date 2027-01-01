//! When something existed, in the eyes of the network's always-on nodes.
//!
//! A record states its writer's own time. A wait or a date cannot rest on
//! that, since whoever gains would set it. So the thing is sealed in a
//! public record, the nodes each write with their own clock that they held
//! that record, and a reader takes the time from those ([`Timed`]).
//!
//! Whose word counts is the reader's to say ([`Holders`]): which nodes, and
//! how many must agree. Two times come out of their words:
//!
//! * `from`: the record existed no later than this, in the eyes of `need`
//!   nodes. A wait is counted from it, so one node that names too early a
//!   time does not start a wait early.
//! * `by`: `need` nodes held the record with their clocks at or past this.
//!   A date, or the end of a wait, is read from it, so one node that names
//!   too late a time does not bring a date.
//!
//! A word that turns up later only moves `from` earlier and `by` later: a
//! wait that is over stays over, and a date that has come stays come.

use holo_hash::{ActionHash, EntryHash};
use holochain_integrity_types::prelude::{Action, AppEntryBytes, Entry, EntryType, SignedActionHashed};
use holochain_serialized_bytes::{SerializedBytes, UnsafeBytes};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// The public signing network's entry kinds read here (zome 0).
pub const SEAL_ENTRY: u8 = 3;
pub const HELD_ENTRY: u8 = 4;

/// The most nodes a list names.
pub const NODES_MAX: usize = 32;

/// The nodes whose word on a time counts, and how many must agree.
#[derive(Clone, Debug, PartialEq)]
pub struct Holders {
    pub need: usize,
    /// Each node's key on the public signing network.
    pub nodes: Vec<[u8; 32]>,
}

impl Holders {
    /// Reads `{ "need": 2, "keys": ["uhCAk...", "uhCAk..."] }`, as a signed
    /// node manifest carries it under `holders`. Whether the list is to be
    /// trusted is the caller's to know: check the manifest's signature
    /// first. `need` is at least 2 wherever the list names more than one
    /// node, so one node's word alone never counts unless it is the only
    /// node there is.
    pub fn from_value(holders: &Value) -> Result<Holders, String> {
        let keys = holders.get("keys").and_then(Value::as_array).ok_or("the list of nodes has no keys")?;
        if keys.is_empty() || keys.len() > NODES_MAX {
            return Err(format!("the list of nodes names 1 to {NODES_MAX} nodes"));
        }
        let mut nodes: Vec<[u8; 32]> = Vec::new();
        for key in keys {
            let node = key.as_str().and_then(|key| flowsta_agreements::did_key(&format!("did:flowsta:{key}"))).ok_or("a node's key in the list does not read")?;
            if nodes.contains(&node) {
                return Err("the list of nodes names a node twice".into());
            }
            nodes.push(node);
        }
        let need = holders.get("need").and_then(Value::as_u64).and_then(|need| usize::try_from(need).ok()).ok_or("the list of nodes does not say how many must agree")?;
        if need < nodes.len().min(2) || need > nodes.len() {
            return Err("the list of nodes asks for fewer than two nodes to agree, or for more than it names".into());
        }
        Ok(Holders { need, nodes })
    }
}

/// The two times the nodes' words give for one record.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Times {
    /// The record existed no later than this (see the module's words).
    pub from: u64,
    /// As many nodes as must agree held it at or past this.
    pub by: u64,
}

/// What the nodes' words come to: only nodes on the list, each once, and
/// nothing until as many as the list asks for have spoken. A node may have
/// held the same thing more than once: its earliest word counts for
/// `from` and its latest for `by`, so a word that turns up later can only
/// move `from` earlier and `by` later, never the other way.
pub fn agreed(words: &[([u8; 32], u64)], holders: &Holders) -> Option<Times> {
    let of = |node: &[u8; 32]| -> Vec<u64> { words.iter().filter(|(who, _)| who == node).map(|(_, at)| *at).collect() };
    let mut earliest: Vec<u64> = holders.nodes.iter().filter_map(|node| of(node).into_iter().min()).collect();
    let mut latest: Vec<u64> = holders.nodes.iter().filter_map(|node| of(node).into_iter().max()).collect();
    if holders.need == 0 || earliest.len() < holders.need {
        return None;
    }
    earliest.sort_unstable();
    latest.sort_unstable();
    Some(Times { from: earliest[holders.need - 1], by: latest[latest.len() - holders.need] })
}

/// A record as the network hands it over.
#[derive(Clone, Debug, PartialEq)]
pub struct RawRecord {
    /// The record's hash, 39 bytes.
    pub hash: Vec<u8>,
    /// The signed action, as MessagePack.
    pub signed_action: Vec<u8>,
    pub entry: Option<Vec<u8>>,
}

/// A record whose own proof holds: who wrote it, and its entry's bytes.
pub struct Checked {
    pub author: [u8; 32],
    pub entry: Vec<u8>,
    /// The record's own time, its writer's clock (unix ms).
    pub written_at: u64,
    /// The record's hash, made from its action.
    pub hash: ActionHash,
}

/// Checks a record as it came from the network, trusting nobody who
/// passed it on: the action hashes to the record's hash, its author's
/// signature over it verifies, the entry hashes to the entry the action
/// names, and it is the kind of record expected.
pub fn checked(record: &RawRecord, entry_index: u8) -> Result<Checked, String> {
    let sah: SignedActionHashed = rmp_serde::from_slice(&record.signed_action).map_err(|e| format!("the record's action does not decode: {e}"))?;
    let action: &Action = sah.action();
    let bytes = holochain_serialized_bytes::encode(action).map_err(|e| format!("the record's action does not encode: {e}"))?;
    // The hash is made here from the action, never parsed from what was
    // handed over: bytes that are no hash at all are only a mismatch.
    let hash = ActionHash::from_raw_32(holo_hash::encode::blake2b_256(&bytes));
    if hash.get_raw_39() != record.hash.as_slice() {
        return Err("the record's action does not hash to its hash".into());
    }
    let author: [u8; 32] = action.author().get_raw_32().try_into().map_err(|_| "an agent key is 32 bytes".to_string())?;
    let verifies = ed25519_dalek::VerifyingKey::from_bytes(&author).map(|key| key.verify_strict(&bytes, &ed25519_dalek::Signature::from_bytes(&sah.signature().0)).is_ok()).unwrap_or(false);
    if !verifies {
        return Err("the record's author did not sign it".into());
    }
    let Some((entry_hash, EntryType::App(def))) = action.entry_data() else { return Err("the record carries no entry".into()) };
    if (def.zome_index.0, def.entry_index.0) != (0, entry_index) {
        return Err("the record is another kind of record".into());
    }
    let entry = record.entry.clone().ok_or("the record came without its entry")?;
    let hashed = EntryHash::with_data_sync(&Entry::App(AppEntryBytes(SerializedBytes::from(UnsafeBytes::from(entry.clone())))));
    if hashed != *entry_hash {
        return Err("the record's entry is not the one its action names".into());
    }
    let written_at = u64::try_from(action.timestamp().as_micros() / 1000).map_err(|_| "the record's time does not read".to_string())?;
    Ok(Checked { author, entry, written_at, hash })
}

/// A node's held record on the public signing network.
#[derive(Deserialize)]
struct HeldEntry {
    held_at: i64,
    records: Vec<ActionHash>,
}

/// A seal's root, from its record's entry.
#[derive(Deserialize)]
struct SealRoot {
    #[serde(with = "serde_bytes")]
    root: Vec<u8>,
}

/// How far a held record's stated time may be from the record's own time
/// (the network's rule, checked again here).
const HELD_CLOCK_MS: u64 = 10 * 60 * 1000;

/// One node's word on `record`, from a held record that checks out and
/// lists it: the node and its time.
pub fn word_of(raw: &RawRecord, record: &ActionHash) -> Result<([u8; 32], u64), String> {
    let held = checked(raw, HELD_ENTRY)?;
    let entry: HeldEntry = rmp_serde::from_slice(&held.entry).map_err(|e| format!("a held record does not decode: {e}"))?;
    if !entry.records.contains(record) {
        return Err("the held record does not list this record".into());
    }
    let at = u64::try_from(entry.held_at).map_err(|_| "a held record's time does not read".to_string())?;
    if at.abs_diff(held.written_at) > HELD_CLOCK_MS {
        return Err("a held record's time is not its own record's time".into());
    }
    Ok((held.author, at))
}

/// A record as it is shown to someone who was not there: its hash, the
/// action its author signed with the signature, and its entry. Checked by
/// whoever reads it ([`checked`]).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Shown {
    pub hash: String,
    pub action: String,
    pub entry: String,
}

const B64: base64::engine::general_purpose::GeneralPurpose = base64::engine::general_purpose::STANDARD;

impl Shown {
    pub fn of(raw: &RawRecord) -> Option<Shown> {
        use base64::Engine as _;
        Some(Shown { hash: B64.encode(&raw.hash), action: B64.encode(&raw.signed_action), entry: B64.encode(raw.entry.as_ref()?) })
    }

    fn raw(&self) -> Option<RawRecord> {
        use base64::Engine as _;
        Some(RawRecord { hash: B64.decode(&self.hash).ok()?, signed_action: B64.decode(&self.action).ok()?, entry: Some(B64.decode(&self.entry).ok()?) })
    }
}

/// The most held records one proof of a time carries.
const TIMED_HELD_MAX: usize = 2 * NODES_MAX;

/// The proof of when something private existed, whole: anyone holding it
/// and the list of nodes reads the time with no network and no trust in
/// whoever passed it on.
///
/// The thing (`about`) is sealed: `proof` leads from it to the root of a
/// seal, `seal` is that seal's public record, and `held` are the nodes'
/// held records that list the seal's record. Each step is a hash or a
/// signature checked in [`Timed::words`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Timed {
    pub about: String,
    pub proof: Value,
    pub seal: Shown,
    pub held: Vec<Shown>,
}

/// What is sealed for a thing whose time is wanted.
pub fn sealed_for(about: &str) -> [u8; 32] {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update(b"flowsta-timed-v1\0");
    hash.update(about.as_bytes());
    hash.finalize().into()
}

impl Timed {
    /// The words this proof holds: for each held record that checks out,
    /// was written by a node on the list and lists the seal's record, the
    /// node and its time. Empty when the proof does not lead from `about`
    /// to the seal.
    pub fn words(&self, holders: &Holders) -> Vec<([u8; 32], u64)> {
        let seal_hash = || -> Option<ActionHash> {
            let proof = flowsta_agreements::SealProof::from_value(&self.proof).ok()?;
            let raw = self.seal.raw()?;
            let seal = checked(&raw, SEAL_ENTRY).ok()?;
            let entry: SealRoot = rmp_serde::from_slice(&seal.entry).ok()?;
            (entry.root == proof.root(&sealed_for(&self.about))).then_some(seal.hash)
        };
        let all = || -> Vec<([u8; 32], u64)> {
            let Some(seal_hash) = seal_hash() else { return Vec::new() };
            self.held.iter().take(TIMED_HELD_MAX).filter_map(Shown::raw).filter_map(|raw| word_of(&raw, &seal_hash).ok()).collect()
        };
        // A proof is checked once: it is read at every reading of its team,
        // and checking it is some dozens of signatures.
        let Ok(bytes) = serde_json::to_vec(self) else { return Vec::new() };
        let key: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(bytes).into()
        };
        let cached = CHECKED.lock().unwrap().get(&key).cloned();
        let words = cached.unwrap_or_else(|| {
            let words = all();
            let mut checked = CHECKED.lock().unwrap();
            if checked.len() >= CHECKED_MAX {
                checked.clear();
            }
            checked.insert(key, words.clone());
            words
        });
        words.into_iter().filter(|(node, _)| holders.nodes.contains(node)).collect()
    }
}

/// The words each proof checked so far holds, by the proof's own hash.
static CHECKED: Mutex<BTreeMap<[u8; 32], Vec<([u8; 32], u64)>>> = Mutex::new(BTreeMap::new());
const CHECKED_MAX: usize = 8192;
