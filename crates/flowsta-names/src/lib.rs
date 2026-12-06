//! Flowsta usernames, checked without asking Flowsta.
//!
//! A username is unique because one registry grants it: two people cannot
//! take the same name in the same moment. What the registry hands out is
//! not a row in its database but a statement it signs with a key used for
//! nothing else, the names key:
//!
//! ```text
//! flowsta-name-granted:v1:<identity key, base64>:<name hash, hex>:<granted at, unix ms>
//! flowsta-name-released:v1:<identity key, base64>:<name hash, hex>:<released at, unix ms>
//! ```
//!
//! A grant is signed by the names key. A release is signed by the names key
//! or by the identity itself (a person may always give a name up). The
//! identity key is the 32 bytes of its Ed25519 public key in standard
//! base64. The name hash is SHA-256 of the name in the form [`valid_name`]
//! takes, lowercase ([`name_hash`]): a statement never spells a name out,
//! so a registry can keep, sign and be rebuilt from hashes alone, and a
//! reader who knows a name checks a statement by hashing it.
//!
//! The person keeps their grant, so their name does not depend on the
//! registry lasting. A person who chose to be found by their name has the
//! same statement on the public identity network, where anyone looks it up
//! under the name's hash and checks it with [`Grant::check`]. [`standing`]
//! reads a set of grants and releases the way every reader does.
//!
//! The names key signs names and nothing else: it cannot sign in, sign a
//! document or act for any identity.
//!
//! Which key is a names key is itself a signed statement, by a root key
//! that is kept offline and is fixed in the identity network:
//!
//! ```text
//! flowsta-names-key:v1:<names key, base64>:<from, unix ms>
//! flowsta-names-key-ended:v1:<names key, base64>:<at, unix ms>
//! ```
//!
//! So a grant is checked in two steps ([`Grant::check_under`]): the root
//! key named this names key ([`NamesKey`]), and this names key signed the
//! grant. If a names key is ever lost or stolen the root key ends it
//! ([`NamesKeyEnded`]), and a reader who has seen that takes nothing the
//! ended key signed, whatever date it carries. A reader away from the
//! network cannot know a key was ended; one on it looks before it trusts.

use base64::Engine as _;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const GRANTED_PREFIX: &str = "flowsta-name-granted:v1:";
pub const RELEASED_PREFIX: &str = "flowsta-name-released:v1:";
pub const KEY_PREFIX: &str = "flowsta-names-key:v1:";
pub const KEY_ENDED_PREFIX: &str = "flowsta-names-key-ended:v1:";
/// A name is this long at most.
pub const NAME_MAX: usize = 30;

/// True for a name as a statement holds it: 1 to 30 characters, a lowercase
/// letter first, then lowercase letters, digits, `-` or `_`. Names are
/// compared in lowercase, so a statement holds the lowercase form; how a
/// person writes their name (its capitals) is theirs to show.
pub fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(first) if first.is_ascii_lowercase())
        && name.len() <= NAME_MAX
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

/// The lowercase form a statement holds, if what was typed is a name.
pub fn normalize(typed: &str) -> Option<String> {
    let name = typed.trim().trim_start_matches('@').to_ascii_lowercase();
    valid_name(&name).then_some(name)
}

/// SHA-256 of a name: what a statement holds in place of the name, and
/// what a name's statements are filed under on a public network. It keeps
/// a name from being read off a list; it does not hide one, because a name
/// can be guessed.
pub fn name_hash(name: &str) -> [u8; 32] {
    Sha256::digest(name.as_bytes()).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Why a statement is not taken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The name is not in the form a statement holds.
    Name,
    /// The signature is not 64 bytes, or a key is not a key.
    Malformed,
    /// The signature is not by the key that had to sign.
    Signature,
    /// The statement is dated before its names key began.
    BeforeKey,
}

fn signed_by(key: &[u8; 32], statement: &str, signature: &[u8]) -> Result<(), Refused> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| Refused::Malformed)?;
    let signature = Signature::from_slice(signature).map_err(|_| Refused::Malformed)?;
    key.verify_strict(statement.as_bytes(), &signature).map_err(|_| Refused::Signature)
}

mod b64_key {
    use super::*;
    pub fn serialize<S: serde::Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(key))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        bytes.try_into().map_err(|_| serde::de::Error::custom("a key is 32 bytes"))
    }
}

mod hex_key {
    use super::*;
    pub fn serialize<S: serde::Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex(key))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes: Option<Vec<u8>> = (text.len() == 64 && text.is_ascii()).then(|| (0..32).map(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()).collect()).flatten();
        bytes.and_then(|b| b.try_into().ok()).ok_or_else(|| serde::de::Error::custom("a name hash is 64 hex characters"))
    }
}

mod b64_bytes {
    use super::*;
    pub fn serialize<S: serde::Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&b64(bytes))
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

/// "This name belongs to this identity since this time", signed by the
/// names key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    #[serde(with = "b64_key")]
    pub identity: [u8; 32],
    pub name: String,
    /// Unix milliseconds.
    pub granted_at: u64,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

impl Grant {
    pub fn statement(identity: &[u8; 32], name: &str, granted_at: u64) -> String {
        format!("{GRANTED_PREFIX}{}:{}:{granted_at}", b64(identity), hex(&name_hash(name)))
    }

    /// Signs a grant with the names key's seed. `None` for a name that is
    /// not in the form a statement holds.
    pub fn issue(names_seed: &[u8; 32], identity: &[u8; 32], name: &str, granted_at: u64) -> Option<Grant> {
        valid_name(name).then(|| Grant {
            identity: *identity,
            name: name.to_string(),
            granted_at,
            signature: SigningKey::from_bytes(names_seed).sign(Self::statement(identity, name, granted_at).as_bytes()).to_bytes().to_vec(),
        })
    }

    /// Holds when the names key signed exactly this.
    pub fn check(&self, names_key: &[u8; 32]) -> Result<(), Refused> {
        if !valid_name(&self.name) {
            return Err(Refused::Name);
        }
        signed_by(names_key, &Self::statement(&self.identity, &self.name, self.granted_at), &self.signature)
    }
}

/// "This identity no longer holds this name since this time", signed by
/// the names key or by the identity. It names the name by its hash: the
/// registry may hold nothing else of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    #[serde(with = "b64_key")]
    pub identity: [u8; 32],
    #[serde(with = "hex_key")]
    pub name_hash: [u8; 32],
    /// Unix milliseconds.
    pub released_at: u64,
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

impl Release {
    pub fn statement(identity: &[u8; 32], name_hash: &[u8; 32], released_at: u64) -> String {
        format!("{RELEASED_PREFIX}{}:{}:{released_at}", b64(identity), hex(name_hash))
    }

    /// Signs a release with `seed`: the names key's, or the identity's own.
    pub fn issue(seed: &[u8; 32], identity: &[u8; 32], name_hash: &[u8; 32], released_at: u64) -> Release {
        Release {
            identity: *identity,
            name_hash: *name_hash,
            released_at,
            signature: SigningKey::from_bytes(seed).sign(Self::statement(identity, name_hash, released_at).as_bytes()).to_bytes().to_vec(),
        }
    }

    /// Holds when the names key or the identity signed exactly this.
    pub fn check(&self, names_key: &[u8; 32]) -> Result<(), Refused> {
        let statement = Self::statement(&self.identity, &self.name_hash, self.released_at);
        match signed_by(names_key, &statement, &self.signature) {
            Err(Refused::Signature) => signed_by(&self.identity, &statement, &self.signature),
            other => other,
        }
    }
}

/// "This is a names key from this time", signed by the root key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamesKey {
    #[serde(with = "b64_key")]
    pub key: [u8; 32],
    /// Unix milliseconds: what this key signs is dated from here on.
    pub from: u64,
    #[serde(with = "b64_bytes")]
    pub root_signature: Vec<u8>,
}

impl NamesKey {
    pub fn statement(key: &[u8; 32], from: u64) -> String {
        format!("{KEY_PREFIX}{}:{from}", b64(key))
    }

    /// Signs with the root key's seed.
    pub fn issue(root_seed: &[u8; 32], key: &[u8; 32], from: u64) -> NamesKey {
        NamesKey { key: *key, from, root_signature: SigningKey::from_bytes(root_seed).sign(Self::statement(key, from).as_bytes()).to_bytes().to_vec() }
    }

    /// Holds when the root key signed it.
    pub fn check(&self, root: &[u8; 32]) -> Result<(), Refused> {
        signed_by(root, &Self::statement(&self.key, self.from), &self.root_signature)
    }
}

/// "This is no longer a names key", signed by the root key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamesKeyEnded {
    #[serde(with = "b64_key")]
    pub key: [u8; 32],
    /// Unix milliseconds.
    pub at: u64,
    #[serde(with = "b64_bytes")]
    pub root_signature: Vec<u8>,
}

impl NamesKeyEnded {
    pub fn statement(key: &[u8; 32], at: u64) -> String {
        format!("{KEY_ENDED_PREFIX}{}:{at}", b64(key))
    }

    pub fn issue(root_seed: &[u8; 32], key: &[u8; 32], at: u64) -> NamesKeyEnded {
        NamesKeyEnded { key: *key, at, root_signature: SigningKey::from_bytes(root_seed).sign(Self::statement(key, at).as_bytes()).to_bytes().to_vec() }
    }

    pub fn check(&self, root: &[u8; 32]) -> Result<(), Refused> {
        signed_by(root, &Self::statement(&self.key, self.at), &self.root_signature)
    }
}

impl Grant {
    /// The whole check from the root key down: the root key named
    /// `names_key`, the grant is dated from that key's start, and that key
    /// signed it. Whether the key was ended since is for a reader on the
    /// network to look up ([`NamesKeyEnded`]).
    pub fn check_under(&self, names_key: &NamesKey, root: &[u8; 32]) -> Result<(), Refused> {
        names_key.check(root)?;
        if self.granted_at < names_key.from {
            return Err(Refused::BeforeKey);
        }
        self.check(&names_key.key)
    }
}

/// Where a name stands, from the statements a reader found for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    /// The identity that holds the name now, with its grant.
    pub holder: Option<Grant>,
    /// More than one identity holds a grant of the name that was not
    /// released. The registry never signs that; a reader that sees it has
    /// found a names key misused, or a release that has not reached it yet.
    /// The holder is then the latest grant, and a careful reader says so.
    pub contested: bool,
}

/// Reads the statements found for `name`: grants and releases that do not
/// hold, or are for another name, are left out; a grant is ended by a
/// release of the same name and identity at or after it; of what is left
/// the latest grant holds the name.
pub fn standing(name: &str, grants: &[Grant], releases: &[Release], names_key: &[u8; 32]) -> Standing {
    let hash = name_hash(name);
    let releases: Vec<&Release> = releases.iter().filter(|r| r.name_hash == hash && r.check(names_key).is_ok()).collect();
    let mut live: Vec<&Grant> = grants
        .iter()
        .filter(|g| g.name == name && g.check(names_key).is_ok())
        .filter(|g| !releases.iter().any(|r| r.identity == g.identity && r.released_at >= g.granted_at))
        .collect();
    live.sort_by(|a, b| b.granted_at.cmp(&a.granted_at).then(a.identity.cmp(&b.identity)));
    let contested = live.iter().any(|g| g.identity != live[0].identity);
    Standing { holder: live.first().map(|g| (*g).clone()), contested }
}

/// The name an identity holds now, from the statements found for the
/// identity: its latest grant that was not released. The reader still looks
/// the name itself up ([`standing`]) before saying nobody else holds it.
pub fn name_of(identity: &[u8; 32], grants: &[Grant], releases: &[Release], names_key: &[u8; 32]) -> Option<Grant> {
    let mut mine: Vec<&Grant> = grants
        .iter()
        .filter(|g| g.identity == *identity && g.check(names_key).is_ok())
        .filter(|g| !releases.iter().any(|r| r.identity == g.identity && r.name_hash == name_hash(&g.name) && r.released_at >= g.granted_at && r.check(names_key).is_ok()))
        .collect();
    mine.sort_by(|a, b| b.granted_at.cmp(&a.granted_at));
    mine.first().map(|g| (*g).clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMES: [u8; 32] = [1; 32];
    const DANA: [u8; 32] = [2; 32];
    const ACME: [u8; 32] = [3; 32];

    fn key(seed: &[u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(seed).verifying_key().to_bytes()
    }

    #[test]
    fn a_name_is_lowercase_and_starts_with_a_letter() {
        for good in ["a", "dana", "dana-b_2", &"a".repeat(30)] {
            assert!(valid_name(good), "{good}");
        }
        for bad in ["", "Dana", "2dana", "-dana", "da na", "dana.b", "dané", &"a".repeat(31), "dana:x"] {
            assert!(!valid_name(bad), "{bad}");
        }
        assert_eq!(normalize("  @Dana-B "), Some("dana-b".to_string()));
        assert_eq!(normalize("@"), None);
        // Fixed: a change here would move every name on the network.
        assert_eq!(hex(&name_hash("dana")), "2c9e0a2585dc7406589a3724f0027811506e0f133726303a15d6779d532a2573");
        assert_ne!(name_hash("dana"), name_hash("danb"));
    }

    #[test]
    fn a_grant_holds_only_as_the_names_key_signed_it() {
        // The same line every other implementation must sign and check.
        assert_eq!(Grant::statement(&[1; 32], "dana", 1_790_000_000_123), "flowsta-name-granted:v1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:2c9e0a2585dc7406589a3724f0027811506e0f133726303a15d6779d532a2573:1790000000123");
        assert_eq!(Release::statement(&[1; 32], &name_hash("dana"), 1_790_000_000_123), "flowsta-name-released:v1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:2c9e0a2585dc7406589a3724f0027811506e0f133726303a15d6779d532a2573:1790000000123");
        // And the same signature: Ed25519 signs one way, so any implementation
        // holding this seed must produce this.
        assert_eq!(b64(&Grant::issue(&NAMES, &[1; 32], "dana", 1_790_000_000_123).unwrap().signature), "J9IQmnjkEZhzWV9VByGHAa/azGQwyZcdEWIeidEsEKjMdGs7srS9cYfzHYJ2FhEOAudBSeTQgXxFzVZtwUU2BQ==");
        let grant = Grant::issue(&NAMES, &key(&DANA), "dana", 1000).unwrap();
        assert_eq!(grant.check(&key(&NAMES)), Ok(()));
        assert_eq!(grant.check(&key(&ACME)), Err(Refused::Signature), "another key is not the names key");
        assert_eq!(Grant { name: "acme".into(), ..grant.clone() }.check(&key(&NAMES)), Err(Refused::Signature));
        assert_eq!(Grant { identity: key(&ACME), ..grant.clone() }.check(&key(&NAMES)), Err(Refused::Signature));
        assert_eq!(Grant { granted_at: 999, ..grant.clone() }.check(&key(&NAMES)), Err(Refused::Signature));
        assert_eq!(Grant { signature: vec![0; 10], ..grant.clone() }.check(&key(&NAMES)), Err(Refused::Malformed));
        assert_eq!(Grant { name: "Dana".into(), ..grant.clone() }.check(&key(&NAMES)), Err(Refused::Name));
        // A person cannot grant themself a name.
        assert_eq!(Grant::issue(&DANA, &key(&DANA), "dana", 1000).unwrap().check(&key(&NAMES)), Err(Refused::Signature));
        assert_eq!(Grant::issue(&NAMES, &key(&DANA), "Dana", 1000), None);
        // From the root key down.
        const ROOT: [u8; 32] = [9; 32];
        let named = NamesKey::issue(&ROOT, &key(&NAMES), 500);
        assert_eq!(NamesKey::statement(&[1; 32], 1_790_000_000_123), "flowsta-names-key:v1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:1790000000123");
        assert_eq!(NamesKeyEnded::statement(&[1; 32], 1_790_000_000_123), "flowsta-names-key-ended:v1:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:1790000000123");
        assert_eq!(grant.check_under(&named, &key(&ROOT)), Ok(()));
        assert_eq!(grant.check_under(&named, &key(&ACME)), Err(Refused::Signature), "another key is not the root key");
        // A key that names itself, or that the names key names, is not a names key.
        assert_eq!(grant.check_under(&NamesKey::issue(&NAMES, &key(&NAMES), 500), &key(&ROOT)), Err(Refused::Signature));
        // The root key's word for one key does not cover another, or another start.
        assert_eq!(grant.check_under(&NamesKey { key: key(&ACME), ..named.clone() }, &key(&ROOT)), Err(Refused::Signature));
        assert_eq!(grant.check_under(&NamesKey { from: 499, ..named.clone() }, &key(&ROOT)), Err(Refused::Signature));
        // A real names key, a grant by someone else.
        assert_eq!(Grant::issue(&ACME, &key(&DANA), "dana", 1000).unwrap().check_under(&named, &key(&ROOT)), Err(Refused::Signature));
        // Dated before the key began.
        assert_eq!(grant.check_under(&NamesKey::issue(&ROOT, &key(&NAMES), 1001), &key(&ROOT)), Err(Refused::BeforeKey));
        let ended = NamesKeyEnded::issue(&ROOT, &key(&NAMES), 2000);
        assert_eq!(ended.check(&key(&ROOT)), Ok(()));
        assert_eq!(NamesKeyEnded::issue(&NAMES, &key(&NAMES), 2000).check(&key(&ROOT)), Err(Refused::Signature));
        assert_eq!(serde_json::from_str::<NamesKey>(&serde_json::to_string(&named).unwrap()).unwrap(), named);
        // As JSON, the way a Vault keeps it and a service hands it over.
        let json = serde_json::to_string(&grant).unwrap();
        assert_eq!(serde_json::from_str::<Grant>(&json).unwrap(), grant);
    }

    #[test]
    fn a_name_is_held_by_its_latest_grant_that_was_not_released() {
        let names = key(&NAMES);
        let (dana, acme) = (key(&DANA), key(&ACME));
        let first = Grant::issue(&NAMES, &dana, "studio", 1000).unwrap();
        assert_eq!(standing("studio", &[first.clone()], &[], &names), Standing { holder: Some(first.clone()), contested: false });
        assert_eq!(standing("other", &[first.clone()], &[], &names).holder, None);

        // Released by the registry, or by the person; not by anybody else.
        let studio = name_hash("studio");
        let by_registry = Release::issue(&NAMES, &dana, &studio, 2000);
        let by_dana = Release::issue(&DANA, &dana, &studio, 2000);
        let by_acme = Release::issue(&ACME, &dana, &studio, 2000);
        assert_eq!(serde_json::from_str::<Release>(&serde_json::to_string(&by_registry).unwrap()).unwrap(), by_registry);
        assert_eq!(standing("studio", &[first.clone()], &[by_registry.clone()], &names).holder, None);
        assert_eq!(standing("studio", &[first.clone()], &[by_dana], &names).holder, None);
        assert_eq!(standing("studio", &[first.clone()], &[by_acme], &names).holder, Some(first.clone()), "a stranger cannot release a name");
        // A release from before the grant does not end it (the name was taken again).
        let again = Grant::issue(&NAMES, &dana, "studio", 3000).unwrap();
        assert_eq!(standing("studio", &[first.clone(), again.clone()], &[by_registry.clone()], &names).holder, Some(again));

        // Passed on: released, then granted to someone else.
        let next = Grant::issue(&NAMES, &acme, "studio", 2500).unwrap();
        assert_eq!(standing("studio", &[first.clone(), next.clone()], &[by_registry], &names), Standing { holder: Some(next.clone()), contested: false });
        // The release has not reached this reader: the latest grant holds, and it says the name is contested.
        assert_eq!(standing("studio", &[first.clone(), next.clone()], &[], &names), Standing { holder: Some(next.clone()), contested: true });
        // A grant by another key changes nothing.
        let forged = Grant::issue(&ACME, &acme, "studio", 9000).unwrap();
        assert_eq!(standing("studio", &[first.clone(), forged], &[], &names), Standing { holder: Some(first.clone()), contested: false });

        // An identity's own name: its latest grant not released.
        let renamed = Grant::issue(&NAMES, &dana, "dana", 5000).unwrap();
        let left = Release::issue(&NAMES, &dana, &studio, 5000);
        assert_eq!(name_of(&dana, &[first.clone(), renamed.clone(), next], &[left], &names), Some(renamed));
        assert_eq!(name_of(&[9; 32], &[first], &[], &names), None);
    }
}
