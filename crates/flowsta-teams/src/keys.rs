//! The keys a person names when they start a team or join it, and the check
//! of what they sign from then on.
//!
//! Every device of a person holds their identity's key, also one that was
//! lost or stolen. What none of them holds is the key from the person's
//! recovery phrase. So a team is told that key once, by the person, in what
//! they sign to start or join: a device's signature then counts only with a
//! certificate that leads to it, and through no device the person took off
//! with the phrase. The identity's key alone signs nothing in a team.
//!
//! Where the keys are written: for the people who start a team, in its
//! founding agreement (`roles.custom.keys`), so in the team's id; for
//! everyone else beside their own signature ([`crate::Signature::keys`]),
//! which covers them, as the hash of the change does ([`placed_as`]).
//!
//! Someone outside the team can be named by its agreement, to take over or
//! to settle a tie. Where the team does not know them yet, the agreement
//! names their phrase key too, so nobody acts in their place with their
//! identity's key. They name their keys with each signature until they are
//! in the team: it is how a team hears of devices they took off meanwhile.

use flowsta_agreements as format;
use flowsta_certificates::{device_hash, DevicesOff, Lookup, Records};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// What a person names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersonKeys {
    /// The public key that comes from their recovery phrase. It never
    /// changes: whoever comes back to a team names the same.
    pub phrase_key: [u8; 32],
    /// The key that what is meant for them alone is sealed to, where it is
    /// not their identity's: the team's own secrets. Needed beside
    /// `devices_off`, as those devices hold the identity's.
    pub mail_key: Option<[u8; 32]>,
    /// Their latest statement that devices of theirs are off, where there is one.
    pub devices_off: Option<DevicesOff>,
}

impl PersonKeys {
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("phrase_key".into(), json!(hex::encode(self.phrase_key)));
        if let Some(key) = &self.mail_key {
            out.insert("mail_key".into(), json!(hex::encode(key)));
        }
        if let Some(off) = &self.devices_off {
            out.insert("devices_off".into(), serde_json::to_value(off).unwrap_or(Value::Null));
        }
        Value::Object(out)
    }

    pub fn from_value(value: &Value) -> Result<PersonKeys, String> {
        let map = value.as_object().ok_or("are not an object")?;
        if let Some(key) = map.keys().find(|key| !["phrase_key", "mail_key", "devices_off"].contains(&key.as_str())) {
            return Err(format!("hold \"{key}\", which is not part of them"));
        }
        let key = |name: &str| -> Result<Option<[u8; 32]>, String> {
            let Some(written) = map.get(name) else { return Ok(None) };
            key_from(written).map(Some).ok_or(format!("have a {name} that is not a key (64 characters, 0-9 and a-f)"))
        };
        Ok(PersonKeys {
            phrase_key: key("phrase_key")?.ok_or("have no phrase_key: the public key from their recovery phrase")?,
            mail_key: key("mail_key")?,
            devices_off: map.get("devices_off").map(|off| serde_json::from_value(off.clone()).map_err(|_| "have a devices_off that does not read".to_string())).transpose()?,
        })
    }

    /// SHA-256 of their canonical JSON, in hex: what a signature covers.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(format::canonical_json(&self.to_value()).as_bytes()))
    }
}

/// A key as it is written in what a team signs: one spelling only.
pub(crate) fn key_from(written: &Value) -> Option<[u8; 32]> {
    let text = written.as_str().filter(|text| text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))?;
    let mut key = [0u8; 32];
    hex::decode_to_slice(text, &mut key).ok()?;
    Some(key)
}

/// What a team knows of a person's keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownKeys {
    pub phrase_key: [u8; 32],
    pub mail_key: Option<[u8; 32]>,
    /// The number of their latest statement that devices are off; 0 before any.
    pub number: u64,
    /// Every device of theirs that is off, by the hash of its key, sorted.
    pub off: Vec<[u8; 32]>,
}

impl KnownKeys {
    /// What is known once `identity` has named `keys`. Whoever the team knew
    /// before names the same phrase key, and no older statement than the one
    /// it has: a device that is off stays off.
    pub fn named(keys: &PersonKeys, identity: &str, before: Option<&KnownKeys>) -> Result<KnownKeys, String> {
        let key = format::did_key(identity).ok_or("Whoever names their keys is not a Flowsta identity.")?;
        if keys.phrase_key == key {
            return Err("The key named as the one from a recovery phrase is the identity's own. Every device holds that one.".into());
        }
        if before.is_some_and(|before| before.phrase_key != keys.phrase_key) {
            return Err("This is not the recovery phrase's key the team knows this person by.".into());
        }
        let fresh = KnownKeys { phrase_key: keys.phrase_key, mail_key: None, number: 0, off: Vec::new() };
        match &keys.devices_off {
            None if before.is_none_or(|before| before.number == 0) => Ok(KnownKeys { mail_key: keys.mail_key, ..fresh }),
            None => Err("The team knows of devices this person took off, and what they name leaves that out.".into()),
            Some(said) => before.unwrap_or(&fresh).with_off(&key, keys.mail_key, said),
        }
    }

    /// What is known once a statement of theirs that devices are off is read.
    /// With it comes a new key for what is meant for them alone: a device that
    /// is off holds the identity's, and the one before.
    pub(crate) fn with_off(&self, identity: &[u8; 32], mail_key: Option<[u8; 32]>, said: &DevicesOff) -> Result<KnownKeys, String> {
        if said.identity != *identity {
            return Err("The statement that devices are off is another identity's.".into());
        }
        let not = |why: &str| format!("The statement that devices are off does not hold: {why}.");
        said.holds(&self.phrase_key).map_err(not)?;
        let off = said.after(self.number, &self.off).map_err(not)?;
        let mail_key = mail_key.filter(|key| key != identity).ok_or("Whoever took devices off names a new mail_key too: what is meant for them alone would reach those devices by the old one.")?;
        if off.len() > self.off.len() && self.mail_key == Some(mail_key) {
            return Err("The mail_key is the one from before these devices were off, and they hold it.".into());
        }
        Ok(KnownKeys { phrase_key: self.phrase_key, mail_key: Some(mail_key), number: said.number, off })
    }
}

/// What a person's signature is checked against: what the team knows of
/// their keys, and nothing from outside it, so that no two readers differ.
/// Of anyone else, what `beside` says.
pub(crate) struct InTeam<'a, R> {
    pub keys: &'a [(String, KnownKeys)],
    pub beside: &'a R,
}

impl<R> InTeam<'_, R> {
    fn of(&self, identity: &[u8; 32]) -> Option<&KnownKeys> {
        let did = format::did_of(identity);
        self.keys.iter().find(|(have, _)| *have == did).map(|(_, keys)| keys)
    }
}

impl<R: Records> Records for InTeam<'_, R> {
    fn enrollment_key(&self, identity: &[u8; 32], at_ms: u64) -> Lookup<Option<[u8; 32]>> {
        match self.of(identity) {
            Some(keys) => Lookup::Known(Some(keys.phrase_key)),
            None => self.beside.enrollment_key(identity, at_ms),
        }
    }
    fn removed_at(&self, identity: &[u8; 32], hash: &[u8; 32]) -> Lookup<Option<u64>> {
        match self.of(identity) {
            // The identity's own key vouches for no device: every device holds it.
            Some(keys) => Lookup::Known((keys.off.contains(hash) || *hash == device_hash(identity)).then_some(0)),
            None => self.beside.removed_at(identity, hash),
        }
    }
}

/// The keys a founding agreement names, by identity, as they are written.
/// The problem, where one does not read, is for the place of its identity.
pub fn keys_named(document: &Value) -> Result<Vec<(String, PersonKeys)>, (String, String)> {
    let blocks = document.get("blocks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let Some(written) = blocks.iter().find(|block| block.get("block").and_then(Value::as_str) == Some("roles")).and_then(|block| block.get("custom")?.get("keys")) else { return Ok(Vec::new()) };
    let written = written.as_object().filter(|written| !written.is_empty()).ok_or((String::new(), "must be an object: each person who starts the team, and the keys they name.".to_string()))?;
    written
        .iter()
        .map(|(did, keys)| {
            let problem = |why: String| (format!(".{did}"), why);
            let keys = PersonKeys::from_value(keys).map_err(|why| problem(format!("{why}.")))?;
            KnownKeys::named(&keys, did, None).map_err(problem)?;
            Ok((did.clone(), keys))
        })
        .collect()
}

/// Writes the keys of one of the people who start a team into its founding
/// agreement, before anyone signs it. Each person's program gives their own,
/// and signs only an agreement that names exactly those.
pub fn name_keys(document: &mut Value, did: &str, keys: &PersonKeys) {
    if let Some(custom) = roles_custom(document) {
        if !custom.get("keys").is_some_and(Value::is_object) {
            custom.insert("keys".into(), json!({}));
        }
        custom["keys"][did] = keys.to_value();
    }
}

/// Takes the keys out of a document that was copied from the founding
/// agreement to write a later version from: they are named once.
pub fn without_keys(document: &mut Value) {
    if let Some(custom) = roles_custom(document) {
        custom.remove("keys");
    }
}

fn roles_custom(document: &mut Value) -> Option<&mut Map<String, Value>> {
    document.get_mut("blocks")?.as_array_mut()?.iter_mut().find(|block| block.get("block").and_then(Value::as_str) == Some("roles"))?.get_mut("custom")?.as_object_mut()
}

/// What a change is placed as: the hash of its proposal, and with it the
/// keys anyone named with their signature on it, where someone did. It is
/// what [`crate::place_text`] and [`crate::entry_hash`] take for the
/// proposal, so nobody puts other keys into a change that was placed.
pub fn placed_as(proposal: &str, signatures: &[crate::Signature]) -> String {
    let mut named: Vec<String> = signatures.iter().filter_map(|signature| Some(format!("{}:{}", signature.signer, signature.keys.as_ref()?.hash()))).collect();
    if named.is_empty() {
        return proposal.to_string();
    }
    named.sort();
    hex::encode(Sha256::digest(format!("flowsta-team-named:v1:{proposal}:{}", named.join(",")).as_bytes()))
}
