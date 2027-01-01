//! What to do with a team's data once the person is no longer in the team.
//!
//! An app keeps what a team made on networks of its own, one for each
//! space the person's Vault gave it ([`crate::teams::space`]). When the
//! person leaves, is removed, or the team ends, the team's agreement says
//! what stays on their devices and whether they keep a copy of what they
//! added. The Vault works that out, waits where there is something to wait
//! for, and tells the app what to do. Only the app can do it.
//!
//! Ask with [`left`] when the app starts and about once an hour while it
//! runs. For each team in the answer:
//!
//! - [`Do::Wait`]: nothing yet. Show what you have, save nothing more of
//!   it, and **keep the team's network running**: what the person added
//!   last may not have reached anyone else yet, and after a day the answer
//!   is to remove it.
//! - [`Do::Copy`]: hand over a copy of what the person added, with
//!   [`hand_over`]. Remove nothing.
//! - [`Do::CopyAndRemove`]: hand over the copy, then ask again with its
//!   hash in [`Said::copies`].
//! - [`Do::Remove`]: remove the spaces named, and nothing else, and say
//!   which of them are gone with [`removed`]. Go by their names, never by
//!   a number: two spaces can have the same one.
//!
//! A team that is not in the answer says nothing: everything of it stays,
//! or the Vault cannot tell. The same goes for one that
//! [`crate::teams::teams`] no longer gives. Remove only what an answer
//! names.
//!
//! Three things only your app can know:
//!
//! - **The team has what the person added last.** Right after they pressed
//!   Leave the Vault says to wait, for a day at most. Name the team in
//!   [`Said::shared`] once you know that someone else in the team holds all
//!   of it, and there is nothing to wait for. If you can't tell, leave it
//!   out.
//! - **Another identity still needs the space.** Two of one person's
//!   identities can be in the same team, whose space has one name. Keep a
//!   note of which identities you were given each space for ([`Holders`]),
//!   and remove it only once every one of them was itself told to. One that
//!   is out of the team can still be waiting, or be owed its copy.
//! - **What the copy holds.** Only what the person added themselves, in a
//!   form they can read without your app. Nothing by anyone else. If you
//!   can't read all of it just now, hand over nothing and try again later.
//!   If they added nothing, hand over a copy that says so.
//!
//! Every answer is signed by the person's device over a value this call
//! made up, for your app alone, and counts for five minutes. [`left`] and
//! [`hand_over`] check that for you and give an error when it does not
//! hold. Then nothing is to be removed. Whether that device was taken off
//! the identity since is not looked up.
//!
//! ```no_run
//! # async fn demo(vault: &flowsta_vault_client::VaultClient, identity: &str) -> Result<(), flowsta_vault_client::leaving::LeavingError> {
//! use flowsta_vault_client::leaving::{self, Do, Holders, Said};
//! # fn what_they_added(_: &str) -> Option<Vec<u8>> { None }
//! # fn remove_space(_: &str) -> bool { true }
//! # fn load() -> Holders { Holders::default() }
//! # fn save(_: &Holders) {}
//!
//! let mut said = Said::default();
//! for team in leaving::left(vault, identity, &said).await? {
//!     if matches!(team.what, Do::Copy | Do::CopyAndRemove) {
//!         // None: not all of it could be read. Next time, then.
//!         let Some(data) = what_they_added(&team.team) else { continue };
//!         let copy = leaving::hand_over(vault, identity, &team.team, &data, Some("application/json")).await?;
//!         said.copies.insert(team.team.clone(), copy.hash);
//!     }
//! }
//! // Asked again right before anything is removed.
//! for team in leaving::left(vault, identity, &said).await? {
//!     // Noted with `Holders::given` each time `teams::space` gave one.
//!     // Load, strike and save with nothing in between: another part of
//!     // your app may note one meanwhile.
//!     let mut holders = load();
//!     // Those no other identity needs. Empty while nothing is to go.
//!     let free = holders.strike(&team);
//!     save(&holders);
//!     // Gone for this identity: removed, or left to another one.
//!     let gone: Vec<String> = team.spaces.iter().filter(|space| team.may_remove() && (!free.contains(space) || remove_space(space))).cloned().collect();
//!     if !gone.is_empty() {
//!         leaving::removed(vault, identity, &team.team, &gone, None).await?;
//!     }
//! }
//! # Ok(()) }
//! ```

use crate::teams::{refusal, TeamsError};
use crate::vault::{Refused, VaultClient};
use flowsta_certificates::{verify, Capability, Claim, DeviceCertificate, NoRecords};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long an answer counts.
const GOOD: Duration = Duration::from_secs(5 * 60);

/// What to do with what the app holds of one team.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Do {
    /// Nothing yet. `until`: a time in Unix milliseconds, where one is
    /// known. Ask again then.
    Wait { until: Option<u64> },
    /// Hand over a copy of what the person added. Everything stays.
    Copy,
    /// Hand over a copy of what the person added, then ask again.
    CopyAndRemove,
    /// Remove it. `copy`: the hash of the copy this rests on, where the
    /// person keeps one.
    Remove { copy: Option<String> },
}

/// A team the person is no longer in, and what to do with what the app
/// holds of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    /// The team's id.
    pub team: String,
    /// The last of the team's homes this is about, to show or to log. Not
    /// to choose by: another space can have the same number.
    pub generation: u32,
    /// The spaces this is about, each by [`crate::teams::Space::space`].
    /// These and no others.
    pub spaces: Vec<String>,
    pub what: Do,
    /// The identity it is about.
    identity: [u8; 32],
    good: Good,
}

impl Left {
    /// True while the app is to remove [`Left::spaces`]: the Vault said so,
    /// less than five minutes ago. Later, ask again.
    pub fn may_remove(&self) -> bool {
        matches!(self.what, Do::Remove { .. }) && self.good.now()
    }
}

/// Which of the person's identities your app was given each space for. It
/// reads and writes as JSON. Keep one for all identities, beside the
/// networks themselves, and load, change and save it with nothing in
/// between. If it can't be read, remove nothing: a space that nobody is
/// noted for counts as needed by nobody.
///
/// Two identities of one person can be in the same team, and its space has
/// one name for both. The space goes only once each of them was told to
/// remove it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Holders(BTreeMap<String, BTreeSet<String>>);

impl Holders {
    /// Notes that your app was given `space` ([`crate::teams::Space::space`])
    /// for `identity`. Call it each time [`crate::teams::space`] gives one,
    /// before anything is kept there: [`Holders::strike`] knows of nobody
    /// who is not noted. False when that is not a Flowsta identity, and
    /// nothing was noted.
    #[must_use]
    pub fn given(&mut self, space: &str, identity: &str) -> bool {
        let Some(key) = key_of(identity) else { return false };
        self.0.entry(space.to_string()).or_default().insert(hex::encode(key));
        true
    }

    /// Strikes the identity `left` is about off its spaces, and gives those
    /// that no other identity needs: the ones to remove. Nothing is struck
    /// off, and none is given, unless [`Left::may_remove`]. Save this before
    /// you remove them. One that could not be removed is given again the
    /// next time the Vault names it.
    #[must_use]
    pub fn strike(&mut self, left: &Left) -> Vec<String> {
        if !left.may_remove() {
            return Vec::new();
        }
        let who = hex::encode(left.identity);
        left.spaces
            .iter()
            .filter(|space| {
                let Some(others) = self.0.get_mut(*space) else { return true };
                others.remove(&who);
                let free = others.is_empty();
                if free {
                    self.0.remove(*space);
                }
                free
            })
            .cloned()
            .collect()
    }
}

/// How long an answer counts: by the clock, and by the time that passed
/// since it was asked for, so that a clock that is set back adds nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Good {
    asked: Instant,
    asked_ms: u64,
    ends: u64,
}

impl Good {
    fn now(&self) -> bool {
        self.at(now_ms(), self.asked.elapsed())
    }

    fn at(&self, now: u64, passed: Duration) -> bool {
        passed <= GOOD && now >= self.asked_ms && now <= self.ends && self.ends - self.asked_ms <= 2 * GOOD.as_millis() as u64
    }
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|since| since.as_millis() as u64).unwrap_or(0)
}

/// What the app knows that the Vault does not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Said {
    /// The copies handed over, by team: each by [`Copied::hash`].
    pub copies: BTreeMap<String, String>,
    /// The teams that have everything the person added: you know that it is
    /// on the device of someone else in the team. Leave out one you can't
    /// tell of: the Vault then waits a day.
    pub shared: Vec<String>,
}

/// A copy the Vault keeps for the person. It was read back after it was
/// written, and is the same as what was handed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copied {
    pub team: String,
    /// SHA-256 of the copy, 64 hex characters. Hand it back in [`Said::copies`].
    pub hash: String,
    pub size: u64,
}

/// Why the Vault gave no answer the app can act on. Whatever it is,
/// nothing is to be removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeavingError {
    /// No Vault of this user answered.
    VaultNotFound,
    /// The Vault is locked. Ask again once it is unlocked.
    VaultLocked,
    /// The Vault holds another identity than the one asked for.
    IdentityMismatch,
    /// This app is not linked in the Vault. Sign in with Flowsta first.
    NotLinked,
    /// The Vault refused to say which app the call is from: see [`Refused`].
    Refused(Refused),
    /// The answer is not signed for this call by a device of this person.
    NotSigned(String),
    /// The Vault asks for no copy of this team.
    NoCopyDue,
    /// The copy holds nothing. If the person added nothing, hand over one
    /// that says so.
    CopyEmpty,
    /// The copy is larger than the Vault takes.
    CopyTooLarge,
    /// The Vault could not keep the copy. Try again shortly.
    CopyNotKept(String),
    /// The app was not told to remove anything of this team.
    NothingToRemove,
    /// The Vault cannot say just now. Try again shortly.
    NotReady,
    /// This Vault does not do this yet (it is older than 2.0).
    NotAvailable,
    /// Anything else, with the Vault's own words.
    Other(String),
}

impl std::fmt::Display for LeavingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LeavingError::VaultNotFound => write!(f, "Flowsta Vault did not answer"),
            LeavingError::VaultLocked => write!(f, "Flowsta Vault is locked"),
            LeavingError::IdentityMismatch => write!(f, "Flowsta Vault has another identity open"),
            LeavingError::NotLinked => write!(f, "this app is not linked in Flowsta Vault"),
            LeavingError::Refused(r) => write!(f, "{r}"),
            LeavingError::NotSigned(why) => write!(f, "the answer does not hold: {why}"),
            LeavingError::NoCopyDue => write!(f, "no copy is asked for"),
            LeavingError::CopyEmpty => write!(f, "the copy holds nothing"),
            LeavingError::CopyTooLarge => write!(f, "the copy is too large"),
            LeavingError::CopyNotKept(why) => write!(f, "the copy was not kept: {why}"),
            LeavingError::NothingToRemove => write!(f, "nothing of this team was to be removed"),
            LeavingError::NotReady => write!(f, "Flowsta Vault cannot say just now"),
            LeavingError::NotAvailable => write!(f, "this Flowsta Vault is older than 2.0"),
            LeavingError::Other(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for LeavingError {}

fn why_not(status: reqwest::StatusCode, body: &Value) -> LeavingError {
    match body["error"].as_str() {
        Some("no_copy_due") => return LeavingError::NoCopyDue,
        Some("empty_copy") => return LeavingError::CopyEmpty,
        Some("backup_too_large") => return LeavingError::CopyTooLarge,
        Some("not_kept") => return LeavingError::CopyNotKept(body["description"].as_str().unwrap_or("").to_string()),
        Some("no_such_team") => return LeavingError::NothingToRemove,
        // A body too large for the Vault's port is turned away before it is read.
        _ if status == reqwest::StatusCode::PAYLOAD_TOO_LARGE => return LeavingError::CopyTooLarge,
        _ => {}
    }
    match refusal(status, body) {
        TeamsError::VaultNotFound => LeavingError::VaultNotFound,
        TeamsError::VaultLocked => LeavingError::VaultLocked,
        TeamsError::IdentityMismatch => LeavingError::IdentityMismatch,
        TeamsError::NotLinked => LeavingError::NotLinked,
        TeamsError::Refused(r) => LeavingError::Refused(r),
        TeamsError::NotReady => LeavingError::NotReady,
        TeamsError::NotAvailable => LeavingError::NotAvailable,
        TeamsError::Other(why) => LeavingError::Other(why),
        other => LeavingError::Other(other.to_string()),
    }
}

/// `identity`: the one the app acts for. The Vault refuses the call when it
/// has another one open, so that nothing is kept or noted for the wrong one.
async fn ask(vault: &VaultClient, identity: &str, path: &str, mut body: Value, timeout: Duration) -> Result<Value, LeavingError> {
    body["expected_identity"] = json!(identity.strip_prefix("did:flowsta:").unwrap_or(identity));
    let url = format!("{}{path}", vault.base_url().await);
    let resp = vault.post(&url, body).timeout(timeout).send().await.map_err(|_| LeavingError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<Value>().await.unwrap_or(Value::Null);
    if status.is_success() {
        Ok(body)
    } else {
        Err(why_not(status, &body))
    }
}

/// The key of an identity, written `did:flowsta:uhCAk...` or `uhCAk...`.
/// The last four of its 39 bytes say where it is in a network, and are not
/// compared: two lines of Holochain write them in two ways.
fn key_of(identity: &str) -> Option<[u8; 32]> {
    let raw = crate::identity::parse_agent_key(identity.strip_prefix("did:flowsta:").unwrap_or(identity)).ok()?;
    if raw[..3] != [0x84, 0x20, 0x24] {
        return None;
    }
    raw[3..35].try_into().ok()
}

/// One call, and what its answer has to be signed for.
struct Asked<'a> {
    client_id: &'a str,
    nonce: String,
    /// The key of the identity the app acts for.
    identity: [u8; 32],
    at: Instant,
    at_ms: u64,
}

impl<'a> Asked<'a> {
    fn new(vault: &'a VaultClient, identity: &str) -> Result<Asked<'a>, LeavingError> {
        use rand::RngCore;
        let client_id = vault.client_id().ok_or_else(|| LeavingError::Other("give the client your app's client id first".into()))?;
        let identity = key_of(identity).ok_or_else(|| LeavingError::Other("that is not a Flowsta identity".into()))?;
        let mut nonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        Ok(Asked { client_id, nonce: hex::encode(nonce), identity, at: Instant::now(), at_ms: now_ms() })
    }

    /// The identity the answer is from, which has to be the one asked for.
    fn whose<'v>(&self, body: &'v Value) -> Result<&'v str, LeavingError> {
        let did = body["did"].as_str().unwrap_or("");
        match key_of(did) {
            Some(key) if key == self.identity => Ok(did),
            Some(_) => Err(LeavingError::IdentityMismatch),
            None => Err(LeavingError::NotSigned("it names no identity".into())),
        }
    }

    /// Checks that `text` was signed by this person's device, just now.
    fn holds(&self, did: &str, text: &str, ends: u64, signed: &Value) -> Result<Good, LeavingError> {
        let not = |why: &str| LeavingError::NotSigned(why.to_string());
        let bytes = |name: &str| signed[name].as_str().and_then(|text| hex::decode(text).ok());
        if signed["signer"].as_str() != Some(did) {
            return Err(not("someone else signed it"));
        }
        let signature = bytes("signature").ok_or_else(|| not("it carries no signature"))?;
        let at_ms = signed["at"].as_u64().ok_or_else(|| not("its signature has no time"))?;
        let signer: [u8; 32] = match &signed["device_key"] {
            Value::Null => self.identity,
            _ => bytes("device_key").and_then(|key| key.try_into().ok()).ok_or_else(|| not("its device key does not read"))?,
        };
        let certificate: Option<DeviceCertificate> = match &signed["certificate"] {
            Value::Null => None,
            certificate => Some(serde_json::from_value(certificate.clone()).map_err(|_| not("its certificate does not read"))?),
        };
        let claim = Claim { identity: &self.identity, signer: &signer, payload: text.as_bytes(), signature: &signature, certificate: certificate.as_ref(), needs: Capability::Sign, at_ms };
        // Whether the device was taken off the identity since is the Vault's
        // to know: this is the Vault on the person's own device.
        verify(&claim, &NoRecords).map_err(|why| LeavingError::NotSigned(why.to_string()))?;
        let good = Good { asked: self.at, asked_ms: self.at_ms, ends };
        if !good.now() {
            return Err(not("it is no longer good"));
        }
        Ok(good)
    }

    fn read_left(&self, did: &str, one: &Value, said: &Said) -> Result<Left, LeavingError> {
        let not = |why: &str| LeavingError::NotSigned(why.to_string());
        let team = one["team"].as_str().ok_or_else(|| not("it names no team"))?;
        let generation: u32 = one["generation"].as_u64().and_then(|number| number.try_into().ok()).ok_or_else(|| not("it names no home"))?;
        let spaces: Option<Vec<String>> = one["spaces"].as_array().and_then(|all| all.iter().map(|space| space.as_str().map(str::to_string)).collect());
        // A comma is what stands between two of them in what is signed.
        let spaces = spaces.filter(|all| !all.is_empty() && all.iter().all(|space| !space.is_empty() && !space.contains([',', ':']))).ok_or_else(|| not("it names no spaces"))?;
        let word = one["do"].as_str().ok_or_else(|| not("it does not say what to do"))?;
        let ends = one["ends"].as_u64().ok_or_else(|| not("it does not say until when it counts"))?;
        let (until, copy) = (one["until"].as_u64(), one["copy"].as_str());
        let shared = one["shared"].as_bool().unwrap_or(false);
        let text = format!(
            "flowsta-team-past:v1:{}:{}:{team}:{did}:{generation}:{word}:{}:{}:{}:{}:{ends}",
            self.client_id,
            self.nonce,
            until.map_or("-".to_string(), |until| until.to_string()),
            copy.unwrap_or("-"),
            if shared { "shared" } else { "-" },
            spaces.join(",")
        );
        let good = self.holds(did, &text, ends, &one["signed"])?;
        // Someone else said so in this app's name: the day is not over.
        if shared && !said.shared.iter().any(|name| name == team) {
            return Err(not("it rests on a word this app did not give"));
        }
        // Never on a copy this app did not name: the person would be left without theirs.
        if word == "remove" && copy.is_some_and(|hash| said.copies.get(team).map(String::as_str) != Some(hash)) {
            return Err(not("it rests on a copy this app did not name"));
        }
        let what = match word {
            "copy" => Do::Copy,
            "copy_and_remove" => Do::CopyAndRemove,
            "remove" => Do::Remove { copy: copy.map(str::to_string) },
            // A word of a later Vault, too: nothing is removed on one that is not known here.
            _ => Do::Wait { until },
        };
        Ok(Left { team: team.to_string(), generation, spaces, what, identity: self.identity, good })
    }
}

/// The teams the person is no longer in whose space this app was given on
/// this device, and what to do with each.
///
/// `identity` is the identity the app acts for: the person's
/// `did:flowsta:` id, or the key the app was linked with
/// (`IdentityLinkData::vault_agent_pub_key`). With another one open in the
/// Vault the answer is [`LeavingError::IdentityMismatch`]. The client needs
/// the app's client id and its link token.
pub async fn left(vault: &VaultClient, identity: &str, said: &Said) -> Result<Vec<Left>, LeavingError> {
    let asked = Asked::new(vault, identity)?;
    let body = ask(vault, identity, "/team-past", json!({ "nonce": asked.nonce, "copies": said.copies, "shared": said.shared }), Duration::from_secs(30)).await?;
    let did = asked.whose(&body)?;
    let past = body["past"].as_array().ok_or_else(|| LeavingError::NotSigned("it holds no list".into()))?;
    past.iter().map(|one| asked.read_left(did, one, said)).collect()
}

/// Hands over a copy of what the person added to a team, for the Vault to
/// keep for them. Only what they added themselves, and all of it: if you
/// can't read all of it just now, hand over nothing and try again later.
/// One that holds nothing is refused ([`LeavingError::CopyEmpty`]). Where
/// the answer is [`Do::CopyAndRemove`] it can be sent again until the app
/// has removed its data: the last one counts.
pub async fn hand_over(vault: &VaultClient, identity: &str, team: &str, data: &[u8], content_type: Option<&str>) -> Result<Copied, LeavingError> {
    use base64::Engine;
    if data.is_empty() {
        return Err(LeavingError::CopyEmpty);
    }
    let asked = Asked::new(vault, identity)?;
    let mut body = json!({ "team": team, "nonce": asked.nonce, "data_base64": base64::engine::general_purpose::STANDARD.encode(data) });
    if let Some(content_type) = content_type {
        body["content_type"] = json!(content_type);
    }
    let kept = ask(vault, identity, "/team-copy", body, Duration::from_secs(120)).await?;
    let did = asked.whose(&kept)?;
    let hash = hex::encode(Sha256::digest(data));
    // Made from what was handed over here, and not from what the answer says it was.
    let (size, ends) = (data.len() as u64, kept["ends"].as_u64().unwrap_or(0));
    let text = format!("flowsta-team-copy:v1:{}:{}:{team}:{did}:{hash}:{size}:{ends}", asked.client_id, asked.nonce);
    asked.holds(did, &text, ends, &kept["signed"])?;
    Ok(Copied { team: team.to_string(), hash, size })
}

/// Tells the Vault that the app removed these spaces of a team, after
/// [`Do::Remove`]. Only those that are gone: the Vault names a space no more
/// once it was reported. One that stays because another identity needs it
/// ([`Holders`]) is reported for the identity that was told to remove it.
/// `count`: how many things were in them, where the app can say. The person
/// sees it in their Vault. Gives how many of the spaces the app had been
/// told to remove.
pub async fn removed(vault: &VaultClient, identity: &str, team: &str, spaces: &[String], count: Option<u64>) -> Result<u64, LeavingError> {
    let mut body = json!({ "team": team, "spaces": spaces });
    if let Some(count) = count {
        body["count"] = json!(count);
    }
    key_of(identity).ok_or_else(|| LeavingError::Other("that is not a Flowsta identity".into()))?;
    let noted = ask(vault, identity, "/team-left", body, Duration::from_secs(30)).await?;
    Ok(noted["noted"].as_u64().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{test_vault, VaultConfig};
    use ed25519_dalek::{Signer, SigningKey};

    const IDENTITY: [u8; 32] = [1; 32];
    const DEVICE: [u8; 32] = [2; 32];

    fn public(seed: [u8; 32]) -> [u8; 32] {
        SigningKey::from_bytes(&seed).verifying_key().to_bytes()
    }

    fn agent(seed: [u8; 32], ending: u8) -> String {
        use base64::Engine;
        let raw = [&[0x84, 0x20, 0x24][..], &public(seed), &[ending; 4]].concat();
        format!("u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
    }

    fn did(seed: [u8; 32]) -> String {
        format!("did:flowsta:{}", agent(seed, 7))
    }

    /// As the Vault's device signs: with its own key and its certificate.
    fn sign(text: &str, capability: Capability) -> Value {
        let at = now_ms();
        let certificate = DeviceCertificate::issue(&IDENTITY, public(DEVICE), "install", &[capability], at - 1000);
        json!({ "signer": did(IDENTITY), "at": at, "device_key": hex::encode(public(DEVICE)), "certificate": certificate, "signature": hex::encode(SigningKey::from_bytes(&DEVICE).sign(text.as_bytes()).to_bytes()) })
    }

    /// The value another call made up.
    fn another_call() -> String {
        hex::encode(rand::random::<[u8; 32]>())
    }

    /// One team of an answer as the Vault writes it.
    fn told(nonce: &str, word: &str, until: Option<u64>, copy: Option<&str>, ends: u64) -> Value {
        let text = format!("flowsta-team-past:v1:app1:{nonce}:team:{}:2:{word}:{}:{}:-:one,two:{ends}", did(IDENTITY), until.map_or("-".into(), |until| until.to_string()), copy.unwrap_or("-"));
        let mut out = json!({ "team": "team", "generation": 2, "spaces": ["one", "two"], "do": word, "ends": ends, "signed": sign(&text, Capability::Sign) });
        if let Some(until) = until {
            out["until"] = json!(until);
        }
        if let Some(copy) = copy {
            out["copy"] = json!(copy);
        }
        out
    }

    fn client(vault: &test_vault::TestVault) -> VaultClient {
        let client = VaultClient::new(VaultConfig { origin: "testapp://app".into(), only_port: Some(vault.port), client_id: Some("app1".into()) }).unwrap();
        client.set_link_token(Some("tok".into()));
        client
    }

    fn vault_with(other: impl Fn(&test_vault::Seen) -> (u16, Value) + Send + 'static) -> test_vault::TestVault {
        test_vault::start(move |seen| if seen.path() == "/status" { (200, json!({ "running": true, "unlocked": true, "initialized": true, "agent_pub_key": agent(IDENTITY, 7) })) } else { other(seen) })
    }

    /// What `left` makes of an answer that `change` was done to.
    async fn heard(said: &Said, word: &'static str, until: Option<u64>, copy: Option<&'static str>, change: impl Fn(&mut Value) + Send + 'static) -> Result<Vec<Left>, LeavingError> {
        let vault = vault_with(move |seen| {
            let nonce = seen.body["nonce"].as_str().unwrap();
            let mut body = json!({ "did": did(IDENTITY), "past": [told(nonce, word, until, copy, now_ms() + 300_000)] });
            change(&mut body);
            (200, body)
        });
        left(&client(&vault), &agent(IDENTITY, 9), said).await
    }

    fn refused(got: Result<Vec<Left>, LeavingError>) -> bool {
        matches!(got, Err(LeavingError::NotSigned(_)))
    }

    #[tokio::test]
    async fn an_app_hears_what_to_do_and_only_remove_lets_it_remove() {
        let none = Said::default();
        let got = heard(&none, "remove", None, None, |_| ()).await.unwrap();
        assert_eq!((got[0].team.as_str(), got[0].generation, got[0].spaces.clone(), got[0].what.clone()), ("team", 2, vec!["one".to_string(), "two".into()], Do::Remove { copy: None }));
        assert!(got[0].may_remove());
        for (word, until, what) in [("wait", Some(9), Do::Wait { until: Some(9) }), ("wait", None, Do::Wait { until: None }), ("copy", None, Do::Copy), ("copy_and_remove", None, Do::CopyAndRemove), ("burn", None, Do::Wait { until: None })] {
            let got = heard(&none, word, until, None, |_| ()).await.unwrap();
            assert!(got[0].what == what && !got[0].may_remove(), "{word}");
        }
        // On a copy: only the one this app named.
        let named = Said { copies: [("team".to_string(), "aa".to_string())].into(), ..Default::default() };
        assert!(heard(&named, "remove", None, Some("aa"), |_| ()).await.unwrap()[0].may_remove());
        assert!(refused(heard(&named, "remove", None, Some("bb"), |_| ()).await) && refused(heard(&none, "remove", None, Some("aa"), |_| ()).await));
    }

    #[tokio::test]
    async fn an_answer_that_was_changed_or_is_not_for_this_call_is_refused() {
        let none = Said::default();
        let changes: Vec<fn(&mut Value)> = vec![
            |body| body["past"][0]["do"] = json!("remove"),
            |body| body["past"][0]["team"] = json!("another"),
            |body| body["past"][0]["generation"] = json!(3),
            |body| body["past"][0]["spaces"] = json!(["one", "two", "three"]),
            |body| body["past"][0]["spaces"] = json!(["one,two"]),
            |body| body["past"][0]["spaces"] = json!([]),
            |body| body["past"][0]["ends"] = json!(now_ms() + 250_000),
            |body| body["past"][0]["shared"] = json!(true),
            |body| body["past"][0]["signed"] = Value::Null,
            |body| body["past"][0]["signed"]["certificate"] = Value::Null,
            |body| body["past"][0]["signed"]["signer"] = json!(did([3; 32])),
            // Signed for another call, by a device that may not sign, and for too long.
            |body| body["past"][0] = told(&another_call(), "wait", None, None, now_ms() + 300_000),
            |body| body["past"] = json!("none"),
            |body| body["did"] = json!("someone"),
        ];
        for (number, change) in changes.into_iter().enumerate() {
            assert!(refused(heard(&none, "wait", None, None, change).await), "change {number}");
        }
        assert_eq!(heard(&none, "wait", None, None, |body| body["did"] = json!(did([3; 32]))).await, Err(LeavingError::IdentityMismatch));
        // One that is not for this call beside one that is: none of them counts.
        assert!(refused(heard(&none, "remove", None, None, |body| { let bad = told(&another_call(), "remove", None, None, now_ms() + 300_000); body["past"].as_array_mut().unwrap().push(bad) }).await));
    }

    #[tokio::test]
    async fn a_device_that_may_not_sign_and_an_answer_for_too_long_do_not_count() {
        for (capability, lasts) in [(Capability::Invite, 300_000), (Capability::Sign, 3_600_000), (Capability::Sign, 0)] {
            let vault = vault_with(move |seen| {
                let ends = now_ms() + lasts - u64::from(lasts == 0) * 1000;
                let text = format!("flowsta-team-past:v1:app1:{}:team:{}:1:remove:-:-:-:one:{ends}", seen.body["nonce"].as_str().unwrap(), did(IDENTITY));
                (200, json!({ "did": did(IDENTITY), "past": [{ "team": "team", "generation": 1, "spaces": ["one"], "do": "remove", "ends": ends, "signed": sign(&text, capability) }] }))
            });
            assert!(refused(left(&client(&vault), &did(IDENTITY), &Said::default()).await), "{lasts}");
        }
    }

    #[test]
    fn an_answer_counts_for_five_minutes_whatever_the_clock_does() {
        let good = Good { asked: Instant::now(), asked_ms: 1_000_000, ends: 1_300_000 };
        let passed = Duration::from_secs;
        assert!(good.at(1_000_000, passed(0)) && good.at(1_300_000, passed(300)));
        assert!(!good.at(1_300_001, passed(10)), "its end by the clock");
        assert!(!good.at(1_100_000, passed(301)), "the clock was set back");
        assert!(!good.at(999_999, passed(10)));
        assert!(!Good { ends: 9_000_000, ..good }.at(1_100_000, passed(10)), "signed for longer than a Vault does");
    }

    #[tokio::test]
    async fn a_copy_counts_only_when_the_vault_says_it_kept_what_was_handed_over() {
        let data = b"what I added";
        let hash = hex::encode(Sha256::digest(data));
        let keeps = |hash: String, size: usize| {
            vault_with(move |seen| {
                let ends = now_ms() + 300_000;
                let text = format!("flowsta-team-copy:v1:app1:{}:team:{}:{hash}:{size}:{ends}", seen.body["nonce"].as_str().unwrap(), did(IDENTITY));
                (200, json!({ "did": did(IDENTITY), "team": "team", "hash": hash, "size": size, "ends": ends, "signed": sign(&text, Capability::Sign) }))
            })
        };
        let vault = keeps(hash.clone(), data.len());
        assert_eq!(hand_over(&client(&vault), &did(IDENTITY), "team", data, Some("text/plain")).await, Ok(Copied { team: "team".into(), hash: hash.clone(), size: 12 }));
        let sent = &vault.seen_on("/team-copy")[0].body;
        assert_eq!((&sent["data_base64"], &sent["content_type"], &sent["link_token"], &sent["client_id"]), (&json!("d2hhdCBJIGFkZGVk"), &json!("text/plain"), &json!("tok"), &json!("app1")));
        for (hash, size) in [("00".repeat(32), data.len()), (hash, 11)] {
            assert!(matches!(hand_over(&client(&keeps(hash, size)), &did(IDENTITY), "team", data, None).await, Err(LeavingError::NotSigned(_))));
        }
        // One that holds nothing is not sent.
        let vault = keeps(hex::encode(Sha256::digest(b"")), 0);
        assert_eq!(hand_over(&client(&vault), &did(IDENTITY), "team", b"", None).await, Err(LeavingError::CopyEmpty));
        assert!(vault.seen_on("/team-copy").is_empty());
        for (status, error, what) in [(404, "no_copy_due", LeavingError::NoCopyDue), (400, "empty_copy", LeavingError::CopyEmpty), (413, "backup_too_large", LeavingError::CopyTooLarge), (503, "not_kept", LeavingError::CopyNotKept("full".into())), (404, "", LeavingError::NotAvailable)] {
            let vault = vault_with(move |_| (status, json!({ "error": error, "description": "full" })));
            assert_eq!(hand_over(&client(&vault), &did(IDENTITY), "team", data, None).await, Err(what));
        }
    }

    #[tokio::test]
    async fn what_was_removed_is_said_with_its_count() {
        let vault = vault_with(|seen| if seen.body["team"] == "team" { (200, json!({ "noted": 2 })) } else { (404, json!({ "error": "no_such_team" })) });
        let (client, spaces) = (client(&vault), ["one".to_string(), "two".to_string()]);
        assert_eq!(removed(&client, &did(IDENTITY), "team", &spaces, Some(41)).await, Ok(2));
        assert_eq!(removed(&client, &did(IDENTITY), "another", &spaces, None).await, Err(LeavingError::NothingToRemove));
        let sent = vault.seen_on("/team-left");
        assert_eq!((&sent[0].body["count"], &sent[0].body["spaces"], sent[1].body.get("count")), (&json!(41), &json!(["one", "two"]), None));
        // Said for the app and for one identity.
        assert!(sent.iter().all(|seen| seen.body["link_token"] == "tok" && seen.body["expected_identity"] == agent(IDENTITY, 7)));
        assert!(matches!(removed(&client, "someone", "team", &spaces, None).await, Err(LeavingError::Other(_))));
    }

    #[tokio::test]
    async fn an_answer_that_rests_on_the_team_having_it_counts_only_where_the_app_said_so() {
        let answers = |signed_as: &'static str| {
            vault_with(move |seen| {
                let ends = now_ms() + 300_000;
                let text = format!("flowsta-team-past:v1:app1:{}:team:{}:1:remove:-:-:{signed_as}:one:{ends}", seen.body["nonce"].as_str().unwrap(), did(IDENTITY));
                (200, json!({ "did": did(IDENTITY), "past": [{ "team": "team", "generation": 1, "spaces": ["one"], "do": "remove", "shared": true, "ends": ends, "signed": sign(&text, Capability::Sign) }] }))
            })
        };
        let said = Said { shared: vec!["team".into()], ..Default::default() };
        assert!(left(&client(&answers("shared")), &did(IDENTITY), &said).await.unwrap()[0].may_remove());
        assert!(refused(left(&client(&answers("shared")), &did(IDENTITY), &Said::default()).await));
        assert!(refused(left(&client(&answers("-")), &did(IDENTITY), &said).await));
    }

    #[test]
    fn a_space_goes_only_once_every_identity_it_was_given_for_was_told_to_remove_it() {
        let told = |seed: [u8; 32], what: Do| Left { team: "team".into(), generation: 1, spaces: vec!["one".into(), "two".into()], what, identity: public(seed), good: Good { asked: Instant::now(), asked_ms: now_ms(), ends: now_ms() + 300_000 } };
        let other = [3; 32];
        let mut holders = Holders::default();
        // The same identity, written in two ways, is one.
        assert!(holders.given("one", &did(IDENTITY)) && holders.given("one", &agent(IDENTITY, 9)) && holders.given("two", &did(IDENTITY)) && holders.given("one", &did(other)));
        assert!(!holders.given("one", "someone"));
        // Out of the team and waiting, or owed a copy, is not told to remove.
        for what in [Do::Wait { until: None }, Do::Copy, Do::CopyAndRemove] {
            assert!(holders.strike(&told(other, what)).is_empty());
        }
        assert_eq!(holders.strike(&told(IDENTITY, Do::Remove { copy: None })), ["two"]);
        // Kept as it is written, and asked again: the other one still needs it.
        let mut holders: Holders = serde_json::from_str(&serde_json::to_string(&holders).unwrap()).unwrap();
        assert_eq!(holders.strike(&told(IDENTITY, Do::Remove { copy: None })), ["two"]);
        assert_eq!(holders.strike(&told(other, Do::Remove { copy: None })), ["one", "two"]);
        assert_eq!(holders, Holders::default());
    }
}
