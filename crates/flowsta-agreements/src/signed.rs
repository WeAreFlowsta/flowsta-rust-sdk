//! What is signed, the record of a signature, and where an agreement stands
//! once its signatures are counted.

use crate::check::{canonical_json, did_key, promise_id_ok, text_problem, Agreement, Block, Party};
use base64::Engine as _;
use flowsta_certificates::{verify, verify_device, Capability, Claim, DeviceCertificate, Records, Verified, CLOCK_ALLOWANCE_MS};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// What a signed record does to an agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// The maker stands behind the document as sent.
    Made,
    /// A party agrees.
    Sign,
    /// A party says no.
    Decline,
    /// The maker takes it back before it is complete.
    Withdraw,
    /// A party the ending block allows ends it.
    End,
    /// A party has looked at it again (the review block). It changes
    /// nothing about where the agreement stands.
    Review,
    /// The party who made a promise says it is done, with the fingerprint
    /// of what was handed over if there is something to hand over.
    Done,
    /// The party it was promised to says it was received.
    Received,
    /// The party it was promised to says what is wrong with what was done.
    Problem,
    /// A party asks another, before that one signs, to sign with a certain
    /// name ([`Ask`]). It changes nothing about where the agreement
    /// stands, and nothing about the name the other signs with: that is
    /// theirs to state.
    AskName,
    /// A party says something about the agreement, or about one clause of
    /// it, to the others while it is open for signing ([`Comment`]). It is
    /// that party's own words: no part of the agreement, nothing anyone
    /// signs, and it changes nothing about where the agreement stands.
    Comment,
}

/// The most a comment says.
pub const MAX_COMMENT: usize = 500;

/// What a `comment` record says, and about which clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Comment {
    /// The number of the clause it is about, as the summary numbers them;
    /// 0 for the agreement as a whole.
    pub on: u32,
    /// What is said. One line.
    pub text: String,
}

impl Comment {
    pub fn to_value(&self) -> Value {
        json!({ "on": self.on, "text": self.text })
    }

    fn from_value(v: &Value) -> Result<Comment, String> {
        let map = v.as_object().ok_or("\"comment\" must be an object: {\"on\", \"text\"}")?;
        if let Some(key) = map.keys().find(|key| !["on", "text"].contains(&key.as_str())) {
            return Err(format!("\"{key}\" is not part of \"comment\""));
        }
        let on = map.get("on").and_then(Value::as_u64).and_then(|on| u32::try_from(on).ok()).ok_or("\"comment.on\" must be the number of the clause it is about, or 0 for the whole agreement")?;
        let text = map.get("text").and_then(Value::as_str).ok_or("\"comment.text\" must be what is said")?;
        if let Some(why) = text_problem(text, MAX_COMMENT, false) {
            return Err(format!("\"comment.text\" {why}"));
        }
        if let Some(why) = comment_problem(text) {
            return Err(format!("\"comment.text\" {why}"));
        }
        Ok(Comment { on, text: text.to_string() })
    }
}

/// Why words cannot be a comment, beyond what any text is held to. A
/// comment is shown beside the clauses on the screen a person signs from,
/// so it must read as one run of visible words: nothing that shows as
/// nothing, no gap wide enough to look like a second line, no pile of
/// marks over one letter.
fn comment_problem(text: &str) -> Option<&'static str> {
    let unseen = |c: char| matches!(c, '\u{00AD}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{206F}' | '\u{2800}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E0FFF}');
    let mark = |c: char| matches!(c, '\u{0300}'..='\u{036F}' | '\u{0483}'..='\u{0489}' | '\u{1AB0}'..='\u{1AFF}' | '\u{1DC0}'..='\u{1DFF}' | '\u{20D0}'..='\u{20FF}' | '\u{FE20}'..='\u{FE2F}');
    if text.chars().any(unseen) {
        return Some("holds a character that cannot be seen; remove it");
    }
    if !text.chars().any(char::is_alphanumeric) {
        return Some("must say something: it holds no letter or number");
    }
    let (mut spaces, mut marks) = (0, 0);
    for c in text.chars() {
        spaces = if c.is_whitespace() { spaces + 1 } else { 0 };
        marks = if mark(c) { marks + 1 } else { 0 };
        if spaces > 1 {
            return Some("holds more than one space in a row; keep one");
        }
        if marks > 4 {
            return Some("holds too many marks over one letter");
        }
    }
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return Some("starts or ends with a space; remove it");
    }
    None
}

/// What an `ask_name` record asks: that one party sign with this name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    /// The party asked: a person's identity.
    pub whom: String,
    /// The name the asker would like them to sign with. One line.
    pub name: String,
}

impl Ask {
    pub fn to_value(&self) -> Value {
        json!({ "whom": self.whom, "name": self.name })
    }

    fn from_value(v: &Value) -> Result<Ask, String> {
        let map = v.as_object().ok_or("\"asks\" must be an object: {\"whom\", \"name\"}")?;
        if let Some(key) = map.keys().find(|key| !["whom", "name"].contains(&key.as_str())) {
            return Err(format!("\"{key}\" is not part of \"asks\""));
        }
        let whom = map.get("whom").and_then(Value::as_str).filter(|did| did_key(did).is_some()).ok_or("\"asks.whom\" must be the Flowsta identity of the party asked")?;
        let name = map.get("name").and_then(Value::as_str).ok_or("\"asks.name\" must be the name asked for")?;
        if let Some(why) = text_problem(name, 200, false) {
            return Err(format!("\"asks.name\" {why}"));
        }
        // It is shown inside quotation marks, in a sentence about someone
        // else: a name that could close them and go on is refused.
        if name.contains(['"', '\u{201C}', '\u{201D}', '\u{2028}', '\u{2029}']) {
            return Err("\"asks.name\" holds a quotation mark or a line break; remove it".into());
        }
        Ok(Ask { whom: whom.to_string(), name: name.to_string() })
    }
}

/// What was handed over for a promise: a file, by its name and
/// fingerprints. The file itself travels however the parties like.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handed {
    pub name: String,
    /// SHA-256 of the file, in hex.
    pub sha256: String,
    /// A fingerprint of how a picture looks, in hex, so the same picture
    /// resized or saved again can still be matched. Whoever compares
    /// decides how close is close enough.
    pub perceptual: Option<String>,
}

impl Handed {
    pub fn to_value(&self) -> Value {
        let mut v = json!({ "name": self.name, "sha256": self.sha256 });
        if let Some(perceptual) = &self.perceptual {
            v["perceptual"] = json!(perceptual);
        }
        v
    }

    fn from_value(v: &Value) -> Result<Handed, String> {
        let map = v.as_object().ok_or("\"handed\" must be an object: {\"name\", \"sha256\"}")?;
        if let Some(key) = map.keys().find(|key| !["name", "sha256", "perceptual"].contains(&key.as_str())) {
            return Err(format!("\"{key}\" is not part of \"handed\""));
        }
        let hex_of = |key: &str, lengths: std::ops::RangeInclusive<usize>| map.get(key).and_then(Value::as_str).filter(|text| lengths.contains(&text.len()) && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))).map(str::to_string);
        let name = map.get("name").and_then(Value::as_str).ok_or("\"handed.name\" must be the file's name")?;
        if let Some(why) = text_problem(name, 200, false) {
            return Err(format!("\"handed.name\" {why}"));
        }
        let sha256 = hex_of("sha256", 64..=64).ok_or("\"handed.sha256\" must be the file's SHA-256 in hex")?;
        let perceptual = match map.get("perceptual") {
            None => None,
            Some(_) => Some(hex_of("perceptual", 8..=128).ok_or("\"handed.perceptual\" must be hex")?),
        };
        Ok(Handed { name: name.to_string(), sha256, perceptual })
    }
}

impl Act {
    pub fn as_str(self) -> &'static str {
        match self {
            Act::Made => "made",
            Act::Sign => "sign",
            Act::Decline => "decline",
            Act::Withdraw => "withdraw",
            Act::End => "end",
            Act::Review => "review",
            Act::Done => "done",
            Act::Received => "received",
            Act::Problem => "problem",
            Act::AskName => "ask_name",
            Act::Comment => "comment",
        }
    }

    pub fn parse(text: &str) -> Option<Act> {
        [Act::Made, Act::Sign, Act::Decline, Act::Withdraw, Act::End, Act::Review, Act::Done, Act::Received, Act::Problem, Act::AskName, Act::Comment].into_iter().find(|act| act.as_str() == text)
    }
}

/// One signed record about an agreement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub act: Act,
    /// Who the act is for: the signer's own identity, or `team:<id>` when a
    /// member signs for a team that is a party.
    pub party: String,
    /// The identity that signed.
    pub signer: String,
    /// The record's own time, Unix milliseconds.
    pub at: u64,
    /// The signer's username as it was when signing.
    pub username: Option<String>,
    /// A name as stated by the signer. Shown as exactly that.
    pub stated_name: Option<String>,
    pub note: Option<String>,
    /// On a signature: it draws on the maker's cover, because the signer
    /// had none of their own signatures left (the agreement's `cover`).
    pub covered: bool,
    /// On `done`, `received` and `problem`: the promise it is about.
    pub promise: Option<String>,
    /// On `done`: what was handed over, if anything was.
    pub handed: Option<Handed>,
    /// On `received` and `problem`: the `done` record this answers
    /// ([`done_mark`]), so an answer never moves to another hand-over.
    pub answers: Option<String>,
    /// On `ask_name`: who is asked, and the name asked for.
    pub asks: Option<Ask>,
    /// On `comment`: the clause it is about, and what is said.
    pub comment: Option<Comment>,
    /// The public key from the signer's recovery phrase, where they name it.
    /// Every device of a person holds their identity's key, also one that was
    /// stolen, and none holds this one. With it here, a device made the
    /// signature and its certificate leads to this key: the identity's key
    /// alone is refused. The signature covers it, so nobody takes it out.
    ///
    /// It protects this record and no other. A record without it is checked
    /// as ever, so someone with a stolen device can still write one, a "no"
    /// dated before this signature too. Whoever knows a person's phrase key
    /// by other means asks [`Signed::names_key`] of each of their records,
    /// and says so, or leaves the record out, before [`standing`] is read.
    pub phrase_key: Option<[u8; 32]>,
    /// The key that signed, when it is a device's and not the identity's own.
    pub device_key: Option<[u8; 32]>,
    pub certificate: Option<DeviceCertificate>,
    pub signature: Vec<u8>,
}

/// The text a record's signature is over:
///
/// ```text
/// flowsta-agreement-<act>:v1:<agreement hash>:<party>:<signer>:<at>:<hash of the rest>
/// ```
///
/// The last part is SHA-256, in hex, of the canonical JSON of an object
/// holding `username`, `stated_name` and `note`, each only when present,
/// and `"covered": true` when the signature draws on the maker's cover.
/// A record about a promise adds `promise` and, when something was handed
/// over, `handed` ([`statement_about`]). A record that asks for a name adds
/// `asks`, and one that names its signer's phrase key adds `phrase_key`, in
/// base64 ([`Signed::statement`]).
#[allow(clippy::too_many_arguments)]
pub fn statement(act: Act, agreement_hash: &str, party: &str, signer: &str, at: u64, username: Option<&str>, stated_name: Option<&str>, note: Option<&str>, covered: bool) -> String {
    statement_about(act, agreement_hash, party, signer, at, username, stated_name, note, covered, None, None, None)
}

/// [`statement`], for a record about a promise: the promise's name, what
/// was handed over and which `done` an answer is to are in the hashed
/// part, so none can be changed under the signature.
#[allow(clippy::too_many_arguments)]
pub fn statement_about(act: Act, agreement_hash: &str, party: &str, signer: &str, at: u64, username: Option<&str>, stated_name: Option<&str>, note: Option<&str>, covered: bool, promise: Option<&str>, handed: Option<&Handed>, answers: Option<&str>) -> String {
    statement_with(act, agreement_hash, party, signer, at, username, stated_name, note, covered, promise, handed, answers, None, None, None)
}

#[allow(clippy::too_many_arguments)]
fn statement_with(act: Act, agreement_hash: &str, party: &str, signer: &str, at: u64, username: Option<&str>, stated_name: Option<&str>, note: Option<&str>, covered: bool, promise: Option<&str>, handed: Option<&Handed>, answers: Option<&str>, asks: Option<&Ask>, comment: Option<&Comment>, phrase_key: Option<&[u8; 32]>) -> String {
    let mut rest = Map::new();
    if let Some(key) = phrase_key {
        rest.insert("phrase_key".into(), Value::String(base64::engine::general_purpose::STANDARD.encode(key)));
    }
    if let Some(comment) = comment {
        rest.insert("comment".into(), comment.to_value());
    }
    if let Some(asks) = asks {
        rest.insert("asks".into(), asks.to_value());
    }
    if let Some(answers) = answers {
        rest.insert("answers".into(), Value::String(answers.to_string()));
    }
    if let Some(promise) = promise {
        rest.insert("promise".into(), Value::String(promise.to_string()));
    }
    if let Some(handed) = handed {
        rest.insert("handed".into(), handed.to_value());
    }
    for (key, value) in [("username", username), ("stated_name", stated_name), ("note", note)] {
        if let Some(value) = value {
            rest.insert(key.to_string(), Value::String(value.to_string()));
        }
    }
    if covered {
        rest.insert("covered".into(), Value::Bool(true));
    }
    let rest = hex::encode(Sha256::digest(canonical_json(&Value::Object(rest)).as_bytes()));
    format!("flowsta-agreement-{}:v1:{agreement_hash}:{party}:{signer}:{at}:{rest}", act.as_str())
}

/// What a record says of its signer's phrase key, to a reader who knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NamesKey {
    /// The one the reader knows: a device the recovery phrase vouches for made it.
    AsKnown,
    /// None: the identity's key, which every device holds, can have been enough.
    Missing,
    /// Another: made by someone else with the identity's key, or what the
    /// reader knows is wrong.
    Another,
}

impl Signed {
    /// Whether this record names the phrase key its reader knows its signer by.
    pub fn names_key(&self, known: &[u8; 32]) -> NamesKey {
        match &self.phrase_key {
            Some(key) if key == known => NamesKey::AsKnown,
            Some(_) => NamesKey::Another,
            None => NamesKey::Missing,
        }
    }

    /// The text this record's signature is over, for the given agreement.
    pub fn statement(&self, agreement_hash: &str) -> String {
        statement_with(self.act, agreement_hash, &self.party, &self.signer, self.at, self.username.as_deref(), self.stated_name.as_deref(), self.note.as_deref(), self.covered, self.promise.as_deref(), self.handed.as_ref(), self.answers.as_deref(), self.asks.as_ref(), self.comment.as_ref(), self.phrase_key.as_ref())
    }

    /// The record as JSON, as a file carries it.
    pub fn to_value(&self) -> Value {
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut v = json!({ "act": self.act.as_str(), "signer": self.signer, "at": self.at, "signature": b64.encode(&self.signature) });
        let map = v.as_object_mut().expect("an object");
        if self.party != self.signer {
            map.insert("party".into(), json!(self.party));
        }
        for (key, value) in [("username", &self.username), ("stated_name", &self.stated_name), ("note", &self.note)] {
            if let Some(value) = value {
                map.insert(key.into(), json!(value));
            }
        }
        if self.covered {
            map.insert("covered".into(), json!(true));
        }
        if let Some(promise) = &self.promise {
            map.insert("promise".into(), json!(promise));
        }
        if let Some(handed) = &self.handed {
            map.insert("handed".into(), handed.to_value());
        }
        if let Some(answers) = &self.answers {
            map.insert("answers".into(), json!(answers));
        }
        if let Some(asks) = &self.asks {
            map.insert("asks".into(), asks.to_value());
        }
        if let Some(comment) = &self.comment {
            map.insert("comment".into(), comment.to_value());
        }
        if let Some(key) = &self.phrase_key {
            map.insert("phrase_key".into(), json!(b64.encode(key)));
        }
        if let Some(key) = &self.device_key {
            map.insert("device_key".into(), json!(b64.encode(key)));
        }
        if let Some(certificate) = &self.certificate {
            map.insert("certificate".into(), serde_json::to_value(certificate).unwrap_or(Value::Null));
        }
        v
    }

    /// Reads a record from JSON. Checks its form only; [`check_signed`]
    /// checks the signature.
    pub fn from_value(v: &Value) -> Result<Signed, String> {
        let b64 = base64::engine::general_purpose::STANDARD;
        let map = v.as_object().ok_or("a signed record is an object")?;
        const KNOWN: [&str; 17] = ["phrase_key", "act", "party", "signer", "at", "username", "stated_name", "note", "covered", "promise", "handed", "answers", "asks", "comment", "device_key", "certificate", "signature"];
        if let Some(key) = map.keys().find(|key| !KNOWN.contains(&key.as_str())) {
            return Err(format!("\"{key}\" is not part of a signed record"));
        }
        let act = map.get("act").and_then(Value::as_str).and_then(Act::parse).ok_or("\"act\" must be made, sign, decline, withdraw, end, review, done, received, problem, ask_name or comment")?;
        let signer = map.get("signer").and_then(Value::as_str).filter(|did| did_key(did).is_some()).ok_or("\"signer\" must be a Flowsta identity")?.to_string();
        let party = match map.get("party") {
            None => signer.clone(),
            Some(value) => {
                let party = value.as_str().ok_or("\"party\" must be text")?;
                let team = party.strip_prefix("team:").is_some_and(|id| id.len() == 64 && id.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
                if party != signer && !team {
                    return Err("\"party\" must be the signer or \"team:<the team's id>\"".into());
                }
                party.to_string()
            }
        };
        let at = map.get("at").and_then(Value::as_u64).filter(|at| *at <= 1 << 53).ok_or("\"at\" must be the time in Unix milliseconds")?;
        let mut words = [None, None, None];
        for (slot, (key, max, lines)) in words.iter_mut().zip([("username", 64, false), ("stated_name", 200, false), ("note", 1000, true)]) {
            if let Some(value) = map.get(key) {
                let text = value.as_str().ok_or(format!("\"{key}\" must be text"))?;
                if let Some(why) = text_problem(text, max, lines) {
                    return Err(format!("\"{key}\" {why}"));
                }
                *slot = Some(text.to_string());
            }
        }
        let [username, stated_name, note] = words;
        let covered = match map.get("covered") {
            None => false,
            Some(Value::Bool(true)) if act == Act::Sign => true,
            Some(_) => return Err("\"covered\" can only be true, on a signature".into()),
        };
        let about_promise = matches!(act, Act::Done | Act::Received | Act::Problem);
        let promise = match map.get("promise").map(Value::as_str) {
            None if !about_promise => None,
            Some(Some(id)) if about_promise && promise_id_ok(id) => Some(id.to_string()),
            _ if about_promise => return Err("\"promise\" must name the promise this record is about".into()),
            _ => return Err("\"promise\" belongs only on a record that a promise is done, received, or has a problem".into()),
        };
        let handed = match map.get("handed") {
            None => None,
            Some(value) if act == Act::Done => Some(Handed::from_value(value)?),
            Some(_) => return Err("\"handed\" belongs only on a record that a promise is done".into()),
        };
        let is_answer = matches!(act, Act::Received | Act::Problem);
        let answers = match map.get("answers").map(Value::as_str) {
            None if !is_answer => None,
            Some(Some(mark)) if is_answer && mark.len() == 64 && mark.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) => Some(mark.to_string()),
            _ if is_answer => return Err("\"answers\" must be the mark of the \"done\" record this answers".into()),
            _ => return Err("\"answers\" belongs only on a record that a promise was received, or has a problem".into()),
        };
        if about_promise && party != signer {
            return Err("a record about a promise is its signer's own: a team's part in a promise is not in this version of the format".into());
        }
        let asks = match map.get("asks") {
            None if act != Act::AskName => None,
            Some(value) if act == Act::AskName => Some(Ask::from_value(value)?),
            None => return Err("a record that asks for a name says who is asked and the name, in \"asks\"".into()),
            Some(_) => return Err("\"asks\" belongs only on a record that asks a party to sign with a name".into()),
        };
        if let Some(asks) = &asks {
            // One party asks another, in their own name, and says nothing
            // else: no name of their own to be mistaken for a signature's,
            // and no free text.
            if party != signer {
                return Err("a record that asks for a name is its signer's own: a team does not ask".into());
            }
            if asks.whom == signer {
                return Err("a record that asks for a name asks another party, not its own signer".into());
            }
            if stated_name.is_some() || note.is_some() {
                return Err("a record that asks for a name carries no \"stated_name\" and no \"note\"".into());
            }
        }
        let comment = match map.get("comment") {
            None if act != Act::Comment => None,
            Some(value) if act == Act::Comment => Some(Comment::from_value(value)?),
            None => return Err("a comment says what it is about and what is said, in \"comment\"".into()),
            Some(_) => return Err("\"comment\" belongs only on a record that is a comment".into()),
        };
        if comment.is_some() {
            // A comment is one person's own words and nothing else: no
            // name to be mistaken for a signature's, no second text.
            if party != signer {
                return Err("a comment is its signer's own: a team does not comment".into());
            }
            // Nor a name its writer gives themselves: a reader names the
            // writer of a comment from what it knows of the identity.
            if username.is_some() || stated_name.is_some() || note.is_some() || covered {
                return Err("a comment carries no \"username\", no \"stated_name\", no \"note\" and no \"covered\"".into());
            }
        }
        if act == Act::Problem && note.is_none() {
            return Err("a record of a problem says what is wrong, in \"note\"".into());
        }
        let key_of = |name: &str| -> Result<Option<[u8; 32]>, String> {
            map.get(name).map(|value| value.as_str().and_then(|text| b64.decode(text).ok()).and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()).ok_or(format!("\"{name}\" must be the 32 key bytes in base64"))).transpose()
        };
        let (phrase_key, device_key) = (key_of("phrase_key")?, key_of("device_key")?);
        let certificate = match map.get("certificate") {
            None => None,
            Some(value) => Some(serde_json::from_value::<DeviceCertificate>(value.clone()).map_err(|_| "\"certificate\" is not a device certificate")?),
        };
        let signature = map.get("signature").and_then(Value::as_str).and_then(|text| b64.decode(text).ok()).filter(|bytes| bytes.len() == 64).ok_or("\"signature\" must be the 64 signature bytes in base64")?;
        Ok(Signed { act, party, signer, at, username, stated_name, note, covered, promise, handed, answers, asks, comment, phrase_key, device_key, certificate, signature })
    }

    /// The team this record is for, when it is for one.
    pub fn team(&self) -> Option<&str> {
        self.party.strip_prefix("team:")
    }
}

/// A record whose signature holds, and how much of the check could be done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    pub signed: Signed,
    pub verified: Verified,
}

/// Checks one signed record against an agreement:
///
/// - the signer is not an AI the agreement names (an AI never signs);
/// - the record is one this signer may make: the maker for `made` and
///   `withdraw`, a party for the rest (a record for a team must name a team
///   that is a party; that the signer may sign for the team is the team's
///   own rule, checked by whoever holds the team's record);
/// - a signature is dated inside the time the agreement can be signed;
/// - a signature that draws on the maker's cover is on an agreement that
///   has one, and is not the maker's own;
/// - the signature is the identity's over [`statement`], or a device's with
///   the device's certificate, as `flowsta-certificates` checks it;
/// - or, for `made` alone, the key of an invite the maker sent, certified
///   for that and nothing else, for this agreement with one person's place
///   open ([`invite_scope`]); such a record carries no name and no note
///   and is dated while the agreement was open. Whoever holds the key can
///   name anyone in that place, more than once: an app keeps the first
///   such agreement it sees for a scope, and treats the key's removal as
///   it treats any device's.
///
/// The error is a sentence a person can be shown.
pub fn check_signed(agreement: &Agreement, record: &Value, records: &impl Records) -> Result<Checked, String> {
    let signed = Signed::from_value(record)?;
    if agreement.names_ai(&signed.signer) {
        return Err("This record is signed by an AI the agreement names. An AI never signs an agreement.".into());
    }
    let parties = agreement.parties();
    let is_party = match signed.team() {
        Some(team) => parties.iter().any(|p| matches!(p, Party::Team(id) if id == team)),
        None => parties.iter().any(|p| matches!(p, Party::Person(did) if *did == signed.signer)),
    };
    match signed.act {
        Act::Made | Act::Withdraw => {
            if agreement.made_by.as_deref() != Some(signed.signer.as_str()) || signed.team().is_some() {
                return Err("Only the maker of the agreement can make this record.".into());
            }
        }
        Act::Sign | Act::Decline | Act::End | Act::Review => {
            if !is_party {
                return Err("This record is signed by someone who is not a party to the agreement.".into());
            }
        }
        Act::Comment => {
            // Only a person who is a party comments, about a clause the
            // agreement has, while it is open for signing.
            let comment = signed.comment.as_ref().ok_or("a comment says what is said")?;
            if !is_party || signed.team().is_some() {
                return Err("This record is signed by someone who is not a party to the agreement.".into());
            }
            if comment.on as usize > agreement.clause_count() {
                return Err("This comment is about a clause the agreement does not have.".into());
            }
            if !agreement.before_signing().is_empty() {
                return Err("The agreement cannot be signed yet: it is not complete.".into());
            }
            let made_at = agreement.made_at.as_ref().map(|m| m.ms).unwrap_or(0);
            let open_until = agreement.open_until.as_ref().map(|m| m.ms).unwrap_or(0);
            if signed.at.saturating_add(CLOCK_ALLOWANCE_MS) < made_at {
                return Err("This record is dated before the agreement was made.".into());
            }
            if signed.at > open_until {
                return Err("This record is dated after the agreement stopped being open for signing.".into());
            }
        }
        Act::AskName => {
            // The asker and the asked are both people who are parties:
            // nobody outside the agreement can put a name in front of a
            // signer, and nobody is asked on a team's behalf.
            let asks = signed.asks.as_ref().ok_or("a record that asks for a name says who is asked")?;
            if !is_party || signed.team().is_some() {
                return Err("This record is signed by someone who is not a party to the agreement.".into());
            }
            if !parties.iter().any(|p| matches!(p, Party::Person(did) if *did == asks.whom)) {
                return Err("This record asks for the name of someone who is not a party to the agreement.".into());
            }
            if !agreement.before_signing().is_empty() {
                return Err("The agreement cannot be signed yet: it is not complete.".into());
            }
            let made_at = agreement.made_at.as_ref().map(|m| m.ms).unwrap_or(0);
            let open_until = agreement.open_until.as_ref().map(|m| m.ms).unwrap_or(0);
            if signed.at.saturating_add(CLOCK_ALLOWANCE_MS) < made_at {
                return Err("This record is dated before the agreement was made.".into());
            }
            if signed.at > open_until {
                return Err("This record is dated after the agreement stopped being open for signing.".into());
            }
        }
        Act::Done | Act::Received | Act::Problem => {
            if !is_party {
                return Err("This record is signed by someone who is not a party to the agreement.".into());
            }
            let about = signed.promise.as_deref().unwrap_or_default();
            let Some((who, to)) = agreement.blocks.iter().find_map(|block| match block {
                Block::Promise { id, who, to, .. } if id == about => Some((who, to)),
                _ => None,
            }) else {
                return Err("This record is about a promise the agreement does not have.".into());
            };
            // A person's own record only: nothing here says who may act
            // for a team, so a record for one is refused.
            if signed.team().is_some() {
                return Err("A record about a promise is its signer's own. A team's part in a promise is not in this version.".into());
            }
            let me = Party::Person(signed.signer.clone());
            let made_it = agreement.holders(std::slice::from_ref(who)).contains(&&me);
            // It is for the role named, or for every other party; never
            // for the one who promised, whatever other role they hold.
            let for_me = !made_it
                && match to {
                    Some(to) => agreement.holders(std::slice::from_ref(to)).contains(&&me),
                    None => true,
                };
            if signed.act == Act::Done && !made_it {
                return Err("Only the party who made this promise can say it is done.".into());
            }
            if signed.act != Act::Done && !for_me {
                return Err("Only a party this promise was made to can say it was received, or what is wrong.".into());
            }
            let made_at = agreement.made_at.as_ref().map(|m| m.ms).unwrap_or(0);
            if signed.at.saturating_add(CLOCK_ALLOWANCE_MS) < made_at {
                return Err("This record is dated before the agreement was made.".into());
            }
        }
    }
    if signed.act == Act::Sign {
        if !agreement.before_signing().is_empty() {
            return Err("The agreement cannot be signed yet: it is not complete.".into());
        }
        let open_until = agreement.open_until.as_ref().map(|m| m.ms).unwrap_or(0);
        let made_at = agreement.made_at.as_ref().map(|m| m.ms).unwrap_or(0);
        if signed.at > open_until {
            return Err("This signature is dated after the agreement stopped being open for signing.".into());
        }
        if signed.at.saturating_add(CLOCK_ALLOWANCE_MS) < made_at {
            return Err("This signature is dated before the agreement was made.".into());
        }
        if signed.covered && (agreement.cover.is_none() || agreement.made_by.as_deref() == Some(signed.signer.as_str())) {
            return Err("This signature says the maker covers it, and the agreement gives it no such cover.".into());
        }
    }
    let identity = did_key(&signed.signer).ok_or("the signer is not a Flowsta identity")?;
    let signer_key = signed.device_key.unwrap_or(identity);
    let payload = signed.statement(&agreement.hash);
    // The record that makes an agreement may be signed by the key of an
    // invite its maker sent: a key certified for this one agreement with
    // one place open, and for nothing else.
    let needs = match (signed.certificate.as_ref(), signed.device_key) {
        (Some(certificate), Some(key)) if signed.act == Act::Made && key != identity && certificate.capabilities == Capability::Invite.as_str() => {
            if !agreement.invite_scopes.contains(&certificate.install_id) {
                return Err("This record is made with the key of an invite to another agreement.".into());
            }
            // The key fills a place. It says nothing in the maker's name.
            if signed.username.is_some() || signed.stated_name.is_some() || signed.note.is_some() {
                return Err("A record made with an invite's key carries no name and no note.".into());
            }
            if signed.phrase_key.is_some() {
                return Err("A record made with an invite's key names no recovery phrase's key: the maker does that with a record of their own.".into());
            }
            // Dated while the agreement could be made and signed: a key
            // found later makes nothing dated now.
            let open_until = agreement.open_until.as_ref().map(|m| m.ms).unwrap_or(0);
            let made_at = agreement.made_at.as_ref().map(|m| m.ms).unwrap_or(0);
            if signed.at > open_until || signed.at.saturating_add(CLOCK_ALLOWANCE_MS) < made_at {
                return Err("This record, made with an invite's key, is dated outside the time the agreement was open.".into());
            }
            Capability::Invite
        }
        _ => Capability::Sign,
    };
    let claim = Claim { identity: &identity, signer: &signer_key, payload: payload.as_bytes(), signature: &signed.signature, certificate: signed.certificate.as_ref(), needs, at_ms: signed.at };
    if let Some(key) = &signed.phrase_key {
        if *key == identity {
            return Err("The key named as the one from a recovery phrase is the identity's own. Every device holds that one.".into());
        }
        verify_device(&claim, key, &[]).map_err(|why| format!("The signature does not hold: {why}."))?;
    }
    let verified = verify(&claim, records).map_err(|why| format!("The signature does not hold: {why}."))?;
    Ok(Checked { signed, verified })
}

/// Where an agreement stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Nobody has signed yet.
    Waiting,
    PartlySigned,
    InForce,
    Declined,
    Withdrawn,
    /// It was not completed while it was open.
    Expired,
    /// In force, with an end already set by an ending.
    Ending,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartyState {
    Waiting,
    /// Signed, at this time.
    Signed(u64),
    Declined(u64),
    /// The place is held open: nobody can sign for it yet.
    HeldOpen,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    pub state: State,
    /// Each party once, in the order of the document.
    pub parties: Vec<(Party, PartyState)>,
    /// The maker's own `made` record is among the records, or the
    /// agreement names no maker. Without it nothing shows that the one
    /// named as maker stands behind the document, and the agreement is
    /// never complete, whoever else signed.
    pub made: bool,
    /// When the last party signed.
    pub complete_at: Option<u64>,
    /// When it ends or ended: its end date, or an ending and its notice.
    pub ends_at: Option<u64>,
}

/// Works out where an agreement stands from records that passed
/// [`check_signed`].
///
/// `team` answers for a team that is a party: given the team's id, an act,
/// and the records members made for the team, it returns the time at which
/// the team's own rule was met, or `None`. A caller with no access to the
/// team's record passes a function that returns `None`, and a team party
/// then reads as waiting.
///
/// An agreement is complete only with its maker's own `made` record among
/// the records (their own, or one made with the key of an invite they
/// sent): signatures alone never bring into force a document that only
/// says who made it. [`Standing::made`] tells a caller when that record is
/// what is missing.
///
/// A record's time is its writer's own. The seal's public date is what
/// fixes when a signature was made; this function orders by what the
/// records say.
///
/// Every record given is counted. Where the caller knows a person's phrase
/// key, what they do about records that name none or another comes before
/// this ([`Signed::names_key`]).
pub fn standing(agreement: &Agreement, checked: &[Checked], now: u64, team: &dyn Fn(&str, Act, &[&Checked]) -> Option<u64>) -> Standing {
    let acted = |party: &Party, act: Act| -> Option<u64> {
        match party {
            Party::Person(did) => checked.iter().filter(|c| c.signed.act == act && c.signed.team().is_none() && c.signed.signer == *did).map(|c| c.signed.at).min(),
            Party::Team(id) => {
                let for_team: Vec<&Checked> = checked.iter().filter(|c| c.signed.act == act && c.signed.team() == Some(id.as_str())).collect();
                if for_team.is_empty() { None } else { team(id, act, &for_team) }
            }
            Party::Open(_) => None,
        }
    };
    let withdrawn = checked.iter().filter(|c| c.signed.act == Act::Withdraw).map(|c| c.signed.at).min();
    let parties: Vec<(Party, PartyState)> = agreement
        .parties()
        .into_iter()
        .map(|party| {
            let state = match (party, acted(party, Act::Decline), acted(party, Act::Sign)) {
                (Party::Open(_), _, _) => PartyState::HeldOpen,
                (_, Some(declined), signed) if signed.is_none_or(|s| declined <= s) => PartyState::Declined(declined),
                (_, _, Some(signed)) => PartyState::Signed(signed),
                _ => PartyState::Waiting,
            };
            (party.clone(), state)
        })
        .collect();
    let signed_times: Vec<u64> = parties.iter().filter_map(|(_, state)| if let PartyState::Signed(at) = state { Some(*at) } else { None }).collect();
    // The maker's record, by its earliest time; an agreement that names no maker asks for none.
    let made_at = match agreement.made_by.as_deref() {
        Some(maker) => checked.iter().filter(|c| c.signed.act == Act::Made && c.signed.signer == maker).map(|c| c.signed.at).min(),
        None => Some(0),
    };
    let made = made_at.is_some();
    // Complete when the last of them was written: every signature, and the maker's record.
    let complete_at = made_at.filter(|_| !parties.is_empty() && signed_times.len() == parties.len()).map(|made_at| signed_times.iter().copied().fold(made_at, u64::max)).filter(|complete| withdrawn.is_none_or(|w| w > *complete));

    let Some(complete) = complete_at else {
        let state = if withdrawn.is_some() {
            State::Withdrawn
        } else if parties.iter().any(|(_, state)| matches!(state, PartyState::Declined(_))) {
            State::Declined
        } else if agreement.open_until.as_ref().is_some_and(|until| now > until.ms) {
            State::Expired
        } else if signed_times.is_empty() {
            State::Waiting
        } else {
            State::PartlySigned
        };
        return Standing { state, parties, made, complete_at: None, ends_at: None };
    };

    let end_date = agreement.blocks.iter().find_map(|b| if let Block::Dates { until, .. } = b { until.as_ref().map(|m| m.ms) } else { None });
    let ended_by = agreement.blocks.iter().find_map(|b| {
        let Block::Ending { who, notice_days } = b else { return None };
        let holders = agreement.holders(&who.roles);
        let mut times: Vec<u64> = holders.iter().filter_map(|party| acted(party, Act::End)).filter(|at| *at >= complete).collect();
        times.sort_unstable();
        let needed = who.needed.of(holders.len());
        (needed > 0 && times.len() >= needed).then(|| times[needed - 1].saturating_add(u64::from(*notice_days) * DAY_MS))
    });
    let ends_at = match (end_date, ended_by) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let state = match ends_at {
        Some(end) if now >= end => State::Ended,
        _ if ended_by.is_some() => State::Ending,
        _ => State::InForce,
    };
    Standing { state, parties, made, complete_at: Some(complete), ends_at }
}

/// Where the review of an agreement in force stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    /// When the parties were last asked to look at it again; `None` in the
    /// first period, when nobody has been asked yet.
    pub asked_at: Option<u64>,
    /// When they are asked next.
    pub next_at: u64,
    /// Each party, and when they last looked at it since they were asked
    /// (in the first period: since it came into force).
    pub looked: Vec<(Party, Option<u64>)>,
}

/// The review of an agreement that has a review block and is in force, from
/// records that passed [`check_signed`]. A review is asked every
/// `every_days` from the moment the agreement came into force; a party
/// answers with a `review` record. An agreement nobody looks at again
/// stays in force.
pub fn review(agreement: &Agreement, checked: &[Checked], standing: &Standing, now: u64) -> Option<Review> {
    let every = agreement.blocks.iter().find_map(|b| if let Block::Review { every_days } = b { Some(u64::from(*every_days) * DAY_MS) } else { None })?;
    let complete = standing.complete_at.filter(|_| matches!(standing.state, State::InForce | State::Ending))?;
    let periods = now.saturating_sub(complete) / every.max(1);
    let asked_at = (periods >= 1).then(|| complete.saturating_add(periods * every));
    let since = asked_at.unwrap_or(complete);
    let looked = standing
        .parties
        .iter()
        .map(|(party, _)| {
            let at = checked
                .iter()
                .filter(|c| c.signed.act == Act::Review && c.signed.at >= since)
                .filter(|c| match party {
                    Party::Person(did) => c.signed.team().is_none() && c.signed.signer == *did,
                    Party::Team(id) => c.signed.team() == Some(id.as_str()),
                    Party::Open(_) => false,
                })
                .map(|c| c.signed.at)
                .max();
            (party.clone(), at)
        })
        .collect();
    Some(Review { asked_at, next_at: complete.saturating_add((periods + 1) * every), looked })
}

/// One signature that counts on someone's allowance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Counted {
    /// The party the signature is for (an identity, or `team:<id>`).
    pub party: String,
    /// The identity that signed.
    pub signer: String,
    /// The identity whose allowance it counts on: the signer, or the maker
    /// under the agreement's cover.
    pub payer: String,
}

/// Whose allowance each signature on an agreement counts on.
///
/// Nothing counts until the agreement has come into force: an agreement
/// that is declined, withdrawn or runs out costs nobody anything. Then
/// every party's signature counts as one. It counts on the signer, unless
/// the agreement carries the maker's cover and either the cover is for
/// everyone or the signature says the signer had none left; the maker
/// covers at most `up_to` signatures, the earliest first, and never needs
/// a cover for their own.
///
/// Every holder of the same records works out the same list, so each
/// Vault counts its own rows and no server is told who covered whom.
pub fn counted(agreement: &Agreement, checked: &[Checked], team: &dyn Fn(&str, Act, &[&Checked]) -> Option<u64>) -> Vec<Counted> {
    // Whether it ever came into force does not depend on the time asked at.
    let standing = standing(agreement, checked, 0, team);
    if standing.complete_at.is_none() {
        return Vec::new();
    }
    let maker = agreement.made_by.as_deref();
    // The signature that counts for each party: its earliest.
    let mut rows: Vec<&Checked> = standing
        .parties
        .iter()
        .filter_map(|(party, _)| {
            checked
                .iter()
                .filter(|c| c.signed.act == Act::Sign)
                .filter(|c| match party {
                    Party::Person(did) => c.signed.team().is_none() && c.signed.signer == *did,
                    Party::Team(id) => c.signed.team() == Some(id.as_str()),
                    Party::Open(_) => false,
                })
                .min_by(|a, b| (a.signed.at, &a.signed.signer).cmp(&(b.signed.at, &b.signed.signer)))
        })
        .collect();
    rows.sort_by(|a, b| (a.signed.at, &a.signed.signer).cmp(&(b.signed.at, &b.signed.signer)));
    let mut covered = 0u32;
    rows.into_iter()
        .map(|c| {
            let by_maker = match (&agreement.cover, maker) {
                (Some(cover), Some(maker)) if c.signed.signer != maker && (cover.everyone || c.signed.covered) && covered < cover.up_to => {
                    covered += 1;
                    Some(maker.to_string())
                }
                _ => None,
            };
            Counted { party: c.signed.party.clone(), signer: c.signed.signer.clone(), payer: by_maker.unwrap_or_else(|| c.signed.signer.clone()) }
        })
        .collect()
}

/// The mark of a `done` record, which an answer to it carries: SHA-256, in
/// hex, of the record's signature.
pub fn done_mark(done: &Signed) -> String {
    hex::encode(Sha256::digest(&done.signature))
}

/// One party's answer to a hand-over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromiseAnswer {
    pub by: String,
    /// When, by their own clock.
    pub at: u64,
    /// What is wrong, when they said something is; `None` for "received".
    pub problem: Option<String>,
}

/// The hand-over that stands for a promise.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromiseDone {
    pub by: String,
    /// When, by their own clock.
    pub at: u64,
    pub handed: Option<Handed>,
    /// What an answer to it carries ([`done_mark`]).
    pub mark: String,
}

/// Where one promise stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromiseStanding {
    pub id: String,
    /// The role that is to do it, and the role it is for (`None`: every other party).
    pub who: String,
    pub to: Option<String>,
    pub what: String,
    /// When it is to be done by, Unix milliseconds.
    pub by: Option<u64>,
    /// The latest time its maker said it was done.
    pub done: Option<PromiseDone>,
    /// The latest answer of each party who answered that hand-over, in
    /// the order of their identities. One party's "received" never hides
    /// another's problem.
    pub answers: Vec<PromiseAnswer>,
}

impl PromiseStanding {
    /// Someone it was for answered the hand-over that stands, and nobody's
    /// latest answer says something is wrong.
    pub fn received(&self) -> bool {
        !self.answers.is_empty() && self.answers.iter().all(|answer| answer.problem.is_none())
    }
}

/// Where each promise of an agreement stands, from records that passed
/// [`check_signed`], in the order of the document.
///
/// Only records dated from when the agreement was complete count
/// (`complete_at`, from [`standing`]; with `None` nothing has been done
/// under it yet), and none dated later than `now` allows for a clock that
/// runs ahead: a record dated in the future cannot hold a promise's state.
/// The latest `done` is the one that stands. An answer counts only when it
/// names that `done` by its mark, so saying it is done again asks for new
/// answers, and an answer to one hand-over is never read as an answer to
/// another. Two records of the same time are told apart by their
/// signatures, so everyone holding the same records reads the same.
///
/// Every time here is its signer's own clock: this says what each party
/// said and in what order they dated it. Whether something was done by
/// the date promised is for whoever reads this to decide, from a time that
/// is not the signer's own. A proof file does not carry one for these
/// records: the seals it checks are of signatures on the agreement.
pub fn promises(agreement: &Agreement, checked: &[Checked], complete_at: Option<u64>, now: u64) -> Vec<PromiseStanding> {
    let latest = now.saturating_add(CLOCK_ALLOWANCE_MS);
    agreement
        .blocks
        .iter()
        .filter_map(|block| match block {
            Block::Promise { id, who, to, what, by } => Some((id, who, to, what, by)),
            _ => None,
        })
        .map(|(id, who, to, what, by)| {
            let mut standing = PromiseStanding { id: id.clone(), who: who.clone(), to: to.clone(), what: what.clone(), by: by.as_ref().map(|m| m.ms), done: None, answers: Vec::new() };
            let Some(complete) = complete_at else { return standing };
            let about = |s: &&Signed| s.promise.as_deref() == Some(id.as_str()) && s.team().is_none() && s.at >= complete && s.at <= latest;
            let order = |s: &&Signed| (s.at, s.signature.clone());
            let Some(done) = checked.iter().map(|c| &c.signed).filter(|s| s.act == Act::Done).filter(about).max_by_key(order) else { return standing };
            let mark = done_mark(done);
            let mut answers: Vec<&Signed> = checked.iter().map(|c| &c.signed).filter(|s| matches!(s.act, Act::Received | Act::Problem) && s.answers.as_deref() == Some(mark.as_str())).filter(about).collect();
            answers.sort_by_key(order);
            let mut by_party: Vec<PromiseAnswer> = Vec::new();
            for answer in answers {
                let said = PromiseAnswer { by: answer.signer.clone(), at: answer.at, problem: (answer.act == Act::Problem).then(|| answer.note.clone().unwrap_or_default()) };
                match by_party.iter_mut().find(|have| have.by == said.by) {
                    Some(have) => *have = said,
                    None => by_party.push(said),
                }
            }
            by_party.sort_by(|a, b| a.by.cmp(&b.by));
            standing.done = Some(PromiseDone { by: done.signer.clone(), at: done.at, handed: done.handed.clone(), mark });
            standing.answers = by_party;
            standing
        })
        .collect()
}

/// Something one party said about the agreement to the others.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commented {
    /// The party who said it.
    pub by: String,
    /// The clause it is about; 0 for the agreement as a whole.
    pub on: u32,
    pub text: String,
    /// When its writer says they wrote it: their own clock, checked only
    /// against the time the agreement was open.
    pub at: u64,
}

/// The comments among the records, oldest first by their writers' own
/// clocks, so every holder of the same records shows them in the same
/// order. One said twice (the same writer, time, clause and words) is
/// given once, and one dated later than `now` is left out until then, so
/// nobody pins theirs as the last word. They are their writers' words: no
/// part of the agreement, and no proof says them. A reader shows a comment
/// whose clause it cannot find as about the whole agreement, and sets its
/// own limit on how many it keeps from one writer.
pub fn comments(checked: &[Checked], now: u64) -> Vec<Commented> {
    let mut found: Vec<Commented> = checked
        .iter()
        .map(|c| &c.signed)
        .filter(|s| s.act == Act::Comment && s.at <= now.saturating_add(CLOCK_ALLOWANCE_MS))
        .filter_map(|s| s.comment.as_ref().map(|comment| Commented { by: s.signer.clone(), on: comment.on, text: comment.text.clone(), at: s.at }))
        .collect();
    found.sort_by(|a, b| (a.at, &a.by, a.on, &a.text).cmp(&(b.at, &b.by, b.on, &b.text)));
    found.dedup();
    found
}

/// A name one party asked another to sign with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameAsked {
    /// The party who asked.
    pub by: String,
    pub name: String,
    pub at: u64,
}

/// The names `whom` is being asked to sign with: each asker's latest ask,
/// oldest first. Empty once `whom` has signed or declined, because an ask
/// is about a signature not yet made; an ask dated after that is left out
/// the same way. Asks are shown to the person asked and bind nobody: the
/// name a party signs with is the one in their own signature.
///
/// It reads the records only. Whether the agreement is still open is
/// [`standing`]'s to say, and a caller asks that first. "Latest" is among
/// the records given, by the askers' own clocks; two asks of one asker
/// with the same time are ordered by their signatures, so every holder of
/// the same records shows the same name.
pub fn names_asked(checked: &[Checked], whom: &str) -> Vec<NameAsked> {
    let own = |c: &&Checked| c.signed.team().is_none() && c.signed.signer == whom;
    if checked.iter().filter(own).any(|c| matches!(c.signed.act, Act::Sign | Act::Decline)) {
        return Vec::new();
    }
    let mut latest: Vec<&Signed> = Vec::new();
    for record in checked.iter().map(|c| &c.signed).filter(|s| s.act == Act::AskName && s.asks.as_ref().is_some_and(|asks| asks.whom == whom)) {
        match latest.iter_mut().find(|known| known.signer == record.signer) {
            Some(known) if (known.at, &known.signature) >= (record.at, &record.signature) => {}
            Some(known) => *known = record,
            None => latest.push(record),
        }
    }
    latest.sort_by(|a, b| (a.at, &a.signer).cmp(&(b.at, &b.signer)));
    latest.into_iter().map(|record| NameAsked { by: record.signer.clone(), name: record.asks.as_ref().map(|asks| asks.name.clone()).unwrap_or_default(), at: record.at }).collect()
}
