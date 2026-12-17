//! The proof of an agreement: one file a party hands to whoever should be
//! convinced. It holds the document, every signed record, and, for each
//! seal the party can show, what leads from a signature to the seal's
//! public record. Checking it takes no account and nothing private.
//!
//! What it proves: who signed, exactly what, and for a sealed signature a
//! date nobody can dispute. What it does not prove: that the agreement is
//! still in force. A party who holds a later ending or change includes it;
//! nobody can show that no later record exists.

use crate::check::{check, did_key, Agreement, Problem};
use crate::file::MAX_FILE_BYTES;
use crate::moment::utc_text;
use crate::seal::{check_seal, PublicSeal, SealProof};
use crate::signed::{check_signed, Act, Checked};
use flowsta_certificates::Records;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The value of a proof file's `file` member.
pub const PROOF_FORMAT: &str = "flowsta.agreement-proof.v1";
/// The first line a person sees if they open the file as text.
pub const PROOF_NEEDS: &str = "This is the proof of a Flowsta agreement. Anyone can check it, with no account: https://flowsta.com/check";

/// What is sealed for a signature on an agreement: 32 bytes that name the
/// agreement and that one signature, so the seal proves both existed at
/// its date. `SHA-256("flowsta-sealed-signature:v1:" + agreement hash + ":" + signature, hex)`.
pub fn sealed_of_signature(agreement_hash: &str, signature: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"flowsta-sealed-signature:v1:");
    hasher.update(agreement_hash.as_bytes());
    hasher.update(b":");
    hasher.update(hex::encode(signature).as_bytes());
    hasher.finalize().into()
}

/// One seal as a proof shows it: whose signature was sealed, the root on
/// the public record, the time that record states, and the way from the
/// signature to the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownSeal {
    /// The signer's identity.
    pub signer: String,
    pub root: [u8; 32],
    /// Unix milliseconds.
    pub sealed_at: u64,
    pub proof: SealProof,
}

impl ShownSeal {
    pub fn to_value(&self) -> Value {
        json!({ "signer": self.signer, "root": hex::encode(self.root), "sealed_at": self.sealed_at, "proof": self.proof.to_value() })
    }

    pub fn from_value(v: &Value) -> Result<ShownSeal, String> {
        let map = v.as_object().ok_or("A seal is an object.")?;
        if let Some(key) = map.keys().find(|key| !["signer", "root", "sealed_at", "proof"].contains(&key.as_str())) {
            return Err(format!("\"{key}\" is not part of a seal."));
        }
        let signer = map.get("signer").and_then(Value::as_str).filter(|did| did_key(did).is_some()).ok_or("\"signer\" must be an identity.")?.to_string();
        let root = map.get("root").and_then(Value::as_str).and_then(|text| hex::decode(text).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or("\"root\" must be 32 bytes in hex.")?;
        let sealed_at = map.get("sealed_at").and_then(Value::as_u64).ok_or("\"sealed_at\" must be a time in milliseconds.")?;
        let proof = SealProof::from_value(map.get("proof").ok_or("A seal has a \"proof\".")?)?;
        Ok(ShownSeal { signer, root, sealed_at, proof })
    }
}

/// A proof file that was read.
#[derive(Clone, Debug, PartialEq)]
pub struct ProofFile {
    pub document: Value,
    pub agreement: Agreement,
    /// The signed records, not yet checked.
    pub signed: Vec<Value>,
    pub seals: Vec<ShownSeal>,
}

/// Writes a proof file.
pub fn write_proof(document: &Value, signed: &[Value], seals: &[ShownSeal]) -> String {
    let signed: Vec<&Value> = signed.iter().filter(|record| !beside(record)).collect();
    let seals: Vec<Value> = seals.iter().map(ShownSeal::to_value).collect();
    let body = json!({ "file": PROOF_FORMAT, "agreement": document, "signed": signed, "seals": seals });
    let body = serde_json::to_string_pretty(&body).unwrap_or_default();
    format!("{{\n  \"needs\": {},{}", serde_json::to_string(PROOF_NEEDS).unwrap_or_default(), &body[1..])
}

/// True for a record that stands beside an agreement and proves nothing
/// about it: an ask for a name, or a comment. A proof neither carries nor
/// counts one: they are what was said while it was being agreed.
fn beside(record: &Value) -> bool {
    record.get("act").and_then(Value::as_str).is_some_and(|act| act == Act::AskName.as_str() || act == Act::Comment.as_str())
}

/// Reads a proof file.
pub fn read_proof(text: &str) -> Result<ProofFile, Vec<Problem>> {
    let whole = |says: String| vec![Problem { at: String::new(), says }];
    if text.len() > MAX_FILE_BYTES {
        return Err(whole(format!("The file is larger than {} MB.", MAX_FILE_BYTES / 1024 / 1024)));
    }
    let value: Value = serde_json::from_str(text).map_err(|e| whole(format!("The file is not JSON (line {}, column {}): {e}", e.line(), e.column())))?;
    let Some(map) = value.as_object() else {
        return Err(whole("A proof is one JSON object: it starts with { and ends with }.".into()));
    };
    if map.get("file").and_then(Value::as_str) != Some(PROOF_FORMAT) {
        return Err(whole(format!("\"file\" must be \"{PROOF_FORMAT}\".")));
    }
    if let Some(key) = map.keys().find(|key| !["needs", "file", "agreement", "signed", "seals"].contains(&key.as_str())) {
        return Err(whole(format!("\"{key}\" is not part of a proof file.")));
    }
    let document = map.get("agreement").cloned().ok_or_else(|| whole("The file has no \"agreement\".".into()))?;
    let list = |key: &str| match map.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => Ok(items.clone()),
        Some(_) => Err(whole(format!("\"{key}\" must be a list."))),
    };
    let signed = list("signed")?;
    let mut seals = Vec::new();
    for (i, seal) in list("seals")?.iter().enumerate() {
        seals.push(ShownSeal::from_value(seal).map_err(|says| vec![Problem { at: format!("seals[{i}]"), says }])?);
    }
    Ok(ProofFile { agreement: check(&document)?, document, signed, seals })
}

/// What became of one seal a proof shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SealFinding {
    /// The signature leads to the root, and the public record of that root
    /// is this signer's and holds. `removal_checked` is false when the
    /// identity's own records could not be read to see that the writing
    /// device had not been removed by then.
    Sealed { sealed_at: u64, removal_checked: bool },
    /// The signature leads to the root; the public record was not looked up.
    NotLookedUp,
    /// The signature leads to the root, and no public record of that root
    /// by this signer was found (or the one found does not hold).
    NotOnRecord,
    /// The file names a signer with no signature that holds.
    NoSignature,
    /// What the file shows does not lead from the signature to the root.
    DoesNotLead,
}

/// What a proof file proves.
#[derive(Clone, Debug, PartialEq)]
pub struct Proven {
    /// The records whose signatures hold.
    pub records: Vec<Checked>,
    /// How many records in the file did not hold and were left out.
    pub refused: usize,
    /// Each seal the file shows, by signer.
    pub seals: Vec<(String, SealFinding)>,
    /// Each person the agreement says signs for someone else.
    pub signs_for: Vec<crate::check::SignsFor>,
}

/// Checks a proof file. `public` looks up the seals the public signing
/// network holds for a root; `None` when the checker has no way to look
/// (the findings then say so, and prove no date).
pub fn check_proof(file: &ProofFile, records: &impl Records, public: Option<&dyn Fn(&[u8; 32]) -> Vec<PublicSeal>>) -> Proven {
    let speaking: Vec<&Value> = file.signed.iter().filter(|record| !beside(record)).collect();
    let checked: Vec<Checked> = speaking.iter().filter_map(|record| check_signed(&file.agreement, record, records).ok()).collect();
    let refused = speaking.len() - checked.len();
    let seals = file
        .seals
        .iter()
        .map(|shown| {
            let finding = match checked.iter().find(|record| record.signed.act == Act::Sign && record.signed.signer == shown.signer) {
                None => SealFinding::NoSignature,
                Some(record) => {
                    let sealed = sealed_of_signature(&file.agreement.hash, &record.signed.signature);
                    if shown.proof.root(&sealed) != shown.root {
                        SealFinding::DoesNotLead
                    } else {
                        match public {
                            None => SealFinding::NotLookedUp,
                            Some(look) => {
                                let identity = did_key(&shown.signer);
                                look(&shown.root)
                                    .iter()
                                    .filter(|seal| seal.root == shown.root && Some(seal.identity) == identity)
                                    .filter_map(|seal| check_seal(seal, records).ok().map(|verified| (seal.sealed_at, verified.removal_checked)))
                                    .min()
                                    .map_or(SealFinding::NotOnRecord, |(sealed_at, removal_checked)| SealFinding::Sealed { sealed_at, removal_checked })
                            }
                        }
                    }
                }
            };
            (shown.signer.clone(), finding)
        })
        .collect();
    Proven { records: checked, refused, seals, signs_for: file.agreement.signs_for().to_vec() }
}

impl Proven {
    /// What the proof proves, as sentences. `name` writes an identity as a
    /// person reads it (a username, or its short form).
    pub fn says(&self, name: &dyn Fn(&str) -> String) -> Vec<String> {
        let mut says = Vec::new();
        for record in &self.records {
            let who = name(&record.signed.signer);
            let when = utc_text(record.signed.at);
            says.push(match record.signed.act {
                Act::Made => format!("{who} made this agreement ({when}, by their own clock)."),
                Act::Sign => format!("{who} signed exactly this text ({when}, by their own clock)."),
                Act::Decline => format!("{who} declined it ({when}, by their own clock)."),
                Act::Withdraw => format!("{who} withdrew it ({when}, by their own clock)."),
                Act::End => format!("{who} ended it ({when}, by their own clock)."),
                Act::Review => format!("{who} looked at it again ({when}, by their own clock)."),
                // Each hand-over is named by the start of its mark, and an
                // answer says which one it answers: a "received" is never
                // read as being about a later hand-over.
                Act::Done => format!(
                    "{who} said the promise \"{}\" was done (hand-over {}){} ({when}, by their own clock).",
                    record.signed.promise.as_deref().unwrap_or_default(),
                    &crate::signed::done_mark(&record.signed)[..8],
                    record.signed.handed.as_ref().map(|handed| format!(", handing over \"{}\" (SHA-256 {})", handed.name, handed.sha256)).unwrap_or_default()
                ),
                Act::Received => format!("{who} said hand-over {} for the promise \"{}\" was received ({when}, by their own clock).", short_mark(&record.signed), record.signed.promise.as_deref().unwrap_or_default()),
                // An ask for a name proves nothing about the agreement,
                // and is not said: the only names a proof speaks of are
                // the ones people put their own signatures to.
                Act::AskName => continue,
                // A comment is its writer's words about the agreement and
                // proves nothing about it: a proof does not say them.
                Act::Comment => continue,
                Act::Problem => format!("{who} said something is wrong with hand-over {} for the promise \"{}\" ({when}, by their own clock).", short_mark(&record.signed), record.signed.promise.as_deref().unwrap_or_default()),
            });
        }
        if self.refused > 0 {
            says.push(format!("{} in the file could not be checked and {} left out.", if self.refused == 1 { "1 record".to_string() } else { format!("{} records", self.refused) }, if self.refused == 1 { "was" } else { "were" }));
        }
        for (signer, finding) in &self.seals {
            let who = name(signer);
            says.push(match finding {
                SealFinding::Sealed { sealed_at, removal_checked: true } => format!("{who}'s signature was sealed on the public record on {}: it existed by then, made by a device that was theirs.", utc_text(*sealed_at)),
                SealFinding::Sealed { sealed_at, removal_checked: false } => format!("{who}'s signature was sealed on the public record on {}: it existed by then. Whether the device that sealed it was still theirs could not be looked up.", utc_text(*sealed_at)),
                SealFinding::NotLookedUp => format!("{who}'s signature matches the seal this file shows. The public record was not looked up, so no date is proved."),
                SealFinding::NotOnRecord => format!("{who}'s signature matches the seal this file shows, and no such seal of theirs was found on the public record. No date is proved."),
                SealFinding::NoSignature => format!("The file shows a seal for {who} and no signature of theirs that holds."),
                SealFinding::DoesNotLead => format!("The seal the file shows for {who} is not a seal of their signature here."),
            });
        }
        // A signature is a person's own. Who the agreement says they sign for is said beside it, as its claim.
        for stated in self.signs_for.iter().filter(|stated| self.records.iter().any(|record| record.signed.signer == stated.person)) {
            let who = name(&stated.person);
            says.push(match &stated.as_what {
                Some(as_what) => format!("The agreement says {who} signs for \"{}\" as \"{as_what}\". Nothing here proves that: the signature is {who}'s own.", stated.for_whom),
                None => format!("The agreement says {who} signs for \"{}\". Nothing here proves that: the signature is {who}'s own.", stated.for_whom),
            });
        }
        says.push("This does not prove the agreement is still in force: a later ending or change would be its own record.".into());
        says
    }
}

/// The start of the mark of the hand-over an answer names.
fn short_mark(answer: &crate::signed::Signed) -> String {
    answer.answers.as_deref().map(|mark| mark.chars().take(8).collect()).unwrap_or_default()
}
