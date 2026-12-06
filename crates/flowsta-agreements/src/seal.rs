//! Seals: public proof of a date that shows neither what was sealed nor
//! with whom.
//!
//! A party seals an agreement by publishing, on the public signing network,
//! a record of 32 bytes that say nothing by themselves. Those bytes are the
//! root of a hash tree whose leaves are the things sealed that day; each
//! leaf mixes what is sealed with a secret value of the sealer's own, so
//! nobody can test a guess against it, and two parties' seals of the same
//! agreement cannot be matched to each other.
//!
//! ```text
//! secret = SHA-256("flowsta-seal-secret:v1:" || seal key || sealed)
//! leaf   = SHA-256("flowsta-seal-leaf:v1:" || sealed || secret)
//! tree   : a leaf's node is SHA-256(0x00 || leaf); a pair's is
//!          SHA-256(0x01 || left || right); a node with no pair moves up as it is
//! ```
//!
//! To prove a seal later, its maker hands over what was sealed, the secret
//! and the steps from its leaf to the root ([`SealProof`]). Anyone works the
//! root out again ([`SealProof::root`]) and looks it up in public. The steps
//! say how many things were sealed together, to the nearest power of two,
//! and nothing about what they were.
//!
//! The seal key is made by the Vault from the identity's own private
//! material, so a secret can be made again after a recovery.

use base64::Engine as _;
use flowsta_certificates::{verify, Capability, Claim, DeviceCertificate, Records, Refused, Verified};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

/// The sealer's secret value for one sealed thing.
pub fn seal_secret(seal_key: &[u8; 32], sealed: &[u8; 32]) -> [u8; 32] {
    sha(&[b"flowsta-seal-secret:v1:", seal_key, sealed])
}

/// The leaf of one sealed thing.
pub fn seal_leaf(sealed: &[u8; 32], secret: &[u8; 32]) -> [u8; 32] {
    sha(&[b"flowsta-seal-leaf:v1:", sealed, secret])
}

fn node(leaf: &[u8; 32]) -> [u8; 32] {
    sha(&[&[0u8], leaf])
}

fn pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha(&[&[1u8], left, right])
}

/// One step from a leaf toward the root: the node beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// True when the node beside it is on the right.
    pub right: bool,
    pub hash: [u8; 32],
}

/// The root of a tree of leaves, and the steps from the leaf at `index`.
/// `None` when there are no leaves or the index is past them.
pub fn seal_tree(leaves: &[[u8; 32]], index: usize) -> Option<([u8; 32], Vec<Step>)> {
    if index >= leaves.len() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = leaves.iter().map(node).collect();
    let (mut at, mut steps) = (index, Vec::new());
    while level.len() > 1 {
        if at % 2 == 0 {
            if let Some(beside) = level.get(at + 1) {
                steps.push(Step { right: true, hash: *beside });
            }
        } else {
            steps.push(Step { right: false, hash: level[at - 1] });
        }
        level = level.chunks(2).map(|two| if two.len() == 2 { pair(&two[0], &two[1]) } else { two[0] }).collect();
        at /= 2;
    }
    Some((level[0], steps))
}

/// The root of a tree of leaves: what a seal's public record holds.
pub fn seal_root(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    seal_tree(leaves, 0).map(|(root, _)| root)
}

/// What a sealer hands over to prove one sealed thing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealProof {
    pub secret: [u8; 32],
    pub steps: Vec<Step>,
}

/// A proof holds this many steps at most (a tree of a million leaves has 20).
pub const MAX_STEPS: usize = 32;

impl SealProof {
    /// The root this proof leads to for `sealed`. A seal of that root, in
    /// public, is then a seal of `sealed`.
    pub fn root(&self, sealed: &[u8; 32]) -> [u8; 32] {
        let mut at = node(&seal_leaf(sealed, &self.secret));
        for step in &self.steps {
            at = if step.right { pair(&at, &step.hash) } else { pair(&step.hash, &at) };
        }
        at
    }

    pub fn to_value(&self) -> Value {
        let steps: Vec<Value> = self.steps.iter().map(|s| json!({ "side": if s.right { "right" } else { "left" }, "hash": hex::encode(s.hash) })).collect();
        json!({ "secret": hex::encode(self.secret), "steps": steps })
    }

    pub fn from_value(v: &Value) -> Result<SealProof, String> {
        let bytes = |v: Option<&Value>, what: &str| -> Result<[u8; 32], String> {
            v.and_then(Value::as_str).and_then(|text| hex::decode(text).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()).ok_or(format!("\"{what}\" must be 32 bytes in hex"))
        };
        let secret = bytes(v.get("secret"), "secret")?;
        let listed = v.get("steps").and_then(Value::as_array).filter(|steps| steps.len() <= MAX_STEPS).ok_or(format!("\"steps\" must be a list of up to {MAX_STEPS}"))?;
        let mut steps = Vec::new();
        for step in listed {
            let right = match step.get("side").and_then(Value::as_str) {
                Some("right") => true,
                Some("left") => false,
                _ => return Err("a step's \"side\" must be \"left\" or \"right\"".into()),
            };
            steps.push(Step { right, hash: bytes(step.get("hash"), "hash")? });
        }
        Ok(SealProof { secret, steps })
    }
}

/// The text a seal's signature is over, as the signing network checks it:
/// `flowsta-seal:v1:<root, hex>:<identity key, base64>:<sealed at>`.
pub fn seal_statement(root: &[u8; 32], identity: &[u8; 32], sealed_at: u64) -> String {
    format!("flowsta-seal:v1:{}:{}:{sealed_at}", hex::encode(root), base64::engine::general_purpose::STANDARD.encode(identity))
}

/// A seal as its public record holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicSeal {
    pub root: [u8; 32],
    /// The identity's key.
    pub identity: [u8; 32],
    /// Unix milliseconds.
    pub sealed_at: u64,
    /// The key that wrote the record: the identity's own, or a device's.
    pub writer: [u8; 32],
    pub signature: Vec<u8>,
    /// The device's certificate, when a device wrote it.
    pub certificate: Option<DeviceCertificate>,
}

impl PublicSeal {
    /// A seal from the JSON a reader of the public signing network hands
    /// over (the Flowsta API answers `/api/v1/sign-it/seals?root=` with a
    /// list of these):
    ///
    /// ```text
    /// { "root": hex, "identity": base64, "writer": base64,
    ///   "signature": base64, "sealed_at": unix ms,
    ///   "certificate": null | { "install_id", "capabilities", "issued_at",
    ///                           "identity_signature": base64, "more": null | text } }
    /// ```
    ///
    /// A seal's record holds the device's certificate without the two keys
    /// (they are the seal's identity and its writer). `more` is the rest of
    /// the certificate as the sealing device wrote it: JSON with
    /// `enrollment_signature` and `approval`, each as a certificate's own
    /// JSON has it. The certificate is put together again here and checked
    /// by [`check_seal`]; nothing in this JSON is taken on trust.
    pub fn from_value(value: &Value) -> Result<PublicSeal, String> {
        let text = |key: &str| value.get(key).and_then(Value::as_str).ok_or_else(|| format!("a seal needs \"{key}\""));
        let b64 = |text: &str| base64::engine::general_purpose::STANDARD.decode(text).map_err(|_| "a seal's keys and signatures are base64".to_string());
        let key = |name: &str| -> Result<[u8; 32], String> { b64(text(name)?)?.try_into().map_err(|_| format!("\"{name}\" is not a 32-byte key")) };
        let root: [u8; 32] = hex::decode(text("root")?).ok().and_then(|bytes| bytes.try_into().ok()).ok_or("\"root\" is not 32 bytes of hex")?;
        let (identity, writer) = (key("identity")?, key("writer")?);
        let sealed_at = value.get("sealed_at").and_then(Value::as_u64).ok_or("a seal needs \"sealed_at\"")?;
        let signature = b64(text("signature")?)?;
        let certificate = match value.get("certificate") {
            None | Some(Value::Null) => None,
            Some(held) => {
                let mut whole = json!({
                    "identity": text("identity")?,
                    "device_key": text("writer")?,
                    "install_id": held.get("install_id"),
                    "capabilities": held.get("capabilities"),
                    "issued_at": held.get("issued_at"),
                    "identity_signature": held.get("identity_signature"),
                });
                if let Some(more) = held.get("more").and_then(Value::as_str) {
                    let more: Value = serde_json::from_str(more).map_err(|_| "the rest of the certificate is not JSON".to_string())?;
                    for part in ["enrollment_signature", "approval"] {
                        if let Some(found) = more.get(part) {
                            whole[part] = found.clone();
                        }
                    }
                }
                Some(serde_json::from_value::<DeviceCertificate>(whole).map_err(|_| "the certificate in the seal does not read".to_string())?)
            }
        };
        Ok(PublicSeal { root, identity, sealed_at, writer, signature, certificate })
    }
}

/// Checks a seal away from the network that holds it: the writer's
/// signature over the seal's statement, and, written by a device, the
/// device's certificate as `flowsta-certificates` checks it.
pub fn check_seal(seal: &PublicSeal, records: &impl Records) -> Result<Verified, Refused> {
    let statement = seal_statement(&seal.root, &seal.identity, seal.sealed_at);
    verify(&Claim { identity: &seal.identity, signer: &seal.writer, payload: statement.as_bytes(), signature: &seal.signature, certificate: seal.certificate.as_ref(), needs: Capability::Sign, at_ms: seal.sealed_at }, records)
}
