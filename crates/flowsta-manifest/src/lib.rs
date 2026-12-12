//! What is signed when a Flowsta manifest is signed, and the check that
//! enough trusted identities signed it.
//!
//! Two kinds of manifest exist: a release manifest (one release of one app
//! on one channel) and a node manifest (what a Flowsta node should run).
//! Each is a JSON object with a `signature` member. What is signed is a
//! short statement:
//!
//! ```text
//! flowsta-release-manifest:v1:<app>:<channel>:<sequence>:<sha256 hex>
//! flowsta-node-manifest:v1:<channel>:<sequence>:<sha256 hex>
//! ```
//!
//! The hash is SHA-256 over the manifest's canonical JSON without its
//! `signature` member ([`canonical_json`]). A signature is Ed25519 over the
//! statement's bytes, by the key inside a `did:flowsta:` identity.
//!
//! # More than one signer
//!
//! ```json
//! "signature": {
//!   "signer": "did:flowsta:uhCAk...",  "sig": "<base64>",
//!   "statement": "flowsta-release-manifest:v1:...",
//!   "also": [ { "signer": "did:flowsta:uhCAk...", "sig": "<base64>" } ]
//! }
//! ```
//!
//! Everyone signs the same statement. The first signature keeps the place
//! it always had, so a checker from before `also` existed still reads the
//! manifest and checks that one. A checker built on this crate counts every
//! signature, and [`verify`] passes when at least `threshold` different
//! trusted identities signed. The trusted identities and the threshold are
//! the checker's own, compiled in: a manifest cannot lower them.
//!
//! This crate knows nothing about what a manifest says (files, versions,
//! images): each checker keeps its own rules for that.

use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The most signatures read from one manifest. More are a malformed manifest.
pub const MAX_SIGNATURES: usize = 16;

/// Which manifest a statement is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One release of one app on one channel.
    Release,
    /// What a Flowsta node should run.
    Node,
}

impl Kind {
    /// The statement's prefix, naming the format and its version.
    pub fn prefix(self) -> &'static str {
        match self {
            Kind::Release => "flowsta-release-manifest:v1",
            Kind::Node => "flowsta-node-manifest:v1",
        }
    }
}

/// Why a manifest was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not a manifest this code can make a statement for.
    Shape(String),
    /// The `statement` the manifest carries is not the one its body gives.
    Statement,
    /// A signature being added does not verify for its signer.
    Signature,
    /// Fewer trusted identities signed than the checker asks for.
    NotEnough { signed: usize, needed: usize },
    /// The checker itself is set up wrongly (no signers, a threshold of
    /// zero, or a threshold above the number of signers).
    Trust(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::Shape(why) => write!(f, "not a manifest: {why}"),
            Refused::Statement => write!(f, "the statement does not match the manifest's body"),
            Refused::Signature => write!(f, "the signature does not verify"),
            Refused::NotEnough { signed, needed } => write!(f, "signed by {signed} trusted identities, {needed} needed"),
            Refused::Trust(why) => write!(f, "the trusted signers are set up wrongly: {why}"),
        }
    }
}

impl std::error::Error for Refused {}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            // Sorted here, whatever order the map keeps: serde_json keeps
            // insertion order when another crate turns that feature on.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

/// Canonical JSON: object keys sorted, no whitespace, everything else as
/// JSON writes it. The same bytes as the JavaScript side's `canonicalJson`
/// for every manifest that passes [`first_unsafe_number`].
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

/// The first number that Rust and JavaScript could write differently, by
/// its path: a number that is not a whole number when `whole_only` (release
/// manifests carry whole numbers only), and in every manifest a whole
/// number above 2^53 or a fraction of 1e21 or more.
pub fn first_unsafe_number(v: &Value, whole_only: bool, path: &str) -> Option<String> {
    const SAFE: u64 = 1 << 53;
    match v {
        Value::Number(n) => {
            let safe = if let Some(u) = n.as_u64() {
                u <= SAFE
            } else if let Some(i) = n.as_i64() {
                i.unsigned_abs() <= SAFE
            } else {
                !whole_only && n.as_f64().map(|f| f.is_finite() && f.abs() < 1e21).unwrap_or(false)
            };
            (!safe).then(|| path.to_string())
        }
        Value::Object(map) => map.iter().find_map(|(k, x)| first_unsafe_number(x, whole_only, &format!("{path}.{k}"))),
        Value::Array(items) => items.iter().enumerate().find_map(|(i, x)| first_unsafe_number(x, whole_only, &format!("{path}[{i}]"))),
        _ => None,
    }
}

/// The statement a manifest's signatures cover. The manifest may carry its
/// `signature` member; it is left out of the hash.
pub fn statement(kind: Kind, manifest: &Value) -> Result<String, Refused> {
    let shape = |why: &str| Refused::Shape(why.to_string());
    let mut body = manifest.as_object().ok_or_else(|| shape("not an object"))?.clone();
    body.remove("signature");
    let body = Value::Object(body);
    if let Some(path) = first_unsafe_number(&body, kind == Kind::Release, "manifest") {
        return Err(Refused::Shape(match kind {
            Kind::Release => format!("{path} is not a whole number"),
            Kind::Node => format!("{path} is a number two programs could write differently"),
        }));
    }
    let channel = body.get("channel").and_then(|v| v.as_str()).ok_or_else(|| shape("channel missing"))?;
    let sequence = body.get("sequence").and_then(|v| v.as_u64()).ok_or_else(|| shape("sequence missing"))?;
    let hash = hex::encode(Sha256::digest(canonical_json(&body).as_bytes()));
    Ok(match kind {
        Kind::Release => {
            let app = body.get("app").and_then(|v| v.as_str()).ok_or_else(|| shape("app missing"))?;
            format!("{}:{app}:{channel}:{sequence}:{hash}", kind.prefix())
        }
        Kind::Node => format!("{}:{channel}:{sequence}:{hash}", kind.prefix()),
    })
}

/// The Ed25519 key inside a `did:flowsta:uhCAk...` identity (base64url of
/// a 3-byte prefix, the 32-byte key and 4 more bytes).
pub fn did_key(did: &str) -> Option<[u8; 32]> {
    let encoded = did.strip_prefix("did:flowsta:")?.strip_prefix('u')?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if raw.len() != 39 || raw[..3] != [0x84, 0x20, 0x24] {
        return None;
    }
    raw[3..35].try_into().ok()
}

/// True when `sig` (base64) is `signer`'s signature over `statement`.
pub fn signed_by(statement: &str, signer: &str, sig: &str) -> bool {
    let Some(key) = did_key(signer).and_then(|k| ed25519_dalek::VerifyingKey::from_bytes(&k).ok()) else {
        return false;
    };
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(sig) else {
        return false;
    };
    let Ok(sig) = ed25519_dalek::Signature::from_slice(&bytes) else {
        return false;
    };
    key.verify_strict(statement.as_bytes(), &sig).is_ok()
}

/// One signature a manifest carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    pub signer: String,
    pub sig: String,
}

/// Every signature the manifest carries, the first one first. Entries
/// without both fields are skipped.
pub fn signatures(manifest: &Value) -> Result<Vec<Signed>, Refused> {
    let Some(signature) = manifest.get("signature").and_then(|s| s.as_object()) else {
        return Err(Refused::Shape("signature missing".into()));
    };
    let read = |entry: &serde_json::Map<String, Value>| {
        Some(Signed { signer: entry.get("signer")?.as_str()?.to_string(), sig: entry.get("sig")?.as_str()?.to_string() })
    };
    let mut all: Vec<Signed> = read(signature).into_iter().collect();
    if let Some(also) = signature.get("also") {
        let also = also.as_array().ok_or_else(|| Refused::Shape("signature.also is not a list".into()))?;
        if also.len() >= MAX_SIGNATURES {
            return Err(Refused::Shape(format!("more than {MAX_SIGNATURES} signatures")));
        }
        all.extend(also.iter().filter_map(|e| e.as_object()).filter_map(read));
    }
    Ok(all)
}

/// A manifest that passed [`verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    /// The statement that was signed.
    pub statement: String,
    /// The trusted identities whose signatures verified, in the order the
    /// manifest lists them, each once.
    pub signers: Vec<String>,
}

/// Check that at least `threshold` different identities from `trusted`
/// signed the manifest's statement. A signature by anyone else, or one that
/// does not verify, counts for nothing and refuses nothing.
pub fn verify(kind: Kind, manifest: &Value, trusted: &[&str], threshold: usize) -> Result<Verified, Refused> {
    if trusted.is_empty() {
        return Err(Refused::Trust("no signers".into()));
    }
    if threshold == 0 || threshold > trusted.len() {
        return Err(Refused::Trust(format!("a threshold of {threshold} with {} signers", trusted.len())));
    }
    let statement = statement(kind, manifest)?;
    if let Some(claimed) = manifest.get("signature").and_then(|s| s.get("statement")) {
        if claimed.as_str() != Some(statement.as_str()) {
            return Err(Refused::Statement);
        }
    }
    // Counted by key, not by text: one key written two ways signs once.
    let mut signers: Vec<String> = Vec::new();
    let mut keys: Vec<[u8; 32]> = Vec::new();
    for entry in signatures(manifest)? {
        let Some(key) = did_key(&entry.signer) else { continue };
        if trusted.contains(&entry.signer.as_str()) && !keys.contains(&key) && signed_by(&statement, &entry.signer, &entry.sig) {
            keys.push(key);
            signers.push(entry.signer);
        }
    }
    if signers.len() < threshold {
        return Err(Refused::NotEnough { signed: signers.len(), needed: threshold });
    }
    Ok(Verified { statement, signers })
}

/// Put a signature on a manifest. The first becomes the `signature` member
/// (with the statement, as before); later ones are listed under `also`. A
/// signer already on the manifest is replaced, not listed twice. The
/// signature is checked first: one that does not verify is refused.
pub fn attach(kind: Kind, manifest: &mut Value, signer: &str, sig: &str) -> Result<(), Refused> {
    let statement = statement(kind, manifest)?;
    if !signed_by(&statement, signer, sig) {
        return Err(Refused::Signature);
    }
    let mut all: Vec<Signed> = match manifest.get("signature") {
        Some(_) => signatures(manifest)?.into_iter().filter(|s| did_key(&s.signer) != did_key(signer) && signed_by(&statement, &s.signer, &s.sig)).collect(),
        None => Vec::new(),
    };
    all.push(Signed { signer: signer.to_string(), sig: sig.to_string() });
    if all.len() > MAX_SIGNATURES {
        return Err(Refused::Shape(format!("more than {MAX_SIGNATURES} signatures")));
    }
    let mut signature = serde_json::json!({ "signer": all[0].signer, "sig": all[0].sig, "statement": statement });
    if all.len() > 1 {
        signature["also"] = Value::Array(all[1..].iter().map(|s| serde_json::json!({ "signer": s.signer, "sig": s.sig })).collect());
    }
    manifest.as_object_mut().ok_or_else(|| Refused::Shape("not an object".into()))?.insert("signature".into(), signature);
    Ok(())
}

#[cfg(test)]
mod tests;
