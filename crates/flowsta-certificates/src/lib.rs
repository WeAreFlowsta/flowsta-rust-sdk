//! Device certificates: how a device proves it belongs to a Flowsta identity.
//!
//! A Flowsta identity lives on one or more devices. Each device has its own
//! key, which never leaves it, and signs what that device does: a sign-in, a
//! signature on a document, an approval. A **certificate** is the statement
//! "this device key is a device of this identity, and may do these things",
//! signed by the identity. The device shows it beside its signature, and
//! anyone can check the two with nothing but this crate: no server decides.
//!
//! ```text
//! flowsta-device-register:v1:<identity>:<device key>:<install id>:<capabilities>:<issued at>
//! ```
//!
//! Keys in the statement are standard base64 of the 32 key bytes, the time
//! is Unix milliseconds, and the capabilities are sorted and joined with
//! commas (`approve,login,read,sign`).
//!
//! # What a check needs
//!
//! Signatures alone answer "was this certificate issued by the identity".
//! Two more questions need a look at the identity's public records, which
//! this crate asks through [`Records`] so it stays free of any network code:
//!
//! - **Was the device removed?** A removal is a public record found by the
//!   hash of the device key ([`device_hash`]).
//! - **Did the identity have an enrollment key in force when the certificate
//!   was issued?** If so, the identity's signature is not enough: the
//!   certificate also needs the enrollment key's signature (the recovery
//!   phrase was typed on the new device) or the approval of a device that
//!   was already the identity's (the new device was added with a code).
//!
//! A checker with no access to the records passes [`NoRecords`]. The answer
//! then says so: [`Verified::removal_checked`] and
//! [`Verified::enrollment_checked`] are false, and it is the caller's
//! decision what that is good enough for. "Could not look" is never treated
//! as "not removed".
//!
//! # A device that was lost or stolen
//!
//! It holds the identity's key as well, so only the recovery phrase can take
//! it off for good: [`DevicesOff`] is that statement, and [`verify_device`]
//! the check of a reader who knows it.
//!
//! # What a certificate tells whoever is shown it
//!
//! The identity, the device key, the capabilities, the time of issue and an
//! opaque install id. No name, platform, version or device count. A
//! certificate is shown, never published.

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod off;
pub use off::*;

/// The label every certificate statement starts with.
pub const REGISTER_PREFIX: &str = "flowsta-device-register:v1:";

/// A payload may be dated this long before its certificate's time of issue
/// (clocks differ between the device and whoever issued the certificate).
pub const CLOCK_ALLOWANCE_MS: u64 = 5 * 60 * 1000;

/// An approval chain longer than this is refused. Chains are one or two
/// long in practice: typing the recovery phrase starts a new chain.
pub const MAX_CHAIN: usize = 8;

/// What a device may do. A certificate lists the ones it grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capability {
    /// Sign the person in to an app or a site.
    Login,
    /// Sign a document or a record as the person.
    Sign,
    /// Approve another device of the same identity.
    Approve,
    /// Read the person's private records.
    Read,
    /// Hold and pass on copies of data without reading it (a server).
    Replicate,
    /// Finish one invite the person sent: the key is made for that invite,
    /// and what it may finish is named by the certificate's `install_id`.
    /// It signs nothing else as the person.
    Invite,
}

impl Capability {
    pub fn as_str(self) -> &'static str {
        match self {
            Capability::Login => "login",
            Capability::Sign => "sign",
            Capability::Approve => "approve",
            Capability::Read => "read",
            Capability::Replicate => "replicate",
            Capability::Invite => "invite",
        }
    }
}

/// A device's certificate, as the device shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCertificate {
    /// The identity's key.
    #[serde(with = "b64_key")]
    pub identity: [u8; 32],
    /// The device's key.
    #[serde(with = "b64_key")]
    pub device_key: [u8; 32],
    /// An opaque id of the install, 1 to 64 characters, no ':'.
    pub install_id: String,
    /// Sorted, joined with commas, exactly as in the statement.
    pub capabilities: String,
    /// Unix milliseconds.
    pub issued_at: u64,
    /// The identity's signature over the statement.
    #[serde(with = "b64_bytes")]
    pub identity_signature: Vec<u8>,
    /// The enrollment key's signature over the statement, when the recovery
    /// phrase was typed on this device.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "b64_bytes_opt")]
    pub enrollment_signature: Option<Vec<u8>>,
    /// The approval of a device that was already the identity's, when this
    /// device was added with a code.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Box<Approval>>,
}

/// One device of an identity vouching for a new one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// The approving device's own certificate.
    pub certificate: DeviceCertificate,
    /// The approving device's signature over the new device's statement.
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

/// SHA-256 of a device key: how a removal names the device without
/// publishing its key.
pub fn device_hash(device_key: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(device_key).into()
}

/// The capabilities as a certificate spells them: sorted, joined with commas.
pub fn capabilities_text(capabilities: &[Capability]) -> String {
    let mut names: Vec<&str> = capabilities.iter().map(|c| c.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    names.join(",")
}

fn key_text(key: &[u8; 32]) -> String {
    base64::engine::general_purpose::STANDARD.encode(key)
}

fn sign(seed: &[u8; 32], message: &str) -> Vec<u8> {
    SigningKey::from_bytes(seed).sign(message.as_bytes()).to_bytes().to_vec()
}

/// The public key of a 32-byte seed.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// True when `signature` is `key`'s signature over `message`.
pub fn signed_by(key: &[u8; 32], signature: &[u8], message: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(key) else { return false };
    let Ok(signature) = Signature::from_slice(signature) else { return false };
    key.verify_strict(message, &signature).is_ok()
}

impl DeviceCertificate {
    /// The text every signature of this certificate is over.
    pub fn statement(&self) -> String {
        format!(
            "{REGISTER_PREFIX}{}:{}:{}:{}:{}",
            key_text(&self.identity),
            key_text(&self.device_key),
            self.install_id,
            self.capabilities,
            self.issued_at
        )
    }

    /// Issues a certificate for a device, signed by the identity.
    pub fn issue(
        identity_seed: &[u8; 32],
        device_key: [u8; 32],
        install_id: &str,
        capabilities: &[Capability],
        issued_at: u64,
    ) -> Self {
        let mut certificate = DeviceCertificate {
            identity: public_key(identity_seed),
            device_key,
            install_id: install_id.to_string(),
            capabilities: capabilities_text(capabilities),
            issued_at,
            identity_signature: Vec::new(),
            enrollment_signature: None,
            approval: None,
        };
        certificate.identity_signature = sign(identity_seed, &certificate.statement());
        certificate
    }

    /// Adds the enrollment key's signature (the recovery phrase was typed).
    pub fn with_enrollment(mut self, enrollment_seed: &[u8; 32]) -> Self {
        self.enrollment_signature = Some(sign(enrollment_seed, &self.statement()));
        self
    }

    /// Adds the approval of a device that is already the identity's.
    /// `approver` is that device's own certificate, `approver_seed` its key.
    pub fn with_approval(mut self, approver_seed: &[u8; 32], approver: DeviceCertificate) -> Self {
        let signature = sign(approver_seed, &self.statement());
        self.approval = Some(Box::new(Approval { certificate: approver, signature }));
        self
    }

    /// True when the certificate grants `capability`.
    pub fn grants(&self, capability: Capability) -> bool {
        self.capabilities.split(',').any(|c| c == capability.as_str())
    }
}

/// The answer to a look at the identity's public records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup<T> {
    /// The records were read, and this is what they say.
    Known(T),
    /// The records could not be read (no network, or no answer in time).
    Unknown,
}

/// The identity's public records, as far as a check needs them. Implement
/// it over whatever reads them: the identity network, a cache, a test.
pub trait Records {
    /// The enrollment key in force for `identity` at `at_ms`, if it had one.
    fn enrollment_key(&self, identity: &[u8; 32], at_ms: u64) -> Lookup<Option<[u8; 32]>>;
    /// When the device whose key hashes to `device_hash` was removed from
    /// `identity`, if it was.
    fn removed_at(&self, identity: &[u8; 32], device_hash: &[u8; 32]) -> Lookup<Option<u64>>;
}

/// For a checker that cannot read the records: every lookup is unknown.
pub struct NoRecords;

impl Records for NoRecords {
    fn enrollment_key(&self, _: &[u8; 32], _: u64) -> Lookup<Option<[u8; 32]>> {
        Lookup::Unknown
    }
    fn removed_at(&self, _: &[u8; 32], _: &[u8; 32]) -> Lookup<Option<u64>> {
        Lookup::Unknown
    }
}

/// Who made a signature that passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedBy {
    /// The identity's own key.
    Identity,
    /// A device of the identity, by its certificate.
    Device,
}

/// A signature that passed, and how much of the check could be done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verified {
    pub by: SignedBy,
    /// The records were read and no removal of the device (or of a device
    /// that approved it) stands against this signature. False: could not look.
    pub removal_checked: bool,
    /// The records were read for an enrollment key at the time of issue, and
    /// the certificate carries what that requires. False: could not look.
    pub enrollment_checked: bool,
}

impl Verified {
    /// Everything that can be checked was checked.
    pub fn fully_checked(&self) -> bool {
        self.removal_checked && self.enrollment_checked
    }
}

/// Why a signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The signature is not the signing key's signature over the payload.
    BadSignature,
    /// Signed by a key that is not the identity's, with no certificate shown.
    NoCertificate,
    /// The certificate is for another identity.
    OtherIdentity,
    /// The certificate is for another device key than the one that signed.
    OtherDevice,
    /// The certificate's fields are not in the form a certificate takes.
    BadForm,
    /// The certificate is not signed by the identity.
    NotSignedByIdentity,
    /// The identity had an enrollment key in force when the certificate was
    /// issued, and the certificate carries neither that key's signature nor
    /// a good approval.
    NeedsEnrollmentOrApproval,
    /// The approval is not a good one: wrong identity, no right to approve,
    /// a bad signature, or issued after the device it approves.
    BadApproval,
    /// The approval chain is longer than [`MAX_CHAIN`].
    ChainTooLong,
    /// The device, or a device that approved it, was removed before this.
    Removed,
    /// The certificate does not grant what the payload needs.
    NotAllowed,
    /// The payload is dated before the certificate was issued.
    BeforeIssue,
    /// Signed with the identity's own key, where only a device's counts
    /// ([`verify_device`]).
    IdentityAlone,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Refused::BadSignature => "the signature does not match the payload",
            Refused::NoCertificate => "signed by a device that showed no certificate",
            Refused::OtherIdentity => "the certificate is for another identity",
            Refused::OtherDevice => "the certificate is for another device",
            Refused::BadForm => "the certificate is not in the right form",
            Refused::NotSignedByIdentity => "the certificate is not signed by the identity",
            Refused::NeedsEnrollmentOrApproval => "the certificate needs the recovery phrase's signature or another device's approval",
            Refused::BadApproval => "the approval on the certificate is not valid",
            Refused::ChainTooLong => "the certificate's chain of approvals is too long",
            Refused::Removed => "the device was removed from the identity",
            Refused::NotAllowed => "the device is not allowed to do this",
            Refused::BeforeIssue => "dated before the device's certificate was issued",
            Refused::IdentityAlone => "signed with the identity's key alone, and not by one of its devices",
        })
    }
}

impl std::error::Error for Refused {}

/// What is being checked: a signature, who is said to have made it, and
/// what it is for.
pub struct Claim<'a> {
    /// The identity the signature is said to be from.
    pub identity: &'a [u8; 32],
    /// The key that signed: the identity's own, or a device's.
    pub signer: &'a [u8; 32],
    /// The exact bytes that were signed.
    pub payload: &'a [u8],
    pub signature: &'a [u8],
    /// The certificate shown with it, if any.
    pub certificate: Option<&'a DeviceCertificate>,
    /// What the payload needs the device to be allowed to do.
    pub needs: Capability,
    /// The payload's own time, Unix milliseconds.
    pub at_ms: u64,
}

/// Checks that a signature was made by the identity or by one of its devices.
///
/// 1. The signature is the signer's over the payload.
/// 2. Signed by the identity's own key: good, as the identity.
/// 3. Otherwise the signer must be the device of the certificate shown, and
///    the certificate must hold ([`check_certificate`]), grant what the
///    payload needs, be issued before the payload's time, and the device
///    must not have been removed at or before that time.
pub fn verify(claim: &Claim<'_>, records: &impl Records) -> Result<Verified, Refused> {
    if !signed_by(claim.signer, claim.signature, claim.payload) {
        return Err(Refused::BadSignature);
    }
    if claim.signer == claim.identity {
        return Ok(Verified { by: SignedBy::Identity, removal_checked: true, enrollment_checked: true });
    }
    let certificate = claim.certificate.ok_or(Refused::NoCertificate)?;
    if &certificate.identity != claim.identity {
        return Err(Refused::OtherIdentity);
    }
    if &certificate.device_key != claim.signer {
        return Err(Refused::OtherDevice);
    }
    let mut checks = check_certificate(certificate, records)?;
    if !certificate.grants(claim.needs) {
        return Err(Refused::NotAllowed);
    }
    if claim.at_ms.saturating_add(CLOCK_ALLOWANCE_MS) < certificate.issued_at {
        return Err(Refused::BeforeIssue);
    }
    match records.removed_at(&certificate.identity, &device_hash(&certificate.device_key)) {
        Lookup::Known(Some(removed)) if removed <= claim.at_ms => return Err(Refused::Removed),
        Lookup::Known(_) => {}
        Lookup::Unknown => checks.removal_checked = false,
    }
    Ok(Verified { by: SignedBy::Device, ..checks })
}

/// Checks a certificate by itself: its form, the identity's signature, what
/// an enrollment key in force at its issue requires, and that no device in
/// its chain of approvals had been removed when it approved. It does not
/// look up whether the certificate's own device was removed since:
/// [`verify`] does, against the time of what was signed.
pub fn check_certificate(certificate: &DeviceCertificate, records: &impl Records) -> Result<Verified, Refused> {
    check_chain(certificate, records, 1)
}

fn check_chain(certificate: &DeviceCertificate, records: &impl Records, depth: usize) -> Result<Verified, Refused> {
    if depth > MAX_CHAIN {
        return Err(Refused::ChainTooLong);
    }
    if !good_form(certificate) {
        return Err(Refused::BadForm);
    }
    let statement = certificate.statement();
    if !signed_by(&certificate.identity, &certificate.identity_signature, statement.as_bytes()) {
        return Err(Refused::NotSignedByIdentity);
    }
    let mut checks = Verified { by: SignedBy::Device, removal_checked: true, enrollment_checked: true };
    // A device removed earlier and certified again: the removal stands for good.
    match records.removed_at(&certificate.identity, &device_hash(&certificate.device_key)) {
        Lookup::Known(Some(removed)) if removed <= certificate.issued_at => return Err(Refused::Removed),
        Lookup::Known(_) => {}
        Lookup::Unknown => checks.removal_checked = false,
    }
    let enrollment_key = match records.enrollment_key(&certificate.identity, certificate.issued_at) {
        Lookup::Known(None) => return Ok(checks),
        Lookup::Known(Some(key)) => Some(key),
        Lookup::Unknown => {
            checks.enrollment_checked = false;
            None
        }
    };
    if let (Some(key), Some(signature)) = (enrollment_key.as_ref(), certificate.enrollment_signature.as_ref()) {
        if signed_by(key, signature, statement.as_bytes()) {
            return Ok(checks);
        }
    }
    match certificate.approval.as_deref() {
        Some(approval) => {
            let approver = &approval.certificate;
            if approver.identity != certificate.identity
                || approver.device_key == certificate.device_key
                || !approver.grants(Capability::Approve)
                || approver.issued_at > certificate.issued_at.saturating_add(CLOCK_ALLOWANCE_MS)
                || !signed_by(&approver.device_key, &approval.signature, statement.as_bytes())
            {
                return Err(Refused::BadApproval);
            }
            let above = check_chain(approver, records, depth + 1)?;
            checks.removal_checked &= above.removal_checked;
            checks.enrollment_checked &= above.enrollment_checked;
            // The approver must still have been a device when it approved.
            match records.removed_at(&approver.identity, &device_hash(&approver.device_key)) {
                Lookup::Known(Some(removed)) if removed <= certificate.issued_at => return Err(Refused::Removed),
                Lookup::Known(_) => {}
                Lookup::Unknown => checks.removal_checked = false,
            }
            Ok(checks)
        }
        // An enrollment key is known to be in force and nothing answers it.
        None if enrollment_key.is_some() => Err(Refused::NeedsEnrollmentOrApproval),
        // Could not look: the identity's signature is all there is to go on.
        None => Ok(checks),
    }
}

fn good_form(certificate: &DeviceCertificate) -> bool {
    let id = &certificate.install_id;
    let caps = &certificate.capabilities;
    let sorted = {
        let names: Vec<&str> = caps.split(',').collect();
        names.windows(2).all(|pair| pair[0] < pair[1])
    };
    !id.is_empty()
        && id.len() <= 64
        && !id.contains(':')
        && !caps.is_empty()
        && caps.len() <= 64
        && sorted
        && caps.split(',').all(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_lowercase()))
        && certificate.issued_at > 0
}

mod b64_key {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(key: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(key))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let text = String::deserialize(d)?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)?;
        bytes.as_slice().try_into().map_err(|_| serde::de::Error::custom("a key is 32 bytes"))
    }
}

mod b64_bytes {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)
    }
}

mod b64_bytes_opt {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let text = Option::<String>::deserialize(d)?;
        text.map(|t| base64::engine::general_purpose::STANDARD.decode(t).map_err(serde::de::Error::custom)).transpose()
    }
}

#[cfg(test)]
mod tests;
