//! Taking devices off an identity with its recovery phrase.
//!
//! A device somebody lost, or had stolen, holds everything the identity's
//! other devices hold: the identity's own key too. So neither that key nor
//! another device's can settle which device is the honest one. What is on
//! none of them is the **enrollment key**, which comes from the recovery
//! phrase. [`DevicesOff`] is its statement that these devices are off.
//!
//! ```text
//! flowsta-devices-off:v1:<identity>:<number>:<device hash>,<device hash>,...
//! ```
//!
//! Each statement has a number, one higher than the last, and names **every**
//! device that is off by then, so the newest says it all. It names no place
//! it is used in: a team, a server and the identity's public record take the
//! same one.
//!
//! [`verify_device`] is the check that goes with it: a device's signature
//! counts only when its certificate leads to the enrollment key, through no
//! device that is off. The identity's key alone counts for nothing.

use super::*;

/// The label every statement that devices are off starts with.
pub const OFF_PREFIX: &str = "flowsta-devices-off:v1:";

/// The most devices one statement names.
pub const MAX_OFF: usize = 1_000;

/// The highest number a statement can have: what every program that reads
/// JSON still tells apart from the next.
pub const MAX_OFF_NUMBER: u64 = (1 << 53) - 1;

/// A statement, signed with the key from the recovery phrase, that these
/// devices are off the identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicesOff {
    /// The identity's key.
    #[serde(with = "b64_key")]
    pub identity: [u8; 32],
    /// 1 for an identity's first.
    pub number: u64,
    /// Every device that is off by now, by the hash of its key
    /// ([`device_hash`]), in order, each once.
    #[serde(with = "b64_keys")]
    pub off: Vec<[u8; 32]>,
    /// The enrollment key's signature over the statement.
    #[serde(with = "b64_bytes")]
    pub signature: Vec<u8>,
}

impl DevicesOff {
    /// The text the signature is over.
    pub fn statement(&self) -> String {
        format!("{OFF_PREFIX}{}:{}:{}", key_text(&self.identity), self.number, self.off.iter().map(key_text).collect::<Vec<_>>().join(","))
    }

    /// Makes the statement. `off` can be in any order.
    pub fn sign(enrollment_seed: &[u8; 32], identity: [u8; 32], number: u64, mut off: Vec<[u8; 32]>) -> Self {
        off.sort_unstable();
        off.dedup();
        let mut made = DevicesOff { identity, number, off, signature: Vec::new() };
        made.signature = sign(enrollment_seed, &made.statement());
        made
    }

    /// Checks the statement by itself: its form, and that the enrollment key
    /// the reader knows for this identity signed it. The reader compares
    /// `identity` with the one they ask about: that is not done here.
    pub fn holds(&self, enrollment_key: &[u8; 32]) -> Result<(), &'static str> {
        if self.number == 0 || self.number > MAX_OFF_NUMBER {
            return Err("its number is not one a statement can have");
        }
        if self.off.is_empty() || self.off.len() > MAX_OFF {
            return Err("it names 1 to 1000 devices");
        }
        if !self.off.windows(2).all(|two| two[0] < two[1]) {
            return Err("it names each device once, in order");
        }
        if !signed_by(enrollment_key, &self.signature, self.statement().as_bytes()) {
            return Err("it is not signed with the key from the recovery phrase");
        }
        Ok(())
    }

    /// Every device that is off once this statement is read after one with
    /// `number` and `off` (0 and none before the first). A lower number is
    /// old. A higher one names every device that was off before. Two of one
    /// number were made on two devices at once: what either names is off.
    pub fn after(&self, number: u64, off: &[[u8; 32]]) -> Result<Vec<[u8; 32]>, &'static str> {
        if self.number < number {
            return Err("a newer one is known");
        }
        if self.number > number && !off.iter().all(|one| self.off.contains(one)) {
            return Err("it leaves out a device that is off");
        }
        let mut all = [self.off.as_slice(), off].concat();
        all.sort_unstable();
        all.dedup();
        Ok(all)
    }
}

/// What a strict check knows of an identity, in place of its public records.
struct Known<'a> {
    enrollment_key: &'a [u8; 32],
    off: &'a [[u8; 32]],
}

impl Records for Known<'_> {
    fn enrollment_key(&self, _: &[u8; 32], _: u64) -> Lookup<Option<[u8; 32]>> {
        Lookup::Known(Some(*self.enrollment_key))
    }
    fn removed_at(&self, identity: &[u8; 32], hash: &[u8; 32]) -> Lookup<Option<u64>> {
        // The identity's key approves nobody either: every device holds it.
        Lookup::Known((self.off.contains(hash) || *hash == device_hash(identity)).then_some(0))
    }
}

/// Checks that a signature was made by a device of the identity, for a
/// reader who knows the identity's enrollment key and the devices that are
/// off ([`DevicesOff::off`]), and asks nobody else.
///
/// Stricter than [`verify`]: the identity's own key is refused, also as the
/// enrollment key, the
/// certificate has to lead to the enrollment key (signed with it, or approved
/// by a device whose certificate does), and a device that is off counts at no
/// time, whatever the payload is dated. A reader who takes something a device
/// signed before it was off decides that by other means than a date, which is
/// the signer's own word.
pub fn verify_device(claim: &Claim<'_>, enrollment_key: &[u8; 32], off: &[[u8; 32]]) -> Result<(), Refused> {
    if claim.signer == claim.identity || enrollment_key == claim.identity {
        return Err(Refused::IdentityAlone);
    }
    verify(claim, &Known { enrollment_key, off }).map(|_| ())
}

mod b64_keys {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(keys: &[[u8; 32]], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(keys.iter().map(|key| base64::engine::general_purpose::STANDARD.encode(key)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 32]>, D::Error> {
        Vec::<String>::deserialize(d)?
            .into_iter()
            .map(|text| {
                let bytes = base64::engine::general_purpose::STANDARD.decode(text).map_err(serde::de::Error::custom)?;
                bytes.as_slice().try_into().map_err(|_| serde::de::Error::custom("the hash of a device's key is 32 bytes"))
            })
            .collect()
    }
}
