//! Devices taken off with their owner's recovery phrase, in a team.
//!
//! A stolen device holds its owner's identity key and a certificate that was
//! good when it was given. It can go on signing as them, date what it signs
//! as it likes, and start a second line of the team's history from any point.
//! What it does not hold is the key from the recovery phrase. So that key
//! alone signs [`Act::DevicesOff`], anyone in the team can place it, and it
//! needs nobody's yes.
//!
//! **Every such statement is read before any change is**, wherever it stands,
//! also in a line that loses: a thief gains nothing by copying it into a line
//! of their own, or by leaving it out of one. From then on, what a device
//! that is off signed counts in a change only
//!
//! - where the change is on the way to the one its owner stood behind when
//!   they signed the statement (`after`), or
//! - where somebody else who was in the team then vouched for it: nobody
//!   takes back by a statement of their own what others saw.
//!
//! Between two changes at one point that as many people vouched for, one that
//! rests only on the second of those goes last. Once the statement is placed
//! in the history, nothing such a device signs after it counts at all.

use crate::change::{place_text, Act, Entry, Kind, Proposal, Signature};
use crate::keys::KnownKeys;
use crate::record::{Head, State};
use flowsta_agreements as format;
use flowsta_certificates::{signed_by, DevicesOff};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The label on what a recovery phrase's key signs to take devices off in a team.
pub const DEVICES_OFF_LABEL: &str = "flowsta-team-devices-off:v1:";

/// What the key from the recovery phrase signs: the team, who it is, when by
/// their clock, the statement, the new key for what is meant for them alone,
/// and the last change of the team they stand behind, by number and hash (0
/// and the team's id for none).
pub fn devices_off_text(team: &str, by: &str, at: u64, off: &DevicesOff, mail_key: &[u8; 32], after_number: u64, after: &str) -> String {
    format!("{DEVICES_OFF_LABEL}{team}:{by}:{at}:{}:{}:{after_number}:{after}", hex::encode(Sha256::digest(off.statement().as_bytes())), hex::encode(mail_key))
}

impl Proposal {
    /// Checks that the key from a recovery phrase signed this change that
    /// takes devices off: the statement in it, and the whole of it for this
    /// team. Whose phrase it is, the reader says: `phrase_key` in the change
    /// is compared with what the team knows of the person. Nothing that the
    /// signature leaves out may be written on it.
    pub fn holds_by_phrase(&self) -> Result<(), String> {
        let Act::DevicesOff { off, phrase_key, mail_key, after_number, after, signed } = &self.act else { return Err("This is not a change a recovery phrase signs.".into()) };
        if self.open_until.is_some() || self.note.is_some() || self.using.is_some() || self.rests_on.is_some() {
            return Err("A change that takes devices off carries nothing its signature does not cover.".into());
        }
        if format::did_key(&self.by) != Some(off.identity) {
            return Err("The statement that devices are off is another identity's.".into());
        }
        off.holds(phrase_key).map_err(|why| format!("The statement that devices are off does not hold: {why}."))?;
        let signature = hex::decode(signed).map_err(|_| "Its signature does not read.")?;
        if !signed_by(phrase_key, &signature, devices_off_text(&self.team, &self.by, self.at, off, mail_key, *after_number, after).as_bytes()) {
            return Err("It is not signed for this team with the key from the recovery phrase.".into());
        }
        Ok(())
    }
}

/// What one statement says, wherever copies of it were placed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Cut {
    off: Vec<[u8; 32]>,
    /// The change its owner stood behind: every one on the way to it, and it.
    after: (String, u64),
    /// The placed changes it is in.
    placed: BTreeSet<String>,
}

/// Every statement signed with one person's phrase key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Said {
    phrase_key: [u8; 32],
    /// Every device any of them names.
    off: Vec<[u8; 32]>,
    cuts: Vec<Cut>,
}

/// Every statement in what was placed in a team, in whatever line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cuts {
    /// By who says it. A statement counts under the phrase key it is signed
    /// with and no other, so one made with another key says nothing of them.
    said: BTreeMap<String, Vec<Said>>,
    /// Where each placed change stands among the others: one is on the way
    /// to another when its two numbers lie around the other's.
    places: BTreeMap<String, (u64, usize, usize)>,
    /// The notes behind each change that someone with devices off signed or placed.
    vouchers: BTreeMap<String, Vec<usize>>,
    heads: Vec<Head>,
}

fn places(entries: &[(String, &Entry)]) -> BTreeMap<String, (u64, usize, usize)> {
    let all: BTreeMap<&str, (&str, u64)> = entries.iter().map(|(hash, entry)| (hash.as_str(), (entry.previous.as_str(), entry.number))).collect();
    let (mut first, mut follow): (Vec<&str>, BTreeMap<&str, Vec<&str>>) = Default::default();
    for (hash, (previous, number)) in &all {
        match all.get(previous) {
            Some((_, before)) if before.checked_add(1) == Some(*number) => follow.entry(*previous).or_default().push(*hash),
            _ => first.push(*hash),
        }
    }
    let mut places = BTreeMap::new();
    let mut count = 0;
    let mut next: Vec<(&str, Option<usize>)> = first.into_iter().map(|hash| (hash, None)).collect();
    while let Some((hash, came)) = next.pop() {
        count += 1;
        match came {
            Some(came) => {
                places.insert(hash.to_string(), (all[hash].1, came, count));
            }
            None => {
                next.push((hash, Some(count)));
                next.extend(follow.get(hash).into_iter().flatten().map(|after| (*after, None)));
            }
        }
    }
    places
}

impl Cuts {
    /// Collects them from everything placed.
    pub(crate) fn of(team: &str, entries: &[(String, &Entry)], vouchers: &BTreeMap<String, Vec<&Head>>) -> Cuts {
        let mut found: BTreeMap<(&str, [u8; 32]), Vec<Cut>> = BTreeMap::new();
        let mut add = |who, phrase_key, off: &[[u8; 32]], after: (String, u64), hash: &String| {
            let cuts = found.entry((who, phrase_key)).or_default();
            match cuts.iter_mut().find(|cut| cut.off == off && cut.after == after) {
                Some(cut) => {
                    cut.placed.insert(hash.clone());
                }
                None => cuts.push(Cut { off: off.to_vec(), after, placed: BTreeSet::from([hash.clone()]) }),
            }
        };
        for (hash, entry) in entries.iter().filter(|(_, entry)| entry.proposal.team == team) {
            let proposal = &entry.proposal;
            if let Act::DevicesOff { off, phrase_key, after_number, after, .. } = &proposal.act {
                if proposal.holds_by_phrase().is_ok() {
                    add(proposal.by.as_str(), *phrase_key, &off.off, (after.clone(), *after_number), hash);
                }
            }
            // The list someone names when they join or come back: with a
            // device that leads to the phrase, they stand behind the change
            // that brings them in.
            for signature in &entry.signatures {
                let Some(named) = signature.keys.as_ref().filter(|keys| keys.devices_off.is_some()) else { continue };
                let Ok(known) = KnownKeys::named(named, &signature.signer, None) else { continue };
                if signature.by_device_of(&signature.agreed_text(team, &proposal.hash()), &known).is_ok() {
                    add(signature.signer.as_str(), known.phrase_key, &known.off, (hash.clone(), entry.number), hash);
                }
            }
        }
        if found.is_empty() {
            return Cuts::default();
        }
        let mut all = Cuts { places: places(entries), ..Cuts::default() };
        for ((who, phrase_key), mut cuts) in found {
            cuts.sort();
            let mut off: Vec<[u8; 32]> = cuts.iter().flat_map(|cut| cut.off.iter().copied()).collect();
            off.sort_unstable();
            off.dedup();
            all.said.entry(who.to_string()).or_default().push(Said { phrase_key, off, cuts });
        }
        // One note stands behind many changes: it is kept once.
        let of_them: BTreeSet<&str> = entries
            .iter()
            .filter(|(_, entry)| std::iter::once(&entry.placed).chain(&entry.signatures).any(|signature| all.said.contains_key(&signature.signer)))
            .map(|(hash, _)| hash.as_str())
            .collect();
        let mut kept: std::collections::HashMap<*const Head, usize> = Default::default();
        for hash in of_them {
            let behind = vouchers.get(hash).into_iter().flatten().map(|head| {
                *kept.entry(*head as *const Head).or_insert_with(|| {
                    all.heads.push((*head).clone());
                    all.heads.len() - 1
                })
            });
            all.vouchers.insert(hash.to_string(), behind.collect());
        }
        all
    }

    fn of_person(&self, who: &str, keys: &KnownKeys) -> Option<&Said> {
        self.said.get(who)?.iter().find(|said| said.phrase_key == keys.phrase_key)
    }

    /// Whether whoever said this stood behind the change `entry`.
    fn stood_behind(&self, cut: &Cut, entry: &str) -> bool {
        let (Some((number, from, to)), Some((_, came, left))) = (self.places.get(&cut.after.0), self.places.get(entry)) else { return false };
        *number == cut.after.1 && came <= from && to <= left
    }
}

/// What a signature on a placed change is worth, where the device that made
/// it may have been taken off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Worth {
    /// The device is not off by anything in the history, or its owner stood
    /// behind this change.
    Full,
    /// It is off, and somebody else vouched for this change.
    Vouched,
    Nothing,
}

impl State {
    /// The statements by which the device that made a signature is off, of
    /// those the team does not know of at this point. None where the
    /// signature does not hold by what it does know.
    fn off_by(&self, signature: &Signature, payload: &str, keys: &KnownKeys) -> Option<Vec<&Cut>> {
        signature.by_device_of(payload, keys).ok()?;
        let with = |off: &[[u8; 32]]| KnownKeys { off: off.to_vec(), ..keys.clone() };
        let Some(said) = self.cuts.of_person(&signature.signer, keys) else { return Some(Vec::new()) };
        if signature.by_device_of(payload, &with(&said.off)).is_ok() {
            return Some(Vec::new());
        }
        Some(said.cuts.iter().filter(|cut| signature.by_device_of(payload, &with(&cut.off)).is_err()).collect())
    }

    /// Whether a person the team knows made this signature, in the team or
    /// out of it: with a device of theirs that is not off by anything in the
    /// history, also by what was placed after this point.
    pub fn by_person(&self, signature: &Signature, payload: &str) -> bool {
        self.off_later(signature, payload).is_some_and(|off| off.is_empty())
    }

    /// The placed changes after which a person's signature stopped counting,
    /// as the device that made it was taken off: none where it still counts,
    /// and `None` where it did not at this point either. For a reader who
    /// knows by the network's time that something was signed before those.
    pub fn off_later(&self, signature: &Signature, payload: &str) -> Option<Vec<&str>> {
        let off = self.off_by(signature, payload, self.keys_of(&signature.signer)?)?;
        Some(off.into_iter().flat_map(|cut| cut.placed.iter().map(String::as_str)).collect())
    }

    /// What a signature on the change `entry` is worth, by someone with
    /// these keys, which it holds by: that is checked before. Where several
    /// statements take the device off, its owner stood behind a change only
    /// if each of them says so: a later one does not bring back what an
    /// earlier one left out.
    fn worth(&self, signature: &Signature, payload: &str, keys: &KnownKeys, entry: &str) -> Worth {
        if self.cuts.of_person(&signature.signer, keys).is_none() {
            return Worth::Full;
        }
        match self.off_by(signature, payload, keys) {
            None => Worth::Nothing,
            Some(off) if off.iter().all(|cut| self.cuts.stood_behind(cut, entry)) => Worth::Full,
            Some(_) if self.vouched_by_another(entry, &signature.signer) => Worth::Vouched,
            Some(_) => Worth::Nothing,
        }
    }

    /// Whether someone in the team at this point, other than `who`, wrote a
    /// note that stands behind this change.
    fn vouched_by_another(&self, entry: &str, who: &str) -> bool {
        self.cuts.vouchers.get(entry).into_iter().flatten().filter_map(|at| self.cuts.heads.get(*at)).any(|head| {
            let did = head.signed.signer.as_str();
            did != who && self.person(did).is_some() && !self.is_suspended(did) && head.signed.keys.is_none() && self.by_person(&head.signed, &head.text())
        })
    }

    /// Whether a signature on the change `entry`, by someone with these
    /// keys, counts.
    pub(crate) fn taken_on(&self, signature: &Signature, payload: &str, keys: &KnownKeys, entry: &str) -> bool {
        self.worth(signature, payload, keys, entry) != Worth::Nothing
    }

    fn worth_on(&self, entry: &Entry, hash: &str, proposal: &str, signature: &Signature) -> Worth {
        let named = signature.keys.as_ref().and_then(|keys| KnownKeys::named(keys, &signature.signer, self.keys_of(&signature.signer)).ok());
        let Some(keys) = named.as_ref().or(self.keys_of(&signature.signer)) else { return Worth::Nothing };
        self.worth(signature, &signature.agreed_text(&entry.proposal.team, proposal), keys, hash)
    }

    /// Who signed a placed change, of those whose signature counts on it. A
    /// signature made by a device its owner took off can be on a change that
    /// holds without it.
    pub fn signers(&self, entry: &Entry) -> Vec<String> {
        let (hash, proposal) = (entry.hash(), entry.proposal.hash());
        entry.signatures.iter().filter(|signature| self.worth_on(entry, &hash, &proposal, signature) != Worth::Nothing).map(|signature| signature.signer.clone()).collect()
    }

    /// Whether a change holds only because somebody else vouched for what a
    /// device that is off signed.
    pub(crate) fn rests_on_a_device_that_is_off(&self, entry: &Entry) -> bool {
        if self.cuts.said.is_empty() {
            return false;
        }
        let (hash, proposal) = (entry.hash(), entry.proposal.hash());
        let place = place_text(&self.team, &entry.placed_as(), &entry.previous, entry.number, &entry.placed.signer, entry.placed.at);
        entry.signatures.iter().any(|signature| self.worth_on(entry, &hash, &proposal, signature) == Worth::Vouched)
            || self.keys_of(&entry.placed.signer).is_some_and(|keys| self.worth(&entry.placed, &place, keys, &hash) == Worth::Vouched)
    }

    /// The team once devices of someone are off ([`Act::DevicesOff`]).
    ///
    /// The phrase's key is the only signature it takes, so it carries no
    /// other. Any person in the team who is not suspended places it, and so
    /// does whoever it is about while they are in the team in any way:
    /// suspended, away, past their day, or come in through a link. It is
    /// taken for someone who left too: they are held to it when they come
    /// back.
    pub(crate) fn devices_off(&self, entry: &Entry) -> Result<State, String> {
        let proposal = &entry.proposal;
        let Act::DevicesOff { off, phrase_key, mail_key, .. } = &proposal.act else { return Err("This change takes no device off.".into()) };
        let by = proposal.by.as_str();
        let known = self.keys_of(by).filter(|_| self.known_as_person(by)).ok_or("The team does not know whose devices these are.")?;
        proposal.holds_by_phrase()?;
        if *phrase_key != known.phrase_key {
            return Err("It is not signed with the recovery phrase the team knows this person by.".into());
        }
        if !entry.signatures.is_empty() {
            return Err("A change that takes devices off is signed with the recovery phrase's key alone.".into());
        }
        let now = known.with_off(&off.identity, Some(*mail_key), off)?;
        if now == *known {
            return Err("The team knows already that these devices are off.".into());
        }
        let placer = entry.placed.signer.as_str();
        let own = placer == by && self.member(by).is_some();
        if !own && (self.person(placer).is_none() || self.is_suspended(placer)) {
            return Err("This change was placed in the history by someone who is not a person in the team.".into());
        }
        let text = place_text(&self.team, &entry.placed_as(), &entry.previous, entry.number, placer, entry.placed.at);
        let keys = if own { &now } else { self.keys_of(placer).ok_or("The team does not know the keys of whoever placed this change.")? };
        if entry.placed.keys.is_some() {
            return Err("Whoever places a change names no keys with it.".into());
        }
        entry.placed.by_device_of(&text, keys)?;
        if !self.taken_on(&entry.placed, &text, keys, &entry.hash()) {
            return Err(crate::record::OFF_SINCE.into());
        }

        let mut next = self.clone();
        if let Some(have) = next.keys.iter_mut().find(|(did, _)| did == by) {
            have.1 = now;
        }
        if let Some(member) = next.members.iter_mut().find(|member| own && member.did == by) {
            member.last = entry.number;
        }
        // The device knows the secrets of the links it opened as them, and
        // may have said yes as them.
        next.links.retain(|link| link.by != by);
        next.standing.retain(|yes| !yes.by.iter().any(|did| did == by));
        // What was asked is asked again, so that no yes it gave meanwhile
        // counts. Not for someone who came in through a link: they say yes to
        // nothing, and a stranger would put everybody's asks again.
        if self.member(by).is_some_and(|member| member.kind == Kind::Person) {
            next.asks_from = entry.hash();
        }
        next.tie = None;
        next.number = entry.number;
        next.head = entry.hash();
        next.done.push(proposal.hash());
        Ok(next)
    }
}
