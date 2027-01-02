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
//! of their own, or by leaving it out of one.
//!
//! **It takes nothing out of the history by itself.** Its owner may be the
//! dishonest one: somebody who was put out must not undo that by saying that
//! the device they used back then was stolen. It decides where there is a
//! choice:
//!
//! - Notes by such a device vouch for nothing ([`crate::read`]).
//! - Between changes at one point that as many people vouched for, one that a
//!   device signed or placed after the change its owner stands behind
//!   (`after`) goes last. Not where others vouched for it and only its owner,
//!   whom that line puts out, vouched for what it is up against.
//! - Of several copies of one change, the one no such device had a hand in is
//!   the one that is read.
//!
//! Limits. The history alone does not tell a thief from an owner who calls
//! their own device stolen, so each of these protects one of the two:
//!
//! - Where nobody else's note counts, the owner is protected. Somebody who
//!   was put out can begin the team again from such a point with their phrase
//!   and a device of theirs, if they can still write where the team keeps its
//!   history. The start of most teams is one: one person was alone in it. A
//!   change nobody has noted yet is another, so a program writes a note right
//!   after someone is put out.
//! - Where somebody else did vouch, the team is protected. If the stolen
//!   device brought in a friend, somebody's note followed, and the friend put
//!   the owner out, the owner's word does not undo that. Others in the team
//!   do, and one is enough where as many stand on either side: also somebody
//!   that line put out as well.
//! - A removal that needed the signature of the device puts nobody on the way
//!   out once its owner says that they do not stand behind it.
//!
//! Once the statement is placed in the history, nothing such a device signs
//! after it counts at all.

use crate::change::{place_text, Act, Entry, Kind, Proposal, Signature};
use crate::keys::KnownKeys;
use crate::record::State;
use flowsta_agreements as format;
use flowsta_certificates::{device_hash, signed_by, DevicesOff};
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

/// The most devices someone who comes in through a link has off. Anyone can
/// come in that way, and everyone in the team keeps what they bring: whoever
/// has more is added by someone in the team.
pub const MAX_OFF_BY_LINK: usize = 50;
pub(crate) const TOO_MANY_BY_LINK: &str = "Someone who comes in through a link can have 50 devices taken off at most. Ask someone in the team to add you.";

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

/// Every statement signed with one person's phrase key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Said {
    phrase_key: [u8; 32],
    /// Every device any of them names.
    off: Vec<[u8; 32]>,
    /// For each that is a change of its own ([`Act::DevicesOff`]): the
    /// devices it names, and the number and hash of the last change its
    /// owner stood behind. A list somebody names on joining says nothing of
    /// that, so it is not among these.
    stands: BTreeSet<(Vec<[u8; 32]>, u64, String)>,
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
    pub(crate) fn of(team: &str, entries: &[(String, &Entry)]) -> Cuts {
        let mut all = Cuts::default();
        for (_, entry) in entries.iter().filter(|(_, entry)| entry.proposal.team == team) {
            let proposal = &entry.proposal;
            if let Act::DevicesOff { off, phrase_key, after_number, after, .. } = &proposal.act {
                if proposal.holds_by_phrase().is_ok() {
                    let said = all.said_by(&proposal.by, phrase_key);
                    said.off.extend(&off.off);
                    said.stands.insert((off.off.clone(), *after_number, after.clone()));
                }
            }
            for signature in &entry.signatures {
                let Some(named) = signature.keys.as_ref().filter(|keys| keys.devices_off.is_some()) else { continue };
                let Ok(known) = KnownKeys::named(named, &signature.signer, None) else { continue };
                if signature.by_device_of(&signature.agreed_text(team, &proposal.hash()), &known).is_ok() {
                    all.said_by(&signature.signer, &known.phrase_key).off.extend(&known.off);
                }
            }
        }
        if all.said.is_empty() {
            return all;
        }
        for said in all.said.values_mut() {
            said.sort_by_key(|said| said.phrase_key);
            for said in said {
                said.off.sort_unstable();
                said.off.dedup();
            }
        }
        all.places = places(entries);
        all
    }

    fn said_by(&mut self, who: &str, phrase_key: &[u8; 32]) -> &mut Said {
        let all = self.said.entry(who.to_string()).or_default();
        let at = all.iter().position(|said| said.phrase_key == *phrase_key).unwrap_or(all.len());
        if at == all.len() {
            all.push(Said { phrase_key: *phrase_key, ..Said::default() });
        }
        &mut all[at]
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.said.is_empty()
    }

    fn of_person(&self, who: &str, phrase_key: &[u8; 32]) -> Option<&Said> {
        self.said.get(who)?.iter().find(|said| said.phrase_key == *phrase_key)
    }

    /// Whether the change `entry` is `after`, or on the way to it.
    fn on_the_way(&self, entry: &str, number: u64, after: &str) -> bool {
        let (Some((have, from, to)), Some((_, came, left))) = (self.places.get(after), self.places.get(entry)) else { return false };
        *have == number && came <= from && to <= left
    }

    /// What the device behind a signature on the change `entry` is. The
    /// signature holds: that is checked before.
    fn device_on(&self, signature: &Signature, phrase_key: &[u8; 32], entry: &str) -> Hand {
        let Some(said) = self.of_person(&signature.signer, phrase_key) else { return Hand::Good };
        let devices = signature.leads_through(phrase_key);
        let names = |off: &[[u8; 32]]| devices.iter().any(|device| off.binary_search(device).is_ok());
        if !names(&said.off) {
            return Hand::Good;
        }
        // Where several statements name it, each of them has to stand behind
        // the change: a later one does not bring back what an earlier one
        // left out.
        let mut named = said.stands.iter().filter(|(off, _, _)| names(off)).peekable();
        if named.peek().is_some() && named.all(|(_, number, after)| self.on_the_way(entry, *number, after)) { Hand::StoodBehind } else { Hand::Doubted }
    }
}

impl Signature {
    /// The devices a signature rests on, by hash: the one that made it, and
    /// each that approved the one before, up to the first with the recovery
    /// phrase typed on it. Empty for one by an identity's key alone. It does
    /// not say that the signature holds.
    pub fn leads_through(&self, phrase_key: &[u8; 32]) -> Vec<[u8; 32]> {
        let mut devices = Vec::new();
        let mut next = self.certificate.as_ref();
        while let Some(certificate) = next {
            devices.push(device_hash(&certificate.device_key));
            if certificate.enrollment_signature.as_ref().is_some_and(|signature| signed_by(phrase_key, signature, certificate.statement().as_bytes())) {
                break;
            }
            next = certificate.approval.as_ref().map(|approval| &approval.certificate);
        }
        devices
    }
}

/// Whether a device that is off had a hand in a placed change, the worst last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Hand {
    /// None had.
    Good,
    /// One signed or placed it, and its owner stands behind it.
    StoodBehind,
    /// One did, and its owner does not say that they stand behind it.
    Doubted,
}

impl State {
    /// Whether a person the team knows made this signature, in the team or
    /// out of it: with a device of theirs that is not off by anything in the
    /// history, also by what was placed after this point.
    pub fn by_person(&self, signature: &Signature, payload: &str) -> bool {
        self.why_not_by_person(signature, payload).is_ok()
    }

    pub(crate) fn why_not_by_person(&self, signature: &Signature, payload: &str) -> Result<(), String> {
        let known = self.keys_of(&signature.signer).ok_or("the team does not know this person by their keys")?;
        let Some(said) = self.cuts.of_person(&signature.signer, &known.phrase_key) else { return signature.by_device_of(payload, known) };
        let off = [said.off.as_slice(), &known.off].concat();
        signature.by_device_of(payload, &KnownKeys { off, ..known.clone() })
    }

    /// Every device of someone's that is off, by hash, by anything in the
    /// history: also what was placed after this point, or stands in a line
    /// that lost.
    pub fn off_of(&self, did: &str) -> Vec<[u8; 32]> {
        let Some(known) = self.keys_of(did) else { return Vec::new() };
        let mut off = known.off.clone();
        off.extend(self.cuts.of_person(did, &known.phrase_key).into_iter().flat_map(|said| &said.off));
        off.sort_unstable();
        off.dedup();
        off
    }

    /// The same by what the team knew at this point, whatever was said of
    /// the device since. For what somebody saw: a device taken off later
    /// still saw it.
    pub fn by_person_then(&self, signature: &Signature, payload: &str) -> bool {
        signature.keys.is_none() && self.keys_of(&signature.signer).is_some_and(|known| signature.by_device_of(payload, known).is_ok())
    }

    /// Who had a hand in a placed change that holds at this point with a
    /// device that is off: each signature, and the placing, the worst first.
    pub(crate) fn hands_in<'a>(&self, entry: &'a Entry) -> Vec<(Hand, &'a str)> {
        if self.cuts.is_empty() {
            return Vec::new();
        }
        let hash = entry.hash();
        let of = |signature: &Signature| {
            let phrase_key = signature.keys.as_ref().map(|keys| keys.phrase_key).or(self.keys_of(&signature.signer).map(|known| known.phrase_key));
            phrase_key.map_or(Hand::Good, |phrase_key| self.cuts.device_on(signature, &phrase_key, &hash))
        };
        // Whoever joins names their keys with their signature, and can place
        // the change themselves.
        let placer = entry.signatures.iter().filter(|signature| signature.signer == entry.placed.signer).find_map(|signature| signature.keys.as_ref()).map(|keys| keys.phrase_key);
        let placed = placer.map_or_else(|| of(&entry.placed), |phrase_key| self.cuts.device_on(&entry.placed, &phrase_key, &hash));
        let mut hands: Vec<(Hand, &str)> = entry.signatures.iter().map(|signature| (of(signature), signature.signer.as_str())).chain([(placed, entry.placed.signer.as_str())]).filter(|(hand, _)| *hand != Hand::Good).collect();
        hands.sort_by(|a, b| b.cmp(a));
        hands
    }

    /// Whether such a device had a hand in it without its owner standing
    /// behind it.
    pub(crate) fn doubted(&self, entry: &Entry) -> bool {
        self.hands_in(entry).first().is_some_and(|(hand, _)| *hand == Hand::Doubted)
    }

    /// Puts copies of one change in the order they are taken in: first with
    /// the fewest and least doubtful hands in it. They have one hash, as who
    /// signed and placed a change is not in it.
    pub(crate) fn order_copies<H: AsRef<str>>(&self, entries: &mut [(H, &Entry)]) {
        if entries.iter().map(|(hash, _)| hash.as_ref()).collect::<BTreeSet<_>>().len() < entries.len() {
            entries.sort_by_cached_key(|(hash, entry)| (hash.as_ref().to_string(), self.hands_in(entry).into_iter().map(|(hand, who)| (hand, who.to_string())).collect::<Vec<_>>(), format::canonical_json(&entry.to_value())));
        }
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
        // A word that names no new device changes nothing that counts, and
        // anyone could place it over and over.
        if now.off.len() == known.off.len() {
            return Err("The team knows already that these devices are off.".into());
        }
        if self.member(by).is_some_and(|member| member.kind == Kind::ByLink) && now.off.len() > MAX_OFF_BY_LINK {
            return Err(TOO_MANY_BY_LINK.into());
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

        let mut next = self.clone();
        if let Some(have) = next.keys.iter_mut().find(|(did, _)| did == by) {
            have.1 = now;
        }
        if let Some(member) = next.members.iter_mut().find(|member| member.did == placer) {
            member.last = entry.number;
        }
        // The device knows the secrets of the links it opened as them, and
        // may have said yes as them. What was asked goes on: an ask or a yes
        // from it counts for nothing already ([`State::counts`]).
        next.links.retain(|link| link.by != by);
        next.standing.retain(|yes| !yes.by.iter().any(|did| did == by));
        next.tie = None;
        next.number = entry.number;
        next.head = entry.hash();
        next.done.push(proposal.hash());
        Ok(next)
    }
}
