use crate::times::{agreed, Holders, Timed, Times};
use flowsta_certificates::Records;
use flowsta_teams as teams;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What a note on where a team's history stands is about, as its time
/// proofs name it: the note as signed, and its signature.
pub fn head_about(head: &teams::Head) -> String {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(teams::head_text(&head.team, head.number, &head.head, &head.signed.signer, head.signed.at).as_bytes());
    hash.update([0u8]);
    hash.update(&head.signed.signature);
    format!("head:{}", hex::encode(hash.finalize()))
}

/// What a proposal's time proofs name it by.
pub fn proposal_about(proposal: &str) -> String {
    format!("proposal:{proposal}")
}

/// Every placed change by its hash: the point before it and its number.
pub type Chain = BTreeMap<String, (String, u64)>;

/// A team's history as it was gathered, in any order, with the proofs of
/// time that go with it. Nothing in it is trusted: [`History::read`]
/// checks each part.
#[derive(Clone, Copy, Debug)]
pub struct History<'a> {
    pub founding: &'a Value,
    pub founding_signed: &'a [Value],
    pub entries: &'a [teams::Entry],
    pub heads: &'a [teams::Head],
    /// Proposals not placed yet whose time is wanted too. Empty for a
    /// reader that only asks how the team stands.
    pub proposals: &'a [teams::Proposal],
    pub timed: &'a [Timed],
    /// The nodes whose word on a time is counted. Without them no time is
    /// read, and a change that needs one waits.
    pub holders: Option<&'a Holders>,
}

impl History<'_> {
    /// The times the nodes give, by what each is about: every proof in the
    /// home for the same thing counts together, each node once.
    pub fn times(&self) -> BTreeMap<String, Times> {
        let Some(holders) = self.holders else { return BTreeMap::new() };
        let words = self.words(holders);
        words.into_iter().filter_map(|(about, words)| agreed(&words, holders).map(|times| (about.to_string(), times))).collect()
    }

    /// The nodes' words in the home, by what each is about. Only proofs
    /// about a change or a note that is in the home are read: anything
    /// else in there times nothing and costs nothing.
    pub fn words(&self, holders: &Holders) -> BTreeMap<String, Vec<([u8; 32], u64)>> {
        if self.timed.is_empty() {
            return BTreeMap::new();
        }
        let about: BTreeSet<String> = self
            .entries
            .iter()
            .map(teams::Entry::hash)
            .chain(self.heads.iter().map(head_about))
            .chain(self.proposals.iter().map(|proposal| proposal_about(&proposal.hash())))
            .chain(self.entries.iter().map(|entry| proposal_about(&entry.proposal.hash())))
            .collect();
        // Of each node, its earliest word and its latest: all a time is
        // read from, and a bound no number of proofs can pass.
        let mut ends: BTreeMap<(&str, [u8; 32]), (u64, u64)> = BTreeMap::new();
        for timed in self.timed.iter().filter(|timed| about.contains(&timed.about)) {
            for (node, at) in timed.words(holders) {
                let have = ends.entry((timed.about.as_str(), node)).or_insert((at, at));
                *have = (have.0.min(at), have.1.max(at));
            }
        }
        let mut words: BTreeMap<String, Vec<([u8; 32], u64)>> = BTreeMap::new();
        for ((about, node), (first, last)) in ends {
            let of = words.entry(about.to_string()).or_default();
            of.push((node, first));
            if last != first {
                of.push((node, last));
            }
        }
        words
    }

    /// True when a note on where the history stands names a point at or
    /// after the change `hash` (placed as number `number`) in the same
    /// history: whoever wrote it had seen that change.
    pub fn follows(&self, chain: &Chain, head: &teams::Head, hash: &str, number: u64) -> bool {
        let (mut at, mut n) = (head.head.as_str(), head.number);
        while n > number {
            let Some((previous, placed)) = chain.get(at) else { return false };
            if *placed != n {
                return false;
            }
            at = previous;
            n -= 1;
        }
        n == number && at == hash
    }

    /// Every placed change by its hash: the point before it and its number.
    pub fn chain(&self) -> Chain {
        self.entries.iter().map(|entry| (entry.hash(), (entry.previous.clone(), entry.number))).collect()
    }

    /// Whether a note shows that its writer had seen what it follows. A
    /// device taken off later still saw what it saw: its note counts when the
    /// network held it no later than the word that the device is off, so days
    /// that began do not move. While the time of that word is not known the
    /// note counts too, as it did before the word came.
    fn saw(&self, state: &teams::State, head: &teams::Head, times: &BTreeMap<String, Times>, records: &impl Records) -> bool {
        if state.counts(&head.signed, &head.text(), records).is_ok() {
            return true;
        }
        if head.signed.keys.is_some() {
            return false;
        }
        let Some(off) = state.off_later(&head.signed, &head.text()) else { return false };
        let said = off.iter().filter_map(|placed| times.get(*placed)).map(|times| times.from).min();
        said.is_none_or(|said| times.get(&head_about(head)).is_some_and(|note| note.from <= said))
    }

    /// When the wait to replace an owner began, for the change that began
    /// it, with the team as it stood then.
    ///
    /// Not before the nodes held that change, and not before another
    /// person in the team had seen it: the later of the nodes' time on the
    /// change and the nodes' time on the first note, by someone other than
    /// the two people concerned, that follows it. So a wait cannot run out
    /// before anyone else knew of it. In a team of only those two there is
    /// nobody else, and the note is the owner's own: the wait counts from
    /// when their own Vault had seen it, and never starts while it has not.
    ///
    /// A note is somebody's by what the team knew of their keys at that
    /// point ([`teams::State::counts`]): not by their identity's key alone,
    /// and by no device that was off by then. One taken off later still saw
    /// what it saw, so a wait that began does not move.
    fn began(&self, chain: &Chain, start: &teams::Entry, state: &teams::State, times: &BTreeMap<String, Times>, records: &impl Records) -> Option<u64> {
        // A change shown to the team is timed the same way: its days count
        // from when the Vault of someone other than whoever showed it had
        // seen it, so nobody runs a showing down alone.
        let owner = match &start.proposal.act {
            teams::Act::ReplaceStart { who, .. } => Some(who.as_str()),
            teams::Act::Open { .. } => None,
            _ => return None,
        };
        let hash = start.hash();
        let held = times.get(&hash)?.from;
        let others: Vec<&str> = state.members.iter().filter(|member| member.kind == teams::Kind::Person && member.did != start.proposal.by && Some(member.did.as_str()) != owner).map(|member| member.did.as_str()).collect();
        // With nobody else in the team, the owner it is about is the one
        // who must have seen it: their own Vault's note. A showing in a
        // team of one holds nothing: that person has signed.
        let others = match (others.is_empty(), owner) {
            (false, _) => others,
            (true, Some(owner)) => vec![owner],
            (true, None) => return Some(held),
        };
        let seen = self
            .heads
            .iter()
            .filter(|head| head.team == state.team && others.contains(&head.signed.signer.as_str()) && self.follows(chain, head, &hash, start.number))
            .filter(|head| self.saw(state, head, times, records))
            .filter_map(|head| times.get(&head_about(head)).map(|times| times.from))
            .min()?;
        Some(held.max(seen))
    }

    /// When a count of days that starts at this change began: someone
    /// saying they will leave, or the change that took the team below the
    /// number of people its agreement asks for.
    ///
    /// Not before the nodes held the change as it stands in the history,
    /// and not before the Vaults of two different people in the team had
    /// seen it: the later of the nodes' time on the change and the second
    /// earliest of each person's first note that follows it. Whoever made
    /// the change can write a note of their own, so this asks for at
    /// least one person besides them, whoever proposed or placed it; and
    /// nobody has a change timed alone and uses that time later. Where
    /// one person is left, it is their own first note: someone who left
    /// cannot have had the change timed ahead and bring the days forward.
    /// Only with nobody left does the nodes' time on it stand alone.
    ///
    /// Known limits, as for a wait ([`History::began`]): two people acting
    /// together can start the days with nobody else having seen it, and a
    /// note's time released late can move a start earlier. The people are
    /// those in the team once the change is made, so someone it adds, or
    /// a second identity of one human, counts as another person. Where
    /// the only other person never opens their Vault again, the days
    /// never start.
    fn since(&self, chain: &Chain, start: &teams::Entry, state: &teams::State, times: &BTreeMap<String, Times>, records: &impl Records) -> Option<u64> {
        let hash = start.hash();
        let held = times.get(&hash)?.from;
        let people: Vec<&str> = state.members.iter().filter(|member| member.kind == teams::Kind::Person).map(|member| member.did.as_str()).collect();
        // As many people's notes as there are people, up to two.
        let wanted = people.len().min(2);
        if wanted == 0 {
            return Some(held);
        }
        let mut firsts: Vec<u64> = people
            .iter()
            .filter_map(|person| {
                self.heads
                    .iter()
                    .filter(|head| head.team == state.team && head.signed.signer == *person && self.follows(chain, head, &hash, start.number))
                    .filter(|head| self.saw(state, head, times, records))
                    .filter_map(|head| times.get(&head_about(head)).map(|times| times.from))
                    .min()
            })
            .collect();
        firsts.sort_unstable();
        Some(held.max(*firsts.get(wanted - 1)?))
    }

    /// The history, and the time each change that asks for one is given:
    /// for the change that begins a wait, when the wait began
    /// ([`History::began`]); for any other, the time enough nodes held it
    /// by. Every time comes from the proofs in the home, so two Vaults
    /// holding the same home read the same history, online or not; a
    /// change whose time is not known yet waits, and is read again when it
    /// is.
    pub fn read(&self, team: &str, records: &impl Records) -> Result<(teams::Record, BTreeMap<String, u64>), String> {
        let document = self.founding;
        let times = self.times();
        let starts: Vec<String> = self.entries.iter().filter(|entry| matches!(entry.proposal.act, teams::Act::ReplaceStart { .. } | teams::Act::Open { .. } | teams::Act::Notice { .. })).map(teams::Entry::hash).collect();
        let mut began: BTreeMap<String, u64> = BTreeMap::new();
        let chain = self.chain();
        // A change other than the start of a wait has the time of its proposal.
        let proposals: BTreeMap<String, String> = self.entries.iter().map(|entry| (entry.hash(), proposal_about(&entry.proposal.hash()))).collect();
        let mut passes = 0;
        let record = loop {
            let sealed = |hash: &str| if hash.starts_with("since:") || starts.iter().any(|start| start == hash) { began.get(hash).copied() } else { proposals.get(hash).and_then(|about| times.get(about)).map(|times| times.by) };
            let record = teams::read(document, self.founding_signed, self.entries, self.heads, records, &sealed)?;
            // Nothing to find where no wait, showing or notice is in the
            // history and the team is not below its number of people.
            let says_too_few = |entry: &teams::Entry| matches!(&entry.proposal.act, teams::Act::Ended { rule, .. } if rule == teams::TEAM_ENDS_BELOW);
            if times.is_empty() || (starts.is_empty() && record.state.below_since.is_none() && !self.entries.iter().any(says_too_few)) {
                break record;
            }
            // When each wait in this history began is read with the team as
            // it stood at that point, so who joins or leaves afterwards
            // changes nothing about a wait that is over. A wait found now
            // may let the change that ends it in: read again until nothing
            // new is found.
            let mut found: BTreeMap<String, u64> = BTreeMap::new();
            let mut state = record.start.clone();
            for applied in &record.applied {
                let Ok(next) = teams::apply(&state, &applied.entry, records, &sealed) else { break };
                state = next;
                let at = match applied.entry.proposal.act {
                    teams::Act::Notice { .. } => self.since(&chain, &applied.entry, &state, &times, records),
                    _ => self.began(&chain, &applied.entry, &state, &times, records),
                };
                if let Some(at) = at {
                    found.insert(applied.hash.clone(), at);
                }
                // The change that took the team below its number: the days
                // count from it, under a name of their own.
                if state.below_since.as_deref() == Some(applied.hash.as_str()) {
                    if let Some(at) = self.since(&chain, &applied.entry, &state, &times, records) {
                        found.insert(teams::since_key(&applied.hash), at);
                    }
                }
            }
            passes += 1;
            if found == began || passes > starts.len() + 2 {
                break record;
            }
            began = found;
        };
        if record.state.team != team {
            return Err("This home holds another team's founding agreement.".into());
        }
        // By a placed change's hash, and by what a proposal's time is about.
        let mut known = began;
        known.extend(proposals.iter().filter(|(hash, _)| !starts.contains(hash)).filter_map(|(hash, about)| times.get(about).map(|times| (hash.clone(), times.by))));
        known.extend(times.iter().filter(|(about, _)| about.starts_with("proposal:")).map(|(about, times)| (about.clone(), times.by)));
        Ok((record, known))
    }
}
