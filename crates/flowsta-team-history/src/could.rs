use crate::history::{Chain, History};
use flowsta_certificates::Records;
use flowsta_teams as teams;
use std::collections::BTreeMap;

/// A question about something a person did earlier in an app's space in a
/// team: could they do it when they did it?
///
/// "When" is a place in the team's history and not a clock: a record's own
/// time is chosen by whoever wrote it. So a record names the newest change
/// its author's Vault had ([`Did::at`]), and is signed with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Did<'a> {
    /// The identity that did it.
    pub who: &'a str,
    /// What it takes, one of the app's own powers: `app:proofpoll:vote`.
    /// `None` asks only whether they were taking part in the team.
    pub power: Option<&'a str>,
    /// The newest change in the team's history when it was done, as the
    /// record names it. The team's id where there was no change yet.
    pub at: &'a str,
    /// The record's own time, Unix milliseconds. Read only for what ends
    /// on a day: a last day in the team, an AI's end day, a yes that
    /// stands for a time. A time still to come is read as now.
    pub made: u64,
    /// The points the record can't have been made before, each of them: the
    /// change that started the space it is in, and for a vote the point of
    /// its poll. With none, whoever lost a power goes on using it by naming
    /// a point from before.
    pub not_before: &'a [&'a str],
    /// Only a person counts, no AI.
    pub person: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Could {
    Yes,
    /// Not in the team then, or not allowed it: one answer for both.
    No,
    /// A point this history does not hold. Ask again once it has grown.
    NotKnown,
}

/// The place of a point in the line of changes that make up the history: 0
/// is the founding, 1 the first change. A change that was set aside was
/// seen by whoever named it, and the team as it stood for them was the one
/// before it: it is read there, and never as if that change had been made.
fn place(at: &str, team: &str, line: &BTreeMap<&str, usize>, chain: &Chain) -> Option<usize> {
    let mut at = at;
    // No further back than there are changes.
    for _ in 0..=chain.len() {
        if at == team {
            return Some(0);
        }
        if let Some(place) = line.get(at) {
            return Some(*place);
        }
        at = chain.get(at)?.0.as_str();
    }
    None
}

impl History<'_> {
    /// Answers each question, in order, with one walk through the history.
    ///
    /// `record` and `times` are what one [`History::read`] of this history
    /// gave, both of them, and `now` is the reader's own clock. One call
    /// costs as much as one reading, so ask many questions together. How
    /// many is the caller's to limit.
    ///
    /// Never a yes: a computer that keeps copies, someone who came in by
    /// themselves through a link and was given no role by the team, and
    /// anyone at the point where the team ended or while they were
    /// suspended, the AI paused or the tool paused. A power held by asking
    /// is a yes only while a yes stood for it ([`teams::Act::StandingYes`]);
    /// a single yes is not in a team's history.
    ///
    /// What is left to whoever asks:
    ///
    /// - Someone who lost a power can name an older point, as far back as
    ///   [`Did::not_before`]. Their name is on what they did. Where a limit
    ///   is a point somebody else named (a poll's, for its votes), that
    ///   person chose how far back.
    /// - Someone past a day can give an earlier time: a person past their
    ///   last day until the change that ends their membership is in the
    ///   history, an AI past its end day until it is removed, and someone
    ///   whose standing yes ran out until it is ended. Refuse a record
    ///   dated before the one it is about.
    /// - The answer can change while two changes made at one moment are not
    ///   settled. Ask again when the newest change is another one.
    /// - Where a limit stands on one of two such changes and the record on
    ///   the other, which was set aside, the answer is no. It was honest,
    ///   and can be done again; letting it count would let in a point from
    ///   before the limit. The same for a record made before its author's
    ///   own history held the limit: ask about a record before writing it.
    pub fn could(&self, record: &teams::Record, times: &BTreeMap<String, u64>, asked: &[Did], records: &impl Records, now: u64) -> Result<Vec<Could>, String> {
        let chain = self.chain();
        let team = record.state.team.as_str();
        let line: BTreeMap<&str, usize> = record.applied.iter().enumerate().map(|(n, applied)| (applied.hash.as_str(), n + 1)).collect();
        let mut answers = vec![Could::NotKnown; asked.len()];
        // Which questions are about each place.
        let mut at: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        // Each point is looked up once, however many questions name it.
        let mut places: BTreeMap<&str, Option<usize>> = BTreeMap::new();
        for (n, did) in asked.iter().enumerate() {
            let Some(here) = *places.entry(did.at).or_insert_with(|| place(did.at, team, &line, &chain)) else { continue };
            let limits: Option<Vec<usize>> = did.not_before.iter().map(|first| *places.entry(first).or_insert_with(|| place(first, team, &line, &chain))).collect();
            match limits {
                None => {}
                Some(limits) if limits.iter().any(|first| here < *first) => answers[n] = Could::No,
                Some(_) => at.entry(here).or_default().push(n),
            }
        }
        let sealed = |hash: &str| times.get(hash).copied();
        let mut state = teams::found(self.founding, self.founding_signed, records)?;
        if state.team != team {
            return Err("This is another team's history.".into());
        }
        let Some(last) = at.keys().next_back().copied() else { return Ok(answers) };
        for here in 0..=last {
            if here > 0 {
                state = teams::apply(&state, &record.applied[here - 1].entry, records, &sealed)?;
            }
            for n in at.get(&here).into_iter().flatten() {
                answers[*n] = if may(&state, &asked[*n], now) { Could::Yes } else { Could::No };
            }
        }
        Ok(answers)
    }
}

fn may(state: &teams::State, did: &Did, now: u64) -> bool {
    state.membership(did.who, did.made.min(now)).is_some_and(|is| {
        let counts = match is.kind {
            teams::Kind::Person => true,
            teams::Kind::Ai => !did.person,
            teams::Kind::Keeper | teams::Kind::ByLink => false,
        };
        counts && !is.suspended && !is.paused && did.power.is_none_or(|power| is.app_may.iter().any(|may| may == power))
    })
}
