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
    pub power: &'a str,
    /// The newest change in the team's history when it was done, as the
    /// record names it. The team's id where there was no change yet.
    pub at: &'a str,
    /// The record's own time, Unix milliseconds. Read only for what ends
    /// on a day: a last day in the team, an AI's end day, a yes that
    /// stands for a time. A time still to come is read as now.
    pub made: u64,
    /// The record can't have been made before this point: the start of the
    /// space it is in, or the point of the poll it votes in. Without it,
    /// whoever lost a power goes on using it by naming a point from before.
    pub not_before: Option<&'a str>,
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
    /// `record` and `times` are what [`History::read`] gave for this
    /// history, and `now` is the reader's own clock.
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
    ///   [`Did::not_before`]. Their name is on what they did.
    /// - Someone past their last day can give an earlier time, until the
    ///   change that ends their membership is in the history.
    /// - The answer can change while two changes made at one moment are not
    ///   settled. Ask again when the newest change is another one.
    pub fn could(&self, record: &teams::Record, times: &BTreeMap<String, u64>, asked: &[Did], records: &impl Records, now: u64) -> Result<Vec<Could>, String> {
        let chain = self.chain();
        let team = record.state.team.as_str();
        let line: BTreeMap<&str, usize> = record.applied.iter().enumerate().map(|(n, applied)| (applied.hash.as_str(), n + 1)).collect();
        let mut answers = vec![Could::NotKnown; asked.len()];
        // Which questions are about each place.
        let mut at: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (n, did) in asked.iter().enumerate() {
            let Some(here) = place(did.at, team, &line, &chain) else { continue };
            match did.not_before.map(|first| place(first, team, &line, &chain)) {
                Some(None) => {}
                Some(Some(first)) if here < first => answers[n] = Could::No,
                _ => at.entry(here).or_default().push(n),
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
        counts && is.app_may.iter().any(|power| power == did.power)
    })
}
