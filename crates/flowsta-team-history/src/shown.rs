use crate::history::History;
use crate::known::{mark, Known, Line, May, Stands};
use crate::times::{Holders, Timed};
use flowsta_certificates::Records;
use flowsta_teams as teams;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// What the file says it is.
pub const FILE: &str = "flowsta.team-shown.v1";
/// The longest file that is read, in bytes.
pub const TEXT_MAX: usize = 2 * 1024 * 1024;
pub const ENTRIES_MAX: usize = 5000;
pub const HEADS_MAX: usize = 5000;
pub const TIMED_MAX: usize = 2000;
/// The most a server keeps of one team ([`Known::to_value`] as text), in bytes.
pub const KNOWN_MAX: usize = 4 * 1024 * 1024;
/// The most people one question names.
pub const WHO_MAX: usize = 200;

/// A team's history as its member's Vault shows it to a server: the
/// founding agreement with its signatures, every change placed (those set
/// aside too), the notes members' devices wrote on where it stands, and
/// the proofs of time. Read from a file, nothing in it checked yet.
#[derive(Clone, Debug)]
pub struct ShownTeam {
    pub founding: Value,
    pub founding_signed: Vec<Value>,
    pub entries: Vec<teams::Entry>,
    pub heads: Vec<teams::Head>,
    pub timed: Vec<Timed>,
}

/// What a server asks of a shown team.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    /// The team it expects.
    pub team: &'a str,
    /// Whoever shows it: the identity the server knows they are, by being
    /// signed in or by their own signature.
    pub by: &'a str,
    /// The people it asks about. The server names whoever is signed in,
    /// and those it keeps an answer for, never someone the file suggests.
    pub who: &'a [String],
    /// The app's name in powers: `proofpoll` in `app:proofpoll:vote`.
    pub app: &'a str,
    /// What it knew of this team in this app, if anything.
    pub known: Option<&'a Known>,
    pub holders: Option<&'a Holders>,
    /// The server's own time, Unix milliseconds.
    pub now: u64,
}

/// Why a shown team is not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// It does not read, or its founding agreement does not hold.
    NotATeam(String),
    AnotherTeam,
    /// The team has more people and powers of the app in it than fit in
    /// [`KNOWN_MAX`]. What the server knew stays as it was.
    TooMuch,
}

impl Refused {
    /// A word for a program.
    pub fn code(&self) -> &'static str {
        match self {
            Refused::NotATeam(_) => "not_a_team",
            Refused::AnotherTeam => "another_team",
            Refused::TooMuch => "too_much",
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NotATeam(why) => write!(f, "{why}"),
            Refused::AnotherTeam => write!(f, "This is another team."),
            Refused::TooMuch => write!(f, "This team has more in it than is kept of one."),
        }
    }
}

/// One person, as the team stands by all the server knows ([`Known`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub did: String,
    /// A person in the team. Someone suspended or past their last day, an
    /// AI, someone who is not in it, and anyone in a team that ended are
    /// all `false`. So that a team is never left with nobody to run it, a
    /// person it cannot go on without stays in past their last day.
    pub in_team: bool,
    /// The team marked them away: they keep their powers, and are counted
    /// in nothing until they say they are back.
    pub away: bool,
    /// They came in by themselves through a link, and nobody in the team
    /// chose them. A server that guards something says no to them, or
    /// says so.
    pub by_link: bool,
    /// The app's powers they may use now, and for as long as the team
    /// stays as it is.
    pub can: Vec<String>,
    /// The app's powers they may use now by a yes that stands for a time,
    /// each with the moment it ends, Unix milliseconds. A server that
    /// keeps an answer stops at that moment.
    pub can_until: Vec<(String, u64)>,
    /// The app's powers they hold by asking: each use takes a yes from
    /// others in the team, which this answer does not hold.
    pub ask: Vec<String>,
    /// The last moment they are in the team, if they have one. It can be in
    /// the past: see [`Person::in_team`].
    pub until: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub team: String,
    /// The team's name, whether it ended and how many changes it has, by
    /// what was shown. Keep them only where that is the newest.
    pub title: String,
    pub ended: bool,
    pub number: u64,
    pub stands: Stands,
    /// What to keep for the next question, in place of what was known.
    pub known: Known,
    /// One for each person asked about, in that order.
    pub people: Vec<Person>,
}

impl ShownTeam {
    /// Reads the file. What is too long to be a team is refused before it
    /// is read.
    pub fn from_text(text: &str) -> Result<ShownTeam, Refused> {
        let no = |why: &str| Refused::NotATeam(why.to_string());
        if text.len() > TEXT_MAX {
            return Err(no("This is too long to be a team's history."));
        }
        let value: Value = serde_json::from_str(text).map_err(|_| no("This does not read as a team's history."))?;
        if value.get("file").and_then(Value::as_str) != Some(FILE) {
            return Err(no("This is not a team's history."));
        }
        let list = |key: &str, most: usize| -> Result<Vec<Value>, Refused> {
            let list = value.get(key).and_then(Value::as_array).ok_or_else(|| no("A part of the team's history is missing."))?;
            if list.len() > most {
                return Err(no("This has more in it than a team's history holds."));
            }
            Ok(list.clone())
        };
        Ok(ShownTeam {
            founding: value.get("founding").cloned().ok_or_else(|| no("The team's agreement is missing."))?,
            founding_signed: list("founding_signed", 1000)?,
            entries: list("entries", ENTRIES_MAX)?.iter().map(teams::Entry::from_value).collect::<Result<_, _>>().map_err(Refused::NotATeam)?,
            heads: list("heads", HEADS_MAX)?.iter().map(head_of).collect::<Option<_>>().ok_or_else(|| no("A note in the team's history does not read."))?,
            timed: list("timed", TIMED_MAX)?.into_iter().map(serde_json::from_value).collect::<Result<_, _>>().map_err(|_| no("A proof of time does not read."))?,
        })
    }

    pub fn to_value(&self) -> Value {
        json!({
            "file": FILE,
            "founding": self.founding,
            "founding_signed": self.founding_signed,
            "entries": self.entries.iter().map(teams::Entry::to_value).collect::<Vec<_>>(),
            "heads": self.heads.iter().map(|head| json!({ "team": head.team, "number": head.number, "head": head.head, "signed": head.signed.to_value() })).collect::<Vec<_>>(),
            "timed": self.timed,
        })
    }

    fn history<'a>(&'a self, holders: Option<&'a Holders>) -> History<'a> {
        History { founding: &self.founding, founding_signed: &self.founding_signed, entries: &self.entries, heads: &self.heads, proposals: &[], timed: &self.timed, holders }
    }

    /// Checks the whole history and answers for the people asked about.
    ///
    /// A person's removed device counts for nothing once the history says it
    /// is off; `records` is asked about no person's device, and
    /// [`flowsta_certificates::NoRecords`] gives the same answer.
    pub fn check(&self, question: &Question, records: &impl Records) -> Result<Answer, Refused> {
        if question.who.len() > WHO_MAX {
            return Err(Refused::NotATeam(format!("Ask about {WHO_MAX} people at most.")));
        }
        let history = self.history(question.holders);
        let founded = teams::found(&self.founding, &self.founding_signed, records).map_err(Refused::NotATeam)?;
        if founded.team != question.team {
            return Err(Refused::AnotherTeam);
        }
        let (record, times) = history.read(question.team, records).map_err(Refused::NotATeam)?;
        let sealed = |hash: &str| times.get(hash).copied();
        let state = &record.state;
        let ours = format!("app:{}:", question.app);
        let of_app = |powers: &[String]| -> BTreeSet<String> { powers.iter().filter(|power| power.starts_with(&ours)).cloned().collect() };
        // What each person may do by this history. A power held by asking
        // is among those usable now while a yes stands for it, and only
        // until that ends.
        let mut may: BTreeMap<String, May> = BTreeMap::new();
        for member in &state.members {
            let Some(is) = state.membership(&member.did, question.now).filter(|is| matches!(is.kind, teams::Kind::Person | teams::Kind::ByLink) && !is.suspended) else { continue };
            let (by_yes, can): (BTreeSet<String>, BTreeSet<String>) = of_app(&is.app_may).into_iter().partition(|power| matches!(state.held(member, power), teams::Held::Ask(_)));
            let yes = by_yes.iter().filter_map(|power| state.standing_yes(&member.did, power, question.now).map(|yes| (power.clone(), yes.until))).collect();
            let ask = of_app(&is.app_ask).union(&by_yes).cloned().collect();
            may.insert(mark(&state.team, &member.did), May { can, ask, yes, until: is.until, away: is.away, by_link: is.by_link });
        }
        let line = Line::of(&history, founded, &record, &sealed, records, &ours, may, question.known, question.now);
        let (known, stands) = line.after(question.known, &mark(&state.team, question.by));
        let known = known.within(KNOWN_MAX).ok_or(Refused::TooMuch)?;
        // Answers are read from what was shown itself: then a person the
        // team cannot go on without is in it past their last day. What was
        // known is from another day, and a last day that came since ends it.
        let fresh = known.is_read_from(&record);
        let people = question
            .who
            .iter()
            .map(|did| {
                let in_their_day = |may: &May| may.until.is_none_or(|until| question.now <= until) || (fresh && state.membership(did, question.now).is_some_and(|is| is.until == may.until));
                match known.gives(&mark(&state.team, did)).filter(in_their_day) {
                    Some(may) => {
                        let can_until: Vec<(String, u64)> = may.yes.into_iter().filter(|(_, until)| question.now <= *until).collect();
                        let ask = may.ask.into_iter().filter(|power| !can_until.iter().any(|(have, _)| have == power)).collect();
                        Person { did: did.clone(), in_team: true, away: may.away, by_link: may.by_link, can: may.can.into_iter().collect(), can_until, ask, until: may.until }
                    }
                    None => Person { did: did.clone(), in_team: false, away: false, by_link: false, can: Vec::new(), can_until: Vec::new(), ask: Vec::new(), until: None },
                }
            })
            .collect();
        Ok(Answer { team: state.team.clone(), title: state.rules.title.clone(), ended: state.ended, number: state.number, stands, known, people })
    }
}

fn head_of(value: &Value) -> Option<teams::Head> {
    Some(teams::Head {
        team: value.get("team")?.as_str()?.to_string(),
        number: value.get("number")?.as_u64()?,
        head: value.get("head")?.as_str()?.to_string(),
        signed: teams::Signature::from_value(value.get("signed")?).ok()?,
    })
}
