use crate::history::{Chain, History};
use crate::times::{Holders, Timed};
use flowsta_certificates::Records;
use flowsta_teams as teams;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// What the file says it is.
pub const FILE: &str = "flowsta.team-shown.v1";
/// The longest file that is read, in bytes.
pub const TEXT_MAX: usize = 2 * 1024 * 1024;
pub const ENTRIES_MAX: usize = 5000;
pub const HEADS_MAX: usize = 5000;
pub const TIMED_MAX: usize = 2000;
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

/// The newest change a server was told of, as it keeps it between
/// questions. It names nobody.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub number: u64,
    /// The change's hash; the team's id before any change.
    pub hash: String,
    /// How many people stood behind it when it was told.
    pub behind: u64,
}

/// What a server asks of a shown team.
#[derive(Clone, Copy, Debug)]
pub struct Question<'a> {
    /// The team it expects.
    pub team: &'a str,
    /// The people it asks about. The server names whoever is signed in,
    /// and those it keeps an answer for, never someone the file suggests.
    pub who: &'a [String],
    /// The app's name in powers: `proofpoll` in `app:proofpoll:vote`.
    pub app: &'a str,
    /// What it was told before, if anything.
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
    /// It leaves out the newest change the server knows: the Vault reads
    /// its team again and shows it again.
    Older,
    /// It has the newest change the server knows, set aside, without
    /// enough people behind what stands in its place.
    Disputed,
}

impl Refused {
    /// A word for a program.
    pub fn code(&self) -> &'static str {
        match self {
            Refused::NotATeam(_) => "not_a_team",
            Refused::AnotherTeam => "another_team",
            Refused::Older => "older",
            Refused::Disputed => "disputed",
        }
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refused::NotATeam(why) => write!(f, "{why}"),
            Refused::AnotherTeam => write!(f, "This is another team."),
            Refused::Older => write!(f, "The team has changed since this was made."),
            Refused::Disputed => write!(f, "The last change to this team is set aside here, and too few people stand behind what replaced it."),
        }
    }
}

/// One person, as the team stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub did: String,
    /// A person in the team, taking part. Someone suspended or past their
    /// last day, an AI, someone who is not in it, and anyone in a team
    /// that ended are all `false`.
    pub in_team: bool,
    /// They came in by themselves through a link, and nobody in the team
    /// chose them. A server that guards something says no to them, or
    /// says so.
    pub by_link: bool,
    pub roles: Vec<String>,
    /// The app's powers they may use now.
    pub can: Vec<String>,
    /// The app's powers they hold by asking: each use takes a yes from
    /// others in the team, which this answer does not hold.
    pub ask: Vec<String>,
    /// Their last day in the team, if they have one.
    pub until: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub team: String,
    pub title: String,
    pub ended: bool,
    /// The team's newest change, to be kept for the next question.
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
    /// `records` says which devices were removed from an identity; with
    /// [`flowsta_certificates::NoRecords`] a removed device's signature
    /// still counts.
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
        let line = Line { history: &history, chain: history.chain(), founded: &founded, record: &record, sealed: &sealed, records };
        if let Some(known) = question.known {
            line.holds(known)?;
        }
        let state = &record.state;
        let ours = format!("app:{}:", question.app);
        let of_app = |powers: &[String]| -> Vec<String> { powers.iter().filter(|power| power.starts_with(&ours)).cloned().collect() };
        let people = question
            .who
            .iter()
            .map(|did| {
                match state.membership(did, question.now).filter(|is| matches!(is.kind, teams::Kind::Person | teams::Kind::ByLink) && !is.suspended) {
                    Some(is) => Person { did: did.clone(), in_team: true, by_link: is.by_link, can: of_app(&is.app_may), ask: of_app(&is.app_ask), roles: is.roles, until: is.until },
                    None => Person { did: did.clone(), in_team: false, by_link: false, roles: Vec::new(), can: Vec::new(), ask: Vec::new(), until: None },
                }
            })
            .collect();
        let behind = line.behind_newest();
        Ok(Answer { team: state.team.clone(), title: state.rules.title.clone(), ended: state.ended, known: Known { number: state.number, hash: state.head.clone(), behind }, people })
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

/// The history as read, for asking who stands behind a point in it.
struct Line<'a, R: Records> {
    history: &'a History<'a>,
    chain: Chain,
    founded: &'a teams::State,
    record: &'a teams::Record,
    sealed: &'a dyn Fn(&str) -> Option<u64>,
    records: &'a R,
}

impl<R: Records> Line<'_, R> {
    /// The team as it stood at a point of its history: after the change
    /// `hash`, or as founded.
    fn state_at(&self, hash: &str) -> Option<teams::State> {
        let mut state = self.founded.clone();
        for applied in &self.record.applied {
            if state.head == hash {
                break;
            }
            state = teams::apply(&state, &applied.entry, self.records, self.sealed).ok()?;
        }
        (state.head == hash).then_some(state)
    }

    fn entry(&self, hash: &str) -> Option<&teams::Entry> {
        self.history.entries.iter().find(|entry| entry.hash() == hash)
    }

    /// The people whose own devices wrote that they had seen this change,
    /// or one after it, among `people`.
    fn noted(&self, hash: &str, number: u64, people: &teams::State) -> BTreeSet<String> {
        self.history
            .heads
            .iter()
            .filter(|head| head.team == people.team && people.person(&head.signed.signer).is_some() && !people.is_suspended(&head.signed.signer))
            .filter(|head| self.history.follows(&self.chain, head, hash, number))
            .filter(|head| head.signed.holds(&teams::head_text(&head.team, head.number, &head.head, &head.signed.signer, head.signed.at), self.records).is_ok())
            .map(|head| head.signed.signer.clone())
            .collect()
    }

    /// The people who stand behind a change, among `people`: whoever
    /// noted it, and whoever signed or placed it.
    fn stands(&self, entry: &teams::Entry, people: &teams::State) -> BTreeSet<String> {
        let mut behind = self.noted(&entry.hash(), entry.number, people);
        let proposal = entry.proposal.hash();
        let signed = entry.signatures.iter().filter(|signature| signature.holds(&teams::sign_text(&entry.proposal.team, &proposal, &signature.signer, signature.at), self.records).is_ok());
        let placed = Some(&entry.placed).filter(|placed| placed.holds(&teams::place_text(&entry.proposal.team, &proposal, &entry.previous, entry.number, &placed.signer, placed.at), self.records).is_ok());
        behind.extend(signed.chain(placed).filter(|signature| people.person(&signature.signer).is_some() && !people.is_suspended(&signature.signer)).map(|signature| signature.signer.clone()));
        behind
    }

    /// How many people stand behind the history's newest change, counted
    /// among those in the team just before it.
    fn behind_newest(&self) -> u64 {
        let newest = self.record.applied.last().and_then(|applied| Some((&applied.entry, self.state_at(&applied.entry.previous)?)));
        match newest {
            Some((entry, before)) => self.stands(entry, &before).len() as u64,
            // No change yet: the team as founded.
            None => self.noted(&self.founded.team, 0, self.founded).len() as u64,
        }
    }

    /// Whether what is shown stands with what the server was told before.
    ///
    /// The change it knows is in the history: yes. It is not there at all:
    /// the history is older. It is there, set aside: two changes were made
    /// at one moment and the other went first. That is believed only when
    /// more people noted the other one than still stand behind the one
    /// known; someone who stood behind it and has since noted the other
    /// has moved on. The notes are signed, so whoever shows the history
    /// can leave some out, and that only ever counts against them.
    fn holds(&self, known: &Known) -> Result<(), Refused> {
        let applied = |hash: &str| hash == self.founded.team || self.record.applied.iter().any(|applied| applied.hash == hash);
        if applied(&known.hash) {
            return Ok(());
        }
        // Back from the change known to where its line leaves the history.
        let told = self.entry(&known.hash).ok_or(Refused::Older)?;
        let mut at = told;
        while !applied(&at.previous) {
            at = self.entry(&at.previous).filter(|before| before.number < at.number).ok_or(Refused::Older)?;
        }
        let instead = self.record.applied.iter().find(|applied| applied.entry.previous == at.previous).ok_or(Refused::Disputed)?;
        let before = self.state_at(&at.previous).ok_or(Refused::Disputed)?;
        let other = self.noted(&instead.hash, instead.entry.number, &before);
        let moved = self.stands(told, &before).intersection(&other).count() as u64;
        if other.len() as u64 > known.behind.saturating_sub(moved) {
            Ok(())
        } else {
            Err(Refused::Disputed)
        }
    }
}
