use crate::history::History;
use crate::times::{Holders, Timed};
use flowsta_certificates::Records;
use flowsta_teams as teams;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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

/// What a server remembers of a team between questions: the line of its
/// changes, and who stood behind it. It is the answer's own from the time
/// before ([`Answer::known`]), kept whole and given back as it was.
///
/// People are in it as marks ([`mark`]), not by name. A mark hides an
/// identity from whoever reads the server's store; whoever has the
/// identity already, and the team's id, can work the mark out.
///
/// **One at a time for a team.** Two questions asked side by side from one
/// `Known` give two answers, and storing the second loses what the first
/// was told. Store an answer's only where the one the question was asked
/// with is still what is stored; ask again otherwise.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Known {
    /// Each change in order, by the first half of its hash. A change's
    /// hash covers the one before it, so a whole line is the same as far
    /// as its last equal change.
    pub line: Vec<String>,
    /// The newest change each person stood behind, by its number: they
    /// signed or placed it, or noted it or one after it.
    pub stood: BTreeMap<String, u64>,
    /// The newest change that put each person out of the team, out of a
    /// role, or out of taking part.
    pub out: BTreeMap<String, u64>,
    /// The number of the newest change that took anything from anyone, or
    /// changed the rules. 0 for none.
    pub took: u64,
}

/// A person as [`Known`] has them, in one team.
pub fn mark(team: &str, did: &str) -> String {
    hex::encode(&Sha256::digest(format!("flowsta.team-known.v1\n{team}\n{did}").as_bytes())[..16])
}

/// A change as [`Known::line`] has it.
fn short(hash: &str) -> String {
    hash.chars().take(32).collect()
}

impl Known {
    /// How many changes the line has.
    pub fn number(&self) -> u64 {
        self.line.len() as u64
    }

    pub fn to_value(&self) -> Value {
        json!({ "line": self.line, "stood": self.stood, "out": self.out, "took": self.took })
    }

    /// Reads what [`Known::to_value`] wrote. `None` for anything else: a
    /// server then has lost what it knew, which is not the same as never
    /// having been told.
    pub fn from_value(value: &Value) -> Option<Known> {
        let half = |text: &str| text.len() == 32 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let line: Vec<String> = value.get("line")?.as_array()?.iter().map(|one| one.as_str().filter(|text| half(text)).map(str::to_string)).collect::<Option<_>>()?;
        let most = line.len() as u64;
        let numbers = |key: &str| -> Option<BTreeMap<String, u64>> {
            value.get(key)?.as_object()?.iter().map(|(who, number)| Some((who.clone(), number.as_u64()?)).filter(|(who, number)| half(who) && *number <= most)).collect()
        };
        Some(Known { stood: numbers("stood")?, out: numbers("out")?, took: value.get("took")?.as_u64().filter(|took| *took <= most)?, line })
    }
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
    /// It leaves out changes the server knows: the Vault reads its team
    /// again and shows it again.
    Older,
    /// It has the newest change the server knows, set aside, without
    /// enough people behind what stands in its place. It settles as the
    /// team's other Vaults note where the team stands, within a day.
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
    pub roles: Vec<String>,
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
    pub title: String,
    pub ended: bool,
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
        let line = Line::of(&history, founded, &record, &sealed, records);
        let known = match question.known {
            Some(known) => line.after(known)?,
            None => line.known(),
        };
        let state = &record.state;
        let ours = format!("app:{}:", question.app);
        let of_app = |powers: &[String]| -> Vec<String> { powers.iter().filter(|power| power.starts_with(&ours)).cloned().collect() };
        let people = question
            .who
            .iter()
            .map(|did| {
                let out = Person { did: did.clone(), in_team: false, away: false, by_link: false, roles: Vec::new(), can: Vec::new(), can_until: Vec::new(), ask: Vec::new(), until: None };
                let Some(is) = state.membership(did, question.now).filter(|is| matches!(is.kind, teams::Kind::Person | teams::Kind::ByLink) && !is.suspended) else { return out };
                // One they hold by asking is among those they may use
                // while a yes stands, and only until it ends.
                let asks = |power: &str| state.member(did).is_some_and(|member| matches!(state.held(member, power), teams::Held::Ask(_)));
                let (stands, can): (Vec<String>, Vec<String>) = of_app(&is.app_may).into_iter().partition(|power| asks(power));
                let can_until = stands.into_iter().filter_map(|power| state.standing_yes(did, &power, question.now).map(|yes| yes.until).map(|until| (power, until))).collect();
                Person { in_team: true, away: is.away, by_link: is.by_link, can, can_until, ask: of_app(&is.app_ask), roles: is.roles, until: is.until, ..out }
            })
            .collect();
        Ok(Answer { team: state.team.clone(), title: state.rules.title.clone(), ended: state.ended, known, people })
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

/// The history as read, and who stands behind which point in it.
struct Line<'a> {
    team: String,
    history: &'a History<'a>,
    /// Each change's hash in order, in short.
    line: Vec<String>,
    /// The people taking part after each change, by their marks; first
    /// the team as founded.
    people: Vec<BTreeSet<String>>,
    /// The newest change each person noted or placed. A place in the line
    /// is signed with a change, as a note is, so both are about this line.
    noted: BTreeMap<String, u64>,
    /// The same with those who signed a change. A signature is on the
    /// change alone, wherever it is placed: it counts for what a server
    /// was told, and never for a line shown in its place.
    stood: BTreeMap<String, u64>,
    out: BTreeMap<String, u64>,
    /// Who was removed or suspended by others, and by which change.
    removed: BTreeMap<String, u64>,
    /// Who left by themselves, and by which change.
    left: BTreeMap<String, u64>,
    took: u64,
}

fn later(into: &mut BTreeMap<String, u64>, who: String, number: u64) {
    let have = into.entry(who).or_insert(number);
    *have = (*have).max(number);
}

/// A change that takes nothing from anyone and leaves the rules as they are.
fn only_gives(act: &teams::Act) -> bool {
    use teams::Act::*;
    matches!(act, Add { .. } | OpenLink { .. } | Join { .. } | GiveRole { .. } | RenewAi { .. } | RenewRole { .. } | RenewMember { .. } | Unsuspend { .. } | StandingYes { .. } | TakeBack { .. } | SignFor { .. } | Open { .. } | AskAgain { .. } | Notice { .. })
}

impl<'a> Line<'a> {
    fn of(history: &'a History<'a>, founded: teams::State, record: &teams::Record, sealed: &dyn Fn(&str) -> Option<u64>, records: &impl Records) -> Line<'a> {
        let team = founded.team.clone();
        let taking_part = |state: &teams::State| -> BTreeSet<String> { state.members.iter().filter(|m| m.kind == teams::Kind::Person && !state.is_suspended(&m.did)).map(|m| mark(&team, &m.did)).collect() };
        // Whoever was ever a person in it. Notes by anyone else are nobody's.
        let mut ever: BTreeMap<String, String> = BTreeMap::new();
        let mut meet = |state: &teams::State| ever.extend(state.members.iter().filter(|m| m.kind == teams::Kind::Person).map(|m| (m.did.clone(), mark(&team, &m.did))));
        meet(&founded);
        let mut line = Line { team: team.clone(), history, line: Vec::new(), people: vec![taking_part(&founded)], noted: BTreeMap::new(), stood: BTreeMap::new(), out: BTreeMap::new(), removed: BTreeMap::new(), left: BTreeMap::new(), took: 0 };
        let mut state = founded;
        for applied in &record.applied {
            let Ok(next) = teams::apply(&state, &applied.entry, records, sealed) else { break };
            let (number, act) = (applied.entry.number, &applied.entry.proposal.act);
            meet(&next);
            let rules_change = matches!(act, teams::Act::ChangeAgreement { .. } | teams::Act::Happened { .. });
            for member in state.members.iter().filter(|m| m.kind == teams::Kind::Person) {
                let stays = next.person(&member.did).is_some_and(|now| (next.is_suspended(&member.did) <= state.is_suspended(&member.did)) && (rules_change || member.roles.iter().all(|role| now.roles.contains(role))));
                if !stays {
                    later(&mut line.out, mark(&team, &member.did), number);
                }
            }
            match act {
                teams::Act::Remove { member } | teams::Act::Suspend { member, .. } if *member != applied.entry.proposal.by => later(&mut line.removed, mark(&team, member), number),
                teams::Act::Leave => later(&mut line.left, mark(&team, &applied.entry.proposal.by), number),
                _ => {}
            }
            if !only_gives(act) {
                line.took = number;
            }
            line.line.push(short(&applied.hash));
            line.people.push(taking_part(&next));
            state = next;
        }
        // The newest first, so most notes of a long history need no check
        // of their signature.
        let mut heads: Vec<&teams::Head> = history.heads.iter().filter(|head| head.team == team).collect();
        heads.sort_by_key(|head| std::cmp::Reverse(head.number));
        for head in heads {
            let Some(who) = ever.get(&head.signed.signer) else { continue };
            let here = head.number.checked_sub(1).and_then(|n| record.applied.get(n as usize)).is_some_and(|applied| applied.hash == head.head);
            if here && head.number <= line.number() && line.noted.get(who).is_none_or(|have| *have < head.number) && head.signed.holds(&teams::head_text(&head.team, head.number, &head.head, &head.signed.signer, head.signed.at), records).is_ok() {
                later(&mut line.noted, who.clone(), head.number);
            }
        }
        for applied in record.applied.iter().take(line.line.len()) {
            let (entry, number) = (&applied.entry, applied.entry.number);
            let proposal = entry.proposal.hash();
            if let Some(who) = ever.get(&entry.placed.signer) {
                if entry.placed.holds(&teams::place_text(&entry.proposal.team, &proposal, &entry.previous, number, &entry.placed.signer, entry.placed.at), records).is_ok() {
                    later(&mut line.noted, who.clone(), number);
                }
            }
            for signature in &entry.signatures {
                let Some(who) = ever.get(&signature.signer) else { continue };
                if signature.holds(&teams::sign_text(&entry.proposal.team, &proposal, &signature.signer, signature.at), records).is_ok() {
                    later(&mut line.stood, who.clone(), number);
                }
            }
        }
        for (who, number) in &line.noted {
            later(&mut line.stood, who.clone(), *number);
        }
        line
    }

    fn number(&self) -> u64 {
        self.line.len() as u64
    }

    /// What a server that knew nothing keeps of this line.
    fn known(&self) -> Known {
        self.joined(&BTreeMap::new(), u64::MAX)
    }

    /// What to keep of this line, with who was known to stand behind it up
    /// to `split`. Whoever was known to stand behind a change still does
    /// where this history leaves their note out.
    fn joined(&self, known: &BTreeMap<String, u64>, split: u64) -> Known {
        let mut stood = self.stood.clone();
        for (who, number) in known.iter().map(|(who, number)| (who, (*number).min(split))).filter(|(_, number)| *number > 0) {
            later(&mut stood, who.clone(), number);
        }
        // Someone who left by themselves stands behind nothing from before.
        stood.retain(|who, number| self.left.get(who).is_none_or(|left| *number > *left));
        Known { line: self.line.clone(), stood, out: self.out.clone(), took: self.took }
    }

    /// Whether this history stands with what the server was told before,
    /// and what to keep of it if so.
    ///
    /// It goes on from the line known: yes. It leaves that line somewhere:
    /// it is older, or two changes were made at one moment and the other
    /// went first, or someone shows a line of their own. Then the people
    /// who were in the team where the two part decide, each once:
    ///
    /// - **For the line known:** whoever stood behind it after that point,
    ///   and has not noted the other since.
    /// - **For the line shown:** whoever noted it, or placed a change in
    ///   it, after that point. Someone the line known put out is never
    ///   counted for the one that has them back.
    ///
    /// The line shown needs more. So nobody undoes their own removal, and
    /// whoever shows a history gains nothing by leaving notes out of it.
    ///
    /// A change shown to a server and never to the team holds up everyone
    /// else only until more people than made it have noted another: and
    /// where it took nothing from anyone, those the team has removed since
    /// are not counted for it, and one that no person in the team stands
    /// behind (someone joining through a link) holds up nobody.
    fn after(&self, known: &Known) -> Result<Known, Refused> {
        let split = self.line.iter().zip(&known.line).take_while(|(ours, theirs)| ours == theirs).count();
        let at = split as u64;
        if at == known.number() {
            return Ok(self.joined(&known.stood, u64::MAX));
        }
        let there = &self.people[split];
        let past = |of: &BTreeMap<String, u64>| -> BTreeSet<String> { of.iter().filter(|(who, number)| **number > at && there.contains(*who)).map(|(who, _)| who.clone()).collect() };
        let (noted, put_out) = (past(&self.noted), past(&known.out));
        let gave_only = known.took <= at;
        let mut for_known = past(&known.stood);
        for_known.retain(|who| !noted.contains(who));
        if gave_only {
            let removed = past(&self.removed);
            for_known.retain(|who| !removed.contains(who));
        }
        let for_shown = noted.difference(&put_out).count();
        if for_shown > for_known.len() || (gave_only && for_known.is_empty()) {
            return Ok(self.joined(&known.stood, at));
        }
        // It has the newest change known and sets it aside, or has not
        // seen it: then the team is read again and shown again.
        let newest = known.line.last();
        if self.history.entries.iter().any(|entry| entry.proposal.team == self.team && Some(&short(&entry.hash())) == newest) {
            Err(Refused::Disputed)
        } else {
            Err(Refused::Older)
        }
    }
}
