use crate::history::History;
use flowsta_certificates::Records;
use flowsta_teams as teams;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The most lines of one team a server keeps beside each other. Further
/// ones are put together with others, and take away what each took.
pub const KEPT_MAX: usize = 4;
/// How far ahead of the server's clock a note may be dated.
const AHEAD_MS: u64 = 10 * 60 * 1000;
/// What ends a line that stands for several put together: no change has it.
const TOGETHER: &str = "together";

/// What a server remembers of a team between questions. It is the
/// answer's own from the time before ([`crate::Answer::known`]), kept
/// whole and given back as it was. Every answer is read from it.
///
/// A server is shown a team by its members, and each could show it a line
/// of changes that leaves something out. So it holds to the line it was
/// told of first, as that goes on, and keeps beside it every other line
/// that takes anything from anyone. **Each person has what the first line
/// gives them, less whatever any of the others took from them.** Whoever
/// was removed in one is not in, from the moment the server hears of it. A
/// line shown in place of the first brings nobody back and gives nobody
/// anything by itself, and a change shown to a server alone holds up
/// nobody it took nothing from. It is settled once more people have moved
/// on to another line than stand behind the first.
///
/// People are in it as marks ([`mark`]), not by name. A mark hides an
/// identity from whoever reads the server's store; whoever has the
/// identity already, and the team's id, can work the mark out.
///
/// It is for one app: the powers in it are those of the app asked about.
///
/// **One at a time for a team.** Two questions asked side by side from one
/// `Known` give two answers, and storing the second loses what the first
/// was told. Store an answer's only where the one the question was asked
/// with is still what is stored; ask again otherwise.
///
/// **What it does not settle by itself.** Someone whom the agreement lets
/// remove people alone can show a server a line in which they removed
/// everyone. That reads as what it is, and those people are then not in
/// for the server, whatever the team does next. Nor does a team of two
/// settle which of two lines goes on while they disagree. Whoever runs the
/// server can forget what was known of a team (`None` in the next
/// question), once they know by other means who is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    /// The line answers are read from, then the others.
    pub kept: Vec<Kept>,
}

/// One line of a team's changes, as a server was told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Each change in order, by the first half of its hash. A change's
    /// hash covers the one before it, so two lines are the same as far as
    /// their last equal change.
    pub line: Vec<String>,
    /// When the server was told of its newest change, by its own clock.
    pub told: u64,
    /// Who stood behind it: the number of the newest change each person
    /// signed, placed or noted, and when they last did, by their clock.
    pub stood: BTreeMap<String, (u64, u64)>,
    /// What it took from each person, and the newest change that did:
    /// [`OUT`] for being in the team, a power, or a power with [`FREELY`]
    /// or [`YES`] before it.
    pub took: BTreeMap<String, BTreeMap<String, u64>>,
    /// What each person in the team may do in the app, by this line.
    pub may: BTreeMap<String, May>,
}

/// In [`Kept::took`]: put out of the team, or suspended.
pub const OUT: &str = "out";
/// In [`Kept::took`]: a role they held, whatever it could do here.
pub const ROLE: &str = "role";
/// In [`Kept::took`], before a power: using it without asking.
pub const FREELY: &str = "freely ";
/// In [`Kept::took`], before a power: the yes that stood for it.
pub const YES: &str = "yes ";

/// What one person may do in the app.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct May {
    pub can: BTreeSet<String>,
    /// Held by asking, whether or not a yes stands now.
    pub ask: BTreeSet<String>,
    /// The yes that stands for a power held by asking, and until when.
    pub yes: BTreeMap<String, u64>,
    pub until: Option<u64>,
    pub away: bool,
    pub by_link: bool,
}

/// A person as [`Known`] has them, in one team.
pub fn mark(team: &str, did: &str) -> String {
    hex::encode(&Sha256::digest(format!("flowsta.team-known.v1\n{team}\n{did}").as_bytes())[..16])
}

/// A change as [`Kept::line`] has it.
fn short(hash: &str) -> String {
    hash.chars().take(32).collect()
}

fn later(into: &mut BTreeMap<String, u64>, who: String, number: u64) {
    let have = into.entry(who).or_insert(number);
    *have = (*have).max(number);
}

fn stands(into: &mut BTreeMap<String, (u64, u64)>, who: String, (number, at): (u64, u64)) {
    let have = into.entry(who).or_insert((number, at));
    *have = (have.0.max(number), have.1.max(at));
}

/// Keeps the later of two notes.
fn newest(into: &mut BTreeMap<String, (u64, u64)>, who: &str, (number, at): (u64, u64)) {
    let have = into.entry(who.to_string()).or_insert((number, at));
    if (at, number) > (have.1, have.0) {
        *have = (number, at);
    }
}

/// How many changes two lines share. What stands for several is no change.
fn shared(one: &[String], other: &[String]) -> usize {
    one.iter().zip(other).take_while(|(a, b)| a == b && a.as_str() != TOGETHER).count()
}

impl May {
    /// What is left of it once `gone` says so of each thing in
    /// [`Kept::took`]. `None` where nothing is: they are out.
    fn less(&self, gone: impl Fn(&str) -> bool) -> Option<May> {
        if gone(OUT) {
            return None;
        }
        let mut may = self.clone();
        may.can.retain(|power| !gone(power));
        may.ask.retain(|power| !gone(power));
        let asks: Vec<String> = may.can.iter().filter(|power| gone(&format!("{FREELY}{power}"))).cloned().collect();
        for power in asks {
            may.can.remove(&power);
            may.ask.insert(power);
        }
        let ask = &may.ask;
        may.yes.retain(|power, _| ask.contains(power) && !gone(&format!("{YES}{power}")));
        Some(may)
    }
}

impl Kept {
    /// Whether it took this from a person after the change `number`.
    fn took_after(&self, who: &str, what: &str, number: u64) -> bool {
        self.took.get(who).and_then(|took| took.get(what)).is_some_and(|at| *at > number)
    }

    /// Two lines as one that took what either took and has everyone behind
    /// it who stood behind either.
    fn together(&self, other: &Kept) -> Kept {
        let split = shared(&self.line, &other.line);
        let most = split as u64 + 1;
        let mut line = self.line[..split].to_vec();
        line.push(TOGETHER.into());
        let (mut stood, mut took) = (BTreeMap::new(), BTreeMap::<String, BTreeMap<String, u64>>::new());
        for (who, (number, at)) in self.stood.iter().chain(&other.stood) {
            stands(&mut stood, who.clone(), ((*number).min(most), *at));
        }
        for (who, things) in self.took.iter().chain(&other.took) {
            for (what, number) in things {
                later(took.entry(who.clone()).or_default(), what.clone(), (*number).min(most));
            }
        }
        let may = self.may.iter().filter(|(who, _)| other.may.contains_key(*who)).map(|(who, may)| (who.clone(), may.clone())).collect();
        Kept { line, told: self.told.max(other.told), stood, took, may }
    }

    fn to_value(&self) -> Value {
        json!({
            "line": self.line,
            "told": self.told,
            "stood": self.stood.iter().map(|(who, (number, at))| (who.clone(), json!([number, at]))).collect::<serde_json::Map<_, _>>(),
            "took": self.took,
            "may": self.may.iter().map(|(who, may)| (who.clone(), json!({ "can": may.can, "ask": may.ask, "yes": may.yes, "until": may.until, "away": may.away, "by_link": may.by_link }))).collect::<serde_json::Map<_, _>>(),
        })
    }

    fn from_value(value: &Value) -> Option<Kept> {
        let half = |text: &str| text.len() == 32 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let line: Vec<String> = value.get("line")?.as_array()?.iter().map(|one| one.as_str().map(str::to_string)).collect::<Option<_>>()?;
        if !line.iter().enumerate().all(|(n, one)| half(one) || (one == TOGETHER && n + 1 == line.len())) {
            return None;
        }
        let object = |key: &str| value.get(key)?.as_object().filter(|map| map.keys().all(|who| half(who)));
        let words = |value: Option<&Value>| -> Option<BTreeSet<String>> { value?.as_array()?.iter().map(|one| one.as_str().map(str::to_string)).collect() };
        let numbers = |value: Option<&Value>| -> Option<BTreeMap<String, u64>> { value?.as_object()?.iter().map(|(what, number)| Some((what.clone(), number.as_u64()?))).collect() };
        let stood = object("stood")?.iter().map(|(who, both)| Some((who.clone(), (both.get(0)?.as_u64()?, both.get(1)?.as_u64()?)))).collect::<Option<_>>()?;
        let took = object("took")?.iter().map(|(who, things)| Some((who.clone(), numbers(Some(things))?))).collect::<Option<_>>()?;
        let may = object("may")?
            .iter()
            .map(|(who, may)| {
                let until = match may.get("until")? {
                    Value::Null => None,
                    until => Some(until.as_u64()?),
                };
                let is = |key: &str| may.get(key)?.as_bool();
                Some((who.clone(), May { can: words(may.get("can"))?, ask: words(may.get("ask"))?, yes: numbers(may.get("yes"))?, until, away: is("away")?, by_link: is("by_link")? }))
            })
            .collect::<Option<_>>()?;
        Some(Kept { line, told: value.get("told")?.as_u64()?, stood, took, may })
    }
}

impl Known {
    pub fn to_value(&self) -> Value {
        json!({ "kept": self.kept.iter().map(Kept::to_value).collect::<Vec<_>>() })
    }

    /// Reads what [`Known::to_value`] wrote. `None` for anything else: a
    /// server then has lost what it knew, which is not the same as never
    /// having been told.
    pub fn from_value(value: &Value) -> Option<Known> {
        let kept: Vec<Kept> = value.get("kept")?.as_array()?.iter().map(Kept::from_value).collect::<Option<_>>()?;
        (!kept.is_empty()).then_some(Known { kept })
    }

    /// What this person (a mark) has: what the first line gives them, less
    /// what any other took since it parted from the first. `None` where
    /// they are not in the team.
    pub fn gives(&self, who: &str) -> Option<May> {
        let (first, others) = self.kept.split_first()?;
        first.may.get(who)?.less(|what| others.iter().any(|other| other.took_after(who, what, shared(&first.line, &other.line) as u64)))
    }
}

/// How what was shown stands to what the server knew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stands {
    /// It is the newest the server knows, and nothing known speaks against it.
    Newest,
    /// The server knows of changes after it. The Vault reads its team
    /// again and shows it again.
    Older,
    /// The server was told of another change at a point where this has one
    /// of its own. Until it is settled nobody has what either took, or what
    /// only the one told of later gave. A Vault helps by writing a new note on where its team stands, and
    /// showing the team again once others have too.
    Parted,
}

impl Stands {
    /// A word for a program.
    pub fn code(&self) -> &'static str {
        match self {
            Stands::Newest => "newest",
            Stands::Older => "older",
            Stands::Parted => "parted",
        }
    }
}

/// What each person in the team holds in an app at one point of its
/// history, whatever the day is.
type Holds = BTreeMap<String, BTreeSet<String>>;

/// As [`Kept::took`] names things, with one entry for each role too.
fn holds_at(state: &teams::State, ours: &str) -> Holds {
    let mut all = Holds::new();
    for member in state.members.iter().filter(|m| matches!(m.kind, teams::Kind::Person | teams::Kind::ByLink) && !state.ended && !state.is_suspended(&m.did)) {
        let mut holds: BTreeSet<String> = member.roles.iter().map(|role| format!("{ROLE} {role}")).collect();
        holds.insert(OUT.into());
        for power in state.rules.app_may_of(&member.roles).into_iter().filter(|power| power.starts_with(ours) && state.tool_paused(power).is_none()) {
            match state.held(member, &power) {
                teams::Held::No => continue,
                teams::Held::Do => {
                    holds.insert(format!("{FREELY}{power}"));
                }
                teams::Held::Ask(_) => {
                    if state.standing.iter().any(|yes| yes.member == member.did && yes.power == power) {
                        holds.insert(format!("{YES}{power}"));
                    }
                }
            }
            holds.insert(power);
        }
        all.insert(mark(&state.team, &member.did), holds);
    }
    all
}

/// A history as read, and who stands behind which point in it.
pub(crate) struct Line {
    /// The people taking part after each change, by their marks; first
    /// the team as founded.
    people: Vec<BTreeSet<String>>,
    /// Each person's latest note or placing in this line: the change, and
    /// when by their clock. A place in the line is signed with a change,
    /// as a note is. A signature is on a change alone, wherever it is
    /// placed, so it is not among these.
    noted: BTreeMap<String, (u64, u64)>,
    kept: Kept,
}

impl Line {
    /// `ours` starts each power of the app's own; `may` is what each person
    /// may do in it now, by this history.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn of(history: &History, founded: teams::State, record: &teams::Record, sealed: &dyn Fn(&str) -> Option<u64>, records: &impl Records, ours: &str, may: BTreeMap<String, May>, now: u64) -> Line {
        let team = founded.team.clone();
        let taking_part = |state: &teams::State| -> BTreeSet<String> { state.members.iter().filter(|m| m.kind == teams::Kind::Person && !state.is_suspended(&m.did)).map(|m| mark(&team, &m.did)).collect() };
        // Whoever was ever a person in it. Notes by anyone else are nobody's.
        let mut ever: BTreeMap<String, String> = BTreeMap::new();
        let mut meet = |state: &teams::State| ever.extend(state.members.iter().filter(|m| m.kind == teams::Kind::Person).map(|m| (m.did.clone(), mark(&team, &m.did))));
        meet(&founded);
        let mut people = vec![taking_part(&founded)];
        let (mut line, mut stood, mut noted) = (Vec::new(), BTreeMap::new(), BTreeMap::new());
        let mut took: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        let mut before = holds_at(&founded, ours);
        let mut state = founded;
        for applied in &record.applied {
            let Ok(next) = teams::apply(&state, &applied.entry, records, sealed) else { break };
            meet(&next);
            let after = holds_at(&next, ours);
            // Another agreement can call roles by other names.
            let same_rules = state.rules.hash == next.rules.hash;
            for (who, had) in &before {
                let have = after.get(who);
                for what in had.iter().filter(|what| have.is_none_or(|have| !have.contains(*what))) {
                    match what.strip_prefix(ROLE) {
                        Some(_) if same_rules => later(took.entry(who.clone()).or_default(), ROLE.into(), applied.entry.number),
                        Some(_) => {}
                        None => later(took.entry(who.clone()).or_default(), what.clone(), applied.entry.number),
                    }
                }
            }
            before = after;
            line.push(short(&applied.hash));
            people.push(taking_part(&next));
            state = next;
        }

        let mine = &record.applied[..line.len()];
        for applied in mine {
            let (entry, number) = (&applied.entry, applied.entry.number);
            let proposal = entry.proposal.hash();
            if let Some(who) = ever.get(&entry.placed.signer) {
                if entry.placed.at <= now.saturating_add(AHEAD_MS) && entry.placed.holds(&teams::place_text(&entry.proposal.team, &proposal, &entry.previous, number, &entry.placed.signer, entry.placed.at), records).is_ok() {
                    newest(&mut noted, who, (number, entry.placed.at));
                    stands(&mut stood, who.clone(), (number, entry.placed.at));
                }
            }
            for signature in &entry.signatures {
                let Some(who) = ever.get(&signature.signer) else { continue };
                if signature.holds(&teams::sign_text(&entry.proposal.team, &proposal, &signature.signer, signature.at), records).is_ok() {
                    stands(&mut stood, who.clone(), (number, signature.at.min(now)));
                }
            }
        }
        // The latest first: one note of each person says it all, and the
        // signatures of the others need no check.
        let mut heads: Vec<&teams::Head> = history.heads.iter().filter(|head| head.team == team && head.signed.at <= now.saturating_add(AHEAD_MS)).collect();
        heads.sort_by_key(|head| std::cmp::Reverse((head.signed.at, head.number)));
        for head in heads {
            let Some(who) = ever.get(&head.signed.signer) else { continue };
            let here = head.number.checked_sub(1).and_then(|n| mine.get(n as usize)).is_some_and(|applied| applied.hash == head.head);
            let adds = noted.get(who).is_none_or(|have| head.signed.at > have.1) || stood.get(who).is_none_or(|have| head.number > have.0);
            if here && adds && head.signed.holds(&teams::head_text(&head.team, head.number, &head.head, &head.signed.signer, head.signed.at), records).is_ok() {
                newest(&mut noted, who, (head.number, head.signed.at));
                stands(&mut stood, who.clone(), (head.number, head.signed.at));
            }
        }
        Line { people, noted, kept: Kept { line, told: now, stood, took, may } }
    }

    /// Whether more people have moved on to this line since the server was
    /// told of the other than stand behind the other after the point where
    /// the two part.
    ///
    /// Counted for this one: people who were in the team at that point,
    /// and noted this line or placed a change in it after the server was
    /// told of the other and after they last stood behind that. Nobody the
    /// other put out of the team or of a role is counted: that is not
    /// theirs to settle. Counted for the other: everyone who stood behind
    /// it after that point and has not moved on, whenever they joined.
    fn outvotes(&self, other: &Kept, split: usize) -> bool {
        let at = split as u64;
        let moved: BTreeSet<&String> = self
            .noted
            .iter()
            .filter(|(who, (number, when))| *number > at && *when > other.told && other.stood.get(*who).is_none_or(|(_, stood)| when > stood))
            .map(|(who, _)| who)
            .collect();
        let counted = moved.iter().filter(|who| self.people[split].contains(**who) && !other.took_after(who, OUT, at) && !other.took_after(who, ROLE, at)).count();
        let against = other.stood.iter().filter(|(who, (number, _))| *number > at && !moved.contains(who)).count();
        counted > against
    }

    /// What to keep now that this line was shown by `by` (a mark), and how
    /// it stands to what was known.
    ///
    /// Shown a line that goes on from one it keeps, a server keeps the
    /// longer in its place. Shown one that parts from the first, it keeps
    /// it beside that where it took something from someone since, and puts
    /// it first once it outvotes the first. Only what someone shows who is
    /// in the team by a line kept is taken in beside one: whoever was put
    /// out long ago cannot hold the team up.
    pub(crate) fn after(self, known: Option<&Known>, by: &str) -> (Known, Stands) {
        let Some((first, others)) = known.and_then(|known| known.kept.split_first()) else { return (Known { kept: vec![self.kept] }, Stands::Newest) };
        let may_say = first.may.contains_key(by) || others.iter().any(|kept| kept.may.contains_key(by));
        let mut own = self.kept.clone();
        let length = own.line.len();
        // How much of a line kept this one shares, and whether it goes on
        // from it. Whoever stood behind that still does where this history
        // leaves their note out.
        let mut goes_on = |have: &Kept| {
            let split = shared(&have.line, &self.kept.line);
            if split < have.line.len() {
                return false;
            }
            for (who, stood) in &have.stood {
                stands(&mut own.stood, who.clone(), *stood);
            }
            if split == length {
                own.told = have.told;
            }
            true
        };
        let leads = goes_on(first);
        let mut beside: Vec<Kept> = Vec::new();
        let mut follows = false;
        for have in others {
            if goes_on(have) {
                follows = true;
            } else {
                beside.push(have.clone());
            }
        }
        let parts = |have: &Kept| shared(&have.line, &self.kept.line) < length;
        if may_say {
            beside.retain(|have| !parts(have) || !self.outvotes(have, shared(&have.line, &self.kept.line)));
        }
        let split = shared(&first.line, &self.kept.line);
        let wins = !leads && split < length && may_say && self.outvotes(first, split);
        let took = own.took.values().flat_map(BTreeMap::values).any(|number| *number > split as u64);
        let mut kept = if leads || wins { vec![own.clone()] } else { vec![first.clone()] };
        if !leads && !wins && (follows || (may_say && split < length && took)) {
            // Kept by itself: the oldest are the ones put together.
            beside.insert(0, own);
        }
        while beside.len() >= KEPT_MAX {
            let (Some(last), Some(before)) = (beside.pop(), beside.pop()) else { break };
            beside.push(before.together(&last));
        }
        kept.extend(beside);
        let stands = if kept.iter().any(parts) {
            Stands::Parted
        } else if kept.iter().any(|have| have.line.len() > length) {
            Stands::Older
        } else {
            Stands::Newest
        };
        (Known { kept }, stands)
    }
}
