use crate::history::History;
use flowsta_certificates::{Records, MAX_OFF};
use flowsta_teams as teams;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The most lines of one team a server keeps beside each other. Further
/// ones are put together with others, and take away what each took.
pub const KEPT_MAX: usize = 4;
/// How far ahead of the server's clock a note may be dated.
const AHEAD_MS: u64 = 10 * 60 * 1000;
/// Which form [`Known::to_value`] writes, so that a later one can be told apart.
const VERSION: u64 = 1;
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
/// was removed in one that is kept is not in, from the moment the server
/// hears of it. A line shown in place of the first brings nobody back and
/// gives nobody anything by itself, and a change shown to a server alone
/// holds up nobody it took nothing from. Where another line put out someone
/// who stands behind the first, or took a role from them, whatever the
/// first gave anyone since the two parted waits as well, and only someone
/// who is in by all that is known goes on with the first: whoever was
/// removed cannot bring in someone else, or put the others out, by going on
/// with a line of their own. It is settled once more people have moved on
/// to another line than stand behind the first.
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
/// **What it does not settle by itself.**
///
/// - Someone whom the agreement lets remove or suspend people, take their
///   roles, change or tighten the agreement or end the team alone, or add
///   people alone who then make up the number, can show a server a line in
///   which they did. The server then holds to that, and to whatever else
///   that line took from anyone, whatever the team does next.
/// - The line told of first decides who is heard. What someone shows who
///   joined only in another line is not kept until someone who is in by
///   the first shows it. Only a removal is: one signed by people who are
///   in by all that is known, who could have made it where the two lines
///   part, and one of whom placed it there or noted what came after. What
///   the first line gave anyone since the two parted waits as well. A
///   former member who is the first to show a team to a server can so stay
///   in there. Where nobody from the point the lines part is left in the
///   team, only forgetting what was known settles it.
/// - Someone who may no longer add people or give roles by a new version
///   of the agreement, and keeps what they can do in the app, can still do
///   so in the first line until it is settled.
/// - A member can hold powers down for everyone by showing a change that
///   takes them, until more people have noted the team's own line since.
///   They can do it again for as long as they are in the team.
/// - Someone removed and added again, or a tool paused and resumed, in a
///   line beside the first counts as taken until it is settled.
/// - A removal that someone in the team signed and placed, and that lost to
///   another change, counts again each time anyone shows that line, until
///   people have noted the team's own line since.
/// - A team of two does not settle which of two lines goes on while they
///   disagree.
///
/// **Devices that are off.** Which devices were taken off with a recovery
/// phrase is kept too, out of every line shown, for each phrase that someone
/// is known by in a line that is kept, and holds for all lines. A stolen
/// device does not speak in one that leaves that out. Nor is a line taken on
/// for what such a device changed in it since, before someone has gone on from
/// there, or noted it, with a device that is not off, who was in the team
/// where the line parts from the first. Whoever is known by one phrase in one
/// line and by another in the next says nothing about which of the two goes
/// on: one of them may be a thief's. What is left:
///
/// - What such a device said before the server knew holds until its owner's
///   next note, and for good where they write no more. It can date a note ten
///   minutes ahead, so it can take the note after that.
/// - What it changed before the server knew stays until it is outvoted.
/// - Somebody who signs a change on a device and then calls that off holds up
///   what came after it, a removal too, until somebody else notes it.
/// - Somebody who was put out by someone who joined after a server last heard
///   of the team can hold that up for good in the same way, where nobody else
///   who was in the team then still writes notes: it looks as a thief's
///   friend does. Showing the team when someone joins leaves no room for it.
/// - It can still sign in to the server as its owner, if the server lets an
///   identity's key alone do that.
///
/// Whoever runs the server can forget what was known of a team (`None` in
/// the next question), once they know by other means who is in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Known {
    /// The line answers are read from, then the others.
    pub kept: Vec<Kept>,
    /// The devices taken off with each recovery phrase that someone is known
    /// by in a line here ([`Kept::phrases`]), all as marks. At most
    /// [`MAX_OFF`] for each: only whoever has the phrase can add to them, and
    /// whoever adds more harms nobody else.
    pub off: BTreeMap<String, BTreeSet<String>>,
}

/// A key or a device as [`Known`] has it.
fn key_mark(team: &str, key: &[u8; 32]) -> String {
    mark(team, &hex::encode(key))
}

/// One line of a team's changes, as a server was told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// Each change in order, by the first half of its hash. A change's
    /// hash covers the one before it, so two lines are the same as far as
    /// their last equal change.
    pub line: Vec<String>,
    /// When the server was first told of its changes, by its own clock: the
    /// number of a change and the moment, for it and those after it up to
    /// the next number here.
    pub told: Vec<(u64, u64)>,
    /// Who stood behind it: the number of the newest change each person
    /// signed, placed or noted, and when they last did, by their clock.
    pub stood: BTreeMap<String, (u64, u64)>,
    /// The recovery phrase each person is known by in it, whoever was ever
    /// one: a mark of its key.
    pub phrases: BTreeMap<String, String>,
    /// What it took from each person, and the newest change that did:
    /// [`OUT`] for being in the team, a power, or a power with [`FREELY`]
    /// or [`YES`] before it; [`PUT_OUT`], [`CHOSEN`], [`ROLE`] and
    /// [`PUT_DOWN`].
    pub took: BTreeMap<String, BTreeMap<String, u64>>,
    /// What it gave each person, in the same words and [`UNTIL`], and the
    /// newest change that did. Only the first line has it.
    pub gave: BTreeMap<String, BTreeMap<String, u64>>,
    /// What each person in the team may do in the app, by this line. Only
    /// the first line has it.
    pub may: BTreeMap<String, May>,
}

/// In [`Kept::took`]: put out of the team, or suspended.
pub const OUT: &str = "out";
/// In [`Kept::took`]: put out by someone else than themselves.
pub const PUT_OUT: &str = "put out";
/// In [`Kept::took`]: a role they held, whatever it could do here, or a
/// power their role had, by another version of the agreement.
pub const ROLE: &str = "role";
/// In [`Kept::took`], of a team too large to keep all of: a power, whichever.
pub const SOME_POWER: &str = "some power";
/// In [`Kept::took`]: a role taken by someone else than themselves.
pub const PUT_DOWN: &str = "put down";
/// In [`Kept::took`] and [`Kept::gave`]: being in the team as someone
/// people in it chose, and not only by a link.
pub const CHOSEN: &str = "chosen";
/// In [`Kept::gave`]: a later last day. No change brings one forward.
pub const UNTIL: &str = "until";
/// In [`Kept::took`], before a power: using it without asking.
pub const FREELY: &str = "freely ";
/// In [`Kept::took`], before a power: the yes that stood for it. In
/// [`Kept::gave`] a yes until a later moment too.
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

/// Times by change as [`Kept::told`] has them.
fn runs(times: &[u64]) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for (n, time) in times.iter().enumerate() {
        if runs.last().is_none_or(|(_, have)| have != time) {
            runs.push((n as u64 + 1, *time));
        }
    }
    runs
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
        // Which one is not known any more, so none counts.
        if gone(SOME_POWER) {
            may = May { can: BTreeSet::new(), ask: BTreeSet::new(), yes: BTreeMap::new(), ..may };
        }
        may.can.retain(|power| !gone(power));
        may.ask.retain(|power| !gone(power));
        let asks: Vec<String> = may.can.iter().filter(|power| gone(&format!("{FREELY}{power}"))).cloned().collect();
        for power in asks {
            may.can.remove(&power);
            may.ask.insert(power);
        }
        let ask = &may.ask;
        may.yes.retain(|power, _| ask.contains(power) && !gone(&format!("{YES}{power}")));
        may.by_link |= gone(CHOSEN);
        Some(may)
    }
}

impl Kept {
    /// Whether it took this from a person after the change `number`.
    fn took_after(&self, who: &str, what: &str, number: u64) -> bool {
        self.took.get(who).and_then(|took| took.get(what)).is_some_and(|at| *at > number)
    }

    fn gave_after(&self, who: &str, what: &str, number: u64) -> bool {
        self.gave.get(who).and_then(|gave| gave.get(what)).is_some_and(|at| *at > number)
    }

    /// Whom someone else put out after the change `number`.
    fn put_out_after(&self, number: u64) -> impl Iterator<Item = &String> {
        self.took.iter().filter(move |(_, took)| took.get(PUT_OUT).is_some_and(|at| *at > number)).map(|(who, _)| who)
    }

    /// Who stands behind `first` after the change `number`, and was put out
    /// by someone else here since, or had a role taken.
    fn ends_the_say_of_any(&self, first: &Kept, number: u64) -> bool {
        self.took.iter().filter(|(_, took)| [PUT_OUT, PUT_DOWN].iter().any(|what| took.get(*what).is_some_and(|at| *at > number))).any(|(who, _)| first.stood.get(who).is_some_and(|(stood, _)| *stood > number))
    }

    /// As it is kept beside the first: what it gives is read by nobody.
    fn beside(mut self) -> Kept {
        self.gave.clear();
        self.may.clear();
        self
    }

    /// With less in it, for a team too large to keep all of: of what it
    /// took, who is in and who has a say, and whether any power went; and
    /// whoever it gave anything is as if they were new in it.
    fn leaner(&mut self) {
        let stays = |what: &str| [OUT, PUT_OUT, PUT_DOWN, ROLE, CHOSEN, SOME_POWER].contains(&what);
        for took in self.took.values_mut() {
            if let Some(newest) = took.iter().filter(|(what, _)| !stays(what)).map(|(_, number)| *number).max() {
                later(took, SOME_POWER.into(), newest);
            }
            took.retain(|what, _| stays(what));
        }
        for gave in self.gave.values_mut() {
            if let Some(newest) = gave.values().copied().max() {
                *gave = BTreeMap::from([(OUT.to_string(), newest)]);
            }
        }
    }

    /// Whether this person is not known by one phrase here and by another
    /// there.
    fn one_phrase(&self, other: &Kept, who: &str) -> bool {
        match (self.phrases.get(who), other.phrases.get(who)) {
            (Some(here), Some(there)) => here == there,
            _ => true,
        }
    }

    /// When the server was first told of the change `number`. Where that is
    /// not known, nothing is newer.
    fn told_of(&self, number: u64) -> u64 {
        self.told.iter().rev().find(|(from, _)| *from <= number).map_or(u64::MAX, |(_, at)| *at)
    }

    /// Two lines beside `first` as one that took what either took, and has
    /// everyone behind it who stood behind either, since each parted from
    /// `first`. What they share with it stays out: that is settled.
    fn together(&self, other: &Kept, first: &Kept) -> Kept {
        let split = shared(&self.line, &other.line);
        let most = split as u64 + 1;
        let mut line = self.line[..split].to_vec();
        line.push(TOGETHER.into());
        let (mut stood, mut took, mut told) = (BTreeMap::new(), BTreeMap::<String, BTreeMap<String, u64>>::new(), 0);
        for part in [self, other] {
            let parted = shared(&part.line, &first.line) as u64;
            told = told.max(part.told_of(parted + 1));
            for (who, (number, at)) in part.stood.iter().filter(|(_, (number, _))| *number > parted) {
                stands(&mut stood, who.clone(), ((*number).min(most), *at));
            }
            for (who, things) in &part.took {
                for (what, number) in things.iter().filter(|(_, number)| **number > parted) {
                    later(took.entry(who.clone()).or_default(), what.clone(), (*number).min(most));
                }
            }
        }
        // Where the two differ, the phrase that is not the first line's: then
        // they say nothing between this and that.
        let mut phrases = self.phrases.clone();
        for (who, phrase) in &other.phrases {
            let have = phrases.entry(who.clone()).or_insert_with(|| phrase.clone());
            if first.phrases.get(who) == Some(&*have) {
                have.clone_from(phrase);
            }
        }
        let mut times: Vec<u64> = (1..=split as u64).map(|number| self.told_of(number).min(other.told_of(number))).collect();
        times.push(told);
        // What a line gives is read from the first alone, and this never becomes it.
        Kept { line, told: runs(&times), stood, phrases, took, gave: BTreeMap::new(), may: BTreeMap::new() }
    }

    fn to_value(&self) -> Value {
        json!({
            "line": self.line,
            "told": self.told,
            "stood": self.stood.iter().map(|(who, (number, at))| (who.clone(), json!([number, at]))).collect::<serde_json::Map<_, _>>(),
            "phrases": self.phrases,
            "took": self.took,
            "gave": self.gave,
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
        let phrases = object("phrases")?.iter().map(|(who, phrase)| Some((who.clone(), phrase.as_str().filter(|phrase| half(phrase))?.to_string()))).collect::<Option<_>>()?;
        let things = |key: &str| -> Option<BTreeMap<String, BTreeMap<String, u64>>> { object(key)?.iter().map(|(who, things)| Some((who.clone(), numbers(Some(things))?))).collect() };
        let told: Vec<(u64, u64)> = value.get("told")?.as_array()?.iter().map(|both| Some((both.get(0)?.as_u64()?, both.get(1)?.as_u64()?))).collect::<Option<_>>()?;
        if told.first().map(|(from, _)| *from) != (!line.is_empty()).then_some(1) || told.windows(2).any(|two| two[0].0 >= two[1].0) {
            return None;
        }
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
        Some(Kept { line, told, stood, phrases, took: things("took")?, gave: things("gave")?, may })
    }
}

impl Known {
    pub fn to_value(&self) -> Value {
        json!({
            "version": VERSION,
            "kept": self.kept.iter().map(Kept::to_value).collect::<Vec<_>>(),
            "off": self.off,
        })
    }

    /// Reads what [`Known::to_value`] wrote. `None` for anything else: a
    /// server then has lost what it knew, which is not the same as never
    /// having been told.
    pub fn from_value(value: &Value) -> Option<Known> {
        if value.get("version")?.as_u64() != Some(VERSION) {
            return None;
        }
        let kept: Vec<Kept> = value.get("kept")?.as_array()?.iter().map(Kept::from_value).collect::<Option<_>>()?;
        let half = |text: &str| text.len() == 32 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let marked = |value: &Value| value.as_str().filter(|text| half(text)).map(str::to_string);
        let off = value.get("off")?.as_object()?.iter().map(|(phrase, devices)| Some((phrase.clone(), devices.as_array()?.iter().map(marked).collect::<Option<_>>()?))).collect::<Option<BTreeMap<_, _>>>()?;
        (!kept.is_empty() && off.keys().all(|phrase| half(phrase))).then_some(Known { kept, off })
    }

    /// With the devices that are off by either, of those who are known by
    /// their phrase in a line that is kept.
    fn with_off(kept: Vec<Kept>, known: &BTreeMap<String, BTreeSet<String>>, heard: &BTreeMap<String, BTreeSet<String>>) -> Known {
        let named: BTreeSet<&String> = kept.iter().flat_map(|have| have.phrases.values()).collect();
        let mut off: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (phrase, devices) in known.iter().chain(heard).filter(|(phrase, devices)| named.contains(phrase) && !devices.is_empty()) {
            let have = off.entry(phrase.clone()).or_default();
            for device in devices {
                if have.len() < MAX_OFF {
                    have.insert(device.clone());
                }
            }
        }
        Known { kept, off }
    }

    /// This in at most `most` bytes as text. What is beside the first line
    /// gives way first, then whoever is in that alone, then how much is
    /// known of when each thing in the first was given, and last the keys of
    /// whoever is not in the team now. `None` where the team itself has more
    /// in it.
    pub(crate) fn within(mut self, most: usize) -> Option<Known> {
        for step in 0..=4 {
            if self.to_value().to_string().len() <= most {
                return Some(self);
            }
            let (first, others) = self.kept.split_first_mut()?;
            match step {
                0 => {
                    for other in others {
                        other.leaner();
                        other.phrases.retain(|who, phrase| first.phrases.get(who) != Some(&*phrase));
                    }
                }
                1 => {
                    for other in others {
                        other.took.retain(|who, _| first.may.contains_key(who) || first.took.contains_key(who));
                        other.stood.retain(|who, _| first.may.contains_key(who) || first.took.contains_key(who));
                        other.phrases.retain(|who, _| first.may.contains_key(who) || first.took.contains_key(who));
                    }
                }
                2 => first.leaner(),
                3 => {
                    first.phrases.retain(|who, _| first.may.contains_key(who));
                    let named: BTreeSet<&String> = first.phrases.values().collect();
                    self.off.retain(|phrase, _| named.contains(phrase));
                }
                _ => {}
            }
        }
        None
    }

    /// Where the first line parts from one beside it that put out someone
    /// who stands behind the first, or took a role from them: the earliest.
    fn waits(&self) -> Option<u64> {
        let (first, others) = self.kept.split_first()?;
        others.iter().map(|other| (other, shared(&first.line, &other.line) as u64)).filter(|(other, split)| other.ends_the_say_of_any(first, *split)).map(|(_, split)| split).min()
    }

    /// Whether the line answers are read from is this history's, change for change.
    pub(crate) fn is_read_from(&self, record: &teams::Record) -> bool {
        self.kept.first().is_some_and(|first| first.line.len() == record.applied.len() && first.line.iter().zip(&record.applied).all(|(have, applied)| *have == short(&applied.hash)))
    }

    /// What this person (a mark) has: what the first line gives them, less
    /// what any other took since it parted from the first. `None` where
    /// they are not in the team.
    ///
    /// Where another put out someone who stands behind the first since they
    /// parted, or took a role from them, nothing the first gave anyone since
    /// then counts either.
    pub fn gives(&self, who: &str) -> Option<May> {
        let (first, others) = self.kept.split_first()?;
        let others: Vec<(&Kept, u64)> = others.iter().map(|other| (other, shared(&first.line, &other.line) as u64)).collect();
        let waits = self.waits();
        let gave = |what: &str| waits.is_some_and(|split| first.gave_after(who, what, split));
        let may = first.may.get(who)?.less(|what| gave(what) || others.iter().any(|(other, split)| other.took_after(who, what, *split)))?;
        (!gave(UNTIL)).then_some(may)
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
    /// of its own, or this goes on by what a device that is off changed and
    /// nobody has noted since: then nothing new in it is taken on yet, a
    /// removal neither. Until it is settled nobody has what either took, or what
    /// only the one told of later gave. A Vault helps by writing a new note on
    /// where its team stands, and showing the team again once others have too.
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
type Holds = BTreeMap<String, Holding>;

struct Holding {
    /// As [`Kept::took`] names things, with one entry for each role too.
    things: BTreeSet<String>,
    last_day: Option<u64>,
    /// Until when each yes of theirs stands.
    yes: BTreeMap<String, u64>,
}

fn holds_at(state: &teams::State, ours: &str) -> Holds {
    let mut all = Holds::new();
    for member in state.members.iter().filter(|m| matches!(m.kind, teams::Kind::Person | teams::Kind::ByLink) && !state.ended && !state.is_suspended(&m.did)) {
        let mut yes_until = BTreeMap::new();
        let mut holds: BTreeSet<String> = member.roles.iter().map(|role| format!("{ROLE} {role}")).collect();
        holds.insert(OUT.into());
        if member.kind == teams::Kind::Person {
            holds.insert(CHOSEN.into());
        }
        for power in state.rules.app_may_of(&member.roles).into_iter().filter(|power| power.starts_with(ours) && state.tool_paused(power).is_none()) {
            match state.held(member, &power) {
                teams::Held::No => continue,
                teams::Held::Do => {
                    holds.insert(format!("{FREELY}{power}"));
                }
                teams::Held::Ask(_) => {
                    if let Some(yes) = state.standing.iter().find(|yes| yes.member == member.did && yes.power == power) {
                        holds.insert(format!("{YES}{power}"));
                        yes_until.insert(format!("{YES}{power}"), yes.until);
                    }
                }
            }
            holds.insert(power);
        }
        all.insert(mark(&state.team, &member.did), Holding { things: holds, last_day: member.until, yes: yes_until });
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
    /// The team as it stood where a line the server keeps parts from this.
    at: BTreeMap<usize, teams::State>,
    /// The change that last put each person out by someone else, and who signed it.
    put_out: BTreeMap<String, (teams::Act, Vec<String>)>,
    team: String,
    /// The devices taken off with each person's phrase, by what was shown.
    off: BTreeMap<String, BTreeSet<String>>,
    /// The changes that a person's device signed or placed which is off by
    /// now, by what was shown or by what the server knew; or that someone did
    /// who is known by another recovery phrase in the first line it keeps.
    by_one_off: Vec<u64>,
    kept: Kept,
}

impl Line {
    /// `ours` starts each power of the app's own; `may` is what each person
    /// may do in it now, by this history.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn of(history: &History, record: &teams::Record, sealed: &dyn Fn(&str) -> Option<u64>, records: &impl Records, ours: &str, may: BTreeMap<String, May>, known: Option<&Known>, now: u64) -> Line {
        let founded = record.start.clone();
        let team = founded.team.clone();
        let taking_part = |state: &teams::State| -> BTreeSet<String> { state.members.iter().filter(|m| m.kind == teams::Kind::Person && !state.is_suspended(&m.did)).map(|m| mark(&team, &m.did)).collect() };
        // Whoever was ever a person in it. Notes by anyone else are nobody's.
        let mut ever: BTreeMap<String, String> = BTreeMap::new();
        let mut meet = |state: &teams::State| ever.extend(state.members.iter().filter(|m| m.kind == teams::Kind::Person).map(|m| (m.did.clone(), mark(&team, &m.did))));
        meet(&founded);
        let mut people = vec![taking_part(&founded)];
        let (mut line, mut stood, mut noted) = (Vec::new(), BTreeMap::new(), BTreeMap::new());
        let (mut took, mut gave) = (BTreeMap::<String, BTreeMap<String, u64>>::new(), BTreeMap::<String, BTreeMap<String, u64>>::new());
        let mut put_out = BTreeMap::new();
        let mut before = holds_at(&founded, ours);
        let all: Vec<String> = record.applied.iter().map(|applied| short(&applied.hash)).collect();
        let parts: BTreeSet<usize> = known.iter().flat_map(|known| &known.kept).map(|kept| shared(&kept.line, &all)).collect();
        let mut at = BTreeMap::new();
        let mut state = founded;
        // Whether a device had a hand in a signature that is off by now: also
        // by a word that stands in another line only, one the server was shown
        // before included.
        let by_one_off_now = |state: &teams::State, signature: &teams::Signature| {
            let Some(keys) = state.keys_of(&signature.signer) else { return false };
            let (here, before) = (state.off_of(&signature.signer), known.and_then(|known| known.off.get(&key_mark(&team, &keys.phrase_key))));
            (!here.is_empty() || before.is_some()) && signature.leads_through(&keys.phrase_key).iter().any(|device| here.contains(device) || before.is_some_and(|off| off.contains(&key_mark(&team, device))))
        };
        let mut by_one_off = Vec::new();
        for applied in &record.applied {
            if parts.contains(&line.len()) {
                at.insert(line.len(), state.clone());
            }
            let Ok(next) = teams::apply(&state, &applied.entry, records, sealed) else { break };
            // By the keys each person had then: whoever comes back later can
            // be known by another phrase. And whoever holds an identity's key
            // can join as them with a phrase of their own, by the same invite:
            // no device of theirs is off by that one. Not what someone does
            // who came by a link: that gives and takes nothing of others.
            let other_phrase = |did: &str| known.and_then(|known| known.kept.first()?.phrases.get(&mark(&team, did))).is_some_and(|phrase| state.keys_of(did).is_some_and(|keys| *phrase != key_mark(&team, &keys.phrase_key)));
            if applied.entry.signatures.iter().chain([&applied.entry.placed]).any(|signature| state.member(&signature.signer).is_none_or(|member| member.kind == teams::Kind::Person) && (by_one_off_now(&state, signature) || other_phrase(&signature.signer))) {
                by_one_off.push(applied.entry.number);
            }
            meet(&next);
            let after = holds_at(&next, ours);
            let (number, signers) = (applied.entry.number, applied.entry.signatures.iter().map(|signature| signature.signer.clone()).collect::<Vec<_>>());
            // Another agreement can call roles by other names.
            let same_rules = state.rules.hash == next.rules.hash;
            for (who, had) in &before {
                let have = after.get(who);
                let by_another = signers.iter().any(|signer| mark(&team, signer) != *who);
                let mut lost = |what: &str| later(took.entry(who.clone()).or_default(), what.into(), number);
                for what in had.things.iter().filter(|what| have.is_none_or(|have| !have.things.contains(*what))) {
                    if what.starts_with(ROLE) {
                        if same_rules {
                            lost(ROLE);
                            if by_another {
                                lost(PUT_DOWN);
                            }
                        }
                        continue;
                    }
                    lost(what);
                    if what == OUT && by_another {
                        lost(PUT_OUT);
                        put_out.insert(who.clone(), (applied.entry.proposal.act.clone(), signers.clone()));
                    }
                    // What another version of the agreement took is not theirs to settle either.
                    if !same_rules && have.is_some() && (what.starts_with(ours) || what.starts_with(FREELY)) {
                        lost(ROLE);
                    }
                }
            }
            for (who, have) in &after {
                let had = before.get(who);
                let mut gained = |what: &str| later(gave.entry(who.clone()).or_default(), what.into(), number);
                for what in have.things.iter().filter(|what| !what.starts_with(ROLE) && had.is_none_or(|had| !had.things.contains(*what))) {
                    gained(what);
                }
                let Some(had) = had else { continue };
                if had.last_day.is_some_and(|had| have.last_day.is_none_or(|day| day > had)) {
                    gained(UNTIL);
                }
                // A yes put again until later is a new one for the time it adds.
                for (what, _) in have.yes.iter().filter(|(what, until)| had.yes.get(*what).is_some_and(|had| *until > had)) {
                    gained(what);
                }
            }
            before = after;
            line.push(short(&applied.hash));
            people.push(taking_part(&next));
            state = next;
        }
        // Whose word something is, by what the team knows of each person's
        // keys at the end of this line, those who left too: not their
        // identity's key alone, and no device that is off by now.
        let by_them = |signature: &teams::Signature, text: &str| state.by_person(signature, text) && !by_one_off_now(&state, signature);
        let phrases: BTreeMap<String, String> = ever.iter().filter_map(|(did, who)| Some((who.clone(), key_mark(&team, &state.keys_of(did)?.phrase_key)))).collect();
        // Two identities of one person can have one phrase.
        let mut off: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (did, phrase) in ever.iter().filter_map(|(did, who)| Some((did, phrases.get(who)?))) {
            off.entry(phrase.clone()).or_default().extend(state.off_of(did).iter().take(MAX_OFF).map(|device| key_mark(&team, device)));
        }
        if parts.contains(&line.len()) {
            at.insert(line.len(), state.clone());
        }

        let mine = &record.applied[..line.len()];
        for applied in mine {
            let (entry, number) = (&applied.entry, applied.entry.number);
            let proposal = entry.proposal.hash();
            if let Some(who) = ever.get(&entry.placed.signer) {
                if entry.placed.at <= now.saturating_add(AHEAD_MS) && by_them(&entry.placed, &teams::place_text(&entry.proposal.team, &entry.placed_as(), &entry.previous, number, &entry.placed.signer, entry.placed.at)) {
                    newest(&mut noted, who, (number, entry.placed.at));
                    stands(&mut stood, who.clone(), (number, entry.placed.at));
                }
            }
            for signature in &entry.signatures {
                let Some(who) = ever.get(&signature.signer) else { continue };
                if by_them(signature, &signature.agreed_text(&entry.proposal.team, &proposal)) {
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
            let here = head.number.checked_sub(1).and_then(|n| usize::try_from(n).ok()).and_then(|n| mine.get(n)).is_some_and(|applied| applied.hash == head.head);
            let adds = noted.get(who).is_none_or(|have| head.signed.at > have.1) || stood.get(who).is_none_or(|have| head.number > have.0);
            if here && adds && by_them(&head.signed, &head.text()) {
                newest(&mut noted, who, (head.number, head.signed.at));
                stands(&mut stood, who.clone(), (head.number, head.signed.at));
            }
        }
        // What the server was told of before keeps the time it was.
        let mut times = vec![now; line.len()];
        for have in known.iter().flat_map(|known| &known.kept) {
            for (n, time) in times.iter_mut().enumerate().take(shared(&have.line, &line)) {
                *time = (*time).min(have.told_of(n as u64 + 1));
            }
        }
        Line { people, noted, at, put_out, team, off, by_one_off, kept: Kept { line, told: runs(&times), stood, phrases, took, gave, may } }
    }

    /// Whether the change that put this person out had the signatures it
    /// takes as the team stood after `split` changes already.
    fn could_put_out(&self, who: &str, split: usize) -> bool {
        let (Some(state), Some((act, signers))) = (self.at.get(&split), self.put_out.get(who)) else { return false };
        let is = state.progress(act, signers);
        is.needed > 0 && is.have >= is.needed && is.must_sign.is_empty() && is.one_must_sign.is_empty()
    }

    /// Whether more people have moved on to this line since the server was
    /// told of the other than stand behind the other after the point where
    /// the two part.
    ///
    /// Counted for this one: people who were in the team at that point,
    /// and noted this line or placed a change in it after the server was
    /// told of where the other goes its own way and after they last stood
    /// behind that. Nobody the other put out of the team or took a role
    /// from is counted: that is not theirs to settle.
    ///
    /// Counted for the other: whoever stood behind it after that point and
    /// has not moved on, of those who were in the team at that point. Where
    /// it put someone out, that is everyone, whenever they joined. Where it
    /// did not and this one did, whoever this one put out is not counted,
    /// if those who signed that could have at that point.
    ///
    /// Whoever is known by one phrase here and by another there is counted for
    /// neither.
    fn outvotes(&self, other: &Kept, split: usize) -> bool {
        let at = split as u64;
        let told = other.told_of(at + 1);
        let moved: BTreeSet<&String> = self
            .noted
            .iter()
            .filter(|(who, (number, when))| *number > at && *when > told && other.stood.get(*who).is_none_or(|(_, stood)| when > stood))
            .map(|(who, _)| who)
            .collect();
        let counted = moved.iter().filter(|who| self.people[split].contains(**who) && self.kept.one_phrase(other, who) && !other.took_after(who, OUT, at) && !other.took_after(who, ROLE, at)).count();
        let puts_out = other.put_out_after(at).next().is_some();
        let has_a_say = |who: &str| puts_out || (self.people[split].contains(who) && !(self.kept.took_after(who, PUT_OUT, at) && self.could_put_out(who, split)));
        let against = other.stood.iter().filter(|(who, (number, _))| *number > at && !moved.contains(who) && self.kept.one_phrase(other, who) && has_a_say(who)).count();
        counted > against
    }

    /// Whether it goes on from everything the server knew with a change by a
    /// device that is off ([`Line::by_one_off`]), which nobody has gone on
    /// from or noted who was in the team where this parts from the first line,
    /// with a device that is not off. A thief can show a server such a change
    /// again and again, and the team's own people never see it. Nor does the
    /// note of somebody count who has stood behind the first line since.
    fn goes_on_by_one_off(&self, known: &Known, first: &Kept) -> bool {
        let told = known.kept.iter().map(|have| shared(&have.line, &self.kept.line)).max().unwrap_or(0) as u64;
        let Some(last) = self.by_one_off.iter().filter(|number| **number > told).max() else { return false };
        let split = shared(&first.line, &self.kept.line);
        let moved_on = |who: &str, at: u64| first.stood.get(who).is_some_and(|(number, stood)| *number > split as u64 && *stood > at);
        !self.noted.iter().any(|(who, (number, at))| number >= last && self.people[split].contains(who) && self.kept.one_phrase(first, who) && !moved_on(who, *at))
    }

    /// What to keep now that this line was shown by `by` (a mark), and how
    /// it stands to what was known.
    ///
    /// Shown a line that goes on from one it keeps, a server keeps the
    /// longer in its place. Shown one that parts from the first, it keeps
    /// it beside that where it took something from someone since, and puts
    /// it first once it outvotes the first. Only what someone shows who is
    /// in the team by all that is known ([`Known::gives`]) changes what is
    /// kept beside the first: whoever was put out cannot hold the team up.
    /// While what the first gives waits, only they go on with the first too.
    /// A removal is heard from anyone, if those who signed it are in by all
    /// that is known, could have made it where the lines part, and one of
    /// them stands behind it in this line. Nothing is taken on that goes on by
    /// the hand of a device that is off alone; only which devices are off is.
    pub(crate) fn after(self, known: Option<&Known>, by: &str) -> (Known, Stands) {
        let Some((known, (first, others))) = known.and_then(|known| Some((known, known.kept.split_first()?))) else { return (Known::with_off(vec![self.kept], &self.off, &BTreeMap::new()), Stands::Newest) };
        if self.goes_on_by_one_off(known, first) {
            return (Known::with_off(known.kept.clone(), &known.off, &self.off), Stands::Parted);
        }
        let may_say = known.gives(by).is_some();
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
            true
        };
        let leads = goes_on(first) && (may_say || length == first.line.len() || known.waits().is_none());
        let split = shared(&first.line, &self.kept.line);
        // Whom this line removed, where whoever shows it is not heard.
        let gone: Vec<String> = if may_say || leads {
            Vec::new()
        } else {
            let in_still = |who: &str| known.gives(who).is_some();
            // A signature is on a change wherever it stands; a placing and a note are in one line alone.
            let signed = |who: &String| {
                let number = self.kept.took.get(who).and_then(|took| took.get(PUT_OUT)).copied().unwrap_or(u64::MAX);
                self.put_out.get(who).is_some_and(|(_, signers)| {
                    let signers: Vec<String> = signers.iter().map(|signer| mark(&self.team, signer)).collect();
                    signers.iter().all(|signer| in_still(signer) && self.kept.one_phrase(first, signer)) && signers.iter().any(|signer| self.noted.get(signer).is_some_and(|(noted, _)| *noted >= number))
                })
            };
            self.kept.put_out_after(split as u64).filter(|who| in_still(who) && !self.kept.may.contains_key(*who) && signed(who) && self.could_put_out(who, split)).cloned().collect()
        };
        let mut beside: Vec<Kept> = Vec::new();
        let mut follows = false;
        let mut before: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
        // Whoever this line alone brought in does not stand behind a removal.
        let mut behind: BTreeMap<String, (u64, u64)> = self.kept.stood.iter().filter(|(who, _)| self.people[split].contains(*who)).map(|(who, stood)| (who.clone(), *stood)).collect();
        for have in others {
            if (may_say || !gone.is_empty()) && goes_on(have) {
                follows = true;
                for (who, stood) in &have.stood {
                    stands(&mut behind, who.clone(), *stood);
                }
                for (who, took) in &have.took {
                    for (what, number) in took {
                        later(before.entry(who.clone()).or_default(), what.clone(), *number);
                    }
                }
            } else {
                beside.push(have.clone());
            }
        }
        let parts = |have: &Kept| shared(&have.line, &self.kept.line) < length;
        if may_say {
            beside.retain(|have| !parts(have) || !self.outvotes(have, shared(&have.line, &self.kept.line)));
        }
        let wins = !leads && split < length && may_say && self.outvotes(first, split);
        let took = own.took.values().flat_map(BTreeMap::values).any(|number| *number > split as u64);
        let mut kept = if leads || wins { vec![own.clone()] } else { vec![first.clone()] };
        if !leads && !wins && may_say && (follows || (split < length && took)) {
            // Kept by itself: the oldest are the ones put together.
            beside.insert(0, own.beside());
        } else if !gone.is_empty() {
            // Of what it took, only that these are out is new.
            for (who, took) in own.took.iter().filter(|(who, _)| gone.contains(who)) {
                let out = before.entry(who.clone()).or_default();
                for what in [OUT, PUT_OUT] {
                    if let Some(number) = took.get(what) {
                        later(out, what.into(), *number);
                    }
                }
            }
            (own.took, own.stood) = (before, behind);
            beside.insert(0, own.beside());
        }
        while beside.len() >= KEPT_MAX {
            let (Some(last), Some(before)) = (beside.pop(), beside.pop()) else { break };
            beside.push(before.together(&last, &kept[0]));
        }
        kept.extend(beside);
        let stands = if kept.iter().any(parts) {
            Stands::Parted
        } else if kept.iter().any(|have| have.line.len() > length) {
            Stands::Older
        } else {
            Stands::Newest
        };
        // A device that is off is so by its owner's phrase, whoever shows it.
        (Known::with_off(kept, &known.off, &self.off), stands)
    }
}
