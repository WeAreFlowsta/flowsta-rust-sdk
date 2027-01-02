//! A change to a team: what is proposed, who signed it, and where it was
//! placed in the team's history.

use flowsta_agreements as format;
use crate::keys::{placed_as, KnownKeys, PersonKeys};
use flowsta_certificates::{signed_by, verify, verify_device, Capability, Claim, DeviceCertificate, DevicesOff, Records, CLOCK_ALLOWANCE_MS};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// The format of a proposed change.
pub const CHANGE_FORMAT: &str = "flowsta.team-change.v1";
/// The label on what a person signs to agree to a change.
pub const SIGN_LABEL: &str = "flowsta-team-change:v1:";
/// The label on what a person signs to agree to a change that brings them
/// into the team, where they name their keys with it ([`accept_text`]).
pub const ACCEPT_LABEL: &str = "flowsta-team-accept:v1:";
/// The label on what a member signs to place a change in the history.
pub const PLACE_LABEL: &str = "flowsta-team-place:v1:";
/// The label on what a member's device signs to say where the history stands.
pub const HEAD_LABEL: &str = "flowsta-team-head:v1:";
/// The label on what a member signs to ask to use a power held by asking.
pub const ASK_LABEL: &str = "flowsta-team-ask:v1:";
/// What a team's link signs to let its holder join ([`join_text`]).
pub const JOIN_LABEL: &str = "flowsta-team-join:v1:";
/// The label on what a person signs to say yes to an ask.
pub const YES_LABEL: &str = "flowsta-team-yes:v1:";
/// The format of an ask as it is written.
pub const ASK_FORMAT: &str = "flowsta.team-ask.v1";
/// The format of a yes as it is written.
pub const YES_FORMAT: &str = "flowsta.team-yes.v1";
/// What a person signs to say what they think of a proposed change: never
/// a signature on the change itself.
pub const SIGNAL_LABEL: &str = "flowsta-team-signal:v1:";
pub const SIGNAL_FORMAT: &str = "flowsta.team-signal.v1";
/// The most of a person's own words a signal carries.
pub const MAX_SIGNAL_WORDS: usize = 500;
pub const MAX_NOTE: usize = 500;
pub const MAX_PROGRAM_NAME: usize = 100;
pub const MAX_RESTS_ON: usize = 200;
/// The most roles one member holds: as many as a team can have.
pub const MAX_ROLES_HELD: usize = crate::rules::MAX_ROLES;
/// What a team can do with an agreement it is a party to.
pub const TEAM_ACTS: [format::Act; 4] = [format::Act::Sign, format::Act::Decline, format::Act::End, format::Act::Review];

/// What kind of member someone is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Person,
    Ai,
    /// A computer that keeps copies for the team: it stores and passes on
    /// what the team writes and is never given a key, so it reads none of
    /// it. It holds no role, signs nothing, counts toward nothing, and is
    /// added and removed by whoever may add and remove members.
    Keeper,
    /// A person who came in by themselves through a link the team
    /// opened ([`Act::Join`]): nobody in the team chose them. They hold
    /// the one role the agreement names for that and use what it lets
    /// them use. They are counted in nothing, sign nothing that is
    /// counted, object to nothing, and propose nothing but their own
    /// leaving. Given a role by the team, they become a person in it.
    /// No change adds one: a person becomes one only by joining.
    ByLink,
}

impl Kind {
    /// The word a change says it with.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Person => "person",
            Kind::Ai => "ai",
            Kind::Keeper => "keeper",
            Kind::ByLink => "by_link",
        }
    }
}

/// What a change does.
#[derive(Clone, Debug, PartialEq)]
pub enum Act {
    /// Someone joins, with one or more roles. A person signs it too: that
    /// is their acceptance. An AI never signs and has an end date. It is
    /// one of two kinds: a person's own, helping in the team (`answers_to`,
    /// that person, who signs), or the team's (`answers_to_role`: whoever
    /// holds that role answers for it, and one of them signs).
    /// `agreement` is the hash of the version of the team's agreement it
    /// is made under: whoever accepts has read that version, and the
    /// change is refused under any other.
    Add { member: String, kind: Kind, roles: Vec<String>, answers_to: Option<String>, answers_to_role: Option<String>, until: Option<u64>, agreement: String },
    Remove { member: String },
    /// The team opens a link that anyone joins through by themselves,
    /// with the role the agreement names for it
    /// ([`crate::Rules::join_open`]) and no other. `key` is the link's
    /// public key (64 characters, 0-9 and a-f): whoever has the link
    /// holds the other half and signs their own joining with it. Counted
    /// as adding a member with that role is. Nobody joins through it
    /// after `until`, or once it is ended.
    OpenLink { key: String, until: u64, agreement: String },
    /// A link stops: nobody joins through it from here on. One person
    /// who may add or remove members places it; nothing is counted.
    EndLink { key: String },
    /// A person who has a link the team opened joins: proposed and
    /// signed by themselves, and placed by them or carried into the
    /// history by a person in the team. `signed` is the link key's signature
    /// over [`join_text`] (128 characters, 0-9 and a-f), which names
    /// them and the version of the agreement they read.
    Join { key: String, signed: String, agreement: String },
    /// Whoever proposes it leaves.
    Leave,
    /// A member is given one more role, beside those they hold. It names
    /// the version of the agreement it is made under, as an add does:
    /// the role is the one that version describes.
    GiveRole { member: String, role: String, agreement: String },
    /// A role is taken away from a member who holds more than one. Anyone
    /// gives up a role of their own by proposing this about themselves.
    TakeRole { member: String, role: String },
    /// A new version of the team's agreement, whole. `stage`: the later
    /// stage of the one before that was in force when it was written,
    /// none where none was. A stage can come between: then the version
    /// is written again, as it would put the rules before it back with
    /// nobody having said so.
    ChangeAgreement { document: Value, stage: Option<String> },
    EndTeam,
    /// A person the team's agreement lets pause stops an AI acting in the
    /// team. Those who answer for the AI, and whoever may change the
    /// agreement, always can.
    PauseAi { ai: String },
    /// `since` is [`crate::State::asks_from`] as whoever resumes it reads
    /// it: a resume lifts the pause they saw, under the agreement as it
    /// stood then, and nothing that came after.
    ResumeAi { ai: String, since: String },
    /// The same for a tool: nobody uses it, or any part of it, until it is
    /// resumed. `tool` is everything an app does in the team
    /// (`app:<the app's id>`) or one tool of it.
    PauseTool { tool: String },
    /// `since`: as for an AI.
    ResumeTool { tool: String, since: String },
    /// A yes that stands until `until` in place of a yes each time, for
    /// one member's use of one power held by asking. Signed by as many of
    /// the people who can say yes as an ask takes, where the agreement
    /// allows one, and for no longer than it says. Any pause of the tool
    /// or of the AI ends it.
    /// `since` is [`crate::State::asks_from`] as whoever proposes it
    /// reads it: a yes given before a pause, a removal or a new
    /// agreement is not one given after it.
    StandingYes { member: String, power: String, until: u64, since: String },
    /// A standing yes ends early.
    EndStandingYes { member: String, power: String },
    /// A person gives an AI's membership a later end date, under the
    /// version of the agreement named.
    RenewAi { ai: String, until: u64, agreement: String },
    /// A role held for a time is held for that time again, counted from
    /// this change. Counted as giving the role is; the person it is about
    /// has no say in it.
    RenewRole { member: String, role: String, agreement: String },
    /// A role held for a time whose agreement says it lapses is taken
    /// from its holder, once the time has ended by the network's time for
    /// this change. Anyone in the team places it; nothing is counted.
    EndTerm { member: String, role: String, agreement: String },
    /// A person is in the team until another day, or with no end day.
    /// It takes what adding them into their roles would take, and their
    /// own signature counts for nothing in it. Where the agreement has
    /// changes shown to the team first, this is one of them.
    RenewMember { member: String, until: Option<u64>, agreement: String },
    /// The day a person is in the team until has come, by the network's
    /// time: they are in it no longer. Anyone in the team places it.
    /// Placed at the same point as a change that keeps them longer, it
    /// goes first, and they are invited again. It is refused while the
    /// team could not go on without them: they stay until someone else
    /// holds their role, or the team keeps them longer.
    EndMember { member: String, agreement: String },
    /// The team suspends a person: they stay in the team and are counted
    /// in nothing, and take no part, until the team lifts it. Counted as
    /// removing them is. Nobody suspends themselves, and of two people
    /// who could each do it to the other, neither does it alone. Not
    /// someone already marked away, nor whoever the agreement names to
    /// take over or to confirm a step.
    Suspend { member: String, agreement: String },
    /// The team lifts a suspension, by the same count: the person is
    /// counted again from this change.
    Unsuspend { member: String, agreement: String },
    /// A person says they will leave, where the agreement asks for
    /// notice before leaving (`leave_notice`): once it has stood for the
    /// agreement's days, by the network's time, they can leave. It
    /// obliges them to nothing.
    Notice { agreement: String },
    /// They take that back.
    NoticeBack { agreement: String },
    /// Something the agreement says brings a later stage into force has
    /// happened: its date has come, or the people it names confirm it.
    /// `event` is the stage's name in the agreement.
    ///
    /// `agreement` is the hash of the version of the agreement it is said
    /// under ([`crate::Rules::hash`]): said under another, it is refused.
    Happened { event: String, agreement: String },
    /// Someone who may change the agreement cannot act: the wait before they are replaced begins.
    /// `takes` is who gets their role. `agreement` is the version of the
    /// agreement it begins under: how long the wait is, and who may be
    /// named, are that version's.
    ReplaceStart { who: String, takes: Option<String>, agreement: String },
    /// The person in question says they can act after all.
    ReplaceCancel { start: String },
    /// A person the team marked away says they are back: counted again
    /// from this change on. Theirs alone to say.
    Back,
    /// The wait is over. `start` is the hash of the proposal that began it.
    ReplaceFinish { start: String },
    /// Whoever proposed a change takes it back before it is in the
    /// history: an invite sent to the wrong person, a change thought
    /// better of. `proposal` is its hash. From here on that proposal does
    /// not apply, whoever signs it.
    TakeBack { proposal: String },
    /// The team acts on an agreement it is a party to: it signs it,
    /// declines it, ends it or marks it reviewed. `agreement` is the
    /// agreement's hash. Decided like any change, by the people whose role
    /// may sign for the team, and kept in the team's history: so it stays
    /// true after those people have left, and nobody who has been removed
    /// can sign for the team afterwards.
    SignFor { agreement: String, does: format::Act },
    /// Whoever proposes a change shows it to the team: `shows` is the
    /// whole proposal, so that everyone who holds the history can read
    /// what is coming. Where the team's agreement says a change is shown
    /// first ([`crate::Objection`]), the time it must be shown for runs
    /// from here, by the network's time. It needs nobody else's signature.
    Open { shows: Box<Proposal> },
    /// A person in the team objects to a change that was shown. `proposal`
    /// is its hash. What the objection does is the agreement's to say. It
    /// stands while its author is a person in the team and has not
    /// withdrawn it.
    Object { proposal: String },
    /// Whoever objected withdraws it. `proposal` is the change's hash.
    Withdraw { proposal: String },
    /// The day a rule holds until has come ([`crate::End`]): from here the
    /// rule is what the agreement says it is afterwards. Any person in the
    /// team places it, once that moment has passed by the network's time
    /// for this change; nothing is counted. `rule` is the rule's name in
    /// the agreement, `agreement` the version it is said under.
    Ended { rule: String, agreement: String },
    /// A person asks that the agreement be looked at again
    /// ([`crate::Look`]). Each person asks once, alone. It changes no rule:
    /// when as many ask as the agreement says, the agreement is marked.
    /// `rule` is what is asked about: the agreement as a whole.
    AskAgain { rule: String, agreement: String },
    /// Those who may change the agreement say they looked at it again and
    /// leave it as it is, once enough have asked. Counted as changing the
    /// agreement is, every person's signature included where a new
    /// agreement takes that, so nobody puts the asks of many aside alone.
    /// The asks and the mark are cleared.
    Looked { rule: String, agreement: String },
    /// Devices of whoever proposes it are off: lost, stolen, or no longer
    /// theirs. Signed with the key from their recovery phrase alone
    /// ([`crate::devices_off_text`]), which no device holds, and placed by
    /// anyone in the team. What such a device signed counts only as far as
    /// its owner stood behind it or somebody else vouched for it.
    DevicesOff {
        /// The statement, the same one everywhere they use their identity.
        off: DevicesOff,
        /// The key from their recovery phrase: the one the team knows them by.
        phrase_key: [u8; 32],
        /// The key that what is meant for them alone is sealed to from now on.
        mail_key: [u8; 32],
        /// The last change of the team they stand behind, by its number and
        /// hash: 0 and the team's id where there is none.
        after_number: u64,
        after: String,
        /// The phrase's key's signature, in hex.
        signed: String,
    },
}

impl Act {
    pub fn name(&self) -> &'static str {
        match self {
            Act::Add { .. } => "add",
            Act::Remove { .. } => "remove",
            Act::Leave => "leave",
            Act::GiveRole { .. } => "give_role",
            Act::TakeRole { .. } => "take_role",
            Act::ChangeAgreement { .. } => "change_agreement",
            Act::EndTeam => "end_team",
            Act::PauseAi { .. } => "pause_ai",
            Act::ResumeAi { .. } => "resume_ai",
            Act::PauseTool { .. } => "pause_tool",
            Act::ResumeTool { .. } => "resume_tool",
            Act::StandingYes { .. } => "standing_yes",
            Act::EndStandingYes { .. } => "end_standing_yes",
            Act::RenewAi { .. } => "renew_ai",
            Act::RenewRole { .. } => "renew_role",
            Act::EndTerm { .. } => "end_term",
            Act::RenewMember { .. } => "renew_member",
            Act::EndMember { .. } => "end_member",
            Act::Suspend { .. } => "suspend",
            Act::Unsuspend { .. } => "unsuspend",
            Act::Notice { .. } => "notice",
            Act::NoticeBack { .. } => "notice_back",
            Act::Happened { .. } => "happened",
            Act::ReplaceStart { .. } => "replace_start",
            Act::ReplaceCancel { .. } => "replace_cancel",
            Act::Back => "back",
            Act::OpenLink { .. } => "open_link",
            Act::EndLink { .. } => "end_link",
            Act::Join { .. } => "join",
            Act::ReplaceFinish { .. } => "replace_finish",
            Act::TakeBack { .. } => "take_back",
            Act::SignFor { .. } => "sign_for",
            Act::Open { .. } => "open",
            Act::Object { .. } => "object",
            Act::Withdraw { .. } => "withdraw",
            Act::Ended { .. } => "ended",
            Act::AskAgain { .. } => "ask_again",
            Act::Looked { .. } => "looked",
            Act::DevicesOff { .. } => "devices_off",
        }
    }

    /// True for the kinds of change a team may ask to be shown first, and
    /// that can be objected to: those that hand out trust. Nothing that
    /// takes trust away is among them (a removal the agreement gives
    /// notice of is shown too, by its own rule, and is not objected to), nor replacing someone who cannot
    /// act. A new version of the agreement that only takes powers away is
    /// left out where the change is applied.
    pub fn hands_out_trust(&self) -> bool {
        matches!(self, Act::Add { .. } | Act::OpenLink { .. } | Act::GiveRole { .. } | Act::RenewRole { .. } | Act::RenewMember { .. } | Act::ChangeAgreement { .. } | Act::EndTeam | Act::SignFor { .. })
    }

    /// True for a change that takes trust away. When two changes are placed
    /// at the same point of the history, one of these goes first: so an
    /// invite taken back at the moment it is accepted is taken back.
    pub fn reduces_trust(&self) -> bool {
        matches!(self, Act::Remove { .. } | Act::Leave | Act::TakeRole { .. } | Act::EndTerm { .. } | Act::EndMember { .. } | Act::Suspend { .. } | Act::PauseAi { .. } | Act::PauseTool { .. } | Act::EndStandingYes { .. } | Act::ReplaceCancel { .. } | Act::TakeBack { .. } | Act::Object { .. } | Act::EndLink { .. } | Act::DevicesOff { .. })
    }
}

/// A proposed change. Its hash is what people sign.
#[derive(Clone, Debug, PartialEq)]
pub struct Proposal {
    /// The team: the hash of its founding agreement.
    pub team: String,
    pub act: Act,
    /// The identity that proposes it.
    pub by: String,
    /// The proposer's own time, Unix milliseconds.
    pub at: u64,
    /// No signature dated after this completes it.
    pub open_until: Option<u64>,
    /// The proposer's own words: why.
    pub note: Option<String>,
    /// The name of the program the proposer used to write it, when it was
    /// not written in their Vault. The change is still theirs: a program
    /// is a person's tool and never a member.
    pub using: Option<String>,
    /// What the change rests on, when it rests on something outside the
    /// signatures: a section of the agreement, or the result of a vote, by
    /// its name or hash. Recorded and shown; this version checks nothing
    /// of it.
    pub rests_on: Option<String>,
}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_did(text: &str) -> bool {
    format::did_key(text).is_some()
}

/// The members of an object, with nothing else in it.
fn members<'a>(value: &'a Value, what: &str, allowed: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let map = value.as_object().ok_or(format!("{what} is not an object"))?;
    match map.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(format!("{what} holds \"{key}\", which is not part of it")),
        None => Ok(map),
    }
}

fn text<'a>(map: &'a Map<String, Value>, key: &str, what: &str) -> Result<&'a str, String> {
    map.get(key).and_then(Value::as_str).ok_or(format!("{what} has no {key}"))
}

fn did(map: &Map<String, Value>, key: &str, what: &str) -> Result<String, String> {
    Some(text(map, key, what)?).filter(|did| is_did(did)).map(str::to_string).ok_or(format!("{what}: {key} is not a Flowsta identity"))
}

fn hash_of(map: &Map<String, Value>, key: &str, what: &str) -> Result<String, String> {
    Some(text(map, key, what)?).filter(|hash| is_hash(hash)).map(str::to_string).ok_or(format!("{what}: {key} is not a hash (64 characters, 0-9 and a-f)"))
}

fn whole(map: &Map<String, Value>, key: &str, what: &str) -> Result<u64, String> {
    map.get(key).and_then(Value::as_u64).ok_or(format!("{what}: {key} is not a whole number"))
}

fn maybe<T>(map: &Map<String, Value>, key: &str, read: impl FnOnce() -> Result<T, String>) -> Result<Option<T>, String> {
    if map.contains_key(key) { read().map(Some) } else { Ok(None) }
}

impl crate::record::Asked {
    /// The ask as any program writes and reads it.
    pub fn to_value(&self) -> Value {
        json!({ "format": ASK_FORMAT, "team": self.team, "since": self.since, "power": self.power, "request": self.request, "signed": self.signed.to_value() })
    }

    pub fn from_value(value: &Value) -> Result<Self, String> {
        let what = "An ask";
        let map = members(value, what, &["format", "team", "since", "power", "request", "signed"])?;
        if text(map, "format", what)? != ASK_FORMAT {
            return Err(format!("{what} is not in the format {ASK_FORMAT}"));
        }
        let power = Some(text(map, "power", what)?).filter(|power| crate::rules::is_app_power(power)).ok_or(format!("{what} names no power of an app's own"))?.to_string();
        Ok(Self { team: hash_of(map, "team", what)?, since: hash_of(map, "since", what)?, power, request: hash_of(map, "request", what)?, signed: Signature::from_value(map.get("signed").unwrap_or(&Value::Null))? })
    }
}

impl crate::record::Yes {
    /// The yes as any program writes and reads it.
    pub fn to_value(&self) -> Value {
        json!({ "format": YES_FORMAT, "ask": self.ask, "emergency": self.emergency, "signed": self.signed.to_value() })
    }

    pub fn from_value(value: &Value) -> Result<Self, String> {
        let what = "A yes";
        let map = members(value, what, &["format", "ask", "emergency", "signed"])?;
        if text(map, "format", what)? != YES_FORMAT {
            return Err(format!("{what} is not in the format {YES_FORMAT}"));
        }
        let emergency = map.get("emergency").and_then(Value::as_bool).ok_or(format!("{what}: emergency is true or false"))?;
        Ok(Self { ask: hash_of(map, "ask", what)?, emergency, signed: Signature::from_value(map.get("signed").unwrap_or(&Value::Null))? })
    }
}

impl Proposal {
    pub fn to_value(&self) -> Value {
        let mut act = Map::new();
        act.insert("act".into(), json!(self.act.name()));
        match &self.act {
            Act::Add { member, kind, roles, answers_to, answers_to_role, until, agreement } => {
                act.insert("member".into(), json!(member));
                act.insert("agreement".into(), json!(agreement));
                act.insert("kind".into(), json!(kind.as_str()));
                act.insert("roles".into(), json!(roles));
                if let Some(answers_to) = answers_to {
                    act.insert("answers_to".into(), json!(answers_to));
                }
                if let Some(answers_to_role) = answers_to_role {
                    act.insert("answers_to_role".into(), json!(answers_to_role));
                }
                if let Some(until) = until {
                    act.insert("until".into(), json!(until));
                }
            }
            Act::Remove { member } => {
                act.insert("member".into(), json!(member));
            }
            Act::GiveRole { member, role, agreement } => {
                act.insert("member".into(), json!(member));
                act.insert("role".into(), json!(role));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::TakeRole { member, role } => {
                act.insert("member".into(), json!(member));
                act.insert("role".into(), json!(role));
            }
            Act::ChangeAgreement { document, stage } => {
                act.insert("document".into(), document.clone());
                if let Some(stage) = stage {
                    act.insert("stage".into(), json!(stage));
                }
            }
            Act::PauseAi { ai } => {
                act.insert("ai".into(), json!(ai));
            }
            Act::ResumeAi { ai, since } => {
                act.insert("ai".into(), json!(ai));
                act.insert("since".into(), json!(since));
            }
            Act::PauseTool { tool } => {
                act.insert("tool".into(), json!(tool));
            }
            Act::ResumeTool { tool, since } => {
                act.insert("tool".into(), json!(tool));
                act.insert("since".into(), json!(since));
            }
            Act::StandingYes { member, power, until, since } => {
                act.insert("member".into(), json!(member));
                act.insert("power".into(), json!(power));
                act.insert("until".into(), json!(until));
                act.insert("since".into(), json!(since));
            }
            Act::EndStandingYes { member, power } => {
                act.insert("member".into(), json!(member));
                act.insert("power".into(), json!(power));
            }
            Act::RenewAi { ai, until, agreement } => {
                act.insert("ai".into(), json!(ai));
                act.insert("until".into(), json!(until));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::RenewMember { member, until, agreement } => {
                act.insert("member".into(), json!(member));
                if let Some(until) = until {
                    act.insert("until".into(), json!(until));
                }
                act.insert("agreement".into(), json!(agreement));
            }
            Act::EndMember { member, agreement } | Act::Suspend { member, agreement } | Act::Unsuspend { member, agreement } => {
                act.insert("member".into(), json!(member));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::RenewRole { member, role, agreement } | Act::EndTerm { member, role, agreement } => {
                act.insert("member".into(), json!(member));
                act.insert("role".into(), json!(role));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::Happened { event, agreement } => {
                act.insert("event".into(), json!(event));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::ReplaceStart { who, takes, agreement } => {
                act.insert("who".into(), json!(who));
                if let Some(takes) = takes {
                    act.insert("takes".into(), json!(takes));
                }
                act.insert("agreement".into(), json!(agreement));
            }
            Act::ReplaceCancel { start } | Act::ReplaceFinish { start } => {
                act.insert("start".into(), json!(start));
            }
            Act::TakeBack { proposal } | Act::Object { proposal } | Act::Withdraw { proposal } => {
                act.insert("proposal".into(), json!(proposal));
            }
            Act::Open { shows } => {
                act.insert("shows".into(), shows.to_value());
            }
            Act::Ended { rule, agreement } | Act::AskAgain { rule, agreement } | Act::Looked { rule, agreement } => {
                act.insert("rule".into(), json!(rule));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::SignFor { agreement, does } => {
                act.insert("agreement".into(), json!(agreement));
                act.insert("does".into(), json!(does.as_str()));
            }
            Act::OpenLink { key, until, agreement } => {
                act.insert("key".into(), json!(key));
                act.insert("until".into(), json!(until));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::EndLink { key } => {
                act.insert("key".into(), json!(key));
            }
            Act::Join { key, signed, agreement } => {
                act.insert("key".into(), json!(key));
                act.insert("signed".into(), json!(signed));
                act.insert("agreement".into(), json!(agreement));
            }
            Act::Leave | Act::EndTeam | Act::Back => {}
            Act::DevicesOff { off, phrase_key, mail_key, after_number, after, signed } => {
                act.insert("phrase_key".into(), json!(hex::encode(phrase_key)));
                act.insert("devices_off".into(), serde_json::to_value(off).unwrap_or(Value::Null));
                act.insert("mail_key".into(), json!(hex::encode(mail_key)));
                act.insert("after_number".into(), json!(after_number));
                act.insert("after".into(), json!(after));
                act.insert("signed".into(), json!(signed));
            }
            Act::Notice { agreement } | Act::NoticeBack { agreement } => {
                act.insert("agreement".into(), json!(agreement));
            }
        }
        let mut out = Map::new();
        out.insert("format".into(), json!(CHANGE_FORMAT));
        out.insert("team".into(), json!(self.team));
        out.insert("change".into(), Value::Object(act));
        out.insert("by".into(), json!(self.by));
        out.insert("at".into(), json!(self.at));
        if let Some(open_until) = self.open_until {
            out.insert("open_until".into(), json!(open_until));
        }
        if let Some(note) = &self.note {
            out.insert("note".into(), json!(note));
        }
        if let Some(using) = &self.using {
            out.insert("using".into(), json!(using));
        }
        if let Some(rests_on) = &self.rests_on {
            out.insert("rests_on".into(), json!(rests_on));
        }
        Value::Object(out)
    }

    /// Reads a proposal. Anything the format does not have is refused, so a
    /// proposal that reads has one hash.
    pub fn from_value(value: &Value) -> Result<Proposal, String> {
        let what = "The change";
        let map = members(value, what, &["format", "team", "change", "by", "at", "open_until", "note", "using", "rests_on"])?;
        if text(map, "format", what)? != CHANGE_FORMAT {
            return Err(format!("{what} is not in the format {CHANGE_FORMAT}"));
        }
        let change = map.get("change").ok_or(format!("{what} does not say what it changes"))?;
        let name = change.get("act").and_then(Value::as_str).unwrap_or("");
        let fields = |allowed: &[&str]| members(change, what, &[&["act"], allowed].concat());
        let role = |c: &Map<String, Value>, key: &str| Some(text(c, key, what)?).filter(|role| !role.is_empty()).map(str::to_string).ok_or(format!("{what}: {key} is not the name of a role"));
        // One or more roles, each once, in the order written.
        let roles = |c: &Map<String, Value>| -> Result<Vec<String>, String> {
            let list = c.get("roles").and_then(Value::as_array).filter(|list| !list.is_empty() && list.len() <= MAX_ROLES_HELD).ok_or(format!("{what}: roles is a list of 1 to {MAX_ROLES_HELD} role names"))?;
            let mut found: Vec<String> = Vec::new();
            for item in list {
                match item.as_str().filter(|role| !role.is_empty()) {
                    Some(role) if found.iter().any(|have| have == role) => return Err(format!("{what}: roles lists {role} twice")),
                    Some(role) => found.push(role.to_string()),
                    None => return Err(format!("{what}: roles is a list of role names")),
                }
            }
            Ok(found)
        };
        let act = match name {
            "add" => {
                let c = fields(&["member", "kind", "roles", "answers_to", "answers_to_role", "until", "agreement"])?;
                let kind = match text(c, "kind", what)? {
                    "person" => Kind::Person,
                    "ai" => Kind::Ai,
                    "keeper" => Kind::Keeper,
                    _ => return Err(format!("{what}: kind is \"person\", \"ai\" or \"keeper\"")),
                };
                // A computer that keeps copies holds no role: its list is there and empty.
                let held = if kind == Kind::Keeper {
                    if ["answers_to", "answers_to_role", "until"].iter().any(|key| c.contains_key(*key)) {
                        return Err(format!("{what}: a computer that keeps copies answers to nobody and has no end date"));
                    }
                    match c.get("roles").and_then(Value::as_array) {
                        Some(list) if list.is_empty() => Vec::new(),
                        _ => return Err(format!("{what}: a computer that keeps copies holds no role, so roles is an empty list")),
                    }
                } else {
                    roles(c)?
                };
                Act::Add {
                    member: did(c, "member", what)?,
                    kind,
                    roles: held,
                    answers_to: maybe(c, "answers_to", || did(c, "answers_to", what))?,
                    answers_to_role: maybe(c, "answers_to_role", || role(c, "answers_to_role"))?,
                    until: maybe(c, "until", || whole(c, "until", what))?,
                    agreement: hash_of(c, "agreement", what)?,
                }
            }
            "remove" => Act::Remove { member: did(fields(&["member"])?, "member", what)? },
            "leave" => fields(&[]).map(|_| Act::Leave)?,
            "back" => fields(&[]).map(|_| Act::Back)?,
            "devices_off" => {
                let c = fields(&["devices_off", "phrase_key", "mail_key", "after_number", "after", "signed"])?;
                Act::DevicesOff {
                    off: c.get("devices_off").and_then(|off| serde_json::from_value(off.clone()).ok()).ok_or(format!("{what}: devices_off does not read"))?,
                    phrase_key: c.get("phrase_key").and_then(crate::keys::key_from).ok_or(format!("{what}: phrase_key is not a key (64 characters, 0-9 and a-f)"))?,
                    mail_key: c.get("mail_key").and_then(crate::keys::key_from).ok_or(format!("{what}: mail_key is not a key (64 characters, 0-9 and a-f)"))?,
                    after_number: whole(c, "after_number", what)?,
                    after: hash_of(c, "after", what)?,
                    signed: Some(text(c, "signed", what)?).filter(|signed| signed.len() == 128 && signed.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).map(str::to_string).ok_or(format!("{what}: signed is not a signature (128 characters, 0-9 and a-f)"))?,
                }
            }
            "open_link" => {
                let c = fields(&["key", "until", "agreement"])?;
                Act::OpenLink { key: hash_of(c, "key", what)?, until: whole(c, "until", what)?, agreement: hash_of(c, "agreement", what)? }
            }
            "end_link" => Act::EndLink { key: hash_of(fields(&["key"])?, "key", what)? },
            "join" => {
                let c = fields(&["key", "signed", "agreement"])?;
                let signed = Some(text(c, "signed", what)?).filter(|signed| signed.len() == 128 && signed.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).ok_or(format!("{what}: signed is not a signature (128 characters, 0-9 and a-f)"))?;
                Act::Join { key: hash_of(c, "key", what)?, signed: signed.to_string(), agreement: hash_of(c, "agreement", what)? }
            }
            "give_role" => {
                let c = fields(&["member", "role", "agreement"])?;
                Act::GiveRole { member: did(c, "member", what)?, role: role(c, "role")?, agreement: hash_of(c, "agreement", what)? }
            }
            "renew_role" | "end_term" => {
                let c = fields(&["member", "role", "agreement"])?;
                let (member, role, agreement) = (did(c, "member", what)?, role(c, "role")?, hash_of(c, "agreement", what)?);
                if name == "renew_role" { Act::RenewRole { member, role, agreement } } else { Act::EndTerm { member, role, agreement } }
            }
            "take_role" => {
                let c = fields(&["member", "role"])?;
                Act::TakeRole { member: did(c, "member", what)?, role: role(c, "role")? }
            }
            "change_agreement" => {
                let c = fields(&["document", "stage"])?;
                Act::ChangeAgreement { document: c.get("document").filter(|d| d.is_object()).cloned().ok_or(format!("{what} carries no agreement"))?, stage: maybe(c, "stage", || text(c, "stage", what).map(str::to_string))? }
            }
            "end_team" => fields(&[]).map(|_| Act::EndTeam)?,
            "pause_ai" => Act::PauseAi { ai: did(fields(&["ai"])?, "ai", what)? },
            "resume_ai" => {
                let c = fields(&["ai", "since"])?;
                Act::ResumeAi { ai: did(c, "ai", what)?, since: hash_of(c, "since", what)? }
            }
            "pause_tool" | "resume_tool" => {
                let c = fields(if name == "pause_tool" { &["tool"] } else { &["tool", "since"] })?;
                let tool = c.get("tool").and_then(Value::as_str).filter(|tool| crate::rules::is_tool(tool)).ok_or(format!("{what} names no tool (\"app:<the app's id>\" or \"app:<the app's id>:<the tool's id>\")"))?.to_string();
                if name == "pause_tool" { Act::PauseTool { tool } } else { Act::ResumeTool { tool, since: hash_of(c, "since", what)? } }
            }
            "standing_yes" | "end_standing_yes" => {
                let c = fields(if name == "standing_yes" { &["member", "power", "until", "since"] } else { &["member", "power"] })?;
                let power = c.get("power").and_then(Value::as_str).filter(|power| crate::rules::is_app_power(power)).ok_or(format!("{what} names no power of an app's own"))?.to_string();
                let member = did(c, "member", what)?;
                if name == "standing_yes" { Act::StandingYes { member, power, until: whole(c, "until", what)?, since: hash_of(c, "since", what)? } } else { Act::EndStandingYes { member, power } }
            }
            "renew_member" => {
                let c = fields(&["member", "until", "agreement"])?;
                let until = if c.contains_key("until") { Some(whole(c, "until", what)?) } else { None };
                Act::RenewMember { member: did(c, "member", what)?, until, agreement: hash_of(c, "agreement", what)? }
            }
            "notice" | "notice_back" => {
                let agreement = hash_of(fields(&["agreement"])?, "agreement", what)?;
                if name == "notice" { Act::Notice { agreement } } else { Act::NoticeBack { agreement } }
            }
            "suspend" | "unsuspend" => {
                let c = fields(&["member", "agreement"])?;
                let (member, agreement) = (did(c, "member", what)?, hash_of(c, "agreement", what)?);
                if name == "suspend" { Act::Suspend { member, agreement } } else { Act::Unsuspend { member, agreement } }
            }
            "end_member" => {
                let c = fields(&["member", "agreement"])?;
                Act::EndMember { member: did(c, "member", what)?, agreement: hash_of(c, "agreement", what)? }
            }
            "renew_ai" => {
                let c = fields(&["ai", "until", "agreement"])?;
                Act::RenewAi { ai: did(c, "ai", what)?, until: whole(c, "until", what)?, agreement: hash_of(c, "agreement", what)? }
            }
            "happened" => {
                let c = fields(&["event", "agreement"])?;
                Act::Happened { agreement: hash_of(c, "agreement", what)?, event: c.get("event").and_then(Value::as_str).filter(|id| (1..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')).ok_or(format!("{what} names no later stage of the agreement"))?.to_string() }
            }
            "replace_start" => {
                let c = fields(&["who", "takes", "agreement"])?;
                Act::ReplaceStart { who: did(c, "who", what)?, takes: maybe(c, "takes", || did(c, "takes", what))?, agreement: hash_of(c, "agreement", what)? }
            }
            "replace_cancel" => Act::ReplaceCancel { start: hash_of(fields(&["start"])?, "start", what)? },
            "replace_finish" => Act::ReplaceFinish { start: hash_of(fields(&["start"])?, "start", what)? },
            "take_back" => Act::TakeBack { proposal: hash_of(fields(&["proposal"])?, "proposal", what)? },
            "ended" | "ask_again" | "looked" => {
                let c = fields(&["rule", "agreement"])?;
                let rule = c.get("rule").and_then(Value::as_str).filter(|id| (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')).ok_or(format!("{what}: rule is not the name of a rule (1 to 64 of a-z, 0-9, _ and .)"))?.to_string();
                let agreement = hash_of(c, "agreement", what)?;
                match name {
                    "ended" => Act::Ended { rule, agreement },
                    "ask_again" => Act::AskAgain { rule, agreement },
                    _ => Act::Looked { rule, agreement },
                }
            }
            "object" => Act::Object { proposal: hash_of(fields(&["proposal"])?, "proposal", what)? },
            "withdraw" => Act::Withdraw { proposal: hash_of(fields(&["proposal"])?, "proposal", what)? },
            "open" => {
                let shown = fields(&["shows"])?.get("shows").ok_or(format!("{what} shows nothing"))?;
                // Said before reading it, so a showing inside a showing is never read down.
                if !["add", "open_link", "give_role", "renew_role", "renew_member", "change_agreement", "end_team", "sign_for", "remove"].contains(&shown["change"]["act"].as_str().unwrap_or("")) {
                    return Err(format!("{what}: only a change that adds someone or keeps them longer, opens a link to join with, gives a role or keeps it longer, changes the agreement, ends the team or signs for it, or the removal of a person where the agreement gives notice of one or names who settles a tie, is shown to the team first"));
                }
                let shows = Proposal::from_value(shown).map_err(|why| format!("{what} shows a change that does not read: {why}"))?;
                if !shows.act.hands_out_trust() && !matches!(shows.act, Act::Remove { .. }) {
                    return Err(format!("{what}: only a change that adds someone or keeps them longer, opens a link to join with, gives a role or keeps it longer, changes the agreement, ends the team or signs for it, or the removal of a person where the agreement gives notice of one or names who settles a tie, is shown to the team first"));
                }
                Act::Open { shows: Box::new(shows) }
            }
            "sign_for" => {
                let c = fields(&["agreement", "does"])?;
                let does = format::Act::parse(text(c, "does", what)?).filter(|does| TEAM_ACTS.contains(does)).ok_or(format!("{what}: what a team does with an agreement is one of: {}", TEAM_ACTS.map(format::Act::as_str).join(", ")))?;
                Act::SignFor { agreement: hash_of(c, "agreement", what)?, does }
            }
            _ => return Err(format!("{what} is of a kind this version does not know")),
        };
        let note = maybe(map, "note", || text(map, "note", what).map(str::to_string))?;
        if let Some(problem) = note.as_deref().and_then(|note| format::text_problem(note, MAX_NOTE, true)) {
            return Err(format!("{what}: its note {problem}"));
        }
        let using = maybe(map, "using", || text(map, "using", what).map(str::to_string))?;
        if let Some(problem) = using.as_deref().and_then(|using| format::text_problem(using, MAX_PROGRAM_NAME, false)) {
            return Err(format!("{what}: the name of the program {problem}"));
        }
        let rests_on = maybe(map, "rests_on", || text(map, "rests_on", what).map(str::to_string))?;
        if let Some(problem) = rests_on.as_deref().and_then(|rests_on| format::text_problem(rests_on, MAX_RESTS_ON, false)) {
            return Err(format!("{what}: what it rests on {problem}"));
        }
        Ok(Proposal { team: hash_of(map, "team", what)?, act, by: did(map, "by", what)?, at: whole(map, "at", what)?, open_until: maybe(map, "open_until", || whole(map, "open_until", what))?, note, using, rests_on })
    }

    /// SHA-256 of the proposal's canonical JSON, in hex.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(format::canonical_json(&self.to_value()).as_bytes()))
    }
}

/// A signature, made with one of a person's devices, which shows its
/// certificate, or with an AI's own key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub signer: String,
    /// The signer's own time, Unix milliseconds.
    pub at: u64,
    pub device_key: Option<[u8; 32]>,
    pub certificate: Option<DeviceCertificate>,
    /// The keys the signer names, on the change that brings them into the
    /// team, and on each they sign from outside because its agreement names
    /// them ([`crate::State::names_keys`]); nowhere else. The signature is
    /// then over [`accept_text`].
    pub keys: Option<PersonKeys>,
    pub signature: Vec<u8>,
}

impl Signature {
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("signer".into(), json!(self.signer));
        out.insert("at".into(), json!(self.at));
        if let Some(key) = &self.device_key {
            out.insert("device_key".into(), json!(hex::encode(key)));
        }
        if let Some(certificate) = &self.certificate {
            out.insert("certificate".into(), serde_json::to_value(certificate).unwrap_or(Value::Null));
        }
        if let Some(keys) = &self.keys {
            out.insert("keys".into(), keys.to_value());
        }
        out.insert("signature".into(), json!(hex::encode(&self.signature)));
        Value::Object(out)
    }

    pub fn from_value(value: &Value) -> Result<Signature, String> {
        let what = "A signature";
        let map = members(value, what, &["signer", "at", "device_key", "certificate", "keys", "signature"])?;
        let bytes = |key: &str| hex::decode(text(map, key, what)?).map_err(|_| format!("{what}: {key} is not hex"));
        let device_key = maybe(map, "device_key", || bytes("device_key")?.try_into().map_err(|_| format!("{what}: device_key is not a key")))?;
        let certificate = maybe(map, "certificate", || serde_json::from_value(map["certificate"].clone()).map_err(|_| format!("{what}: its certificate does not read")))?;
        let keys = maybe(map, "keys", || PersonKeys::from_value(&map["keys"]).map_err(|why| format!("{what}: its keys {why}")))?;
        Ok(Signature { signer: did(map, "signer", what)?, at: whole(map, "at", what)?, device_key, certificate, keys, signature: bytes("signature")? })
    }

    /// What this signature is over when it agrees to a change: with keys
    /// named, [`accept_text`], and without, [`sign_text`].
    pub fn agreed_text(&self, team: &str, proposal: &str) -> String {
        match &self.keys {
            Some(keys) => accept_text(team, proposal, keys, &self.signer, self.at),
            None => sign_text(team, proposal, &self.signer, self.at),
        }
    }

    /// Checks that a device of the person made this signature over
    /// `payload`, by what a team knows of their keys: not the identity's key
    /// alone, a certificate that leads to their recovery phrase's key, and no
    /// device of theirs that is off.
    pub fn by_device_of(&self, payload: &str, keys: &KnownKeys) -> Result<(), String> {
        let identity = format::did_key(&self.signer).ok_or("the signer is not a Flowsta identity")?;
        let signer_key = self.device_key.unwrap_or(identity);
        let claim = Claim { identity: &identity, signer: &signer_key, payload: payload.as_bytes(), signature: &self.signature, certificate: self.certificate.as_ref(), needs: Capability::Sign, at_ms: self.at };
        verify_device(&claim, &keys.phrase_key, &keys.off).map_err(|why| format!("a signature does not hold: {why}"))
    }

    /// Whether this is a signature on a note that the key it names made, the
    /// certificate beside it being that key's. Says nothing of whether the
    /// certificate holds: two that pass here with one certificate are alike
    /// for [`crate::State::counts`]. So one with keys beside it does not
    /// pass: on a note nothing covers them, and anyone could add them.
    pub(crate) fn made_with_its_key(&self, payload: &str) -> bool {
        if self.keys.is_some() {
            return false;
        }
        let (Some(key), Some(certificate)) = (&self.device_key, &self.certificate) else { return false };
        certificate.device_key == *key && self.at.saturating_add(CLOCK_ALLOWANCE_MS) >= certificate.issued_at && signed_by(key, &self.signature, payload.as_bytes())
    }

    /// Checks that the signature is the signer's over `payload`: made with
    /// the identity's own key, or with a device whose certificate holds. For
    /// a reader without the team's history; in a team, a person's signature
    /// takes more ([`crate::State::counts`]).
    pub fn holds(&self, payload: &str, records: &impl Records) -> Result<(), String> {
        let identity = format::did_key(&self.signer).ok_or("the signer is not a Flowsta identity")?;
        let signer_key = self.device_key.unwrap_or(identity);
        let claim = Claim { identity: &identity, signer: &signer_key, payload: payload.as_bytes(), signature: &self.signature, certificate: self.certificate.as_ref(), needs: Capability::Sign, at_ms: self.at };
        verify(&claim, records).map(|_| ()).map_err(|why| format!("a signature does not hold: {why}"))
    }
}

/// What an invite's key is certified for: the change that adds one person
/// to a team, exactly as whoever invites wrote it, with the person not
/// named yet. It is the `install_id` of the key's certificate: `inv` and
/// the first 61 hex characters of SHA-256 over `flowsta-invite-add:v1:`
/// and the canonical JSON of the proposal with its `member` set to `""`.
/// `None` unless the change adds a person and says until when it is open.
/// Two invites written at the same millisecond with the same roles share
/// one; that is harmless, since such a key only shows who invited.
pub fn invite_scope(proposal: &Proposal) -> Option<String> {
    let Act::Add { kind: Kind::Person, .. } = &proposal.act else { return None };
    proposal.open_until?;
    let mut value = proposal.to_value();
    *value.get_mut("change")?.get_mut("member")? = json!("");
    Some(format!("inv{}", &hex::encode(Sha256::digest(format!("flowsta-invite-add:v1:{}", format::canonical_json(&value)).as_bytes()))[..61]))
}

impl Signature {
    /// The invite this signature was made for, when it is made with an
    /// invite's key: one certified by the signer for an invite and nothing
    /// else. What comes back is what the key was certified for.
    pub fn by_invite(&self) -> Option<&str> {
        let (certificate, key) = (self.certificate.as_ref()?, self.device_key?);
        (format::did_key(&self.signer) != Some(key) && certificate.capabilities == Capability::Invite.as_str()).then_some(certificate.install_id.as_str())
    }

    /// Checks the signature an invite came with, for the person invited
    /// to read before they answer. As [`Signature::holds`], and besides:
    /// the signature of whoever invites may be made with the key of an
    /// invite they sent, certified for that and nothing else, when the
    /// change is the one the key was certified for with one person named
    /// ([`invite_scope`]), that person is not the one inviting, and the
    /// signature is dated while the change was open. This shows who sent
    /// the invite and nothing more: a team's history ([`crate::apply`])
    /// takes no signature made with an invite's key, so a person joins
    /// only once whoever invited them has signed the change themselves.
    pub fn holds_on(&self, proposal: &Proposal, records: &impl Records) -> Result<(), String> {
        let payload = self.agreed_text(&proposal.team, &proposal.hash());
        let (Some(scope), Some(certificate), Some(key)) = (self.by_invite(), self.certificate.as_ref(), self.device_key) else { return self.holds(&payload, records) };
        let identity = format::did_key(&self.signer).ok_or("the signer is not a Flowsta identity")?;
        let Act::Add { member, .. } = &proposal.act else { return Err("a signature does not hold: an invite's key signs only the change that adds the person invited".into()) };
        if self.signer != proposal.by || format::did_key(member) == Some(identity) {
            return Err("a signature does not hold: an invite's key signs for whoever sent the invite, and adds someone else".into());
        }
        if invite_scope(proposal).as_deref() != Some(scope) {
            return Err("a signature does not hold: it is made with the key of an invite to something else".into());
        }
        if proposal.open_until.is_none_or(|until| self.at > until) || self.at.saturating_add(CLOCK_ALLOWANCE_MS) < proposal.at {
            return Err("a signature does not hold: made with an invite's key, it is dated outside the time the change was open".into());
        }
        let claim = Claim { identity: &identity, signer: &key, payload: payload.as_bytes(), signature: &self.signature, certificate: Some(certificate), needs: Capability::Invite, at_ms: self.at };
        verify(&claim, records).map(|_| ()).map_err(|why| format!("a signature does not hold: {why}"))
    }
}

/// What a person signs to agree to a change.
pub fn sign_text(team: &str, proposal: &str, signer: &str, at: u64) -> String {
    format!("{SIGN_LABEL}{team}:{proposal}:{signer}:{at}")
}

/// What a person signs to agree to a change that brings them into the team:
/// the change, and the keys they name with it.
pub fn accept_text(team: &str, proposal: &str, keys: &PersonKeys, signer: &str, at: u64) -> String {
    format!("{ACCEPT_LABEL}{team}:{proposal}:{}:{signer}:{at}", keys.hash())
}

/// What a team's link signs for one person to join through it: the
/// team, the link, the person, and the version of the agreement they
/// read. Whoever has the link makes this signature for themselves.
pub fn join_text(team: &str, key: &str, member: &str, agreement: &str) -> String {
    format!("{JOIN_LABEL}{team}:{key}:{member}:{agreement}")
}

/// What a member signs to place a change after `previous`, as number
/// `number`. `proposal` is what the change is placed as ([`placed_as`]).
pub fn place_text(team: &str, proposal: &str, previous: &str, number: u64, by: &str, at: u64) -> String {
    format!("{PLACE_LABEL}{team}:{proposal}:{previous}:{number}:{by}:{at}")
}

/// What a member's device signs to say the history stands at `head`.
pub fn head_text(team: &str, number: u64, head: &str, by: &str, at: u64) -> String {
    format!("{HEAD_LABEL}{team}:{number}:{head}:{by}:{at}")
}

/// What a member signs to ask to use `power` for exactly `request`: the
/// SHA-256, in hex, of what would run, as the app or the Vault words it.
/// `since` is [`crate::State::asks_from`] when they ask.
pub fn ask_text(team: &str, since: &str, power: &str, request: &str, by: &str, at: u64) -> String {
    format!("{ASK_LABEL}{team}:{since}:{power}:{request}:{by}:{at}")
}

/// What a person signs to say yes to an ask, named by its hash
/// ([`crate::Asked::hash`]). `emergency` is one person who may change the agreement saying yes alone.
pub fn yes_text(team: &str, ask: &str, emergency: bool, by: &str, at: u64) -> String {
    format!("{YES_LABEL}{team}:{ask}:{}:{by}:{at}", if emergency { "emergency" } else { "yes" })
}

/// The hash a change has once it is placed: what the next change names.
/// `proposal` is what it is placed as ([`placed_as`]).
pub fn entry_hash(proposal: &str, previous: &str, number: u64) -> String {
    hex::encode(Sha256::digest(format!("flowsta-team-entry:v1:{proposal}:{previous}:{number}").as_bytes()))
}

/// A change in a team's history: the proposal, the signatures that agree
/// to it, and where a member placed it.
///
/// Agreeing and placing are apart on purpose. A change that needs two of
/// three people may wait days for its second signature while the team's
/// history moves on; whoever completes it places it after the latest
/// change, and nobody signs twice.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub proposal: Proposal,
    pub signatures: Vec<Signature>,
    /// The hash of the change before this one; for a team's first change,
    /// the team's id.
    pub previous: String,
    /// 1 for a team's first change.
    pub number: u64,
    /// Who placed it, signing [`place_text`].
    pub placed: Signature,
}

impl Entry {
    pub fn hash(&self) -> String {
        entry_hash(&self.placed_as(), &self.previous, self.number)
    }

    /// What it is placed as ([`placed_as`]).
    pub fn placed_as(&self) -> String {
        placed_as(&self.proposal.hash(), &self.signatures)
    }

    pub fn to_value(&self) -> Value {
        json!({
            "proposal": self.proposal.to_value(),
            "signatures": self.signatures.iter().map(Signature::to_value).collect::<Vec<_>>(),
            "previous": self.previous,
            "number": self.number,
            "placed": self.placed.to_value(),
        })
    }

    pub fn from_value(value: &Value) -> Result<Entry, String> {
        let what = "A change in the history";
        let map = members(value, what, &["proposal", "signatures", "previous", "number", "placed"])?;
        let signatures = map.get("signatures").and_then(Value::as_array).ok_or(format!("{what} has no signatures"))?;
        Ok(Entry {
            proposal: Proposal::from_value(map.get("proposal").unwrap_or(&Value::Null))?,
            signatures: signatures.iter().map(Signature::from_value).collect::<Result<_, _>>()?,
            previous: hash_of(map, "previous", what)?,
            number: whole(map, "number", what)?,
            placed: Signature::from_value(map.get("placed").unwrap_or(&Value::Null))?,
        })
    }
}

/// What a person says of a proposed change, beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Says {
    Support,
    Concern,
    Objection,
}

impl Says {
    pub const ALL: [Says; 3] = [Says::Support, Says::Concern, Says::Objection];

    pub fn as_str(self) -> &'static str {
        match self {
            Says::Support => "support",
            Says::Concern => "concern",
            Says::Objection => "objection",
        }
    }

    pub fn parse(text: &str) -> Option<Says> {
        Says::ALL.into_iter().find(|says| says.as_str() == text)
    }
}

/// What a person signs for a signal. Their own words are in it by their
/// hash, so nobody puts other words beside the signature.
pub fn signal_text(team: &str, proposal: &str, says: Says, words: Option<&str>, by: &str, at: u64) -> String {
    let words = words.map(|words| hex::encode(Sha256::digest(words.as_bytes()))).unwrap_or_default();
    format!("{SIGNAL_LABEL}{team}:{proposal}:{}:{words}:{by}:{at}", says.as_str())
}

/// A person in the team says what they think of a proposed change:
/// support, a concern, or an objection, with up to
/// [`MAX_SIGNAL_WORDS`] of their own words. It is kept beside the
/// proposal and is in nobody's count: it signs nothing, changes nothing
/// in the team, and is not part of the team's history. An objection
/// that holds a change is [`Act::Object`], which is. A person's later
/// signal on the same change stands in place of their earlier one
/// ([`crate::signals`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Signal {
    pub team: String,
    /// The hash of the change it is about.
    pub proposal: String,
    pub says: Says,
    pub words: Option<String>,
    /// Signs [`signal_text`].
    pub signed: Signature,
}

impl Signal {
    pub fn to_value(&self) -> Value {
        let mut out = Map::new();
        out.insert("format".into(), json!(SIGNAL_FORMAT));
        out.insert("team".into(), json!(self.team));
        out.insert("proposal".into(), json!(self.proposal));
        out.insert("says".into(), json!(self.says.as_str()));
        if let Some(words) = &self.words {
            out.insert("words".into(), json!(words));
        }
        out.insert("signed".into(), self.signed.to_value());
        Value::Object(out)
    }

    pub fn from_value(value: &Value) -> Result<Signal, String> {
        let what = "A signal";
        let map = members(value, what, &["format", "team", "proposal", "says", "words", "signed"])?;
        if text(map, "format", what)? != SIGNAL_FORMAT {
            return Err(format!("{what} is not in the format {SIGNAL_FORMAT}"));
        }
        let says = Says::parse(text(map, "says", what)?).ok_or(format!("{what} says one of: support, concern, objection"))?;
        let words = maybe(map, "words", || text(map, "words", what).map(str::to_string))?;
        if let Some(problem) = words.as_deref().and_then(|words| format::text_problem(words, MAX_SIGNAL_WORDS, true)) {
            return Err(format!("{what}: its words {problem}"));
        }
        Ok(Signal { team: hash_of(map, "team", what)?, proposal: hash_of(map, "proposal", what)?, says, words, signed: Signature::from_value(map.get("signed").unwrap_or(&Value::Null))? })
    }

    /// Checks that the signal is its signer's, over these words. Whether
    /// the signer is in the team, and the device one that counts there, is
    /// [`crate::signals`]' to say.
    pub fn holds(&self, records: &impl Records) -> Result<(), String> {
        if self.signed.by_invite().is_some() {
            return Err("A signal is signed by the person, not with an invite's key.".into());
        }
        self.signed.holds(&self.text(), records)
    }

    /// What its signature is over.
    pub fn text(&self) -> String {
        signal_text(&self.team, &self.proposal, self.says, self.words.as_deref(), &self.signed.signer, self.signed.at)
    }
}
