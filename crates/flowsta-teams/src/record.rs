//! A team's history: its founding agreement and every change since, and
//! who is a member once they are all applied.

use crate::change::{ask_text, head_text, join_text, place_text, yes_text, Act, Entry, Kind, Signature};
use crate::cut::{Cuts, Hand};
use crate::keys::{keys_named, InTeam, KnownKeys};
use crate::rules::{TermLength, is_app_power, is_tool, rules, under, AskRule, How, IfSomeoneCannotAct, Later, May, Objection, Path, Rules, StageWords, Step, StepOf, ThoseWhoAnswer, When, WhoMayPause, COUNTED, MAX_LATER, MAX_MEMBERS};
use sha2::{Digest, Sha256};
use flowsta_agreements as format;
use flowsta_certificates::{Records, CLOCK_ALLOWANCE_MS};
use format::{Needed, Share};
use serde_json::Value;

pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;
pub const HOUR_MS: u64 = 60 * 60 * 1000;
/// How long a membership shown to a website or a server is good for.
pub const SHOWN_FOR_MS: u64 = DAY_MS;

/// An AI that was stopped from acting in the team, or a tool that was
/// stopped from being used in it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Paused {
    pub by: String,
    pub why: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub did: String,
    pub kind: Kind,
    /// The roles they hold: one or more, sorted, each once. They may do
    /// whatever any of them allows.
    pub roles: Vec<String>,
    /// A person's own AI, helping in the team: the person who answers for
    /// it. It leaves when they do.
    pub answers_to: Option<String>,
    /// The team's AI: the role whose holders answer for it. It stays when
    /// one of them leaves, and does not act while nobody holds the role.
    pub answers_to_role: Option<String>,
    /// When the membership ends unless it is renewed: always set for an
    /// AI, and set for a person who is in the team until a day.
    pub until: Option<u64>,
    pub paused: Option<Paused>,
    /// The number of the change that added them; 0 for the people who
    /// started the team.
    pub since: u64,
    /// A person the team marked away after the wait for someone who can
    /// no longer take part: the number of the change that did. They are
    /// in the team and keep their roles in name, are counted in nothing
    /// and sign nothing that is counted, until they say they are back
    /// ([`Act::Back`]).
    pub away: Option<u64>,
    /// The number of the last change they placed in the history
    /// themselves; 0 for someone who has placed none. A signature of
    /// theirs that someone else places later does not move it.
    pub last: u64,
}

/// A link the team opened for anyone to join through ([`Act::OpenLink`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// The link's public key, as the change that opened it wrote it.
    pub key: String,
    /// Nobody joins through it after this time.
    pub until: u64,
    /// The number of the change that opened it.
    pub opened: u64,
    pub by: String,
    /// How many times someone has joined through it.
    pub joined: u32,
}

/// How long a person's own joining through a link is open at most.
pub const JOIN_OPEN_MS: u64 = 7 * 86_400_000;
/// How many joinings one link takes in all before it has ended.
pub const MAX_JOINS_PER_LINK: u32 = 2 * MAX_MEMBERS as u32;

/// How many people who came in through a link a team holds at most at one time.
pub const MAX_BY_LINK: usize = MAX_MEMBERS / 2;

/// A yes that stands in place of a yes each time ([`Act::StandingYes`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Standing {
    pub member: String,
    pub power: String,
    /// When it begins: the time its proposer wrote on it. It counts for
    /// nothing before then, so one dated ahead is no longer than the
    /// agreement allows.
    pub from: u64,
    /// When it ends, Unix milliseconds.
    pub until: u64,
    /// The people whose yes it is.
    pub by: Vec<String>,
    /// The number of the change in the team's history.
    pub number: u64,
}

/// How a member holds a power of an app's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Held<'a> {
    /// No role of theirs holds it.
    No,
    /// They act, and the app records it.
    Do,
    /// Each use takes a yes, by any one of these rules: one for each role
    /// of theirs that holds it.
    Ask(Vec<&'a AskRule>),
}

/// A wait that has begun before someone who cannot act is replaced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Replacing {
    /// The hash of the proposal that began it.
    pub start: String,
    /// The hash of that change as placed: what its time from the network is found by.
    pub entry: String,
    pub who: String,
    pub takes: Option<String>,
    pub by: String,
    pub days: u32,
    /// Begun by the rest of the team, nobody else who runs it being
    /// left. It is finished the way it began, or not at all.
    pub rest: bool,
}

/// Something the team did with an agreement it is a party to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acted {
    /// The agreement's hash.
    pub agreement: String,
    pub does: format::Act,
    /// The time of the signature that completed it, by its signer's clock.
    pub at: u64,
    /// The number of the change in the team's history.
    pub number: u64,
}

/// Why a later stage of the agreement does not come yet, whatever its
/// event: the team as it stands could not go on under its rules.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Wait {
    /// Nobody in the team could do this under it: change the agreement or
    /// add a member, and remove someone or say who holds a role where
    /// the stage has a role for it.
    Nobody(May),
    /// Someone holds this role, and the stage does not have it.
    RoleHeld(String),
    /// The person it names to take over could change the agreement
    /// themselves under it.
    TakesOverFromThemselves(String),
    /// It names nobody to take over, while more than one person could
    /// change the agreement.
    NobodyTakesOver,
    /// It waits until this many more people hold this role
    /// ([`Later::first`]).
    TooFewHold { role: String, more: u32 },
}

impl std::fmt::Display for Wait {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Wait::Nobody(may) => write!(
                f,
                "Nobody in the team could {} then.",
                match may {
                    May::ChangeAgreement => "change the agreement",
                    May::AddMember => "add a member",
                    May::RemoveMember => "remove anyone",
                    May::GiveRole => "say who holds a role",
                    other => other.as_str(),
                }
            ),
            Wait::RoleHeld(role) => write!(f, "Someone holds the role {role}, which there is not then."),
            Wait::TakesOverFromThemselves(_) => write!(f, "The person named to take over could change the agreement themselves then."),
            Wait::TooFewHold { role, more } => write!(f, "{more} more {} to hold the role {role} first.", if *more == 1 { "person has" } else { "people have" }),
            Wait::NobodyTakesOver => write!(f, "Nobody is named to take over then, while more than one person could change the agreement."),
        }
    }
}

/// Where a team stands after some of its history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The team's id: the hash of its founding agreement. It never changes.
    pub team: String,
    pub rules: Rules,
    pub members: Vec<Member>,
    pub ended: bool,
    /// How many changes have been applied.
    pub number: u64,
    /// The hash of the last change applied; the team's id before any.
    pub head: String,
    pub replacing: Vec<Replacing>,
    /// What the team has done with agreements it is a party to.
    pub acted: Vec<Acted>,
    /// The tools nobody uses until they are resumed, each with who paused
    /// it and why ([`State::tool_paused`]).
    pub paused_tools: Vec<(String, Paused)>,
    /// The yeses that stand, each until its end or the next pause.
    pub standing: Vec<Standing>,
    /// The hash of the last change that paused or resumed an AI or a
    /// tool, changed the agreement, took a member or a role away, or
    /// ended a standing yes; the team's id before any. An ask and a
    /// standing yes name it: what was asked or agreed before such a
    /// change is put again after it. A person's Vault signs a yes, or a
    /// standing yes, only when what it names is this as the history
    /// stands ([`check_asked`], [`State::check_standing`]).
    pub asks_from: String,
    /// The later stages of the agreement that have come into force, in
    /// the order they did: each stage's name, and the hash of the change
    /// it came with (the team's id for one in force from the start). The
    /// last one's rules are [`State::rules`].
    pub happened: Vec<(String, String)>,
    /// The later stage whose event is there and that asks the team
    /// ([`Later::asks`]), and the hash of the change it came with. Its
    /// rules are not in force: a new version brings them, or leaves them
    /// out. It stays due until then, whoever leaves meanwhile. A version
    /// that changes the name alone, or only takes powers away, does not
    /// answer it: fewer people can pass those.
    pub due: Option<(String, String)>,
    /// The changes shown to the team that are not made yet, oldest first.
    pub shown: Vec<Shown>,
    /// The objections that stand: each a shown change's hash and the
    /// person who objects.
    pub objections: Vec<(String, String)>,
    /// The rules whose day has come since this version of the agreement
    /// began, each with the hash of the change that said so. Their
    /// values in [`State::rules`] are the ones the agreement gives for
    /// afterwards.
    pub rules_ended: Vec<(String, String)>,
    /// The links open for anyone to join through, oldest first.
    pub links: Vec<Link>,
    /// People the team removed: none of them comes back through a
    /// link. Being added by the team again takes them off it.
    pub turned_away: Vec<String>,
    /// People the team suspended ([`Act::Suspend`]): each is marked away
    /// too, and only the team lifts it.
    pub suspended: Vec<String>,
    /// People who said they will leave ([`Act::Notice`]), each with the
    /// hash of the change that said so: the agreement's days of notice
    /// are counted from its network time.
    pub notices: Vec<(String, String)>,
    /// Who asks that the agreement be looked at again: what is asked
    /// about and the person, in the order they asked. An ask counts while
    /// its author is a person in the team who may ask
    /// ([`State::asking_again`]).
    pub look_asks: Vec<(String, String)>,
    /// What is marked to be looked at again, with the hash of the ask
    /// that made it enough. Cleared by [`Act::Looked`] or a new agreement.
    pub to_look: Vec<(String, String)>,
    /// Each role each member holds, with the change that gave it: the
    /// time a role is held for is counted from the network's time for
    /// that change ([`State::term_ends`]).
    pub held: Vec<RoleHeld>,
    /// The keys of every person who started the team or joined it
    /// ([`crate::PersonKeys`]), also of those who left: someone who comes
    /// back is held to them. The same for someone outside the team who the
    /// agreement names to take over or to settle a tie, once they signed.
    pub keys: Vec<(String, KnownKeys)>,
    /// What people said of devices of theirs that are off, anywhere in what
    /// was placed ([`crate::Act::DevicesOff`]). The same at every point of a
    /// history that was read.
    pub(crate) cuts: std::sync::Arc<Cuts>,
    /// The proposals already applied, so none is applied twice.
    pub(crate) done: Vec<String>,
    /// Proposals taken back, each with who took it back.
    taken_back: Vec<(String, String)>,
    /// Where the agreement says the team ends once it has fewer people
    /// than a number for some days, and it has fewer now: the hash of
    /// the change since which it has, whose network time the days are
    /// counted from. `None` while it has enough.
    pub below_since: Option<String>,
    /// Set only while one change is being applied, where it is of a
    /// kind the agreement's tie-breaker settles: true once they signed
    /// it and it has been shown for the days that takes. Never set on a
    /// state handed back.
    pub(crate) tie: Option<Tie>,
}

/// How a tie over the change being applied stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tie {
    /// The tie-breaker has not signed, cannot act now, or the change
    /// has not been shown for its days.
    Waits,
    Settled,
    /// A removal shown too long ago to be settled.
    Expired,
}

/// A role a member holds, and since which change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleHeld {
    pub member: String,
    pub role: String,
    /// The hash of the change that gave the role, or renewed it, or put
    /// in place the term it is held for; the team's id for a role held
    /// from the start.
    pub entry: String,
}

/// A change shown to the team ([`Act::Open`]) and not made yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The hash of the change shown.
    pub proposal: String,
    /// The hash of the entry that showed it: the time it has been shown
    /// for is measured from the network's time for this entry. Empty
    /// once the agreement changed or a stage came: it is shown again
    /// under the rules that hold now, and the objections to it stand.
    pub entry: String,
    /// Who proposed it and showed it.
    pub by: String,
    /// For the removal of a person: the person it removes. Such a showing stays here after the time it can be made
    /// in has passed ([`REMOVAL_KEEPS_DAYS`]): a caller with a clock compares.
    pub removes: Option<String>,
    /// True for a removal shown as the notice the agreement gives of
    /// one, with its reason. False for one shown only so a tie over it
    /// can be settled: that showing is not notice.
    pub notice: bool,
}

/// The days a notice before leaving can be used for, once its own days are over.
pub const NOTICE_KEEPS_DAYS: u64 = 30;

/// The most changes one person has shown to the team and not yet made.
pub const MAX_SHOWN_EACH: usize = 10;

/// What stands between a change and its being made, beside the count:
/// see [`State::showing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Showing {
    /// Nothing: the agreement asks nothing of this change, or every
    /// person in the team has signed it.
    Free,
    /// The agreement says it is shown to the team first, and it has not been.
    NotShown,
    /// It is made once it has been shown for this many days, measured
    /// from the network's time for the entry `since`.
    Wait { since: String, days: u32 },
    /// These people object, and the agreement says it is not made while
    /// an objection stands.
    Stopped { by: Vec<String> },
}

/// What a member is in a team: the membership their Vault carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Membership {
    pub team: String,
    pub member: String,
    pub kind: Kind,
    pub roles: Vec<String>,
    /// What they may do now, through any of their roles. Empty for an AI
    /// that is not acting.
    pub may: Vec<May>,
    /// The powers of apps' own they may use now without asking
    /// (`app:proofpoll:vote`): those they hold to act on, and those held
    /// by asking that have a yes standing. One whose tool is paused is
    /// not among them.
    pub app_may: Vec<String>,
    /// The powers of apps' own they hold by asking: each use takes a yes
    /// ([`check_ask`]). One whose tool is paused is not among them.
    pub app_ask: Vec<String>,
    pub answers_to: Option<String>,
    pub answers_to_role: Option<String>,
    pub until: Option<u64>,
    /// An AI that is not acting: a person paused it, or it answers to a
    /// role that nobody holds at the moment.
    pub paused: bool,
    pub since: u64,
    /// A person the team marked away: in the team, counted in nothing
    /// until they say they are back. An app that counts people (a vote,
    /// a share of yeses) leaves them out.
    pub away: bool,
    /// They came in by themselves through a link the team opened, and
    /// hold no say in the team: nobody in it chose them. An app that
    /// counts people it trusts leaves them out, or says so.
    pub by_link: bool,
    /// A person the team suspended: in the team, taking no part until
    /// the team lifts it. They may read and may leave, nothing else.
    pub suspended: bool,
}

impl State {
    /// The days of notice the agreement asks of this person before they
    /// leave, if any: a person taking part in the team (not suspended,
    /// not marked away, not come in through a link) who holds one of
    /// the roles the rule names, or anyone where it names none.
    pub fn owes_notice(&self, did: &str) -> Option<u32> {
        let notice = self.rules.leave_notice.as_ref()?;
        let member = self.person(did).filter(|member| member.away.is_none() && !self.is_suspended(did))?;
        (notice.roles.is_empty() || member.roles.iter().any(|role| notice.roles.contains(role))).then_some(notice.days)
    }

    /// Checks that `by`, who owes `days` of notice, may go now: their
    /// notice has stood for its days and not longer than it keeps, by
    /// the network's time; or the people who could remove them signed.
    fn notice_stood(&self, by: &str, days: u32, agreed: &[String], sealed: &dyn Fn(&str) -> Option<u64>, entry: &str, doing: &str) -> Result<(), String> {
        if self.enough(&Act::Remove { member: by.to_string() }, agreed).is_ok() {
            return Ok(());
        }
        let Some((_, since)) = self.notices.iter().find(|(who, _)| who == by) else {
            return Err(format!("The team's agreement asks for {days} days of notice before you {doing}. Say you will leave; you can then {doing} after {days} days, or at once if the people who could remove you sign it."));
        };
        let (Some(began), Some(now)) = (sealed(since), sealed(entry)) else {
            return Err("How long notice has stood is measured by the network's time, and one of those times has not been found. If it stays so, say again that you will leave.".into());
        };
        let ready = began.saturating_add(u64::from(days) * DAY_MS);
        if now < ready {
            return Err(format!("Your notice has not stood for {days} days yet. You can {doing} at once if the people who could remove you sign it."));
        }
        if now > ready.saturating_add(NOTICE_KEEPS_DAYS * DAY_MS) {
            return Err(format!("Your notice could be used for {NOTICE_KEEPS_DAYS} days after its days were over, and that time has passed. Say again that you will leave."));
        }
        Ok(())
    }

    /// When someone who said they will leave can: the hash of the
    /// change that said so, whose network time the days count from, and
    /// the days the agreement asks of them now.
    pub fn notice_of(&self, did: &str) -> Option<(&str, u32)> {
        let (_, since) = self.notices.iter().find(|(who, _)| who == did)?;
        Some((since.as_str(), self.owes_notice(did)?))
    }

    /// What the team knows of someone's keys.
    pub fn keys_of(&self, did: &str) -> Option<&KnownKeys> {
        self.keys.iter().find(|(have, _)| have == did).map(|(_, keys)| keys)
    }

    /// Whether someone names their keys with their signature on this change
    /// ([`crate::accept_text`]): the person it brings into the team, each
    /// time it does; and someone outside the team whom the agreement names
    /// to take over or to settle a tie, with every change they sign.
    pub fn names_keys(&self, proposal: &crate::change::Proposal, did: &str) -> bool {
        let arrives = match &proposal.act {
            Act::Add { member, kind: Kind::Person, .. } => member == did,
            Act::Join { .. } => proposal.by == did,
            _ => false,
        };
        arrives || (self.member(did).is_none() && acts_by_name(&self.rules).iter().any(|(who, _)| *who == did))
    }

    /// The phrase key the agreement names for someone, now or in a stage
    /// that is still to come.
    fn phrase_key_named(&self, did: &str) -> Option<[u8; 32]> {
        std::iter::once(&self.rules).chain(self.to_come().into_iter().map(|stage| &stage.then)).flat_map(acts_by_name).find_map(|(who, key)| key.filter(|_| who == did))
    }

    /// Whoever an agreement names to act for the team is known to it by the
    /// key from their recovery phrase: by what the team knows already, or by
    /// the key written beside their name. Without it, whoever holds their
    /// identity's key could come first and be taken for them.
    fn knows_whom_it_names(&self, rules: &Rules) -> Result<(), String> {
        let named: Vec<(&str, Option<[u8; 32]>)> = std::iter::once(rules).chain(rules.later.iter().map(|stage| &stage.then)).flat_map(acts_by_name).collect();
        for (who, key) in &named {
            match (self.keys_of(who), key) {
                (None, None) => return Err(format!("The agreement names {who} to take over or to settle a tie, and the team does not know them. Write phrase_key beside them: the public key from their recovery phrase.")),
                (None, Some(key)) if format::did_key(who) == Some(*key) => return Err(format!("The phrase_key the agreement gives for {who} is their identity's own key. Every device of theirs holds that one.")),
                (Some(known), Some(key)) if known.phrase_key != *key => return Err(format!("The phrase_key the agreement gives for {who} is not the one the team knows them by.")),
                (None, Some(key)) if named.iter().any(|(other, theirs)| other == who && theirs.is_some_and(|theirs| theirs != *key)) => return Err(format!("The agreement gives two different phrase_keys for {who}.")),
                _ => {}
            }
        }
        Ok(())
    }

    /// Whether the team knows someone as a person, by the keys they named:
    /// a person in it, someone who came in through a link, or someone who
    /// left. Not an AI, and not a computer that keeps copies.
    pub(crate) fn known_as_person(&self, did: &str) -> bool {
        self.member(did).map_or(self.keys_of(did).is_some(), |member| matches!(member.kind, Kind::Person | Kind::ByLink))
    }

    fn may_sign(&self, proposal: &crate::change::Proposal, did: &str) -> bool {
        self.names_keys(proposal, did) || self.known_as_person(did)
    }

    /// Checks one signature on a change, by someone who may sign it. What
    /// comes back is what the team knows of their keys from then on, where
    /// they name them with it.
    fn signed_on(&self, proposal: &crate::change::Proposal, hash: &str, signature: &Signature) -> Result<Option<KnownKeys>, String> {
        // An invite's key says who sent an invite, to the person invited.
        // The history takes the signature of the person themselves.
        if signature.by_invite().is_some() {
            return Err("A signature made with an invite's key is not one a team's history takes: whoever invited signs the change themselves.".into());
        }
        let who = signature.signer.as_str();
        let text = signature.agreed_text(&self.team, hash);
        let known = match (&signature.keys, self.names_keys(proposal, who)) {
            (Some(named), true) => {
                if self.phrase_key_named(who).is_some_and(|key| key != named.phrase_key) {
                    return Err(NOT_AS_NAMED.into());
                }
                let known = KnownKeys::named(named, who, self.keys_of(who))?;
                signature.by_device_of(&text, &known)?;
                Some(known)
            }
            (Some(_), false) => return Err(KEYS_NOT_HERE.into()),
            (None, true) => return Err(NO_KEYS.into()),
            (None, false) => {
                signature.by_device_of(&text, self.keys_of(who).ok_or(NOT_KNOWN_BY_KEYS)?)?;
                None
            }
        };
        if proposal.open_until.is_some_and(|until| signature.at > until) {
            return Err("A signature is dated after this change stopped being open.".into());
        }
        if signature.at.saturating_add(CLOCK_ALLOWANCE_MS) < proposal.at {
            return Err("A signature is dated before this change was proposed.".into());
        }
        Ok(known)
    }

    /// Whether the team's history takes this signature on this change as
    /// the team stands now. One that it does not take makes it refuse the
    /// whole change, so whoever places a change asks this of each signature
    /// they collected, and leaves out the others: one that came from
    /// someone who is not in the team, or one that held when it was made
    /// and no longer does because its signer joined or left since. The
    /// person can sign again; the change stays the same. It says nothing of
    /// whether enough have signed ([`State::progress`]).
    pub fn would_take(&self, proposal: &crate::change::Proposal, signature: &Signature) -> Result<(), String> {
        if !self.may_sign(proposal, &signature.signer) {
            return Err(NOT_A_PERSON.into());
        }
        let hash = proposal.hash();
        match self.signed_on(proposal, &hash, signature)? {
            // By what stands in any line: the change is not placed yet.
            None => self.why_not_by_person(signature, &signature.agreed_text(&self.team, &hash)),
            Some(_) => Ok(()),
        }
    }

    /// Whether a signature counts in this team, over `payload`. Everything
    /// a team signs is asked here: changes and who placed them, notes of
    /// where the history stands, asks, yeses and signals.
    ///
    /// A person's is made with a device whose certificate leads to the key
    /// of the recovery phrase they named, through no device that is off, and
    /// nothing outside the team's history is asked. An AI signs with its
    /// identity's key, or a device's, by the records given.
    pub fn counts(&self, signature: &Signature, payload: &str, records: &impl Records) -> Result<(), String> {
        if signature.keys.is_some() {
            return Err(KEYS_NOT_HERE.into());
        }
        let person = self.member(&signature.signer).is_some_and(|member| matches!(member.kind, Kind::Person | Kind::ByLink));
        match self.keys_of(&signature.signer) {
            Some(_) if person || self.member(&signature.signer).is_none() => self.why_not_by_person(signature, payload),
            _ if person => Err(NOT_KNOWN_BY_KEYS.into()),
            _ => signature.holds(payload, records),
        }
    }

    /// How many people are in the team as a person, away or not: not
    /// an AI, and not someone who came in through a link.
    pub fn people(&self) -> usize {
        self.members.iter().filter(|member| member.kind == Kind::Person).count()
    }

    pub fn member(&self, did: &str) -> Option<&Member> {
        self.members.iter().find(|m| m.did == did)
    }

    /// A member who is a person.
    pub fn person(&self, did: &str) -> Option<&Member> {
        self.member(did).filter(|m| m.kind == Kind::Person)
    }

    /// The people who may do this through some role of theirs. An AI is
    /// never one of them.
    pub fn holders(&self, may: May) -> Vec<&Member> {
        self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none() && m.roles.iter().any(|role| self.rules.may(role).contains(&may))).collect()
    }

    /// The people who may ask that the agreement be looked at again, as
    /// it says: every person, or the holders of one role. Empty when the
    /// agreement does not take such asks.
    pub fn may_ask_again(&self) -> Vec<&Member> {
        match self.rules.another_look() {
            None => Vec::new(),
            Some(look) => self.members.iter().filter(|m| m.kind == Kind::Person && !self.is_suspended(&m.did) && look.from.as_ref().is_none_or(|role| m.roles.contains(role))).collect(),
        }
    }

    /// The asks for another look that count as the team stands: the
    /// people asking who are still among those who may, and how many of
    /// them it takes.
    pub fn asking_again(&self, rule: &str) -> (Vec<&str>, usize) {
        let may = self.may_ask_again();
        let asking: Vec<&str> = self.look_asks.iter().filter(|(about, who)| about == rule && may.iter().any(|m| m.did == *who)).map(|(_, who)| who.as_str()).collect();
        let needed = self.rules.another_look().map_or(0, |look| look.needed.of(may.len()));
        (asking, needed)
    }

    /// The people who hold this role.
    pub fn role_holders(&self, role: &str) -> Vec<&Member> {
        self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none() && m.roles.iter().any(|have| have == role)).collect()
    }

    /// The people who answer for an AI: the one person it answers to, or
    /// everyone who holds the role it answers to. Empty for a person, and
    /// for the team's AI while nobody holds that role.
    pub fn answerers(&self, ai: &Member) -> Vec<&Member> {
        match (&ai.answers_to, &ai.answers_to_role) {
            // Nobody answers for an AI while its person is away: it does not act.
            (Some(did), _) => self.person(did).filter(|person| person.away.is_none()).into_iter().collect(),
            (None, Some(role)) => self.role_holders(role),
            (None, None) => Vec::new(),
        }
    }

    /// False for an AI that a person paused, and for the team's AI while
    /// nobody holds the role that answers for it: a person always answers
    /// for what an AI does. No change is written when a role empties or
    /// fills; it reads this way from who holds what.
    pub fn acting(&self, member: &Member) -> bool {
        matches!(member.kind, Kind::Person | Kind::ByLink) || (member.paused.is_none() && !self.answerers(member).is_empty())
    }

    /// The people an answer for who may pause names.
    fn named_to_pause(&self, who: Option<&WhoMayPause>) -> Vec<&Member> {
        self.members
            .iter()
            .filter(|m| m.kind == Kind::Person && m.away.is_none())
            .filter(|m| match who {
                Some(WhoMayPause::EveryPerson) => true,
                Some(WhoMayPause::Named { roles, people }) => people.contains(&m.did) || m.roles.iter().any(|role| roles.contains(role)),
                None => false,
            })
            .collect()
    }

    /// The people who may pause this AI: those the team's agreement
    /// names, and always whoever answers for the AI and whoever may
    /// change the agreement. A page shows them by name to a member who
    /// may not.
    pub fn may_pause_ai(&self, ai: &Member) -> Vec<&Member> {
        let (named, answerers) = (self.named_to_pause(Some(&self.rules.pause.ais)), self.answerers(ai));
        self.members.iter().filter(|m| named.iter().any(|n| n.did == m.did) || answerers.iter().any(|a| a.did == m.did) || self.may_change(&m.did)).collect()
    }

    /// The people who may pause this tool: those the team's agreement
    /// names for it, and always whoever may change the agreement. Where a
    /// tool under this one has an answer of its own, the agreement must
    /// name the person for that tool too: pausing everything an app does
    /// takes being allowed to pause each of its tools.
    pub fn may_pause_tool(&self, tool: &str) -> Vec<&Member> {
        let named: Vec<Vec<&Member>> = self.rules.pause.all_for(tool).into_iter().map(|who| self.named_to_pause(who)).collect();
        // Whoever can say yes to an ask on this tool can always stop it.
        let yes_from: Vec<&String> = self.rules.how.iter().filter(|(_, power, _)| tool_of(power) == tool).filter_map(|(_, _, how)| if let How::Ask(ask) = how { Some(ask.yes_from.iter()) } else { None }).flatten().collect();
        self.members.iter().filter(|m| m.kind == Kind::Person && (named.iter().all(|by| by.iter().any(|n| n.did == m.did)) || self.may_change(&m.did) || m.roles.iter().any(|role| yes_from.contains(&role)))).collect()
    }

    /// How a member holds a power of an app's own, by the roles they
    /// hold: to act on where any role of theirs gives it so, and by
    /// asking otherwise. An AI never holds one more freely than who
    /// answers for it: where they do not hold it, neither does it; where
    /// they must ask and its own roles let it act, it asks by their
    /// rule; where both ask, by both ([`State::also_asks`]). It
    /// says nothing of a pause or a standing yes; [`State::membership`]
    /// does.
    pub fn held(&self, member: &Member, power: &str) -> Held<'_> {
        if member.kind == Kind::Keeper {
            return Held::No;
        }
        let own = self.held_by_roles(member, power);
        if member.kind != Kind::Ai {
            return own;
        }
        match (own, self.answerer_holds(member, power)) {
            (Held::No, _) | (_, Held::No) => Held::No,
            (Held::Do, theirs) => theirs,
            (own, _) => own,
        }
    }

    /// The rules an AI's ask must pass besides its own: where its own
    /// roles ask and whoever answers for it must ask too, a use takes
    /// enough yeses by its rule and enough by theirs. Empty otherwise.
    pub fn also_asks(&self, member: &Member, power: &str) -> Vec<&AskRule> {
        if member.kind != Kind::Ai {
            return Vec::new();
        }
        match (self.held_by_roles(member, power), self.answerer_holds(member, power)) {
            (Held::Ask(_), Held::Ask(theirs)) => theirs,
            _ => Vec::new(),
        }
    }

    /// How whoever answers for an AI holds a power: the person, or the
    /// role as its holders, who are people, hold it.
    fn answerer_holds(&self, ai: &Member, power: &str) -> Held<'_> {
        match (ai.answers_to.as_deref().and_then(|did| self.person(did)), ai.answers_to_role.as_deref()) {
            (Some(person), _) => self.held_by_roles(person, power),
            (None, Some(role)) if self.rules.app_may(role).iter().any(|have| have == power) => match self.rules.how(role, power) {
                How::Ask(ask) if ask.everyone => Held::Ask(vec![ask]),
                _ => Held::Do,
            },
            _ => Held::No,
        }
    }

    fn held_by_roles(&self, member: &Member, power: &str) -> Held<'_> {
        let mut asks: Vec<&AskRule> = Vec::new();
        let mut holds = false;
        for role in member.roles.iter().filter(|role| self.rules.app_may(role).iter().any(|have| have == power)) {
            holds = true;
            match self.rules.how(role, power) {
                How::Ask(ask) if ask.everyone || member.kind == Kind::Ai => asks.push(ask),
                _ => return Held::Do,
            }
        }
        if holds { Held::Ask(asks) } else { Held::No }
    }

    /// Whose yes counts under one rule for an ask by `asker`, and how
    /// many it takes: the people counted among `yes`, how many are
    /// needed (0 where nobody can say yes), and everyone whose yes could
    /// count. Only a person says yes, and nobody to their own ask.
    fn yes_count(&self, rule: &AskRule, asker: &Member, power: &str, yes: &[String]) -> (Vec<String>, usize, Vec<String>) {
        let answers: Vec<&str> = if asker.kind == Kind::Ai { self.answerers(asker).iter().map(|m| m.did.as_str()).collect() } else { Vec::new() };
        // Someone who answers for the AI that asks, and must ask for this
        // power themselves, never says yes to it: they would be saying
        // yes to their own use.
        let can: Vec<&Member> = self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none() && m.did != asker.did && m.roles.iter().any(|role| rule.yes_from.contains(role)) && (!answers.contains(&m.did.as_str()) || self.held(m, power) == Held::Do)).collect();
        let (theirs, others): (Vec<&Member>, Vec<&Member>) = can.into_iter().partition(|m| answers.contains(&m.did.as_str()));
        let said = |from: &[&Member]| -> Vec<String> { from.iter().filter(|m| yes.contains(&m.did)).map(|m| m.did.clone()).collect() };
        let (mut counted, mut could) = (said(&others), others.len());
        let mut all: Vec<String> = others.iter().map(|m| m.did.clone()).collect();
        match rule.those_who_answer {
            ThoseWhoAnswer::May => {
                counted.extend(said(&theirs));
                could += theirs.len();
                all.extend(theirs.iter().map(|m| m.did.clone()));
            }
            // One of the yeses may be theirs. Where everyone must say
            // yes, or a share of them, that is of everyone else: theirs
            // is not required, and counts only when there is nobody
            // else. Counting it toward a share of the others would let
            // fewer of them decide than the agreement says.
            ThoseWhoAnswer::AtMostOne => {
                if matches!(rule.needed, Needed::Count(_)) || others.is_empty() {
                    counted.extend(said(&theirs).into_iter().take(1));
                    could += theirs.len().min(1);
                    all.extend(theirs.iter().map(|m| m.did.clone()));
                }
            }
            ThoseWhoAnswer::MayNot => {}
        }
        // A count is never made smaller here: where fewer people can say
        // yes than the agreement asks for, nobody's yes is enough, and
        // the team changes who can.
        // A share is of the people whose yes can count, as they are now.
        let needed = rule.needed.of(could);
        (counted, needed, all)
    }

    /// The people whose yes to an ask by `asker` for `power` could count:
    /// for a page to show beside the power, and to send the ask to.
    pub fn can_say_yes(&self, asker: &Member, power: &str) -> Vec<&Member> {
        let Held::Ask(asks) = self.held(asker, power) else { return Vec::new() };
        let all: Vec<String> = asks.iter().chain(&self.also_asks(asker, power)).flat_map(|rule| self.yes_count(rule, asker, power, &[]).2).collect();
        self.members.iter().filter(|m| all.contains(&m.did)).collect()
    }

    /// Checks that enough of the people who can say yes are among `yes`,
    /// by any one of `rules`. Gives back the people counted.
    /// `standing` is the beginning and end of a yes that is to stand.
    /// Where an AI's ask passes two rules, its own and its answerer's,
    /// one person's yes counts under each rule that takes it.
    fn yes_enough(&self, rules: &[&AskRule], asker: &Member, power: &str, yes: &[String], standing: Option<(u64, u64)>) -> Result<Vec<String>, String> {
        let mut counted = self.yes_by_one(rules, asker, power, yes)?;
        // An AI whose answerer must ask too passes their rule as well.
        let also = self.also_asks(asker, power);
        if !also.is_empty() {
            let also: Vec<&AskRule> = also.into_iter().filter(|rule| standing.is_none_or(|(from, until)| stands_for(rule, from, until))).collect();
            if also.is_empty() {
                return Err(NONE_FOR_THEM.into());
            }
            for did in self.yes_by_one(&also, asker, power, yes)? {
                if !counted.contains(&did) {
                    counted.push(did);
                }
            }
        }
        Ok(counted)
    }

    fn yes_by_one(&self, rules: &[&AskRule], asker: &Member, power: &str, yes: &[String]) -> Result<Vec<String>, String> {
        let mut short = String::from("Nobody in the team can say yes to this.");
        for rule in rules {
            let (counted, needed, all) = self.yes_count(rule, asker, power, yes);
            if needed > 0 && counted.len() >= needed {
                return Ok(counted);
            }
            if needed > 0 && !all.is_empty() {
                short = format!("{} of {needed} said yes. It needs {needed} of the people who can say yes to this.", counted.len());
            }
        }
        Err(short)
    }

    /// A proposed standing yes, apart from who has signed it: who it is
    /// for, and the rules of theirs it fits.
    fn standing_fits(&self, proposal: &crate::change::Proposal) -> Result<(&Member, Vec<&AskRule>), String> {
        let Act::StandingYes { member, power, until, since } = &proposal.act else { return Err("That is not a standing yes.".into()) };
        if *since != self.asks_from {
            return Err("Something was paused or resumed, someone or a role was taken away, or the agreement changed, after this standing yes was written. It is put again.".into());
        }
        let target = self.member(member).ok_or("They are not in the team.")?;
        let Held::Ask(asks) = self.held(target, power) else {
            return Err("They do not hold that power by asking, so there is nothing to say yes to.".into());
        };
        if !self.acting(target) || self.tool_paused(power).is_some() {
            return Err("It is paused. Resume it first; a pause ends every standing yes.".into());
        }
        if *until <= proposal.at {
            return Err("A standing yes ends later than it begins.".into());
        }
        let fits: Vec<&AskRule> = asks.into_iter().filter(|rule| stands_for(rule, proposal.at, *until)).collect();
        if fits.is_empty() {
            return Err("The team's agreement allows no standing yes for that power, or not for so long.".into());
        }
        Ok((target, fits))
    }

    /// Checks a proposed standing yes before anyone signs it, for the
    /// Vault of a person asked to: it is written for the team's history
    /// as it stands, for someone who holds the power by asking and is
    /// not paused, and for no longer than the agreement allows. Gives
    /// back the people whose yes could count. A person's Vault signs one
    /// only when it passes here and its own person is among them.
    pub fn check_standing(&self, proposal: &crate::change::Proposal) -> Result<Vec<String>, String> {
        let (target, fits) = self.standing_fits(proposal)?;
        let Act::StandingYes { power, until, .. } = &proposal.act else { return Err("That is not a standing yes.".into()) };
        let also = self.also_asks(target, power);
        if fits.is_empty() || (!also.is_empty() && !also.iter().any(|rule| stands_for(rule, proposal.at, *until))) {
            return Err(NONE_FOR_THEM.into());
        }
        let mut can: Vec<String> = self.can_say_yes(target, power).iter().map(|m| m.did.clone()).collect();
        can.sort();
        if can.is_empty() { Err("Nobody in the team can say yes to this.".into()) } else { Ok(can) }
    }

    /// The yes that stands for this member's use of this power at `now`:
    /// one that has begun and has not ended.
    pub fn standing_yes(&self, member: &str, power: &str, now: u64) -> Option<&Standing> {
        self.standing.iter().find(|s| s.member == member && s.power == power && s.from <= now.saturating_add(CLOCK_ALLOWANCE_MS) && now <= s.until)
    }

    /// True while a standing yes still rests on what it was given on:
    /// its tool and its member are not paused, and by some rule the
    /// member holds the power under, a yes may stand that long and the
    /// people who gave it are still enough.
    fn still_stands(&self, standing: &Standing) -> bool {
        let Some(member) = self.member(&standing.member).filter(|m| self.acting(m) && !self.is_suspended(&m.did)) else { return false };
        let Held::Ask(asks) = self.held(member, &standing.power) else { return false };
        self.tool_paused(&standing.power).is_none() && asks.iter().any(|rule| stands_for(rule, standing.from, standing.until) && self.yes_enough(&[rule], member, &standing.power, &standing.by, Some((standing.from, standing.until))).is_ok())
    }

    /// The pause that stops this power being used, if one does: of its
    /// tool, or of everything its app does here. A website that reads a
    /// membership shown to it learns of a pause as it learns of a
    /// removal: within the day a shown history is good for
    /// ([`check_shown`]).
    pub fn tool_paused(&self, power: &str) -> Option<&Paused> {
        self.paused_tools.iter().find(|(tool, _)| under(power, tool)).map(|(_, paused)| paused)
    }

    /// True for a person who may lift a pause: whoever made it, whoever
    /// may change the agreement, and whoever could give what was paused,
    /// which is someone who may give roles and holds it all themselves
    /// (`holds` says so of their roles).
    fn may_resume(&self, paused: &Paused, by: &str, holds: impl Fn(&[String]) -> bool) -> bool {
        paused.by == by || self.may_change(by) || self.holders(May::GiveRole).iter().any(|m| m.did == by && holds(&m.roles))
    }

    /// True for a person who may change the team's agreement.
    pub fn may_change(&self, did: &str) -> bool {
        self.person(did).is_some_and(|m| m.away.is_none() && m.roles.iter().any(|role| self.rules.may(role).contains(&May::ChangeAgreement)))
    }

    /// True when these roles together hold no more than what answers for
    /// the AI holds: the person's own roles, or the role named.
    fn ai_within(&self, roles: &[String], answers_to: Option<&str>, answers_to_role: Option<&str>) -> bool {
        match (answers_to.and_then(|did| self.person(did)), answers_to_role) {
            (Some(person), _) => self.rules.covered(roles, &person.roles),
            (None, Some(role)) => self.rules.covered(roles, &[role.to_string()]),
            (None, None) => false,
        }
    }

    /// The later stages that have not come, in the agreement's order. They
    /// come in that order and no other: the first of these is the only
    /// one that can, and the rest wait for it. Each states the team's
    /// whole rules, written on those of the one before, so one that came
    /// out of turn would bring in what the one before it changes too. A
    /// stage that never comes holds back those after it until the team
    /// signs a new version.
    pub fn to_come(&self) -> Vec<&Later> {
        let passed = self.rules.later.iter().rposition(|stage| self.happened.iter().any(|(id, _)| *id == stage.id)).map_or(0, |at| at + 1);
        self.rules.later.iter().skip(passed).collect()
    }

    /// The people whose word brings this stage into force, for one that
    /// waits on being confirmed; nobody for any other.
    pub fn may_confirm(&self, stage: &Later) -> Vec<&Member> {
        match &stage.when {
            When::Confirmed { by, .. } => self.named_to_pause(Some(by)),
            _ => Vec::new(),
        }
    }

    /// How many confirmations bring this stage into force. The number
    /// is never made smaller when few can confirm; "all" of people named
    /// alone is every one of them, in the team or not, so one who has
    /// not joined, or has left, is not confirmed around.
    pub fn confirmations(&self, stage: &Later) -> usize {
        match &stage.when {
            When::Confirmed { needed: Needed::Count(count), .. } => *count as usize,
            When::Confirmed { by: WhoMayPause::Named { roles, people }, needed } if roles.is_empty() => needed.of(people.len()),
            When::Confirmed { needed, .. } => needed.of(self.may_confirm(stage).len()),
            _ => 0,
        }
    }

    /// What this stage waits for beside its own event: why the team, as
    /// it stands, could not go on under its rules. Empty for one that
    /// comes as soon as its event does. A page shows it beside the stage,
    /// and asks nobody to say that something happened while there is any.
    pub fn waits_for(&self, stage: &Later) -> Vec<Wait> {
        self.waits(&self.under(stage, &self.head), stage)
    }

    /// What keeps this stage from coming, `next` the team under it.
    fn waits(&self, next: &State, stage: &Later) -> Vec<Wait> {
        let new = &stage.then;
        let mut waits = Vec::new();
        if let Some((role, at_least)) = &stage.first {
            let holding = self.members.iter().filter(|member| member.kind == Kind::Person && member.away.is_none() && !self.is_suspended(&member.did) && member.roles.contains(role)).count() as u32;
            if holding < *at_least {
                waits.push(Wait::TooFewHold { role: role.clone(), more: at_least - holding });
            }
        }
        // What a new agreement is held to, a stage is held to as well.
        let mut gone: Vec<&String> = self.members.iter().filter(|member| member.kind == Kind::Person).flat_map(|member| &member.roles).filter(|role| !new.has_role(role)).collect();
        gone.sort();
        gone.dedup();
        waits.extend(gone.into_iter().map(|role| Wait::RoleHeld(role.clone())));
        if let IfSomeoneCannotAct::Named { who, .. } = &new.if_someone_cannot_act {
            if self.members.iter().any(|member| member.did == *who && new.may_of(&member.roles).contains(&May::ChangeAgreement)) {
                waits.push(Wait::TakesOverFromThemselves(who.clone()));
            }
        }
        if !next.someone_may_change() {
            waits.push(Wait::Nobody(May::ChangeAgreement));
        }
        if !next.can_go_on() {
            waits.push(Wait::Nobody(May::AddMember));
        }
        // Nor does it come while nobody is there to remove someone, or say
        // who holds a role, where it has a role for that. What the team
        // can do today is not asked: one person leaving would answer it.
        let has_a_role = |may: May| new.path(may.as_str()).is_some() || new.roles.iter().any(|(_, can)| can.contains(&may));
        waits.extend([May::RemoveMember, May::GiveRole].into_iter().filter(|may| has_a_role(*may) && !next.someone_makes(*may)).map(Wait::Nobody));
        if new.if_someone_cannot_act == IfSomeoneCannotAct::NobodyYet && next.members.iter().filter(|m| next.may_change(&m.did)).count() > 1 {
            waits.push(Wait::NobodyTakesOver);
        }
        waits
    }

    /// Whether the people in the team could make a change of this kind:
    /// every step of it, where it is counted by steps.
    fn someone_makes(&self, may: May) -> bool {
        match self.rules.path(may.as_str()) {
            Some(path) => self.can_complete(path),
            None => !self.holders(may).is_empty(),
        }
    }

    /// The team with this stage in force, `at` the change it came with.
    /// `None` while it waits for something ([`State::waits_for`]).
    fn entered(&self, stage: &Later, at: &str) -> Option<State> {
        let next = self.under(stage, at);
        self.waits(&next, stage).is_empty().then_some(next)
    }

    /// The team once this stage's event is there: with the stage in force,
    /// or due where it asks the team. `None` while it waits for
    /// something, and where it is due already.
    fn brought(&self, stage: &Later, at: &str) -> Option<State> {
        if !stage.asks {
            return self.entered(stage, at);
        }
        if self.due.is_some() || !self.waits_for(stage).is_empty() {
            return None;
        }
        let mut next = self.clone();
        next.due = Some((stage.id.clone(), at.to_string()));
        Some(next)
    }

    /// The words that came with the stages in force, in order: they stand
    /// beside those the agreement has from the start.
    pub fn words_that_came(&self) -> Vec<&StageWords> {
        self.rules.later.iter().filter(|stage| self.happened.iter().any(|(id, _)| *id == stage.id)).flat_map(|stage| &stage.words).collect()
    }

    /// The team as it would be with this stage in force. An AI the stage's
    /// rules do not allow in the roles it holds leaves the team with it:
    /// no stage gives an AI what no AI can hold, or more than whoever
    /// answers for it.
    fn under(&self, stage: &Later, at: &str) -> State {
        let mut next = self.clone();
        // What was shown under the rules before is shown again under these.
        next.show_again();
        next.rules = stage.then.clone();
        next.rules.later = self.rules.later.clone();
        let new = &next.rules;
        let fits = |member: &Member| {
            member.kind == Kind::Person
                // Someone who came in through a link stays while the stage has their role, and holds nothing up.
                || (member.kind == Kind::ByLink && member.roles.iter().all(|role| new.has_role(role)))
                || (member.kind != Kind::ByLink && member.roles.iter().all(|role| new.open_to_an_ai(role))
                    && member.answers_to_role.as_deref().map_or(true, |role| new.has_role(role))
                    && new.covered(
                        &member.roles,
                        &match (member.answers_to.as_deref().and_then(|did| self.person(did)), &member.answers_to_role) {
                            (Some(person), _) => person.roles.clone(),
                            (None, Some(role)) => vec![role.clone()],
                            (None, None) => Vec::new(),
                        },
                    ))
        };
        let stay: Vec<String> = self.members.iter().filter(|member| fits(member)).map(|member| member.did.clone()).collect();
        next.members.retain(|member| stay.contains(&member.did));
        if !next.rules.if_someone_cannot_act.same_wait(&self.rules.if_someone_cannot_act) {
            next.replacing.clear();
        }
        let held = next.rules.app_powers.clone();
        next.paused_tools.retain(|(tool, _)| held.iter().any(|(_, powers)| powers.iter().any(|power| under(power, tool))));
        // A yes stood under the rules it was given under, and an ask
        // made under them is put again.
        next.standing.clear();
        next.asks_from = at.to_string();
        next.happened.push((stage.id.clone(), at.to_string()));
        next
    }

    /// How many hold a role now, for its most: people, AIs and those
    /// who came in through a link, someone marked away too (the role is
    /// still theirs in name). Not someone who only keeps copies.
    pub fn held_by(&self, role: &str) -> usize {
        self.members.iter().filter(|member| member.kind != Kind::Keeper && member.roles.iter().any(|held| held == role)).count()
    }

    /// The roles short of their least, each with how many more it
    /// needs. Someone marked away does not fill a place. An AI that is
    /// paused or past its end date still does: a program that shows
    /// this says who holds the role beside it.
    pub fn short_roles(&self) -> Vec<(String, u32)> {
        let here = |role: &str| self.members.iter().filter(|member| member.kind != Kind::Keeper && member.away.is_none() && member.roles.iter().any(|held| held == role)).count() as u32;
        self.rules.holders.iter().filter_map(|(role, holders)| holders.at_least.map(|least| (role.clone(), least.saturating_sub(here(role))))).filter(|(_, more)| *more > 0).collect()
    }

    /// The first role with more holders than its most, in words: for a
    /// team as it starts.
    fn over_its_most(&self) -> Option<String> {
        self.rules.holders.iter().find_map(|(role, holders)| {
            let (most, starting) = (holders.at_most?, self.held_by(role));
            (starting > most as usize).then(|| format!("The role {role} has room for {most}, and {starting} start the team with it."))
        })
    }

    /// Brings into force the next stage where it waits on the team's size
    /// and the team has it, and the one after it the same way. One the
    /// team could not go on under stays waiting, and so do those after
    /// it; one that asks the team is due, and those after it wait.
    fn settled(self, at: &str) -> State {
        let mut state = self;
        if state.ended {
            return state;
        }
        for _ in 0..MAX_LATER {
            let people = state.members.iter().filter(|member| member.kind == Kind::Person).count();
            let Some(next) = state.to_come().into_iter().next().filter(|stage| matches!(stage.when, When::People(count) if people >= count as usize)).and_then(|stage| state.brought(stage, at)) else { break };
            state = next;
        }
        state
    }

    /// True for someone whose roles hold a power the team counts
    /// signatures for: one of the people who run it.
    fn runs(&self, member: &Member) -> bool {
        // A role counted in a step has a say as one that acts does.
        self.rules.may_of(&member.roles).iter().any(|may| COUNTED.contains(may)) || self.rules.all_paths().iter().any(|(_, path)| path.roles().iter().any(|role| member.roles.contains(role)))
    }

    /// Ends each wait about someone who is no longer a person taking
    /// part in the team, or, where the agreement names who takes over,
    /// who no longer may change the agreement.
    fn drop_ended_waits(&mut self) {
        let named = matches!(self.rules.if_someone_cannot_act, IfSomeoneCannotAct::Named { .. });
        // Nobody takes the roles of a person for having once run the team.
        let still: Vec<Replacing> = self.replacing.iter().filter(|r| self.person(&r.who).is_some_and(|m| m.away.is_none() && (r.takes.is_none() || self.runs(m))) && (!named || self.may_change(&r.who))).cloned().collect();
        self.replacing = still;
    }

    /// Every change shown to the team has to be shown again: its days
    /// begin anew. The objections to it stand; nobody has to object twice.
    /// One nobody objects to is forgotten: showing it again says all there
    /// is to say, and one that can no longer be made keeps no place.
    fn show_again(&mut self) {
        // Notice of a removal already given stays given: its days are
        // read from the rules in force when it is made.
        let objections = &self.objections;
        self.shown.retain(|shown| shown.notice || objections.iter().any(|(proposal, _)| *proposal == shown.proposal));
        for shown in self.shown.iter_mut().filter(|shown| !shown.notice) {
            shown.entry.clear();
        }
    }

    /// Keeps [`State::held`] in step with who holds what: forgets a role
    /// no longer held, and notes each role newly held as given by the
    /// change with this hash. `before` are the rules the change started
    /// from: a role whose term differs under the rules now is held under
    /// the new term from this change on.
    fn note_held(&mut self, before: Option<&Rules>, at: &str) {
        let (members, rules) = (&self.members, &self.rules);
        let mut held: Vec<RoleHeld> = self.held.iter().filter(|held| before.is_none_or(|before| before.term(&held.role) == rules.term(&held.role)) && members.iter().any(|member| member.did == held.member && member.roles.contains(&held.role))).cloned().collect();
        for member in members {
            for role in &member.roles {
                if !held.iter().any(|held| held.member == member.did && held.role == *role) {
                    held.push(RoleHeld { member: member.did.clone(), role: role.clone(), entry: at.to_string() });
                }
            }
        }
        self.held = held;
    }

    /// When the time this member holds this role for ends, in
    /// milliseconds since 1970: `None` where the role has no term, the
    /// member does not hold it, or the network's time for the change that
    /// gave it is not found. `sealed` is the same clock [`apply`] is
    /// given; for a role held from the start it is asked for the team's
    /// id, as [`apply`] says.
    ///
    /// A new version of the agreement, or a stage, that states another
    /// term for a role (its length, or what happens at its end) starts
    /// that term again for everyone who holds the role.
    pub fn term_ends(&self, member: &str, role: &str, sealed: &dyn Fn(&str) -> Option<u64>) -> Option<u64> {
        let held = self.held.iter().find(|held| held.member == member && held.role == role)?;
        match self.rules.term(role)?.length {
            TermLength::Until(until) => Some(until),
            TermLength::Days(days) => Some(sealed(&held.entry)?.saturating_add(days as u64 * DAY_MS)),
        }
    }

    /// Forgets each shown change that is made, taken back, or whose
    /// proposer is no longer a person in the team; and each objection to
    /// a change no longer shown, or by someone no longer a person here.
    fn drop_ended_shows(&mut self) {
        let shown: Vec<Shown> = self.shown.iter().filter(|shown| !self.done.contains(&shown.proposal) && !self.taken_back.iter().any(|(taken, by)| *taken == shown.proposal && *by == shown.by) && self.person(&shown.by).is_some() && shown.removes.as_ref().is_none_or(|gone| self.person(gone).is_some())).cloned().collect();
        let objections: Vec<(String, String)> = self.objections.iter().filter(|(proposal, by)| shown.iter().any(|shown| shown.proposal == *proposal) && self.person(by).is_some()).cloned().collect();
        self.shown = shown;
        self.objections = objections;
    }

    /// The team with its roles called as this version of the agreement
    /// calls them; `None` where it calls none of them otherwise.
    fn called_as_in(&self, document: &Value) -> Result<Option<State>, String> {
        // One that does not read is refused where it is applied, in its own words.
        let Ok((new, _)) = crate::rules::rules(document) else { return Ok(None) };
        if new.was.is_empty() {
            return Ok(None);
        }
        let now = |role: &mut String| {
            if let Some((to, _)) = new.was.iter().find(|(_, from)| from == role) {
                *role = to.clone();
            }
        };
        let mut state = State { rules: self.rules.called_as_in(&new)?, ..self.clone() };
        for member in &mut state.members {
            member.roles.iter_mut().for_each(now);
            member.roles.sort();
            member.answers_to_role.iter_mut().for_each(now);
        }
        state.held.iter_mut().for_each(|held| now(&mut held.role));
        Ok(Some(state))
    }

    /// Whether a new version of the agreement only takes powers away, as
    /// the count for it is chosen. Never with a later stage in force:
    /// the rules a new agreement starts from are then not the ones it
    /// would be compared with.
    fn tightens(&self, document: &Value) -> bool {
        self.happened.is_empty() && crate::rules::rules(document).is_ok_and(|(new, _)| self.rules.tightened_by(&new))
    }

    /// Whether a new version of the agreement changes only the team's
    /// name or what it calls itself, under an agreement that states a
    /// count of its own for that. Never with a later stage in force, as
    /// for [`State::tightens`].
    fn renames(&self, document: &Value) -> bool {
        self.happened.is_empty() && (self.rules.needed_to_name().is_some() || self.rules.path("name").is_some()) && crate::rules::rules(document).is_ok_and(|(new, _)| self.rules.renamed_by(&new))
    }

    /// What stands between this change and its being made, beside the
    /// count, with these people having signed it. `hash` is the
    /// proposal's.
    ///
    /// Only a change that hands out trust is ever held
    /// ([`Act::hands_out_trust`]), and never a new version of the
    /// agreement that only takes powers away. Whatever the agreement
    /// says, a change every person in the team has signed is made at once.
    pub fn showing(&self, act: &Act, hash: &str, agreed: &[String]) -> Showing {
        // A removal of a person, where the agreement gives notice of one:
        // shown for its days with its reason, whatever anyone objects.
        // Made at once only when every person signed, the one who goes too.
        if let (Act::Remove { member }, Some(days)) = (act, self.rules.removal_notice) {
            if self.person(member).is_none() {
                return Showing::Free;
            }
            if agreed.contains(member) && self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none()).all(|person| agreed.contains(&person.did)) {
                return Showing::Free;
            }
            // Only a showing made as notice, with its reason, counts as notice.
            return match self.shown.iter().find(|shown| shown.proposal == hash && !shown.entry.is_empty() && shown.notice) {
                Some(shown) => Showing::Wait { since: shown.entry.clone(), days },
                None => Showing::NotShown,
            };
        }
        let (notice_days, holds_days) = match self.rules.objection {
            Objection::Said => return Showing::Free,
            Objection::Holds { notice_days, holds_days } => (notice_days, Some(holds_days)),
            Objection::Stops { notice_days } => (notice_days, None),
        };
        // A version that only takes powers away is not held, unless it
        // takes a counted power from a role: what is left of that power
        // may then rest with fewer people.
        let only_tightens = |document: &Value| self.tightens(document) && crate::rules::rules(document).is_ok_and(|(new, _)| self.rules.keeps_counted_powers(&new));
        if !act.hands_out_trust() || matches!(act, Act::ChangeAgreement { document, .. } if only_tightens(document)) {
            return Showing::Free;
        }
        if self.members.iter().filter(|member| member.kind == Kind::Person && member.away.is_none()).all(|person| agreed.contains(&person.did)) {
            return Showing::Free;
        }
        let Some(shown) = self.shown.iter().find(|shown| shown.proposal == hash && !shown.entry.is_empty()) else { return Showing::NotShown };
        let by: Vec<String> = self.objections.iter().filter(|(proposal, by)| proposal == hash && self.person(by).is_some()).map(|(_, by)| by.clone()).collect();
        match (by.is_empty(), holds_days) {
            (true, _) => Showing::Wait { since: shown.entry.clone(), days: notice_days },
            (false, Some(holds_days)) => Showing::Wait { since: shown.entry.clone(), days: holds_days.max(notice_days) },
            (false, None) => Showing::Stopped { by },
        }
    }

    /// Checks that `agreed` holds enough of the people who may give
    /// roles to hand on every role `who` holds: the count for giving a
    /// role, for each, among people who hold all of it themselves, and
    /// what a later stage gives it, as for a role given.
    ///
    /// Counted by steps, the person who takes the roles is counted in no
    /// step, as a person given a role is not: nobody fills a step for
    /// their own seat.
    fn enough_to_hand_on(&self, who: &str, takes: Option<&str>, agreed: &[String]) -> Result<(), String> {
        for role in self.member(who).map(|m| m.roles.clone()).unwrap_or_default() {
            let act = Act::TakeRole { member: who.to_string(), role };
            let Some(ask) = self.ask(&act) else { continue };
            self.enough_of(&Ask { about: takes, later: true, ..ask }, agreed).map_err(|why| format!("{why} Handing their roles to someone is counted as giving a role is. Leave out who takes them to replace the person and give the roles afterward."))?;
        }
        Ok(())
    }

    /// A team must always have a person able to add members.
    /// Where the agreement counts adding by steps, every step must be
    /// one the people in the team can complete.
    fn can_go_on(&self) -> bool {
        if self.ended {
            return true;
        }
        self.someone_makes(May::AddMember)
    }

    /// What to say when a step for adding a member, or for a new version
    /// of the agreement, is one the people in the team could not
    /// complete. `None` when every such step can be, and for a team that
    /// has ended.
    fn short_step(&self) -> Option<String> {
        if self.ended {
            return None;
        }
        [(May::AddMember, "adding a member"), (May::ChangeAgreement, "changing the agreement")]
            .into_iter()
            .find(|(may, _)| self.rules.path(may.as_str()).is_some_and(|path| !self.can_complete(path)))
            .map(|(_, what)| format!("This would leave a step for {what} that the people in the team could not complete. Fill the role the step counts first, or change the agreement."))
    }

    /// The people one step counts: the holders of its role, or the
    /// people in the team it names to confirm, by role or by name.
    fn step_people(&self, step: &Step) -> Vec<&Member> {
        match &step.of {
            StepOf::Role(role) => self.role_holders(role),
            StepOf::Confirmed(who) => self.named_to_pause(Some(who)),
        }
    }

    /// True when the people in the team now could complete every step:
    /// each step has the people its number asks for, and everyone named
    /// to confirm is a person in the team.
    fn can_complete(&self, path: &Path) -> bool {
        path.steps.iter().all(|step| {
            let people = self.step_people(step).len();
            let named_here = match &step.of {
                StepOf::Confirmed(WhoMayPause::Named { people, .. }) => people.iter().all(|did| self.person(did).is_some()),
                _ => true,
            };
            named_here
                && match step.needed {
                    Needed::Count(count) => people >= count as usize,
                    _ => people > 0,
                }
        })
    }

    /// In a team that has not ended someone can always change the
    /// agreement: a person whose role may. An AI is never one.
    /// Where the agreement counts a new version by steps, every step
    /// must also be one the people in the team can complete.
    pub fn someone_may_change(&self) -> bool {
        self.ended || (self.members.iter().any(|m| self.may_change(&m.did)) && self.rules.path(May::ChangeAgreement.as_str()).is_none_or(|path| self.can_complete(path)))
    }

    /// False for a member past the day they are in the team until. A
    /// person the team could not go on without is kept by the history
    /// past their day ([`State::goes_on_without`]), and so is still
    /// within it here: whoever must act to mend the team can.
    fn in_their_day(&self, member: &Member, now: u64) -> bool {
        member.until.is_none_or(|until| now <= until) || (member.kind == Kind::Person && !self.goes_on_without(&member.did))
    }

    /// [`State::acting`] at a moment: an AI does nothing once every
    /// person who answers for it is past their day in the team.
    fn acting_at(&self, member: &Member, now: u64) -> bool {
        self.acting(member) && (member.kind != Kind::Ai || self.answerers(member).iter().any(|person| self.in_their_day(person, now)))
    }

    /// True for a person the agreement names to confirm a step, now or in a later stage.
    fn named_in_a_step(&self, did: &str) -> bool {
        let names = |rules: &Rules| names_in_a_step(rules, did);
        names(&self.rules) || self.to_come().iter().any(|stage| names(&stage.then))
    }

    /// True for a person the team suspended and has not lifted it for.
    pub fn is_suspended(&self, did: &str) -> bool {
        self.suspended.iter().any(|one| one == did)
    }

    /// Whether the team could still add members, change its agreement
    /// and complete each of its steps with this member gone. A person
    /// whose day in the team has come stays while it could not.
    pub fn goes_on_without(&self, did: &str) -> bool {
        let next = self.without(did);
        next.short_step().is_none() && next.can_go_on() && next.someone_may_change()
    }

    /// What `did` is in the team at `now`, if a member. An AI whose end
    /// date has passed is no longer one, nor a person past the day they
    /// are in the team until, though the history counts that person
    /// until the change that ends their membership is placed.
    ///
    /// A computer that keeps copies ([`Kind::Keeper`]) has a membership
    /// too, with no role and nothing it may do: read `kind` before
    /// treating an answer as "a member who may read".
    pub fn membership(&self, did: &str, now: u64) -> Option<Membership> {
        let member = self.member(did).filter(|m| !self.ended && self.in_their_day(m, now))?;
        let acting = self.acting_at(member, now);
        let suspended = self.is_suspended(did);
        // Each power they can use now, and whether it takes a yes.
        let usable: Vec<(String, bool)> = if acting && !suspended {
            self.rules.app_may_of(&member.roles).into_iter().filter(|power| self.tool_paused(power).is_none()).filter_map(|power| {
                let asks = match self.held(member, &power) {
                    Held::No => return None,
                    Held::Do => false,
                    Held::Ask(_) => self.standing_yes(did, &power, now).is_none(),
                };
                Some((power, asks))
            }).collect()
        } else {
            Vec::new()
        };
        Some(Membership {
            team: self.team.clone(),
            member: member.did.clone(),
            kind: member.kind,
            roles: member.roles.clone(),
            // Someone marked away holds nothing that is counted until they are back.
            // Nor does someone who came in through a link, whatever a later stage gives their role.
            // Someone the team suspended reads, and nothing more.
            may: if acting { self.rules.may_of(&member.roles).into_iter().filter(|may| (member.away.is_none() && member.kind != Kind::ByLink) || !COUNTED.contains(may)).filter(|may| !suspended || *may == May::Read).collect() } else { Vec::new() },
            app_may: usable.iter().filter(|(_, asks)| !asks).map(|(power, _)| power.clone()).collect(),
            app_ask: usable.iter().filter(|(_, asks)| *asks).map(|(power, _)| power.clone()).collect(),
            answers_to: member.answers_to.clone(),
            answers_to_role: member.answers_to_role.clone(),
            until: member.until,
            paused: member.kind != Kind::Keeper && !acting,
            since: member.since,
            away: member.away.is_some(),
            by_link: member.kind == Kind::ByLink,
            suspended,
        })
    }

    /// The state with `did` gone, and with them every AI of their own (one
    /// that answers to them) and any wait to replace them or in which they
    /// were to take the role. The team's AIs,
    /// which answer to a role, stay.
    fn without(&self, did: &str) -> State {
        let mut next = self.clone();
        next.members.retain(|m| m.did != did && m.answers_to.as_deref() != Some(did));
        next.suspended.retain(|gone| gone != did);
        // A wait goes with the person it is about and with whoever was
        // to take the role. Not with whoever proposed it: where the
        // others decide, the count began it, and a person named to take
        // over is the one who takes the role.
        next.replacing.retain(|r| r.who != did && r.takes.as_deref() != Some(did));
        next
    }
}

/// Whom these rules name to act for the team, in it or not, each with the
/// phrase key written beside them: to take over, and to settle a tie.
fn acts_by_name(rules: &Rules) -> Vec<(&str, Option<[u8; 32]>)> {
    let takes_over = match &rules.if_someone_cannot_act {
        IfSomeoneCannotAct::Named { who, phrase_key, .. } => Some((who.as_str(), *phrase_key)),
        _ => None,
    };
    takes_over.into_iter().chain(rules.tie_breaker.as_ref().map(|tie| (tie.who.as_str(), tie.phrase_key))).collect()
}

/// True where these rules name this person to confirm a step.
fn names_in_a_step(rules: &Rules, did: &str) -> bool {
    rules.all_paths().iter().any(|(_, path)| path.steps.iter().any(|step| matches!(&step.of, StepOf::Confirmed(WhoMayPause::Named { people, .. }) if people.iter().any(|one| one == did))))
}

/// How a change stands while it collects signatures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// How many of the people who may do it have signed, and how many it takes.
    pub have: usize,
    pub needed: usize,
    /// The people whose signature would still count.
    pub could_sign: Vec<String>,
    /// People who must sign whatever the count: the person joining, the
    /// person an AI answers to, or every person in the team for a new
    /// version of an agreement that asks them all. Nobody is listed both
    /// here and in `could_sign`.
    pub must_sign: Vec<String>,
    /// For the team's AI, which answers to a role: the people who hold
    /// that role, one of whom must sign. Empty once one has.
    pub one_must_sign: Vec<String>,
    /// For a change the agreement counts by steps: how each step stands.
    /// `have` and `needed` above are then the counted steps added up,
    /// so the count is met exactly when every counted step is. Empty
    /// for a change counted by one number, and for one these steps
    /// cannot make at all (`needed` is then 0, and [`apply`] refuses it).
    pub steps: Vec<StepProgress>,
}

/// How one step of a change counted by steps stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepProgress {
    /// Whose signatures the step counts. For someone joining straight
    /// into a role that is given by steps, where adding a member is
    /// counted by one number, that number is the first step here: the
    /// roles that may add a member, with nothing to confirm.
    pub of: StepOf,
    /// What they confirm, for a step that confirms something.
    pub says: Option<String>,
    pub have: usize,
    pub needed: usize,
    /// The people whose signature would still count in this step.
    pub could_sign: Vec<String>,
    /// The step's only person is the one the change is about, and
    /// another step is counted: this one is passed over.
    pub passed_over: bool,
}

impl Progress {
    pub fn complete(&self) -> bool {
        self.have >= self.needed && self.must_sign.is_empty() && self.one_must_sign.is_empty()
    }
}

/// How a kind of change is counted: by one number among the people who
/// hold the power, or by steps, each among its own people.
#[derive(Clone, Copy)]
enum HowMany<'a> {
    One(Needed),
    Steps(&'a Path),
}

/// What a kind of change asks for: the power, how many, whose signature
/// counts (they hold, through their own roles, every power of each of
/// `covers`), and who has no say because the change is about them.
struct Ask<'a> {
    may: May,
    needed: HowMany<'a>,
    covers: Vec<&'a str>,
    except: Option<&'a str>,
    /// The person given a role, or who takes the roles of someone
    /// replaced. They are counted in no step of a change counted by
    /// steps: a candidate does not fill a step for their own seat. With
    /// one number they count as before, where they hold every power of
    /// the role already.
    about: Option<&'a str>,
    /// Marking someone away: the number is never more than more than
    /// half of the people who count for it.
    half_at_most: bool,
    /// Nobody is left who could replace them or change the agreement, and it lets the
    /// rest name who takes over: the share of them it takes, and the
    /// number of the last change the missing person took part in. Only
    /// people in the team by then are counted.
    rest: Option<(Needed, u64)>,
    /// Filling a role: they hold every power it has under each stage
    /// still to come as well ([`Rules::covers_from`]).
    later: bool,
}

impl State {
    /// What a change that is decided by count asks for. `None` for a change
    /// one named person makes alone (leaving, pausing an AI).
    fn ask<'a>(&'a self, act: &'a Act) -> Option<Ask<'a>> {
        let rules = &self.rules;
        // The agreement states a count for every power a role holds
        // (`rules` refuses one that does not). A power with no count is one
        // nobody holds, so the change is refused whatever stands here.
        let how_many = |kind: &str| match rules.path(kind) {
            Some(path) => HowMany::Steps(path),
            None => HowMany::One(rules.all_needed().iter().find(|(key, _)| key == kind).map(|(_, needed)| *needed).unwrap_or(Needed::All)),
        };
        // Nobody is left who could replace them: the rest name who takes over, where the agreement says so.
        let about_wait = match act {
            Act::ReplaceStart { who, takes, .. } => Some((who.as_str(), takes.as_deref())),
            Act::ReplaceFinish { start } => self.replacing.iter().find(|r| r.start == *start).map(|wait| (wait.who.as_str(), wait.takes.as_deref())),
            _ => None,
        };
        if let Some((who, takes)) = about_wait {
            if let Some((needed, last)) = self.rest_steps_in(who) {
                return Some(Ask { may: May::RemoveMember, needed: HowMany::One(needed), covers: Vec::new(), except: Some(who), about: takes, half_at_most: false, rest: Some((needed, last)), later: false });
            }
        }
        let plain = |may: May| Ask { may, needed: how_many(may.as_str()), covers: Vec::new(), except: None, about: None, half_at_most: false, rest: None, later: false };
        // Where nobody gives roles, adding someone is what fills one.
        let fills = rules.fills_with() == May::AddMember;
        Some(match act {
            Act::Add { roles, .. } => Ask { covers: roles.iter().map(String::as_str).collect(), later: fills, ..plain(May::AddMember) },
            Act::Suspend { member, .. } | Act::Unsuspend { member, .. } => Ask { covers: self.member(member).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default(), except: Some(member.as_str()), ..plain(May::RemoveMember) },
            Act::Remove { member } => Ask { covers: self.member(member).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default(), except: Some(member.as_str()), ..plain(May::RemoveMember) },
            Act::GiveRole { member, role, .. } => Ask { covers: vec![role.as_str()], about: Some(member.as_str()), later: true, ..plain(May::GiveRole) },
            Act::TakeRole { member, role } => Ask { covers: vec![role.as_str()], except: Some(member.as_str()), ..plain(May::GiveRole) },
            // Holding a role for its time again is counted as giving it
            // is, and the person it is about has no say.
            Act::RenewRole { member, role, .. } => Ask { covers: vec![role.as_str()], except: Some(member.as_str()), later: true, ..plain(May::GiveRole) },
            // Being in the team until another day is counted as adding
            // them is, and the person it is about has no say.
            Act::RenewMember { member, .. } => Ask { covers: self.member(member).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default(), except: Some(member.as_str()), later: fills, ..plain(May::AddMember) },
            Act::ChangeAgreement { document, .. } => {
                // With a later stage in force, the rules a new agreement
                // starts from are not the ones it would be compared with:
                // it is counted as any other change to the agreement.
                // A change of the name alone is counted by its own
                // number where the agreement states one. It is never
                // also one that only takes powers away: that one leaves
                // the name as it is.
                let kind = if self.renames(document) {
                    "name"
                } else if self.tightens(document) {
                    "tighten"
                } else {
                    May::ChangeAgreement.as_str()
                };
                Ask { needed: how_many(kind), ..plain(May::ChangeAgreement) }
            }
            // Opening a link anyone joins through is counted as adding a member with its role is.
            // Whoever gives roles signs no part of it, so those who open it can do all the role ever can.
            Act::OpenLink { .. } => Ask { covers: vec![rules.join_open.as_deref()?], later: true, ..plain(May::AddMember) },
            Act::EndTeam => plain(May::EndTeam),
            // Saying the agreement was looked at again and stays is
            // counted as changing it is.
            Act::Looked { .. } => plain(May::ChangeAgreement),
            Act::SignFor { .. } => plain(May::Sign),
            // Replacing someone who cannot act, where the others do it,
            // is counted as removing them is.
            // Whoever takes their roles fills no step of it.
            Act::ReplaceStart { who, takes, .. } if matches!(rules.if_someone_cannot_act, IfSomeoneCannotAct::TheOthers { .. }) => Ask { covers: self.member(who).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default(), except: Some(who.as_str()), about: takes.as_deref(), half_at_most: true, ..plain(May::RemoveMember) },
            Act::ReplaceFinish { start } if matches!(rules.if_someone_cannot_act, IfSomeoneCannotAct::TheOthers { .. }) => {
                let wait = self.replacing.iter().find(|r| r.start == *start)?;
                Ask { covers: self.member(&wait.who).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default(), except: Some(wait.who.as_str()), about: wait.takes.as_deref(), half_at_most: true, ..plain(May::RemoveMember) }
            }
            _ => return None,
        })
    }

    /// True when marking this person away falls to the rest of the
    /// team, who name the person to take over: a page asks for that
    /// person before the change is proposed.
    pub fn rest_decides(&self, who: &str) -> bool {
        self.rest_steps_in(who).is_some()
    }

    /// Where the agreement lets the rest of the team name who takes
    /// over, and nobody is left who could replace this person: the share
    /// it takes and the number of the last change the person took part
    /// in.
    ///
    /// Nobody is left where no one else taking part runs the team, and
    /// where those who do can neither reach the count that marks this
    /// person away nor pass a new agreement: someone who only signs for
    /// the team is no help to one whose last board member is gone.
    fn rest_steps_in(&self, who: &str) -> Option<(Needed, u64)> {
        let (needed, _) = self.rules.rest_takes_over?;
        let target = self.person(who).filter(|member| member.away.is_none() && self.runs(member))?;
        let another = self.members.iter().any(|m| m.kind == Kind::Person && m.away.is_none() && m.did != who && self.runs(m)) && self.others_could_mend(who);
        // Someone who has placed nothing since they joined was last seen joining.
        (!another).then_some((needed, target.last.max(target.since)))
    }

    /// Whether the others could mark this person away, or pass a new
    /// agreement, as the agreement counts each, had every one of them who
    /// takes part signed.
    fn others_could_mend(&self, who: &str) -> bool {
        let everyone: Vec<String> = self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none() && m.did != who).map(|m| m.did.clone()).collect();
        let needed = |may: May| match self.rules.path(may.as_str()) {
            Some(path) => HowMany::Steps(path),
            None => HowMany::One(self.rules.needed(may).unwrap_or(Needed::All)),
        };
        let covers = self.member(who).map(|m| m.roles.iter().map(String::as_str).collect()).unwrap_or_default();
        let replaces = Ask { may: May::RemoveMember, needed: needed(May::RemoveMember), covers, except: Some(who), about: None, half_at_most: true, rest: None, later: false };
        let changes = Ask { may: May::ChangeAgreement, needed: needed(May::ChangeAgreement), covers: Vec::new(), except: None, about: None, half_at_most: false, rest: None, later: false };
        self.enough_of(&replaces, &everyone).is_ok() || (!self.rules.a_new_agreement_needs_everyone && self.enough_of(&changes, &everyone).is_ok())
    }

    /// Whether these roles together can do all that the change covers, and
    /// for filling a role, all it can do once a later stage comes.
    fn covers(&self, ask: &Ask<'_>, held: &[String]) -> bool {
        self.rules.covered(&ask.covers, held)
            && (!ask.later
                || crate::rules::comes_by_itself(self.to_come().into_iter()).all(|stage| {
                    let by = self.rules.filled_by(ask.may, &stage.then);
                    ask.covers.iter().all(|role| self.rules.covers_from(role, held, &stage.then, by))
                }))
    }

    fn count(&self, ask: &Ask<'_>, agreed: &[String]) -> (usize, usize, Vec<String>) {
        if let Some((needed, last)) = ask.rest {
            // People who came in after the missing person last took
            // part are not counted: nobody fills the team to carry this.
            let rest: Vec<&Member> = self.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none() && Some(m.did.as_str()) != ask.except && m.since <= last).collect();
            return (rest.iter().filter(|m| agreed.contains(&m.did)).count(), needed.of(rest.len()).min(rest.len()), rest.iter().filter(|m| !agreed.contains(&m.did)).map(|m| m.did.clone()).collect());
        }
        let needed = match ask.needed {
            HowMany::One(needed) => needed,
            HowMany::Steps(path) => {
                // Every counted step has its number exactly when the
                // sums meet: no step asks for nobody.
                let steps = self.steps(path, ask, agreed);
                let counted: Vec<&StepProgress> = steps.iter().filter(|step| !step.passed_over).collect();
                let mut could_sign: Vec<String> = counted.iter().filter(|step| step.have < step.needed).flat_map(|step| step.could_sign.iter().cloned()).collect();
                could_sign.sort();
                could_sign.dedup();
                return (counted.iter().map(|step| step.have.min(step.needed)).sum(), counted.iter().map(|step| step.needed).sum(), could_sign);
            }
        };
        let everyone = self.holders(ask.may);
        let holders: Vec<&Member> = everyone.iter().copied().filter(|m| Some(m.did.as_str()) != ask.except).collect();
        let counts: Vec<&&Member> = holders.iter().filter(|m| self.covers(ask, &m.roles)).collect();
        let needed = match needed {
            // A share is of the people whose signature counts for this
            // change, the one it is about included: leaving them out of
            // the number would let exactly half remove someone and so
            // become more than half. They cannot sign it, so it is never
            // more than the others.
            Needed::Share(share) => share.of(everyone.iter().filter(|m| self.covers(ask, &m.roles)).count()).min(counts.len()),
            needed => needed.of(holders.len()).min(holders.len()),
        };
        let needed = if ask.half_at_most { needed.min(Share::MoreThanHalf.of(everyone.iter().filter(|m| self.covers(ask, &m.roles)).count()).min(counts.len())) } else { needed };
        let have = counts.iter().filter(|m| agreed.contains(&m.did)).count();
        (have, needed, counts.iter().filter(|m| !agreed.contains(&m.did)).map(|m| m.did.clone()).collect())
    }

    /// How each step of a path stands for this change. Empty when the
    /// change cannot be made by this path at all, which [`State::count`]
    /// then reports as nobody being able to:
    ///
    /// - a step has nobody in it, or a confirming step's only people are
    ///   the person the change is about;
    /// - every step's only person is the one the change is about;
    /// - the roles of the steps that are counted do not, together, hold
    ///   every power of the role given or of the person removed. Only
    ///   steps that count a role's holders say what the signers hold: a
    ///   step passed over does not, and a confirming step does not, since
    ///   it can have its number without any one role signing. So a lower
    ///   body alone never seats or removes a higher one.
    ///
    /// The person a change is about, the person given a role, and the
    /// person who takes the roles of someone replaced, are counted in no
    /// step. A step of a role held only by them is passed over when
    /// another step remains. A share is of
    /// the people in the step, that person included, as for one count.
    /// A confirming step's number is never made smaller for someone who
    /// is not in the team, or who is the person the change is about.
    fn steps(&self, path: &Path, ask: &Ask<'_>, agreed: &[String]) -> Vec<StepProgress> {
        let left_out = |did: &str| ask.except == Some(did) || ask.about == Some(did);
        let mut steps: Vec<StepProgress> = Vec::new();
        for step in &path.steps {
            let everyone = self.step_people(step);
            let people: Vec<&&Member> = everyone.iter().filter(|m| !left_out(&m.did)).collect();
            let confirms = matches!(step.of, StepOf::Confirmed(_));
            if everyone.is_empty() || (confirms && people.is_empty()) {
                return Vec::new();
            }
            let needed = match (&step.of, step.needed) {
                (StepOf::Confirmed(_), Needed::Count(count)) => count as usize,
                // All, or a share, is of the roles' holders and of every
                // person named, in the team or not: a named person who
                // left is not counted around.
                (StepOf::Confirmed(WhoMayPause::Named { people: named, .. }), needed) => needed.of(everyone.len() + named.iter().filter(|did| !everyone.iter().any(|m| m.did == **did)).count()),
                (StepOf::Confirmed(_), needed) => needed.of(everyone.len()),
                (StepOf::Role(_), Needed::Share(share)) => share.of(everyone.len()).min(people.len()),
                (StepOf::Role(_), needed) => needed.of(people.len()).min(people.len()),
            };
            let needed = if ask.half_at_most && matches!(step.of, StepOf::Role(_)) { needed.min(Share::MoreThanHalf.of(everyone.len()).min(people.len())) } else { needed };
            steps.push(StepProgress {
                of: step.of.clone(),
                says: step.says.clone(),
                have: people.iter().filter(|m| agreed.contains(&m.did)).count(),
                needed,
                could_sign: people.iter().filter(|m| !agreed.contains(&m.did)).map(|m| m.did.clone()).collect(),
                passed_over: people.is_empty(),
            });
        }
        if steps.iter().all(|step| step.passed_over) {
            return Vec::new();
        }
        let counted: Vec<String> = steps.iter().filter(|step| !step.passed_over).filter_map(|step| if let StepOf::Role(role) = &step.of { Some(role.clone()) } else { None }).collect();
        if !self.covers(ask, &counted) {
            return Vec::new();
        }
        steps
    }

    /// The giving of each role this change adds someone straight into
    /// that has a say in the team: joining as organizer takes what
    /// making a member an organizer takes, whether giving a role is
    /// counted by steps or by one number. That is a role holding a counted power ([`COUNTED`]),
    /// or one whose holders a step counts, now or in a later stage: a
    /// role that only votes in a step is guarded as one that acts, or
    /// those who add members could fill it and carry its step. So is a
    /// role that a later stage gives anything it cannot do today: who may
    /// fill that one is asked of those who give roles
    /// ([`Rules::covers_from`]). Such an
    /// addition takes the steps for giving the role too. Empty for any
    /// other change, and for a role with no such say: joining as a
    /// plain member takes only what adding a member takes.
    fn seats(&self, act: &Act) -> Vec<Act> {
        // Keeping a person in the team longer takes what adding them
        // into the roles they hold would.
        let (member, roles, agreement) = match act {
            Act::Add { member, roles, agreement, .. } => (member, roles.clone(), agreement),
            Act::RenewMember { member, agreement, .. } => (member, self.member(member).map(|m| m.roles.clone()).unwrap_or_default(), agreement),
            _ => return Vec::new(),
        };
        let by_steps = self.rules.path(May::GiveRole.as_str()).is_some();
        // Where giving a role is one number, the role must be one
        // somebody can give, and one that does more than invite: a role
        // nobody gives is joined by what adding a member takes, and
        // those who invite may still bring in someone who invites.
        if !by_steps && !self.rules.roles.iter().any(|(_, may)| may.contains(&May::GiveRole)) {
            return Vec::new();
        }
        let counts = |may: &May| COUNTED.contains(may) && (by_steps || *may != May::AddMember);
        let in_a_step = |rules: &Rules, role: &String| rules.all_paths().iter().any(|(_, path)| path.roles().contains(role));
        let to_come: Vec<&Later> = crate::rules::comes_by_itself(self.to_come().into_iter()).collect();
        // Inviting is no more of a say later than it is today.
        let gains = |role: &String| to_come.iter().any(|stage| stage.then.app_may(role).iter().any(|power| !self.rules.app_may(role).contains(power)) || stage.then.may(role).iter().any(|may| *may != May::AddMember && !self.rules.may(role).contains(may)));
        let has_a_say = |role: &String| gains(role) || self.rules.may(role).iter().any(counts) || in_a_step(&self.rules, role) || self.rules.later.iter().any(|stage| stage.then.may(role).iter().any(counts) || in_a_step(&stage.then, role));
        // Someone kept longer is counted as a role kept longer is: their
        // own signature counts for nothing, in a number or in a step.
        let kept = matches!(act, Act::RenewMember { .. });
        roles.iter().filter(|role| has_a_say(role)).map(|role| if kept { Act::RenewRole { member: member.clone(), role: role.clone(), agreement: agreement.clone() } } else { Act::GiveRole { member: member.clone(), role: role.clone(), agreement: agreement.clone() } }).collect()
    }

    /// The steps of a change the agreement counts by steps, as they
    /// stand with these people having signed. Empty for any other.
    fn step_progress(&self, act: &Act, agreed: &[String]) -> Vec<StepProgress> {
        match self.ask(act).filter(|_| !self.alone(act, agreed)) {
            Some(ask) => match ask.needed {
                HowMany::Steps(path) => self.steps(path, &ask, agreed),
                HowMany::One(_) => Vec::new(),
            },
            None => Vec::new(),
        }
    }

    /// The people whose signature a new version of the agreement still
    /// needs because the agreement asks every person for it
    /// ([`Rules::a_new_agreement_needs_everyone`]). Empty when it does
    /// not, and for a change of the name alone that the agreement counts
    /// by a number of its own: everyone signed the version that says so.
    ///
    /// Whatever the agreement asks, a version that asks notice before
    /// leaving of more people or for longer, or that drops or shortens
    /// the notice before a removal, takes the signature of every person,
    /// whoever is away too: those are listed as well.
    fn everyone_for_a_new_agreement(&self, document: &Value, agreed: &[String]) -> Vec<String> {
        // Asked of a team whose roles are called so already, as in
        // [`apply`], the names do not match a second time and this says
        // nothing of notice to leave: that is checked there by itself.
        let binds = crate::rules::rules(document).is_ok_and(|(new, _)| self.rules.called_as_in(&new).is_ok_and(|mine| mine.asks_more_notice_to_leave(&new)) || self.rules.eases_removal_notice(&new));
        if binds {
            return self.members.iter().filter(|member| member.kind == Kind::Person && !agreed.contains(&member.did)).map(|member| member.did.clone()).collect();
        }
        if !self.rules.a_new_agreement_needs_everyone || self.renames(document) {
            return Vec::new();
        }
        self.members.iter().filter(|member| member.kind == Kind::Person && member.away.is_none() && !agreed.contains(&member.did)).map(|member| member.did.clone()).collect()
    }

    /// Checks that enough of the people who may make this change are among
    /// `agreed`. A number larger than the people there are means all of them.
    fn enough(&self, act: &Act, agreed: &[String]) -> Result<(), String> {
        match self.ask(act) {
            Some(ask) => self.enough_of(&ask, agreed),
            None => Ok(()),
        }
    }

    /// True where this count stands at a tie: it needs more than half,
    /// as one number, and exactly half of the people who count for it
    /// are among `agreed`, one of them at least someone other than the
    /// tie-breaker. Never for a change whose count leaves the
    /// tie-breaker out because it is about them.
    fn tied(&self, ask: &Ask<'_>, agreed: &[String]) -> bool {
        let Some(tie) = &self.rules.tie_breaker else { return false };
        if ask.rest.is_some() || ask.half_at_most || !matches!(ask.needed, HowMany::One(Needed::Share(Share::MoreThanHalf))) {
            return false;
        }
        if ask.except == Some(tie.who.as_str()) || ask.about == Some(tie.who.as_str()) {
            return false;
        }
        let counted: Vec<&Member> = self.holders(ask.may).into_iter().filter(|m| self.covers(ask, &m.roles)).collect();
        // The tie-breaker's own signature is never the whole of the half.
        if !counted.iter().any(|m| m.did != tie.who && Some(m.did.as_str()) != ask.except && agreed.contains(&m.did)) {
            return false;
        }
        let (have, needed, _) = self.count(ask, agreed);
        have < needed && have * 2 == counted.len()
    }

    /// True for a change the agreement's tie-breaker can settle: adding
    /// someone, a link to join with, giving a role or keeping it longer,
    /// keeping someone longer, signing for the team, and removing a
    /// person. Never one about the tie-breaker or an AI that answers to
    /// them, never a new version of the agreement, and never ending the
    /// team.
    fn tie_settles(&self, act: &Act) -> bool {
        let Some(tie) = &self.rules.tie_breaker else { return false };
        let who = tie.who.as_str();
        let theirs = |did: &str| did == who || self.member(did).is_some_and(|member| member.answers_to.as_deref() == Some(who));
        match act {
            Act::Add { member, answers_to, .. } => member != who && answers_to.as_deref() != Some(who),
            Act::GiveRole { member, .. } | Act::RenewRole { member, .. } | Act::RenewMember { member, .. } => !theirs(member),
            Act::Remove { member } => self.person(member).is_some() && !theirs(member),
            Act::OpenLink { .. } | Act::SignFor { .. } => true,
            _ => false,
        }
    }

    /// True where this change, signed by these people, stands at a tie
    /// that the agreement's tie-breaker can settle once it has been
    /// shown to the team for the days the agreement says.
    pub fn at_a_tie(&self, act: &Act, agreed: &[String]) -> bool {
        self.tie_settles(act) && self.ask(act).is_some_and(|ask| self.tied(&ask, agreed))
    }

    fn enough_of(&self, ask: &Ask<'_>, agreed: &[String]) -> Result<(), String> {
        let (have, needed, _) = self.count(ask, agreed);
        if needed == 0 {
            return Err(format!("Nobody in the team may do this ({}).", ask.may.as_str()));
        }
        if have < needed {
            if let Some(tie) = self.tie.filter(|_| self.tied(ask, agreed)) {
                match tie {
                    Tie::Settled => return Ok(()),
                    Tie::Expired => return Err(format!("{have} of {needed} signed, which is exactly half. A tie over a removal can be settled for {REMOVAL_KEEPS_DAYS} days after its days are over, and that time has passed. Show it again.")),
                    Tie::Waits => {}
                }
                let days = self.rules.tie_breaker.as_ref().map(|tie| tie.after_days).unwrap_or(0);
                return Err(format!("{have} of {needed} signed, which is exactly half of the people who count for this ({}). Once it has been shown to the team for {days} days, the signature of the person the agreement names to settle a tie makes it.", ask.may.as_str()));
            }
            if let HowMany::Steps(path) = ask.needed {
                let short: Vec<String> = self
                    .steps(path, ask, agreed)
                    .iter()
                    .filter(|step| !step.passed_over && step.have < step.needed)
                    .map(|step| match &step.of {
                        StepOf::Role(role) => format!("{} of {} of the role \"{role}\"", step.have, step.needed),
                        StepOf::Confirmed(_) => format!("{} of {} of the people who confirm", step.have, step.needed),
                    })
                    .collect();
                return Err(format!("Not every step has its number yet ({}): {}.", ask.may.as_str(), short.join(", ")));
            }
            return Err(format!("{have} of {needed} signed. It needs {needed} of the people who may do this ({}).", ask.may.as_str()));
        }
        Ok(())
    }

    /// How a proposal stands with these people having signed it: "1 of 2
    /// signed", and who could still sign. It says nothing of whether the
    /// change would otherwise apply; [`apply`] does.
    pub fn progress(&self, act: &Act, agreed: &[String]) -> Progress {
        if let Act::StandingYes { member, power, .. } = act {
            let target = self.member(member);
            let rule = target.and_then(|m| if let Held::Ask(asks) = self.held(m, power) { asks.into_iter().find(|rule| rule.standing_yes_hours.is_some()) } else { None });
            if let (Some(target), Some(rule)) = (target, rule) {
                let (counted, needed, all) = self.yes_count(rule, target, power, agreed);
                return Progress { have: counted.len(), needed: needed.max(1), could_sign: all.into_iter().filter(|did| !agreed.contains(did)).collect(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
            }
        }
        if let Act::Happened { event, .. } = act {
            if let Some(stage) = self.to_come().into_iter().find(|stage| stage.id == *event) {
                if let When::Confirmed { .. } = &stage.when {
                    let can = self.may_confirm(stage);
                    let needed = self.confirmations(stage);
                    return Progress { have: can.iter().filter(|member| agreed.contains(&member.did)).count(), needed: needed.max(1), could_sign: can.iter().filter(|member| !agreed.contains(&member.did)).map(|member| member.did.clone()).collect(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
                }
            }
        }
        // Of a pair, neither removes the other alone: nobody can sign it.
        if matches!(act, Act::Remove { member } | Act::Suspend { member, .. } if self.one_of_a_pair(member)) {
            return Progress { have: 0, needed: 0, could_sign: Vec::new(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
        }
        let mut steps = self.step_progress(act, agreed);
        let (mut have, mut needed, mut could_sign) = match self.ask(act).filter(|_| !self.alone(act, agreed)) {
            Some(ask) => self.count(&ask, agreed),
            None => (0, 0, Vec::new()),
        };
        // Joining straight into a role that is given by steps takes
        // those steps too. The count for adding a member, where it is
        // one number, is then shown as a step of its own before them.
        let seats = self.seats(act);
        // Nobody can add this member at all: no step of giving a role changes that.
        if !seats.is_empty() && needed == 0 {
            return Progress { have: 0, needed: 0, could_sign: Vec::new(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
        }
        let seats_by_steps = self.rules.path(May::GiveRole.as_str()).is_some();
        if !seats.is_empty() && !seats_by_steps && steps.is_empty() {
            // One number for adding and one for giving the role: the
            // part furthest from its number is what is shown, and who
            // could still sign is asked of every part that lacks it.
            if have >= needed {
                could_sign.clear();
            }
            for seat in &seats {
                let Some(ask) = self.ask(seat) else { continue };
                let (seat_have, seat_needed, seat_could) = self.count(&ask, agreed);
                if seat_needed == 0 {
                    return Progress { have: 0, needed: 0, could_sign: Vec::new(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
                }
                if seat_have < seat_needed {
                    could_sign.extend(seat_could);
                }
                if seat_needed.saturating_sub(seat_have) > needed.saturating_sub(have) {
                    (have, needed) = (seat_have.min(seat_needed), seat_needed);
                }
            }
            have = have.min(needed);
            could_sign.sort();
            could_sign.dedup();
        } else if !seats.is_empty() {
            if steps.is_empty() {
                let roles: Vec<String> = self.rules.roles.iter().filter(|(_, may)| may.contains(&May::AddMember)).map(|(role, _)| role.clone()).collect();
                steps.push(StepProgress { of: StepOf::Confirmed(WhoMayPause::Named { roles, people: Vec::new() }), says: None, have: have.min(needed), needed, could_sign: could_sign.clone(), passed_over: false });
            }
            // Who could still sign is asked step by step here: nobody
            // more is needed for a part that has its number.
            if have >= needed {
                could_sign.clear();
            }
            have = have.min(needed);
            for seat in &seats {
                let mut seat_steps = self.step_progress(seat, agreed);
                // Giving the role is one number while adding a member is
                // counted by steps: that number stands as a step of its own.
                if seat_steps.is_empty() && !seats_by_steps {
                    if let Some(ask) = self.ask(seat) {
                        let (seat_have, seat_needed, seat_could) = self.count(&ask, agreed);
                        if seat_needed > 0 {
                            let roles: Vec<String> = self.rules.roles.iter().filter(|(_, may)| may.contains(&May::GiveRole)).map(|(role, _)| role.clone()).collect();
                            seat_steps.push(StepProgress { of: StepOf::Confirmed(WhoMayPause::Named { roles, people: Vec::new() }), says: None, have: seat_have.min(seat_needed), needed: seat_needed, could_sign: seat_could, passed_over: false });
                        }
                    }
                }
                // A role nobody can give by its steps: the change cannot be made.
                if seat_steps.is_empty() {
                    return Progress { have: 0, needed: 0, could_sign: Vec::new(), must_sign: Vec::new(), one_must_sign: Vec::new(), steps: Vec::new() };
                }
                for step in seat_steps.iter().filter(|step| !step.passed_over) {
                    have += step.have.min(step.needed);
                    needed += step.needed;
                    could_sign.extend(step.could_sign.iter().filter(|_| step.have < step.needed).cloned());
                }
                steps.extend(seat_steps);
            }
            could_sign.sort();
            could_sign.dedup();
        }
        let must: Option<&String> = match act {
            Act::Add { member, kind: Kind::Person, .. } => Some(member),
            Act::Add { kind: Kind::Ai, answers_to, .. } => answers_to.as_ref(),
            _ => None,
        };
        if let Act::ChangeAgreement { document, .. } = act {
            let must_sign = self.everyone_for_a_new_agreement(document, agreed);
            return Progress { have, needed, could_sign: could_sign.into_iter().filter(|did| !must_sign.contains(did)).collect(), must_sign, one_must_sign: Vec::new(), steps: steps.clone() };
        }
        // Saying the agreement was looked at again and stays takes what a
        // new version of it would: every person, where the agreement says so.
        if matches!(act, Act::Looked { .. }) && self.rules.a_new_agreement_needs_everyone {
            let must_sign: Vec<String> = self.members.iter().filter(|member| member.kind == Kind::Person && member.away.is_none() && !agreed.contains(&member.did)).map(|member| member.did.clone()).collect();
            return Progress { have, needed, could_sign: could_sign.into_iter().filter(|did| !must_sign.contains(did)).collect(), must_sign, one_must_sign: Vec::new(), steps: steps.clone() };
        }
        let one_of: Vec<String> = match act {
            Act::Add { kind: Kind::Ai, answers_to: None, answers_to_role: Some(role), .. } => self.role_holders(role).iter().map(|m| m.did.clone()).collect(),
            _ => Vec::new(),
        };
        let one_must_sign = if one_of.iter().any(|did| agreed.contains(did)) { Vec::new() } else { one_of };
        Progress { have, needed, could_sign, must_sign: must.filter(|did| !agreed.contains(did)).cloned().into_iter().collect(), one_must_sign, steps }
    }

    /// True when removing this person would be one person's act against
    /// the only other who could do the same to them: of everyone whose
    /// signature counts for it, the person is one and exactly one other
    /// is left, and each of the two could do it to the other (someone
    /// above the person removes them as before). This one is not left
    /// to whoever moves first. Taking a role from the person so that
    /// they stop being one of the pair is refused with it. Replacing
    /// someone who cannot act is not: it waits, and the person can
    /// cancel it.
    fn one_of_a_pair(&self, member: &str) -> bool {
        let act = Act::Remove { member: member.to_string() };
        let (Some(ask), Some(target)) = (self.ask(&act), self.member(member)) else { return false };
        match ask.needed {
            HowMany::One(_) => {
                // Someone marked away is still one of a pair: whoever is left does not remove them alone.
                let counted: Vec<&Member> = self.members.iter().filter(|m| m.kind == Kind::Person && (m.away.is_none() || m.did == member) && self.rules.may_of(&m.roles).contains(&ask.may) && self.covers(&ask, &m.roles)).collect();
                counted.len() == 2 && counted.iter().any(|m| m.did == member) && counted.iter().all(|m| self.rules.covered(&m.roles, &target.roles))
            }
            HowMany::Steps(path) => {
                let mut others: Vec<&str> = Vec::new();
                let mut inside = false;
                for step in &path.steps {
                    for person in self.step_people(step) {
                        if person.did == member {
                            inside = true;
                        } else if !others.contains(&person.did.as_str()) {
                            others.push(person.did.as_str());
                        }
                    }
                }
                inside && others.len() == 1 && self.member(others[0]).is_some_and(|other| self.rules.covered(&other.roles, &target.roles) && self.rules.covered(&target.roles, &other.roles))
            }
        }
    }

    /// True for a change one person makes about themselves with nobody
    /// else's signature: giving up a role of their own. `agreed` holds
    /// them when they have signed.
    fn alone(&self, act: &Act, agreed: &[String]) -> bool {
        matches!(act, Act::TakeRole { member, .. } if agreed.len() == 1 && agreed[0] == *member)
    }
}

const ONE_OF_A_PAIR: &str = "Two people can remove someone here, and this is one of them. Neither removes the other alone: one of them leaves, or the team is ended.";
const PAIR_ROLE: &str = "Two people can remove someone here, and this is one of them. Taking this role from them would leave it to the other alone. They give it up themselves, or sign this too.";
/// A removal the team was shown can be made for this long after its days are over.
pub const REMOVAL_KEEPS_DAYS: u64 = 30;
const SUSPENDED: &str = "The team suspended you, so you take no part in it until the team lifts that. You can still leave.";
const NO_KEYS: &str = "Whoever joins a team, or signs in it from outside because its agreement names them, names the key from their recovery phrase with their signature. This signature names none.";
const NOT_AS_NAMED: &str = "This is not the recovery phrase's key the team's agreement names for this person.";
const NOT_A_PERSON: &str = "Someone who is not a person in the team signed this change. Only the people it takes sign one.";
const KEYS_NOT_HERE: &str = "Someone names their keys in what they sign to join the team, or from outside because its agreement names them, and nowhere else.";
const NOT_KNOWN_BY_KEYS: &str = "a signature does not hold: the team does not know the signer's keys";
const AWAY: &str = "You are marked away in this team. Say you are back first: you are counted again at once.";
const NOBODY_YET: &str = "The team's agreement names nobody to take over yet. Change the agreement to say who does: the others, counted as removing someone is, or a person named.";
const NOBODY_YET_FOR_ONE: &str = "The team's agreement names nobody to take over when someone who may change it cannot act. That is an answer only while one person may. Change the agreement to say who takes over first: the others, counted as removing someone is, or a person named.";
const KEEPS_COPIES_ONLY: &str = "A computer that keeps copies for the team holds no role, answers to nobody and has no end date.";
const NO_ANSWERER: &str = "An AI is in a team under a person in the team who answers for it, or under a role whose holders do.";
const RESUME_IS_OLD: &str = "Something in the team changed since this resume was written: a pause, someone or a role taken away, or the agreement. Resume it again as the team stands now.";
const NOT_A_TOOL: &str = "That names no tool: \"app:<the app's id>\" for everything an app does in the team, or \"app:<the app's id>:<the tool's id>\" for one tool.";
const NOT_AN_AI: &str = "An AI cannot hold this. No AI can own a team, change or end its agreement, add or remove members, give roles, sign for the team, or decide what is kept or deleted.";

/// The name under which the time is asked that the days of "too few
/// people" count from ([`State::below_since`]): `since:` and the hash of
/// the change that took the team below its number.
///
/// That change may rest on the network's time itself (a leaving on
/// notice, the end of someone's day), and the time it was made by is
/// not the time a count of days can safely start from: whoever placed
/// it could have had it timed long before anyone else saw it. So the
/// two are asked apart, and whoever answers gives, under this name, a
/// time not before someone else in the team had seen the change.
pub fn since_key(entry: &str) -> String {
    format!("since:{entry}")
}

/// Works out the team a founding agreement starts, from the document and
/// the records of the people who signed it. The team exists once every
/// person the agreement names has signed.
///
/// Only the records of making and signing it are read. A record is dated by
/// whoever writes it, so a "no" or a withdrawal dated before the last
/// signature can be written long after the team began, by anyone who started
/// it, and the team would be gone for everybody. Before a home is made for a
/// new team, its founding agreement is looked at as an agreement
/// (`flowsta_agreements::standing`), where a "no" counts.
pub fn found(document: &Value, signed: &[Value], records: &impl Records) -> Result<State, String> {
    let (rules, founders) = rules(document).map_err(|problems| problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" "))?;
    let agreement = format::check(document).map_err(|_| "The founding agreement does not read.".to_string())?;
    if agreement.replaces.is_some() {
        return Err("This is a later version of an agreement. A team is found by its first.".into());
    }
    if let Some(problem) = agreement.before_signing().first() {
        return Err(problem.to_string());
    }
    // Whoever made it is one of them: so every record it takes to be a team
    // is checked by what the agreement says, and by nothing outside it.
    if !founders.iter().any(|(did, _)| Some(did) == agreement.made_by.as_ref()) {
        return Err("Whoever makes a team's agreement is one of the people who start the team.".into());
    }
    // Everyone who starts it names their keys in it, and signs it with a
    // device those keys vouch for: their identity's key alone is no signature.
    let named = keys_named(document).map_err(|(_, why)| why)?;
    let mut keys: Vec<(String, KnownKeys)> = Vec::new();
    for (did, _) in &founders {
        let (_, theirs) = named.iter().find(|(have, _)| have == did).ok_or("The team does not exist yet: its agreement does not name the keys of everyone who starts it.")?;
        keys.push((did.clone(), KnownKeys::named(theirs, did, None)?));
    }
    let by_device = |record: &format::Signed| !keys.iter().any(|(did, _)| *did == record.signer) || record.device_key.is_some_and(|key| format::did_key(&record.signer) != Some(key));
    let checked: Vec<format::Checked> = signed.iter().filter_map(|record| format::check_signed(&agreement, record, &InTeam { keys: &keys, beside: records }).ok()).filter(|checked| matches!(checked.signed.act, format::Act::Made | format::Act::Sign) && by_device(&checked.signed)).collect();
    let last = checked.iter().map(|c| c.signed.at).max().unwrap_or(0);
    let standing = format::standing(&agreement, &checked, last, &|_, _, _| None);
    if !standing.made {
        return Err("The team does not exist yet: the record of the one who made its agreement is missing.".into());
    }
    if standing.complete_at.is_none() {
        return Err("The team does not exist yet: not everyone who starts it has signed its agreement.".into());
    }
    let members = founders.into_iter().map(|(did, roles)| Member { did, kind: Kind::Person, roles, answers_to: None, answers_to_role: None, until: None, paused: None, since: 0, away: None, last: 0 }).collect();
    let state = State { asks_from: rules.hash.clone(), team: rules.hash.clone(), head: rules.hash.clone(), rules, members, ended: false, number: 0, replacing: Vec::new(), acted: Vec::new(), paused_tools: Vec::new(), standing: Vec::new(), happened: Vec::new(), due: None, shown: Vec::new(), objections: Vec::new(), rules_ended: Vec::new(), links: Vec::new(), turned_away: Vec::new(), suspended: Vec::new(), notices: Vec::new(), look_asks: Vec::new(), to_look: Vec::new(), held: Vec::new(), keys, cuts: Default::default(), done: Vec::new(), taken_back: Vec::new(), below_since: None, tie: None };
    // Nobody starts a team with more in a role than it holds: by the
    // agreement as written, and by a stage that is in force from the start.
    if let Some(over) = state.over_its_most() {
        return Err(over);
    }
    state.knows_whom_it_names(&state.rules)?;
    let at = state.team.clone();
    let mut state = state.settled(&at);
    if let Some(over) = state.over_its_most() {
        return Err(over);
    }
    // A team does not start already on its way to ending by itself.
    if let Some((people, _)) = state.rules.team_ends.below.filter(|(people, _)| state.people() < *people as usize) {
        return Err(format!("The agreement says the team ends once it has fewer than {people} people, and {} start it. Start with that many, or state a smaller number.", state.people()));
    }
    // Measured against the moment the agreement was complete, which
    // never moves: not against records added to it afterwards.
    if state.rules.team_ends.on.is_some_and(|on| standing.complete_at.is_some_and(|complete| on <= complete)) {
        return Err("The day the agreement says the team ends on has passed already.".into());
    }
    state.note_held(None, &at);
    if [May::AddMember, May::ChangeAgreement].iter().any(|may| state.rules.path(may.as_str()).is_some_and(|path| !state.can_complete(path))) {
        return Err("The agreement counts a change by steps, and the people who start this team could not complete one of them. Each step needs the people its number asks for among those who start the team.".into());
    }
    if !state.can_go_on() {
        return Err("Nobody who starts this team may add a member. Give that to at least one of their roles.".into());
    }
    if !state.someone_may_change() {
        return Err("Nobody who starts this team may change its agreement. Someone always can: give that to at least one of their roles.".into());
    }
    Ok(state)
}

/// Applies one change to a team, or says in a sentence why it does not
/// apply. Nothing here trusts the Vault that wrote the change: who may do
/// what, how many must sign and what no AI can hold are all checked here.
///
/// `sealed` gives the network's time for a placed change, by its hash: a
/// time that clocks other than its writer's stand behind. It is asked
/// when a wait is being measured (someone who cannot act) and when a
/// change says a stage's date has come: a record's own time is its
/// writer's, so a wait runs between two such times and a date is read
/// from one. Every reader must get the same time for the same change, or
/// they would disagree on the team: give a time worked out the same way
/// everywhere from what every reader holds, and `None` until it is found.
/// It is also asked for how long a change has been shown to the team,
/// and for when a role held for a number of days was given. Such a term
/// can run for years, so the time for a change must stay the same for as
/// long as the team is read.
///
/// One thing it is asked for is not a change: the team's id, for a role
/// or a stage held since the team was founded. Give the network's time
/// for the founding agreement, worked out the same way as for a change,
/// and `None` where there is none: a term in days held from the start
/// then has no end that can be read, which is the safe side.
///
/// An entry's hash does not cover its signatures, so a copy that does
/// not hold has the same hash as the one that does. The time given must
/// be that of the entry that holds and was placed: never of a copy that
/// was set aside, or a wait could be run down before anyone was shown
/// anything.
///
/// Whose signatures hold is read from the team's history alone. `records`
/// is taken as by every other check here, and asked nothing.
pub fn apply(state: &State, entry: &Entry, _records: &impl Records, sealed: &dyn Fn(&str) -> Option<u64>) -> Result<State, String> {
    let proposal = &entry.proposal;
    // A version that calls a role by another name is read against the
    // team with the role called so already: whoever holds it holds it
    // still, and what differs beside the name is what the version changes.
    let called;
    let state = match &proposal.act {
        Act::ChangeAgreement { document, .. } => match state.called_as_in(document)? {
            Some(read) => {
                called = read;
                &called
            }
            None => state,
        },
        _ => state,
    };
    let hash = proposal.hash();
    let rules = &state.rules;
    if state.ended {
        return Err("The team has ended.".into());
    }
    if proposal.team != state.team {
        return Err("This change is for another team.".into());
    }
    if entry.previous != state.head || entry.number != state.number + 1 {
        return Err("This change does not follow the last change in the team's history.".into());
    }
    if state.done.contains(&hash) {
        return Err("This change was already made.".into());
    }
    if matches!(proposal.act, Act::DevicesOff { .. }) {
        return state.devices_off(entry);
    }
    if state.taken_back.iter().any(|(taken, by)| *taken == hash && *by == proposal.by) {
        return Err("Whoever proposed this change took it back.".into());
    }

    // Who agreed: every signature must hold, each person once, none dated
    // after the proposal stopped being open.
    let mut agreed: Vec<String> = Vec::new();
    let mut stranger = false;
    let mut keys = state.keys.clone();
    for signature in &entry.signatures {
        let who = signature.signer.as_str();
        if !state.may_sign(proposal, who) {
            // Refused below, once it is said who may propose and place a
            // change. It is not checked: what it takes to check it lies
            // outside the team's history, and readers could differ on it.
            stranger = true;
        } else if let Some(known) = state.signed_on(proposal, &hash, signature)? {
            match keys.iter().position(|(did, _)| did == who) {
                Some(at) => keys[at].1 = known,
                None => keys.push((who.to_string(), known)),
            }
        }
        if agreed.contains(&signature.signer) {
            return Err("Someone signed this change twice.".into());
        }
        agreed.push(signature.signer.clone());
    }
    let by = proposal.by.as_str();
    if !agreed.iter().any(|did| did == by) {
        return Err("Whoever proposes a change signs it.".into());
    }
    let knowing;
    let state = if keys != state.keys {
        knowing = State { keys, ..state.clone() };
        &knowing
    } else {
        state
    };
    // A tie: this change is of a kind the person the agreement names
    // settles, they signed it, it has been shown to the team for the
    // days that takes, and they can act (in the team or not, but not
    // away, suspended, past their day, or turned away from the team).
    // Counts that stand at exactly half then pass. A removal settled
    // this way is made within the time a removal shown keeps.
    let tie = rules.tie_breaker.as_ref().filter(|_| state.tie_settles(&proposal.act)).map(|tie| {
        if !agreed.contains(&tie.who) || state.turned_away.contains(&tie.who) {
            return Tie::Waits;
        }
        let Some(shown) = state.shown.iter().find(|shown| shown.proposal == hash && !shown.entry.is_empty()) else { return Tie::Waits };
        let (Some(began), Some(now)) = (sealed(&shown.entry), sealed(&entry.hash())) else { return Tie::Waits };
        let keeps = u64::from(tie.after_days.max(rules.removal_notice.unwrap_or(0))) + REMOVAL_KEEPS_DAYS;
        if now < began.saturating_add(u64::from(tie.after_days) * DAY_MS) || !state.member(&tie.who).is_none_or(|member| member.kind == Kind::Person && member.away.is_none() && state.in_their_day(member, now)) {
            Tie::Waits
        } else if matches!(proposal.act, Act::Remove { .. }) && now > began.saturating_add(keeps * DAY_MS) {
            Tie::Expired
        } else {
            Tie::Settled
        }
    });
    let counted;
    let state = if tie.is_some() {
        counted = State { tie, ..state.clone() };
        &counted
    } else {
        state
    };
    let named = match &rules.if_someone_cannot_act {
        IfSomeoneCannotAct::Named { who, .. } => Some(who.as_str()),
        _ => None,
    };
    let replacing = matches!(proposal.act, Act::ReplaceStart { .. } | Act::ReplaceFinish { .. });
    let joins_by_link = matches!(proposal.act, Act::Join { .. });
    // Someone who came in through a link proposes one thing: their own leaving.
    let by_link_leaves = matches!(proposal.act, Act::Leave) && state.member(by).is_some_and(|member| member.kind == Kind::ByLink);
    if state.person(by).is_none() && !(replacing && named == Some(by)) && !(joins_by_link && state.member(by).is_none()) && !by_link_leaves {
        return Err(match state.member(by) {
            Some(member) if member.kind == Kind::ByLink => BY_LINK_ONLY_LEAVES.into(),
            Some(member) if member.kind == Kind::Keeper => "A computer that keeps copies proposed this change. Only a person proposes one.".into(),
            Some(_) => "An AI proposed this change. An AI can draft one; a person proposes it.".into(),
            None => "This change is proposed by someone who is not in the team.".to_string(),
        });
    }

    if state.is_suspended(by) && !matches!(proposal.act, Act::Leave) {
        return Err(SUSPENDED.into());
    }
    if state.person(by).is_some_and(|member| member.away.is_some()) && !matches!(proposal.act, Act::Back | Act::Leave) {
        return Err(AWAY.into());
    }

    // Who placed it: a person in the team, the person a change adds (so an
    // invite can be accepted while the inviter is away), or the person
    // named to take over.
    let placer = entry.placed.signer.as_str();
    let joins = matches!(&proposal.act, Act::Add { member, kind: Kind::Person, .. } if member == placer) || ((joins_by_link || by_link_leaves) && placer == by);
    if state.person(placer).is_none() && !joins && !(replacing && named == Some(placer)) {
        return Err("This change was placed in the history by someone who is not a person in the team.".into());
    }
    if state.is_suspended(placer) && !(placer == by && matches!(proposal.act, Act::Leave)) {
        return Err(SUSPENDED.into());
    }
    // Everyone a change can be placed by is known by keys from here on.
    if stranger || !state.known_as_person(placer) {
        return Err(NOT_A_PERSON.into());
    }
    if entry.placed.keys.is_some() {
        return Err(KEYS_NOT_HERE.into());
    }
    // By what the team knows at this point. Where a device was taken off
    // since, [`read`] decides between this change and another.
    entry.placed.by_device_of(&place_text(&state.team, &entry.placed_as(), &entry.previous, entry.number, placer, entry.placed.at), state.keys_of(placer).ok_or(NOT_KNOWN_BY_KEYS)?)?;
    if proposal.open_until.is_some_and(|until| entry.placed.at > until) {
        return Err("This change was placed after it stopped being open.".into());
    }

    let mut next = state.clone();
    next.tie = None;
    if let Some(member) = next.members.iter_mut().find(|member| member.did == placer) {
        member.last = entry.number;
    }
    match &proposal.act {
        // Told apart above: nothing else here is asked of it.
        Act::DevicesOff { .. } => return state.devices_off(entry),
        Act::Add { member, kind, roles, answers_to, answers_to_role, until, agreement } => {
            // Whoever accepted read one version of the agreement: they
            // are not added under another.
            if *agreement != rules.hash {
                return Err(if *kind == Kind::Person { "The team's agreement changed since this invite was made. Invite them again, so they read the agreement as it is now." } else { "The team's agreement changed since this was proposed. Propose it again under the agreement as it is now." }.into());
            }
            if format::did_key(member).is_none() {
                return Err("The one to add is not a Flowsta identity.".into());
            }
            if state.member(member).is_some() {
                return Err("They are already in the team.".into());
            }
            if let Some(role) = roles.iter().find(|role| !rules.has_role(role)) {
                return Err(format!("The team has no role called {role}."));
            }
            if state.members.len() >= MAX_MEMBERS {
                return Err(format!("A team holds {MAX_MEMBERS} members at most."));
            }
            // Whoever is to take over joins as a person, by their own signature.
            let to_take_over = matches!(&rules.if_someone_cannot_act, IfSomeoneCannotAct::Named { who, .. } if who == member) || state.replacing.iter().any(|r| r.takes.as_deref() == Some(member.as_str()));
            if *kind != Kind::Person && to_take_over {
                return Err("They are named to take over, so they join as a person.".into());
            }
            match kind {
                Kind::Person => {
                    if answers_to.is_some() || answers_to_role.is_some() {
                        return Err("A person answers to nobody.".into());
                    }
                    // A person can be in the team until a day: a guest, a trial, a year's membership.
                    if until.is_some_and(|until| until <= proposal.at) {
                        return Err("The day they are in the team until has passed already.".into());
                    }
                    if until.is_some() && to_take_over {
                        return Err("They are named to take over, so they are in the team with no end day.".into());
                    }
                    if !agreed.contains(member) {
                        return Err("They have not accepted: a person joins a team by signing the change that adds them.".into());
                    }
                }
                Kind::ByLink => return Err("Nobody is added as someone who came in through a link: a person becomes one by joining through it.".into()),
                Kind::Keeper => {
                    if !roles.is_empty() || answers_to.is_some() || answers_to_role.is_some() || until.is_some() {
                        return Err(KEEPS_COPIES_ONLY.into());
                    }
                }
                Kind::Ai => {
                    if !roles.iter().all(|role| rules.open_to_an_ai(role)) {
                        return Err(NOT_AN_AI.into());
                    }
                    match (answers_to.as_deref(), answers_to_role.as_deref()) {
                        (Some(_), Some(_)) => return Err("An AI answers to one person or to one role, not both. A person's own AI answers to them; the team's AI answers to a role.".into()),
                        // A person's own AI, helping in the team.
                        (Some(did), None) => {
                            let answerer = state.person(did).ok_or(NO_ANSWERER)?;
                            if !rules.covered(roles, &answerer.roles) {
                                return Err("An AI can never do more than the person it answers to.".into());
                            }
                            if !agreed.contains(&answerer.did) {
                                return Err("The person the AI answers to has not signed.".into());
                            }
                        }
                        // The team's AI: whoever holds the role answers for it.
                        (None, Some(role)) => {
                            if !rules.has_role(role) {
                                return Err(format!("The team has no role called {role}, which the AI would answer to."));
                            }
                            if !rules.covered(roles, &[role.to_string()]) {
                                return Err("An AI can never do more than the role it answers to.".into());
                            }
                            if !state.role_holders(role).iter().any(|holder| agreed.contains(&holder.did)) {
                                return Err(format!("Nobody who holds the role the AI answers to ({role}) has signed. One of them does, because they will answer for it."));
                            }
                        }
                        (None, None) => return Err(NO_ANSWERER.into()),
                    }
                    if until.is_none_or(|until| until <= proposal.at) {
                        return Err("An AI's membership has an end date, which a person renews.".into());
                    }
                }
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Nobody gives a role that may do more than their own."))?;
            // Joining straight into a role that helps run the team is
            // also counted as giving that role is: the count for adding
            // a member does not stand in for it, or one person who may
            // invite could seat an outsider where the team's own
            // members are seated by more.
            for seat in state.seats(&proposal.act) {
                state.enough(&seat, &agreed).map_err(|why| format!("{why} Joining straight into this role is counted as giving it is, beside what adding a member takes."))?;
            }
            let mut held = roles.clone();
            held.sort();
            next.turned_away.retain(|did| did != member);
            next.members.push(Member { did: member.clone(), kind: *kind, roles: held, answers_to: answers_to.clone(), answers_to_role: answers_to_role.clone(), until: *until, paused: None, since: entry.number, away: None, last: 0 });
        }
        Act::OpenLink { key, until, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            if rules.join_open.is_none() {
                return Err(NOT_OPEN.into());
            }
            if *until <= proposal.at {
                return Err("A link is open until a time that has not come yet.".into());
            }
            if state.links.iter().any(|link| link.key == *key) {
                return Err("That link is open already.".into());
            }
            if state.links.len() >= MAX_LINKS {
                return Err(format!("A team has {MAX_LINKS} links open at most. End one first."));
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Opening a link anyone joins through is counted as adding a member is."))?;
            next.links.push(Link { key: key.clone(), until: *until, opened: entry.number, by: by.to_string(), joined: 0 });
        }
        Act::EndLink { key } => {
            if !state.links.iter().any(|link| link.key == *key) {
                return Err(LINK_ENDED.into());
            }
            let mine = state.person(by).map(|member| rules.may_of(&member.roles)).unwrap_or_default();
            if ![May::AddMember, May::RemoveMember, May::ChangeAgreement].iter().any(|may| mine.contains(may)) {
                return Err("A link is ended by someone who may add or remove members.".into());
            }
            next.links.retain(|link| link.key != *key);
        }
        Act::Join { key, signed, agreement } => {
            // Whoever joins read one version of the agreement.
            if *agreement != rules.hash {
                return Err("The team's agreement changed since you read it. Open the link again, so you read the agreement as it is now.".into());
            }
            let Some(role) = &rules.join_open else { return Err(NOT_OPEN.into()) };
            // Placed by the person themselves or carried in by a person
            // in the team (the check above): either way it is theirs,
            // proposed and signed by them and named by the link's signature.
            if format::did_key(by).is_none() {
                return Err("The one to add is not a Flowsta identity.".into());
            }
            if state.member(by).is_some() {
                return Err("They are already in the team.".into());
            }
            if matches!(&rules.if_someone_cannot_act, IfSomeoneCannotAct::Named { who, .. } if who == by) || state.replacing.iter().any(|wait| wait.takes.as_deref() == Some(by)) {
                return Err("They are named to take over, so the team adds them as a person.".into());
            }
            if state.turned_away.iter().any(|did| did == by) {
                return Err("The team removed this person. Someone in the team adds them again; a link does not.".into());
            }
            if state.keys_of(by).is_some_and(|known| known.off.len() > crate::cut::MAX_OFF_BY_LINK) {
                return Err(crate::cut::TOO_MANY_BY_LINK.into());
            }
            // Ended in the team's history, or past its time as the joining itself is dated.
            let Some(link) = state.links.iter().find(|link| link.key == *key) else { return Err(LINK_ENDED.into()) };
            // Its time is read from the network's time for the joining, never from a date the person wrote.
            let Some(now) = sealed(&entry.hash()) else {
                return Err("A link's time is read from the network's time for the joining, and that time has not been found.".into());
            };
            if now > link.until {
                return Err(LINK_ENDED.into());
            }
            // The person's own joining is good for a short time, by the
            // network's time: nobody who saw it carries it in later.
            if proposal.open_until.is_none_or(|until| until > proposal.at.saturating_add(JOIN_OPEN_MS) || now > until) {
                return Err(format!("A joining through a link says until when it is open, {} days at most, and is placed before then by the network's time. Join again.", JOIN_OPEN_MS / 86_400_000));
            }
            if state.members.len() >= MAX_MEMBERS {
                return Err(format!("A team holds {MAX_MEMBERS} members at most."));
            }
            if state.members.iter().filter(|member| member.kind == Kind::ByLink).count() >= MAX_BY_LINK {
                return Err(format!("A team holds {MAX_BY_LINK} people who came in through a link at most."));
            }
            // The link's own signature, naming this person: only someone who has the link makes it.
            let (mut link_key, mut link_signed) = ([0u8; 32], [0u8; 64]);
            if hex::decode_to_slice(key, &mut link_key).is_err() || hex::decode_to_slice(signed, &mut link_signed).is_err() || !flowsta_certificates::signed_by(&link_key, &link_signed, join_text(&state.team, key, by, agreement).as_bytes()) {
                return Err("This joining is not signed by the team's link.".into());
            }
            next.members.push(Member { did: by.to_string(), kind: Kind::ByLink, roles: vec![role.clone()], answers_to: None, answers_to_role: None, until: None, paused: None, since: entry.number, away: None, last: if placer == by { entry.number } else { 0 } });
            // A link lets in so many people in all, then it has ended: the team opens another by its count.
            if let Some(link) = next.links.iter_mut().find(|link| link.key == *key) {
                link.joined += 1;
            }
            next.links.retain(|link| link.joined < MAX_JOINS_PER_LINK);
        }
        Act::Remove { member } => {
            state.member(member).ok_or("They are not in the team.")?;
            if state.one_of_a_pair(member) {
                return Err(ONE_OF_A_PAIR.into());
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Nobody removes someone whose role may do more than their own."))?;
            next = state.without(member);
            // Whoever the team removed does not come back through a link.
            if state.member(member).is_some_and(|gone| matches!(gone.kind, Kind::Person | Kind::ByLink)) && !next.turned_away.contains(member) {
                next.turned_away.push(member.clone());
                // The list is kept to a size: the oldest go first.
                if next.turned_away.len() > 2 * MAX_MEMBERS {
                    next.turned_away.remove(0);
                }
            }
            if let Some(why) = next.short_step() {
                return Err(why);
            }
            if !next.can_go_on() {
                return Err("This would leave nobody able to add members. Give that role to someone else first.".into());
            }
        }
        Act::Notice { agreement } | Act::NoticeBack { agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            if placer != by {
                return Err("A person says they will leave, or takes that back, themselves.".into());
            }
            let given = state.notices.iter().any(|(who, _)| who == by);
            if matches!(proposal.act, Act::NoticeBack { .. }) {
                if !given {
                    return Err("You have not said you will leave.".into());
                }
                next.notices.retain(|(who, _)| who != by);
            } else {
                if state.owes_notice(by).is_none() {
                    return Err("The team's agreement asks no notice of you before leaving: you can leave now.".into());
                }
                // Said again, its days begin again.
                next.notices.retain(|(who, _)| who != by);
                next.notices.push((by.to_string(), entry.hash()));
            }
        }
        Act::Leave => {
            // A person places their own leaving: nobody carries in one
            // signed earlier, after things have changed for them.
            if placer != by {
                return Err("A person's leaving is placed by themselves.".into());
            }
            // Notice before leaving, where the agreement asks it of this
            // person: given, and stood for its days; or the people who
            // could remove them sign their leaving, and they go at once.
            if let Some(days) = state.owes_notice(by).filter(|_| state.people() > 1) {
                state.notice_stood(by, days, &agreed, sealed, &entry.hash(), "leave")?;
            }
            next = state.without(by);
            // Whoever leaves while suspended does not come back through a link: the team adds them again.
            if state.is_suspended(by) && !next.turned_away.iter().any(|did| did == by) {
                next.turned_away.push(by.to_string());
                if next.turned_away.len() > 2 * MAX_MEMBERS {
                    next.turned_away.remove(0);
                }
            }
            if !next.members.iter().any(|m| m.kind == Kind::Person) {
                next.members.clear();
                next.ended = true;
            } else if let Some(why) = next.short_step() {
                return Err(why);
            } else if !next.can_go_on() {
                return Err("You are the last person able to add members. Hand your role on first.".into());
            }
        }
        Act::GiveRole { member, role, agreement } => {
            // The role given is the one this version of the agreement describes.
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            let target = state.member(member).ok_or("They are not in the team.")?;
            if !rules.has_role(role) {
                return Err(format!("The team has no role called {role}."));
            }
            // Nobody is put under notice before leaving without their
            // own signature: a role that carries it, or a role that makes
            // a person of someone who came in through a link where
            // every person owes it.
            let brings_notice = rules.leave_notice.as_ref().is_some_and(|notice| match notice.roles.is_empty() {
                true => target.kind == Kind::ByLink,
                false => matches!(target.kind, Kind::Person | Kind::ByLink) && notice.roles.contains(role) && !target.roles.iter().any(|held| notice.roles.contains(held)),
            });
            if brings_notice && !agreed.contains(member) {
                return Err("With this role the team's agreement would ask them for notice before leaving, so giving it takes their own signature too.".into());
            }
            if target.roles.contains(role) {
                return Err("They already hold that role.".into());
            }
            let mut held = target.roles.clone();
            held.push(role.clone());
            held.sort();
            if target.kind == Kind::Keeper {
                return Err(KEEPS_COPIES_ONLY.into());
            }
            if target.kind == Kind::Ai {
                if !rules.open_to_an_ai(role) {
                    return Err(NOT_AN_AI.into());
                }
                if !state.ai_within(&held, target.answers_to.as_deref(), target.answers_to_role.as_deref()) {
                    return Err("An AI can never do more than the person or the role it answers to.".into());
                }
            }
            // Up to the giver's own.
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} A role is given, or taken, only up to the giver's own."))?;
            // Giving a role to someone who came in through a link makes
            // them a person in the team: it also takes what adding a
            // person with those roles takes, and they are in the team
            // from this change.
            if target.kind == Kind::ByLink {
                let as_added = Act::Add { member: member.clone(), kind: Kind::Person, roles: held.clone(), answers_to: None, answers_to_role: None, until: None, agreement: rules.hash.clone() };
                state.enough(&as_added, &agreed).map_err(|why| format!("{why} Giving a role to someone who came in through a link is counted as adding them is, too."))?;
                for seat in state.seats(&as_added) {
                    state.enough(&seat, &agreed).map_err(|why| format!("{why} Giving a role to someone who came in through a link is counted as adding them is, too."))?;
                }
            }
            if let Some(changed) = next.members.iter_mut().find(|m| m.did == *member) {
                changed.roles = held;
                if changed.kind == Kind::ByLink {
                    changed.kind = Kind::Person;
                    changed.since = entry.number;
                }
            }
        }
        Act::TakeRole { member, role } => {
            let target = state.member(member).ok_or("They are not in the team.")?;
            if !target.roles.contains(role) {
                return Err("They do not hold that role.".into());
            }
            // Anyone gives up a role of their own. Taking one from someone
            // else is counted, up to the taker's own, and the person it is
            // about has no say.
            if by != member {
                state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} A role is given, or taken, only up to the giver's own."))?;
            } else if let Some(days) = state.owes_notice(by).filter(|_| state.people() > 1 && rules.leave_notice.as_ref().is_some_and(|notice| notice.roles.contains(role))) {
                // Giving up a role that carries notice before leaving is
                // held to that notice, as leaving is.
                if placer != by {
                    return Err("Where the team's agreement asks for notice, giving up the role is placed by the person themselves.".into());
                }
                state.notice_stood(by, days, &agreed, sealed, &entry.hash(), "give up this role")?;
            }
            if target.roles.len() == 1 {
                return Err("That is the only role they hold. Give them another role first, or remove them from the team.".into());
            }
            // A role that ends by itself stays with someone whose only role
            // it is: nobody gets to keep one by giving up their others.
            if by == member && target.roles.iter().filter(|have| *have != role).all(|left| rules.term(left).is_some_and(|term| term.lapses)) {
                return Err("Every role you would have left ends by itself when its time is up, and an only role is never taken that way. Keep another role, or leave the team.".into());
            }
            let held: Vec<String> = target.roles.iter().filter(|have| *have != role).cloned().collect();
            if let Some(changed) = next.members.iter_mut().find(|m| m.did == *member) {
                changed.roles = held.clone();
            }
            // Of a pair, neither removes the other alone, and neither
            // gets there by taking the other's role first.
            if by != member && !agreed.contains(member) && state.one_of_a_pair(member) && !next.one_of_a_pair(member) {
                return Err(PAIR_ROLE.into());
            }
            // Their own AIs never hold more than they do.
            let lowered: Vec<String> = next.members.iter().filter(|m| m.answers_to.as_deref() == Some(member.as_str()) && !rules.covered(&m.roles, &held)).map(|m| m.did.clone()).collect();
            next.members.retain(|m| !lowered.contains(&m.did));
            if let Some(why) = next.short_step() {
                return Err(why);
            }
            if !next.can_go_on() {
                return Err("This would leave nobody able to add members.".into());
            }
        }
        Act::ChangeAgreement { document, stage } => {
            if stage.as_ref() != state.happened.last().map(|(id, _)| id) {
                return Err("This version was written before the team's later rules came into force, and would put back the ones before. Write it again from the rules there are now.".into());
            }
            let (new, _) = crate::rules::rules(document).map_err(|problems| format!("The new agreement does not read: {}", problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")))?;
            let written = format::check(document).ok();
            if written.as_ref().and_then(|agreement| agreement.replaces.as_deref()) != Some(rules.hash.as_str()) {
                return Err("The new agreement does not say it replaces the team's current one.".into());
            }
            // Whoever proposes the change signs the document inside it:
            // that signature is what shows who made the new agreement.
            if written.as_ref().and_then(|agreement| agreement.made_by.as_deref()) != Some(proposal.by.as_str()) {
                return Err("The new agreement must name as its maker the member who proposes it.".into());
            }
            for member in &state.members {
                // Someone who came in through a link holds no new agreement up: without their role in it, they go.
                if member.kind == Kind::ByLink {
                    continue;
                }
                if let Some(role) = member.roles.iter().find(|role| !new.has_role(role)) {
                    return Err(format!("The new agreement has no role called {role}, which a member holds."));
                }
                if member.kind == Kind::Ai {
                    if !member.roles.iter().all(|role| new.open_to_an_ai(role)) {
                        return Err(NOT_AN_AI.into());
                    }
                    if let Some(role) = member.answers_to_role.as_deref().filter(|role| !new.has_role(role)) {
                        return Err(format!("The new agreement has no role called {role}, which an AI answers to."));
                    }
                    let held = match (member.answers_to.as_deref().and_then(|did| state.person(did)), &member.answers_to_role) {
                        (Some(person), _) => person.roles.clone(),
                        (None, Some(role)) => vec![role.clone()],
                        (None, None) => Vec::new(),
                    };
                    if !new.covered(&member.roles, &held) {
                        return Err("Under the new agreement an AI could do more than the person or the role it answers to.".into());
                    }
                }
            }
            if let IfSomeoneCannotAct::Named { who, .. } = &new.if_someone_cannot_act {
                if state.members.iter().any(|m| m.did == *who && new.may_of(&m.roles).contains(&May::ChangeAgreement)) {
                    return Err("The person named to take over is one of those who may change the agreement. Name someone else.".into());
                }
                if state.person(who).is_some_and(|person| person.until.is_some()) {
                    return Err("The person named to take over is in the team until a day. Keep them with no end day first, or name someone else.".into());
                }
                if state.is_suspended(who) {
                    return Err("The person named to take over is suspended. Lift that first, or name someone else.".into());
                }
            }
            state.knows_whom_it_names(&new)?;
            let named_later = |member: &String| new.later.iter().any(|stage| names_in_a_step(&stage.then, member) || matches!(&stage.then.if_someone_cannot_act, IfSomeoneCannotAct::Named { who, .. } if who == member));
            if state.suspended.iter().any(|member| names_in_a_step(&new, member) || named_later(member)) {
                return Err("Someone this version names, to confirm a step or to take over, is suspended. Lift that first, or name someone else.".into());
            }
            state.enough(&proposal.act, &agreed)?;
            // No version names a day the team ends on that has passed
            // already, by the time its proposer wrote on it. (One whose
            // day passes while it waits for signatures is made as signed.)
            if std::iter::once(&new).chain(new.later.iter().map(|stage| &stage.then)).any(|rules| rules.team_ends.on.is_some_and(|on| on <= proposal.at)) {
                return Err("The day this version says the team ends on has passed already. Give a later day, or end the team.".into());
            }
            // Notice before leaving binds each person it is asked of: a
            // version that asks it of more people or for longer, now or
            // in a later stage, takes every person's signature.
            if rules.asks_more_notice_to_leave(&new) && state.members.iter().any(|member| member.kind == Kind::Person && !agreed.contains(&member.did)) {
                return Err("This version asks notice before leaving of more people, or for longer. That takes the signature of every person in the team.".into());
            }
            // The notice before a removal protects each person: a version
            // that drops or shortens it, now or in a later stage, takes
            // every person's signature, whoever is away or suspended too.
            if rules.eases_removal_notice(&new) && state.members.iter().any(|member| member.kind == Kind::Person && !agreed.contains(&member.did)) {
                return Err("This version drops or shortens the notice before a removal. That takes the signature of every person in the team.".into());
            }
            // Where every person signs a new version, nobody is set
            // aside for the vote and bound by it afterwards.
            // Not where nobody is left who could lift it: the agreement is then the way out.
            // Asked as it would be counted: with every person taking part having signed.
            let everyone: Vec<String> = state.members.iter().filter(|m| m.kind == Kind::Person && m.away.is_none()).map(|m| m.did.clone()).collect();
            let can_be_lifted = |member: &String| state.enough(&Act::Unsuspend { member: member.clone(), agreement: rules.hash.clone() }, &everyone).is_ok();
            if rules.a_new_agreement_needs_everyone && !state.renames(document) && state.suspended.iter().any(can_be_lifted) {
                return Err("Every person in this team signs a new version of its agreement, and someone is suspended. Lift the suspension, or remove them, first.".into());
            }
            let missing = state.everyone_for_a_new_agreement(document, &agreed);
            if !missing.is_empty() {
                return Err(format!("Under this team's agreement every person in it signs a new version. {} of them {} not.", missing.len(), if missing.len() == 1 { "has" } else { "have" }));
            }
            // A change of the name alone changes no rule: a wait to
            // replace someone goes on, and each standing yes stands. So
            // nobody undoes either by renaming the team.
            let renames = state.renames(document);
            // A wait to replace someone was started under the version
            // before: whoever is to take over, who may not be in the team
            // yet, agreed to that one. It is started again under this one.
            if !renames {
                next.replacing.clear();
            }
            // A pause of a tool no role holds any more goes with it, so the
            // tool does not come back already paused under a later agreement.
            next.paused_tools.retain(|(tool, _)| new.app_powers.iter().any(|(_, held)| held.iter().any(|power| under(power, tool))));
            // A yes stood under the agreement it was given under.
            if !renames {
                next.standing.clear();
            }
            next.rules = new;
            if let Some(why) = next.short_step() {
                return Err(why);
            }
            if !next.can_go_on() {
                return Err("Under the new agreement nobody could add members.".into());
            }
        }
        Act::Happened { event, agreement } => {
            // It is said of one version of the agreement: a stage of the
            // same name in another version is another stage.
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            let stage = state.to_come().into_iter().next().filter(|stage| stage.id == *event).ok_or(if state.happened.iter().any(|(id, _)| id == event) {
                "That is already in force."
            } else if rules.later.iter().any(|stage| stage.id == *event) {
                "A stage the agreement lists before that one has not come yet. They come in the order it lists them."
            } else {
                "The team's agreement names no such later stage."
            })?;
            if state.due.is_some() {
                return Err("That has been said already. It changes nothing by itself: those who change the agreement sign a new version, with it or without.".into());
            }
            match &stage.when {
                When::People(_) => return Err("That comes into force by itself, once the team has that many people.".into()),
                When::From(moment) => {
                    let Some(now) = sealed(&entry.hash()) else {
                        return Err("A date is read from the network's time for the change that says it has come, and that time has not been found.".into());
                    };
                    if now < *moment {
                        return Err("That date has not come.".into());
                    }
                }
                When::Confirmed { .. } => {
                    let can = state.may_confirm(stage);
                    let (have, needed) = (can.iter().filter(|member| agreed.contains(&member.did)).count(), state.confirmations(stage));
                    if can.is_empty() || have < needed {
                        return Err(format!("{have} of {needed} confirmed it. It takes {needed} of the people the agreement names for it."));
                    }
                }
            }
            next = state.brought(stage, &entry.hash()).ok_or_else(|| {
                let why: Vec<String> = state.waits_for(stage).iter().map(Wait::to_string).collect();
                format!("The team could not go on under those rules as it stands. {} Change who holds which role, then say it again.", why.join(" "))
            })?;
        }
        Act::EndTeam => {
            state.enough(&proposal.act, &agreed)?;
            next.ended = true;
        }
        Act::PauseAi { ai } => {
            let target = state.member(ai).filter(|m| m.kind == Kind::Ai).ok_or("That is not an AI in the team.")?;
            if target.paused.is_some() {
                return Err("It is already paused.".into());
            }
            if !state.may_pause_ai(target).iter().any(|m| m.did == by) {
                return Err("The team's agreement says who may pause an AI, and this person is not one of them. Whoever answers for the AI, and whoever may change the agreement, always can.".into());
            }
            if let Some(paused) = next.members.iter_mut().find(|m| m.did == *ai) {
                paused.paused = Some(Paused { by: by.to_string(), why: proposal.note.clone() });
            }
        }
        Act::ResumeAi { ai, since } => {
            // It lifts the pause its signer saw, under the agreement as it stood then.
            if *since != state.asks_from {
                return Err(RESUME_IS_OLD.into());
            }
            let paused = state.member(ai).and_then(|m| m.paused.as_ref()).ok_or("That is not a paused AI in the team.")?;
            let roles = state.member(ai).map(|m| m.roles.clone()).unwrap_or_default();
            if !state.may_resume(paused, by, |held| rules.covered(&roles, held)) {
                return Err("An AI is resumed by the person who paused it, by someone who may give roles and holds all that the AI holds, or by someone who may change the agreement.".into());
            }
            if let Some(resumed) = next.members.iter_mut().find(|m| m.did == *ai) {
                resumed.paused = None;
            }
        }
        Act::PauseTool { tool } => {
            if !is_tool(tool) {
                return Err(NOT_A_TOOL.into());
            }
            if !rules.app_powers.iter().any(|(_, held)| held.iter().any(|power| under(power, tool))) {
                return Err("No role in the team holds a power of that tool.".into());
            }
            if state.paused_tools.iter().any(|(have, _)| have == tool) {
                return Err("It is already paused.".into());
            }
            if !state.may_pause_tool(tool).iter().any(|m| m.did == by) {
                return Err("The team's agreement says who may pause this tool, and this person is not one of them. Whoever may change the agreement always can.".into());
            }
            next.paused_tools.push((tool.clone(), Paused { by: by.to_string(), why: proposal.note.clone() }));
        }
        Act::ResumeTool { tool, since } => {
            if *since != state.asks_from {
                return Err(RESUME_IS_OLD.into());
            }
            let (_, paused) = state.paused_tools.iter().find(|(have, _)| have == tool).ok_or("That tool is not paused in the team.")?;
            let stopped: Vec<&String> = rules.app_powers.iter().flat_map(|(_, held)| held.iter()).filter(|power| under(power, tool)).collect();
            if !state.may_resume(paused, by, |held| { let theirs = rules.app_may_of(held); stopped.iter().all(|power| theirs.contains(power)) }) {
                return Err("A tool is resumed by the person who paused it, by someone who may give roles and holds every power of the tool themselves, or by someone who may change the agreement.".into());
            }
            next.paused_tools.retain(|(have, _)| have != tool);
        }
        Act::StandingYes { member, power, until, .. } => {
            let (target, fits) = state.standing_fits(proposal)?;
            let by_whom = state.yes_enough(&fits, target, power, &agreed, Some((proposal.at, *until)))?;
            next.standing.retain(|s| !(s.member == *member && s.power == *power));
            next.standing.push(Standing { member: member.clone(), power: power.clone(), from: proposal.at, until: *until, by: by_whom, number: entry.number });
        }
        Act::EndStandingYes { member, power } => {
            let standing = state.standing.iter().find(|s| s.member == *member && s.power == *power).ok_or("There is no standing yes for that.")?;
            let could = state.member(member).is_some_and(|target| state.can_say_yes(target, power).iter().any(|m| m.did == by));
            if !standing.by.iter().any(|did| did == by) && !could && !state.may_change(by) && !state.may_pause_tool(tool_of(power)).iter().any(|m| m.did == by) {
                return Err("A standing yes is ended by someone who gave it, who could say yes to the ask, or who may pause the tool.".into());
            }
            next.standing.retain(|s| !(s.member == *member && s.power == *power));
        }
        Act::RenewRole { member, role, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            if !state.member(member).is_some_and(|target| target.roles.contains(role)) {
                return Err("They do not hold that role.".into());
            }
            if rules.term(role).is_none() {
                return Err("The team's agreement states no time that role is held for, so there is nothing to renew.".into());
            }
            if rules.term(role).is_some_and(|term| matches!(term.length, TermLength::Until(_))) {
                return Err("The team's agreement says that role is held until a date, and a renewal would not move it. Change the date in the agreement.".into());
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} A role is renewed by those who could give it, and not by the person who holds it."))?;
            // Held again from this change: noted below with every role newly held.
            next.held.retain(|held| !(held.member == *member && held.role == *role));
        }
        Act::EndTerm { member, role, agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            let target = state.member(member).filter(|target| target.roles.contains(role)).ok_or("They do not hold that role.")?;
            if !rules.term(role).is_some_and(|term| term.lapses) {
                return Err("The team's agreement does not say that role ends by itself. Whoever holds it keeps it, marked as ended, until it is given again.".into());
            }
            let Some(now) = sealed(&entry.hash()) else {
                return Err("A date is read from the network's time for the change that says it has come, and that time has not been found.".into());
            };
            let Some(ends) = state.term_ends(member, role, sealed) else {
                return Err("The network's time for the change that gave the role has not been found.".into());
            };
            if now < ends {
                return Err("The time that role is held for has not ended.".into());
            }
            if target.roles.len() == 1 {
                return Err("That is the only role they hold, so they keep it, marked as ended. Give them another role, or remove them from the team.".into());
            }
            let held: Vec<String> = target.roles.iter().filter(|have| *have != role).cloned().collect();
            if let Some(changed) = next.members.iter_mut().find(|m| m.did == *member) {
                changed.roles = held.clone();
            }
            // Their own AIs never hold more than they do.
            let lowered: Vec<String> = next.members.iter().filter(|m| m.answers_to.as_deref() == Some(member.as_str()) && !rules.covered(&m.roles, &held)).map(|m| m.did.clone()).collect();
            next.members.retain(|m| !lowered.contains(&m.did));
            if !next.can_go_on() || !next.someone_may_change() {
                return Err("Without that role nobody could add members or change the agreement, so they keep it, marked as ended, until it is given again.".into());
            }
        }
        Act::RenewMember { member, until, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            let target = state.member(member).filter(|m| m.kind == Kind::Person).ok_or("That is not a person in the team.")?;
            let Some(has) = target.until else {
                return Err("They are in the team with no end day already.".into());
            };
            if until.is_some_and(|until| until <= has || until <= proposal.at) {
                return Err("The new day is not later than the one they have.".into());
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Keeping someone in the team longer is counted as adding them is."))?;
            // In a role that helps run the team, it takes what giving
            // that role takes too, as joining straight into it does.
            for seat in state.seats(&proposal.act) {
                state.enough(&seat, &agreed).map_err(|why| format!("{why} Keeping someone longer in this role is counted as giving it is, beside what adding a member takes."))?;
            }
            if let Some(renewed) = next.members.iter_mut().find(|m| m.did == *member) {
                renewed.until = *until;
            }
        }
        Act::EndMember { member, agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            let target = state.member(member).filter(|m| m.kind == Kind::Person).ok_or("That is not a person in the team.")?;
            let Some(until) = target.until else {
                return Err("They are in the team with no end day.".into());
            };
            let Some(now) = sealed(&entry.hash()) else {
                return Err("A date is read from the network's time for the change that says it has come, and that time has not been found.".into());
            };
            if now <= until {
                return Err("The day they are in the team until has not come.".into());
            }
            next = state.without(member);
            // Whoever goes while suspended does not come back through a link.
            if state.is_suspended(member) && !next.turned_away.contains(member) {
                next.turned_away.push(member.clone());
                if next.turned_away.len() > 2 * MAX_MEMBERS {
                    next.turned_away.remove(0);
                }
            }
            // No date leaves a team with nobody able to act: they stay
            // then, until someone else holds their role (or, where
            // others can, the team keeps them longer). Removing them is
            // refused just the same, and they read as a member meanwhile.
            if !state.goes_on_without(member) {
                return Err("Without them the team could not add members, change its agreement or complete one of its steps, so they stay until someone else can.".into());
            }
        }
        Act::RenewAi { ai, until, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            let target = state.member(ai).filter(|m| m.kind == Kind::Ai).ok_or("That is not an AI in the team.")?;
            if !state.answerers(target).iter().any(|answerer| answerer.did == by) && !state.may_change(by) {
                return Err("An AI's membership is renewed by a person who answers for it, or by someone who may change the agreement.".into());
            }
            if target.until.is_some_and(|now| *until <= now) {
                return Err("The new end date is not later than the one it has.".into());
            }
            if let Some(renewed) = next.members.iter_mut().find(|m| m.did == *ai) {
                renewed.until = Some(*until);
            }
        }
        Act::ReplaceStart { who, takes, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            let target = state.person(who).filter(|member| member.away.is_none()).ok_or("They are not a person taking part in the team.")?;
            if matches!(rules.if_someone_cannot_act, IfSomeoneCannotAct::Named { .. }) && !state.may_change(who) {
                return Err("They are not someone who may change the team's agreement.".into());
            }
            // A wait begun by those who could replace them then does not
            // stand in the way of the rest once nobody is left who could,
            // nor the other way round: it could not be finished now.
            let rest = state.rest_steps_in(who).is_some();
            if state.replacing.iter().any(|r| r.who == *who && r.rest == rest) {
                return Err("The wait to replace them has already begun.".into());
            }
            next.replacing.retain(|r| r.who != *who);
            if takes.as_ref().is_some_and(|takes| state.person(takes).is_some_and(|taker| taker.until.is_some())) {
                return Err("Whoever takes over is in the team until a day. Keep them with no end day first, or name someone else.".into());
            }
            let (days, takes) = match &rules.if_someone_cannot_act {
                // The rest of the team, where the agreement lets them:
                // they say who takes over, a person taking part.
                _ if rest => {
                    state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Nobody is left who could replace them, so this is counted among the people who were in it when they last took part."))?;
                    let cutoff = target.last.max(target.since);
                    if takes.as_ref().is_none_or(|takes| takes == who || state.person(takes).is_none_or(|taker| taker.away.is_some() || taker.since > cutoff)) {
                        return Err("Name the person who takes over: another person taking part, who was in the team when they last took part.".into());
                    }
                    (rules.rest_takes_over.map(|(_, days)| days).unwrap_or(30), takes.clone())
                }
                IfSomeoneCannotAct::NobodyYet => return Err(NOBODY_YET.into()),
                IfSomeoneCannotAct::TheOthers { days } => {
                    // Counted as removing them is: by the people who may
                    // remove a member and hold everything they hold, as
                    // many as the agreement asks, never them.
                    state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Beginning this is counted as removing them is, and never takes more than half of those who can."))?;
                    if takes.is_some() && !state.runs(target) {
                        return Err("Someone takes over only from a person who helps run the team.".into());
                    }
                    // Whoever takes the roles is someone the signers
                    // could give them to: `enough` counted only people
                    // who hold every one of those roles' powers.
                    if takes.as_ref().is_some_and(|takes| takes == who || state.person(takes).is_none_or(|taker| taker.away.is_some())) {
                        return Err("Whoever takes the role is another person in the team.".into());
                    }
                    // Handing their roles to someone is giving roles: it
                    // takes that count too, beside the one for removing.
                    if takes.is_some() {
                        state.enough_to_hand_on(who, takes.as_deref(), &agreed)?;
                    }
                    (*days, takes.clone())
                }
                IfSomeoneCannotAct::Named { who, days, .. } => {
                    if by != who || takes.as_ref().is_some_and(|takes| takes != who) {
                        return Err("The person the agreement names begins this, and takes the role.".into());
                    }
                    // Named by a later stage while in the team until a day.
                    if state.person(who).is_some_and(|named| named.until.is_some()) {
                        return Err("The person named to take over is in the team until a day. Keep them with no end day first.".into());
                    }
                    (*days, Some(who.clone()))
                }
            };
            next.replacing.push(Replacing { start: hash.clone(), entry: entry.hash(), who: who.clone(), takes, by: by.to_string(), days, rest });
        }
        Act::Suspend { member, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            let target = state.member(member).filter(|m| m.kind == Kind::Person).ok_or("Only a person in the team is suspended. An AI, or someone who came in through a link, is removed.")?;
            if member == by {
                return Err("Nobody suspends themselves. You can leave the team.".into());
            }
            if state.is_suspended(member) {
                return Err("They are suspended already.".into());
            }
            if target.away.is_some() {
                return Err("They are marked away, and counted in nothing until they say they are back.".into());
            }
            // Whoever is to take over from someone stays able to: that
            // safety net is changed by changing the agreement, not by a suspension.
            let named = |rules: &Rules| matches!(&rules.if_someone_cannot_act, IfSomeoneCannotAct::Named { who, .. } if who == member);
            if named(rules) || state.to_come().iter().any(|stage| named(&stage.then)) {
                return Err("The agreement names them to take over when someone cannot act. Change who it names first.".into());
            }
            if state.named_in_a_step(member) {
                return Err("The agreement names them to confirm one of its steps. Change the agreement first.".into());
            }
            if state.one_of_a_pair(member) {
                return Err("Two people can remove or suspend someone here, and this is one of them. Neither does it to the other alone.".into());
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Suspending someone is counted as removing them is."))?;
            next.suspended.push(member.clone());
            // What they held open goes quiet with them: an objection of
            // theirs no longer holds a change, and a wait in which they
            // were to take over ends.
            next.objections.retain(|(_, by)| by != member);
            next.replacing.retain(|wait| wait.takes.as_deref() != Some(member.as_str()));
            if let Some(suspended) = next.members.iter_mut().find(|m| m.did == *member) {
                suspended.away.get_or_insert(entry.number);
            }
            // As for a removal: never one that leaves the team unable to go on.
            if let Some(why) = next.short_step() {
                return Err(why);
            }
            if !next.can_go_on() || !next.someone_may_change() {
                return Err("This would leave nobody able to add members or change the agreement. Give that role to someone else first.".into());
            }
        }
        Act::Unsuspend { member, agreement } => {
            if *agreement != rules.hash {
                return Err("The team's agreement changed since this was proposed. Propose it again under the agreement as it is now.".into());
            }
            if !state.is_suspended(member) {
                return Err("They are not suspended.".into());
            }
            state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Lifting a suspension is counted as removing someone is."))?;
            next.suspended.retain(|one| one != member);
            if let Some(lifted) = next.members.iter_mut().find(|m| m.did == *member) {
                lifted.away = None;
            }
        }
        Act::Back => {
            if state.is_suspended(by) {
                return Err(SUSPENDED.into());
            }
            if state.person(by).is_none_or(|member| member.away.is_none()) {
                return Err("You are not marked away in this team.".into());
            }
            if let Some(member) = next.members.iter_mut().find(|m| m.did == by) {
                member.away = None;
            }
        }
        Act::ReplaceCancel { start } => {
            let wait = state.replacing.iter().find(|r| r.start == *start).ok_or("No such wait has begun.")?;
            if wait.who != by {
                return Err("The person in question cancels this, by acting.".into());
            }
            next.replacing.retain(|r| r.start != *start);
        }
        Act::ReplaceFinish { start } => {
            let wait = state.replacing.iter().find(|r| r.start == *start).ok_or("No such wait has begun.")?;
            // Whoever finishes holds the say now, whatever they held
            // when the wait began: the person the agreement names, or
            // the count that removing them takes, as the team stands.
            if wait.rest != state.rest_steps_in(&wait.who).is_some() {
                return Err("Who runs the team changed since this wait began. Begin it again as the team stands now.".into());
            }
            match &rules.if_someone_cannot_act {
                _ if wait.rest => {
                    state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Finishing this is counted as beginning it is, among the people who may now."))?;
                }
                IfSomeoneCannotAct::Named { who, .. } if who == by && wait.by == by => {}
                IfSomeoneCannotAct::Named { .. } => return Err("The person the agreement names finishes this.".into()),
                IfSomeoneCannotAct::TheOthers { .. } => {
                    state.enough(&proposal.act, &agreed).map_err(|why| format!("{why} Finishing this is counted as beginning it is, among the people who may now."))?;
                    if wait.takes.is_some() {
                        state.enough_to_hand_on(&wait.who, wait.takes.as_deref(), &agreed)?;
                    }
                }
                IfSomeoneCannotAct::NobodyYet => return Err(NOBODY_YET.into()),
            }
            let (Some(began), Some(now)) = (sealed(&wait.entry), sealed(&entry.hash())) else {
                return Err("The wait is measured by the network's time for its changes, and one of those times has not been found.".into());
            };
            // Handing their roles to someone hands out trust: where the
            // agreement says such a change is shown to the team first,
            // this wait is never shorter than that.
            let notice = match rules.objection {
                Objection::Holds { notice_days, .. } | Objection::Stops { notice_days } if wait.takes.is_some() => notice_days,
                _ => 0,
            };
            let days = wait.days.max(notice);
            if now < began.saturating_add(u64::from(days) * DAY_MS) {
                return Err(format!("The wait of {days} days is not over."));
            }
            // Whoever takes over holds every role the person held, beside
            // their own.
            // The person stays in the team, marked away: counted in
            // nothing until they say they are back. Nobody is removed
            // by this.
            let roles = state.member(&wait.who).map(|m| m.roles.clone()).unwrap_or_default();
            next.replacing.retain(|r| r.start != *start && r.who != wait.who);
            if wait.takes.as_ref().is_some_and(|takes| state.member(takes).is_some_and(|taker| taker.away.is_some())) {
                return Err("Whoever was to take over is away themselves.".into());
            }
            if let Some(member) = next.members.iter_mut().find(|m| m.did == wait.who) {
                member.away = Some(entry.number);
            }
            // What they held open goes quiet with them: an objection of
            // theirs no longer holds a change, and a wait in which they
            // were to take over ends.
            next.objections.retain(|(_, by)| *by != wait.who);
            next.replacing.retain(|r| r.takes.as_deref() != Some(wait.who.as_str()));
            if let Some(takes) = &wait.takes {
                match next.members.iter_mut().find(|m| m.did == *takes) {
                    // Only a person takes the roles, whatever joined under that identity since the wait began.
                    Some(member) if member.kind != Kind::Person => return Err("Whoever takes the role is a person in the team.".into()),
                    Some(member) => {
                        member.roles.extend(roles);
                        member.roles.sort();
                        member.roles.dedup();
                    }
                    None if state.keys_of(takes).is_none() => return Err("Whoever takes over has not signed: with their signature they name their keys.".into()),
                    None => next.members.push(Member { did: takes.clone(), kind: Kind::Person, roles, answers_to: None, answers_to_role: None, until: None, paused: None, since: entry.number, away: None, last: 0 }),
                }
            }
            if let Some(why) = next.short_step() {
                return Err(why);
            }
            if !next.can_go_on() {
                return Err("This would leave nobody able to add members.".into());
            }
        }
        Act::TakeBack { proposal } => {
            if state.done.contains(proposal) {
                return Err("That change is already in the team's history. Make a new change to undo it.".into());
            }
            // It counts only against a proposal this person made, which is
            // checked when that proposal is placed.
            next.taken_back.push((proposal.clone(), by.to_string()));
        }
        Act::SignFor { agreement, does } => {
            if state.acted.iter().any(|a| a.agreement == *agreement && a.does == *does) {
                return Err("The team has already done this with that agreement.".into());
            }
            state.enough(&proposal.act, &agreed)?;
            // The time of the signature that completed it.
            let holders = state.holders(May::Sign);
            let mut times: Vec<u64> = entry.signatures.iter().filter(|s| holders.iter().any(|m| m.did == s.signer)).map(|s| s.at).collect();
            times.sort();
            let needed = rules.needed(May::Sign).unwrap_or(Needed::All).of(holders.len()).min(holders.len());
            let at = times.get(needed.saturating_sub(1)).or(times.last()).copied().unwrap_or(proposal.at);
            next.acted.push(Acted { agreement: agreement.clone(), does: *does, at, number: entry.number });
        }
        Act::Open { shows } => {
            if shows.team != state.team {
                return Err("The change shown is for another team.".into());
            }
            if shows.by != by {
                return Err("Whoever proposes a change shows it to the team.".into());
            }
            // A removal is shown only where the agreement gives notice of one, and says why.
            if let Act::Remove { member } = &shows.act {
                if (rules.removal_notice.is_none() && rules.tie_breaker.is_none()) || state.person(member).is_none() {
                    return Err("Under this team's agreement a removal like this is not shown to the team first: it is made as soon as enough have signed it.".into());
                }
                if rules.removal_notice.is_some() && shows.note.as_deref().is_none_or(|note| note.trim().is_empty()) {
                    return Err("A removal shown to the team says why. Write the reason with it.".into());
                }
                // Only someone whose signature counts toward removing them writes it into the team's history.
                if state.ask(&shows.act).is_none_or(|ask| state.count(&ask, &[by.to_string()]).0 == 0) {
                    return Err("A removal is shown to the team by someone who may remove that person.".into());
                }
                if state.one_of_a_pair(member) {
                    return Err(ONE_OF_A_PAIR.into());
                }
                // One at a time from each person: no row of notices kept ready.
                if state.shown.iter().any(|have| have.by == by && have.removes.as_deref() == Some(member.as_str()) && have.proposal != shows.hash()) {
                    return Err("You have shown the team a removal of this person already. Take that one back, or show it again.".into());
                }
            }
            if !shows.act.hands_out_trust() && !matches!(shows.act, Act::Remove { .. }) {
                return Err("A change like this is not shown to the team first.".into());
            }
            let shown = shows.hash();
            // Alone in the team there is nobody to show it to, and a change
            // one person signs is made at once: a showing never begins
            // before the people it is for are there.
            if state.members.iter().filter(|member| member.kind == Kind::Person).count() < 2 {
                return Err("There is nobody else in the team to show a change to yet.".into());
            }
            if state.done.contains(&shown) {
                return Err("That change is already made.".into());
            }
            if state.taken_back.iter().any(|(taken, taker)| *taken == shown && taker == by) {
                return Err("You took that change back. Propose it again to show it.".into());
            }
            // Shown again, its days begin again.
            next.shown.retain(|have| have.proposal != shown);
            if next.shown.iter().filter(|have| have.by == by).count() >= MAX_SHOWN_EACH {
                return Err(format!("You have {MAX_SHOWN_EACH} changes shown to the team that are not made yet, which is the most. Take one back first."));
            }
            next.shown.push(Shown { proposal: shown, entry: entry.hash(), by: by.to_string(), notice: rules.removal_notice.is_some() && matches!(shows.act, Act::Remove { .. }), removes: match &shows.act { Act::Remove { member } => Some(member.clone()), _ => None } });
        }
        Act::Object { proposal } => {
            if rules.objection == Objection::Said {
                return Err("Under this team's agreement an objection is said beside a change and holds nothing, so it is not placed in the team's history.".into());
            }
            if !state.shown.iter().any(|shown| shown.proposal == *proposal) {
                return Err("That change is not one shown to the team now: it was never shown, or it is made or taken back already.".into());
            }
            if state.shown.iter().any(|shown| shown.proposal == *proposal && shown.removes.is_some()) {
                return Err("An objection does not hold a removal. Say what you think beside it; the person removed can answer there too.".into());
            }
            if state.objections.iter().any(|(to, who)| to == proposal && who == by) {
                return Err("You object to that change already.".into());
            }
            next.objections.push((proposal.clone(), by.to_string()));
        }
        Act::Withdraw { proposal } => {
            if !state.objections.iter().any(|(to, who)| to == proposal && who == by) {
                return Err("You have no objection standing to that change.".into());
            }
            next.objections.retain(|(to, who)| !(to == proposal && who == by));
        }
        Act::Ended { rule, agreement } if rule == crate::rules::TEAM_ENDS_ON || rule == crate::rules::TEAM_ENDS_BELOW => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            let Some(now) = sealed(&entry.hash()) else {
                return Err("A date is read from the network's time for the change that says it has come, and that time has not been found.".into());
            };
            if rule == crate::rules::TEAM_ENDS_ON {
                let Some(on) = rules.team_ends.on else { return Err("The team's agreement gives the team no day it ends on.".into()) };
                if now < on {
                    return Err("That day has not come.".into());
                }
            } else {
                let Some((people, days)) = rules.team_ends.below else { return Err("The team's agreement does not say the team ends when it has too few people.".into()) };
                let Some(since) = &state.below_since else { return Err(format!("The team has {people} people or more, so it goes on.")) };
                let Some(began) = sealed(&since_key(since)) else {
                    return Err("How long the team has had too few people is measured by the network's time, and that time has not been found.".into());
                };
                if now < began.saturating_add(u64::from(days) * DAY_MS) {
                    return Err(format!("The team has not had fewer than {people} people for {days} days yet."));
                }
            }
            next.ended = true;
        }
        Act::Ended { rule, agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            let Some(end) = rules.life_of(rule).and_then(|life| life.ends) else {
                return Err(if state.rules_ended.iter().any(|(ended, _)| ended == rule) { "That rule's day has come already." } else { "The team's agreement gives that rule no day it holds until." }.into());
            };
            let Some(now) = sealed(&entry.hash()) else {
                return Err("A date is read from the network's time for the change that says it has come, and that time has not been found.".into());
            };
            if now < end.at {
                return Err("That day has not come.".into());
            }
            next.rules = rules.after_end(rule).ok_or("The rule could not be read as it is after its day.")?;
            next.rules_ended.push((rule.clone(), entry.hash()));
            // What was shown under the rule as it was is shown again under
            // the rule as it is: its days begin anew, as with a new agreement.
            if rule == "objection" {
                next.show_again();
            }
        }
        Act::AskAgain { rule, agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            if rules.another_look().is_none() || rule != crate::rules::WHOLE {
                return Err("The team's agreement does not say that people can ask for it to be looked at again.".into());
            }
            if !state.may_ask_again().iter().any(|member| member.did == by) {
                return Err("The team's agreement does not count you among the people who can ask for another look.".into());
            }
            if state.look_asks.iter().any(|(about, who)| about == rule && who == by) {
                return Err("You have asked already.".into());
            }
            next.look_asks.push((rule.clone(), by.to_string()));
        }
        Act::Looked { rule, agreement } => {
            if *agreement != rules.hash {
                return Err("That was said under another version of the team's agreement. Say it again under this one.".into());
            }
            if !state.to_look.iter().any(|(about, _)| about == rule) {
                return Err("Not enough people have asked for that to be looked at again.".into());
            }
            state.enough(&proposal.act, &agreed)?;
            if rules.a_new_agreement_needs_everyone && state.members.iter().any(|member| member.kind == Kind::Person && member.away.is_none() && !agreed.contains(&member.did)) {
                return Err("A new version of this team's agreement needs every person's signature, and so does saying it was looked at again and stays.".into());
            }
            next.look_asks.retain(|(about, _)| about != rule);
            next.to_look.retain(|(about, _)| about != rule);
        }
    }
    // A change that hands out trust waits to be shown to the team where
    // the agreement says so. The agreement in force before it decides.
    match state.showing(&proposal.act, &hash, &agreed) {
        Showing::Free => {}
        Showing::NotShown if matches!(proposal.act, Act::Remove { .. }) => return Err("The team's agreement gives notice of a removal: this one has not been shown to the team, with its reason, for its days. It is made at once only when every person in the team has signed it, the person removed included.".into()),
        Showing::NotShown => return Err("The team's agreement says a change like this is shown to the team before it is made, and this one has not been shown. It is made at once only when every person in the team has signed it.".into()),
        Showing::Stopped { by } => return Err(format!("{} in the team object to this change, and the team's agreement says it is not made while an objection stands. It is made once they withdraw, or are no longer in the team.", if by.len() == 1 { "One person".to_string() } else { format!("{} people", by.len()) })),
        Showing::Wait { since, days } => {
            let (Some(began), Some(now)) = (sealed(&since), sealed(&entry.hash())) else {
                return Err("How long a change has been shown is measured by the network's time for its entries, and one of those times has not been found.".into());
            };
            let ready = began.saturating_add(u64::from(days) * DAY_MS);
            if now < ready {
                return Err(format!("This change has not been shown to the team for {days} days yet."));
            }
            // Notice of a removal does not keep: one shown long ago is shown again.
            // Where a tie over it is settled only later, it keeps from then.
            let ready = rules.tie_breaker.as_ref().filter(|_| state.tie == Some(Tie::Settled) && state.at_a_tie(&proposal.act, &agreed)).map_or(ready, |tie| ready.max(began.saturating_add(u64::from(tie.after_days) * DAY_MS)));
            if matches!(proposal.act, Act::Remove { .. }) && now > ready.saturating_add(REMOVAL_KEEPS_DAYS * DAY_MS) {
                return Err(format!("This removal could be made for {REMOVAL_KEEPS_DAYS} days after its notice ended, and that time has passed. Show it again."));
            }
        }
    }
    // A wait to replace someone is over once they no longer hold the
    // power it is about: nobody takes the roles of a person for having
    // once been able to change the agreement.
    next.drop_ended_waits();
    // "Nobody yet" is an answer only for a team one person runs.
    // Saying one is back is never refused for it.
    if !matches!(proposal.act, Act::Back) && !next.ended && next.rules.if_someone_cannot_act == IfSomeoneCannotAct::NobodyYet && next.members.iter().filter(|m| next.may_change(&m.did)).count() > 1 {
        return Err(NOBODY_YET_FOR_ONE.into());
    }
    // Where the agreement counts adding a member or a new version of
    // itself by steps, no change leaves a step the people in the team
    // could not complete.
    if let Some(why) = next.short_step() {
        return Err(why);
    }
    // Someone can always change the agreement. Whatever the change, it does
    // not leave a team that goes on with nobody able to.
    if !next.someone_may_change() {
        return Err(match &proposal.act {
            Act::Leave => "You are the last person who may change the team's agreement. Give a role that may change the agreement to someone else first, or end the team.",
            Act::Remove { .. } => "They are the last person who may change the team's agreement. Give a role that may change the agreement to someone else first, or end the team.",
            Act::TakeRole { .. } => "This would leave nobody able to change the team's agreement. Give a role that may change the agreement to someone else first, or end the team.",
            Act::ChangeAgreement { .. } => "Under the new agreement nobody in the team could change it. Keep a role that may change the agreement with someone who holds it, or end the team.",
            _ => "This would leave nobody able to change the team's agreement. Give a role that may change the agreement to someone else first, or end the team.",
        }
        .into());
    }
    // A standing yes ends with any pause of its tool or of its AI, and
    // when its member leaves or no longer holds the power by asking.
    // It ends too when the people who gave it are no longer enough to
    // give it: one of them left, was removed, or lost the role.
    let stands: Vec<Standing> = next.standing.iter().filter(|s| next.still_stands(s)).cloned().collect();
    next.standing = stands;
    // Someone who came in through a link going, by themselves or removed, puts no ask or yes of the team's again.
    let through_a_link = match &proposal.act {
        Act::Leave => state.member(by).is_some_and(|member| member.kind == Kind::ByLink),
        Act::Remove { member } => state.member(member).is_some_and(|member| member.kind == Kind::ByLink),
        _ => false,
    };
    if !through_a_link && matches!(proposal.act, Act::PauseAi { .. } | Act::ResumeAi { .. } | Act::PauseTool { .. } | Act::ResumeTool { .. } | Act::ChangeAgreement { .. } | Act::Remove { .. } | Act::Leave | Act::TakeRole { .. } | Act::EndTerm { .. } | Act::EndMember { .. } | Act::Suspend { .. } | Act::Unsuspend { .. } | Act::ReplaceFinish { .. } | Act::EndStandingYes { .. }) && !matches!(&proposal.act, Act::ChangeAgreement { document, .. } if state.renames(document)) {
        next.asks_from = entry.hash();
    }
    next.number = entry.number;
    next.head = entry.hash();
    next.done.push(hash);
    // A new agreement starts its own stages: none of the old one's count.
    // What was shown under the old one is shown again under the new.
    if let Act::ChangeAgreement { document, .. } = &proposal.act {
        next.happened.clear();
        if !state.renames(document) && !state.tightens(document) {
            next.due = None;
        }
        next.show_again();
        // A new agreement has its own days.
        next.rules_ended.clear();
        // It answers what was asked of the old one, unless it was passed
        // by a count of its own (a change of name alone, or one that only
        // takes powers away): fewer people than answer an ask.
        if state.renames(document) || state.tightens(document) || next.rules.another_look().is_none() {
            if next.rules.another_look().is_none() {
                next.look_asks.clear();
                next.to_look.clear();
            }
        } else {
            next.look_asks.clear();
            next.to_look.clear();
        }
    }
    // Someone who is no longer in the team no longer asks. The agreement
    // is marked as soon as the asks that count are enough, whatever
    // change made them so, and stays marked until it is answered.
    let still: Vec<(String, String)> = next.look_asks.iter().filter(|(_, who)| next.person(who).is_some()).cloned().collect();
    next.look_asks = still;
    if next.rules.another_look().is_some() && !next.to_look.iter().any(|(about, _)| about == crate::rules::WHOLE) {
        let (asking, needed) = next.asking_again(crate::rules::WHOLE);
        if !asking.is_empty() && asking.len() >= needed {
            next.to_look.push((crate::rules::WHOLE.to_string(), entry.hash()));
        }
    }
    let at = entry.hash();
    // A stage that comes with this change may take the power from
    // someone a wait is about.
    let mut next = next.settled(&at);
    // A link is for the role the agreement named when it was opened:
    // once that changes, by a new agreement or a stage that comes
    // with this change, or the rule goes, every link has ended.
    if next.rules.join_open != state.rules.join_open {
        next.links.clear();
    }
    // Whoever the agreement names to take over is a person in the team:
    // the team named them by its own count.
    if let IfSomeoneCannotAct::Named { who, .. } = &next.rules.if_someone_cannot_act {
        let who = who.clone();
        if let Some(named) = next.members.iter_mut().find(|member| member.did == who && member.kind == Kind::ByLink) {
            named.kind = Kind::Person;
            named.since = entry.number;
        }
    }
    let gone: Vec<String> = next.members.iter().filter(|member| member.kind == Kind::ByLink && !member.roles.iter().all(|role| next.rules.has_role(role))).map(|member| member.did.clone()).collect();
    next.members.retain(|member| !gone.contains(&member.did));
    next.note_held(Some(&state.rules), &at);
    next.drop_ended_waits();
    next.drop_ended_shows();
    // How many hold a role: no change puts more in it than its most.
    // Two are never refused for it: someone coming back, and the end of
    // a wait to take over from someone who cannot act, which gives
    // their roles to whoever takes over while they keep them in name.
    // So a role can be one over after a takeover, until the team takes
    // it from one of the two. A role already over is not made worse.
    // The least refuses nothing: a role below it is short
    // ([`State::short_roles`]) until it is given again, so no number in
    // an agreement keeps a team from removing someone or from going on.
    if !matches!(proposal.act, Act::Back | Act::ReplaceFinish { .. }) {
        for (role, holders) in &next.rules.holders {
            let Some(most) = holders.at_most else { continue };
            let (before, after) = (state.held_by(role), next.held_by(role));
            if after > most as usize && after > before {
                return Err(if matches!(proposal.act, Act::Join { .. }) {
                    format!("Every place for the role {role} in this team is taken.")
                } else {
                    format!("The role {role} has room for {most}, and this would make {after}. Take it from someone first.")
                });
            }
        }
    }
    next.tie = None;
    let gone: Vec<String> = next.notices.iter().filter(|(who, _)| next.person(who).is_none()).map(|(who, _)| who.clone()).collect();
    next.notices.retain(|(who, _)| !gone.contains(who));
    if next.rules.leave_notice.is_none() {
        next.notices.clear();
    }
    // Too few people: the days are counted from the change that left
    // the team with fewer than its agreement says, and begin again
    // under a version that says it differently.
    next.below_since = match next.rules.team_ends.below {
        Some((people, _)) if !next.ended && next.people() < people as usize => match &state.below_since {
            Some(since) if state.rules.team_ends.below == next.rules.team_ends.below => Some(since.clone()),
            _ => Some(entry.hash()),
        },
        _ => None,
    };
    Ok(next)
}

/// A change that is in the history.
#[derive(Clone, Debug, PartialEq)]
pub struct Applied {
    pub hash: String,
    pub entry: Entry,
}

/// A change that was placed and is not in the history.
#[derive(Clone, Debug, PartialEq)]
pub struct SetAside {
    pub hash: String,
    pub entry: Entry,
    /// Why, as a sentence.
    pub why: String,
    /// When another change went first at the same point: who placed that
    /// one. The same proposal can be placed again after it.
    pub went_first: Option<String>,
}

/// A team's history, read.
#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    pub state: State,
    /// The team as it was founded, with what the whole history says of
    /// devices that are off. Whoever goes through the changes again begins
    /// here and not with [`found`], which knows of none.
    pub start: State,
    pub applied: Vec<Applied>,
    pub set_aside: Vec<SetAside>,
}

/// Reads a team's history: the founding agreement with its signatures, and
/// every change anyone placed, in any order.
///
/// Each change names the one before it. **When two are placed after the
/// same change, the one more people's devices have vouched for goes
/// first; then what someone proposes, or only they vouched for, goes after
/// a change that takes them out, or that such a change follows; then the
/// one that takes trust away goes first (a removal, a leaving, a pause); then the one
/// with the lower hash.** A record's own time is
/// chosen by its writer, so "first" is never asked of a clock. The other
/// is set aside with who went first, and can be placed again.
///
/// `heads` are the notes members' devices write each day saying where the
/// history stands ([`Head`]). A note vouches for the change it names and
/// every change before it. Only people who were in the team at the point
/// where two changes part are counted, each once. So two changes made at
/// the same moment, which nobody has vouched for yet, are settled by the
/// rule; and a change placed late beside an old one loses to the history
/// everyone's devices have vouched for since, unless more people stand
/// behind it than behind that history.
///
/// What people said of devices of theirs that are off ([`Act::DevicesOff`])
/// is read before any change. Notes by such a device vouch for nothing, and
/// between two changes as well vouched for, one that it signed or placed goes
/// last, unless its owner stands behind it.
///
/// The same changes and notes give every reader the same history.
pub fn read(document: &Value, signed: &[Value], entries: &[Entry], heads: &[Head], records: &impl Records, sealed: &dyn Fn(&str) -> Option<u64>) -> Result<Record, String> {
    let mut state = found(document, signed, records)?;
    let mut left: Vec<(String, &Entry)> = Vec::new();
    // A change's hash leaves out its signatures, so two copies of one
    // change can differ in them. Every different copy is kept: the one
    // that holds is the change, and a copy with its signatures taken out
    // does not stand in its place.
    for entry in entries {
        if !left.iter().any(|(_, have)| *have == entry) {
            left.push((entry.hash(), entry));
        }
    }
    // Who vouches for each placed change: the signer of a note that holds
    // and names it, or names a change that follows from it.
    // Whether the device is one that counts is asked at the point where two
    // changes part, by what the team knows of the person's keys there. Notes
    // with one certificate are alike in that, so one of them stands for all.
    // A certificate the identity never signed is nobody's: dropped here, so
    // that others cannot fill the walk with ones they made up for someone.
    let numbers: Vec<(String, String, u64)> = left.iter().map(|(hash, entry)| (hash.clone(), entry.previous.clone(), entry.number)).collect();
    let mut vouchers: std::collections::BTreeMap<String, Vec<&Head>> = std::collections::BTreeMap::new();
    let mut issued: Vec<&flowsta_certificates::DeviceCertificate> = Vec::new();
    // The newest first, whatever order they came in: every reader then keeps
    // the same one of a person's device, and an older one stops at once.
    let mut heads: Vec<&Head> = heads.iter().filter(|head| head.team == state.team).collect();
    heads.sort_by(|a, b| (b.number, b.signed.at, &b.signed.signature, &b.head).cmp(&(a.number, a.signed.at, &a.signed.signature, &a.head)));
    for head in heads {
        let voucher = &head.signed.signer;
        let Some(certificate) = &head.signed.certificate else { continue };
        if !numbers.iter().any(|(hash, _, number)| *hash == head.head && *number == head.number) || !head.signed.made_with_its_key(&head.text()) {
            continue;
        }
        if !issued.contains(&certificate) {
            if format::did_key(voucher) != Some(certificate.identity) || !flowsta_certificates::signed_by(&certificate.identity, &certificate.identity_signature, certificate.statement().as_bytes()) {
                continue;
            }
            issued.push(certificate);
        }
        // The change named, then each one before it.
        let mut at = Some((head.head.clone(), head.number));
        while let Some((hash, number)) = at {
            let behind = vouchers.entry(hash.clone()).or_default();
            if behind.iter().any(|have| have.signed.signer == *voucher && have.signed.certificate == head.signed.certificate) {
                break;
            }
            behind.push(head);
            at = numbers.iter().find(|(have, _, n)| *have == hash && *n == number).and_then(|(_, previous, n)| numbers.iter().find(|(have, _, m)| have == previous && m.checked_add(1) == Some(*n)).map(|(have, _, m)| (have.clone(), *m)));
        }
    }
    // What people said of devices of theirs that are off, before any change
    // is read: also what stands in a line that loses.
    state.cuts = std::sync::Arc::new(Cuts::of(&state.team, &left));
    let start = state.clone();
    let mut applied = Vec::new();
    let mut set_aside = Vec::new();
    loop {
        let (mut here, rest): (Vec<_>, Vec<_>) = left.into_iter().partition(|(_, entry)| entry.previous == state.head && Some(entry.number) == state.number.checked_add(1));
        left = rest;
        // Of several copies that hold, every reader takes the same one,
        // whatever order they came in: copies can differ in who signed and
        // placed them. First one that no device that is off had a hand in:
        // such a device can put its own name beside anything.
        state.order_copies(&mut here);
        let mut holds: Vec<(String, &Entry, State)> = Vec::new();
        let mut fails: Vec<SetAside> = Vec::new();
        for (hash, entry) in here {
            if holds.iter().any(|(have, _, _)| *have == hash) {
                continue;
            }
            match apply(&state, entry, records, sealed) {
                Ok(next) => holds.push((hash, entry, next)),
                Err(why) => fails.push(SetAside { hash, entry: entry.clone(), why, went_first: None }),
            }
        }
        // A copy that does not hold is set aside only when no copy does, once.
        for failed in fails {
            if !holds.iter().any(|(have, _, _)| *have == failed.hash) && !set_aside.iter().any(|have: &SetAside| have.hash == failed.hash) {
                set_aside.push(failed);
            }
        }
        // Counted: the people in the team at this point, each once, by a
        // note from a device of theirs that counts. Only where there is a
        // choice to make.
        let people_behind = |hash: &str| {
            let mut people: Vec<&String> = Vec::new();
            for head in vouchers.get(hash).into_iter().flatten() {
                let did = &head.signed.signer;
                if !people.contains(&did) && state.person(did).is_some() && !state.is_suspended(did) && state.counts(&head.signed, &head.text(), records).is_ok() {
                    people.push(did);
                }
            }
            people
        };
        let behind: std::collections::BTreeMap<String, Vec<&String>> = if holds.len() > 1 { holds.iter().map(|(hash, _, _)| (hash.clone(), people_behind(hash))).collect() } else { Default::default() };
        let vouched = |hash: &str| behind.get(hash).map_or(0, Vec::len);
        // Among those vouched for alike, a person saying they can act goes
        // before anything else: whoever began the wait cannot place another
        // change beside the cancel and have it set aside.
        // Next, a change that rests on the network's time (a date that
        // has come, the end of a wait): it took time to get that time,
        // and a change made meanwhile must not push it aside.
        let ends_team = |rule: &str| rule == crate::rules::TEAM_ENDS_ON || rule == crate::rules::TEAM_ENDS_BELOW;
        let timed = |act: &Act| match act {
            Act::Ended { rule, .. } if ends_team(rule) => false,
            Act::ReplaceFinish { .. } | Act::EndTerm { .. } | Act::EndMember { .. } | Act::Ended { .. } => true,
            Act::Happened { event, .. } => state.rules.later.iter().any(|stage| stage.id == *event && matches!(stage.when, When::From(_))),
            _ => false,
        };
        // Before it, someone leaving or being removed: whoever is on the
        // way out does not get a date or a replacement through at the
        // point where they go.
        // What someone who came in through a link places, their joining
        // or their leaving, goes after anything the team's own people
        // placed at that point: a link sets nothing of theirs aside. So does
        // the word that devices are off: it is heard from anywhere, and
        // whoever holds it can place it again.
        let through_a_link = |entry: &Entry| matches!(entry.proposal.act, Act::Join { .. } | Act::DevicesOff { .. }) || state.member(&entry.proposal.by).is_some_and(|member| member.kind == Kind::ByLink);
        // Of changes as well vouched for, what someone proposes goes after
        // one that takes them out (of the team, or of a role; or suspends
        // them), or that such a change follows. So does a change only
        // people it takes out have vouched for: what others signed can be
        // placed anywhere by anyone in the team. By the rest of this order
        // they could write their own notice or leaving over and over, long
        // after, until one of them came first and undid it, at that point
        // or at one before it. Their word counts as it did: whoever may
        // remove one person alone gets no part of the history back by it.
        // Only a yes or no for each change: where each of two takes the
        // other out, both are marked and the rest of the order decides.
        // Saying that one can act, while a wait to replace them runs, is
        // kept before it: it works once for each wait.
        let most = holds.iter().map(|(hash, _, _)| vouched(hash)).max().unwrap_or(0);
        // Only among those that can win, and each later change is read once.
        let level: Vec<&(String, &Entry, State)> = holds.iter().filter(|(hash, _, _)| vouched(hash) == most).collect();
        let mut by_one_going: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        // A change that a device that is off signed or placed, and that its
        // owner does not stand behind, goes after one without such a hand in
        // it. Where others vouched for it, that is not for the owner to use:
        // what they made themselves, or what they alone vouched for, does not
        // put a line last that puts them out.
        let mut doubted: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        if level.len() > 1 {
            let mut follow: Follows = Follows::new();
            for (hash, entry) in &left {
                follow.entry(entry.previous.as_str()).or_default().push((hash.as_str(), *entry));
            }
            let out: Vec<(&str, std::collections::BTreeSet<String>)> = level.iter().map(|(hash, entry, next)| (hash.as_str(), taken_out(&state, entry, next, &follow, records, sealed))).filter(|(_, out)| !out.is_empty()).collect();
            let hands: Vec<(&str, std::collections::BTreeSet<&str>)> = level.iter().map(|(hash, entry, _)| (hash.as_str(), state.hands_in(entry).into_iter().filter(|(hand, _)| *hand == Hand::Doubted).map(|(_, who)| who).collect())).collect();
            for (hash, doubting) in hands.iter().filter(|(_, doubting)| !doubting.is_empty()) {
                let gone = |did: &str| doubting.contains(did) && out.iter().any(|(line, out)| line == hash && out.contains(did));
                let theirs = |rival: &str, entry: &Entry| gone(&entry.proposal.by) || (!behind[rival].is_empty() && behind[rival].iter().all(|did| gone(did)));
                if most == 0 || level.iter().zip(&hands).any(|((rival, entry, _), (_, other))| other.is_empty() && !theirs(rival, entry)) {
                    doubted.insert(hash.to_string());
                }
            }
            for (hash, entry, _) in &level {
                let people = &behind[hash];
                if out.iter().any(|(other, out)| *other != hash.as_str() && (out.contains(&entry.proposal.by) || (!people.is_empty() && people.iter().all(|did| out.contains(*did))))) {
                    by_one_going.insert(hash.clone());
                }
            }
        }
        // The team ending by itself goes last of all among changes as
        // well vouched for: it is final, and having too few people is
        // true only for a while, so the change that brought the team
        // back above its number wins the point. It can be said again.
        // Before all of that, a doubted change goes after the others: where as
        // many people stand on either side, one of them helping a thief is
        // not enough.
        let order = |hash: &str, entry: &Entry| (std::cmp::Reverse(vouched(hash)), doubted.contains(hash), through_a_link(entry), matches!(&entry.proposal.act, Act::Ended { rule, .. } if ends_team(rule)), !matches!(entry.proposal.act, Act::ReplaceCancel { .. }), by_one_going.contains(hash), !matches!(entry.proposal.act, Act::Remove { .. } | Act::Leave | Act::Suspend { .. } | Act::Notice { .. }), !timed(&entry.proposal.act), !entry.proposal.act.reduces_trust(), hash.to_string());
        holds.sort_by(|a, b| order(&a.0, a.1).cmp(&order(&b.0, b.1)));
        let mut holds = holds.into_iter();
        let Some((hash, entry, next)) = holds.next() else { break };
        for (hash, other, _) in holds {
            set_aside.push(SetAside { hash, entry: other.clone(), why: "Another change to the team went first. This one can be made again.".into(), went_first: Some(entry.placed.signer.clone()) });
        }
        applied.push(Applied { hash, entry: entry.clone() });
        state = next;
    }
    for (hash, entry) in left {
        set_aside.push(SetAside { hash, entry: entry.clone(), why: "It follows a change that is not in the team's history.".into(), went_first: None });
    }
    Ok(Record { state, start, applied, set_aside })
}

/// The placed changes by the hash of the one each follows.
type Follows<'a> = std::collections::BTreeMap<&'a str, Vec<(&'a str, &'a Entry)>>;

/// Who a change takes out of the team or of a role, or suspends, when it
/// is not their own. Not by a change that a device that is off had a hand in
/// without its owner standing behind it.
fn takes_out(state: &State, entry: &Entry) -> Option<String> {
    if state.doubted(entry) {
        return None;
    }
    let who = match &entry.proposal.act {
        Act::Remove { member } | Act::Suspend { member, .. } | Act::EndMember { member, .. } | Act::TakeRole { member, .. } => member.clone(),
        Act::ReplaceFinish { start } => state.replacing.iter().find(|wait| wait.start == *start)?.who.clone(),
        _ => return None,
    };
    (who != entry.proposal.by).then_some(who)
}

/// Everyone taken out by a change or by one that follows it. Only changes
/// that hold where they stand count, so nobody makes one up.
fn taken_out(state: &State, entry: &Entry, next: &State, follow: &Follows, records: &impl Records, sealed: &dyn Fn(&str) -> Option<u64>) -> std::collections::BTreeSet<String> {
    let mut out: std::collections::BTreeSet<String> = takes_out(state, entry).into_iter().collect();
    let mut seen: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut points = vec![next.clone()];
    while let Some(at) = points.pop() {
        let mut next: Vec<(&str, &Entry)> = follow.get(at.head.as_str()).into_iter().flatten().filter(|(_, entry)| Some(entry.number) == at.number.checked_add(1)).copied().collect();
        at.order_copies(&mut next);
        for (hash, entry) in next {
            if seen.contains(hash) {
                continue;
            }
            let Ok(after) = apply(&at, entry, records, sealed) else { continue };
            out.extend(takes_out(&at, entry));
            seen.insert(hash);
            points.push(after);
        }
    }
    out
}

/// A member's device saying where the team's history stands. Devices of
/// the people in a team write one a day into the team's home, with no
/// approval: it changes nothing. It dates what is already there for a
/// website that is shown a membership ([`check_shown`]), and it vouches
/// for the history up to that point when two changes compete ([`read`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub team: String,
    pub number: u64,
    pub head: String,
    /// Signs [`head_text`].
    pub signed: Signature,
}

impl Head {
    /// What its signature is over.
    pub fn text(&self) -> String {
        head_text(&self.team, self.number, &self.head, &self.signed.signer, self.signed.at)
    }
}

/// Checks a membership shown to a website or a server that does not hold
/// the team's history itself.
///
/// The member shows the history (read into `state`) and a [`Head`] signed
/// in the last day by another person in the team. Someone who was removed
/// stops receiving those, so what they can show goes stale within a day.
/// In a team of one person, the head is that person's own.
pub fn check_shown(state: &State, member: &str, head: &Head, now: u64, records: &impl Records) -> Result<Membership, String> {
    if head.team != state.team || head.number != state.number || head.head != state.head {
        return Err("What vouches for this membership is about another point in the team's history.".into());
    }
    let voucher = head.signed.signer.as_str();
    let people = state.members.iter().filter(|m| m.kind == Kind::Person).count();
    if state.person(voucher).is_none_or(|person| !state.in_their_day(person, now)) || state.is_suspended(voucher) || (voucher == member && people > 1) {
        return Err("A membership is vouched for by another person in the team.".into());
    }
    if head.signed.at > now.saturating_add(CLOCK_ALLOWANCE_MS) {
        return Err("What vouches for this membership is dated in the future.".into());
    }
    if now > head.signed.at.saturating_add(SHOWN_FOR_MS + CLOCK_ALLOWANCE_MS) {
        return Err("This membership was last vouched for more than a day ago.".into());
    }
    state.counts(&head.signed, &head.text(), records)?;
    state.membership(member, now).ok_or("They are not a member of this team.".into())
}

/// How many hours an ask waits under a rule: no longer than under any
/// rule of whoever answers for the AI that asks, where they must ask too.
fn waits(rule: &AskRule, also: &[&AskRule]) -> u64 {
    also.iter().map(|rule| rule.waits_hours).chain([rule.waits_hours]).min().unwrap_or(rule.waits_hours) as u64
}

const NOT_OPEN: &str = "This team's agreement does not let anyone with a link join by themselves. A person asks to join, and someone in the team lets them in.";
const LINK_ENDED: &str = "That link has ended.";
/// How many links a team has open at one time at most.
pub const MAX_LINKS: usize = 8;

const BY_LINK_ONLY_LEAVES: &str = "Someone who came in through a link proposes nothing in the team but their own leaving. Once the team gives them a role, they are a person in it.";

const NONE_FOR_THEM: &str = "Whoever answers for this AI must ask for that power too, and for them the agreement allows no standing yes, or not for so long.";

/// True where the rule lets a yes stand from `from` until `until`.
fn stands_for(rule: &AskRule, from: u64, until: u64) -> bool {
    rule.standing_yes_hours.is_some_and(|hours| until <= from.saturating_add(hours as u64 * HOUR_MS))
}

/// The tool a power belongs to, as a pause names it: the power itself
/// for `app:<app>:<word>`, and `app:<app>:<tool>` for a part of a tool.
pub fn tool_of(power: &str) -> &str {
    match power.match_indices(':').nth(2) {
        Some((at, _)) => &power[..at],
        None => power,
    }
}

/// A member asks to use a power they hold by asking, for one exact
/// request. It is not part of the team's history: the app that runs the
/// request keeps it, with the yeses, in its own record.
#[derive(Clone, Debug, PartialEq)]
pub struct Asked {
    pub team: String,
    /// [`State::asks_from`] when they asked. After a pause, a resume or
    /// a new agreement the ask is put again.
    pub since: String,
    pub power: String,
    /// SHA-256, in hex, of exactly what would run, in the words of the
    /// app or the Vault that shows it. A yes is to this and nothing else.
    pub request: String,
    /// Signs [`ask_text`]. The signer is who asks.
    pub signed: Signature,
}

impl Asked {
    /// What a yes names: SHA-256 of [`ask_text`], in hex.
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(ask_text(&self.team, &self.since, &self.power, &self.request, &self.signed.signer, self.signed.at).as_bytes()))
    }
}

/// A person's yes to an ask.
#[derive(Clone, Debug, PartialEq)]
pub struct Yes {
    /// The ask it is to ([`Asked::hash`]).
    pub ask: String,
    /// One person who may change the agreement saying yes alone because the people who can say yes
    /// cannot be reached. It counts only where the agreement allows it.
    pub emergency: bool,
    /// Signs [`yes_text`].
    pub signed: Signature,
}

/// An ask that may run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approved {
    pub asker: String,
    pub power: String,
    pub request: String,
    /// The people whose yes counted.
    pub by: Vec<String>,
    /// One person who may change the agreement said yes alone. The app marks its record and tells
    /// everyone who could have said yes ([`State::can_say_yes`]).
    pub emergency: bool,
}

/// Checks an ask and its yeses at `now`, for the app about to run the
/// request: who asks holds the power by asking and it is not paused,
/// enough of the people who can say yes have, each to exactly this ask
/// and while it waited. An ask that has run out is put again: a late yes
/// does not count, and neither does an approved ask run late.
///
/// A member who may use the power without asking, by their roles or by a
/// yes that stands, has it in [`Membership::app_may`]; there is nothing
/// to check here for them.
///
/// What this cannot do, and the app must:
/// - **An approved ask runs once.** The same ask and yeses pass here
///   every time until the ask runs out. The app keeps the hash of each
///   ask it has run ([`Asked::hash`]) and runs none twice.
/// - **`state` must be the team's history as it stands.** A state that
///   is behind misses a pause, a removal, or a role taken away. Read the
///   history first, and where it is shown by someone else hold it to a
///   [`Head`] as [`check_shown`] does.
/// - Every time here is its signer's own. An ask can be dated back by as
///   long as it waits, so the wait bounds how old an approval can be and
///   nothing tighter.
///
/// A yes that does not hold, is dated before the ask or after `now`, or
/// is a second from the same person is left out, and the rest are
/// counted: one bad yes does not spoil an ask.
pub fn check_ask(state: &State, ask: &Asked, yeses: &[Yes], now: u64, records: &impl Records) -> Result<Approved, String> {
    let (member, asks) = asked_holds(state, ask, now, records)?;
    if yeses.len() > 2 * MAX_MEMBERS {
        return Err(format!("An ask comes with at most {} yeses.", 2 * MAX_MEMBERS));
    }
    let hash = ask.hash();
    let mut said: Vec<&Yes> = Vec::new();
    for yes in yeses {
        let dated = yes.signed.at.saturating_add(CLOCK_ALLOWANCE_MS) >= ask.signed.at && yes.signed.at <= now.saturating_add(CLOCK_ALLOWANCE_MS);
        if yes.ask == hash && dated && !said.iter().any(|have| have.signed.signer == yes.signed.signer && have.emergency == yes.emergency) && state.counts(&yes.signed, &yes_text(&state.team, &hash, yes.emergency, &yes.signed.signer, yes.signed.at), records).is_ok() {
            said.push(yes);
        }
    }
    check_yeses(state, ask, member, asks, &said, now)
}

/// Checks an ask before anyone says yes to it, for the Vault of a person
/// asked: it is for this team as its history stands, whoever asks holds
/// the power by asking and it is not paused, and the ask has not run
/// out. Gives back the people whose yes could count. A person's Vault
/// signs a yes only to an ask that passes here, and only when its own
/// person is among them. The Vault of someone who may change the agreement, asked for an emergency yes,
/// checks the same, and that they do not answer for the AI that
/// asks; [`check_ask`] is what decides whether it counts.
pub fn check_asked(state: &State, ask: &Asked, now: u64, records: &impl Records) -> Result<Vec<String>, String> {
    let (member, asks) = asked_holds(state, ask, now, records)?;
    let also = state.also_asks(member, &ask.power);
    let open: Vec<&AskRule> = asks.into_iter().filter(|rule| now <= ask.signed.at.saturating_add(waits(rule, &also) * HOUR_MS)).collect();
    if open.is_empty() {
        return Err(RUN_OUT.into());
    }
    let mut can: Vec<String> = state.can_say_yes(member, &ask.power).iter().map(|m| m.did.clone()).collect();
    can.sort();
    if can.is_empty() { Err("Nobody in the team can say yes to this.".into()) } else { Ok(can) }
}

const RUN_OUT: &str = "This ask has run out. It is put again: a yes does not come late.";

/// The ask itself: who asks, and the rules they ask under.
fn asked_holds<'a>(state: &'a State, ask: &Asked, now: u64, records: &impl Records) -> Result<(&'a Member, Vec<&'a AskRule>), String> {
    if ask.team != state.team {
        return Err("This ask is for another team.".into());
    }
    if !is_app_power(&ask.power) || ask.request.len() != 64 || !ask.request.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("This ask does not read: it names a power of an app's own, and the SHA-256 of the request in hex.".into());
    }
    let asker = ask.signed.signer.as_str();
    let member = state.member(asker).filter(|_| state.membership(asker, now).is_some()).ok_or("Whoever asks is not a member of this team.")?;
    if state.is_suspended(asker) {
        return Err("The team suspended whoever asks.".into());
    }
    if !state.acting_at(member, now) || state.tool_paused(&ask.power).is_some() {
        return Err("It is paused.".into());
    }
    let asks = match state.held(member, &ask.power) {
        Held::Ask(asks) => asks,
        Held::Do => return Err("They hold this power to act on: there is nothing to ask.".into()),
        Held::No => return Err("They do not hold this power.".into()),
    };
    if ask.signed.at > now.saturating_add(CLOCK_ALLOWANCE_MS) {
        return Err("This ask is dated in the future.".into());
    }
    if ask.since != state.asks_from {
        return Err("Something was paused or resumed, someone or a role was taken away, or the agreement changed, after this was asked. It is put again.".into());
    }
    state.counts(&ask.signed, &ask_text(&ask.team, &ask.since, &ask.power, &ask.request, asker, ask.signed.at), records)?;
    Ok((member, asks))
}

fn check_yeses(state: &State, ask: &Asked, member: &Member, asks: Vec<&AskRule>, said: &[&Yes], now: u64) -> Result<Approved, String> {
    let asker = ask.signed.signer.as_str();
    let approved = |by: Vec<String>, emergency: bool| Approved { asker: asker.to_string(), power: ask.power.clone(), request: ask.request.clone(), by, emergency };
    let mut why = String::from(RUN_OUT);
    let also = state.also_asks(member, &ask.power);
    for rule in asks {
        let ends = ask.signed.at.saturating_add(waits(rule, &also) * HOUR_MS);
        if now > ends.saturating_add(CLOCK_ALLOWANCE_MS) {
            continue;
        }
        let in_time = |emergency: bool| -> Vec<String> { said.iter().filter(|yes| yes.emergency == emergency && yes.signed.at <= ends).filter(|yes| state.person(&yes.signed.signer).is_some_and(|person| state.in_their_day(person, now))).map(|yes| yes.signed.signer.clone()).collect() };
        match state.yes_enough(&[rule], member, &ask.power, &in_time(false), None) {
            Ok(by) => return Ok(approved(by, false)),
            Err(short) => why = short,
        }
        // One person who may change the agreement, alone, where it says so. Not one who
        // answers for the AI that asks, unless their yes counts like
        // anyone's.
        let answers = |did: &String| member.kind == Kind::Ai && state.answerers(member).iter().any(|m| m.did == *did && (rule.those_who_answer != ThoseWhoAnswer::May || state.held(m, &ask.power) != Held::Do));
        // And where whoever answers for it must ask too, only where their rule allows it as well.
        let allowed = rule.emergency && (also.is_empty() || also.iter().any(|rule| rule.emergency));
        if let Some(one) = in_time(true).into_iter().find(|did| allowed && did != asker && state.may_change(did) && !answers(did)) {
            return Ok(approved(vec![one], true));
        }
    }
    Err(why)
}

/// How a team signs an agreement it is a party to: the function
/// [`flowsta_agreements::standing`] asks. `agreement` is that agreement's
/// hash.
///
/// A team has signed once [`Act::SignFor`] for the agreement is in its
/// history, placed there by enough of the people whose role may sign for
/// the team. It is not read from who signs the agreement itself: a
/// signature's own date is its signer's, so someone removed from the team
/// could go on signing for it, and a team's signature would come undone
/// when a signer left. In the history it is a fact at a point, like every
/// other change. The time is that of the signature that completed it. A
/// member's record on the agreement, made for the team, is what has
/// `standing` ask.
pub fn signs_for_team<'a>(state: &'a State, agreement: &'a str) -> impl Fn(&str, format::Act, &[&format::Checked]) -> Option<u64> + 'a {
    move |team, act, _records| {
        if team != state.team {
            return None;
        }
        state.acted.iter().find(|a| a.agreement == agreement && a.does == act).map(|a| a.at)
    }
}

/// The signals that stand on a team's proposals, of those given: each
/// from a person in the team now, signed by them, and the latest that
/// person gave on that change. Signals for another team, by someone who
/// is not a person in this one, dated after `now`, or that do not hold
/// are left out. They count toward nothing.
pub fn signals<'a>(state: &State, given: &'a [crate::change::Signal], now: u64, records: &impl Records) -> Vec<&'a crate::change::Signal> {
    let mut stand: Vec<&crate::change::Signal> = Vec::new();
    for signal in given {
        // One dated ahead of now is left out: it would stand over every later word of its author.
        if signal.team != state.team || signal.signed.at > now.saturating_add(CLOCK_ALLOWANCE_MS) || state.person(&signal.signed.signer).is_none() || state.is_suspended(&signal.signed.signer) || signal.signed.by_invite().is_some() || state.counts(&signal.signed, &signal.text(), records).is_err() {
            continue;
        }
        // The later of two by one person on one change; of two at one
        // moment, the same one for every reader.
        let key = |signal: &crate::change::Signal| (signal.signed.at, signal.signed.signature.clone());
        match stand.iter_mut().find(|have| have.proposal == signal.proposal && have.signed.signer == signal.signed.signer) {
            Some(have) if key(signal) > key(have) => *have = signal,
            Some(_) => {}
            None => stand.push(signal),
        }
    }
    stand
}
