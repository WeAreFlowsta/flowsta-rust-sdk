//! A team's rules, read from its agreement.

use flowsta_agreements as format;
use format::{Needed, Party, Problem};
use serde_json::{Map, Value};

pub const MAX_ROLES: usize = 20;
pub const MAX_MEMBERS: usize = 500;
/// The longest wait before someone who cannot act is replaced.
pub const MAX_WAIT_DAYS: u64 = 365;
/// The most powers of apps' own one role holds. A team with several tools,
/// each with several parts, lists one power for each part.
pub const MAX_APP_POWERS: usize = 256;
/// The most tools a team's agreement gives its own answer for who may pause.
pub const MAX_PAUSE_ANSWERS: usize = 64;

fn plain(text: &str, max: usize, extra: &[u8]) -> bool {
    !text.is_empty() && text.len() <= max && text.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(&c))
}

/// True for a power an app defines for itself: `app:<the app's id>:<word>`,
/// as `app:proofpoll:vote`, or one part of a tool the app runs:
/// `app:<the app's id>:<the tool's id>:<part>`, as
/// `app:your-own-ai:gcloud:deploy_staging`. The team's agreement gives it
/// to roles, this crate carries and checks it like any other power, and
/// only that app gives it a meaning.
pub fn is_app_power(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    match parts.as_slice() {
        ["app", app, word] => plain(app, 64, b".-_") && plain(word, 40, b"_"),
        ["app", app, tool, part] => plain(app, 64, b".-_") && plain(tool, 40, b"_") && plain(part, 40, b"_"),
        _ => false,
    }
}

/// True for what a pause can name: everything an app does in the team
/// (`app:<the app's id>`), or one tool or power of it
/// (`app:<the app's id>:<word>`).
pub fn is_tool(text: &str) -> bool {
    let parts: Vec<&str> = text.split(':').collect();
    match parts.as_slice() {
        ["app", app] => plain(app, 64, b".-_"),
        ["app", app, word] => plain(app, 64, b".-_") && plain(word, 40, b"_"),
        _ => false,
    }
}

/// True when a pause of `tool` stops `power`: the power is that tool, or
/// one of its parts, or one of that app's.
pub fn under(power: &str, tool: &str) -> bool {
    power == tool || power.strip_prefix(tool).is_some_and(|rest| rest.starts_with(':'))
}

/// Who may pause, as a team's agreement states it. Pausing is a person's
/// to do: an AI never pauses anything.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WhoMayPause {
    /// Every person in the team.
    EveryPerson,
    /// Whoever holds one of these roles, and these people by name.
    Named { roles: Vec<String>, people: Vec<String> },
}

/// A team's answers for who may pause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pause {
    /// Who may stop an AI acting in the team.
    pub ais: WhoMayPause,
    /// Who may stop a tool being used. Stated wherever some role holds a
    /// power of an app's own.
    pub tools: Option<WhoMayPause>,
    /// The tools with an answer of their own ([`is_tool`]), in place of `tools`.
    pub for_tools: Vec<(String, WhoMayPause)>,
}

impl Pause {
    /// The answer for a tool, or for a power of one: the nearest the
    /// agreement gives, from its own, to its tool's, to its app's, to the
    /// one for all tools.
    pub fn for_tool(&self, tool: &str) -> Option<&WhoMayPause> {
        let pieces: Vec<&str> = tool.split(':').collect();
        (2..=pieces.len()).rev().find_map(|n| {
            let name = pieces[..n].join(":");
            self.for_tools.iter().find(|(have, _)| *have == name).map(|(_, who)| who)
        }).or(self.tools.as_ref())
    }

    /// Every answer that a pause of `tool` must satisfy: the tool's own
    /// ([`Pause::for_tool`]), and the answer of each tool under it that
    /// has one. Pausing everything an app does takes being allowed to
    /// pause each of its tools.
    pub fn all_for(&self, tool: &str) -> Vec<Option<&WhoMayPause>> {
        std::iter::once(self.for_tool(tool)).chain(self.for_tools.iter().filter(|(have, _)| have != tool && under(have, tool)).map(|(_, who)| Some(who))).collect()
    }
}

/// The longest the words for a power of an app's own.
pub const MAX_SAYS: usize = 200;
/// The longest what a role is there for may be ([`Rules::about`]).
pub const MAX_ABOUT: usize = 200;
/// The most names in the order of an agreement's page ([`Rules::page`]).
pub const MAX_PAGE: usize = 200;
/// The longest the one sentence of a later stage may be: it can name
/// several things that change at once.
pub const MAX_STAGE_SAYS: usize = 500;
/// The latest moment a stage's date may name: the largest whole number
/// every reader of JSON keeps exactly.
pub const MAX_MOMENT: u64 = (1 << 53) - 1;

/// The most later stages one agreement may state.
pub const MAX_LATER: usize = 8;
/// The longest a team's own word for what it is may be.
pub const MAX_IS: usize = 40;
/// The most an app's own limits on one power of one role take, as
/// canonical JSON, in bytes.
pub const MAX_LIMITS_BYTES: usize = 2000;
/// The longest an ask waits for its yes, and the longest a yes can stand.
pub const MAX_ASK_HOURS: u64 = 720;

/// The longest a change is shown to the team before it applies, and the
/// longest an objection holds one, in days.
pub const MAX_SHOWN_DAYS: u64 = 90;

/// What a team does before a change that hands out trust applies, and
/// what an objection to one does. An agreement that says nothing has
/// [`Objection::Said`]: such a change applies as soon as enough have
/// signed it, and an objection is words beside it.
///
/// Otherwise the change is first shown to the team ([`crate::Act::Open`])
/// and applies once it has been shown for `notice_days` with no
/// objection standing. Whatever the agreement says, a change every
/// person in the team has signed applies at once. Nothing here slows a
/// change that takes trust away.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Objection {
    /// Nothing waits, and an objection is not placed in the history.
    Said,
    /// With an objection standing, the change waits until it has been
    /// shown for `holds_days`, then the count decides.
    Holds { notice_days: u32, holds_days: u32 },
    /// The change does not apply while an objection stands.
    Stops { notice_days: u32 },
}

/// Whether the people who answer for an AI can say yes to its ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThoseWhoAnswer {
    /// Like anyone else who can say yes.
    May,
    /// At most one of the yeses needed is theirs.
    AtMostOne,
    /// Their yes does not count.
    MayNot,
}

/// Notice before leaving (`who_may.custom.leave_notice`): a person
/// says they will leave ([`crate::Act::Notice`]) and leaves once that
/// has stood for `days`, by the network's time, and for 30 days after
/// that; said again, its days begin again. With `roles`, only for
/// people who hold one of them, and giving up such a role by oneself is
/// held to the same notice. A role that brings someone under it is
/// given with their own signature. (Not yet so where roles are handed
/// on to whoever takes over from someone who cannot act, or where only
/// a later stage asks for notice.) Always at once: with the signatures of
/// the people who could remove them; while suspended or marked away;
/// someone who came in through a link; and the last person in the team.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaveNotice {
    pub days: u32,
    /// Empty: every person in the team.
    pub roles: Vec<String>,
}

/// How long things take in a team, where its agreement says so
/// (`who_may.custom.lengths`). They are signed with the agreement and
/// followed by the programs that make a link, renew an AI or remind
/// someone; the history of the team holds nobody to them. Where the
/// agreement states nothing for one, it is what [`LENGTHS`] gives for
/// it: a page should say that length too. A later stage states them
/// again, or they are what [`LENGTHS`] gives from that stage on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lengths([Option<u32>; LENGTHS.len()]);

/// A length an agreement can state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Length {
    /// Its name in the agreement.
    pub name: &'static str,
    pub least: u32,
    pub most: u32,
    /// What it is where the agreement states none.
    pub unstated: u32,
}

/// The lengths an agreement can state. What one is where nothing is
/// stated never changes: agreements that say nothing rest on it.
pub const LENGTHS: [Length; 6] = [
    Length { name: "join_link_days", least: 1, most: 365, unstated: 90 },
    Length { name: "join_ask_days", least: 1, most: 90, unstated: 30 },
    Length { name: "ai_days", least: 1, most: 365, unstated: 90 },
    Length { name: "remind_days", least: 1, most: 90, unstated: 14 },
    Length { name: "secret_yes_minutes", least: 0, most: 1440, unstated: 60 },
    Length { name: "secret_change_months", least: 0, most: 36, unstated: 12 },
];

impl Lengths {
    fn at(name: &str) -> Option<usize> {
        LENGTHS.iter().position(|length| length.name == name)
    }

    /// What the agreement states for a length, by its name in [`LENGTHS`].
    pub fn stated(self, name: &str) -> Option<u32> {
        Self::at(name).and_then(|at| self.0[at])
    }

    /// Sets a length, or with `None` states nothing for it. False, and
    /// nothing is set, for a name not in [`LENGTHS`] or a length outside
    /// what it can be.
    pub fn set(&mut self, name: &str, length: Option<u32>) -> bool {
        match Self::at(name).filter(|at| length.is_none_or(|length| (LENGTHS[*at].least..=LENGTHS[*at].most).contains(&length))) {
            Some(at) => {
                self.0[at] = length;
                true
            }
            None => false,
        }
    }

    fn of(self, name: &str) -> u32 {
        Self::at(name).map_or(0, |at| self.0[at].unwrap_or(LENGTHS[at].unstated))
    }

    /// How long a link to join with works.
    pub fn join_link_days(self) -> u32 {
        self.of("join_link_days")
    }

    /// How long someone's ask to join waits for an answer.
    pub fn join_ask_days(self) -> u32 {
        self.of("join_ask_days")
    }

    /// How long an AI is in the team before it is renewed.
    pub fn ai_days(self) -> u32 {
        self.of("ai_days")
    }

    /// How long before a day a role, a rule or the team ends people are told.
    pub fn remind_days(self) -> u32 {
        self.of("remind_days")
    }

    /// How long a person's own yes to one command that uses a secret can
    /// stand on their computer. 0: each use is asked for. Not a yes to an
    /// AI's ask, which has its own limit ([`AskRule::standing_yes_hours`]).
    pub fn secret_yes_minutes(self) -> u32 {
        self.of("secret_yes_minutes")
    }

    /// How long a secret's value stands before those who can set it are
    /// reminded to change it. 0: nobody is reminded. Nothing stops working.
    pub fn secret_change_months(self) -> u32 {
        self.of("secret_change_months")
    }
}

/// Everything `who_may` can state.
pub(crate) const WHO_MAY_KEYS: [&str; 17] = ["needed", "a_new_agreement_needs", "if_someone_cannot_act", "if_nobody_is_left", "objection", "removal_notice_days", "tie_breaker", "team_ends", "leave_notice", "who_can_be", "lengths", "pause", "how", "limits", "later", "join", "life"];

/// A name a role can be given anew: as the parties block takes one
/// (a to z, 0 to 9 and _, a letter first, 40 at most), and not the word
/// that means everyone where a rule names who.
fn is_role_name(name: &str) -> bool {
    name.len() <= 40 && name.bytes().next().is_some_and(|first| first.is_ascii_lowercase()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') && name != "every_person"
}

/// The most characters of who can be a member ([`WhoCanBe`]).
pub const MAX_WHO_CAN_BE: usize = 200;
/// The most months between two looks at who can be a member.
pub const MAX_AGAIN_MONTHS: u64 = 60;

/// Who can be a member, in the team's own words
/// (`who_may.custom.who_can_be`): "People who work here". Whoever joins
/// signs an agreement that says it. Whether someone meets it is for the
/// people who let them in, or remove them, by the team's own counts:
/// nothing in the history is refused for these words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhoCanBe {
    pub says: String,
    /// The team looks again at who meets it every so many months. The
    /// programs remind people of it; the history holds nobody to it.
    pub again_every_months: Option<u32>,
}

/// The most days a team can have too few people before it ends.
pub const MAX_BELOW_DAYS: u64 = 365;

/// When a team ends by itself (`who_may.custom.team_ends`): on a day,
/// or once it has had fewer people than a number for so many days, or
/// whichever comes first. A person in the team then says so
/// ([`crate::Act::Ended`] with the rule [`TEAM_ENDS_ON`] or
/// [`TEAM_ENDS_BELOW`]), read from the network's time, and the team is
/// ended as if the people who may end it had. Whoever says so takes
/// part in the team: not someone suspended, marked away, or who came in
/// through a link. Until then a new version of the agreement can move
/// the day or drop the rule, by its own count; a later stage states it
/// again or it no longer holds from that stage on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TeamEnds {
    /// The moment the team ends at.
    pub on: Option<u64>,
    /// Fewer people than the first number, for as many days as the
    /// second. People are those in the team as a person, away or not:
    /// not an AI, and not someone who came in through a link, as for a
    /// stage that waits on the team's size. Someone past their last
    /// day counts until that day is said to have come.
    pub below: Option<(u32, u32)>,
}

/// The rule [`crate::Act::Ended`] names when the team's last day has come.
pub const TEAM_ENDS_ON: &str = "team";
/// The rule [`crate::Act::Ended`] names when the team has been below its number of people for its days.
pub const TEAM_ENDS_BELOW: &str = "team.below";

/// Who settles a tie (`who_may.custom.tie_breaker`): a change that needs
/// more than half of the people who count for it, has been shown to the
/// team for `after_days` by the network's time, and stands at exactly
/// half, is made with this person's signature. They may be in the team
/// or not. They settle adding someone, a link to join with, giving a
/// role or keeping it longer, keeping someone longer, signing for the
/// team and removing a person: nothing that is about themselves, no new
/// version of the agreement, and not ending the team. Their own
/// signature is never the whole of the half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieBreaker {
    pub who: String,
    /// The public key from their recovery phrase, where the team does not
    /// know them yet ([`IfSomeoneCannotAct::Named`]).
    pub phrase_key: Option<[u8; 32]>,
    pub after_days: u32,
}

/// A power held by asking: each use takes a yes from people.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskRule {
    /// True when a person holding it asks too. False when only an AI
    /// asks, and a person acts without asking.
    pub everyone: bool,
    /// The roles whose people can say yes. Only a person says yes.
    pub yes_from: Vec<String>,
    /// How many of them must. The number is never made smaller: where
    /// fewer people can say yes, nobody's yes is enough.
    pub needed: Needed,
    pub those_who_answer: ThoseWhoAnswer,
    /// How long an ask waits for its yes before it runs out.
    pub waits_hours: u32,
    /// The longest a yes can stand in place of a yes each time. `None`
    /// where the agreement allows no standing yes.
    pub standing_yes_hours: Option<u32>,
    /// True where one person who may change the agreement may say yes
    /// alone when the others cannot be reached.
    pub emergency: bool,
}

/// How a role holds a power of an app's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum How {
    /// Whoever holds it acts, and the app records it.
    Do,
    Ask(AskRule),
}

/// What a role may do. The list is closed: a team names its own roles and
/// gives each some of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum May {
    /// Invite someone and give them a role.
    AddMember,
    /// End someone's membership.
    RemoveMember,
    /// Give a member a role, or take one away, up to the giver's own.
    GiveRole,
    /// Put a new version of the team's agreement in place.
    ChangeAgreement,
    EndTeam,
    /// Let an AI or another member act for the team, within a named scope.
    Delegate,
    /// Sign an agreement the team is a party to.
    Sign,
    Read,
    Contribute,
    Pool,
    Train,
    /// Set how long the team's data is kept.
    SetKeeping,
    /// Delete the team's data.
    Delete,
}

impl May {
    pub const ALL: [May; 13] = [May::AddMember, May::RemoveMember, May::GiveRole, May::ChangeAgreement, May::EndTeam, May::Delegate, May::Sign, May::Read, May::Contribute, May::Pool, May::Train, May::SetKeeping, May::Delete];

    pub fn as_str(self) -> &'static str {
        match self {
            May::AddMember => "add_member",
            May::RemoveMember => "remove_member",
            May::GiveRole => "give_role",
            May::ChangeAgreement => "change_agreement",
            May::EndTeam => "end_team",
            May::Delegate => "delegate",
            May::Sign => "sign",
            May::Read => "read",
            May::Contribute => "contribute",
            May::Pool => "pool",
            May::Train => "train",
            May::SetKeeping => "set_keeping",
            May::Delete => "delete",
        }
    }

    pub fn parse(text: &str) -> Option<May> {
        May::ALL.into_iter().find(|may| may.as_str() == text)
    }

    /// True for what an AI member can be given. Everything else is on the
    /// list of what no AI holds: it is fixed here, so no team's agreement
    /// can switch it off.
    pub fn open_to_an_ai(self) -> bool {
        matches!(self, May::Read | May::Contribute | May::Pool | May::Train)
    }
}

/// What happens when someone who may change the agreement cannot act
/// (lost access, or dead). Someone can always change a team's agreement,
/// so every team's agreement says who takes over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfSomeoneCannotAct {
    /// The others replace them after a wait. Beginning it, and finishing
    /// it, is counted as removing that person is: by the people who may
    /// remove a member and hold everything the person holds, as many as
    /// the agreement asks for a removal.
    TheOthers { days: u32 },
    /// A named person takes over after a wait. Where the team does not
    /// know them yet, `phrase_key` is the public key from their recovery
    /// phrase: who acts for them from outside is then settled by the
    /// people who sign the agreement, and not by whoever comes first
    /// with their identity's key.
    Named { who: String, phrase_key: Option<[u8; 32]>, days: u32 },
    /// Nobody, yet. Written out, and an answer only while one person
    /// may change the agreement: a second is not given that until the
    /// agreement says who takes over.
    NobodyYet,
}

impl IfSomeoneCannotAct {
    /// Whether a wait begun under one goes on under the other: the same way,
    /// person and days, whether or not their phrase key is written again.
    pub(crate) fn same_wait(&self, other: &IfSomeoneCannotAct) -> bool {
        match (self, other) {
            (IfSomeoneCannotAct::Named { who, days, .. }, IfSomeoneCannotAct::Named { who: other, days: as_long, .. }) => who == other && days == as_long,
            _ => self == other,
        }
    }
}

/// What becomes of what a person added to the team when they leave or are
/// removed. The team always keeps it; an agreement says whether they may
/// keep a copy. The same however they go, unless the agreement gives its own
/// answer for someone removed ([`Rules::removed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// The team keeps it, and they may keep and use a copy.
    TeamKeepsAndCopy,
    /// It is the team's alone: they have no rights to it any more.
    TeamKeeps,
}

impl Added {
    pub const ALL: [Added; 2] = [Added::TeamKeepsAndCopy, Added::TeamKeeps];

    pub fn as_str(self) -> &'static str {
        match self {
            Added::TeamKeepsAndCopy => "team_keeps_and_copy",
            Added::TeamKeeps => "team_keeps",
        }
    }

    pub fn parse(text: &str) -> Option<Added> {
        Added::ALL.into_iter().find(|added| added.as_str() == text)
    }
}

/// Whether someone may keep what they already hold of the team's: what
/// others added, when they leave; everything, when the team ends. Nobody
/// can reach into a computer and take a copy back, so this states a right.
/// A Vault acts on it for what it holds itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rights {
    Keep,
    NoRights,
}

impl Rights {
    pub const ALL: [Rights; 2] = [Rights::Keep, Rights::NoRights];

    pub fn as_str(self) -> &'static str {
        match self {
            Rights::Keep => "keep",
            Rights::NoRights => "no_rights",
        }
    }

    pub fn parse(text: &str) -> Option<Rights> {
        Rights::ALL.into_iter().find(|rights| rights.as_str() == text)
    }
}

/// The kinds of change that are decided by a count of signatures. A team's
/// agreement states the count for each one that some role may make.
pub const COUNTED: [May; 6] = [May::AddMember, May::RemoveMember, May::GiveRole, May::ChangeAgreement, May::EndTeam, May::Sign];

/// What brings a later stage of a team's agreement into force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum When {
    /// From this moment, in milliseconds since 1970. A person in the team
    /// says it has come, and the network's time for that change is the clock:
    /// nobody's own.
    From(u64),
    /// Once the team has this many people. It comes into force by itself,
    /// with the change that brings the team to that number.
    People(u32),
    /// Once the people named confirm that something outside the team has
    /// happened: as many of them as `needed` says. Those who confirm are
    /// people in the team: a person named who is not a member has no say
    /// until they are one. An AI never confirms. A role named is one that
    /// may change the agreement. "All" of people named alone is every one
    /// of them; "all" of roles, or of every person, is those in the team
    /// at the time, so it follows who may give those roles, or add and
    /// remove members.
    Confirmed { by: WhoMayPause, needed: Needed },
}

/// A written clause that comes with a later stage ([`Later::words`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StageWords {
    pub heading: Option<String>,
    pub text: String,
}

/// A later stage of a team's agreement: rules everyone signed at the
/// start, which come into force when something happens. Nobody signs
/// again for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Later {
    /// Its name in the agreement, which a change names.
    pub id: String,
    pub when: When,
    /// A role that so many people have to hold first: in the team, not
    /// away and not suspended. The stage waits until they do.
    pub first: Option<(String, u32)>,
    /// True for a stage that does not come by itself: once its event is
    /// there it is due ([`crate::State::due`]), and its rules hold only
    /// if the team signs a new version that says so. The stages after it
    /// wait for that.
    pub asks: bool,
    /// Words of the team's own that come with it, beside those the
    /// agreement has: a stage never changes or takes out any.
    pub words: Vec<StageWords>,
    /// What happens and what then holds, in the agreement's own words.
    pub says: String,
    /// The team's whole rules from then on. Its own `later` is empty: the
    /// stages are the agreement's, whichever is in force.
    pub then: Rules,
}

/// The longest a role's term runs, in days.
pub const MAX_TERM_DAYS: u32 = 3660;
/// The earliest date a role can be held until, in milliseconds since
/// 1970 (9 September 2001): anything lower is a date written in seconds,
/// which would read as long past.
pub const MIN_TERM_MOMENT: u64 = 1_000_000_000_000;

/// How long a role is held for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TermLength {
    /// This many days from when the role was given: counted from the
    /// network's time for the change that gave it, nobody's own clock.
    Days(u32),
    /// Until this moment, in milliseconds since 1970, whenever it was given.
    Until(u64),
}

/// A role held for a time (`roles.custom.terms`). When the time has
/// ended the holder keeps the role and it is marked as ended, until it
/// is given again or renewed: a team is never left with nobody able to
/// act because a date passed. With `lapses` the role is taken from its
/// holder instead, by a change anyone in the team places after the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Term {
    pub length: TermLength,
    pub lapses: bool,
}

/// How many hold a role (`roles.custom.holders`): at least so many, at
/// most so many, or both. A change that would put more in the role than
/// its most is refused. The least refuses nothing: a role below it is
/// short until it is given again ([`crate::State::short_roles`]). A number in
/// an agreement never keeps a team from removing someone or from taking
/// over from someone who cannot act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Holders {
    pub at_least: Option<u32>,
    pub at_most: Option<u32>,
}

const HOLDERS_SHAPE: &str = "{\"<a role>\": {\"at_least\": 1 to 500, \"at_most\": 1 to 500}}, either number or both, the least no more than the most";

/// The most rules of one agreement that carry a life of their own.
pub const MAX_LIFE: usize = 8;
/// What stands for the agreement as a whole where a rule is named.
pub const WHOLE: &str = "agreement";
const LIFE_SHAPE: &str = "{\"<a rule>\": {\"ends\": {\"at\": a moment in milliseconds since 1970, \"then\": what the rule is from then on}}} for a rule that holds until a day (\"needed.<a kind of change>\" with a count, \"objection\" with what who_may.objection takes or \"said\"), and {\"agreement\": {\"another_look\": {\"from\": \"every_person\" or a role, \"needed\": a whole number from 1, \"all\" or a share} or {\"from\": ..., \"one_in\": a whole number from 2 to 100}}} for how many people asking has the agreement looked at again";

/// What a rule is from the day its time ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Then {
    /// A count (`needed.<kind>`).
    Needed(Needed),
    /// Whether a change is shown to the team first (`objection`).
    Objection(Objection),
}

/// A rule that holds until a moment, and what it is after
/// (`who_may.custom.life.<rule>.ends`). It ends when someone in the team
/// places [`crate::Act::Ended`] after that moment by the network's time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub at: u64,
    pub then: Then,
}

/// How many people asking has the agreement looked at again
/// (`who_may.custom.life.agreement.another_look`). Asking changes no
/// rule and forces nothing: the agreement is marked, and those who may
/// change it say they looked ([`crate::Act::Looked`]) or change it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// The role whose holders may ask. `None`: every person in the team.
    pub from: Option<String>,
    pub needed: Asking,
}

/// How many of the people who may ask it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asking {
    /// A number, all of them, or a share (`"needed"`).
    Needed(Needed),
    /// One in this many of them, rounded up (`"one_in"`): 10 is one tenth.
    OneIn(u32),
}

impl Asking {
    /// How many of `people` this is: never more than there are, and never
    /// none while there is someone to ask.
    pub fn of(self, people: usize) -> usize {
        let asked = match self {
            Asking::Needed(needed) => needed.of(people),
            Asking::OneIn(parts) => people.div_ceil(parts.max(1) as usize),
        };
        asked.min(people).max(1)
    }
}

/// The life one rule of an agreement has of its own.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Life {
    pub ends: Option<End>,
    pub another_look: Option<Look>,
}

/// The most steps a kind of change is counted by.
pub const MAX_STEPS: usize = 6;
/// The kinds of change an agreement may count by steps. Signing for the
/// team is not one: it is counted among the people who may sign.
pub const PATH_KINDS: [&str; 7] = ["add_member", "remove_member", "give_role", "change_agreement", "end_team", "tighten", "name"];

/// Whose signatures one step counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepOf {
    /// The people who hold this role. The role does not need to hold the
    /// power the change takes: a step says who is counted, and gives
    /// nobody anything they may do alone.
    Role(String),
    /// People the agreement names, by role or by name, who confirm that
    /// something outside the team happened (a poll's result, say). Never
    /// "every person".
    Confirmed(WhoMayPause),
}

/// One step of a path: who is counted, how many of them, and for a step
/// that confirms something, what they confirm, in the agreement's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub of: StepOf,
    pub needed: Needed,
    pub says: Option<String>,
}

/// A kind of change counted by steps: every step must have its number,
/// each among its own people (`who_may.custom.needed.<kind>.steps`). All
/// signatures arrive together, so the steps have no order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    pub steps: Vec<Step>,
}

impl Path {
    /// The roles whose holders the steps count, sorted: the `of` steps.
    /// Roles named only to confirm are not among them: a confirming
    /// step can have its number without any one of them signing, so it
    /// says nothing of what the signers hold.
    pub fn counted_roles(&self) -> Vec<String> {
        let mut all: Vec<String> = self.steps.iter().filter_map(|step| if let StepOf::Role(role) = &step.of { Some(role.clone()) } else { None }).collect();
        all.sort();
        all
    }

    /// Every role the steps name, sorted, each once.
    pub fn roles(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .steps
            .iter()
            .flat_map(|step| match &step.of {
                StepOf::Role(role) => vec![role.clone()],
                StepOf::Confirmed(WhoMayPause::Named { roles, .. }) => roles.clone(),
                StepOf::Confirmed(WhoMayPause::EveryPerson) => Vec::new(),
            })
            .collect();
        all.sort();
        all.dedup();
        all
    }
}

/// A team's rules, as one version of its agreement states them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// The hash of the agreement these rules were read from.
    pub hash: String,
    /// The team's name, as the people who started it called it.
    pub title: String,
    /// What stands for everything in the agreement beside its name, the
    /// word for what the team calls itself, and who made this version and
    /// when: the same in two versions exactly when every other part of
    /// the two documents is, the words of every block included.
    pub other: String,
    /// What stands for everything in the agreement beside its name and its
    /// rules: the people it names, every written clause, table and
    /// promise, and which wins where words and rules disagree. Two
    /// versions with the same say the same in all of that. A rule block's
    /// own `text` is not in it: it is written from the rules, and changes
    /// with them.
    pub beside: String,
    /// What the team calls itself, in its own word: "a cooperative",
    /// "a company", "a collective". Shown beside its name. It changes no
    /// rule: what a team may do is in its roles and counts alone.
    pub is_a: Option<String>,
    /// The order a page shows the agreement's parts in, as the people who
    /// signed it saw it (`roles.custom.page`): names of parts, each once,
    /// and `words` for the next written clause. It is a hint and changes
    /// no rule. This crate knows none of the names; a reader skips one it
    /// does not know, and shows a rule the list leaves out all the same.
    /// Empty when the agreement states no order, and in a later stage.
    pub page: Vec<String>,
    /// What each role is there for, in the team's own words
    /// (`roles.custom.about`): the role and one line, sorted. They are
    /// words and no rule: show them as the team's words. Empty in a later
    /// stage.
    pub about: Vec<(String, String)>,
    /// The stages the agreement says come later, each with what brings it
    /// into force ([`Later`]). They stay listed once in force:
    /// `State::happened` says which have come.
    pub later: Vec<Later>,
    /// Each role and what it may do, by name.
    pub roles: Vec<(String, Vec<May>)>,
    /// Roles this version calls by another name than the version before
    /// it did (`roles.custom.was`): each new name with the old one. Who
    /// held the role holds it still, for the time they had it.
    pub was: Vec<(String, String)>,
    /// The roles held for a time, sorted by role. A role not listed is
    /// held until it is taken away.
    pub terms: Vec<(String, Term)>,
    /// How many hold each role that states it, sorted by role.
    pub holders: Vec<(String, Holders)>,
    /// The roles whose holders let in a person who asks to join through
    /// a link, sorted (`who_may.custom.join`). `None` when the agreement
    /// names nobody for it: a program may then show an ask to whoever
    /// may add members. It lowers no count: letting someone in is adding
    /// a member, counted as the agreement counts that.
    pub join: Option<Vec<String>>,
    /// The role anyone who has a link the team opened joins with, by
    /// their own signature and nobody else's (`who_may.custom.join.anyone_as`).
    /// `None` when joining always takes someone letting the person in.
    /// The role is one that runs nothing: it holds none of the counted
    /// powers and is counted in no step.
    pub join_open: Option<String>,
    /// The rules that hold until a day, and how many people asking has
    /// the agreement looked at again, sorted by rule
    /// (`who_may.custom.life`). Empty when the agreement states neither.
    pub life: Vec<(String, Life)>,
    /// The powers of apps' own each role holds ([`is_app_power`]).
    pub app_powers: Vec<(String, Vec<String>)>,
    /// The app powers the agreement lets an AI member hold. None unless
    /// the agreement lists them.
    pub open_to_ais: Vec<String>,
    /// How many must sign for a kind of change, as the agreement states.
    /// `tighten` is a change of agreement that only takes powers away.
    /// `name` is one that changes only the team's name or what it calls
    /// itself, where the agreement states a count for that.
    needed: Vec<(String, Needed)>,
    /// The kinds of change counted by steps, sorted by kind. A kind is
    /// here or in `needed`, never in both.
    paths: Vec<(String, Path)>,
    /// A new version of the agreement also needs the signature of every
    /// person in the team, whatever role they hold: beside the count
    /// among those who may change it, never in place of it. It gives
    /// nobody the power to change the agreement. False unless the
    /// agreement says so (`who_may.custom.a_new_agreement_needs`).
    pub a_new_agreement_needs_everyone: bool,
    pub if_someone_cannot_act: IfSomeoneCannotAct,
    /// What the rest of the team may do when nobody is left who could
    /// replace the person who runs it or change its agreement
    /// (`who_may.custom.if_nobody_is_left`): this share of the people
    /// who were in the team when the missing person last acted name
    /// someone to take over, after this many days. `None` unless the
    /// agreement says so.
    pub rest_takes_over: Option<(Needed, u32)>,
    /// Whether a change is shown to the team before it applies, and what
    /// an objection does (`who_may.custom.objection`).
    pub objection: Objection,
    /// The days a removal of a person is shown to the team before it is
    /// made, with its reason (`who_may.custom.removal_notice_days`).
    /// None: a removal is made as soon as enough have signed it.
    pub removal_notice: Option<u32>,
    /// Who settles a change that stands at exactly half, and after how
    /// many days shown (`who_may.custom.tie_breaker`).
    pub tie_breaker: Option<TieBreaker>,
    /// The notice a person gives before leaving (`who_may.custom.leave_notice`).
    pub leave_notice: Option<LeaveNotice>,
    /// Who can be a member, in the team's own words (`who_may.custom.who_can_be`).
    pub who_can_be: Option<WhoCanBe>,
    /// How long links, asks, AIs, reminders and a standing yes last
    /// (`who_may.custom.lengths`).
    pub lengths: Lengths,
    /// When the team ends by itself (`who_may.custom.team_ends`).
    pub team_ends: TeamEnds,
    /// What becomes of what a person added, when they leave or are removed.
    pub added: Added,
    /// Whether someone who leaves or is removed may keep what others added
    /// and they already hold.
    pub received: Rights,
    /// The agreement's own answers for someone who is removed, where it
    /// gives them: what becomes of what they added, and whether they may
    /// keep what they had received. `None` where being removed gives what
    /// leaving gives. See [`Rules::on_removal`].
    pub removed: Option<(Added, Rights)>,
    /// Whether people may keep what they hold of the team's when it ends.
    pub when_ended: Rights,
    /// How long the team's data is kept. `None` when the agreement states
    /// that there is no limit.
    pub keep_days: Option<u32>,
    /// Who may pause an AI, and who a tool.
    pub pause: Pause,
    /// What each power of an app's own lets someone do, in the words the
    /// agreement was signed with: the power and the words, sorted. Every
    /// such power a role holds has them. See [`Rules::says`].
    pub says: Vec<(String, String)>,
    /// An app's own limits on a power as a role holds it: the role, the
    /// power, and the limits as canonical JSON. They are signed with the
    /// agreement and shown with it; only the app can check them, and
    /// nothing here does. See [`Rules::limits`].
    pub limits: Vec<(String, String, String)>,
    /// How a role holds a power of an app's own, where the agreement says:
    /// the role, the power, and how. Sorted. See [`Rules::how`].
    pub how: Vec<(String, String, How)>,
}

impl Rules {
    /// What a role may do. A role the agreement does not have may do nothing.
    pub fn may(&self, role: &str) -> &[May] {
        self.roles.iter().find(|(name, _)| name == role).map(|(_, may)| may.as_slice()).unwrap_or(&[])
    }

    /// The powers of apps' own a role holds, as the agreement gives
    /// them. A paused tool is still listed here: to learn what a member
    /// can use now, read [`crate::State::membership`].
    pub fn app_may(&self, role: &str) -> &[String] {
        self.app_powers.iter().find(|(name, _)| name == role).map(|(_, may)| may.as_slice()).unwrap_or(&[])
    }

    /// What a power of an app's own lets someone do, in the agreement's
    /// own words. An app's listing may change its words later; these are
    /// the ones people signed.
    pub fn says(&self, power: &str) -> Option<&str> {
        self.says.iter().find(|(have, _)| have == power).map(|(_, words)| words.as_str())
    }

    /// The app's own limits on a power as a role holds it, as canonical
    /// JSON: how often, how much, when, where, who is told. The app that
    /// defines the power reads and enforces them. This library carries
    /// them and checks none.
    pub fn limits(&self, role: &str, power: &str) -> Option<&str> {
        self.limits.iter().find(|(r, p, _)| r == role && p == power).map(|(_, _, limits)| limits.as_str())
    }

    /// How a role holds a power of an app's own. Where the agreement does
    /// not say, whoever holds it acts; [`rules`] refuses an agreement that
    /// does not say for a role an AI can be given.
    pub fn how(&self, role: &str, power: &str) -> &How {
        self.how.iter().find(|(r, p, _)| r == role && p == power).map(|(_, _, how)| how).unwrap_or(&How::Do)
    }

    /// What someone who is removed is left with: what becomes of what
    /// they added, and whether they may keep what they had received. The
    /// same as on leaving unless the agreement says otherwise.
    pub fn on_removal(&self) -> (Added, Rights) {
        self.removed.unwrap_or((self.added, self.received))
    }

    /// The first role more people would start the team with than its
    /// most, in words: for a program to say before anyone signs a first
    /// agreement, which [`crate::found`] would then refuse.
    pub fn over_at_start(&self, founders: &[(String, Vec<String>)]) -> Option<String> {
        self.holders.iter().find_map(|(role, holders)| {
            let (most, starting) = (holders.at_most?, founders.iter().filter(|(_, held)| held.contains(role)).count());
            (starting > most as usize).then(|| format!("The role {role} has room for {most}, and {starting} start the team with it."))
        })
    }

    /// How many hold this role, where the agreement states it.
    pub fn holders(&self, role: &str) -> Option<Holders> {
        self.holders.iter().find(|(name, _)| name == role).map(|(_, holders)| *holders)
    }

    /// True where `new` asks notice before leaving of more people or for
    /// longer than these rules do, now or in a later stage.
    pub(crate) fn asks_more_notice_to_leave(&self, new: &Rules) -> bool {
        std::iter::once(new).chain(new.later.iter().map(|stage| &stage.then)).any(|then| match (&self.leave_notice, &then.leave_notice) {
            (_, None) => false,
            (None, Some(_)) => true,
            (Some(now), Some(then)) => then.days > now.days || (!now.roles.is_empty() && (then.roles.is_empty() || then.roles.iter().any(|role| !now.roles.contains(role)))),
        })
    }

    /// True where `new` drops or shortens the notice before a removal
    /// these rules give, now or in a later stage.
    pub(crate) fn eases_removal_notice(&self, new: &Rules) -> bool {
        let least = std::iter::once(new).chain(new.later.iter().map(|stage| &stage.then)).map(|rules| rules.removal_notice.unwrap_or(0)).min().unwrap_or(0);
        self.removal_notice.is_some_and(|days| least < days)
    }

    /// The time this role is held for, where the agreement states one.
    pub fn term(&self, role: &str) -> Option<Term> {
        self.terms.iter().find(|(name, _)| name == role).map(|(_, term)| *term)
    }

    /// These rules to write the next version from: what a role was called
    /// ([`Rules::was`]) was said once, of the version before this one, and
    /// a version that says it again is refused.
    pub fn for_the_next_version(&self) -> Rules {
        Rules { was: Vec::new(), ..self.clone() }
    }

    /// Calls a role by another name everywhere these rules name it, later
    /// stages too, and notes what it was called ([`Rules::was`]). Start
    /// from [`Rules::for_the_next_version`]. False, and nothing is
    /// changed, where there is no role by the first name, there is one by
    /// the second or it is what another role was called, or it is no name
    /// for a role.
    pub fn rename_role(&mut self, from: &str, to: &str) -> bool {
        let another = self.was.iter().any(|(now, before)| before == to && now != from);
        if !self.has_role(from) || self.names_role(to) || another || !is_role_name(to) {
            return false;
        }
        self.call_role(from, to);
        match self.was.iter_mut().find(|(now, _)| now == from) {
            Some((now, _)) => *now = to.to_string(),
            None => self.was.push((to.to_string(), from.to_string())),
        }
        // Called what it was before: nothing to say.
        self.was.retain(|(now, before)| now != before);
        self.was.sort();
        true
    }

    /// Whether these rules, or a later stage, have a role by this name.
    fn names_role(&self, role: &str) -> bool {
        self.has_role(role) || self.later.iter().any(|stage| stage.then.has_role(role))
    }

    fn call_role(&mut self, from: &str, to: &str) {
        fn one(role: &mut String, from: &str, to: &str) {
            if role == from {
                *role = to.to_string();
            }
        }
        fn each(roles: &mut [String], from: &str, to: &str) {
            roles.iter_mut().for_each(|role| one(role, from, to));
            roles.sort();
        }
        fn who(who: &mut WhoMayPause, from: &str, to: &str) {
            if let WhoMayPause::Named { roles, .. } = who {
                each(roles, from, to);
            }
        }
        // Every part is named, so that a part added later is not forgotten here.
        let Rules { hash: _, title: _, other: _, beside: _, is_a: _, page, about, later, roles, was: _, terms, holders, join, join_open, life, app_powers, open_to_ais, needed: _, paths, a_new_agreement_needs_everyone: _, if_someone_cannot_act: _, rest_takes_over: _, objection: _, removal_notice: _, tie_breaker: _, leave_notice, who_can_be: _, lengths: _, team_ends: _, added: _, received: _, removed: _, when_ended: _, keep_days: _, pause, says: _, limits, how } = self;
        for stage in later {
            stage.then.call_role(from, to);
            if let When::Confirmed { by, .. } = &mut stage.when {
                who(by, from, to);
            }
            if let Some((role, _)) = &mut stage.first {
                one(role, from, to);
            }
        }
        let (part, now) = (format!("role.{from}"), format!("role.{to}"));
        page.iter_mut().filter(|name| **name == part).for_each(|name| *name = now.clone());
        about.iter_mut().for_each(|(role, _)| one(role, from, to));
        about.sort_by(|a, b| a.0.cmp(&b.0));
        roles.iter_mut().for_each(|(role, _)| one(role, from, to));
        roles.sort_by(|a, b| a.0.cmp(&b.0));
        terms.iter_mut().for_each(|(role, _)| one(role, from, to));
        terms.sort_by(|a, b| a.0.cmp(&b.0));
        holders.iter_mut().for_each(|(role, _)| one(role, from, to));
        holders.sort_by(|a, b| a.0.cmp(&b.0));
        app_powers.iter_mut().for_each(|(role, _)| one(role, from, to));
        app_powers.sort_by(|a, b| a.0.cmp(&b.0));
        each(open_to_ais, from, to);
        if let Some(join) = join {
            each(join, from, to);
        }
        if let Some(role) = join_open {
            one(role, from, to);
        }
        for (_, life) in life {
            if let Some(role) = life.another_look.as_mut().and_then(|look| look.from.as_mut()) {
                one(role, from, to);
            }
        }
        for (_, path) in paths {
            for step in &mut path.steps {
                match &mut step.of {
                    StepOf::Role(role) => one(role, from, to),
                    StepOf::Confirmed(by) => who(by, from, to),
                }
            }
        }
        if let Some(notice) = leave_notice {
            each(&mut notice.roles, from, to);
        }
        who(&mut pause.ais, from, to);
        if let Some(tools) = &mut pause.tools {
            who(tools, from, to);
        }
        pause.for_tools.iter_mut().for_each(|(_, by)| who(by, from, to));
        limits.iter_mut().for_each(|(role, _, _)| one(role, from, to));
        limits.sort();
        for (role, _, how) in how.iter_mut() {
            one(role, from, to);
            if let How::Ask(rule) = how {
                each(&mut rule.yes_from, from, to);
            }
        }
        how.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    }

    /// These rules with each role called as `new`, the version after
    /// them, says it calls it.
    ///
    /// # Errors
    /// Where `new` names a role these rules do not have, or gives a role
    /// the name of another one.
    pub(crate) fn called_as_in(&self, new: &Rules) -> Result<Rules, String> {
        let mut mine = self.clone();
        for (to, from) in &new.was {
            if !self.has_role(from) {
                return Err(format!("The new agreement says the role {to} was called {from}, and the team has no role by that name."));
            }
            if self.names_role(to) {
                return Err(format!("The new agreement calls the role {from} {to}, and the team has a role by that name already."));
            }
            mine.call_role(from, to);
        }
        Ok(mine)
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|(name, _)| name == role)
    }

    /// How many of the people who may do it must sign, as the agreement
    /// states. There is no default: [`rules`] refuses an agreement that
    /// gives a role one of the [`COUNTED`] powers and does not say how
    /// many. `None` only for a power no role holds, or one that is not
    /// decided by count.
    pub fn needed(&self, may: May) -> Option<Needed> {
        self.needed.iter().find(|(key, _)| key == may.as_str()).map(|(_, needed)| *needed)
    }

    /// The steps a kind of change is counted by (a power's name,
    /// `tighten` or `name`), when the agreement states steps for it in
    /// place of one count. [`Rules::needed`] is then `None` for it.
    pub fn path(&self, kind: &str) -> Option<&Path> {
        self.paths.iter().find(|(key, _)| key == kind).map(|(_, path)| path)
    }

    /// Every kind of change the agreement counts by steps.
    pub fn all_paths(&self) -> &[(String, Path)] {
        &self.paths
    }

    /// The life a rule has of its own, when the agreement states one.
    pub fn life_of(&self, rule: &str) -> Option<&Life> {
        self.life.iter().find(|(name, _)| name == rule).map(|(_, life)| life)
    }

    /// How many people asking has the agreement looked at again, when it says.
    pub fn another_look(&self) -> Option<&Look> {
        self.life_of(WHOLE).and_then(|life| life.another_look.as_ref())
    }

    /// These rules once the time of `rule` has ended: the rule is what
    /// the agreement says it is from then on, and no longer has an end.
    /// `None` when the agreement states no end for it.
    pub fn after_end(&self, rule: &str) -> Option<Rules> {
        let end = self.life_of(rule)?.ends?;
        let mut after = self.clone();
        match (rule.strip_prefix("needed."), end.then) {
            (Some(kind), Then::Needed(then)) => after.needed.iter_mut().find(|(have, _)| have == kind)?.1 = then,
            (None, Then::Objection(then)) if rule == "objection" => after.objection = then,
            _ => return None,
        }
        for (name, life) in after.life.iter_mut() {
            if name == rule {
                life.ends = None;
            }
        }
        after.life.retain(|(_, life)| life.ends.is_some() || life.another_look.is_some());
        Some(after)
    }

    /// How many must sign a change of agreement that only takes powers
    /// away, as the agreement states. `None` only when no role may change
    /// the agreement.
    pub fn needed_to_tighten(&self) -> Option<Needed> {
        self.needed.iter().find(|(key, _)| key == "tighten").map(|(_, needed)| *needed)
    }

    /// How many must sign a change of agreement that changes only the
    /// team's name or what it calls itself, when the agreement states a
    /// count of its own for that. `None` when it does not: such a change
    /// is then counted as any other change to the agreement. It is among
    /// the people who may change the agreement, and it is not used while
    /// a later stage of the agreement is in force.
    pub fn needed_to_name(&self) -> Option<Needed> {
        self.needed.iter().find(|(key, _)| key == "name").map(|(_, needed)| *needed)
    }

    /// True when `new` differs from these rules in the team's name or in
    /// what it calls itself, and in nothing else: every rule, every later
    /// stage as written, and every other part of the agreement, its words
    /// included, is the same ([`Rules::other`]).
    pub fn renamed_by(&self, new: &Rules) -> bool {
        // The order roles and counts were written in says nothing.
        let (this, new) = (self.in_one_order(), new.in_one_order());
        this.only_renamed_by(&new)
    }

    /// The same rules with their roles and counts sorted. They are read in
    /// the order the document has them, and a program may keep the order a
    /// document was written in or sort it by name.
    pub(crate) fn in_one_order(&self) -> Rules {
        let mut rules = self.clone();
        rules.roles.sort_by(|a, b| a.0.cmp(&b.0));
        rules.app_powers.sort_by(|a, b| a.0.cmp(&b.0));
        rules.needed.sort_by(|a, b| a.0.cmp(&b.0));
        rules.was.sort();
        for stage in &mut rules.later {
            stage.then = stage.then.in_one_order();
        }
        rules
    }

    fn only_renamed_by(&self, new: &Rules) -> bool {
        new.was.is_empty() && (self.title != new.title || self.is_a != new.is_a) && Rules { was: self.was.clone(), hash: self.hash.clone(), title: self.title.clone(), is_a: self.is_a.clone(), later: self.later.clone(), ..new.clone() } == *self
            && self.later.len() == new.later.len()
            && self.later.iter().zip(&new.later).all(|(old, new)| old.same_but_for_its_rules(new) && Rules { hash: old.then.hash.clone(), title: old.then.title.clone(), is_a: old.then.is_a.clone(), ..new.then.clone() } == old.then)
    }

    /// Everything these roles may do together: a member holds one or more
    /// roles and may do whatever any of them allows.
    pub fn may_of(&self, roles: &[String]) -> Vec<May> {
        let mut all: Vec<May> = roles.iter().flat_map(|role| self.may(role).iter().copied()).collect();
        all.sort();
        all.dedup();
        all
    }

    /// The powers of apps' own these roles hold together, as the
    /// agreement gives them. A paused tool is still listed here: to learn
    /// what a member can use now, read [`crate::State::membership`].
    pub fn app_may_of(&self, roles: &[String]) -> Vec<String> {
        let mut all: Vec<String> = roles.iter().flat_map(|role| self.app_may(role).iter().cloned()).collect();
        all.sort();
        all.dedup();
        all
    }

    /// True when every power of `role` is one `other` has too.
    pub fn within(&self, role: &str, other: &str) -> bool {
        self.covered(&[role], &[other.to_string()])
    }

    /// True when every power of each of `roles` is one that someone holding
    /// `held` has through some role of theirs.
    pub fn covered<R: AsRef<str>>(&self, roles: &[R], held: &[String]) -> bool {
        let (theirs, their_apps) = (self.may_of(held), self.app_may_of(held));
        roles.iter().all(|role| self.may(role.as_ref()).iter().all(|may| theirs.contains(may)) && self.app_may(role.as_ref()).iter().all(|may| their_apps.contains(may)))
    }

    /// True when someone holding `held` under these rules can do all that
    /// `role` can from this later stage on: each power it has then, they
    /// have today, or have then too where they still fill roles then (`by`
    /// is the power that fills one, [`Rules::filled_by`]). So whoever fills
    /// a role that a stage gives a say is someone with that say, and
    /// whoever hands the team over to a role can still give it. Someone
    /// the stage takes filling roles from fills them with what they can do
    /// today, never with what they gain beside it.
    pub(crate) fn covers_from(&self, role: &str, held: &[String], then: &Rules, by: May) -> bool {
        let still = match then.path(by.as_str()) {
            Some(path) => path.roles().iter().any(|role| held.contains(role)),
            None => then.may_of(held).contains(&by),
        };
        let (now, apps_now) = (self.may_of(held), self.app_may_of(held));
        let (later, apps_later) = if still { (then.may_of(held), then.app_may_of(held)) } else { (Vec::new(), Vec::new()) };
        then.may(role).iter().all(|may| now.contains(may) || later.contains(may)) && then.app_may(role).iter().all(|may| apps_now.contains(may) || apps_later.contains(may))
    }

    /// The power that fills a role: giving one, or adding someone where
    /// nobody gives roles.
    pub(crate) fn fills_with(&self) -> May {
        let gives = self.path(May::GiveRole.as_str()).is_some() || self.roles.iter().any(|(_, may)| may.contains(&May::GiveRole));
        if gives { May::GiveRole } else { May::AddMember }
    }

    /// The power that fills a role under `then`, for what `power` fills
    /// under these rules. A link anyone joins through is opened by those
    /// who add members, whoever gives roles.
    pub(crate) fn filled_by(&self, power: May, then: &Rules) -> May {
        if power == May::AddMember && self.fills_with() == May::GiveRole { May::AddMember } else { then.fills_with() }
    }

    /// The first of `roles` that those with `power` could fill, were it
    /// not for what one of the stages `later` gives it: until that stage
    /// nobody could fill it.
    fn kept_empty_by<'a>(&self, later: &[Later], power: May, roles: impl Iterator<Item = &'a String>) -> Option<&'a String> {
        // By steps, the roles of all of them together; by one number, each by itself.
        let who: Vec<Vec<String>> = match self.path(power.as_str()) {
            Some(path) => vec![path.counted_roles()],
            None => self.roles.iter().filter(|(_, may)| may.contains(&power)).map(|(role, _)| vec![role.clone()]).collect(),
        };
        let mut roles = roles;
        roles.find(|role| {
            let mut could = who.iter().filter(|held| self.covered(&[role], held)).peekable();
            could.peek().is_some() && !could.any(|held| comes_by_itself(later.iter()).all(|stage| self.covers_from(role, held, &stage.then, self.filled_by(power, &stage.then))))
        })
    }

    /// True when, for every role, some role that may remove a member
    /// holds every power of it: so nobody is in the team whom no one
    /// could remove. An agreement that asks every person to sign a new
    /// version must be so, or one person who never answers could neither
    /// be removed nor have the rules changed around them.
    /// Whether `new` leaves every role each of the counted powers it holds
    /// here ([`COUNTED`]). Taking one away can hand what is left of it to
    /// fewer people, so such a version is shown to the team like any
    /// other, even where it only takes powers away.
    pub fn keeps_counted_powers(&self, new: &Rules) -> bool {
        self.roles.iter().all(|(role, may)| COUNTED.iter().filter(|counted| may.contains(counted)).all(|counted| new.may(role).contains(counted)))
    }

    pub fn everyone_can_be_removed(&self) -> bool {
        // Counted by steps, removing is judged on the roles of the steps
        // that are counted on the day.
        // A step of people who confirm is never passed over and its
        // number is never made smaller, so someone in it could be a
        // person nobody may remove: with such a step the answer is no.
        if let Some(path) = self.path(May::RemoveMember.as_str()) {
            if path.steps.iter().any(|step| matches!(step.of, StepOf::Confirmed(_))) {
                return false;
            }
            // One step's role holds every power of every role: a step
            // whose only holder is the person removed is passed over, and
            // the steps left must still hold what that person holds.
            return path.counted_roles().iter().any(|step| self.roles.iter().all(|(role, _)| self.covered(&[role], std::slice::from_ref(step))));
        }
        let removers: Vec<String> = self.roles.iter().filter(|(_, may)| may.contains(&May::RemoveMember)).map(|(role, _)| role.clone()).collect();
        self.roles.iter().all(|(role, _)| removers.iter().any(|remover| self.covered(&[role], std::slice::from_ref(remover))))
    }

    /// True when the role holds only what an AI can be given.
    pub fn open_to_an_ai(&self, role: &str) -> bool {
        self.has_role(role) && self.may(role).iter().all(|may| may.open_to_an_ai()) && self.app_may(role).iter().all(|may| self.open_to_ais.contains(may))
    }

    /// True when `new` only takes away: the same roles each with no new
    /// power, no count lowered, and nothing else changed, in the rules or
    /// beside them. A new clause or a
    /// reworded one is not taking powers away, whatever the rules do.
    pub fn tightened_by(&self, new: &Rules) -> bool {
        // A count that only one of the two states is about a power no
        // role holds there: the roles themselves are compared below.
        let at_least = |old: Option<Needed>, new: Option<Needed>| match (old, new) {
            (Some(Needed::All), Some(Needed::Count(_) | Needed::Share(_))) => false,
            (Some(Needed::Count(old)), Some(Needed::Count(new))) => new >= old,
            (Some(Needed::Share(old)), Some(Needed::Share(new))) => new >= old,
            // A number and a share cannot be compared: which is more
            // depends on how many people there are on the day.
            (Some(Needed::Count(_)), Some(Needed::Share(_))) | (Some(Needed::Share(_)), Some(Needed::Count(_))) => false,
            _ => true,
        };
        self.title == new.title
            && self.is_a == new.is_a
            && self.beside == new.beside
            // Nor is another order of the page, or other words for what a role is there for.
            && self.page == new.page
            && self.about == new.about
            // Nor is calling a role by another name.
            && new.was.is_empty()
            // A stage's rules carry the hash of the version they were
            // read from, which is the one thing that differs between two
            // versions stating the same stages.
            && self.later.len() == new.later.len()
            && self.later.iter().zip(&new.later).all(|(old, new)| old.same_but_for_its_rules(new) && Rules { hash: old.then.hash.clone(), other: old.then.other.clone(), ..new.then.in_one_order() } == old.then.in_one_order())
            && self.roles.len() == new.roles.len()
            && self.roles.iter().all(|(role, may)| new.has_role(role) && new.may(role).iter().all(|m| may.contains(m)) && new.app_may(role).iter().all(|m| self.app_may(role).contains(m)))
            && new.open_to_ais.iter().all(|m| self.open_to_ais.contains(m))
            && May::ALL.into_iter().all(|may| at_least(self.needed(may), new.needed(may)))
            && at_least(self.needed_to_tighten(), new.needed_to_tighten())
            // A count of its own for a change of name, added, taken out
            // or changed, is not only taking powers away.
            && self.needed_to_name() == new.needed_to_name()
            // Steps added, taken out or altered are not only taking
            // powers away: who is counted changes.
            && self.paths == new.paths
            // A term added, lengthened, shortened or taken out is not only taking powers away.
            && self.terms == new.terms
            && self.holders == new.holders
            // Nor is a day a rule ends on, or how many asking has the
            // agreement looked at again, added, moved or taken out.
            && self.life == new.life
            // Adding it hands every person a say they did not have, and
            // taking it out takes one away: neither only takes powers away.
            && self.a_new_agreement_needs_everyone == new.a_new_agreement_needs_everyone
            && self.if_someone_cannot_act == new.if_someone_cannot_act
            // Handing the rest of the team a way to name who runs it, or
            // changing or taking it out, is not only taking powers away.
            && self.rest_takes_over == new.rest_takes_over
            // Opening the team to people who ask through a link, or
            // letting another role let them in, is not taking away.
            && match (&self.join, &new.join) {
                (_, None) => true,
                (None, Some(_)) => false,
                (Some(old), Some(new)) => new.iter().all(|role| old.contains(role)),
            }
            // Letting anyone with a link in, or as another role, is not taking away.
            && (new.join_open.is_none() || self.join_open == new.join_open)
            // Shortening the time a change is shown, or what an objection
            // does, is not only taking powers away.
            && self.objection == new.objection
            // Nor is changing how long a removal is shown first.
            && self.removal_notice == new.removal_notice
            // Nor is naming, dropping or changing who settles a tie.
            && self.tie_breaker == new.tie_breaker
            // Nor is a change to when the team ends by itself.
            && self.team_ends == new.team_ends
            && self.leave_notice == new.leave_notice
            // Nor is saying anew who can be a member.
            && self.who_can_be == new.who_can_be
            // Nor is how long anything lasts.
            && self.lengths == new.lengths
            && self.added == new.added
            && self.received == new.received
            && self.removed == new.removed
            && self.when_ended == new.when_ended
            && self.keep_days == new.keep_days
            && self.pause == new.pause
            // How a power is held is unchanged wherever the role still holds it.
            && new.how == self.how.iter().filter(|(role, power, _)| new.app_may(role).contains(power)).cloned().collect::<Vec<_>>()
            // The same for its limits, and for the words of a power any role still holds.
            && new.limits == self.limits.iter().filter(|(role, power, _)| new.app_may(role).contains(power)).cloned().collect::<Vec<_>>()
            && new.says == self.says.iter().filter(|(power, _)| new.app_powers.iter().any(|(_, held)| held.contains(power))).cloned().collect::<Vec<_>>()
    }
}

/// What stands for all of an agreement that a change of name leaves
/// alone: the whole document, every block with its words and every later
/// stage, without its name, without the word for what the team calls
/// itself, and without what says who made this version, when, and which
/// one it replaces (each of those is checked where a version is put in
/// place, or binds nothing).
fn other_of(document: &Value) -> String {
    let mut rest = document.clone();
    if let Some(map) = rest.as_object_mut() {
        for key in ["title", "replaces", "made_by", "made_at", "open_until"] {
            map.remove(key);
        }
        for block in map.get_mut("blocks").and_then(Value::as_array_mut).into_iter().flatten() {
            if block.get("block").and_then(Value::as_str) == Some("roles") {
                if let Some(custom) = block.get_mut("custom").and_then(Value::as_object_mut) {
                    custom.remove("is");
                    // Named once, in the agreement the team starts with.
                    custom.remove("keys");
                    // What a role was called is said once, of the version before.
                    custom.remove("was");
                }
            }
        }
    }
    format::hash(&rest)
}

/// What stands for all of an agreement beside its name and its rules. See
/// [`Rules::beside`].
fn beside_of(document: &Value) -> String {
    let mut rest = document.clone();
    if let Some(map) = rest.as_object_mut() {
        for key in ["title", "replaces", "made_by", "made_at", "open_until", "written_by"] {
            map.remove(key);
        }
        for block in map.get_mut("blocks").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
            if block.get("block").and_then(Value::as_str).is_some_and(|kind| ["roles", "who_may", "keeping"].contains(&kind)) {
                block.remove("text");
                block.remove("custom");
            }
        }
    }
    format::hash(&rest)
}

fn say(problems: &mut Vec<Problem>, at: impl Into<String>, says: impl Into<String>) {
    problems.push(Problem { at: at.into(), says: says.into() });
}

fn only(map: &Map<String, Value>, at: &str, allowed: &[&str], problems: &mut Vec<Problem>) {
    for key in map.keys().filter(|key| !allowed.contains(&key.as_str())) {
        say(problems, format!("{at}.{key}"), format!("is not something a team's agreement holds here. It holds: {}.", allowed.join(", ")));
    }
}

/// The most roles an agreement names to let people in.
pub const MAX_LET_IN: usize = 8;
const JOIN_SHAPE: &str = "{\"by_link\": true, \"let_in\": [1 to 8 roles that may add members]}, with \"anyone_as\": a role beside them where anyone who has a link the team opened joins by themselves (a person who has the team's link asks to join, and a holder of one of these roles lets them in; adding them is counted as adding any member is)";
const TERM_SHAPE: &str = "{\"<a role>\": {\"days\": 1 to 3660} or {\"until\": a moment in milliseconds since 1970}, each optionally with \"at_end\": \"lapses\" (the role is taken from its holder once the time has ended; left out, they keep it, marked as ended, until it is given again)}";
const OBJECTION_CHOICES: &str = "{\"notice_days\": days, \"holds_days\": days} (a change is shown to the team for the first before it applies; with an objection standing it waits until it has been shown for the second, which is no shorter) or {\"notice_days\": days, \"stops\": true} (it does not apply while an objection stands), each a whole number of days from 1 to 90. Leave it out and a change applies as soon as enough have signed";
/// The key from a recovery phrase beside the person an agreement names, where one is written.
fn phrase_key_in(choice: &Map<String, Value>) -> Result<Option<[u8; 32]>, ()> {
    let Some(written) = choice.get("phrase_key") else { return Ok(None) };
    crate::keys::key_from(written).map(Some).ok_or(())
}

fn with_phrase_key(mut choice: Value, phrase_key: &Option<[u8; 32]>) -> Value {
    if let Some(key) = phrase_key {
        choice["phrase_key"] = Value::from(hex::encode(key));
    }
    choice
}

const CANNOT_ACT_CHOICES: &str = "{\"the_others\": \"remove_count\", \"after_days\": days} (the others replace them after that wait, counted as removing someone is), {\"named\": \"did:flowsta:...\", \"after_days\": days} (the person named takes over after it; with \"phrase_key\", the public key from their recovery phrase, where the team does not know them yet), or \"nobody_yet\" (only while one person may change the agreement)";
const REMOVED_CHOICES: &str = "{\"added\": what becomes of what they added, \"received\": \"keep\" or \"no_rights\"}, both stated";
const ADDED_CHOICES: &str = "\"team_keeps_and_copy\" (the team keeps it and they may keep and use a copy) or \"team_keeps\" (it is the team's alone)";
const RIGHTS_CHOICES: &str = "\"keep\" or \"no_rights\"";
const PAUSE_CHOICES: &str = "\"every_person\" (any person in the team), or {\"roles\": [roles of the team], \"people\": [\"did:flowsta:...\"]} with at least one role or person, each listed once";

const HOW_CHOICES: &str = "\"do\" (whoever holds it acts, and it is recorded), or {\"ask\": \"ais\" or \"everyone\", \"yes_from\": [roles], \"needed\": how many, \"those_who_answer\": \"may\", \"at_most_one\" or \"may_not\", \"waits_hours\": 1 to 720, \"standing_yes\": \"no\" or {\"up_to_hours\": 1 to 720}, \"emergency\": \"no\" or \"one_who_may_change_alone\"}";

/// How a power is held, or the sentence for what does not read.
fn how_of(value: &Value) -> Result<How, String> {
    let ask = match value {
        Value::String(text) if text == "do" => return Ok(How::Do),
        Value::Object(ask) => ask,
        _ => return Err(format!("must be {HOW_CHOICES}.")),
    };
    const KEYS: [&str; 7] = ["ask", "yes_from", "needed", "those_who_answer", "waits_hours", "standing_yes", "emergency"];
    if let Some(key) = ask.keys().find(|key| !KEYS.contains(&key.as_str())) {
        return Err(format!("has {key}, which is not something an ask states. It must be {HOW_CHOICES}."));
    }
    let hours = |value: Option<&Value>| value.and_then(Value::as_u64).filter(|hours| (1..=MAX_ASK_HOURS).contains(hours)).map(|hours| hours as u32);
    let everyone = match ask.get("ask").and_then(Value::as_str) {
        Some("ais") => false,
        Some("everyone") => true,
        _ => return Err("does not say who asks: \"ask\" must be \"ais\" (an AI asks, a person acts without asking) or \"everyone\" (a person asks too).".into()),
    };
    let mut yes_from: Vec<String> = ask.get("yes_from").and_then(Value::as_array).and_then(|list| list.iter().map(|item| item.as_str().filter(|role| !role.is_empty()).map(str::to_string)).collect()).unwrap_or_default();
    let listed = yes_from.len();
    yes_from.sort();
    yes_from.dedup();
    if yes_from.is_empty() || yes_from.len() != listed || listed > MAX_ROLES {
        return Err("does not say who can say yes: \"yes_from\" must list the roles whose people can, at least one, each once.".into());
    }
    let needed = ask.get("needed").and_then(needed_of).ok_or("does not say how many must say yes: \"needed\" must be a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\").")?;
    let those_who_answer = match ask.get("those_who_answer").and_then(Value::as_str) {
        Some("may") => ThoseWhoAnswer::May,
        Some("at_most_one") => ThoseWhoAnswer::AtMostOne,
        Some("may_not") => ThoseWhoAnswer::MayNot,
        _ => return Err("does not say whether the people who answer for an AI can say yes to its ask: \"those_who_answer\" must be \"may\", \"at_most_one\" (of the yeses needed) or \"may_not\".".into()),
    };
    let waits_hours = hours(ask.get("waits_hours")).ok_or("does not say how long an ask waits for its yes before it runs out: \"waits_hours\" must be a whole number of hours, 1 to 720.")?;
    let standing_yes_hours = match ask.get("standing_yes") {
        Some(Value::String(no)) if no == "no" => None,
        Some(Value::Object(up_to)) if up_to.len() == 1 && hours(up_to.get("up_to_hours")).is_some() => hours(up_to.get("up_to_hours")),
        _ => return Err("does not say whether a yes can stand for a while in place of a yes each time: \"standing_yes\" must be \"no\", or {\"up_to_hours\": the longest it can stand, 1 to 720}.".into()),
    };
    let emergency = match ask.get("emergency").and_then(Value::as_str) {
        Some("no") => false,
        Some("one_who_may_change_alone") => true,
        _ => return Err("does not say what happens when the people who can say yes cannot be reached: \"emergency\" must be \"no\", or \"one_who_may_change_alone\" (one person who may change the agreement may say yes alone, and the record is marked).".into()),
    };
    Ok(How::Ask(AskRule { everyone, yes_from, needed, those_who_answer, waits_hours, standing_yes_hours, emergency }))
}

/// One answer for who may pause, and the roles it names.
fn who_may_pause(value: &Value) -> Option<WhoMayPause> {
    match value {
        Value::String(every) if every == "every_person" => Some(WhoMayPause::EveryPerson),
        Value::Object(named) if named.keys().all(|key| key == "roles" || key == "people") => {
            let list = |key: &str, good: &dyn Fn(&str) -> bool| -> Option<Vec<String>> {
                let Some(value) = named.get(key) else { return Some(Vec::new()) };
                let mut all: Vec<String> = value.as_array()?.iter().map(|item| item.as_str().filter(|text| good(text)).map(str::to_string)).collect::<Option<_>>()?;
                all.sort();
                let listed = all.len();
                all.dedup();
                (all.len() == listed).then_some(all)
            };
            let (roles, people) = (list("roles", &|role| !role.is_empty())?, list("people", &|did| format::did_key(did).is_some())?);
            (!(roles.is_empty() && people.is_empty()) && roles.len() <= MAX_ROLES && people.len() <= MAX_MEMBERS).then_some(WhoMayPause::Named { roles, people })
        }
        _ => None,
    }
}

/// A counted kind of change, as it reads in a sentence after "may".
fn counted_in_words(may: May) -> &'static str {
    match may {
        May::AddMember => "add members",
        May::RemoveMember => "remove members",
        May::GiveRole => "give and take away roles",
        May::ChangeAgreement => "change the agreement",
        May::EndTeam => "end the team",
        May::Sign => "sign for the team",
        _ => "do this",
    }
}

/// What `who_may.custom.objection` states, or `"said"` for nothing shown first.
fn objection_of(value: &Value) -> Option<Objection> {
    if value.as_str() == Some("said") {
        return Some(Objection::Said);
    }
    let choice = value.as_object().filter(|choice| choice.keys().all(|key| ["notice_days", "holds_days", "stops"].contains(&key.as_str())))?;
    let within = |key: &str| choice.get(key).and_then(Value::as_u64).filter(|days| (1..=MAX_SHOWN_DAYS).contains(days)).map(|days| days as u32);
    match (within("notice_days"), choice.get("holds_days"), choice.get("stops")) {
        (Some(notice_days), Some(_), None) => within("holds_days").filter(|holds| *holds >= notice_days).map(|holds_days| Objection::Holds { notice_days, holds_days }),
        (Some(notice_days), None, Some(Value::Bool(true))) => Some(Objection::Stops { notice_days }),
        _ => None,
    }
}

fn objection_value(objection: Objection) -> Value {
    match objection {
        Objection::Said => Value::from("said"),
        Objection::Holds { notice_days, holds_days } => serde_json::json!({ "notice_days": notice_days, "holds_days": holds_days }),
        Objection::Stops { notice_days } => serde_json::json!({ "notice_days": notice_days, "stops": true }),
    }
}

fn needed_of(value: &Value) -> Option<Needed> {
    match value {
        Value::String(all) if all == "all" => Some(Needed::All),
        Value::String(share) => format::Share::parse(share).map(Needed::Share),
        Value::Number(n) => n.as_u64().filter(|n| (1..=MAX_MEMBERS as u64).contains(n)).map(|n| Needed::Count(n as u32)),
        _ => None,
    }
}

const PATH_SHAPE: &str = "{\"steps\": [1 to 6 steps]}, each step {\"of\": a role, \"needed\": how many of its holders} or {\"confirmed_by\": {\"roles\": [...], \"people\": [...]}, \"needed\": how many of them, \"says\": what they confirm, in words}";

/// A kind of change counted by steps, as an agreement writes it.
fn path_of(value: &Value, kind: &str) -> Result<Path, String> {
    if !PATH_KINDS.contains(&kind) {
        return Err(format!("cannot be counted by steps: state one count. The kinds that can are: {}.", PATH_KINDS.join(", ")));
    }
    let object = value.as_object().ok_or_else(|| format!("must be a count or {PATH_SHAPE}."))?;
    if object.contains_key("in_order") {
        return Err("states \"in_order\", which no agreement can: the signatures for a change arrive together, so its steps have no order. Leave it out.".into());
    }
    let steps = object.get("steps").and_then(Value::as_array).filter(|steps| object.len() == 1 && (1..=MAX_STEPS).contains(&steps.len())).ok_or_else(|| format!("must be a count or {PATH_SHAPE}."))?;
    let mut read: Vec<Step> = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let at = index + 1;
        let step = step.as_object().ok_or_else(|| format!("step {at} must be {{\"of\": a role, \"needed\": how many}} or {{\"confirmed_by\": who, \"needed\": how many, \"says\": what they confirm}}."))?;
        let needed = step.get("needed").and_then(needed_of).ok_or_else(|| format!("step {at} does not say how many: \"needed\" must be a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\")."))?;
        let one = match (step.get("of"), step.get("confirmed_by")) {
            (Some(Value::String(role)), None) if step.len() == 2 && !role.is_empty() => {
                if read.iter().any(|have| matches!(&have.of, StepOf::Role(named) if named == role)) {
                    return Err(format!("counts the role \"{role}\" in two steps. A role is counted in one."));
                }
                Step { of: StepOf::Role(role.clone()), needed, says: None }
            }
            (None, Some(who)) if step.len() == 3 => {
                let who = who_may_pause(who).filter(|who| matches!(who, WhoMayPause::Named { .. })).ok_or_else(|| format!("step {at}: \"confirmed_by\" must name who confirms: {{\"roles\": [roles of the team], \"people\": [their ids]}}, at least one of the two."))?;
                let says = step.get("says").and_then(Value::as_str).map(str::trim).filter(|says| format::text_problem(says, MAX_STAGE_SAYS, false).is_none()).ok_or_else(|| format!("step {at}: \"says\" must be what they confirm, in words: one line, at most {MAX_STAGE_SAYS} characters."))?;
                // Adding a member and changing the agreement must always
                // be possible: a role can be given to someone else when a
                // person cannot act, a name cannot.
                if matches!(&who, WhoMayPause::Named { people, .. } if !people.is_empty()) && (kind == "add_member" || kind == "change_agreement") {
                    return Err(format!("step {at} names people to confirm. For adding a member and for changing the agreement, name roles only: a role can be given to someone else when a person cannot act, and a name cannot."));
                }
                if let (WhoMayPause::Named { roles, people }, Needed::Count(count)) = (&who, needed) {
                    if roles.is_empty() && count as usize > people.len() {
                        return Err(format!("step {at} needs {count} to confirm and names only {}. Name more people, a role, or a smaller number.", people.len()));
                    }
                }
                Step { of: StepOf::Confirmed(who), needed, says: Some(says.to_string()) }
            }
            _ => return Err(format!("step {at} must be {{\"of\": a role, \"needed\": how many}} or {{\"confirmed_by\": who, \"needed\": how many, \"says\": what they confirm}}, and nothing else.")),
        };
        read.push(one);
    }
    Ok(Path { steps: read })
}

/// The shortest wait before the rest of a team name someone to take
/// over: long enough for a person who runs it to notice and say they
/// are there.
pub const MIN_REST_DAYS: u64 = 7;

fn days_of(value: Option<&Value>, at: &str, problems: &mut Vec<Problem>) -> u32 {
    match value.and_then(Value::as_u64).filter(|days| (1..=MAX_WAIT_DAYS).contains(days)) {
        Some(days) => days as u32,
        None => {
            say(problems, at, format!("must be a whole number of days, 1 to {MAX_WAIT_DAYS}."));
            0
        }
    }
}

/// The people a founding agreement names, each with the roles they hold
/// (sorted, each once).
pub type Founders = Vec<(String, Vec<String>)>;

/// Reads a team's rules from a version of its agreement.
///
/// A team's agreement is a `flowsta.agreement.v1` document. What makes it
/// a team's is in the `custom` member of three of its blocks:
///
/// ```json
/// { "block": "roles", "text": "Owners run the team. Members take part.",
///   "custom": { "roles": { "owner": ["add_member", "remove_member", "give_role", "change_agreement", "end_team", "read", "contribute"],
///                          "member": ["read", "contribute"] } } }
/// { "block": "who_may", "text": "Any owner can invite, remove or give a role. Both owners sign a change to this agreement or the end of the team.",
///   "custom": { "needed": { "add_member": 1, "remove_member": 1, "give_role": 1, "change_agreement": "all", "end_team": "all", "tighten": 1 },
///               "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } } }
/// { "block": "keeping", "text": "What you add stays with the team and you may keep a copy. You keep what you already received.",
///   "custom": { "added": "team_keeps_and_copy", "received": "keep", "when_ended": "keep", "keep_days": 2555 } }
/// ```
///
/// The `parties` block names the people who start the team, each under
/// the role or roles they hold.
///
/// `who_may` may also say `"a_new_agreement_needs": "every_person"`: a
/// new version of the agreement then needs the signature of every
/// person in the team beside the count for `change_agreement`. It is for
/// a team run by a few whose members are still asked before the rules
/// they signed change. It gives nobody the power to change the
/// agreement: only those whose role holds it propose a new version and
/// are counted. One person who does not answer holds every new version
/// back until they sign, leave or are removed; so an agreement that says
/// it must let some role remove a holder of any role. A later stage
/// states the line again, or it no longer holds from that stage on.
/// Adding the line or taking it out is never a change that only takes
/// powers away.
///
/// **A team's agreement is never silent.** All three blocks are required,
/// and nothing has a default: `who_may` states how many must sign each of
/// the [`COUNTED`] kinds of change that some role may make, how many must
/// sign a change that only takes powers away (`tighten`, when some role
/// may change the agreement), optionally how many must sign a change of
/// the team's name or of what it calls itself and nothing else (`name`;
/// left out, that is a change to the agreement like any other), and what
/// happens when someone who may
/// change it cannot act (someone always can, so "nothing" is not an
/// answer); `keeping` states
/// every one of its four answers (`keep_days` is a number of days or
/// `"no_limit"`). Each answer left out is a problem of its own, saying
/// what to write. So whoever signs a team's agreement has read every rule
/// the team runs by.
///
/// The `ending` and `changing` blocks are refused: a team says who may end
/// or change it in `roles`, and how many in `who_may`.
///
/// Every problem is a sentence that can be handed back to whoever wrote
/// the document.
pub fn rules(document: &Value) -> Result<(Rules, Founders), Vec<Problem>> {
    let agreement = format::check(document)?;
    let mut problems = Vec::new();
    let mut roles: Vec<(String, Vec<May>)> = Vec::new();
    let mut app_powers: Vec<(String, Vec<String>)> = Vec::new();
    let mut open_to_ais: Vec<String> = Vec::new();
    let mut needed: Vec<(String, Needed)> = Vec::new();
    let mut paths: Vec<(String, Path)> = Vec::new();
    let mut if_someone_cannot_act: Option<IfSomeoneCannotAct> = None;
    let mut rest_takes_over: Option<(Needed, u32)> = None;
    let mut a_new_agreement_needs_everyone = false;
    let mut objection = Objection::Said;
    let mut removal_notice: Option<u32> = None;
    let mut tie_breaker: Option<TieBreaker> = None;
    let mut team_ends = TeamEnds::default();
    let mut leave_notice: Option<LeaveNotice> = None;
    let mut who_can_be: Option<WhoCanBe> = None;
    let mut was: Vec<(String, String)> = Vec::new();
    let mut lengths = Lengths::default();
    let mut added: Option<Added> = None;
    let mut received: Option<Rights> = None;
    let mut removed: Option<(Added, Rights)> = None;
    let mut when_ended: Option<Rights> = None;
    // `Some(None)` is "no_limit", written out.
    let mut keep_days: Option<Option<u32>> = None;
    let mut pause_ais: Option<WhoMayPause> = None;
    let mut pause_tools: Option<WhoMayPause> = None;
    let mut pause_for: Vec<(String, WhoMayPause)> = Vec::new();
    let mut is_a: Option<String> = None;
    let mut page: Vec<String> = Vec::new();
    let mut about: Vec<(String, String)> = Vec::new();
    let mut terms_written: Option<(Value, String)> = None;
    let mut join_written: Option<(Value, String)> = None;
    let mut life_written: Option<(Value, String)> = None;
    let mut terms: Vec<(String, Term)> = Vec::new();
    let mut holders_written: Option<(Value, String)> = None;
    let mut holders: Vec<(String, Holders)> = Vec::new();
    let mut later_written: Option<(Value, String)> = None;
    let mut hows: Vec<(String, String, How)> = Vec::new();
    let mut says: Vec<(String, String)> = Vec::new();
    let mut limits: Vec<(String, String, String)> = Vec::new();
    let mut seen: Vec<&str> = Vec::new();
    // Where each block's answers are written, for the sentences about
    // answers left out; and the answers that were written but do not read,
    // which have their own sentence already.
    let mut where_is: Vec<(&str, String)> = Vec::new();
    let mut unread: Vec<String> = Vec::new();

    let blocks = document.get("blocks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    for (i, block) in blocks.iter().enumerate() {
        let kind = block.get("block").and_then(Value::as_str).unwrap_or("");
        let at = format!("blocks[{i}]");
        match kind {
            "ending" | "changing" => say(&mut problems, &at, "is not used in a team's agreement. Who may end or change a team is said in the roles block, and how many must sign in the who_may block."),
            "ais" => say(&mut problems, &at, "is not used in a team's agreement. An AI joins a team by a change its people sign, under the person or the role that answers for it."),
            "roles" | "who_may" | "keeping" => {
                if seen.contains(&kind) {
                    say(&mut problems, &at, format!("is a second {kind} block. A team's agreement has one."));
                    continue;
                }
                seen.push(kind);
                where_is.push((kind, format!("{at}.custom")));
                let Some(custom) = block.get("custom").and_then(Value::as_object) else {
                    if kind == "roles" {
                        say(&mut problems, format!("{at}.custom"), "is missing: {\"roles\": {\"<a role's name>\": [what the role may do], ...}}.");
                    }
                    continue;
                };
                let at = format!("{at}.custom");
                match kind {
                    "roles" => {
                        only(custom, &at, &["roles", "was", "open_to_ais", "says", "is", "terms", "holders", "page", "about", "keys"], &mut problems);
                        match custom.get("was") {
                            None => {}
                            Some(stated) => {
                                let read = stated.as_object().filter(|stated| !stated.is_empty() && stated.len() <= MAX_ROLES).and_then(|stated| stated.iter().map(|(now, before)| Some((now.clone(), before.as_str().filter(|before| !before.is_empty())?.to_string()))).collect::<Option<Vec<_>>>());
                                match read {
                                    Some(read) => was = read,
                                    None => say(&mut problems, format!("{at}.was"), "must be an object: a role of this agreement, and what the version before called it."),
                                }
                            }
                        }
                        if let Some(stated) = custom.get("holders") {
                            holders_written = Some((stated.clone(), format!("{at}.holders")));
                        }
                        if let Some(stated) = custom.get("terms") {
                            terms_written = Some((stated.clone(), format!("{at}.terms")));
                        }
                        match custom.get("is") {
                            None => {}
                            Some(word) => match word.as_str().map(str::trim).filter(|text| !text.is_empty()).filter(|text| format::text_problem(text, MAX_IS, false).is_none()) {
                                Some(text) => is_a = Some(text.to_string()),
                                None => say(&mut problems, format!("{at}.is"), format!("must be what the team calls itself, in its own word (\"a cooperative\"): one line, at most {MAX_IS} characters. It changes no rule.")),
                            },
                        }
                        if let Some(stated) = custom.get("page") {
                            let named = |name: &str| plain(name, 70, b"._-");
                            let list: Option<Vec<String>> = stated.as_array().filter(|list| (1..=MAX_PAGE).contains(&list.len())).and_then(|list| list.iter().map(|name| name.as_str().filter(|name| named(name)).map(str::to_string)).collect());
                            match list.filter(|list| list.iter().enumerate().all(|(n, name)| name == "words" || !list[..n].contains(name))) {
                                Some(list) => page = list,
                                None => say(&mut problems, format!("{at}.page"), format!("must be the order a page shows the agreement's parts in: 1 to {MAX_PAGE} names of a to z, 0 to 9, _, - and a dot, 70 characters at most, each once (\"words\", the next written clause, as often as there are clauses). It changes no rule.")),
                            }
                        }
                        if let Some(stated) = custom.get("about") {
                            let list: Option<Vec<(String, String)>> = stated.as_object().filter(|list| (1..=MAX_ROLES).contains(&list.len())).and_then(|list| list.iter().map(|(role, text)| text.as_str().filter(|text| format::text_problem(text, MAX_ABOUT, false).is_none()).map(|text| (role.clone(), text.to_string()))).collect());
                            match list {
                                Some(list) => {
                                    about = list;
                                    about.sort();
                                    let roles = custom.get("roles").and_then(Value::as_object);
                                    for (role, _) in about.iter().filter(|(role, _)| roles.is_none_or(|roles| !roles.contains_key(role))) {
                                        say(&mut problems, format!("{at}.about.{role}"), "is about a role this agreement does not have.");
                                    }
                                }
                                None => say(&mut problems, format!("{at}.about"), format!("must be an object: a role, and what it is there for in the team's own words, one line of at most {MAX_ABOUT} characters. It changes no rule.")),
                            }
                        }
                        match custom.get("says") {
                            None => {}
                            Some(Value::Object(words)) => {
                                for (power, text) in words {
                                    match text.as_str().filter(|text| !text.trim().is_empty()).map(|text| (text, format::text_problem(text, MAX_SAYS, false))) {
                                        Some((text, None)) => says.push((power.clone(), text.to_string())),
                                        Some((_, Some(problem))) => {
                                            unread.push(format!("says.{power}"));
                                            say(&mut problems, format!("{at}.says.{power}"), format!("{problem}."))
                                        }
                                        None => {
                                            unread.push(format!("says.{power}"));
                                            say(&mut problems, format!("{at}.says.{power}"), format!("must be what the power lets someone do, in words: one line, at most {MAX_SAYS} characters."))
                                        }
                                    }
                                }
                            }
                            Some(_) => {
                                unread.push("says".into());
                                say(&mut problems, format!("{at}.says"), "must be an object: each power of an app's own that a role holds, and what it lets someone do, in words.")
                            }
                        }
                        match custom.get("open_to_ais") {
                            None => {}
                            Some(Value::Array(list)) if list.len() <= MAX_APP_POWERS && list.iter().all(|item| item.as_str().is_some_and(is_app_power)) => {
                                open_to_ais = list.iter().filter_map(Value::as_str).map(str::to_string).collect();
                                open_to_ais.sort();
                                open_to_ais.dedup();
                            }
                            Some(_) => say(&mut problems, format!("{at}.open_to_ais"), "must be a list of powers of apps' own (\"app:<the app's id>:<word>\") that an AI member may hold. What this format itself lets a role do is never an AI's to be given here."),
                        }
                        let Some(listed) = custom.get("roles").and_then(Value::as_object) else {
                            say(&mut problems, format!("{at}.roles"), "must be an object: each role's name, and the list of what it may do.");
                            continue;
                        };
                        if listed.is_empty() || listed.len() > MAX_ROLES {
                            say(&mut problems, format!("{at}.roles"), format!("must name 1 to {MAX_ROLES} roles."));
                        }
                        for (role, may) in listed {
                            let role_at = format!("{at}.roles.{role}");
                            let mut can: Vec<May> = Vec::new();
                            let mut apps: Vec<String> = Vec::new();
                            match may.as_array() {
                                None => say(&mut problems, &role_at, "must be a list of what the role may do."),
                                Some(list) => {
                                    for item in list {
                                        match (item.as_str().and_then(May::parse), item.as_str().filter(|text| is_app_power(text))) {
                                            (Some(may), _) if !can.contains(&may) => can.push(may),
                                            (Some(may), _) => say(&mut problems, &role_at, format!("lists {} twice.", may.as_str())),
                                            (None, Some(app)) if !apps.iter().any(|have| have == app) => apps.push(app.to_string()),
                                            (None, Some(app)) => say(&mut problems, &role_at, format!("lists {app} twice.")),
                                            (None, None) => say(&mut problems, &role_at, format!("lists {item}, which is not one of: {}; nor a power of an app's own (\"app:<the app's id>:<word>\").", May::ALL.map(May::as_str).join(", "))),
                                        }
                                    }
                                }
                            }
                            can.sort();
                            apps.sort();
                            if apps.len() > MAX_APP_POWERS {
                                say(&mut problems, &role_at, format!("lists more than {MAX_APP_POWERS} powers of apps' own."));
                            }
                            roles.push((role.clone(), can));
                            app_powers.push((role.clone(), apps));
                        }
                    }
                    "who_may" => {
                        only(custom, &at, &WHO_MAY_KEYS, &mut problems);
                        if let Some(stated) = custom.get("if_nobody_is_left") {
                            let read = stated.as_object().filter(|rest| rest.keys().all(|key| ["the_rest", "after_days"].contains(&key.as_str()))).and_then(|rest| {
                                let needed = rest.get("the_rest").and_then(needed_of).filter(|needed| !matches!(needed, Needed::Count(_)))?;
                                let days = rest.get("after_days").and_then(Value::as_u64).filter(|days| (MIN_REST_DAYS..=MAX_WAIT_DAYS).contains(days))?;
                                Some((needed, days as u32))
                            });
                            match read {
                                Some(read) => rest_takes_over = Some(read),
                                None => {
                                    unread.push("if_nobody_is_left".into());
                                    say(&mut problems, format!("{at}.if_nobody_is_left"), format!("must be {{\"the_rest\": a share (\"more_than_half\", \"two_thirds\", \"three_quarters\") or \"all\", \"after_days\": {MIN_REST_DAYS} to {MAX_WAIT_DAYS}}}: when nobody is left who could replace the person who runs the team or change its agreement, that share of the others name someone to take over after those days."));
                                }
                            }
                        }
                        if let Some(stated) = custom.get("life") {
                            life_written = Some((stated.clone(), format!("{at}.life")));
                        }
                        if let Some(stated) = custom.get("join") {
                            join_written = Some((stated.clone(), format!("{at}.join")));
                        }
                        if let Some(stages) = custom.get("later") {
                            later_written = Some((stages.clone(), format!("{at}.later")));
                        }
                        match custom.get("limits") {
                            None => {}
                            Some(Value::Object(by_role)) if by_role.len() <= MAX_ROLES => {
                                for (role, powers) in by_role {
                                    match powers.as_object().filter(|powers| powers.len() <= MAX_APP_POWERS) {
                                        None => say(&mut problems, format!("{at}.limits.{role}"), format!("must be an object: at most {MAX_APP_POWERS} of the powers of apps' own the role holds, each with the app's own limits on it.")),
                                        Some(powers) => {
                                            for (power, value) in powers {
                                                match Some(value).filter(|value| value.as_object().is_some_and(|limits| !limits.is_empty())).map(format::canonical_json).filter(|text| text.len() <= MAX_LIMITS_BYTES) {
                                                    Some(text) => limits.push((role.clone(), power.clone(), text)),
                                                    None => say(&mut problems, format!("{at}.limits.{role}.{power}"), format!("must be an object of the app's own, not empty, at most {MAX_LIMITS_BYTES} bytes. The app that defines the power reads and enforces it; it is shown with the agreement as written.")),
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Some(_) => say(&mut problems, format!("{at}.limits"), "must be an object: a role, each power of an app's own it holds, and the app's own limits on it."),
                        }
                        match custom.get("how") {
                            None => {}
                            Some(Value::Object(by_role)) if by_role.len() <= MAX_ROLES => {
                                for (role, powers) in by_role {
                                    match powers.as_object().filter(|powers| powers.len() <= MAX_APP_POWERS) {
                                        None => {
                                            unread.push(format!("how.{role}"));
                                            say(&mut problems, format!("{at}.how.{role}"), format!("must be an object: at most {MAX_APP_POWERS} of the powers of apps' own the role holds, each with how it is held."))
                                        }
                                        Some(powers) => {
                                            for (power, value) in powers {
                                                match how_of(value) {
                                                    Ok(how) => hows.push((role.clone(), power.clone(), how)),
                                                    Err(says) => {
                                                        unread.push(format!("how.{role}.{power}"));
                                                        say(&mut problems, format!("{at}.how.{role}.{power}"), says)
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            Some(_) => {
                                unread.push("how".into());
                                say(&mut problems, format!("{at}.how"), format!("must be an object: a role, each power of an app's own it holds, and how it is held: {HOW_CHOICES}."))
                            }
                        }
                        match custom.get("pause") {
                            None => {}
                            Some(Value::Object(answers)) => {
                                only(answers, &format!("{at}.pause"), &["ais", "tools", "for"], &mut problems);
                                for (key, into) in [("ais", &mut pause_ais), ("tools", &mut pause_tools)] {
                                    if let Some(value) = answers.get(key) {
                                        *into = who_may_pause(value);
                                        if into.is_none() {
                                            unread.push(format!("pause.{key}"));
                                            say(&mut problems, format!("{at}.pause.{key}"), format!("must be {PAUSE_CHOICES}."));
                                        }
                                    }
                                }
                                match answers.get("for") {
                                    None => {}
                                    Some(Value::Object(tools)) if tools.len() <= MAX_PAUSE_ANSWERS => {
                                        for (tool, value) in tools {
                                            match (is_tool(tool), who_may_pause(value)) {
                                                (true, Some(who)) => pause_for.push((tool.clone(), who)),
                                                (false, _) => say(&mut problems, format!("{at}.pause.for.{tool}"), "is not a tool: \"app:<the app's id>\" for everything an app does in the team, or \"app:<the app's id>:<the tool's id>\" for one tool."),
                                                (true, None) => say(&mut problems, format!("{at}.pause.for.{tool}"), format!("must be {PAUSE_CHOICES}.")),
                                            }
                                        }
                                    }
                                    Some(_) => say(&mut problems, format!("{at}.pause.for"), format!("must be an object of at most {MAX_PAUSE_ANSWERS} tools, each with who may pause it.")),
                                }
                            }
                            Some(_) => {
                                unread.push("pause.ais".into());
                                unread.push("pause.tools".into());
                                say(&mut problems, format!("{at}.pause"), "must be an object: {\"ais\": who may pause an AI, \"tools\": who may pause a tool}.")
                            }
                        }
                        match custom.get("needed") {
                            None => {}
                            Some(Value::Object(counts)) => {
                                for (key, value) in counts {
                                    let known = key == "tighten" || key == "name" || May::parse(key).is_some();
                                    if known && value.is_object() {
                                        match path_of(value, key) {
                                            Ok(path) => paths.push((key.clone(), path)),
                                            Err(why) => {
                                                unread.push(format!("needed.{key}"));
                                                say(&mut problems, format!("{at}.needed.{key}"), why)
                                            }
                                        }
                                        continue;
                                    }
                                    match needed_of(value).filter(|_| known) {
                                        Some(count) => needed.push((key.clone(), count)),
                                        None if !known => say(&mut problems, format!("{at}.needed.{key}"), format!("is not a kind of change. The kinds are: tighten, name, {}.", May::ALL.map(May::as_str).join(", "))),
                                        None => {
                                            unread.push(format!("needed.{key}"));
                                            say(&mut problems, format!("{at}.needed.{key}"), "must be a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\").")
                                        }
                                    }
                                }
                            }
                            Some(_) => say(&mut problems, format!("{at}.needed"), "must be an object: a kind of change, and how many must sign it."),
                        }
                        match custom.get("a_new_agreement_needs") {
                            None => {}
                            Some(Value::String(who)) if who == "every_person" => a_new_agreement_needs_everyone = true,
                            Some(_) => {
                                unread.push("a_new_agreement_needs".into());
                                say(&mut problems, format!("{at}.a_new_agreement_needs"), "must be \"every_person\": a new version of the agreement then also needs the signature of every person in the team. Leave it out when the count for change_agreement alone decides.")
                            }
                        }
                        match custom.get("removal_notice_days") {
                            None => {}
                            Some(days) => match days.as_u64().filter(|days| (1..=MAX_SHOWN_DAYS).contains(days)) {
                                Some(days) => removal_notice = Some(days as u32),
                                None => {
                                    unread.push("removal_notice_days".into());
                                    say(&mut problems, format!("{at}.removal_notice_days"), format!("must be a whole number of days from 1 to {MAX_SHOWN_DAYS}: a removal of a person is then shown to the team for that long, with its reason, before it is made."))
                                }
                            },
                        }
                        match custom.get("leave_notice") {
                            None => {}
                            Some(stated) => {
                                let read = stated.as_object().filter(|choice| choice.keys().all(|key| ["days", "roles"].contains(&key.as_str()))).and_then(|choice| {
                                    let days = choice.get("days")?.as_u64().filter(|days| (1..=MAX_SHOWN_DAYS).contains(days))? as u32;
                                    let held = match choice.get("roles") {
                                        None => Vec::new(),
                                        Some(list) => {
                                            let list = list.as_array().filter(|list| !list.is_empty())?;
                                            let mut held: Vec<String> = list.iter().map(|role| role.as_str().map(str::to_string)).collect::<Option<_>>()?;
                                            held.sort();
                                            if held.windows(2).any(|pair| pair[0] == pair[1]) {
                                                return None;
                                            }
                                            held
                                        }
                                    };
                                    Some(LeaveNotice { days, roles: held })
                                });
                                match read {
                                    Some(read) => leave_notice = Some(read),
                                    None => {
                                        unread.push("leave_notice".into());
                                        say(&mut problems, format!("{at}.leave_notice"), format!("must say how much notice a person gives before leaving: {{\"days\": 1 to {MAX_SHOWN_DAYS}}} for every person, or with \"roles\": [roles of this agreement] for the people who hold one of them."))
                                    }
                                }
                            }
                        }
                        match custom.get("who_can_be") {
                            None => {}
                            Some(stated) => {
                                let read = stated.as_object().filter(|stated| stated.keys().all(|key| ["says", "again_every_months"].contains(&key.as_str()))).and_then(|stated| {
                                    let says = stated.get("says")?.as_str().filter(|says| !says.is_empty() && says.trim() == *says && format::text_problem(says, MAX_WHO_CAN_BE, false).is_none())?.to_string();
                                    let again_every_months = match stated.get("again_every_months") {
                                        None => None,
                                        Some(months) => Some(months.as_u64().filter(|months| (1..=MAX_AGAIN_MONTHS).contains(months))? as u32),
                                    };
                                    Some(WhoCanBe { says, again_every_months })
                                });
                                match read {
                                    Some(read) => who_can_be = Some(read),
                                    None => {
                                        unread.push("who_can_be".into());
                                        say(&mut problems, format!("{at}.who_can_be"), format!("must say who can be a member: {{\"says\": one line in the team's own words, at most {MAX_WHO_CAN_BE} characters}}, and with \"again_every_months\": 1 to {MAX_AGAIN_MONTHS} where the team looks at it again every so often."))
                                    }
                                }
                            }
                        }
                        match custom.get("lengths") {
                            None => {}
                            Some(stated) => {
                                let mut read = Lengths::default();
                                let whole = stated.as_object().filter(|stated| !stated.is_empty()).is_some_and(|stated| stated.iter().all(|(name, length)| length.as_u64().and_then(|length| u32::try_from(length).ok()).is_some_and(|length| read.set(name, Some(length)))));
                                if whole {
                                    lengths = read;
                                } else {
                                    unread.push("lengths".into());
                                    let each = LENGTHS.map(|length| format!("\"{}\": {} to {}", length.name, length.least, length.most)).join(", ");
                                    say(&mut problems, format!("{at}.lengths"), format!("must say how long things last in the team, each a whole number and at least one of them: {{{each}}}. Leave out what stays as it is without a rule."))
                                }
                            }
                        }
                        match custom.get("team_ends") {
                            None => {}
                            Some(stated) => {
                                let read = stated.as_object().filter(|choice| !choice.is_empty() && choice.keys().all(|key| ["on", "below", "after_days"].contains(&key.as_str()))).and_then(|choice| {
                                    let on = match choice.get("on") {
                                        None => None,
                                        Some(on) => Some(on.as_u64().filter(|on| (MIN_TERM_MOMENT..=MAX_MOMENT).contains(on))?),
                                    };
                                    let below = match (choice.get("below"), choice.get("after_days")) {
                                        (None, None) => None,
                                        (Some(people), Some(days)) => Some((people.as_u64().filter(|people| (2..=MAX_MEMBERS as u64).contains(people))? as u32, days.as_u64().filter(|days| (1..=MAX_BELOW_DAYS).contains(days))? as u32)),
                                        _ => return None,
                                    };
                                    Some(TeamEnds { on, below })
                                });
                                match read {
                                    Some(read) => team_ends = read,
                                    None => {
                                        unread.push("team_ends".into());
                                        say(&mut problems, format!("{at}.team_ends"), format!("must say when the team ends by itself: {{\"on\": a moment in milliseconds since 1970}}, or {{\"below\": 2 to {MAX_MEMBERS} people, \"after_days\": 1 to {MAX_BELOW_DAYS}}} for a team that ends once it has had fewer people than that for so many days, or both."))
                                    }
                                }
                            }
                        }
                        match custom.get("tie_breaker") {
                            None => {}
                            Some(stated) => {
                                let read = stated.as_object().filter(|choice| choice.keys().all(|key| ["who", "phrase_key", "after_days"].contains(&key.as_str()))).and_then(|choice| {
                                    let who = choice.get("who").and_then(Value::as_str).filter(|did| format::did_key(did).is_some())?;
                                    let days = choice.get("after_days").and_then(Value::as_u64).filter(|days| (1..=MAX_SHOWN_DAYS).contains(days))?;
                                    Some(TieBreaker { who: who.to_string(), phrase_key: phrase_key_in(choice).ok()?, after_days: days as u32 })
                                });
                                match read {
                                    Some(read) => tie_breaker = Some(read),
                                    None => {
                                        unread.push("tie_breaker".into());
                                        say(&mut problems, format!("{at}.tie_breaker"), format!("must say who settles a tie and after how long, as {{\"who\": \"did:flowsta:...\", \"after_days\": 7}}, with a whole number of days from 1 to {MAX_SHOWN_DAYS}: a change that adds or removes a person, gives a role or signs for the team, needs more than half, has been shown to the team for that long and stands at exactly half is then made with that person's signature. For someone the team does not know yet, \"phrase_key\" beside it is the public key from their recovery phrase (64 characters, 0-9 and a-f)."))
                                    }
                                }
                            }
                        }
                        match custom.get("objection") {
                            None => {}
                            Some(Value::Object(choice)) => {
                                let within = |key: &str, least: u64| choice.get(key).and_then(Value::as_u64).filter(|days| (least..=MAX_SHOWN_DAYS).contains(days)).map(|days| days as u32);
                                let read = match (within("notice_days", 1), choice.get("holds_days"), choice.get("stops")) {
                                    (Some(notice_days), Some(_), None) => within("holds_days", 1).filter(|holds| *holds >= notice_days).map(|holds_days| Objection::Holds { notice_days, holds_days }),
                                    (Some(notice_days), None, Some(Value::Bool(true))) => Some(Objection::Stops { notice_days }),
                                    _ => None,
                                };
                                match read.filter(|_| choice.keys().all(|key| ["notice_days", "holds_days", "stops"].contains(&key.as_str()))) {
                                    Some(read) => objection = read,
                                    None => {
                                        unread.push("objection".into());
                                        say(&mut problems, format!("{at}.objection"), format!("must be {OBJECTION_CHOICES}."))
                                    }
                                }
                            }
                            Some(_) => {
                                unread.push("objection".into());
                                say(&mut problems, format!("{at}.objection"), format!("must be {OBJECTION_CHOICES}."))
                            }
                        }
                        match custom.get("if_someone_cannot_act") {
                            None => {}
                            Some(Value::String(nothing)) if nothing == "nothing" => {
                                unread.push("if_someone_cannot_act".into());
                                say(&mut problems, format!("{at}.if_someone_cannot_act"), format!("says nothing happens when someone who may change the agreement cannot act. Someone can always change it, so say who takes over: {CANNOT_ACT_CHOICES}."))
                            }
                            Some(Value::String(nobody)) if nobody == "nobody_yet" => if_someone_cannot_act = Some(IfSomeoneCannotAct::NobodyYet),
                            Some(Value::Object(choice)) if choice.get("the_others").and_then(Value::as_str) == Some("remove_count") => {
                                only(choice, &format!("{at}.if_someone_cannot_act"), &["the_others", "after_days"], &mut problems);
                                let days = days_of(choice.get("after_days"), &format!("{at}.if_someone_cannot_act.after_days"), &mut problems);
                                if_someone_cannot_act = Some(IfSomeoneCannotAct::TheOthers { days });
                            }
                            Some(Value::Object(choice)) if choice.contains_key("named") => {
                                only(choice, &format!("{at}.if_someone_cannot_act"), &["named", "phrase_key", "after_days"], &mut problems);
                                let phrase_key = phrase_key_in(choice).unwrap_or_else(|()| {
                                    say(&mut problems, format!("{at}.if_someone_cannot_act.phrase_key"), "must be the public key from that person's recovery phrase (64 characters, 0-9 and a-f).");
                                    None
                                });
                                let days = days_of(choice.get("after_days"), &format!("{at}.if_someone_cannot_act.after_days"), &mut problems);
                                match choice.get("named").and_then(Value::as_str).filter(|did| format::did_key(did).is_some()) {
                                    Some(who) => if_someone_cannot_act = Some(IfSomeoneCannotAct::Named { who: who.to_string(), phrase_key, days }),
                                    None => {
                                        unread.push("if_someone_cannot_act".into());
                                        say(&mut problems, format!("{at}.if_someone_cannot_act.named"), "must be the identity of the person who takes over (\"did:flowsta:...\").")
                                    }
                                }
                            }
                            Some(_) => {
                                unread.push("if_someone_cannot_act".into());
                                say(&mut problems, format!("{at}.if_someone_cannot_act"), format!("must be {CANNOT_ACT_CHOICES}."))
                            }
                        }
                    }
                    _ => {
                        only(custom, &at, &["added", "received", "removed", "when_ended", "keep_days"], &mut problems);
                        match custom.get("removed") {
                            None => {}
                            Some(Value::Object(answers)) if answers.len() == 2 => match (answers.get("added").and_then(Value::as_str).and_then(Added::parse), answers.get("received").and_then(Value::as_str).and_then(Rights::parse)) {
                                (Some(theirs), Some(rights)) => removed = Some((theirs, rights)),
                                _ => say(&mut problems, format!("{at}.removed"), format!("must be {REMOVED_CHOICES}. Leave it out where being removed gives what leaving gives.")),
                            },
                            Some(_) => say(&mut problems, format!("{at}.removed"), format!("must be {REMOVED_CHOICES}. Leave it out where being removed gives what leaving gives.")),
                        }
                        if let Some(value) = custom.get("added") {
                            added = value.as_str().and_then(Added::parse);
                            if added.is_none() {
                                unread.push("added".into());
                                say(&mut problems, format!("{at}.added"), format!("must be {ADDED_CHOICES}."));
                            }
                        }
                        for (key, into) in [("received", &mut received), ("when_ended", &mut when_ended)] {
                            if let Some(value) = custom.get(key) {
                                *into = value.as_str().and_then(Rights::parse);
                                if into.is_none() {
                                    unread.push(key.into());
                                    say(&mut problems, format!("{at}.{key}"), format!("must be {RIGHTS_CHOICES}."));
                                }
                            }
                        }
                        match custom.get("keep_days") {
                            None => {}
                            Some(Value::String(none)) if none == "no_limit" => keep_days = Some(None),
                            Some(days) => match days.as_u64().filter(|days| (1..=36_500).contains(days)) {
                                Some(days) => keep_days = Some(Some(days as u32)),
                                None => {
                                    unread.push("keep_days".into());
                                    say(&mut problems, format!("{at}.keep_days"), "must be a whole number of days, 1 to 36500, or \"no_limit\".")
                                }
                            },
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !seen.contains(&"roles") {
        say(&mut problems, "blocks", "has no roles block. A team's agreement names its roles and what each may do.");
    }

    // The roles held for a time, read once every role is known.
    if let Some((stated, at)) = &terms_written {
        match stated.as_object() {
            None => say(&mut problems, at, format!("must be an object: {TERM_SHAPE}.")),
            Some(by_role) => {
                for (role, term) in by_role {
                    let at = format!("{at}.{role}");
                    if !roles.iter().any(|(name, _)| name == role) {
                        say(&mut problems, &at, "names a role the agreement does not have.");
                        continue;
                    }
                    let read = term.as_object().filter(|term| term.keys().all(|key| ["days", "until", "at_end"].contains(&key.as_str()))).and_then(|term| {
                        let length = match (term.get("days"), term.get("until")) {
                            (Some(days), None) => days.as_u64().filter(|days| (1..=MAX_TERM_DAYS as u64).contains(days)).map(|days| TermLength::Days(days as u32)),
                            (None, Some(until)) => until.as_u64().filter(|until| (MIN_TERM_MOMENT..=MAX_MOMENT).contains(until)).map(TermLength::Until),
                            _ => None,
                        }?;
                        let lapses = match term.get("at_end").map(Value::as_str) {
                            None | Some(Some("stays")) => false,
                            Some(Some("lapses")) => true,
                            _ => return None,
                        };
                        Some(Term { length, lapses })
                    });
                    match read {
                        None => say(&mut problems, &at, format!("must be {TERM_SHAPE}.")),
                        Some(term) => {
                            // A role that ends by itself is never the only one that keeps the team going.
                            let only_one = |may: May| roles.iter().filter(|(_, can)| can.contains(&may)).all(|(name, _)| name == role) && roles.iter().any(|(name, can)| name == role && can.contains(&may));
                            if term.lapses && (only_one(May::ChangeAgreement) || only_one(May::AddMember)) {
                                say(&mut problems, format!("{at}.at_end"), "cannot be \"lapses\" for the only role that may change the agreement, or the only one that may add members: once it ended nobody could. Leave it out, and whoever holds the role keeps it, marked as ended, until it is given again.");
                            } else {
                                terms.push((role.clone(), term));
                            }
                        }
                    }
                }
            }
        }
    }
    terms.sort_by(|a, b| a.0.cmp(&b.0));

    // How many hold a role, read once every role is known.
    if let Some((stated, at)) = &holders_written {
        match stated.as_object() {
            None => say(&mut problems, at, format!("must be an object: {HOLDERS_SHAPE}.")),
            Some(by_role) => {
                for (role, stated) in by_role {
                    let at = format!("{at}.{role}");
                    if !roles.iter().any(|(name, _)| name == role) {
                        say(&mut problems, &at, "names a role the agreement does not have.");
                        continue;
                    }
                    let number = |key: &str| match stated.get(key) {
                        None => Some(None),
                        Some(n) => n.as_u64().filter(|n| (1..=MAX_MEMBERS as u64).contains(n)).map(|n| Some(n as u32)),
                    };
                    let read = stated.as_object().filter(|stated| !stated.is_empty() && stated.keys().all(|key| ["at_least", "at_most"].contains(&key.as_str()))).and_then(|_| {
                        let (at_least, at_most) = (number("at_least")?, number("at_most")?);
                        (!matches!((at_least, at_most), (Some(least), Some(most)) if least > most)).then_some(Holders { at_least, at_most })
                    });
                    match read {
                        None => say(&mut problems, &at, format!("must be {HOLDERS_SHAPE}.")),
                        Some(read) => holders.push((role.clone(), read)),
                    }
                }
            }
        }
    }
    holders.sort_by(|a, b| a.0.cmp(&b.0));

    // Who lets in a person who asks through a link, read once every role
    // is known: each role named is one the agreement has, and one that
    // may add members, so the rule gives nobody a power they lack.
    let mut join: Option<Vec<String>> = None;
    let mut join_open: Option<String> = None;
    if let Some((stated, at)) = &join_written {
        let read = stated.as_object().filter(|join| join.keys().all(|key| ["by_link", "let_in", "anyone_as"].contains(&key.as_str())) && join.get("by_link") == Some(&Value::Bool(true))).and_then(|join| {
            let named = join.get("let_in")?.as_array()?;
            let mut let_in: Vec<String> = named.iter().map(|role| role.as_str().map(str::to_string)).collect::<Option<_>>()?;
            let stated = let_in.len();
            let_in.sort();
            let_in.dedup();
            (stated == let_in.len() && (1..=MAX_LET_IN).contains(&stated)).then_some(let_in)
        });
        match read {
            None => say(&mut problems, at, format!("must be {JOIN_SHAPE}.")),
            Some(let_in) => {
                let mut holds = true;
                for role in &let_in {
                    match roles.iter().find(|(name, _)| name == role) {
                        None => {
                            holds = false;
                            say(&mut problems, format!("{at}.let_in"), "names a role the agreement does not have.");
                        }
                        Some((_, may)) if !may.contains(&May::AddMember) => {
                            holds = false;
                            say(&mut problems, format!("{at}.let_in"), "names a role that may not add members: only a role that may add members lets someone in.");
                        }
                        Some(_) => {}
                    }
                }
                // Anyone with a link joins only as a role that runs
                // nothing: it holds no counted power and is counted in
                // no step, so a link hands nobody a say in the team.
                if let Some(anyone) = stated.get("anyone_as") {
                    match anyone.as_str().and_then(|role| roles.iter().find(|(name, _)| name == role)) {
                        None => {
                            holds = false;
                            say(&mut problems, format!("{at}.anyone_as"), "must be the name of a role the agreement has.");
                        }
                        Some((_, may)) if may.iter().any(|may| COUNTED.contains(may)) => {
                            holds = false;
                            say(&mut problems, format!("{at}.anyone_as"), "names a role that has a say in the team. Anyone with the link joins only as a role that adds, removes, gives, changes, ends and signs nothing.");
                        }
                        Some((name, _)) if paths.iter().any(|(_, path)| path.roles().iter().any(|role| role == name)) => {
                            holds = false;
                            say(&mut problems, format!("{at}.anyone_as"), "names a role that is counted in a step. Anyone with the link joins only as a role that is counted in nothing.");
                        }
                        Some((name, _)) => join_open = Some(name.clone()),
                    }
                }
                if holds {
                    join = Some(let_in);
                } else {
                    join_open = None;
                }
            }
        }
    }

    // The life rules have of their own, read once every rule is known.
    // A rule that ends names a rule the agreement states, and what it is
    // afterwards is something that rule could be and is not already.
    let mut life: Vec<(String, Life)> = Vec::new();
    if let Some((stated, at)) = &life_written {
        match stated.as_object().filter(|by_rule| (1..=MAX_LIFE).contains(&by_rule.len())) {
            None => say(&mut problems, at, format!("must be an object of {MAX_LIFE} rules at most: {LIFE_SHAPE}.")),
            Some(by_rule) => {
                for (rule, entry) in by_rule {
                    let at = format!("{at}.{rule}");
                    let Some(entry) = entry.as_object().filter(|entry| !entry.is_empty() && entry.keys().all(|key| ["ends", "another_look"].contains(&key.as_str()))) else {
                        say(&mut problems, &at, format!("must be {LIFE_SHAPE}."));
                        continue;
                    };
                    let mut read = Life::default();
                    let mut holds = true;
                    if let Some(ends) = entry.get("ends") {
                        let moment = ends.as_object().filter(|ends| ends.len() == 2).and_then(|ends| Some((ends.get("at")?.as_u64().filter(|at| (MIN_TERM_MOMENT..=MAX_MOMENT).contains(at))?, ends.get("then")?)));
                        let then = moment.and_then(|(_, then)| {
                            if let Some(kind) = rule.strip_prefix("needed.") {
                                // Only a count the agreement states ends, and it goes to another count.
                                let now = needed.iter().find(|(have, _)| have == kind).map(|(_, now)| *now)?;
                                needed_of(then).filter(|then| *then != now).map(Then::Needed)
                            } else if rule == "objection" {
                                objection_of(then).filter(|then| *then != objection).map(Then::Objection)
                            } else {
                                None
                            }
                        });
                        match (moment, then) {
                            (Some((at, _)), Some(then)) => read.ends = Some(End { at, then }),
                            _ => {
                                holds = false;
                                say(&mut problems, format!("{at}.ends"), format!("does not read. It names a rule this agreement states, a moment, and what the rule is from then on, which is not what it is now: {LIFE_SHAPE}."));
                            }
                        }
                    }
                    if let Some(look) = entry.get("another_look") {
                        let asked = look.as_object().filter(|look| look.len() == 2 && rule == WHOLE).and_then(|look| {
                            let from = match look.get("from")?.as_str()? {
                                "every_person" => None,
                                role => Some(roles.iter().find(|(name, _)| name == role)?.0.clone()),
                            };
                            let needed = match (look.get("needed"), look.get("one_in")) {
                                (Some(needed), None) => Asking::Needed(needed_of(needed)?),
                                (None, Some(parts)) => Asking::OneIn(parts.as_u64().filter(|parts| (2..=100).contains(parts))? as u32),
                                _ => return None,
                            };
                            Some(Look { from, needed })
                        });
                        match asked {
                            Some(look) => read.another_look = Some(look),
                            None => {
                                holds = false;
                                say(&mut problems, format!("{at}.another_look"), format!("does not read. It is stated for the agreement as a whole, from \"every_person\" or a role the agreement has: {LIFE_SHAPE}."));
                            }
                        }
                    }
                    if holds {
                        life.push((rule.clone(), read));
                    }
                }
            }
        }
        // A stage brings a whole set of rules with it, and a rule that
        // ends changes one: an agreement states one or the other. Another
        // look is asked of the whole agreement, and changes no rule.
        if later_written.is_some() && life.iter().any(|(_, life)| life.ends.is_some()) {
            say(&mut problems, at, "states a day a rule holds until, in an agreement that also has later stages. A stage brings a whole set of rules, and a rule's own day changes one: an agreement has one or the other.");
            life.clear();
        }
    }
    life.sort_by(|a, b| a.0.cmp(&b.0));

    // Nothing is left unsaid. Each answer the agreement does not give is a
    // problem of its own, saying where it goes and what to write.
    let place = |block: &str, key: &str| match where_is.iter().find(|(kind, _)| *kind == block) {
        Some((_, at)) => format!("{at}.{key}"),
        None => format!("the {block} block (missing), custom.{key}"),
    };
    let asked = |key: &str| !unread.iter().any(|have| have == key);
    // Every role a step names is a role of the team.
    for (kind, path) in &paths {
        if let Some(role) = path.roles().into_iter().find(|role| !roles.iter().any(|(have, _)| have == role)) {
            say(&mut problems, place("who_may", &format!("needed.{kind}")), format!("has a step that counts the role \"{role}\", which the agreement does not have."));
        }
    }
    paths.sort_by(|a, b| a.0.cmp(&b.0));
    for may in COUNTED {
        let key = format!("needed.{}", may.as_str());
        if roles.iter().any(|(_, can)| can.contains(&may)) && !needed.iter().any(|(have, _)| have == may.as_str()) && !paths.iter().any(|(have, _)| have == may.as_str()) && asked(&key) {
            say(&mut problems, place("who_may", &key), format!("is missing. A role here may {}, so the agreement says how many of the people who may must sign it: a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\").", counted_in_words(may)));
        }
    }
    if roles.iter().any(|(_, can)| can.contains(&May::ChangeAgreement)) && !needed.iter().any(|(have, _)| have == "tighten") && !paths.iter().any(|(have, _)| have == "tighten") && asked("needed.tighten") {
        say(&mut problems, place("who_may", "needed.tighten"), "is missing. Say how many must sign a change to the agreement that only takes powers away: a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\").");
    }
    if if_someone_cannot_act.is_none() && asked("if_someone_cannot_act") {
        say(&mut problems, place("who_may", "if_someone_cannot_act"), format!("is missing. Say what happens when someone who may change the agreement cannot act: {CANNOT_ACT_CHOICES}."));
    }
    if pause_ais.is_none() && asked("pause.ais") {
        say(&mut problems, place("who_may", "pause.ais"), format!("is missing. Say who may stop an AI acting in the team: {PAUSE_CHOICES}. Whoever answers for an AI, and whoever may change this agreement, can always pause it."));
    }
    if app_powers.iter().any(|(_, held)| !held.is_empty()) && pause_tools.is_none() && asked("pause.tools") {
        say(&mut problems, place("who_may", "pause.tools"), format!("is missing. A role here holds a power of an app's own, so say who may stop a tool being used: {PAUSE_CHOICES}. Whoever may change this agreement can always pause one."));
    }
    for (at, who) in pause_ais.iter().map(|who| ("pause.ais".to_string(), who)).chain(pause_tools.iter().map(|who| ("pause.tools".to_string(), who))).chain(pause_for.iter().map(|(tool, who)| (format!("pause.for.{tool}"), who))) {
        if let (WhoMayPause::Named { roles: named, .. }, false) = (who, roles.is_empty()) {
            for role in named.iter().filter(|role| !roles.iter().any(|(name, _)| name == *role)) {
                say(&mut problems, place("who_may", &at), format!("names the role {role}, which the roles block does not have."));
            }
        }
    }
    // How a power is held: only of a power the role holds, with a yes
    // from roles the team has. And never unsaid for an AI: a role an AI
    // can be given says how each of its powers of apps' own is held.
    for (role, power, how) in &hows {
        let key = format!("how.{role}.{power}");
        if !roles.is_empty() && !app_powers.iter().any(|(name, held)| name == role && held.contains(power)) {
            say(&mut problems, place("who_may", &key), format!("says how {role} holds {power}, which the roles block does not give that role."));
        }
        if let (How::Ask(ask), false) = (how, roles.is_empty()) {
            for from in ask.yes_from.iter().filter(|from| !roles.iter().any(|(name, _)| name == *from)) {
                say(&mut problems, place("who_may", &key), format!("takes a yes from the role {from}, which the roles block does not have."));
            }
        }
    }
    // Limits only of a power the role holds. Words for every power of an
    // app's own that a role holds, and for no other: nobody signs for a
    // power they cannot read.
    for (role, power, _) in &limits {
        if !roles.is_empty() && !app_powers.iter().any(|(name, held)| name == role && held.contains(power)) {
            say(&mut problems, place("who_may", &format!("limits.{role}.{power}")), format!("limits how {role} uses {power}, which the roles block does not give that role."));
        }
    }
    let mut held_powers: Vec<&String> = app_powers.iter().flat_map(|(_, held)| held.iter()).collect();
    held_powers.sort();
    held_powers.dedup();
    for (power, _) in &says {
        if !roles.is_empty() && !held_powers.contains(&power) {
            say(&mut problems, place("roles", &format!("says.{power}")), "gives words for a power no role holds.");
        }
    }
    for power in held_powers {
        let key = format!("says.{power}");
        if !says.iter().any(|(have, _)| have == power) && asked(&key) && asked("says") {
            say(&mut problems, place("roles", &key), format!("is missing. A role holds {power}, so say in words what it lets someone do: one line, at most {MAX_SAYS} characters. It is shown wherever the agreement is read."));
        }
    }
    for ((role, can), (_, apps)) in roles.iter().zip(&app_powers) {
        if can.iter().all(|may| may.open_to_an_ai()) && apps.iter().all(|power| open_to_ais.contains(power)) {
            for power in apps {
                let key = format!("how.{role}.{power}");
                if !hows.iter().any(|(r, p, _)| r == role && p == power) && asked(&key) && asked("how") && asked(&format!("how.{role}")) {
                    say(&mut problems, place("who_may", &key), format!("is missing. An AI can be given the role {role}, so say how {power} is held: {HOW_CHOICES}."));
                }
            }
        }
    }
    if added.is_none() && asked("added") {
        say(&mut problems, place("keeping", "added"), format!("is missing. Say what becomes of what a person added to the team when they leave or are removed: {ADDED_CHOICES}."));
    }
    if received.is_none() && asked("received") {
        say(&mut problems, place("keeping", "received"), format!("is missing. Say whether someone who leaves or is removed may keep what others added and they already have: {RIGHTS_CHOICES}."));
    }
    if when_ended.is_none() && asked("when_ended") {
        say(&mut problems, place("keeping", "when_ended"), format!("is missing. Say whether people may keep what they have of the team's when the team ends: {RIGHTS_CHOICES}."));
    }
    if keep_days.is_none() && asked("keep_days") {
        say(&mut problems, place("keeping", "keep_days"), "is missing. Say how long the team's data is kept: a whole number of days, 1 to 36500, or \"no_limit\".");
    }

    // A team's agreement can change without every member signing the new
    // text, so it never says who a member signs for.
    if !agreement.signs_for().is_empty() {
        say(&mut problems, "the parties block".to_string(), "says a person signs for someone else. A team's agreement names its people as themselves.");
    }
    // The people who start the team: each a person, each in one or more
    // roles the agreement has.
    let mut founders: Founders = Vec::new();
    for (role, holders) in agreement.roles() {
        if !roles.is_empty() && !roles.iter().any(|(name, _)| name == role) {
            say(&mut problems, format!("the parties block, role {role}"), "is not a role the roles block names.");
        }
        for holder in holders {
            match holder {
                Party::Person(did) => match founders.iter_mut().find(|(have, _)| have == did) {
                    Some((_, held)) if held.contains(role) => {}
                    Some((_, held)) => {
                        held.push(role.clone());
                        held.sort();
                    }
                    None => founders.push((did.clone(), vec![role.clone()])),
                },
                Party::Team(_) => say(&mut problems, format!("the parties block, role {role}"), "names a team. A team is started by people."),
                Party::Open(label) => say(&mut problems, format!("the parties block, role {role}"), format!("is held open for \"{label}\". A team is started by the people it names; anyone else is invited once it exists.")),
            }
        }
    }
    // The keys of the people who start the team. That everyone's are there
    // is asked where the team is made ([`crate::found`]): an agreement still
    // being written may wait for some.
    match crate::keys::keys_named(document) {
        Err((of, why)) => say(&mut problems, place("roles", &format!("keys{of}")), why),
        Ok(named) => {
            if !named.is_empty() && agreement.replaces.is_some() {
                say(&mut problems, place("roles", "keys"), "is for the agreement a team starts with. A later version does not hold them: whoever joins names theirs with their own signature.");
            }
            for (did, _) in named.iter().filter(|(did, _)| !founders.iter().any(|(have, _)| have == did)) {
                say(&mut problems, place("roles", &format!("keys.{did}")), "are the keys of someone who does not start the team.");
            }
        }
    }
    // A role called by another name is one of this agreement's, was called
    // what no role of it is called now, and there was a version before.
    for (now, before) in &was {
        let at = place("roles", &format!("was.{now}"));
        if !roles.iter().any(|(name, _)| name == now) {
            say(&mut problems, at, "is not a role the agreement has.");
        } else if !is_role_name(now) {
            say(&mut problems, at, "is not a name a role is given anew: 1 to 40 of a to z, 0 to 9 and _, a letter first, and not every_person.");
        } else if roles.iter().any(|(name, _)| name == before) {
            say(&mut problems, at, format!("says the role was called {before}, which is still the name of a role."));
        } else if was.iter().filter(|(_, other)| other == before).count() > 1 {
            say(&mut problems, at, format!("says the role was called {before}, and so does another role."));
        } else if agreement.replaces.is_none() {
            say(&mut problems, at, "is said of a version before, and this agreement replaces none.");
        }
    }
    // Checked here, whichever block came first.
    if let Some(role) = leave_notice.as_ref().and_then(|notice| notice.roles.iter().find(|role| !roles.iter().any(|(name, _)| name == *role))) {
        say(&mut problems, place("who_may", "leave_notice"), format!("names the role \"{role}\", which the agreement does not have."));
    }
    if founders.len() > MAX_MEMBERS {
        say(&mut problems, "the parties block", format!("names more than {MAX_MEMBERS} people."));
    }
    if rest_takes_over.is_some() && !matches!(if_someone_cannot_act, Some(IfSomeoneCannotAct::TheOthers { .. }) | None) {
        say(&mut problems, place("who_may", "if_nobody_is_left"), "is said beside a person named to take over, or beside \"nobody_yet\". The agreement names one way: say the others replace someone who cannot act, and that the rest of the team do when nobody is left who could.");
    }
    if let Some(IfSomeoneCannotAct::Named { who, .. }) = &if_someone_cannot_act {
        if founders.iter().any(|(did, held)| did == who && roles.iter().any(|(name, may)| held.contains(name) && may.contains(&May::ChangeAgreement))) {
            say(&mut problems, "if_someone_cannot_act.named", "is one of the people who may change the agreement. Name someone else to take over.");
        }
    }
    let can_change = founders.iter().filter(|(_, held)| roles.iter().any(|(name, may)| held.contains(name) && may.contains(&May::ChangeAgreement))).count();
    if if_someone_cannot_act == Some(IfSomeoneCannotAct::NobodyYet) && can_change > 1 {
        say(&mut problems, place("who_may", "if_someone_cannot_act"), format!("is \"nobody_yet\", and {can_change} of the people who start the team may change its agreement. That is an answer only while one person may. Say who takes over: the others, or a person named."));
    }
    // The others replace someone by the count for removing them: so some
    // role must be able to remove, or nobody could ever begin it.
    if matches!(if_someone_cannot_act, Some(IfSomeoneCannotAct::TheOthers { .. })) && !roles.is_empty() && !roles.iter().any(|(_, may)| may.contains(&May::RemoveMember)) {
        say(&mut problems, place("who_may", "if_someone_cannot_act"), "says the others replace someone who cannot act, counted as removing them is, and no role here may remove a member. Give a role remove_member, or name a person to take over.");
    } else if matches!(if_someone_cannot_act, Some(IfSomeoneCannotAct::TheOthers { .. })) {
        // And whoever may change the agreement must be someone a
        // remover could remove: a role that may remove holds everything
        // theirs does. Whether such a person is in the team on the day
        // is the team's to see to.
        let within = |role: &str, other: &str| {
            let of = |name: &str| (roles.iter().find(|(have, _)| have == name).map(|(_, may)| may.clone()).unwrap_or_default(), app_powers.iter().find(|(have, _)| have == name).map(|(_, may)| may.clone()).unwrap_or_default());
            let ((may, apps), (their_may, their_apps)) = (of(role), of(other));
            may.iter().all(|m| their_may.contains(m)) && apps.iter().all(|m| their_apps.contains(m))
        };
        for (role, _) in roles.iter().filter(|(_, may)| may.contains(&May::ChangeAgreement)) {
            if !roles.iter().any(|(remover, may)| may.contains(&May::RemoveMember) && within(role, remover)) {
                say(&mut problems, place("who_may", "if_someone_cannot_act"), format!("says the others replace someone who cannot act, counted as removing them is, and nobody could remove a holder of the role {role}: no role that may remove a member holds everything it does. Give such a role remove_member and the rest, or name a person to take over."));
            }
        }
    }
    let (Some(if_someone_cannot_act), Some(added), Some(received), Some(when_ended), Some(keep_days), Some(pause_ais), true) = (if_someone_cannot_act, added, received, when_ended, keep_days, pause_ais, problems.is_empty()) else {
        return Err(problems);
    };
    pause_for.sort_by(|a, b| a.0.cmp(&b.0));
    hows.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    says.sort();
    limits.sort();
    let rules = Rules { hash: agreement.hash.clone(), title: agreement.title.clone(), other: other_of(document), beside: beside_of(document), is_a, page, about, was, terms, holders, join, join_open, life, later: Vec::new(), roles, app_powers, open_to_ais, needed, paths, a_new_agreement_needs_everyone, if_someone_cannot_act, rest_takes_over, objection, removal_notice, tie_breaker, team_ends, leave_notice, who_can_be, lengths, added, received, removed, when_ended, keep_days, pause: Pause { ais: pause_ais, tools: pause_tools, for_tools: pause_for }, says, limits, how: hows };
    let mut rules = rules;
    if rules.a_new_agreement_needs_everyone && !rules.everyone_can_be_removed() {
        return Err(vec![Problem { at: "who_may.a_new_agreement_needs".into(), says: NOT_REMOVABLE.into() }]);
    }
    if matches!(rules.objection, Objection::Stops { .. }) && !rules.everyone_can_be_removed() {
        return Err(vec![Problem { at: "who_may.objection".into(), says: STOPS_NOT_REMOVABLE.into() }]);
    }
    if rules.life.iter().any(|(_, life)| matches!(life.ends, Some(End { then: Then::Objection(Objection::Stops { .. }), .. }))) && !rules.everyone_can_be_removed() {
        return Err(vec![Problem { at: "who_may.life.objection".into(), says: STOPS_NOT_REMOVABLE.into() }]);
    }
    if let Some((stages, at)) = later_written {
        let mut problems = Vec::new();
        match stages.as_array().filter(|list| !list.is_empty() && list.len() <= MAX_LATER) {
            None => say(&mut problems, &at, format!("must be a list of 1 to {MAX_LATER} later stages, each {LATER_SHAPE}.")),
            Some(list) => {
                for (n, stage) in list.iter().enumerate() {
                    match later_of(document, stage, &rules) {
                        Ok(stage) if rules.later.iter().any(|have| have.id == stage.id) => say(&mut problems, format!("{at}[{n}].id"), "is the name of another stage too. Each has its own."),
                        Ok(stage) => {
                            // The stages run one way, in the order listed.
                            let listed = &rules.later;
                            let confirming: Vec<&String> = match &stage.when {
                                When::Confirmed { by: WhoMayPause::Named { roles, .. }, .. } => roles.iter().collect(),
                                _ => Vec::new(),
                            };
                            if let Some(role) = confirming.into_iter().find(|role| !std::iter::once(&rules).chain(listed.iter().map(|earlier| &earlier.then)).all(|held| held.may(role).contains(&May::ChangeAgreement))) {
                                // Confirming brings new rules: a role that does it may change the agreement, so it is given as such a role is.
                                say(&mut problems, format!("{at}[{n}].when.confirmed_by"), format!("names the role {role}, which may not change the agreement until then. A role that confirms a stage is one that may change the agreement, from the start and under every stage listed before it; or name the people themselves."));
                            } else if let Some(role) = listed.iter().flat_map(|earlier| earlier.then.roles.iter()).map(|(role, _)| role).find(|role| !stage.then.has_role(role)) {
                                say(&mut problems, format!("{at}[{n}]"), format!("has no role called {role}, which a stage listed before it has. A stage keeps every role of those before it."));
                            } else if matches!(stage.when, When::From(moment) if listed.iter().any(|earlier| matches!(earlier.when, When::From(before) if before >= moment))) {
                                say(&mut problems, format!("{at}[{n}].when.from"), "is not after the date of a stage listed before it. List the stages in the order they come.");
                            } else if matches!(stage.when, When::People(count) if listed.iter().any(|earlier| matches!(earlier.when, When::People(before) if before >= count))) {
                                say(&mut problems, format!("{at}[{n}].when.people"), "is not more than the number of a stage listed before it. List the stages in the order they come.");
                            } else if let Some((_, before)) = rules.was.iter().find(|(_, before)| stage.then.has_role(before)) {
                                say(&mut problems, format!("{at}[{n}]"), format!("has a role called {before}, which is what this version says another role was called."));
                            } else if !stage.then.was.is_empty() {
                                say(&mut problems, format!("{at}[{n}]"), "calls a role by another name (roles.custom.was). A stage keeps the names of the agreement it is in.");
                            } else {
                                rules.later.push(stage);
                            }
                        }
                        Err(why) => say(&mut problems, format!("{at}[{n}]"), why),
                    }
                }
            }
        }
        if problems.is_empty() {
            let each: Vec<&Rules> = std::iter::once(&rules).chain(comes_by_itself(rules.later.iter()).map(|stage| &stage.then)).collect();
            if let Some(role) = each.iter().enumerate().find_map(|(n, held)| held.kept_empty_by(&rules.later[n..], May::AddMember, held.join_open.iter())) {
                say(&mut problems, &at, format!("gives the role {role} something nobody who may add a member may do, before or after: so nobody could open a link that anyone joins through with that role. Give a role that adds members everything {role} can do from then on, or let people ask to join instead."));
            }
            if let Some(role) = each.iter().enumerate().find_map(|(n, held)| held.kept_empty_by(&rules.later[n..], held.fills_with(), held.roles.iter().map(|(role, _)| role))) {
                say(&mut problems, &at, format!("gives the role {role} something nobody who could give that role may do, before or after: so nobody could be given it until then. Give a role that says who holds a role, or adds members where none does, everything {role} can do from then on."));
            }
        }
        if !problems.is_empty() {
            return Err(problems);
        }
    }
    Ok((rules, founders))
}

const LATER_SHAPE: &str = "{\"id\": a name, \"when\": what brings it into force, \"says\": the same in words, \"blocks\": the roles, who_may and keeping blocks that hold from then on, then any clauses that come with it}, and where it says so \"first\": {\"role\": a role, \"at_least\": how many people hold it first} and \"comes\": \"ask\"";

/// The stages that can come before the team signs another version: those
/// up to the first that asks it to.
pub(crate) fn comes_by_itself<'a>(stages: impl Iterator<Item = &'a Later>) -> impl Iterator<Item = &'a Later> {
    stages.take_while(|stage| !stage.asks)
}

impl Later {
    /// Whether two stages are one in all but the rules they bring, which
    /// carry the hash of the version they are read from. Every part is
    /// named, so that a part added later is not forgotten here.
    fn same_but_for_its_rules(&self, other: &Later) -> bool {
        let Later { id, when, first, asks, words, says, then: _ } = self;
        *id == other.id && *when == other.when && *first == other.first && *asks == other.asks && *words == other.words && *says == other.says
    }
}
const WHEN_SHAPE: &str = "{\"from\": a moment in milliseconds since 1970}, {\"people\": how many people the team has by then}, or {\"confirmed_by\": who confirms it has happened, \"needed\": how many of them}";

/// Reads one later stage of `document`, whose rules as they start are
/// `base`: the document is read again with the stage's three blocks in
/// place of its own, so a stage is checked by everything a team's
/// agreement is checked by.
fn later_of(document: &Value, stage: &Value, base: &Rules) -> Result<Later, String> {
    let stage = stage.as_object().filter(|stage| stage.keys().all(|key| ["id", "when", "says", "blocks", "first", "comes"].contains(&key.as_str()))).ok_or(format!("must be {LATER_SHAPE}, and nothing else."))?;
    let id = stage.get("id").and_then(Value::as_str).filter(|id| (1..=40).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')).ok_or("needs a name: \"id\", 1 to 40 of a to z, 0 to 9 and _.")?.to_string();
    let says = stage.get("says").and_then(Value::as_str).filter(|text| !text.trim().is_empty() && format::text_problem(text, MAX_STAGE_SAYS, false).is_none()).ok_or(format!("must say in words what happens and what then holds: \"says\", one line, at most {MAX_STAGE_SAYS} characters."))?.to_string();
    let when = stage.get("when").and_then(Value::as_object).ok_or(format!("must say what brings it into force: \"when\" is {WHEN_SHAPE}."))?;
    let when = match (when.get("from"), when.get("people"), when.get("confirmed_by")) {
        (Some(moment), None, None) if when.len() == 1 => When::From(moment.as_u64().filter(|ms| (1..=MAX_MOMENT).contains(ms)).ok_or("when.from must be a moment in milliseconds since 1970.")?),
        (None, Some(count), None) if when.len() == 1 => When::People(count.as_u64().filter(|n| (2..=MAX_MEMBERS as u64).contains(n)).ok_or(format!("when.people must be a whole number from 2 to {MAX_MEMBERS}."))? as u32),
        (None, None, Some(who)) if when.len() == 2 && when.contains_key("needed") => {
            let by = who_may_pause(who).ok_or(format!("when.confirmed_by must say who confirms it: {PAUSE_CHOICES}."))?;
            if let WhoMayPause::Named { roles, .. } = &by {
                if let Some(role) = roles.iter().find(|role| !base.has_role(role)) {
                    return Err(format!("when.confirmed_by names the role {role}, which the agreement does not have."));
                }
            }
            let needed = when.get("needed").and_then(needed_of).ok_or("when.needed must be how many of them confirm: a whole number from 1, \"all\", or a share (\"more_than_half\", \"two_thirds\", \"three_quarters\").")?;
            // With people alone named, more than there are of them could
            // never be reached.
            if let (WhoMayPause::Named { roles, people }, Needed::Count(count)) = (&by, needed) {
                if roles.is_empty() && count as usize > people.len() {
                    return Err(format!("when.needed is {count}, and only {} can confirm it. Name more people, a role, or a smaller number.", people.len()));
                }
            }
            When::Confirmed { by, needed }
        }
        _ => return Err(format!("when must be one of: {WHEN_SHAPE}.")),
    };
    let asks = match stage.get("comes") {
        None => false,
        Some(comes) if comes == "ask" => true,
        Some(_) => return Err("comes is \"ask\", for a stage the team is asked about, or left out.".into()),
    };
    let first = stage.get("first").map(|first| -> Result<(String, u32), String> {
        let shape = || format!("first must be {{\"role\": a role, \"at_least\": 1 to {MAX_MEMBERS}}}: how many people hold that role before the stage comes.");
        let first = first.as_object().filter(|first| first.len() == 2).ok_or_else(shape)?;
        let role = first.get("role").and_then(Value::as_str).ok_or_else(shape)?;
        let at_least = first.get("at_least").and_then(Value::as_u64).filter(|n| (1..=MAX_MEMBERS as u64).contains(n)).ok_or_else(shape)? as u32;
        // Nobody can hold a role there is not yet.
        if !base.has_role(role) {
            return Err(format!("first names the role {role}, which the agreement does not start with, so nobody could hold it before the stage comes."));
        }
        Ok((role.to_string(), at_least))
    }).transpose()?;
    let blocks = stage.get("blocks").and_then(Value::as_array).ok_or("must carry the blocks that hold from then on: the roles, who_may and keeping blocks, each once.")?;
    let kind = |block: &Value| block.get("block").and_then(Value::as_str).unwrap_or("").to_string();
    let mut kinds: Vec<String> = blocks.iter().take(3).map(kind).collect();
    kinds.sort();
    let clauses = blocks.get(3..).unwrap_or_default();
    if kinds != ["keeping", "roles", "who_may"] || clauses.iter().any(|block| kind(block) != "clause") {
        return Err("must carry the roles, who_may and keeping blocks that hold from then on, each once, then any clauses that come with it, and no other block.".into());
    }
    if clauses.iter().any(|block| block.as_object().is_none_or(|block| block.keys().any(|key| !["block", "heading", "text"].contains(&key.as_str())))) {
        return Err("has a clause with more than a heading and its text.".into());
    }
    let words = clauses.iter().map(|block| StageWords { heading: block.get("heading").and_then(Value::as_str).map(String::from), text: block.get("text").and_then(Value::as_str).unwrap_or_default().to_string() }).collect();
    if blocks.iter().any(|block| block.get("custom").and_then(|custom| custom.get("later")).is_some()) {
        return Err("has later stages of its own. The agreement's stages are all listed in one place.".into());
    }
    if blocks.iter().any(|block| block.get("custom").is_some_and(|custom| ["page", "about", "keys"].iter().any(|key| custom.get(key).is_some()))) {
        return Err("states the order of the page, what a role is there for, or people's keys. Those are said once, for the whole agreement.".into());
    }
    let mut then = document.clone();
    for block in then.get_mut("blocks").and_then(Value::as_array_mut).into_iter().flatten() {
        // Only its rule blocks stand in for the agreement's. Every signed clause stays as it is.
        if let Some(stated) = blocks.iter().take(3).find(|stated| kind(stated) == kind(block)) {
            *block = stated.clone();
        }
    }
    // Its words are checked as the agreement's own, beside them.
    if let Some(all) = then.get_mut("blocks").and_then(Value::as_array_mut) {
        all.extend(clauses.iter().cloned());
    }
    let (mut then, _) = rules(&then).map_err(|problems| format!("does not read as a team's rules: {}", problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" ")))?;
    then.hash = base.hash.clone();
    if !then.life.is_empty() {
        return Err("states a life for a rule (who_may.custom.life). A stage brings a whole set of rules and states none.".into());
    }
    // Another look is asked of the whole agreement, whatever stage of it is in force.
    then.life = base.life.iter().filter(|(_, life)| life.another_look.is_some()).map(|(rule, life)| (rule.clone(), Life { ends: None, another_look: life.another_look.clone() })).collect();
    // Said once, for the whole agreement, they hold under every stage of it.
    then.page = base.page.clone();
    then.about = base.about.clone();
    // What the team calls itself holds on too, where the stage says no other word.
    then.is_a = then.is_a.or_else(|| base.is_a.clone());
    // Everyone keeps the roles they hold: a stage may add a role, never
    // drop one.
    if let Some((role, _)) = base.roles.iter().find(|(role, _)| !then.has_role(role)) {
        return Err(format!("has no role called {role}. A later stage keeps every role the agreement starts with, so nobody is left holding nothing."));
    }
    // Whoever may change the agreement under the first rules still may: a stage never leaves
    // the team with nobody who can change its agreement.
    if !base.roles.iter().any(|(role, may)| may.contains(&May::ChangeAgreement) && then.may(role).contains(&May::ChangeAgreement)) {
        return Err("takes changing the agreement away from every role that starts with it. At least one of them keeps it, so someone can always change the agreement.".into());
    }
    if then.a_new_agreement_needs_everyone && !then.everyone_can_be_removed() {
        return Err(NOT_REMOVABLE.into());
    }
    if matches!(then.objection, Objection::Stops { .. }) && !then.everyone_can_be_removed() {
        return Err(STOPS_NOT_REMOVABLE.into());
    }
    if let Some((role, at_least)) = &first {
        if let Some(most) = [base.holders(role), then.holders(role)].into_iter().flatten().filter_map(|holders| holders.at_most).min().filter(|most| most < at_least) {
            return Err(format!("waits for {at_least} people with the role {role}, which has room for {most}."));
        }
    }
    Ok(Later { id, when, first, asks, words, says, then })
}

const STOPS_NOT_REMOVABLE: &str = "says a change is not made while an objection stands, while some role could be held by a person nobody may remove: that person could stop every change for good. Give a role that may remove members every power the other roles hold, or say how long an objection holds a change instead. Where removing a member is counted by steps, every step counts the holders of a role, none is of people who confirm, and one step is of a role that holds every power the other roles hold.";
const NOT_REMOVABLE: &str = "asks every person to sign a new version of the agreement while some role could be held by a person nobody may remove. Give a role that may remove members every power the other roles hold, so that someone who never answers can be removed. Where removing a member is counted by steps, every step counts the holders of a role, none is of people who confirm, and one step is of a role that holds every power the other roles hold.";

/// The agreement of a group with no setup: one role, `member`, held by
/// everyone, who may each invite, read and contribute. Two members remove
/// a third; everyone signs to change the agreement or end the group; a
/// member who cannot be reached is replaced by the others after 30 days;
/// any member can pause an AI, or a tool the group uses.
/// Someone who leaves keeps a copy of what they added and what they had
/// received, and the group keeps what they added. Every answer a team's
/// agreement gives is written out in it, like any other. For an app that
/// wants "these people, together" and nothing more. `app_powers` are the
/// app's own, given to every member: each with what it lets someone do,
/// in words.
///
/// Before anyone signs it, each person's keys go in with
/// [`crate::name_keys`].
///
/// `made_at` and `open_until` are moments as an agreement writes them
/// (`2027-01-05T09:00:00Z`).
pub fn group_agreement(title: &str, people: &[String], made_at: &str, open_until: &str, app_powers: &[(String, String)]) -> Value {
    let mut may: Vec<Value> = ["add_member", "remove_member", "change_agreement", "end_team", "read", "contribute"].iter().map(|m| Value::from(*m)).collect();
    may.extend(app_powers.iter().map(|(power, _)| Value::from(power.as_str())));
    let mut roles = serde_json::json!({ "roles": { "member": may } });
    if !app_powers.is_empty() {
        roles["says"] = app_powers.iter().map(|(power, words)| (power.clone(), Value::from(words.as_str()))).collect::<serde_json::Map<String, Value>>().into();
    }
    let (pause, pause_says) = if app_powers.is_empty() {
        (serde_json::json!({ "ais": "every_person" }), "Any member can pause an AI that is in the group.")
    } else {
        (serde_json::json!({ "ais": "every_person", "tools": "every_person" }), "Any member can pause an AI that is in the group, or a tool the group uses.")
    };
    serde_json::json!({
        "format": format::FORMAT,
        "title": title,
        "made_by": people.first(),
        "made_at": made_at,
        "open_until": open_until,
        "blocks": [
            { "block": "parties", "roles": { "member": people } },
            { "block": "roles", "text": "Everyone in the group is a member. Any member can invite someone, and everyone can read and add to what the group shares.", "custom": roles },
            { "block": "who_may", "text": format!("Any one member can invite someone. Two members together can remove a third. Changing this agreement in any way, or ending the group, takes every member. When a member cannot be reached, two of the others can replace them after 30 days. {pause_says}"),
              "custom": { "needed": { "add_member": 1, "remove_member": 2, "change_agreement": "all", "end_team": "all", "tighten": "all" }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "pause": pause } },
            { "block": "keeping", "text": "What someone added stays with the group when they leave or are removed, and they may keep and use a copy of it. They keep whatever they had already received. If the group ends, everyone keeps what they have. Nothing is deleted after a set time.",
              "custom": { "added": "team_keeps_and_copy", "received": "keep", "when_ended": "keep", "keep_days": "no_limit" } }
        ]
    })
}

fn needed_value(needed: Needed) -> Value {
    match needed {
        Needed::All => Value::from("all"),
        Needed::Count(count) => Value::from(count),
        Needed::Share(share) => Value::from(share.as_str()),
    }
}

fn path_value(path: &Path) -> Value {
    let steps: Vec<Value> = path
        .steps
        .iter()
        .map(|step| match &step.of {
            StepOf::Role(role) => serde_json::json!({ "of": role, "needed": needed_value(step.needed) }),
            StepOf::Confirmed(who) => serde_json::json!({ "confirmed_by": who_value(who), "needed": needed_value(step.needed), "says": step.says.as_deref().unwrap_or_default() }),
        })
        .collect();
    serde_json::json!({ "steps": steps })
}

fn who_value(who: &WhoMayPause) -> Value {
    match who {
        WhoMayPause::EveryPerson => Value::from("every_person"),
        WhoMayPause::Named { roles, people } => {
            let mut named = Map::new();
            if !roles.is_empty() {
                named.insert("roles".into(), Value::from(roles.clone()));
            }
            if !people.is_empty() {
                named.insert("people".into(), Value::from(people.clone()));
            }
            Value::Object(named)
        }
    }
}

fn how_value(how: &How) -> Value {
    match how {
        How::Do => Value::from("do"),
        How::Ask(ask) => serde_json::json!({
            "ask": if ask.everyone { "everyone" } else { "ais" },
            "yes_from": ask.yes_from,
            "needed": needed_value(ask.needed),
            "those_who_answer": match ask.those_who_answer { ThoseWhoAnswer::May => "may", ThoseWhoAnswer::AtMostOne => "at_most_one", ThoseWhoAnswer::MayNot => "may_not" },
            "waits_hours": ask.waits_hours,
            "standing_yes": match ask.standing_yes_hours { Some(hours) => serde_json::json!({ "up_to_hours": hours }), None => Value::from("no") },
            "emergency": if ask.emergency { "one_who_may_change_alone" } else { "no" },
        }),
    }
}

/// A role and one of its powers of an app's own, each with a value: as
/// `{ role: { power: value } }`.
fn by_role_and_power<'a>(entries: impl Iterator<Item = (&'a String, &'a String, Value)>) -> Value {
    let mut by_role = Map::new();
    for (role, power, value) in entries {
        if let Some(powers) = by_role.entry(role.clone()).or_insert_with(|| Value::Object(Map::new())).as_object_mut() {
            powers.insert(power.clone(), value);
        }
    }
    Value::Object(by_role)
}

impl Rules {
    /// States how many must sign a kind of change (`add_member`, ...,
    /// or `tighten`), or with `None` states nothing for it. For a program
    /// that changes a team's rules and writes them out again with
    /// [`Rules::blocks`]; [`rules`] decides whether what was written
    /// reads.
    pub fn set_needed(&mut self, kind: &str, needed: Option<Needed>) {
        self.needed.retain(|(key, _)| key != kind);
        self.paths.retain(|(key, _)| key != kind);
        if let Some(needed) = needed {
            self.needed.push((kind.to_string(), needed));
        }
    }

    /// States the steps a kind of change is counted by, in place of any
    /// one count for it, or with `None` states nothing for it. As with
    /// [`Rules::set_needed`], [`rules`] decides whether what was written
    /// reads.
    pub fn set_path(&mut self, kind: &str, path: Option<Path>) {
        self.needed.retain(|(key, _)| key != kind);
        self.paths.retain(|(key, _)| key != kind);
        if let Some(path) = path {
            self.paths.push((kind.to_string(), path));
            self.paths.sort_by(|a, b| a.0.cmp(&b.0));
        }
    }

    /// Every count the agreement states, by kind of change.
    pub fn all_needed(&self) -> &[(String, Needed)] {
        &self.needed
    }

    /// These rules written out as the three blocks of a team's agreement
    /// (`roles`, `who_may`, `keeping`), with every answer in `custom`:
    /// what [`rules`] reads back as the same rules. `text` gives each
    /// block's words, from the rules it states and the block's name; it
    /// is asked for the blocks of each later stage too, with that
    /// stage's rules.
    ///
    /// So a program holds a team's rules, changes them, and writes a new
    /// version of the agreement without knowing how any answer is
    /// spelled. It starts from [`Rules::for_the_next_version`]. The words are the program's own: this library reads only
    /// `custom`, so whoever shows an agreement should make its words
    /// from the rules, never trust the words beside them.
    pub fn blocks(&self, text: &dyn Fn(&Rules, &str) -> String) -> Vec<Value> {
        let mut roles = Map::new();
        for (role, may) in &self.roles {
            let mut list: Vec<Value> = may.iter().map(|may| Value::from(may.as_str())).collect();
            list.extend(self.app_may(role).iter().map(|power| Value::from(power.as_str())));
            roles.insert(role.clone(), Value::from(list));
        }
        let mut roles_custom = Map::new();
        roles_custom.insert("roles".into(), Value::Object(roles));
        if let Some(word) = &self.is_a {
            roles_custom.insert("is".into(), Value::from(word.as_str()));
        }
        if !self.was.is_empty() {
            roles_custom.insert("was".into(), Value::Object(self.was.iter().map(|(now, before)| (now.clone(), Value::from(before.as_str()))).collect()));
        }
        if !self.page.is_empty() {
            roles_custom.insert("page".into(), Value::from(self.page.clone()));
        }
        if !self.about.is_empty() {
            roles_custom.insert("about".into(), Value::Object(self.about.iter().map(|(role, text)| (role.clone(), Value::from(text.as_str()))).collect()));
        }
        if !self.open_to_ais.is_empty() {
            roles_custom.insert("open_to_ais".into(), Value::from(self.open_to_ais.clone()));
        }
        if !self.terms.is_empty() {
            let written = |term: &Term| {
                let mut out = Map::new();
                match term.length {
                    TermLength::Days(days) => out.insert("days".into(), Value::from(days)),
                    TermLength::Until(until) => out.insert("until".into(), Value::from(until)),
                };
                if term.lapses {
                    out.insert("at_end".into(), Value::from("lapses"));
                }
                Value::Object(out)
            };
            roles_custom.insert("terms".into(), Value::Object(self.terms.iter().map(|(role, term)| (role.clone(), written(term))).collect()));
        }
        if !self.holders.is_empty() {
            let written = |holders: &Holders| {
                let mut out = Map::new();
                if let Some(least) = holders.at_least {
                    out.insert("at_least".into(), Value::from(least));
                }
                if let Some(most) = holders.at_most {
                    out.insert("at_most".into(), Value::from(most));
                }
                Value::Object(out)
            };
            roles_custom.insert("holders".into(), Value::Object(self.holders.iter().map(|(role, holders)| (role.clone(), written(holders))).collect()));
        }
        if !self.says.is_empty() {
            roles_custom.insert("says".into(), Value::Object(self.says.iter().map(|(power, words)| (power.clone(), Value::from(words.as_str()))).collect()));
        }

        let mut who_may = Map::new();
        who_may.insert("needed".into(), Value::Object(self.needed.iter().map(|(kind, needed)| (kind.clone(), needed_value(*needed))).chain(self.paths.iter().map(|(kind, path)| (kind.clone(), path_value(path)))).collect()));
        if self.a_new_agreement_needs_everyone {
            who_may.insert("a_new_agreement_needs".into(), Value::from("every_person"));
        }
        who_may.insert(
            "if_someone_cannot_act".into(),
            match &self.if_someone_cannot_act {
                IfSomeoneCannotAct::TheOthers { days } => serde_json::json!({ "the_others": "remove_count", "after_days": days }),
                IfSomeoneCannotAct::Named { who, phrase_key, days } => with_phrase_key(serde_json::json!({ "named": who, "after_days": days }), phrase_key),
                IfSomeoneCannotAct::NobodyYet => Value::from("nobody_yet"),
            },
        );
        if let Some((needed, days)) = &self.rest_takes_over {
            let the_rest = match needed {
                Needed::Share(share) => Value::from(share.as_str()),
                _ => Value::from("all"),
            };
            who_may.insert("if_nobody_is_left".into(), serde_json::json!({ "the_rest": the_rest, "after_days": days }));
        }
        if let Some(let_in) = &self.join {
            let mut join = serde_json::json!({ "by_link": true, "let_in": let_in });
            if let Some(role) = &self.join_open {
                join["anyone_as"] = Value::from(role.as_str());
            }
            who_may.insert("join".into(), join);
        }
        if !self.life.is_empty() {
            let written = |life: &Life| {
                let mut entry = Map::new();
                if let Some(ends) = &life.ends {
                    let then = match ends.then {
                        Then::Needed(needed) => needed_value(needed),
                        Then::Objection(objection) => objection_value(objection),
                    };
                    entry.insert("ends".into(), serde_json::json!({ "at": ends.at, "then": then }));
                }
                if let Some(look) = &life.another_look {
                    let from = look.from.as_deref().unwrap_or("every_person");
                    entry.insert(
                        "another_look".into(),
                        match look.needed {
                            Asking::Needed(needed) => serde_json::json!({ "from": from, "needed": needed_value(needed) }),
                            Asking::OneIn(parts) => serde_json::json!({ "from": from, "one_in": parts }),
                        },
                    );
                }
                Value::Object(entry)
            };
            who_may.insert("life".into(), Value::Object(self.life.iter().map(|(rule, life)| (rule.clone(), written(life))).collect()));
        }
        if let Some(days) = self.removal_notice {
            who_may.insert("removal_notice_days".into(), serde_json::json!(days));
        }
        if let Some(notice) = &self.leave_notice {
            let mut stated = serde_json::Map::new();
            stated.insert("days".into(), serde_json::json!(notice.days));
            if !notice.roles.is_empty() {
                stated.insert("roles".into(), serde_json::json!(notice.roles));
            }
            who_may.insert("leave_notice".into(), Value::Object(stated));
        }
        if let Some(who_can_be) = &self.who_can_be {
            let mut stated = serde_json::Map::new();
            stated.insert("says".into(), Value::from(who_can_be.says.as_str()));
            if let Some(months) = who_can_be.again_every_months {
                stated.insert("again_every_months".into(), serde_json::json!(months));
            }
            who_may.insert("who_can_be".into(), Value::Object(stated));
        }
        if self.lengths != Lengths::default() {
            let stated: serde_json::Map<String, Value> = LENGTHS.iter().filter_map(|length| Some((length.name.to_string(), serde_json::json!(self.lengths.stated(length.name)?)))).collect();
            who_may.insert("lengths".into(), Value::Object(stated));
        }
        if self.team_ends != TeamEnds::default() {
            let mut ends = serde_json::Map::new();
            if let Some(on) = self.team_ends.on {
                ends.insert("on".into(), serde_json::json!(on));
            }
            if let Some((people, days)) = self.team_ends.below {
                ends.insert("below".into(), serde_json::json!(people));
                ends.insert("after_days".into(), serde_json::json!(days));
            }
            who_may.insert("team_ends".into(), Value::Object(ends));
        }
        if let Some(tie) = &self.tie_breaker {
            who_may.insert("tie_breaker".into(), with_phrase_key(serde_json::json!({ "who": tie.who, "after_days": tie.after_days }), &tie.phrase_key));
        }
        match self.objection {
            Objection::Said => {}
            Objection::Holds { notice_days, holds_days } => {
                who_may.insert("objection".into(), serde_json::json!({ "notice_days": notice_days, "holds_days": holds_days }));
            }
            Objection::Stops { notice_days } => {
                who_may.insert("objection".into(), serde_json::json!({ "notice_days": notice_days, "stops": true }));
            }
        }
        let mut pause = Map::new();
        pause.insert("ais".into(), who_value(&self.pause.ais));
        if let Some(tools) = &self.pause.tools {
            pause.insert("tools".into(), who_value(tools));
        }
        if !self.pause.for_tools.is_empty() {
            pause.insert("for".into(), Value::Object(self.pause.for_tools.iter().map(|(tool, who)| (tool.clone(), who_value(who))).collect()));
        }
        who_may.insert("pause".into(), Value::Object(pause));
        if !self.how.is_empty() {
            who_may.insert("how".into(), by_role_and_power(self.how.iter().map(|(role, power, how)| (role, power, how_value(how)))));
        }
        if !self.limits.is_empty() {
            who_may.insert("limits".into(), by_role_and_power(self.limits.iter().map(|(role, power, limits)| (role, power, serde_json::from_str(limits).unwrap_or(Value::Null)))));
        }
        if !self.later.is_empty() {
            let stages: Vec<Value> = self
                .later
                .iter()
                .map(|stage| {
                    let when = match &stage.when {
                        When::From(moment) => serde_json::json!({ "from": moment }),
                        When::People(count) => serde_json::json!({ "people": count }),
                        When::Confirmed { by, needed } => serde_json::json!({ "confirmed_by": who_value(by), "needed": needed_value(*needed) }),
                    };
                    let mut blocks = Rules { page: Vec::new(), about: Vec::new(), life: Vec::new(), is_a: stage.then.is_a.clone().filter(|is| Some(is) != self.is_a.as_ref()), ..stage.then.clone() }.blocks(text);
                    blocks.extend(stage.words.iter().map(|words| {
                        let mut clause = serde_json::json!({ "block": "clause", "text": words.text });
                        if let Some(heading) = &words.heading {
                            clause["heading"] = Value::from(heading.as_str());
                        }
                        clause
                    }));
                    let mut written = serde_json::json!({ "id": stage.id, "when": when, "says": stage.says, "blocks": blocks });
                    if let Some((role, at_least)) = &stage.first {
                        written["first"] = serde_json::json!({ "role": role, "at_least": at_least });
                    }
                    if stage.asks {
                        written["comes"] = Value::from("ask");
                    }
                    written
                })
                .collect();
            who_may.insert("later".into(), Value::from(stages));
        }

        let mut keeping = Map::new();
        keeping.insert("added".into(), Value::from(self.added.as_str()));
        keeping.insert("received".into(), Value::from(self.received.as_str()));
        if let Some((added, received)) = self.removed {
            keeping.insert("removed".into(), serde_json::json!({ "added": added.as_str(), "received": received.as_str() }));
        }
        keeping.insert("when_ended".into(), Value::from(self.when_ended.as_str()));
        keeping.insert("keep_days".into(), self.keep_days.map_or(Value::from("no_limit"), Value::from));

        [("roles", roles_custom), ("who_may", who_may), ("keeping", keeping)].into_iter().map(|(block, custom)| serde_json::json!({ "block": block, "text": text(self, block), "custom": custom })).collect()
    }
}
