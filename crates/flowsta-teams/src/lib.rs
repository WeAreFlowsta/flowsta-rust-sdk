//! Flowsta teams.
//!
//! A team begins with a **founding agreement** (a `flowsta.agreement.v1`
//! document) signed by the people who start it. The agreement names the
//! team's roles and what each may do. Every change after that (someone
//! joins, a role is given, someone is removed, the agreement is replaced)
//! is a signed [`Proposal`] placed in order in the team's **history**. A
//! team's id is the hash of its founding agreement, so it never changes as
//! people come and go.
//!
//! This crate is the one checker of all of it: plain functions over
//! signatures, with no network and no clock of its own. Flowsta Vault, a
//! web server and an app's own network all run the same check and reach
//! the same answer. [`read`] turns a founding agreement and the changes
//! placed since into a [`Record`]: who is a member, with what roles, and
//! which changes did not apply and why.
//!
//! # What the check holds to
//!
//! - **Who may do what is the agreement's, enforced here.** [`rules`]
//!   reads each role's powers from a closed list ([`May`]) and how many
//!   must sign each kind of change: a number, all of them, or a share
//!   (more than half, two thirds, three quarters) of the people who may,
//!   as they are on the day. [`apply`] refuses a change its signers
//!   could not make. Nobody gives, or takes away, a role that may do more
//!   than their own under the rules in force.
//! - **A member holds one or more roles** and may do whatever any of them
//!   allows. A role is given beside the ones held ([`Act::GiveRole`]) and
//!   taken away again ([`Act::TakeRole`]); anyone gives up a role of their
//!   own.
//! - **A team's agreement is never silent.** Nothing that
//!   decides who may do what has a default: how
//!   many must sign each kind of change, what happens when someone who
//!   may change the agreement cannot act, and what becomes of the team's material when someone leaves or
//!   the team ends are all written in the agreement, and [`rules`] refuses
//!   one that leaves an answer out, saying which. Whoever signs it has read
//!   every rule the team runs by.
//! - **Someone can always change the agreement:** a person whose role
//!   may. No role's name is special. The agreement says who takes over
//!   when such a person cannot act: the others, counted as removing that
//!   person is; a person it names; or, while one person alone may change
//!   it, nobody yet ([`IfSomeoneCannotAct`]). No change is applied that
//!   would leave a team that goes on with nobody able to
//!   ([`State::someone_may_change`]). The last such person hands the role
//!   on first, or ends the team. A wait to replace someone ends when they
//!   no longer hold that power, and is finished only by people who hold
//!   the say at that moment.
//! - **An agreement may say what changes later, and when.** Stages
//!   ([`Later`]) are rules everyone signed at the start that come into
//!   force when something happens ([`When`]): a date, read from the
//!   network's time for the change that says it has come
//!   ([`Act::Happened`]); the team reaching a number of people, which
//!   takes effect by itself with the change that brings it there (so
//!   whoever may add a member decides when); or the people the agreement
//!   names confirming something outside the team (people by name, or
//!   roles that may change the agreement). Nobody signs again for
//!   a stage. The stages come in the order the agreement lists them and
//!   no other: one waits for the one before it, and one that never comes
//!   holds back those after it until the team signs a new version
//!   ([`State::to_come`]). A stage can also be one the team is asked
//!   about ([`Later::asks`]): it is due then and changes nothing by
//!   itself. A stage is held to what a new
//!   agreement is held to, and a new version of the agreement starts its
//!   own stages.
//! - **What depends on the agreement's words names the version it was
//!   signed under.** Someone added, a role given, an AI's renewal, the
//!   start of a wait to replace someone and a stage said to have come
//!   each carry the hash of the agreement version, and are refused under
//!   another. A resume carries where the team stood when it was written
//!   ([`State::asks_from`]), so it lifts the pause its signer saw and
//!   nothing later. A later stage of the same version does not change the
//!   hash: its words were in the document that was signed. Removing
//!   someone, taking a role away, ending the team and a pause name no
//!   version: what they do is the same under any, and the signatures
//!   gathered for them count under the version in force when they are
//!   placed.
//! - **Leaving is in the rules from the start,** and the same however
//!   someone goes: whether the team keeps what they added and whether they
//!   may keep a copy ([`Added`]), and whether they may keep what they had
//!   already received ([`Rights`]). An agreement may give its own answers
//!   for someone removed ([`Rules::on_removal`]). No rule can reach into a computer, so
//!   these state rights; the person signed them when they joined.
//! - **A person joins by signing.** The change that adds a person carries
//!   their own signature: that is their acceptance.
//! - **An AI is its own kind of member and there are things no AI holds.**
//!   A person always answers for an AI, and it is one of two kinds. A
//!   person's own AI, helping in the team, answers to that person, never
//!   does more than they may, and leaves when they leave. The team's AI
//!   answers to a role: whoever holds that role answers for it, it never
//!   does more than that role may, it stays when a holder leaves, and
//!   while nobody holds the role it does not act
//!   ([`State::acting`]). Either kind has an end date a person renews. It
//!   can hold only [`May::open_to_an_ai`] powers; it cannot own, change or
//!   end the team, add or remove members, give roles or sign for the team;
//!   its signature never counts toward "k of n"; it never proposes a
//!   change. None of this is a setting: no agreement can switch it off.
//! - **A computer can keep copies for the team and read none of it.**
//!   A third kind of member ([`Kind::Keeper`]) stores and passes on what
//!   the team writes and is never given a key. It holds no role, has no
//!   end date, signs nothing, proposes nothing and counts toward nothing.
//!   Whoever may add a member adds it, and whoever may remove one removes
//!   it. No agreement gives it more.
//! - **The agreement says who may pause.** An AI, or a tool the team
//!   uses, is paused by the people the agreement names: roles, people by
//!   name, or every person ([`Pause`]). Whoever answers for an AI can
//!   always pause it, and whoever may change the agreement can always
//!   pause an AI or a tool ([`State::may_pause_ai`],
//!   [`State::may_pause_tool`]). A paused tool is held by nobody until it
//!   is resumed ([`State::tool_paused`]). It is resumed by whoever paused
//!   it, by someone who may give roles and holds all of it themselves, or
//!   by whoever may change the agreement. An AI pauses nothing.
//! - **A power of an app's own is signed with its words.** `app:<app>:<word>`
//!   tells a signer nothing, so the agreement says in a line what each
//!   one lets someone do ([`Rules::says`]), and is refused where a role
//!   holds one without. An app's own limits on a power (how often, how
//!   much, when, who is told) are written beside it
//!   ([`Rules::limits`]): signed and shown with the agreement, read and
//!   enforced by the app, and checked by nothing here.
//! - **A power is held to act on, or by asking.** The agreement can say
//!   that a role holds a power of an app's own only with a yes from
//!   people each time ([`How`], [`AskRule`]): who asks (an AI only, or a
//!   person too), which roles can say yes and how many, whether the
//!   people who answer for an AI can, how long an ask waits, whether a
//!   yes can stand for a while, and whether one person who may change
//!   the agreement may say yes alone
//!   in an emergency. It is never left unsaid for a role an AI can be
//!   given. A membership lists what may be used now
//!   ([`Membership::app_may`]) apart from what takes a yes
//!   ([`Membership::app_ask`]); the app about to run a request checks
//!   the ask and its yeses with [`check_ask`]. A yes names the ask, and
//!   the ask names the hash of the exact request, so what is approved is
//!   what runs. Only a person says yes, never to their own ask. A yes
//!   that stands is a change in the history ([`Act::StandingYes`]) and
//!   any pause ends it; it counts from the time written on it, and ends
//!   when the people who gave it are no longer enough to give it. An ask
//!   or a standing yes from before a pause, a resume, a removal, a role
//!   taken away or a new agreement is put again ([`State::asks_from`]).
//!   A person's Vault checks an ask with [`check_asked`] before it signs
//!   a yes. Someone who answers for an AI and must ask for a power
//!   themselves never says yes to their AI's use of it. The number of yeses an
//!   agreement asks for is never made smaller. An AI never holds a power
//!   more freely than who answers for it. An approved ask runs once: the
//!   app keeps the hash of each ask it has run. Whoever can say yes to
//!   an ask on a tool can always pause that tool.
//! - **Two changes at the same moment have one outcome.** Each placed
//!   change names the one before it. When two name the same one, the one
//!   more people's devices have vouched for goes first, then the one that
//!   takes trust away, then the lower hash ([`read`]). What someone
//!   proposes goes after their own removal. So a change placed late beside
//!   an old one does not undo the history since.
//! - **A change can be taken back until it is in the history**
//!   ([`Act::TakeBack`]): an invite sent to the wrong person stops working.
//! - Where its agreement says so ([`Objection`]), a change that hands out
//!   trust is shown to the team first ([`Act::Open`]) and is made once it
//!   has been shown for the days stated, by the network's time. A person
//!   in the team may object ([`Act::Object`]): the change then waits
//!   longer, or is not made while the objection stands, as the agreement
//!   says. A change every person in the team signed is made at once, and
//!   nothing that takes trust away is slowed ([`State::showing`]), with
//!   one exception an agreement can state: notice of a removal
//!   (`removal_notice_days`). The removal of a person is then shown with
//!   its reason for those days, whatever anyone objects; an agreement
//!   change does not begin its days again; it can be made for 30 days
//!   after them; and a version that drops or shortens the notice takes
//!   every person's signature. Suspending is not slowed: a team that
//!   fears what the person does meanwhile suspends first, then shows.
//!   The days are only as strong as the count to remove someone: people
//!   removed first are no longer among "every person". Not slowed, by
//!   design: renewing or resuming an AI, resuming a tool, a standing
//!   yes, and a later stage coming into force (its rules were signed
//!   when the agreement was).
//! - An agreement can name who settles a tie (`tie_breaker`), a person
//!   in the team or not. Adding someone, a link to join with, giving a
//!   role or keeping it longer, keeping someone longer, signing for the
//!   team, or removing a person, where it needs more than half as one
//!   number, has been shown to the team ([`Act::Open`]) for the days
//!   stated by the network's time, and is signed by exactly half of the
//!   people who count for it, is made with that person's signature
//!   ([`State::at_a_tie`]). Their own signature is never the whole of
//!   the half. They settle nothing about themselves or an AI that
//!   answers to them, nothing while away, suspended or past their day,
//!   nothing once the team removed them or they left while suspended
//!   (someone who simply left is still the person named), no new
//!   version of the agreement, and
//!   not ending the team. Everything else the agreement asks of a
//!   change is asked the same. A removal shown only for this is not
//!   notice of a removal.
//! - Whoever an agreement names to take over or to settle a tie can be
//!   outside the team. Where the team does not know them yet, the
//!   agreement writes `phrase_key` beside them, the public key from their
//!   recovery phrase, and only that person's devices act for them.
//! - An agreement can ask for notice before leaving (`leave_notice`),
//!   of every person or of those who hold certain roles. They say they
//!   will leave ([`Act::Notice`], taken back with [`Act::NoticeBack`])
//!   and leave once that has stood for the days stated, by the
//!   network's time ([`State::owes_notice`], [`State::notices`]).
//!   Nobody is held: they leave at once with the signatures of the
//!   people who could remove them, while suspended or marked away, as
//!   the last person, or if they came in through a link. A version
//!   that asks notice of more people or for longer takes every
//!   person's signature, and so does giving someone a role that
//!   carries it: theirs. Giving up such a role by oneself is held to
//!   the same notice. A notice can be used for 30 days after its days
//!   are over; said again, its days begin again. The person places
//!   their own notice and their own leaving.
//! - A team can end by itself (`team_ends`): on a day, or once it has
//!   had fewer people than a number for so many days (people in it as
//!   a person, away or not; not AIs or those who came in through a
//!   link). A person taking part in the team then says so
//!   ([`Act::Ended`] naming [`TEAM_ENDS_ON`] or [`TEAM_ENDS_BELOW`]),
//!   read from the network's time, and the team is ended. Before that,
//!   a new version of the agreement moves the day or drops the rule by
//!   its own count, and adding people takes the team back above its
//!   number ([`State::below_since`], its time asked under
//!   [`since_key`]); the days begin again under a
//!   version that states the number or the days differently. Placed
//!   beside another change at one point of the history, the ending
//!   goes last among changes as well vouched for, so it may need to be
//!   said again. A day already past is refused: at the start by the
//!   moment the agreement was complete, in a new version by the time
//!   its proposer wrote on it. A later stage states the rule again or it no longer
//!   holds from that stage on.
//! - A new version can call a role by another name (`roles.custom.was`,
//!   [`Rules::was`]): it says what the version before called it, and
//!   whoever holds the role holds it still, for the time they had it.
//!   It takes what any change of the agreement takes. The next version
//!   does not say it again: write it from
//!   [`Rules::for_the_next_version`]. [`Rules::rename_role`] renames a
//!   role everywhere the rules name it; the parties block, which names the people who
//!   started the team by their roles, is the writer's to change too.
//! - An agreement can say who can be a member, in the team's own words
//!   (`who_can_be`, [`WhoCanBe`]), and that the team looks at it again
//!   every so many months. Whoever joins signs it. Whether someone meets
//!   it is for the people who let them in or remove them, by the same
//!   counts as ever: nothing in the history is refused for these words.
//!   A later stage says it again or it no longer holds from that stage on.
//! - An agreement can say how long things last (`lengths`,
//!   [`Lengths`]): a link to join with, an ask to join, an AI before it
//!   is renewed, how long before a day people are reminded of it, and a
//!   person's standing yes to a command that uses a secret. The programs
//!   that make and show these follow it. Nothing in the history is
//!   refused for a longer one: a link's own end, and an AI's own day,
//!   are what the history holds, and the team placed those. (A yes that
//!   stands for an AI's asks is another thing, and is held to its own
//!   limit.) Where an agreement states none, each is what [`LENGTHS`]
//!   gives; a later stage states them again or goes back to that.
//! - A rule can hold until a day ([`End`]): a count, or whether changes
//!   are shown first. On that day any person in the team
//!   says it has come ([`Act::Ended`]), read from the network's time, and
//!   the rule is what the agreement said it would be afterwards. Each
//!   ends by itself. Keeping the rule is a new agreement without the day.
//! - A kind of change can be counted by steps in place of one number
//!   ([`Path`]): "more than half of the members, and every director".
//!   Every step must have its number among its own people: the holders
//!   of one role, or people named to confirm that something outside the
//!   team happened, a poll's result say. Being counted in a step gives
//!   nobody anything they may do alone, and the steps have no order. A
//!   role is given, and a person removed, only by steps whose roles
//!   together hold every power of that role. A team is never left with
//!   a step for adding a member or for changing its agreement that its
//!   people could not complete. [`Progress::steps`] says how each stands.
//! - People can ask that the agreement be looked at again where it says
//!   how many asking it takes ([`Look`], [`Act::AskAgain`]). Asking changes
//!   no rule. Those who may change the agreement answer by saying they
//!   looked ([`Act::Looked`], counted as changing it is) or by changing it.
//! - What people think of a proposed change is said beside it
//!   ([`Signal`], [`signals`]): support, a concern, an objection in their
//!   own words. It signs nothing and counts toward nothing.
//! - **A team signs an agreement in its own history** ([`Act::SignFor`]),
//!   so its signature outlasts the people who made it and nobody removed
//!   from the team can sign for it.
//! - **A team is never left unable to go on.** A change that would leave
//!   no person able to add members is refused. The last person leaving
//!   ends the team.
//! - **A wait is measured by the network's time for its changes,** never
//!   by a record's own time (someone who cannot act:
//!   [`Act::ReplaceStart`]).
//!
//! # What is signed
//!
//! Every signature is over a short labeled text, so a signature made for
//! one purpose can never be read as another: [`sign_text`] to agree to a
//! change, [`place_text`] to place it in the history, [`head_text`] for a
//! device to say where the history stands.
//!
//! **A person signs with a device, never with the identity's key alone.**
//! Every device of a person holds that key, also one that was stolen. So
//! whoever starts a team or joins it names the key from their recovery phrase
//! ([`PersonKeys`]): those who start it in the founding agreement, everyone
//! else beside the signature they join with ([`accept_text`]). From then on a
//! signature of theirs counts only with a certificate (`flowsta-certificates`)
//! that leads to that key, through no device they took off with the phrase
//! ([`State::counts`]). An AI's signature is its identity's own.
//!
//! # Membership, shown
//!
//! Inside a team a member's standing is read from the history. To a
//! website or server that does not hold the history, a member shows it
//! with a [`Head`] another person's device signed in the last day
//! ([`check_shown`]).
//!
//! # Schemas
//!
//! [`AGREEMENT_SCHEMA`] describes what a team adds to an agreement (the
//! `custom` member of its `roles`, `who_may` and `keeping` blocks), and
//! [`CHANGE_SCHEMA`] a proposed change. A schema describes the shape;
//! [`rules`] and [`apply`] also check what a schema cannot say.

mod change;
mod cut;
mod keys;
mod record;
mod rules;
#[cfg(test)]
mod tests;

pub use change::*;
pub use cut::*;
pub use keys::*;
pub use record::*;
pub use rules::*;

/// What a team adds to an agreement (`schema/flowsta.team-agreement.v1.schema.json`).
pub const AGREEMENT_SCHEMA: &str = include_str!("../schema/flowsta.team-agreement.v1.schema.json");
/// A proposed change (`schema/flowsta.team-change.v1.schema.json`).
pub const CHANGE_SCHEMA: &str = include_str!("../schema/flowsta.team-change.v1.schema.json");
/// The JSON Schema of an ask and of a yes, as programs exchange them
/// ([`Asked::to_value`], [`Yes::to_value`]).
pub const ASK_SCHEMA: &str = include_str!("../schema/flowsta.team-ask.v1.schema.json");
