//! A team's rules, read from its agreement.

use flowsta_agreements as format;
use format::{Needed, Party, Problem};
use serde_json::{Map, Value};

pub const MAX_ROLES: usize = 20;
pub const MAX_MEMBERS: usize = 500;
/// The longest wait before an owner who cannot act is replaced.
pub const MAX_WAIT_DAYS: u64 = 365;
/// The most powers of apps' own one role holds.
pub const MAX_APP_POWERS: usize = 64;

/// True for a power an app defines for itself: `app:<the app's id>:<word>`,
/// as `app:proofpoll:vote`. The team's agreement gives it to roles, this
/// crate carries and checks it like any other power, and only that app
/// gives it a meaning.
pub fn is_app_power(text: &str) -> bool {
    let mut parts = text.splitn(3, ':');
    let (Some("app"), Some(app), Some(word)) = (parts.next(), parts.next(), parts.next()) else { return false };
    let plain = |text: &str, max: usize, extra: &[u8]| !text.is_empty() && text.len() <= max && text.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || extra.contains(&c));
    plain(app, 64, b".-_") && plain(word, 40, b"_")
}

/// What a role may do. The list is closed: a team names its own roles and
/// gives each some of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum May {
    /// Invite someone and give them a role.
    AddMember,
    /// End someone's membership.
    RemoveMember,
    /// Change a member's role, up to the giver's own.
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

/// What happens when an owner cannot act (lost access, or dead).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IfAnOwnerCannotAct {
    /// Nothing: with no owner left able to act the agreement can never change.
    Nothing,
    /// The other owners may replace them after a wait.
    OthersAfter { days: u32 },
    /// A named person takes over after a wait.
    Named { who: String, days: u32 },
}

/// What someone takes with them when they leave or are removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaverTakes {
    /// A copy of what they contributed.
    Copy,
    Nothing,
    /// Their contributions are also deleted from the team.
    Deleted,
}

/// A team's rules, as one version of its agreement states them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rules {
    /// The hash of the agreement these rules were read from.
    pub hash: String,
    /// The team's name, as its owners called it.
    pub title: String,
    /// Each role and what it may do, by name.
    pub roles: Vec<(String, Vec<May>)>,
    /// The powers of apps' own each role holds ([`is_app_power`]).
    pub app_powers: Vec<(String, Vec<String>)>,
    /// The app powers the agreement lets an AI member hold. None unless
    /// the agreement lists them.
    pub open_to_ais: Vec<String>,
    /// How many must sign for a kind of change, where the agreement says.
    /// `tighten` is a change of agreement that only takes powers away.
    needed: Vec<(String, Needed)>,
    pub if_an_owner_cannot_act: IfAnOwnerCannotAct,
    pub leaver_takes: LeaverTakes,
    /// How long the team's data is kept, when the agreement says.
    pub keep_days: Option<u32>,
}

impl Rules {
    /// What a role may do. A role the agreement does not have may do nothing.
    pub fn may(&self, role: &str) -> &[May] {
        self.roles.iter().find(|(name, _)| name == role).map(|(_, may)| may.as_slice()).unwrap_or(&[])
    }

    /// The powers of apps' own a role holds.
    pub fn app_may(&self, role: &str) -> &[String] {
        self.app_powers.iter().find(|(name, _)| name == role).map(|(_, may)| may.as_slice()).unwrap_or(&[])
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|(name, _)| name == role)
    }

    /// How many of the people who may do it must sign. Where the agreement
    /// is silent: everyone who may, to change the agreement or end the
    /// team; one, for anything else.
    pub fn needed(&self, may: May) -> Needed {
        self.needed.iter().find(|(key, _)| key == may.as_str()).map(|(_, needed)| *needed).unwrap_or(match may {
            May::ChangeAgreement | May::EndTeam => Needed::All,
            _ => Needed::Count(1),
        })
    }

    /// How many must sign a change of agreement that only takes powers
    /// away. Where the agreement is silent: as many as any other change.
    pub fn needed_to_tighten(&self) -> Needed {
        self.needed.iter().find(|(key, _)| key == "tighten").map(|(_, needed)| *needed).unwrap_or(self.needed(May::ChangeAgreement))
    }

    /// True when every power of `role` is one `other` has too.
    pub fn within(&self, role: &str, other: &str) -> bool {
        let (theirs, their_apps) = (self.may(other), self.app_may(other));
        self.may(role).iter().all(|may| theirs.contains(may)) && self.app_may(role).iter().all(|may| their_apps.contains(may))
    }

    /// True when the role holds only what an AI can be given.
    pub fn open_to_an_ai(&self, role: &str) -> bool {
        self.has_role(role) && self.may(role).iter().all(|may| may.open_to_an_ai()) && self.app_may(role).iter().all(|may| self.open_to_ais.contains(may))
    }

    /// True when `new` only takes away: the same roles each with no new
    /// power, no count lowered, and nothing else about the rules changed.
    pub fn tightened_by(&self, new: &Rules) -> bool {
        let at_least = |old: Needed, new: Needed| match (old, new) {
            (_, Needed::All) => true,
            (Needed::All, Needed::Count(_)) => false,
            (Needed::Count(old), Needed::Count(new)) => new >= old,
        };
        self.title == new.title
            && self.roles.len() == new.roles.len()
            && self.roles.iter().all(|(role, may)| new.has_role(role) && new.may(role).iter().all(|m| may.contains(m)) && new.app_may(role).iter().all(|m| self.app_may(role).contains(m)))
            && new.open_to_ais.iter().all(|m| self.open_to_ais.contains(m))
            && May::ALL.into_iter().all(|may| at_least(self.needed(may), new.needed(may)))
            && at_least(self.needed_to_tighten(), new.needed_to_tighten())
            && self.if_an_owner_cannot_act == new.if_an_owner_cannot_act
            && self.leaver_takes == new.leaver_takes
            && self.keep_days == new.keep_days
    }
}

fn say(problems: &mut Vec<Problem>, at: impl Into<String>, says: impl Into<String>) {
    problems.push(Problem { at: at.into(), says: says.into() });
}

fn only(map: &Map<String, Value>, at: &str, allowed: &[&str], problems: &mut Vec<Problem>) {
    for key in map.keys().filter(|key| !allowed.contains(&key.as_str())) {
        say(problems, format!("{at}.{key}"), format!("is not something a team's agreement holds here. It holds: {}.", allowed.join(", ")));
    }
}

fn needed_of(value: &Value) -> Option<Needed> {
    match value {
        Value::String(all) if all == "all" => Some(Needed::All),
        Value::Number(n) => n.as_u64().filter(|n| (1..=MAX_MEMBERS as u64).contains(n)).map(|n| Needed::Count(n as u32)),
        _ => None,
    }
}

fn days_of(value: Option<&Value>, at: &str, problems: &mut Vec<Problem>) -> u32 {
    match value.and_then(Value::as_u64).filter(|days| (1..=MAX_WAIT_DAYS).contains(days)) {
        Some(days) => days as u32,
        None => {
            say(problems, at, format!("must be a whole number of days, 1 to {MAX_WAIT_DAYS}."));
            0
        }
    }
}

/// The people a founding agreement names, each with their one role.
pub type Founders = Vec<(String, String)>;

/// Reads a team's rules from a version of its agreement.
///
/// A team's agreement is a `flowsta.agreement.v1` document. What makes it
/// a team's is in the `custom` member of three of its blocks:
///
/// ```json
/// { "block": "roles", "text": "Owners run the team. Members take part.",
///   "custom": { "roles": { "owner": ["add_member", "remove_member", "give_role", "change_agreement", "end_team", "read", "contribute"],
///                          "member": ["read", "contribute"] } } }
/// { "block": "who_may", "text": "Any owner can remove a member. Both owners sign a change to this agreement.",
///   "custom": { "needed": { "remove_member": 1, "change_agreement": "all", "tighten": 1 },
///               "if_an_owner_cannot_act": { "others_after_days": 30 } } }
/// { "block": "keeping", "text": "Someone who leaves takes a copy of what they contributed.",
///   "custom": { "leaver": "copy", "keep_days": 2555 } }
/// ```
///
/// The `parties` block names the people who start the team, each under
/// the role they hold. `roles` is required; the other two have defaults
/// (see [`Rules::needed`]; an owner who cannot act: nothing; a leaver
/// takes a copy). The `ending` and `changing` blocks are refused: a team
/// says who may end or change it in `roles`, and how many in `who_may`.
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
    let mut if_an_owner_cannot_act = IfAnOwnerCannotAct::Nothing;
    let mut leaver_takes = LeaverTakes::Copy;
    let mut keep_days = None;
    let mut seen: Vec<&str> = Vec::new();

    let blocks = document.get("blocks").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    for (i, block) in blocks.iter().enumerate() {
        let kind = block.get("block").and_then(Value::as_str).unwrap_or("");
        let at = format!("blocks[{i}]");
        match kind {
            "ending" | "changing" => say(&mut problems, &at, "is not used in a team's agreement. Who may end or change a team is said in the roles block, and how many must sign in the who_may block."),
            "ais" => say(&mut problems, &at, "is not used in a team's agreement. An AI joins a team by a change its people sign, under the person who answers for it."),
            "roles" | "who_may" | "keeping" => {
                if seen.contains(&kind) {
                    say(&mut problems, &at, format!("is a second {kind} block. A team's agreement has one."));
                    continue;
                }
                seen.push(kind);
                let Some(custom) = block.get("custom").and_then(Value::as_object) else {
                    if kind == "roles" {
                        say(&mut problems, format!("{at}.custom"), "is missing: {\"roles\": {\"owner\": [what the role may do], ...}}.");
                    }
                    continue;
                };
                let at = format!("{at}.custom");
                match kind {
                    "roles" => {
                        only(custom, &at, &["roles", "open_to_ais"], &mut problems);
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
                        only(custom, &at, &["needed", "if_an_owner_cannot_act"], &mut problems);
                        match custom.get("needed") {
                            None => {}
                            Some(Value::Object(counts)) => {
                                for (key, value) in counts {
                                    let known = key == "tighten" || May::parse(key).is_some();
                                    match needed_of(value).filter(|_| known) {
                                        Some(count) => needed.push((key.clone(), count)),
                                        None if !known => say(&mut problems, format!("{at}.needed.{key}"), format!("is not a kind of change. The kinds are: tighten, {}.", May::ALL.map(May::as_str).join(", "))),
                                        None => say(&mut problems, format!("{at}.needed.{key}"), "must be a whole number from 1, or \"all\"."),
                                    }
                                }
                            }
                            Some(_) => say(&mut problems, format!("{at}.needed"), "must be an object: a kind of change, and how many must sign it."),
                        }
                        match custom.get("if_an_owner_cannot_act") {
                            None => {}
                            Some(Value::String(nothing)) if nothing == "nothing" => {}
                            Some(Value::Object(choice)) if choice.contains_key("others_after_days") => {
                                only(choice, &format!("{at}.if_an_owner_cannot_act"), &["others_after_days"], &mut problems);
                                let days = days_of(choice.get("others_after_days"), &format!("{at}.if_an_owner_cannot_act.others_after_days"), &mut problems);
                                if_an_owner_cannot_act = IfAnOwnerCannotAct::OthersAfter { days };
                            }
                            Some(Value::Object(choice)) if choice.contains_key("named") => {
                                only(choice, &format!("{at}.if_an_owner_cannot_act"), &["named", "after_days"], &mut problems);
                                let days = days_of(choice.get("after_days"), &format!("{at}.if_an_owner_cannot_act.after_days"), &mut problems);
                                match choice.get("named").and_then(Value::as_str).filter(|did| format::did_key(did).is_some()) {
                                    Some(who) => if_an_owner_cannot_act = IfAnOwnerCannotAct::Named { who: who.to_string(), days },
                                    None => say(&mut problems, format!("{at}.if_an_owner_cannot_act.named"), "must be the identity of the person who takes over (\"did:flowsta:...\")."),
                                }
                            }
                            Some(_) => say(&mut problems, format!("{at}.if_an_owner_cannot_act"), "must be \"nothing\", {\"others_after_days\": days}, or {\"named\": \"did:flowsta:...\", \"after_days\": days}."),
                        }
                    }
                    _ => {
                        only(custom, &at, &["leaver", "keep_days"], &mut problems);
                        match custom.get("leaver").map(|v| v.as_str()) {
                            None => {}
                            Some(Some("copy")) => leaver_takes = LeaverTakes::Copy,
                            Some(Some("nothing")) => leaver_takes = LeaverTakes::Nothing,
                            Some(Some("deleted")) => leaver_takes = LeaverTakes::Deleted,
                            Some(_) => say(&mut problems, format!("{at}.leaver"), "must be \"copy\", \"nothing\" or \"deleted\"."),
                        }
                        if let Some(days) = custom.get("keep_days") {
                            match days.as_u64().filter(|days| (1..=36_500).contains(days)) {
                                Some(days) => keep_days = Some(days as u32),
                                None => say(&mut problems, format!("{at}.keep_days"), "must be a whole number of days, 1 to 36500."),
                            }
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

    // The people who start the team: each a person, each in one role the
    // agreement has.
    let mut founders: Founders = Vec::new();
    for (role, holders) in agreement.roles() {
        if !roles.is_empty() && !roles.iter().any(|(name, _)| name == role) {
            say(&mut problems, format!("the parties block, role {role}"), "is not a role the roles block names.");
        }
        for holder in holders {
            match holder {
                Party::Person(did) if founders.iter().any(|(have, _)| have == did) => say(&mut problems, format!("the parties block, role {role}"), format!("names {did}, who already holds another role. A member holds one role.")),
                Party::Person(did) => founders.push((did.clone(), role.clone())),
                Party::Team(_) => say(&mut problems, format!("the parties block, role {role}"), "names a team. A team is started by people."),
                Party::Open(label) => say(&mut problems, format!("the parties block, role {role}"), format!("is held open for \"{label}\". A team is started by the people it names; anyone else is invited once it exists.")),
            }
        }
    }
    if founders.len() > MAX_MEMBERS {
        say(&mut problems, "the parties block", format!("names more than {MAX_MEMBERS} people."));
    }
    if let IfAnOwnerCannotAct::Named { who, .. } = &if_an_owner_cannot_act {
        if founders.iter().any(|(did, role)| did == who && roles.iter().any(|(name, may)| name == role && may.contains(&May::ChangeAgreement))) {
            say(&mut problems, "if_an_owner_cannot_act.named", "is one of the owners. Name someone else to take over.");
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    let rules = Rules { hash: agreement.hash.clone(), title: agreement.title.clone(), roles, app_powers, open_to_ais, needed, if_an_owner_cannot_act, leaver_takes, keep_days };
    Ok((rules, founders))
}

/// The agreement of a group with no setup: one role, `member`, held by
/// everyone, who may each invite, read and contribute. Two members remove
/// a third; everyone signs to change the agreement or end the group. For an
/// app that wants "these people, together" and nothing more. `app_powers`
/// are the app's own, given to every member.
///
/// `made_at` and `open_until` are moments as an agreement writes them
/// (`2027-01-05T09:00:00Z`).
pub fn group_agreement(title: &str, people: &[String], made_at: &str, open_until: &str, app_powers: &[String]) -> Value {
    let mut may: Vec<Value> = ["add_member", "remove_member", "change_agreement", "end_team", "read", "contribute"].iter().map(|m| Value::from(*m)).collect();
    may.extend(app_powers.iter().map(|m| Value::from(m.as_str())));
    serde_json::json!({
        "format": format::FORMAT,
        "title": title,
        "made_by": people.first(),
        "made_at": made_at,
        "open_until": open_until,
        "blocks": [
            { "block": "parties", "roles": { "member": people } },
            { "block": "roles", "text": "Everyone in the group is a member. Any member can invite someone, and everyone can read and add to what the group shares.", "custom": { "roles": { "member": may } } },
            { "block": "who_may", "text": "Two members together can remove a third. Changing this agreement or ending the group takes every member.", "custom": { "needed": { "remove_member": 2, "change_agreement": "all", "end_team": "all" } } },
            { "block": "keeping", "text": "Someone who leaves or is removed takes a copy of what they added, and keeps whatever they had already received.", "custom": { "leaver": "copy" } }
        ]
    })
}
