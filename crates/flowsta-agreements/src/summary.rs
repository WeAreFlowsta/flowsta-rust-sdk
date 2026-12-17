//! The summary a person reads before signing, written from the blocks
//! themselves and never taken from whoever wrote the document.

use crate::check::{Agreement, Block, Needed, Party, Public, Who, Wins};
use crate::moment::Moment;

/// How identities, teams and moments are shown. The defaults show a short
/// form of the identity and the moment in UTC; the Vault shows usernames
/// and the reader's local time.
pub trait Show {
    fn person(&self, did: &str) -> String {
        short(did)
    }
    fn team(&self, id: &str) -> String {
        format!("team {}", &id[..id.len().min(8)])
    }
    fn when(&self, moment: &Moment) -> String {
        moment.utc()
    }
}

/// Shows identities in short form and moments in UTC.
pub struct Plain;
impl Show for Plain {}

/// `did:flowsta:uhCAk...` as its first and last few characters.
pub fn short(did: &str) -> String {
    let key = did.strip_prefix("did:flowsta:").unwrap_or(did);
    if key.len() <= 16 { key.to_string() } else { format!("{}...{}", &key[..9], &key[key.len() - 6..]) }
}

/// A written part of the agreement, in its author's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Written {
    pub heading: Option<String>,
    pub text: String,
}

/// What a reader is shown, in two parts that are never mixed: what the
/// software enforces, in its own words, and what the author wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// Which side wins if the two parts disagree. Shown first.
    pub which_wins: Vec<String>,
    /// What is enforced, one sentence each.
    pub enforced: Vec<String>,
    /// Every AI named, with who answers for it.
    pub ais: Vec<String>,
    /// How public the agreement is.
    pub public: String,
    /// What each party is to do for another, one sentence a promise.
    /// Recorded, and never enforced.
    pub promised: Vec<String>,
    /// The author's clauses, in the order of the document.
    pub written: Vec<Written>,
    /// Attached files, by name and hash.
    pub attachments: Vec<(String, String)>,
    /// Things a reader should know about the document itself.
    pub notes: Vec<String>,
}

fn list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

fn days(n: u32) -> String {
    if n == 1 { "1 day".into() } else { format!("{n} days") }
}

fn party(party: &Party, show: &dyn Show) -> String {
    match party {
        Party::Person(did) => show.person(did),
        Party::Team(id) => format!("{} (a team, signing by its own rule)", show.team(id)),
        Party::Open(label) => format!("{label} (held open: no identity yet)"),
    }
}

fn who(who: &Who, agreement: &Agreement) -> String {
    let holders = agreement.holders(&who.roles).len();
    let roles = list(&who.roles);
    match who.needed {
        Needed::All if holders == 1 => format!("the {roles}"),
        Needed::All => format!("everyone who is {roles} ({holders} people)"),
        Needed::Count(n) if holders == 1 && n == 1 => format!("the {roles}"),
        Needed::Count(1) => format!("any one of those who are {roles}"),
        Needed::Count(n) => format!("{n} of the {holders} who are {roles}"),
        Needed::Share(share) => format!("{} of the {holders} who are {roles}", share.of(holders)),
    }
}

/// Writes the summary of an agreement.
pub fn summary(agreement: &Agreement, show: &dyn Show) -> Summary {
    let mut s = Summary { which_wins: Vec::new(), enforced: Vec::new(), ais: Vec::new(), public: String::new(), promised: Vec::new(), written: Vec::new(), attachments: Vec::new(), notes: Vec::new() };
    match agreement.if_words_and_rules_disagree {
        Some(Wins::Words) => s.which_wins.push("If the written clauses and the rules disagree, the written clauses win.".into()),
        Some(Wins::Rules) => s.which_wins.push("If the written clauses and the rules disagree, the rules win.".into()),
        None => {}
    }
    if !agreement.attachments.is_empty() {
        s.which_wins.push(if agreement.attachment_wins { "If this document and an attached file disagree, the attached file wins." } else { "If this document and an attached file disagree, this document wins." }.into());
    }

    for (role, holders) in agreement.roles() {
        let names: Vec<String> = holders.iter().map(|p| party(p, show)).collect();
        // The role as it is read, not as the file spells it: "Big party".
        let read = role.replace('_', " ");
        let mut letters = read.chars();
        let read = letters.next().map(|first| first.to_uppercase().chain(letters).collect::<String>()).unwrap_or_default();
        s.enforced.push(format!("{read}: {}.", list(&names)));
    }
    let count = agreement.parties().len();
    s.enforced.push(if count == 1 { "It is in force once that party has signed.".into() } else { format!("It is in force once all {count} parties have signed.") });
    if let Some(until) = &agreement.open_until {
        s.enforced.push(format!("It can be signed until {}. After that no signature can complete it.", show.when(until)));
    }
    for block in &agreement.blocks {
        match block {
            Block::Parties { signing_order, .. } => {
                if !signing_order.is_empty() {
                    s.enforced.push(format!("The parties sign in this order: {}.", signing_order.join(", then ")));
                }
            }
            Block::Dates { from, until } => {
                if let Some(from) = from {
                    s.enforced.push(format!("It starts on {}.", show.when(from)));
                }
                if let Some(until) = until {
                    s.enforced.push(format!("It ends on {}. After that it is no longer in force unless it is signed again.", show.when(until)));
                }
            }
            Block::Review { every_days } => s.enforced.push(format!("Every {} each party is asked to look at it again. It stays in force if they do not.", days(*every_days))),
            Block::Witnesses { who } => {
                let names: Vec<String> = who.iter().map(|did| show.person(did)).collect();
                s.enforced.push(format!("{} can read this agreement and {} sent every change. A witness is not a party and does not sign.", list(&names), if names.len() == 1 { "is" } else { "are" }));
            }
            Block::Ending { who: by, notice_days } => {
                let notice = if *notice_days == 0 { "at once".to_string() } else { format!("with {} of notice", days(*notice_days)) };
                s.enforced.push(format!("It can be ended by {}, {notice}.", who(by, agreement)));
            }
            Block::Changing { who: by, to_tighten } => {
                s.enforced.push(format!("A change needs the signature of {}.", who(by, agreement)));
                if let Some(tighten) = to_tighten {
                    s.enforced.push(format!("A change that only removes someone or shortens a date needs {}.", who(tighten, agreement)));
                }
            }
            Block::Ais { named } => {
                for ai in named {
                    s.ais.push(format!("{} is an AI. Until {} it may: {} {} answers for it. An AI never signs.", ai.name, show.when(&ai.until), ai.may.trim(), show.person(&ai.answers_to)));
                }
            }
            Block::Promise { who, to, what, by, .. } => {
                let role = |role: &str| format!("the {}", role.replace('_', " "));
                let doer = role(who);
                let mut said = format!("{}{} is to: {}", doer[..1].to_uppercase(), &doer[1..], what.trim().trim_end_matches('.'));
                if let Some(to) = to {
                    said.push_str(&format!(", for {}", role(to)));
                }
                if let Some(by) = by {
                    said.push_str(&format!(", by {}", show.when(by)));
                }
                s.promised.push(format!("{said}."));
            }
            Block::Clause { heading, text } => s.written.push(Written { heading: heading.clone(), text: text.clone() }),
            Block::Reserved { kind, text } => {
                s.written.push(Written { heading: None, text: text.clone() });
                s.notes.push(format!("The section about {} is written only: nothing in it is enforced.", kind.replace('_', " ")));
            }
        }
    }
    s.public = match agreement.public {
        Public::Sealed => "Private, with public proof of the date. The public can see that each party sealed something, and when. Not what, and not with whom.",
        Public::Nothing => "Private, no public trace. The parties hold each other's signatures; nobody outside can confirm the date.",
        Public::Open => "The parties and their signatures are public. What the agreement says is not.",
    }
    .into();
    if let Some(cover) = &agreement.cover {
        let maker = agreement.made_by.as_deref().map(|did| show.person(did)).unwrap_or_else(|| "The maker".into());
        s.enforced.push(if cover.everyone { format!("{maker} covers everyone's signatures on this agreement.") } else { format!("{maker} covers the signature of a party who has none left this month.") });
    }
    if !s.promised.is_empty() {
        s.notes.push("What is promised is recorded, with who said it was done and who said it was received. Nothing makes anyone do it.".into());
    }
    s.attachments = agreement.attachments.iter().map(|a| (a.name.clone(), a.sha256.clone())).collect();
    if agreement.written_by_program {
        s.notes.push("Written by a program.".into());
    }
    if agreement.has_custom {
        s.notes.push("Carries extra data that Flowsta Vault does not read.".into());
    }
    if agreement.replaces.is_some() {
        s.notes.push("This is a new version of an earlier agreement.".into());
    }
    s
}
