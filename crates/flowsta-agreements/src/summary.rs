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
    /// The whole agreement as numbered clauses, in the order its author
    /// put the blocks ([`Section`]). The same sentences and words as
    /// `enforced`, `ais`, `promised` and `written`, arranged to be read
    /// and referred to as a contract is.
    pub in_order: Vec<Section>,
    /// Attached files, by name and hash.
    pub attachments: Vec<(String, String)>,
    /// Things a reader should know about the document itself.
    pub notes: Vec<String>,
}

/// One block as a numbered clause. Numbers are never written by an
/// author: a block's number is its place among the blocks (the parties
/// block, which says who is agreeing, is not a clause and takes none), so
/// moving a block renumbers everything after it. The order of the blocks
/// is part of the signed document, so the numbers of a signed agreement
/// never change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    /// 1 for the first clause.
    pub number: u32,
    /// The block's kind as the file spells it: "clause", "dates", "ending".
    pub kind: String,
    /// The author's heading for written words; the kind's own for a rule.
    pub heading: Option<String>,
    /// True when the words are the author's, false when they are this
    /// library's sentence for a rule it reads from the block.
    pub written: bool,
    pub lines: Vec<Line>,
}

/// One numbered part of a clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// 1: a paragraph ("3.2"). 2: an item under it ("(a)"). 3: an item
    /// under that ("(i)").
    pub level: u8,
    /// As it is read: "3.2", "(a)", "(i)". Empty for the only paragraph
    /// of a clause, which is referred to by the clause's own number.
    pub number: String,
    /// The whole reference: "3.2(a)(i)". For the only paragraph, "3".
    pub reference: String,
    pub text: String,
}

impl Section {
    /// The clause as JSON, the same for every program that shows it.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "number": self.number, "kind": self.kind, "heading": self.heading, "written": self.written,
            "lines": self.lines.iter().map(|l| serde_json::json!({ "level": l.level, "number": l.number, "reference": l.reference, "text": l.text })).collect::<Vec<_>>(),
        })
    }
}

fn letters(mut n: usize) -> String {
    // 1 is a, 26 is z, 27 is aa.
    let mut out = Vec::new();
    while n > 0 {
        n -= 1;
        out.push(b'a' + (n % 26) as u8);
        n /= 26;
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn roman(mut n: usize) -> String {
    let mut out = String::new();
    for (value, mark) in [(1000, "m"), (900, "cm"), (500, "d"), (400, "cd"), (100, "c"), (90, "xc"), (50, "l"), (40, "xl"), (10, "x"), (9, "ix"), (5, "v"), (4, "iv"), (1, "i")] {
        while n >= value {
            out.push_str(mark);
            n -= value;
        }
    }
    out
}

/// The numbered parts of a clause's text, for clause `number`.
///
/// - Paragraphs are set apart by an empty line and are numbered 3.1, 3.2.
///   A clause with one paragraph has no such number.
/// - A line that starts with "- " is an item under the paragraph before
///   it: (a), (b).
/// - A line that starts with two or more spaces, or a tab, and then "- "
///   is an item under the item before it: (i), (ii).
///
/// An item with nothing above it to sit under is read one level up, so
/// no text is ever left out or shown without a place.
pub fn clause_lines(number: u32, text: &str) -> Vec<Line> {
    // (level, text), before numbering.
    let mut parts: Vec<(u8, String)> = Vec::new();
    let mut joins = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.trim().is_empty() {
            joins = false;
            continue;
        }
        let indented = line.starts_with("  ") || line.starts_with('\t');
        let item = line.trim_start().strip_prefix("- ").map(str::trim);
        match item {
            Some(item) if !item.is_empty() => {
                let above = parts.last().map_or(0, |(level, _)| *level);
                let level = if indented { 3 } else { 2 }.min(above + 1);
                parts.push((level, item.to_string()));
                joins = false;
            }
            _ => match parts.last_mut() {
                Some((1, said)) if joins => {
                    said.push('\n');
                    said.push_str(line.trim());
                }
                _ => {
                    parts.push((1, line.trim().to_string()));
                    joins = true;
                }
            },
        }
    }
    let paragraphs = parts.iter().filter(|(level, _)| *level == 1).count();
    let (mut paragraph, mut item, mut sub) = (0, 0, 0);
    let mut within = number.to_string();
    let mut under = String::new();
    parts
        .into_iter()
        .map(|(level, text)| match level {
            1 => {
                paragraph += 1;
                item = 0;
                let shown = if paragraphs > 1 { format!("{number}.{paragraph}") } else { String::new() };
                within = if paragraphs > 1 { shown.clone() } else { number.to_string() };
                Line { level, number: shown, reference: within.clone(), text }
            }
            2 => {
                item += 1;
                sub = 0;
                let shown = format!("({})", letters(item));
                under = format!("{within}{shown}");
                Line { level, number: shown, reference: under.clone(), text }
            }
            _ => {
                sub += 1;
                let shown = format!("({})", roman(sub));
                Line { level, reference: format!("{under}{shown}"), number: shown, text }
            }
        })
        .collect()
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
    let mut s = Summary { which_wins: Vec::new(), enforced: Vec::new(), ais: Vec::new(), public: String::new(), promised: Vec::new(), written: Vec::new(), in_order: Vec::new(), attachments: Vec::new(), notes: Vec::new() };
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
        // Where each list stood before this block: what it adds is the block's own clause.
        let before = (s.enforced.len(), s.ais.len(), s.promised.len());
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
        let number = s.in_order.len() as u32 + 1;
        let said = |sentences: &[String]| sentences.join("\n\n");
        let (kind, heading, written, text) = match block {
            // Who is agreeing is not a clause.
            Block::Parties { .. } => continue,
            Block::Clause { heading, text } => ("clause".to_string(), heading.clone(), true, text.clone()),
            Block::Reserved { kind, text } => (kind.clone(), None, true, text.clone()),
            Block::Dates { .. } => ("dates".into(), Some("Dates".into()), false, said(&s.enforced[before.0..])),
            Block::Review { .. } => ("review".into(), Some("Review".into()), false, said(&s.enforced[before.0..])),
            Block::Witnesses { .. } => ("witnesses".into(), Some("Who else can read it".into()), false, said(&s.enforced[before.0..])),
            Block::Ending { .. } => ("ending".into(), Some("Ending".into()), false, said(&s.enforced[before.0..])),
            Block::Changing { .. } => ("changing".into(), Some("Changes".into()), false, said(&s.enforced[before.0..])),
            Block::Ais { .. } => ("ais".into(), Some("AIs".into()), false, said(&s.ais[before.1..])),
            Block::Promise { .. } => ("promise".into(), Some("Promise".into()), false, said(&s.promised[before.2..])),
        };
        let lines = clause_lines(number, &text);
        if lines.is_empty() {
            continue;
        }
        s.in_order.push(Section { number, kind, heading, written, lines });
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
