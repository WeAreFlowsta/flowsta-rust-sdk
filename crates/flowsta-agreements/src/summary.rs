//! The summary a person reads before signing, written from the blocks
//! themselves and never taken from whoever wrote the document.

use crate::check::{Agreement, Block, Needed, Party, Problem, Public, Who, Wins};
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
    /// Every reference one clause makes to another, for a last look
    /// before sending: where it is, what it points at, and how that begins.
    pub references: Vec<Referred>,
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

/// One reference in the written words, as it resolves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Referred {
    /// The part the reference is written in: "4.1".
    pub from: String,
    /// The part it points at: "3.2(a)".
    pub to: String,
    /// The heading of the clause pointed at, when it has one.
    pub heading: Option<String>,
    /// The words pointed at.
    pub text: String,
}

/// A reference as it is written in a clause's text: `[[name]]` for a whole
/// clause, `[[name.2]]` for its second paragraph, `[[name.2(b)(i)]]` for
/// an item, `[[name(a)]]` for an item of a clause with one paragraph. The
/// name is a clause's `name`, a promise's `id`, or the kind of a block
/// there is one of (`[[ending]]`). Returns each one's place in the text,
/// its name and what follows the name.
pub fn references_in(text: &str) -> Vec<(std::ops::Range<usize>, &str, &str)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(open) = text[from..].find("[[").map(|at| at + from) {
        // A reference is short and on one line: the end is looked for
        // close by, so a long text of open brackets costs nothing.
        let mut end = (open + 2 + 90).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let near = &text[open + 2..end];
        let near = &near[..near.find('\n').unwrap_or(near.len())];
        let inner = near.find("]]").map(|close| &near[..close]);
        let read = inner.and_then(|inner| {
            let name_len = inner.bytes().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_').count();
            let (name, tail) = inner.split_at(name_len);
            let tail_ok = tail.is_empty() || ((tail.starts_with('.') || tail.starts_with('(')) && tail.len() <= 40 && tail.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'(' | b')')));
            ((1..=40).contains(&name.len()) && tail_ok).then_some((name, tail))
        });
        match (read, inner) {
            (Some((name, tail)), Some(inner)) => {
                let close = open + 2 + inner.len();
                found.push((open..close + 2, name, tail));
                from = close + 2;
            }
            // Not a reference: square brackets someone wrote.
            _ => from = open + 1,
        }
    }
    found
}

/// What blocks can be referred to by, and the clause each became.
fn target<'a>(names: &[(String, usize)], sections: &'a [Section], name: &str, tail: &str) -> Option<(&'a Section, &'a Line)> {
    let mut named = names.iter().filter(|(known, _)| known == name);
    let section = &sections[named.next()?.1];
    // A name two things answer to points at neither.
    if named.next().is_some() {
        return None;
    }
    let wanted = format!("{}{tail}", section.number);
    match tail {
        "" => section.lines.first().map(|line| (section, line)),
        _ => section.lines.iter().find(|line| line.reference == wanted).map(|line| (section, line)),
    }
}

/// `text` with every reference that resolves written as a reader sees it,
/// "clause 3.2(a)". One that does not resolve is left as it was written.
fn resolved(text: &str, names: &[(String, usize)], sections: &[Section], mut each: impl FnMut(&Section, &Line, &str)) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (place, name, tail) in references_in(text) {
        let Some((section, line)) = target(names, sections, name, tail) else { continue };
        let to = if tail.is_empty() { section.number.to_string() } else { line.reference.clone() };
        out.push_str(&text[at..place.start]);
        out.push_str("clause ");
        out.push_str(&to);
        at = place.end;
        each(section, line, &to);
    }
    out.push_str(&text[at..]);
    out
}

/// The references in a checked document's written words that point at
/// nothing: a name no block has, or a part the clause does not have.
pub(crate) fn reference_problems(agreement: &Agreement) -> Vec<Problem> {
    let (sections, names) = sections_of(agreement, &Plain);
    let mut problems = Vec::new();
    let mut count = 0;
    for (i, block) in agreement.blocks.iter().enumerate() {
        let (Block::Clause { text, .. } | Block::Reserved { text, .. }) = block else { continue };
        for (place, name, tail) in references_in(text) {
            count += 1;
            if count > MAX_REFERENCES {
                break;
            }
            let at = format!("blocks[{i}].text");
            // What a reader sees is a number: nothing typed against it may
            // read as part of that number.
            // Only what is on this short list may touch it; anything else,
            // seen or unseen, is refused.
            let before = !matches!(text[..place.start].chars().next_back(), None | Some(' ' | '\n' | '\t' | '(' | '"' | '\''));
            let mut following = text[place.end..].chars();
            let after = match following.next() {
                None | Some(' ' | '\n' | '\t' | ',' | ';' | ':' | '!' | '?' | ')' | '"' | '\'') => false,
                // A full stop that ends the sentence.
                Some('.') => !matches!(following.next(), None | Some(' ' | '\n' | '\t' | ')' | '"' | '\'')),
                Some(_) => true,
            };
            if before || after {
                problems.push(Problem { at, says: format!("has [[{name}{tail}]] written against other letters or numbers. A reader sees a clause number there: leave a space on each side of it, or follow it with a comma or the end of the sentence.") });
            } else if target(&names, &sections, name, tail).is_none() {
                let known = names.iter().filter(|(known, _)| known == name).count();
                problems.push(Problem {
                    at,
                    says: match known {
                        0 => format!("refers to [[{name}{tail}]], and nothing in this agreement is named \"{name}\". Give the clause it means that name, or remove the reference."),
                        1 => format!("refers to [[{name}{tail}]], and \"{name}\" has no part {tail}. Point it at a part that is there, or at the whole clause: [[{name}]]."),
                        _ => format!("refers to [[{name}{tail}]], and more than one thing in this agreement is named \"{name}\" (a promise and a block of that kind). Rename the promise, so the reference means one thing."),
                    },
                });
            }
        }
    }
    if count > MAX_REFERENCES {
        problems.push(Problem { at: "blocks".into(), says: format!("has {count} references between clauses. An agreement has {MAX_REFERENCES} at most.") });
    }
    problems
}

/// The numbered clauses of an agreement with references still as written,
/// and what each can be referred to by (the place of its clause in the list).
fn sections_of(agreement: &Agreement, show: &dyn Show) -> (Vec<Section>, Vec<(String, usize)>) {
    let s = summary_before_references(agreement, show);
    (s.0.in_order, s.1)
}

impl Referred {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({ "from": self.from, "to": self.to, "heading": self.heading, "text": self.text })
    }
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

/// Text on one line: every run of white space, line breaks among it, is
/// one space.
fn one_line(text: &str) -> String {
    text.split(|c: char| c.is_whitespace() || matches!(c, '\u{2028}' | '\u{2029}')).filter(|word| !word.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The most of a clause's words shown where a reference points at it.
const REFERRED_CHARS: usize = 200;

/// The most references the written words of one agreement can make.
pub const MAX_REFERENCES: usize = 500;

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
/// A line right under a paragraph or an item, with no empty line between,
/// is more of the same part. A list with no paragraph above it is read one
/// level up, each item beside the others, so no text is ever left out,
/// moved under something it was not written under, or shown without a
/// place.
pub fn clause_lines(number: u32, text: &str) -> Vec<Line> {
    // (level, text), before numbering.
    let mut parts: Vec<(u8, String)> = Vec::new();
    // True while a plain line would carry on the part before it.
    let mut joins = false;
    // True while the items stand with no paragraph above them: a list
    // that opens a clause is its paragraphs, each item beside the others.
    let mut lifted = false;
    // The level the indented items of this run stand at: items written
    // at one indent stay beside each other, wherever the first one landed.
    let mut indented_at: Option<u8> = None;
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
                if above == 0 {
                    lifted = true;
                }
                let wanted: u8 = if indented { 3 } else { 2 } - u8::from(lifted);
                let level = match indented_at {
                    Some(level) if indented => level,
                    _ => wanted.min(above + 1),
                };
                indented_at = indented.then_some(level);
                parts.push((level, item.to_string()));
                joins = true;
            }
            _ => match parts.last_mut() {
                // A line right under a paragraph or an item is more of it.
                Some((_, said)) if joins => {
                    said.push('\n');
                    said.push_str(line.trim());
                }
                _ => {
                    parts.push((1, line.trim().to_string()));
                    joins = true;
                    lifted = false;
                    indented_at = None;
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
    let (mut s, names) = summary_before_references(agreement, show);
    // References read as the number of what they point at.
    let numbered = s.in_order.clone();
    let mut references = Vec::new();
    for section in s.in_order.iter_mut().filter(|section| section.written) {
        for line in &mut section.lines {
            let from = line.reference.clone();
            line.text = resolved(&line.text, &names, &numbered, |to_section, to_line, to| {
                // How what is pointed at begins. An author's words are shown
                // as a reader sees them; a rule's sentence is left as it is.
                let whole = if to_section.written { resolved(&to_line.text, &names, &numbered, |_, _, _| {}) } else { to_line.text.clone() };
                let begins: String = whole.chars().take(REFERRED_CHARS).collect();
                let cut = begins.len() < whole.len();
                references.push(Referred { from: from.clone(), to: to.to_string(), heading: to_section.heading.clone(), text: if cut { format!("{begins}...") } else { begins } })
            });
        }
    }
    for written in &mut s.written {
        written.text = resolved(&written.text, &names, &numbered, |_, _, _| {});
    }
    s.references = references;
    s
}

fn summary_before_references(agreement: &Agreement, show: &dyn Show) -> (Summary, Vec<(String, usize)>) {
    let mut names: Vec<(String, usize)> = Vec::new();
    let mut s = Summary { which_wins: Vec::new(), enforced: Vec::new(), ais: Vec::new(), public: String::new(), promised: Vec::new(), written: Vec::new(), in_order: Vec::new(), references: Vec::new(), attachments: Vec::new(), notes: Vec::new() };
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
                    // One sentence on one line, whatever its author's words or a name hold.
                    s.ais.push(one_line(&format!("{} is an AI. Until {} it may: {} {} answers for it. An AI never signs.", ai.name, show.when(&ai.until), ai.may.trim(), show.person(&ai.answers_to))));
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
            Block::Clause { heading, text, .. } => s.written.push(Written { heading: heading.clone(), text: text.clone() }),
            Block::Reserved { kind, text } => {
                s.written.push(Written { heading: None, text: text.clone() });
                s.notes.push(format!("The section about {} is written only: nothing in it is enforced.", kind.replace('_', " ")));
            }
        }
        let number = s.in_order.len() as u32 + 1;
        // A rule's sentences are this library's: each is one line, whatever
        // a name or an author's words inside it hold. They are never read
        // again for paragraphs, items or references.
        let said = |sentences: &[String]| sentences.to_vec();
        let (kind, heading, written, text): (String, Option<String>, bool, Vec<String>) = match block {
            // Who is agreeing is not a clause.
            Block::Parties { .. } => continue,
            Block::Clause { heading, text, .. } => ("clause".to_string(), heading.clone(), true, vec![text.clone()]),
            Block::Reserved { kind, text } => (kind.clone(), None, true, vec![text.clone()]),
            Block::Dates { .. } => ("dates".into(), Some("Dates".into()), false, said(&s.enforced[before.0..])),
            Block::Review { .. } => ("review".into(), Some("Review".into()), false, said(&s.enforced[before.0..])),
            Block::Witnesses { .. } => ("witnesses".into(), Some("Who else can read it".into()), false, said(&s.enforced[before.0..])),
            Block::Ending { .. } => ("ending".into(), Some("Ending".into()), false, said(&s.enforced[before.0..])),
            Block::Changing { .. } => ("changing".into(), Some("Changes".into()), false, said(&s.enforced[before.0..])),
            Block::Ais { .. } => ("ais".into(), Some("AIs".into()), false, said(&s.ais[before.1..])),
            Block::Promise { .. } => ("promise".into(), Some("Promise".into()), false, said(&s.promised[before.2..])),
        };
        let lines = if written {
            clause_lines(number, &text[0])
        } else {
            let many = text.len() > 1;
            text.iter()
                .enumerate()
                .map(|(i, sentence)| {
                    let reference = if many { format!("{number}.{}", i + 1) } else { number.to_string() };
                    Line { level: 1, number: if many { reference.clone() } else { String::new() }, reference, text: one_line(sentence) }
                })
                .collect()
        };
        if lines.is_empty() {
            continue;
        }
        match block {
            Block::Clause { name: Some(name), .. } => names.push((name.clone(), s.in_order.len())),
            Block::Clause { .. } => {}
            Block::Promise { id, .. } => names.push((id.clone(), s.in_order.len())),
            // A block there is one of is referred to by its kind.
            _ => names.push((kind.clone(), s.in_order.len())),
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
    // A reader is told of everything they sign over, the look of a picture too.
    let looked: Vec<String> = agreement.attachments.iter().filter(|a| a.perceptual.is_some()).map(|a| one_line(&a.name)).collect();
    if !looked.is_empty() {
        s.notes.push(format!("This agreement holds a fingerprint of how {} {}, so a resized copy can be told from another file. It is a hint: the attached file is the one with the hash named.", list(&looked), if looked.len() == 1 { "looks" } else { "look" }));
    }
    if agreement.written_by_program {
        s.notes.push("Written by a program.".into());
    }
    if agreement.has_custom {
        s.notes.push("Carries extra data that Flowsta Vault does not read.".into());
    }
    if agreement.replaces.is_some() {
        s.notes.push("This is a new version of an earlier agreement.".into());
    }
    (s, names)
}
