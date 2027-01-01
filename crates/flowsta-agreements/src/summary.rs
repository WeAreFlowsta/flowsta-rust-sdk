//! The summary a person reads before signing, written from the blocks
//! themselves and never taken from whoever wrote the document.

use crate::check::{Agreement, Block, Needed, Party, Problem, Public, SignsFor, Who, Wins};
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
    /// Each person who signs for someone else, as the document says it.
    pub signs_for: Vec<SignsFor>,
    /// The terms the agreement defines, with where and how often each is used.
    pub terms: Vec<TermShown>,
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
    /// For a table block: its rows of cells, as plain words.
    pub table: Option<TableShown>,
}

/// A table as it is shown: rows of cells, the first naming the columns
/// when `header` is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableShown {
    pub header: bool,
    pub rows: Vec<Vec<String>>,
}

/// A run of a line's words that is shown one way.
///
/// In an author's words, `**words**` are bold and `*words*` are italic:
/// the mark opens against a word and closes against one, on the same
/// line, and a mark with no partner is shown as it was typed. A reference
/// is its own piece, so a program can show what is a real link and what
/// is a number someone typed. A use of a defined term is its own piece
/// too.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Piece {
    pub text: String,
    pub bold: bool,
    pub italic: bool,
    /// For a reference: the part it points at, "3.2(a)".
    pub refers_to: Option<String>,
    /// For a use of a defined term: the term as it is defined.
    pub term: Option<String>,
}

impl Piece {
    fn plain(text: impl Into<String>) -> Piece {
        Piece { text: text.into(), bold: false, italic: false, refers_to: None, term: None }
    }
}

/// A defined term as a reader is shown it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermShown {
    pub term: String,
    /// The part that defines it: "3.1".
    pub defined_at: String,
    /// The heading of the clause that defines it, when it has one.
    pub heading: Option<String>,
    /// How the defining words begin.
    pub text: String,
    /// How many times it is used outside the part that defines it.
    pub uses: usize,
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
    /// The words as plain text: marks for bold and italic taken out, the
    /// backslash before a plain star taken out, and each reference as the
    /// number it points at.
    pub text: String,
    /// The same words in pieces, each shown one way. Joined, they are `text`.
    pub pieces: Vec<Piece>,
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
fn target<'a>(names: &[(String, usize)], sections: &'a [Section], name: &str, tail: &str) -> Option<(&'a Section, Option<&'a Line>)> {
    let mut named = names.iter().filter(|(known, _)| known == name);
    let section = &sections[named.next()?.1];
    // A name two things answer to points at neither.
    if named.next().is_some() {
        return None;
    }
    let wanted = format!("{}{tail}", section.number);
    match tail {
        // The whole clause; a table has no lines and is pointed at whole.
        "" => Some((section, section.lines.first())),
        _ => section.lines.iter().find(|line| line.reference == wanted).map(|line| (section, Some(line))),
    }
}

/// The places in `raw` where `**` and `*` open and close bold and italic:
/// (where the mark is, and how long: one star italic, two bold, three
/// both). A mark opens at the start of a word and closes at the end of one,
/// on one line. Everything else is words and is shown as typed: a mark with
/// no partner, a star between letters or numbers ("2*3*4"), a star with a
/// space on each side, a star among punctuation ("*.*", "(*)"), and a run
/// of four or more.
///
/// A backslash straight before a star makes that star a plain star: it is
/// never a mark, and the backslash is not shown. It is given back as a
/// mark of length 0 at the backslash's place.
fn emphasis(raw: &str, refs: &[std::ops::Range<usize>]) -> Vec<(usize, usize)> {
    let bytes = raw.as_bytes();
    // (place, length, can open, can close)
    let mut marks: Vec<(usize, usize, bool, bool)> = Vec::new();
    let mut escapes: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] != b'*' || refs.iter().any(|r| r.contains(&at)) {
            at += 1;
            continue;
        }
        if at > 0 && bytes[at - 1] == b'\\' {
            escapes.push((at - 1, 0));
            at += 1;
            continue;
        }
        let run = bytes[at..].iter().take_while(|c| **c == b'*').count();
        if run <= 3 {
            let before = raw[..at].chars().next_back();
            let after = raw[at + run..].chars().next();
            // What a mark stands against is the edge of a word: a letter or
            // number, or the quote or bracket around one.
            let opens = after.is_some_and(|c| c.is_alphanumeric() || matches!(c, '"' | '\'' | '(' | '[')) && !before.is_some_and(char::is_alphanumeric);
            let closes = before.is_some_and(|c| c.is_alphanumeric() || matches!(c, '"' | '\'' | ')' | ']' | '.')) && !after.is_some_and(char::is_alphanumeric);
            // A star that could be either ("*" in quotes) is a star.
            if !(opens && closes) {
                marks.push((at, run, opens, closes));
            }
        }
        at += run;
    }
    let mut paired: Vec<(usize, usize)> = Vec::new();
    for length in [3, 2, 1] {
        let mut open: Option<usize> = None;
        for (place, _, can_open, can_close) in marks.iter().filter(|mark| mark.1 == length) {
            match open {
                Some(from) if *can_close && !raw[from..*place].contains('\n') && *place > from + length => {
                    paired.push((from, length));
                    paired.push((*place, length));
                    open = None;
                }
                _ if *can_open => open = Some(*place),
                _ => {}
            }
        }
    }
    paired.extend(escapes);
    paired.sort();
    paired
}

/// An author's line in pieces: bold and italic, each reference that
/// resolves as the number it points at, and each use of a defined term.
/// `each` is told of every reference.
fn pieces_of(raw: &str, names: &[(String, usize)], sections: &[Section], terms: &[&str], mut each: impl FnMut(&Section, Option<&Line>, &str)) -> Vec<Piece> {
    let refs: Vec<(std::ops::Range<usize>, String)> = references_in(raw)
        .into_iter()
        .filter_map(|(place, name, tail)| {
            let (section, line) = target(names, sections, name, tail)?;
            let to = match line {
                Some(line) if !tail.is_empty() => line.reference.clone(),
                _ => section.number.to_string(),
            };
            each(section, line, &to);
            Some((place, to))
        })
        .collect();
    let marks = emphasis(raw, &refs.iter().map(|(place, _)| place.clone()).collect::<Vec<_>>());
    let mut pieces: Vec<Piece> = Vec::new();
    let (mut bold, mut italic, mut at) = (false, false, 0);
    let (mut next_ref, mut next_mark) = (0, 0);
    let words = |pieces: &mut Vec<Piece>, text: &str, bold: bool, italic: bool| {
        // Each use of a defined term, as whole words, is its own piece.
        // Every term is looked for once: the first in the text wins, and of
        // two at one place the longer.
        let mut found: Vec<(usize, &str)> = terms.iter().flat_map(|term| uses_of(text, term).into_iter().map(move |at| (at, *term))).collect();
        found.sort_by_key(|(at, term)| (*at, std::cmp::Reverse(term.len())));
        let mut done = 0;
        for (at, term) in found {
            if at < done {
                continue;
            }
            if at > done {
                pieces.push(Piece { bold, italic, ..Piece::plain(&text[done..at]) });
            }
            pieces.push(Piece { bold, italic, term: Some(term.to_string()), ..Piece::plain(term) });
            done = at + term.len();
        }
        if done < text.len() {
            pieces.push(Piece { bold, italic, ..Piece::plain(&text[done..]) });
        }
    };
    loop {
        let reference = refs.get(next_ref);
        let mark = marks.get(next_mark);
        let stop = match (reference, mark) {
            (Some((place, _)), Some((mark_at, _))) => place.start.min(*mark_at),
            (Some((place, _)), None) => place.start,
            (None, Some((mark_at, _))) => *mark_at,
            (None, None) => raw.len(),
        };
        if stop > at {
            words(&mut pieces, &raw[at..stop], bold, italic);
        }
        match (reference, mark) {
            (Some((place, to)), _) if place.start == stop => {
                pieces.push(Piece { bold, italic, refers_to: Some(to.clone()), ..Piece::plain(format!("clause {to}")) });
                at = place.end;
                next_ref += 1;
            }
            // The backslash before a plain star is passed over; the star is words.
            (_, Some((mark_at, 0))) if *mark_at == stop => {
                at = mark_at + 1;
                next_mark += 1;
            }
            (_, Some((mark_at, length))) if *mark_at == stop => {
                if *length >= 2 {
                    bold = !bold
                }
                if *length != 2 {
                    italic = !italic
                }
                at = mark_at + length;
                next_mark += 1;
            }
            _ => break,
        }
    }
    pieces
}

/// Where `term` stands in `text` as whole words: not against a letter or a
/// number on either side. Each place is past the one before.
fn uses_of(text: &str, term: &str) -> Vec<usize> {
    let mut found = Vec::new();
    if term.is_empty() {
        return found;
    }
    let mut from = 0;
    while let Some(at) = text[from..].find(term).map(|at| at + from) {
        let end = at + term.len();
        if !text[..at].chars().next_back().is_some_and(char::is_alphanumeric) && !text[end..].chars().next().is_some_and(char::is_alphanumeric) {
            found.push(at);
            from = end;
        } else {
            from = at + text[at..].chars().next().map_or(1, char::len_utf8);
        }
    }
    found
}

fn joined(pieces: &[Piece]) -> String {
    pieces.iter().map(|piece| piece.text.as_str()).collect()
}

/// An author's line as plain words: no marks, references as numbers.
fn plain_of(raw: &str, names: &[(String, usize)], sections: &[Section]) -> String {
    joined(&pieces_of(raw, names, sections, &[], |_, _, _| {}))
}

/// A table's cells in words, for where a table is spoken of in a line.
fn table_words(rows: &[Vec<String>]) -> String {
    rows.iter().map(|row| row.join(" | ")).collect::<Vec<_>>().join("\n")
}

/// A term's place as it is written, in its name and what follows it.
fn place_of(defined_in: &str) -> (&str, &str) {
    let name_len = defined_in.bytes().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_').count();
    defined_in.split_at(name_len)
}

/// The words a term's place holds, as they were written.
fn defining_words(section: &Section, line: Option<&Line>, tail: &str) -> String {
    match (line, &section.table) {
        (Some(line), _) if !tail.is_empty() => line.text.clone(),
        (_, Some(table)) => table_words(&table.rows),
        _ => section.lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>().join("\n"),
    }
}

/// Whether the words at a term's place hold the term, as whole words in
/// the text a reader is shown.
fn holds(section: &Section, line: Option<&Line>, tail: &str, term: &str, names: &[(String, usize)], sections: &[Section]) -> bool {
    let shown = |line: &Line| !uses_of(&plain_of(&line.text, names, sections), term).is_empty();
    match (line, &section.table) {
        (Some(line), _) if !tail.is_empty() => shown(line),
        (_, Some(table)) => table.rows.iter().flatten().any(|cell| !uses_of(cell, term).is_empty()),
        _ => section.lines.iter().any(shown),
    }
}

/// The defined terms of a checked document that point at nothing, or at
/// words that do not hold the term.
pub(crate) fn term_problems(agreement: &Agreement) -> Vec<Problem> {
    if agreement.terms.is_empty() {
        return Vec::new();
    }
    let (sections, names) = sections_of(agreement, &Plain);
    let mut problems = Vec::new();
    for (i, defined) in agreement.terms.iter().enumerate() {
        let (name, tail) = place_of(&defined.defined_in);
        let says = match target(&names, &sections, name, tail) {
            None => Some(format!("says \"{}\" is defined in \"{}\", and nothing in this agreement is that. Name the clause that says what the term means.", defined.term, defined.defined_in)),
            Some((section, _)) if !section.written => Some(format!("says \"{}\" is defined in a rule, which nobody wrote. A term is defined in a clause of the author's own words.", defined.term)),
            // Held as a reader sees those words: whole, and not in a
            // reference's name or across two cells of a table.
            Some((section, line)) if !holds(section, line, tail, &defined.term, &names, &sections) => {
                Some(format!("says \"{}\" is defined in clause {}, and those words do not hold the term. Write the term there as it is spelled here.", defined.term, line.filter(|_| !tail.is_empty()).map_or(section.number.to_string(), |line| line.reference.clone())))
            }
            Some(_) => None,
        };
        if let Some(says) = says {
            problems.push(Problem { at: format!("terms[{i}]"), says });
        }
    }
    problems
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
                None | Some(' ' | '\n' | '\t' | '!' | '?' | ')' | '"' | '\'') => false,
                // A comma or colon, and then no letter or number straight after it.
                Some(',' | ';' | ':') => following.next().is_some_and(char::is_alphanumeric),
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
        let piece = |p: &Piece| serde_json::json!({ "text": p.text, "bold": p.bold, "italic": p.italic, "refers_to": p.refers_to, "term": p.term });
        serde_json::json!({
            "number": self.number, "kind": self.kind, "heading": self.heading, "written": self.written,
            "lines": self.lines.iter().map(|l| serde_json::json!({ "level": l.level, "number": l.number, "reference": l.reference, "text": l.text, "pieces": l.pieces.iter().map(piece).collect::<Vec<_>>() })).collect::<Vec<_>>(),
            "table": self.table.as_ref().map(|t| serde_json::json!({ "header": t.header, "rows": t.rows })),
        })
    }
}

impl TermShown {
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::json!({ "term": self.term, "defined_at": self.defined_at, "heading": self.heading, "text": self.text, "uses": self.uses })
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
                Line { level, number: shown, reference: within.clone(), pieces: vec![Piece::plain(text.clone())], text }
            }
            2 => {
                item += 1;
                sub = 0;
                let shown = format!("({})", letters(item));
                under = format!("{within}{shown}");
                Line { level, number: shown, reference: under.clone(), pieces: vec![Piece::plain(text.clone())], text }
            }
            _ => {
                sub += 1;
                let shown = format!("({})", roman(sub));
                Line { level, reference: format!("{under}{shown}"), number: shown, pieces: vec![Piece::plain(text.clone())], text }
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
    // The roles as they are read, not as the file spells them: "first party".
    let roles = list(&who.roles.iter().map(|role| role.replace('_', " ")).collect::<Vec<_>>());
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
    // The author's words as a reader sees them: bold and italic, each
    // reference as the number it points at, each use of a defined term.
    let numbered = s.in_order.clone();
    let terms: Vec<&str> = agreement.terms.iter().map(|defined| defined.term.as_str()).collect();
    let mut references = Vec::new();
    for section in s.in_order.iter_mut().filter(|section| section.written) {
        for line in &mut section.lines {
            let from = line.reference.clone();
            line.pieces = pieces_of(&line.text, &names, &numbered, &terms, |to_section, to_line, to| {
                // How what is pointed at begins. An author's words are shown
                // as a reader sees them; a rule's sentence is left as it is.
                let whole = match (to_line, &to_section.table) {
                    (Some(to_line), _) if to_section.written => plain_of(&to_line.text, &names, &numbered),
                    (Some(to_line), _) => to_line.text.clone(),
                    (None, Some(table)) => table_words(&table.rows),
                    (None, None) => String::new(),
                };
                let begins: String = whole.chars().take(REFERRED_CHARS).collect();
                let cut = begins.len() < whole.len();
                references.push(Referred { from: from.clone(), to: to.to_string(), heading: to_section.heading.clone(), text: if cut { format!("{begins}...") } else { begins } })
            });
            line.text = joined(&line.pieces);
        }
    }
    // The older list of written words reads the same; a table's cells are plain words and stay as typed.
    let tables: Vec<bool> = agreement.blocks.iter().filter(|block| matches!(block, Block::Clause { .. } | Block::Reserved { .. } | Block::Table { .. })).map(|block| matches!(block, Block::Table { .. })).collect();
    for (written, table) in s.written.iter_mut().zip(tables) {
        if !table {
            written.text = written.text.split('\n').map(|line| plain_of(line, &names, &numbered)).collect::<Vec<_>>().join("\n");
        }
    }
    s.references = references;
    // Each defined term: where it is defined, how that begins, and how often it is used elsewhere.
    for defined in &agreement.terms {
        let (name, tail) = place_of(&defined.defined_in);
        let Some((section, line)) = target(&names, &s.in_order, name, tail) else { continue };
        let part = line.filter(|_| !tail.is_empty());
        let whole = defining_words(section, line, tail);
        let begins: String = whole.chars().take(REFERRED_CHARS).collect();
        let uses_in = |lines: &[Line]| lines.iter().flat_map(|line| &line.pieces).filter(|piece| piece.term.as_deref() == Some(defined.term.as_str())).count();
        let everywhere: usize = s.in_order.iter().map(|section| uses_in(&section.lines)).sum();
        let at_home = match part {
            Some(line) => uses_in(std::slice::from_ref(line)),
            None => uses_in(&section.lines),
        };
        s.terms.push(TermShown { term: defined.term.clone(), defined_at: part.map_or(section.number.to_string(), |line| line.reference.clone()), heading: section.heading.clone(), text: if begins.len() < whole.len() { format!("{begins}...") } else { begins }, uses: everywhere - at_home });
    }
    let unused: Vec<String> = s.terms.iter().filter(|shown| shown.uses == 0).map(|shown| format!("\"{}\"", shown.term)).collect();
    if !unused.is_empty() {
        s.notes.push(format!("{} {} defined and not used anywhere else.", list(&unused), if unused.len() == 1 { "is" } else { "are" }));
    }
    s
}

fn summary_before_references(agreement: &Agreement, show: &dyn Show) -> (Summary, Vec<(String, usize)>) {
    let mut names: Vec<(String, usize)> = Vec::new();
    let mut s = Summary { which_wins: Vec::new(), enforced: Vec::new(), ais: Vec::new(), public: String::new(), promised: Vec::new(), written: Vec::new(), in_order: Vec::new(), references: Vec::new(), signs_for: Vec::new(), terms: Vec::new(), attachments: Vec::new(), notes: Vec::new() };
    match agreement.if_words_and_rules_disagree {
        Some(Wins::Words) => s.which_wins.push("If the written clauses and the rules disagree, the written clauses win.".into()),
        Some(Wins::Rules) => s.which_wins.push("If the written clauses and the rules disagree, the rules win.".into()),
        None => {}
    }
    if !agreement.attachments.is_empty() {
        s.which_wins.push(if agreement.attachment_wins { "If this document and an attached file disagree, the attached file wins." } else { "If this document and an attached file disagree, this document wins." }.into());
    }

    let signs_for: &[SignsFor] = agreement.signs_for();
    s.signs_for = signs_for.to_vec();
    if !signs_for.is_empty() {
        s.notes.push("Who a person signs for is what this agreement says. Nothing checks it: each person signs with their own identity, and that signature is what is proven.".into());
    }
    for (role, holders) in agreement.roles() {
        let names: Vec<String> = holders
            .iter()
            .map(|p| {
                let name = party(p, show);
                // Who they sign for is the document's own words: set in quotes, never as the Vault's.
                match signs_for.iter().find(|s| s.role == *role && matches!(p, Party::Person(did) if *did == s.person)) {
                    Some(SignsFor { for_whom, as_what: Some(as_what), .. }) => format!("{name}, signing for \"{for_whom}\" as \"{as_what}\""),
                    Some(SignsFor { for_whom, .. }) => format!("{name}, signing for \"{for_whom}\""),
                    None => name,
                }
            })
            .collect();
        // The role as it is read, not as the file spells it: "Big party".
        let read = role.replace('_', " ");
        let mut letters = read.chars();
        let read = letters.next().map(|first| first.to_uppercase().chain(letters).collect::<String>()).unwrap_or_default();
        // Where someone signs for another, each holder stands apart: a name in quotes is never read on into the next.
        let held = if signs_for.iter().any(|s| s.role == *role) { names.join("; ") } else { list(&names) };
        s.enforced.push(format!("{read}: {held}."));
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
                s.enforced.push(format!("{} can read this agreement and {} sent every change. An observer is not a party and does not sign.", list(&names), if names.len() == 1 { "is" } else { "are" }));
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
            Block::Table { heading, rows, .. } => s.written.push(Written { heading: heading.clone(), text: table_words(rows) }),
            Block::Reserved { kind, text } => {
                s.written.push(Written { heading: None, text: text.clone() });
                s.notes.push(format!("The section about {} is shown in its own words here. An agreement by itself holds nobody to it; a team keeps to the rules behind it, which the team's page says.", kind.replace('_', " ")));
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
            // A table's cells are plain words: never read for paragraphs, marks or references.
            Block::Table { heading, .. } => ("table".to_string(), heading.clone(), true, Vec::new()),
            Block::Reserved { kind, text } => (kind.clone(), None, true, vec![text.clone()]),
            Block::Dates { .. } => ("dates".into(), Some("Dates".into()), false, said(&s.enforced[before.0..])),
            Block::Review { .. } => ("review".into(), Some("Review".into()), false, said(&s.enforced[before.0..])),
            Block::Witnesses { .. } => ("witnesses".into(), Some("Who else can read it".into()), false, said(&s.enforced[before.0..])),
            Block::Ending { .. } => ("ending".into(), Some("Ending".into()), false, said(&s.enforced[before.0..])),
            Block::Changing { .. } => ("changing".into(), Some("Changes".into()), false, said(&s.enforced[before.0..])),
            Block::Ais { .. } => ("ais".into(), Some("AIs".into()), false, said(&s.ais[before.1..])),
            Block::Promise { .. } => ("promise".into(), Some("Promise".into()), false, said(&s.promised[before.2..])),
        };
        let lines = if matches!(block, Block::Table { .. }) {
            Vec::new()
        } else if written {
            clause_lines(number, &text[0])
        } else {
            let many = text.len() > 1;
            text.iter()
                .enumerate()
                .map(|(i, sentence)| {
                    let reference = if many { format!("{number}.{}", i + 1) } else { number.to_string() };
                    let text = one_line(sentence);
                    Line { level: 1, number: if many { reference.clone() } else { String::new() }, reference, pieces: vec![Piece::plain(text.clone())], text }
                })
                .collect()
        };
        if lines.is_empty() && !matches!(block, Block::Table { .. }) {
            continue;
        }
        match block {
            Block::Clause { name: Some(name), .. } | Block::Table { name: Some(name), .. } => names.push((name.clone(), s.in_order.len())),
            Block::Clause { .. } | Block::Table { .. } => {}
            Block::Promise { id, .. } => names.push((id.clone(), s.in_order.len())),
            // A block there is one of is referred to by its kind.
            _ => names.push((kind.clone(), s.in_order.len())),
        }
        let table = match block {
            Block::Table { header, rows, .. } => Some(TableShown { header: *header, rows: rows.clone() }),
            _ => None,
        };
        s.in_order.push(Section { number, kind, heading, written, lines, table });
    }
    s.public = match agreement.public {
        Public::Sealed => "Private agreement, with public signature. The public can see that each party sealed something, and when. Not what, and not with whom.",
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
