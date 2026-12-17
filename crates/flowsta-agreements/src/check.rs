//! Reading a document in the format and saying, in plain words, everything
//! that is wrong with it.

use crate::moment::Moment;
use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The name of the format, and the value of every document's `format`.
pub const FORMAT: &str = "flowsta.agreement.v1";
/// The largest document, as canonical JSON.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;
pub const MAX_TITLE: usize = 200;
pub const MAX_BLOCKS: usize = 200;
pub const MAX_PARTIES: usize = 100;
pub const MAX_CLAUSE: usize = 20_000;
pub const MAX_ATTACHMENTS: usize = 50;
pub const MAX_AIS: usize = 20;
/// The longest a notice, a review interval or a cover can be.
pub const MAX_DAYS: u64 = 3650;
pub const MAX_COVER: u64 = 1000;

/// Blocks the format keeps a place for and this version does not read.
/// Each carries its sentence in `text`; nothing in it is enforced yet.
pub const RESERVED_BLOCKS: [&str; 5] = ["roles", "who_may", "keeping", "payment", "shares"];

/// The kinds of block that are not reserved ones. A block there is only
/// one of can be referred to by its kind: `[[ending]]`.
pub const BLOCK_KINDS: [&str; 10] = ["parties", "dates", "ending", "changing", "review", "witnesses", "ais", "promise", "clause", "table"];

/// A promise's name, as the records about it carry it.
pub fn promise_id_ok(id: &str) -> bool {
    (1..=40).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// One thing wrong with a document: where, and what to do about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The place in the document, as `blocks[2].until`. Empty: the whole document.
    pub at: String,
    pub says: String,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.at.is_empty() {
            f.write_str(&self.says)
        } else {
            write!(f, "{}: {}", self.at, self.says)
        }
    }
}

/// How public an agreement is. Part of the document, so signing agrees to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Public {
    /// Private, with public proof of the date: each party seals it.
    Sealed,
    /// Private, no public trace.
    Nothing,
    /// Parties and signatures public.
    Open,
}

/// Which side wins when two parts of an agreement disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wins {
    Words,
    Rules,
}

/// A person who signs for someone else: a company, a trust, another
/// person. It is part of the document, so everyone who signs has read it;
/// nothing checks that it is true.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignsFor {
    /// The role the person holds for them.
    pub role: String,
    pub person: String,
    /// Who they sign for, as written: "Acme Pty Ltd".
    pub for_whom: String,
    /// In what capacity, when it is said: "Director".
    pub as_what: Option<String>,
}

/// Whether a name is plain words: letters, numbers, single spaces and a
/// few marks, with nothing unseen and nothing that looks like a quotation
/// mark.
pub(crate) fn plain_name(text: &str) -> bool {
    // Letters that show as nothing, or as a quotation mark.
    const NOT_LETTERS: [char; 6] = ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{2ba}', '\u{2ee}'];
    let letter = |c: char| c.is_alphanumeric() && !NOT_LETTERS.contains(&c);
    text.chars().all(|c| letter(c) || matches!(c, ' ' | '-' | '\'' | '&' | '.' | ',' | '/' | '(' | ')'))
        && text.chars().next().is_some_and(letter)
        && text.chars().next_back().is_some_and(|c| letter(c) || matches!(c, '.' | ')'))
        && !text.contains("  ")
        && !text.contains("''")
}

/// The longest name of who a person signs for, and of the capacity.
pub const MAX_SIGNS_FOR: usize = 200;
pub const MAX_SIGNS_AS: usize = 100;

/// Someone who is to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Party {
    /// A person, by identity.
    Person(String),
    /// A team, by the hash of its founding agreement. It signs by its own rule.
    Team(String),
    /// A place held open for someone who has no identity yet, with a label.
    Open(String),
}

impl Party {
    /// How a signature names this party: the identity, or `team:<id>`.
    pub fn reference(&self) -> Option<String> {
        match self {
            Party::Person(did) => Some(did.clone()),
            Party::Team(id) => Some(format!("team:{id}")),
            Party::Open(_) => None,
        }
    }
}

/// How many of the people in the named roles must act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Needed {
    All,
    Count(u32),
    /// A share of them, whatever their number is at the time. A team's
    /// agreement may state one; an agreement between people states a
    /// number or all.
    Share(Share),
}

/// A share of a group of people: a closed list, each with one meaning.
/// They are listed from the smallest to the largest, and that order is
/// relied on: a team's agreement is tightened by moving to a later one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Share {
    /// More than half: 2 of 2, 2 of 3, 3 of 4, 3 of 5.
    MoreThanHalf,
    /// At least two thirds: 2 of 2, 2 of 3, 3 of 4, 4 of 5, 4 of 6.
    TwoThirds,
    /// At least three quarters: 2 of 2, 3 of 3, 3 of 4, 4 of 5, 6 of 8.
    ThreeQuarters,
}

impl Share {
    /// Each share with the word an agreement writes it as.
    pub const ALL: [(Share, &'static str); 3] = [(Share::MoreThanHalf, "more_than_half"), (Share::TwoThirds, "two_thirds"), (Share::ThreeQuarters, "three_quarters")];

    pub fn as_str(self) -> &'static str {
        Share::ALL.iter().find(|(share, _)| *share == self).map(|(_, word)| *word).unwrap_or("")
    }

    pub fn parse(word: &str) -> Option<Share> {
        Share::ALL.iter().find(|(_, written)| *written == word).map(|(share, _)| *share)
    }

    /// How many of `people` make this share. Nobody of nobody.
    pub fn of(self, people: usize) -> usize {
        match self {
            _ if people == 0 => 0,
            Share::MoreThanHalf => people / 2 + 1,
            Share::TwoThirds => (2 * people).div_ceil(3),
            Share::ThreeQuarters => (3 * people).div_ceil(4),
        }
    }
}

impl Needed {
    /// How many of `people` this asks for. A number is given as written,
    /// even when it is more than there are.
    pub fn of(self, people: usize) -> usize {
        match self {
            Needed::All => people,
            Needed::Count(count) => count as usize,
            Needed::Share(share) => share.of(people),
        }
    }
}

/// Who may do something: the roles, and how many of their holders it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    pub roles: Vec<String>,
    pub needed: Needed,
}

/// An AI the agreement names. It never signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedAi {
    pub name: String,
    /// Its identity, when it has one.
    pub ai: Option<String>,
    /// The party who answers for it.
    pub answers_to: String,
    /// What it may do, in the author's words.
    pub may: String,
    pub until: Moment,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Parties { roles: Vec<(String, Vec<Party>)>, signing_order: Vec<String>, signs_for: Vec<SignsFor> },
    Ais { named: Vec<NamedAi> },
    Dates { from: Option<Moment>, until: Option<Moment> },
    Review { every_days: u32 },
    Witnesses { who: Vec<String> },
    Ending { who: Who, notice_days: u32 },
    Changing { who: Who, to_tighten: Option<Who> },
    /// Written words. `name` is a short name other clauses refer to it by
    /// (`[[name]]` in their text, see `summary::clause_lines`); a reader
    /// shows the clause's number in its place, so a reference follows the
    /// clause wherever it is moved.
    Clause { name: Option<String>, heading: Option<String>, text: String },
    /// A table of plain words: a payment schedule, a price list. The
    /// author's own, like a clause. Every row has the same number of cells.
    Table { name: Option<String>, heading: Option<String>, header: bool, rows: Vec<Vec<String>> },
    /// One thing a party is to do for another: who does it, for whom, what
    /// in one line, and by when. Recorded, not enforced: the one who
    /// promised says when it is done and the other says it was received
    /// (see `signed::promises`).
    Promise { id: String, who: String, to: Option<String>, what: String, by: Option<Moment> },
    /// A block this version keeps a place for and does not enforce.
    Reserved { kind: String, text: String },
}

/// A term the agreement defines: the words, and the clause that says
/// what they mean. A reader marks each use of the term and can show the
/// defining words beside it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinedTerm {
    pub term: String,
    /// Where it is defined, as a reference is written without its
    /// brackets: a clause's name, with a part when it has one ("fee.2(a)").
    pub defined_in: String,
}

/// The most terms one agreement defines.
pub const MAX_TERMS: usize = 200;
/// The most rows and columns of one table, and characters in one cell.
pub const MAX_TABLE_ROWS: usize = 100;
pub const MAX_TABLE_COLUMNS: usize = 8;
pub const MAX_CELL: usize = 500;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub name: String,
    /// What binds: the file's SHA-256. A party's copy is the attached
    /// file when it has this hash, and only then.
    pub sha256: String,
    /// For a picture: a fingerprint of how it looks, in hex. A hint and
    /// nothing more: it lets a program say "this looks like the same
    /// picture, resized or saved again" about a copy whose SHA-256 is not
    /// the one above. It never makes a copy the attached file.
    pub perceptual: Option<String>,
}

/// The maker's offer to pay for other parties' signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cover {
    /// True: the maker covers everyone. False: only a signer who has run out.
    pub everyone: bool,
    pub up_to: u32,
}

/// A document that passed [`check`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    /// SHA-256 of the document's canonical JSON, in hex. What every
    /// signature is over, and how two copies are known to be the same.
    pub hash: String,
    pub title: String,
    pub made_by: Option<String>,
    pub made_at: Option<Moment>,
    pub open_until: Option<Moment>,
    pub public: Public,
    pub blocks: Vec<Block>,
    /// The terms it defines, in the order written.
    pub terms: Vec<DefinedTerm>,
    pub if_words_and_rules_disagree: Option<Wins>,
    /// True when the document says an attached file wins over its own clauses.
    pub attachment_wins: bool,
    pub attachments: Vec<Attachment>,
    pub cover: Option<Cover>,
    /// The hash of the version this one replaces.
    pub replaces: Option<String>,
    pub written_by_program: bool,
    /// True when the document carries data in `custom`, which nothing reads.
    pub has_custom: bool,
    /// For each person who is a party and did not make it: what an invite's
    /// key must be certified for to have made this agreement by naming
    /// them ([`invite_scope`]).
    pub invite_scopes: Vec<String>,
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).unwrap_or_default()),
    }
}

/// Canonical JSON: object keys sorted, no whitespace, everything else as
/// JSON writes it. The same bytes as `flowsta-manifest` writes.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

/// The hash of a document: SHA-256 of its canonical JSON, in hex.
pub fn hash(document: &Value) -> String {
    hex::encode(Sha256::digest(canonical_json(document).as_bytes()))
}

/// The place an invite's key may fill, as the document holds it before
/// anyone is named there.
pub const INVITED_PLACE: &str = "Invited by email";

/// What an invite's key is certified for: the agreement as it stands with
/// `who`'s place still open. Its maker wrote everything else before the
/// invite went out; the key can name one person there and nothing more.
/// It is the `install_id` of the key's certificate: `inv` and the first 61
/// hex characters of SHA-256 over `flowsta-invite-made:v1:` and the
/// canonical JSON of the document with every place `who` holds in the
/// parties block replaced by `{"open":"Invited by email"}`. `None` unless
/// `who` holds exactly one place.
pub fn invite_scope(document: &Value, who: &str) -> Option<String> {
    let mut open = document.clone();
    let mut found = 0;
    for block in open.get_mut("blocks")?.as_array_mut()? {
        if block.get("block").and_then(Value::as_str) != Some("parties") {
            continue;
        }
        for (_, list) in block.get_mut("roles")?.as_object_mut()?.iter_mut() {
            for party in list.as_array_mut()?.iter_mut().filter(|party| party.as_str() == Some(who)) {
                *party = serde_json::json!({ "open": INVITED_PLACE });
                found += 1;
            }
        }
    }
    // One place: a person named in two would have been two invites.
    (found == 1).then(|| invite_scope_as_it_stands(&open))
}

/// The same, for the document as its maker holds it while the invite is
/// out: the invited person's place reads `{"open":"Invited by email"}`.
pub fn invite_scope_as_it_stands(document: &Value) -> String {
    format!("inv{}", &hex::encode(Sha256::digest(format!("flowsta-invite-made:v1:{}", canonical_json(document)).as_bytes()))[..61])
}

/// The Ed25519 key inside a `did:flowsta:uhCAk...` identity. An identity
/// is written one way only: the 3-byte prefix, the key, and the 4 bytes
/// worked out from the key ([`did_of`]), in unpadded base64url. Anything
/// else is not an identity, so two texts are never the same key.
pub fn did_key(did: &str) -> Option<[u8; 32]> {
    let encoded = did.strip_prefix("did:flowsta:")?.strip_prefix('u')?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded).ok()?;
    if raw.len() != 39 || raw[..3] != [0x84, 0x20, 0x24] {
        return None;
    }
    let key: [u8; 32] = raw[3..35].try_into().ok()?;
    (did_of(&key) == did).then_some(key)
}

/// The identity of an Ed25519 key, as it is written: `did:flowsta:u` and
/// the base64url of 39 bytes (the prefix `84 20 24`, the key, and 4 bytes
/// folded from the BLAKE2b-256 of the key). This is the spelling a Vault
/// writes for the identities it holds. A Holochain conductor ends the same
/// key with 4 different bytes (folded from BLAKE2b-128); that is a network
/// address, not an identity, and [`did_key`] does not read it.
pub fn did_of(key: &[u8; 32]) -> String {
    use blake2::digest::{Update, VariableOutput};
    let mut hasher = blake2::Blake2bVar::new(32).expect("32 is a blake2b size");
    hasher.update(key);
    let mut hash = [0u8; 32];
    hasher.finalize_variable(&mut hash).expect("32 bytes out");
    let mut end = [0u8; 4];
    for (i, byte) in hash.iter().enumerate() {
        end[i % 4] ^= byte;
    }
    let mut raw = vec![0x84, 0x20, 0x24];
    raw.extend_from_slice(key);
    raw.extend_from_slice(&end);
    format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn is_role(text: &str) -> bool {
    let mut chars = text.bytes();
    matches!(chars.next(), Some(b'a'..=b'z')) && text.len() <= 40 && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// What is wrong with a piece of text a person will be shown, if anything.
/// Control characters and the characters that reorder text on screen are
/// refused: they let a document read differently from what it says.
pub fn text_problem(text: &str, max: usize, lines: bool) -> Option<String> {
    if text.trim().is_empty() {
        return Some("is empty".to_string());
    }
    if text.chars().count() > max {
        return Some(format!("is longer than {max} characters"));
    }
    for c in text.chars() {
        // Direction overrides, and the two separators a screen may draw as
        // a new line where this format sees none.
        let hidden = matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{2028}' | '\u{2029}');
        let control = c.is_control() && !(lines && (c == '\n' || c == '\t'));
        if hidden || control {
            return Some(format!("holds a character that cannot be shown (U+{:04X}); remove it", c as u32));
        }
    }
    None
}

struct Reader<'a> {
    problems: &'a mut Vec<Problem>,
}

fn here(at: &str, key: &str) -> String {
    if at.is_empty() { key.to_string() } else { format!("{at}.{key}") }
}

impl Reader<'_> {
    fn say(&mut self, at: impl Into<String>, says: impl Into<String>) {
        self.problems.push(Problem { at: at.into(), says: says.into() });
    }

    fn unknown(&mut self, map: &Map<String, Value>, at: &str, known: &[&str]) {
        for key in map.keys() {
            if !known.contains(&key.as_str()) {
                self.say(here(at, key), format!("is not part of the format. The members here are: {}. Anything else goes in the document's \"custom\".", known.join(", ")));
            }
        }
    }

    fn text(&mut self, map: &Map<String, Value>, at: &str, key: &str, max: usize, lines: bool, required: bool) -> Option<String> {
        match map.get(key) {
            None if required => {
                self.say(here(at, key), "is missing. Write it as text.");
                None
            }
            None => None,
            Some(Value::String(text)) => match text_problem(text, max, lines) {
                Some(why) => {
                    self.say(here(at, key), why);
                    None
                }
                None => Some(text.clone()),
            },
            Some(_) => {
                self.say(here(at, key), "must be text, in quotes.");
                None
            }
        }
    }

    /// The short name a clause or a table is referred to by, when it has one.
    fn block_name(&mut self, map: &Map<String, Value>, at: &str) -> Option<String> {
        match map.get("name") {
            None => None,
            Some(Value::String(name)) if promise_id_ok(name) && !BLOCK_KINDS.contains(&name.as_str()) && !RESERVED_BLOCKS.contains(&name.as_str()) => Some(name.clone()),
            Some(_) => {
                self.say(here(at, "name"), "must be a short name other clauses can refer to this one by: 1 to 40 of a to z, 0 to 9 and _, and not the name of a kind of block.");
                None
            }
        }
    }

    fn moment(&mut self, map: &Map<String, Value>, at: &str, key: &str) -> Option<Moment> {
        let value = map.get(key)?;
        match value.as_str().and_then(Moment::parse) {
            Some(moment) => Some(moment),
            None => {
                self.say(here(at, key), "must be one moment, written with its time and offset: \"2027-01-10T09:00:00Z\" or \"2027-01-10T09:00:00+01:00\".");
                None
            }
        }
    }

    fn whole(&mut self, map: &Map<String, Value>, at: &str, key: &str, min: u64, max: u64, required: bool) -> Option<u32> {
        match map.get(key) {
            None if required => {
                self.say(here(at, key), format!("is missing. Write a whole number from {min} to {max}."));
                None
            }
            None => None,
            Some(value) => match value.as_u64().filter(|n| (min..=max).contains(n)) {
                Some(n) => Some(n as u32),
                None => {
                    self.say(here(at, key), format!("must be a whole number from {min} to {max}."));
                    None
                }
            },
        }
    }

    fn identity(&mut self, value: &Value, at: &str) -> Option<String> {
        match value.as_str().filter(|did| did_key(did).is_some()) {
            Some(did) => Some(did.to_string()),
            None => {
                self.say(at, "must be a Flowsta identity: \"did:flowsta:\" followed by the identity's key. A username is not enough: look the person up and write their identity.");
                None
            }
        }
    }

    fn roles_list(&mut self, value: Option<&Value>, at: &str) -> Vec<String> {
        let Some(items) = value.and_then(Value::as_array).filter(|items| !items.is_empty()) else {
            self.say(at, "must be a list of one or more role names from the parties block, as [\"client\", \"contractor\"].");
            return Vec::new();
        };
        let mut roles = Vec::new();
        for (i, item) in items.iter().enumerate() {
            match item.as_str() {
                Some(role) if roles.iter().any(|r| r == role) => self.say(format!("{at}[{i}]"), "names the same role twice."),
                Some(role) => roles.push(role.to_string()),
                None => self.say(format!("{at}[{i}]"), "must be a role name, in quotes."),
            }
        }
        roles
    }

    /// `who` and `needed` of a block, or of its `to_tighten`.
    fn who(&mut self, map: &Map<String, Value>, at: &str, default: Needed) -> Who {
        let roles = self.roles_list(map.get("who"), &here(at, "who"));
        let needed = match map.get("needed") {
            None => default,
            Some(Value::String(all)) if all == "all" => Needed::All,
            Some(value) => match value.as_u64().filter(|n| (1..=MAX_PARTIES as u64).contains(n)) {
                Some(n) => Needed::Count(n as u32),
                None => {
                    self.say(here(at, "needed"), "must be \"all\" or a whole number from 1 up: how many of the people in those roles it takes.");
                    default
                }
            },
        };
        Who { roles, needed }
    }

    /// A party, and who they sign for and as what when the document says.
    fn party(&mut self, value: &Value, at: &str) -> Option<(Party, Option<(String, Option<String>)>)> {
        const FORM: &str = "must be one of: an identity as text (\"did:flowsta:...\"), {\"person\": \"did:flowsta:...\"}, {\"person\": \"did:flowsta:...\", \"for\": \"who they sign for\", \"as\": \"in what capacity\"}, {\"team\": \"<the team's id>\"}, or {\"open\": \"a label\"} for someone who has no identity yet.";
        match value {
            Value::String(_) => self.identity(value, at).map(|did| (Party::Person(did), None)),
            // A person who signs for someone else: a company, and in what capacity.
            Value::Object(map) if map.contains_key("person") && map.contains_key("for") => {
                self.unknown(map, at, &["person", "for", "as"]);
                let person = map.get("person").and_then(|person| self.identity(person, &here(at, "person")));
                let mut plain = |reader: &mut Self, key: &str, max: usize| {
                    let text = reader.text(map, at, key, max, false, false)?;
                    // These words stand in quotes in the line that says who is
                    // bound: only what is on a short list may be in them, so
                    // nothing can close the quote or read as a second party.
                    if !plain_name(&text) {
                        reader.say(here(at, key), "must be a name in plain words: letters, numbers, single spaces and - ' & . , / ( ) only, starting with a letter or number, with no quotation marks.");
                        return None;
                    }
                    Some(text)
                };
                let for_whom = plain(self, "for", MAX_SIGNS_FOR);
                let as_what = if map.contains_key("as") { Some(plain(self, "as", MAX_SIGNS_AS)?) } else { None };
                Some((Party::Person(person?), Some((for_whom?, as_what))))
            }
            Value::Object(map) if map.len() == 1 => {
                self.party_alone(map, at, FORM).map(|party| (party, None))
            }
            _ => {
                self.say(at, FORM);
                None
            }
        }
    }

    fn party_alone(&mut self, map: &Map<String, Value>, at: &str, form: &str) -> Option<Party> {
        {
            {
                if let Some(person) = map.get("person") {
                    self.identity(person, &here(at, "person")).map(Party::Person)
                } else if let Some(team) = map.get("team") {
                    match team.as_str().filter(|id| is_hash(id)) {
                        Some(id) => Some(Party::Team(id.to_string())),
                        None => {
                            self.say(here(at, "team"), "must be the team's id: 64 characters, 0-9 and a-f.");
                            None
                        }
                    }
                } else if map.contains_key("open") {
                    self.text(map, at, "open", 100, false, true).map(Party::Open)
                } else {
                    self.say(at, form);
                    None
                }
            }
        }
    }

    fn parties(&mut self, map: &Map<String, Value>, at: &str) -> Block {
        self.unknown(map, at, &["block", "roles", "signing_order"]);
        let mut roles = Vec::new();
        let mut signs_for: Vec<SignsFor> = Vec::new();
        let roles_at = here(at, "roles");
        match map.get("roles").and_then(Value::as_object).filter(|roles| !roles.is_empty()) {
            None => self.say(&roles_at, "is missing. Write each role and who holds it, as {\"client\": [\"did:flowsta:...\"], \"contractor\": [\"did:flowsta:...\"]}."),
            Some(written) => {
                for (role, holders) in written {
                    let role_at = here(&roles_at, role);
                    if !is_role(role) {
                        self.say(&role_at, "is not a role name. Use lower-case letters, digits and _, starting with a letter, 40 characters at most.");
                    }
                    let mut parties: Vec<Party> = Vec::new();
                    match holders.as_array().filter(|holders| !holders.is_empty()) {
                        None => self.say(&role_at, "must be a list of one or more parties."),
                        Some(holders) => {
                            for (i, holder) in holders.iter().enumerate() {
                                let party_at = format!("{role_at}[{i}]");
                                if let Some((party, capacity)) = self.party(holder, &party_at) {
                                    if parties.contains(&party) {
                                        self.say(party_at, "is in this role twice.");
                                    } else {
                                        if let (Party::Person(person), Some((for_whom, as_what))) = (&party, capacity) {
                                            signs_for.push(SignsFor { role: role.clone(), person: person.clone(), for_whom, as_what });
                                        }
                                        parties.push(party);
                                    }
                                }
                            }
                        }
                    }
                    roles.push((role.clone(), parties));
                }
            }
        }
        let signing_order = match map.get("signing_order") {
            None => Vec::new(),
            some => self.roles_list(some, &here(at, "signing_order")),
        };
        Block::Parties { roles, signing_order, signs_for }
    }

    fn ais(&mut self, map: &Map<String, Value>, at: &str) -> Block {
        self.unknown(map, at, &["block", "named"]);
        let mut named = Vec::new();
        let named_at = here(at, "named");
        match map.get("named").and_then(Value::as_array).filter(|items| !items.is_empty() && items.len() <= MAX_AIS) {
            None => self.say(&named_at, format!("must be a list of 1 to {MAX_AIS} AIs, each as {{\"name\", \"answers_to\", \"may\", \"until\"}}.")),
            Some(items) => {
                for (i, item) in items.iter().enumerate() {
                    let ai_at = format!("{named_at}[{i}]");
                    let Some(ai) = item.as_object() else {
                        self.say(ai_at, "must be an object: {\"name\", \"answers_to\", \"may\", \"until\"}.");
                        continue;
                    };
                    self.unknown(ai, &ai_at, &["name", "ai", "answers_to", "may", "until"]);
                    let name = self.text(ai, &ai_at, "name", 100, false, true);
                    let identity = ai.get("ai").and_then(|v| self.identity(v, &here(&ai_at, "ai")));
                    let answers_to = match ai.get("answers_to") {
                        Some(v) => self.identity(v, &here(&ai_at, "answers_to")),
                        None => {
                            self.say(here(&ai_at, "answers_to"), "is missing. Every AI named in an agreement has a party who answers for it: write that party's identity.");
                            None
                        }
                    };
                    let may = self.text(ai, &ai_at, "may", 2000, true, true);
                    let until = self.moment(ai, &ai_at, "until");
                    if !ai.contains_key("until") {
                        self.say(here(&ai_at, "until"), "is missing. What an AI may do always has an end date; a person renews it.");
                    }
                    if let (Some(name), Some(answers_to), Some(may), Some(until)) = (name, answers_to, may, until) {
                        named.push(NamedAi { name, ai: identity, answers_to, may, until });
                    }
                }
            }
        }
        Block::Ais { named }
    }

    fn block(&mut self, value: &Value, at: &str) -> Option<Block> {
        let Some(map) = value.as_object() else {
            self.say(at, "must be an object with a \"block\" member that says which block it is.");
            return None;
        };
        let kind = match map.get("block").and_then(Value::as_str) {
            Some(kind) => kind,
            None => {
                self.say(here(at, "block"), "is missing. It says which block this is: parties, dates, ending, changing, review, witnesses, ais, promise or clause.");
                return None;
            }
        };
        Some(match kind {
            "parties" => self.parties(map, at),
            "ais" => self.ais(map, at),
            "dates" => {
                self.unknown(map, at, &["block", "from", "until"]);
                let (from, until) = (self.moment(map, at, "from"), self.moment(map, at, "until"));
                if !map.contains_key("from") && !map.contains_key("until") {
                    self.say(at, "has neither \"from\" nor \"until\". Give at least one, or leave the block out.");
                }
                if let (Some(from), Some(until)) = (&from, &until) {
                    if until.ms <= from.ms {
                        self.say(here(at, "until"), "must be later than \"from\".");
                    }
                }
                Block::Dates { from, until }
            }
            "review" => {
                self.unknown(map, at, &["block", "every_days"]);
                Block::Review { every_days: self.whole(map, at, "every_days", 1, MAX_DAYS, true).unwrap_or(1) }
            }
            "witnesses" => {
                self.unknown(map, at, &["block", "who"]);
                let mut who = Vec::new();
                let who_at = here(at, "who");
                match map.get("who").and_then(Value::as_array).filter(|items| !items.is_empty()) {
                    None => self.say(&who_at, "must be a list of one or more identities."),
                    Some(items) => {
                        for (i, item) in items.iter().enumerate() {
                            if let Some(did) = self.identity(item, &format!("{who_at}[{i}]")) {
                                if who.contains(&did) {
                                    self.say(format!("{who_at}[{i}]"), "is listed twice.");
                                } else {
                                    who.push(did);
                                }
                            }
                        }
                    }
                }
                Block::Witnesses { who }
            }
            "ending" => {
                self.unknown(map, at, &["block", "who", "needed", "notice_days"]);
                let who = self.who(map, at, Needed::Count(1));
                Block::Ending { who, notice_days: self.whole(map, at, "notice_days", 0, MAX_DAYS, false).unwrap_or(0) }
            }
            "changing" => {
                self.unknown(map, at, &["block", "who", "needed", "to_tighten"]);
                let who = self.who(map, at, Needed::All);
                let to_tighten = match map.get("to_tighten") {
                    None => None,
                    Some(Value::Object(tighten)) => {
                        let tighten_at = here(at, "to_tighten");
                        self.unknown(tighten, &tighten_at, &["who", "needed"]);
                        Some(self.who(tighten, &tighten_at, Needed::Count(1)))
                    }
                    Some(_) => {
                        self.say(here(at, "to_tighten"), "must be an object: {\"who\": [roles], \"needed\": a number or \"all\"}.");
                        None
                    }
                };
                Block::Changing { who, to_tighten }
            }
            "promise" => {
                self.unknown(map, at, &["block", "id", "who", "to", "what", "by"]);
                let id = match map.get("id").and_then(Value::as_str) {
                    Some(id) if promise_id_ok(id) => id.to_string(),
                    _ => {
                        self.say(here(at, "id"), "must be a short name for this promise: 1 to 40 of a to z, 0 to 9 and _. The records that say it was done name it.");
                        String::new()
                    }
                };
                let role = |reader: &mut Self, key: &str, required: bool| match map.get(key) {
                    None if !required => None,
                    Some(Value::String(role)) if !role.is_empty() => Some(role.clone()),
                    _ => {
                        reader.say(here(at, key), "must be one of the roles in the parties block.");
                        None
                    }
                };
                let who = role(self, "who", true).unwrap_or_default();
                let to = role(self, "to", false);
                let what = self.text(map, at, "what", MAX_TITLE, false, true).unwrap_or_default();
                let by = if map.contains_key("by") { self.moment(map, at, "by") } else { None };
                Block::Promise { id, who, to, what, by }
            }
            "clause" => {
                self.unknown(map, at, &["block", "name", "heading", "text"]);
                let heading = self.text(map, at, "heading", MAX_TITLE, false, false);
                let name = self.block_name(map, at);
                Block::Clause { name, heading, text: self.text(map, at, "text", MAX_CLAUSE, true, true).unwrap_or_default() }
            }
            "table" => {
                self.unknown(map, at, &["block", "name", "heading", "header", "rows"]);
                let heading = self.text(map, at, "heading", MAX_TITLE, false, false);
                let name = self.block_name(map, at);
                let header = match map.get("header") {
                    None => false,
                    Some(Value::Bool(header)) => *header,
                    Some(_) => {
                        self.say(here(at, "header"), "must be true or false: whether the first row names the columns.");
                        false
                    }
                };
                let mut rows: Vec<Vec<String>> = Vec::new();
                match map.get("rows").and_then(Value::as_array) {
                    Some(items) if (1..=MAX_TABLE_ROWS).contains(&items.len()) => {
                        for (i, item) in items.iter().enumerate() {
                            let row_at = format!("{at}.rows[{i}]");
                            let Some(cells) = item.as_array().filter(|cells| (1..=MAX_TABLE_COLUMNS).contains(&cells.len())) else {
                                self.say(row_at, format!("must be a row of 1 to {MAX_TABLE_COLUMNS} cells, each of them text."));
                                continue;
                            };
                            let mut row = Vec::new();
                            for (c, cell) in cells.iter().enumerate() {
                                match cell {
                                    // An empty cell is a cell: a table has them.
                                    Value::String(text) if text.is_empty() => row.push(String::new()),
                                    Value::String(text) if text.contains('|') => self.say(format!("{row_at}[{c}]"), "has a | in it. Cells are set side by side with that mark between them: write it another way."),
                                    Value::String(text) => match text_problem(text, MAX_CELL, false) {
                                        Some(why) => self.say(format!("{row_at}[{c}]"), why),
                                        None => row.push(text.clone()),
                                    },
                                    _ => self.say(format!("{row_at}[{c}]"), "must be text, in quotes. A number is written as text too."),
                                }
                            }
                            if row.len() == cells.len() {
                                if rows.first().is_some_and(|first| first.len() != row.len()) {
                                    self.say(row_at, format!("has {} cells and the first row has {}. Every row of a table has the same number.", row.len(), rows[0].len()));
                                } else {
                                    rows.push(row);
                                }
                            }
                        }
                        if rows.iter().all(|row| row.iter().all(|cell| cell.trim().is_empty())) {
                            self.say(here(at, "rows"), "has nothing written in it.");
                        }
                    }
                    _ => self.say(here(at, "rows"), format!("must be a list of 1 to {MAX_TABLE_ROWS} rows, each a list of cells.")),
                }
                Block::Table { name, heading, header, rows }
            }
            reserved if RESERVED_BLOCKS.contains(&reserved) => {
                self.unknown(map, at, &["block", "text", "custom"]);
                if map.get("custom").is_some_and(|custom| !custom.is_object()) {
                    self.say(here(at, "custom"), "must be an object.");
                }
                let text = self.text(map, at, "text", MAX_CLAUSE, true, true).unwrap_or_default();
                Block::Reserved { kind: reserved.to_string(), text }
            }
            other => {
                self.say(here(at, "block"), format!("\"{other}\" is not a block of this format. The blocks are: parties, dates, ending, changing, review, witnesses, ais, promise, clause, table. Anything written goes in a clause."));
                return None;
            }
        })
    }
}

/// Every number that two programs could write differently, by its place.
fn numbers(v: &Value, at: &str, reader: &mut Reader<'_>) {
    match v {
        Value::Number(n) => {
            if n.as_u64().is_none_or(|u| u > (1 << 53)) {
                reader.say(at, "is a number other than a whole number from 0 up. Write anything else as text.");
            }
        }
        Value::Object(map) => {
            for (k, x) in map {
                numbers(x, &here(at, k), reader);
            }
        }
        Value::Array(items) => {
            for (i, x) in items.iter().enumerate() {
                numbers(x, &format!("{at}[{i}]"), reader);
            }
        }
        _ => {}
    }
}

const TOP: [&str; 15] = [
    "format",
    "title",
    "made_by",
    "made_at",
    "open_until",
    "public",
    "blocks",
    "if_words_and_rules_disagree",
    "if_document_and_attachment_disagree",
    "attachments",
    "terms",
    "cover",
    "replaces",
    "written_by",
    "custom",
];

/// Checks a document against the format. `Ok` is a document that can be
/// shown as a draft; [`Agreement::before_sending`] and
/// [`Agreement::before_signing`] say what a draft still lacks. `Err` lists
/// every problem found, each in words that can be handed back to whoever
/// wrote the document.
pub fn check(document: &Value) -> Result<Agreement, Vec<Problem>> {
    let mut problems = Vec::new();
    let mut r = Reader { problems: &mut problems };
    let Some(map) = document.as_object() else {
        return Err(vec![Problem { at: String::new(), says: "An agreement is one JSON object: it starts with { and ends with }.".to_string() }]);
    };
    if canonical_json(document).len() > MAX_DOCUMENT_BYTES {
        return Err(vec![Problem {
            at: String::new(),
            says: format!("The document is larger than {} KB. A long text goes in an attached file, named by its hash.", MAX_DOCUMENT_BYTES / 1024),
        }]);
    }
    numbers(document, "", &mut r);
    match map.get("format").and_then(Value::as_str) {
        Some(FORMAT) => {}
        Some(other) => r.say("format", format!("is \"{other}\". This checker reads \"{FORMAT}\".")),
        None => r.say("format", format!("is missing. The first member of an agreement is \"format\": \"{FORMAT}\".")),
    }
    r.unknown(map, "", &TOP);

    let title = r.text(map, "", "title", MAX_TITLE, false, true).unwrap_or_default();
    let made_by = map.get("made_by").and_then(|v| r.identity(v, "made_by"));
    let made_at = r.moment(map, "", "made_at");
    let open_until = r.moment(map, "", "open_until");
    if let (Some(made_at), Some(open_until)) = (&made_at, &open_until) {
        if open_until.ms <= made_at.ms {
            r.say("open_until", "must be later than \"made_at\".");
        }
    }
    let public = match map.get("public") {
        None => Public::Sealed,
        Some(Value::String(s)) if s == "sealed" => Public::Sealed,
        Some(Value::String(s)) if s == "none" => Public::Nothing,
        Some(Value::String(s)) if s == "open" => Public::Open,
        Some(_) => {
            r.say("public", "must be \"sealed\" (private, with public proof of the date), \"none\" (private, no public trace) or \"open\" (parties and signatures public). Left out, it is \"sealed\".");
            Public::Sealed
        }
    };

    let mut blocks = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    match map.get("blocks").and_then(Value::as_array) {
        None => r.say("blocks", "is missing. An agreement is a list of blocks, starting with a parties block."),
        Some(items) if items.len() > MAX_BLOCKS => r.say("blocks", format!("has more than {MAX_BLOCKS} blocks.")),
        Some(items) => {
            for (i, item) in items.iter().enumerate() {
                let at = format!("blocks[{i}]");
                if let Some(block) = r.block(item, &at) {
                    let once = match &block {
                        Block::Clause { .. } | Block::Table { .. } | Block::Promise { .. } => None,
                        Block::Reserved { kind, .. } => Some(kind.clone()),
                        Block::Parties { .. } => Some("parties".into()),
                        Block::Ais { .. } => Some("ais".into()),
                        Block::Dates { .. } => Some("dates".into()),
                        Block::Review { .. } => Some("review".into()),
                        Block::Witnesses { .. } => Some("witnesses".into()),
                        Block::Ending { .. } => Some("ending".into()),
                        Block::Changing { .. } => Some("changing".into()),
                    };
                    if let Some(kind) = once {
                        if seen.contains(&kind) {
                            r.say(&at, format!("is a second {kind} block. An agreement has one."));
                            continue;
                        }
                        seen.push(kind);
                    }
                    blocks.push(block);
                }
            }
        }
    }

    // What the blocks say about each other.
    let parties: Vec<(String, Vec<Party>)> = blocks.iter().find_map(|b| if let Block::Parties { roles, .. } = b { Some(roles.clone()) } else { None }).unwrap_or_default();
    let has_parties_block = blocks.iter().any(|b| matches!(b, Block::Parties { .. }));
    if !has_parties_block && map.get("blocks").is_some_and(Value::is_array) {
        r.say("blocks", "has no parties block. Every agreement says who is agreeing: {\"block\": \"parties\", \"roles\": {\"client\": [\"did:flowsta:...\"]}}.");
    }
    let total: usize = parties.iter().map(|(_, holders)| holders.len()).sum();
    if total > MAX_PARTIES {
        r.say("blocks", format!("names more than {MAX_PARTIES} parties."));
    }
    let people: Vec<&String> = parties.iter().flat_map(|(_, holders)| holders).filter_map(|p| if let Party::Person(did) = p { Some(did) } else { None }).collect();
    let holders_of = |roles: &[String]| -> Vec<&Party> {
        let mut found: Vec<&Party> = Vec::new();
        for (_, holders) in parties.iter().filter(|(role, _)| roles.contains(role)) {
            for holder in holders {
                if !found.contains(&holder) {
                    found.push(holder);
                }
            }
        }
        found
    };
    let check_who = |who: &Who, at: String, r: &mut Reader<'_>| {
        if !has_parties_block {
            return;
        }
        for role in &who.roles {
            if !parties.iter().any(|(name, _)| name == role) {
                r.say(format!("{at}.who"), format!("names the role \"{role}\", which the parties block does not have."));
            }
        }
        if let Needed::Count(n) = who.needed {
            let holders = holders_of(&who.roles).len();
            if holders > 0 && n as usize > holders {
                r.say(format!("{at}.needed"), format!("asks for {n}, and those roles have {holders} between them."));
            }
        }
    };
    let (mut has_words, mut has_rules) = (false, false);
    let mut promise_ids: Vec<String> = Vec::new();
    let mut clause_names: Vec<String> = Vec::new();
    for (i, block) in blocks.iter().enumerate() {
        // The place of this block in the document as written: blocks that
        // were refused are not in the list, so count by kind instead.
        let at = match block {
            Block::Clause { .. } | Block::Table { .. } => format!("blocks[{i}]"),
            Block::Promise { id, .. } => format!("the promise \"{id}\""),
            Block::Parties { .. } => "the parties block".into(),
            Block::Ais { .. } => "the ais block".into(),
            Block::Dates { .. } => "the dates block".into(),
            Block::Review { .. } => "the review block".into(),
            Block::Witnesses { .. } => "the witnesses block".into(),
            Block::Ending { .. } => "the ending block".into(),
            Block::Changing { .. } => "the changing block".into(),
            Block::Reserved { kind, .. } => format!("the {kind} block"),
        };
        if let Block::Clause { name: Some(name), .. } | Block::Table { name: Some(name), .. } = block {
            if clause_names.contains(name) || blocks.iter().any(|other| matches!(other, Block::Promise { id, .. } if id == name)) {
                r.say(format!("{at}.name"), format!("is \"{name}\", which another clause or a promise is already named. A name refers to one thing."));
            }
            clause_names.push(name.clone());
        }
        match block {
            Block::Clause { .. } | Block::Table { .. } | Block::Reserved { .. } => has_words = true,
            Block::Parties { signing_order, .. } => {
                for role in signing_order {
                    if !parties.iter().any(|(name, _)| name == role) {
                        r.say(format!("{at}.signing_order"), format!("names the role \"{role}\", which the block does not have."));
                    }
                }
            }
            Block::Ais { named } => {
                for ai in named {
                    if !people.contains(&&ai.answers_to) {
                        r.say(&at, format!("{} answers to an identity that is not a party. Whoever answers for an AI is a person who signs this agreement.", ai.name));
                    }
                    if let Some(did) = &ai.ai {
                        if people.contains(&did) || made_by.as_ref() == Some(did) {
                            r.say(&at, format!("{} is named as an AI and also as a party or the maker. An AI never signs an agreement: a person signs, and the AI acts for them.", ai.name));
                        }
                    }
                }
            }
            Block::Witnesses { who } => {
                has_rules = true;
                for did in who {
                    if people.contains(&did) {
                        r.say(&at, "lists a party as an observer. An observer is told of changes and is not a party.");
                    }
                }
            }
            Block::Ending { who, .. } => {
                has_rules = true;
                check_who(who, at, &mut r);
            }
            Block::Changing { who, to_tighten } => {
                has_rules = true;
                check_who(who, at.clone(), &mut r);
                if let Some(tighten) = to_tighten {
                    check_who(tighten, format!("{at}.to_tighten"), &mut r);
                }
            }
            Block::Dates { .. } | Block::Review { .. } => has_rules = true,
            // A promise is neither words to interpret against the rules
            // nor a rule: its fields are fixed and the Vault only records.
            Block::Promise { id, who, to, .. } => {
                if !id.is_empty() && promise_ids.contains(id) {
                    r.say(at.clone(), "has the name of another promise. Each promise has its own.");
                }
                promise_ids.push(id.clone());
                for (key, role) in [("who", Some(who)), ("to", to.as_ref())] {
                    if let Some(role) = role.filter(|role| !role.is_empty()) {
                        if !parties.iter().any(|(have, _)| have == role) {
                            r.say(format!("{at}.{key}"), format!("names the role \"{role}\", which the parties block does not have."));
                        }
                    }
                }
                if to.as_ref() == Some(who) {
                    r.say(format!("{at}.to"), "is the role that makes the promise. A promise is made to someone else.");
                }
            }
        }
    }
    let ai_identities: Vec<&String> = blocks.iter().filter_map(|b| if let Block::Ais { named } = b { Some(named) } else { None }).flatten().filter_map(|ai| ai.ai.as_ref()).collect();
    for block in &blocks {
        if let Block::Witnesses { who } = block {
            if who.iter().any(|did| ai_identities.contains(&did)) {
                r.say("the witnesses block", "lists an AI. An observer is a person.");
            }
        }
    }

    let mut terms: Vec<DefinedTerm> = Vec::new();
    match map.get("terms") {
        None => {}
        Some(Value::Array(items)) if items.len() <= MAX_TERMS => {
            for (i, item) in items.iter().enumerate() {
                let at = format!("terms[{i}]");
                let Some(entry) = item.as_object() else {
                    r.say(at, "must be an object: {\"term\": the words, \"defined_in\": the name of the clause that says what they mean}.");
                    continue;
                };
                r.unknown(entry, &at, &["term", "defined_in"]);
                let term = r.text(entry, &at, "term", 100, false, true);
                let defined_in = match entry.get("defined_in").and_then(Value::as_str) {
                    Some(place) if (1..=81).contains(&place.len()) => Some(place.to_string()),
                    _ => {
                        r.say(here(&at, "defined_in"), "must be the name of the clause that says what the term means, with a part when it has one: \"fee\" or \"fee.2(a)\".");
                        None
                    }
                };
                if let (Some(term), Some(defined_in)) = (term, defined_in) {
                    // Letters, numbers, single plain spaces and a few marks:
                    // nothing unseen, and nothing that reads as a number or
                    // as a reference to a clause.
                    let plain = term.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '\'' | '&' | '.' | ',' | '/'));
                    let edges = term.chars().next().is_some_and(char::is_alphanumeric) && term.chars().next_back().is_some_and(char::is_alphanumeric);
                    if !plain || !edges || term.chars().count() < 2 || term.contains("  ") || !term.chars().any(char::is_alphabetic) || term.to_lowercase().starts_with("clause ") {
                        r.say(here(&at, "term"), "must be the term's own words: at least two characters, starting and ending with a letter or number, with a letter in it, and only letters, numbers, single spaces and - ' & . , / between. It cannot start with the word \"clause\".");
                    } else if terms.iter().any(|known| known.term.to_lowercase() == term.to_lowercase()) {
                        r.say(at, format!("defines \"{term}\" a second time. A term means one thing."));
                    } else {
                        terms.push(DefinedTerm { term, defined_in });
                    }
                }
            }
        }
        Some(_) => r.say("terms", format!("must be a list of up to {MAX_TERMS} defined terms.")),
    }

    let mut attachments: Vec<Attachment> = Vec::new();
    match map.get("attachments") {
        None => {}
        Some(Value::Array(items)) if items.len() <= MAX_ATTACHMENTS => {
            for (i, item) in items.iter().enumerate() {
                let at = format!("attachments[{i}]");
                let Some(file) = item.as_object() else {
                    r.say(at, "must be an object: {\"name\": the file's name, \"sha256\": its hash}.");
                    continue;
                };
                r.unknown(file, &at, &["name", "sha256", "perceptual"]);
                let perceptual = match file.get("perceptual") {
                    None => None,
                    Some(Value::String(look)) if (8..=128).contains(&look.len()) && look.len() % 2 == 0 && look.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) => Some(look.clone()),
                    Some(_) => {
                        r.say(here(&at, "perceptual"), "must be a fingerprint of how the picture looks, in hex: 8 to 128 characters, 0-9 and a-f. It is a hint for a copy that was resized or saved again; the SHA-256 is what binds.");
                        None
                    }
                };
                let name = r.text(file, &at, "name", 255, false, true);
                let sha256 = file.get("sha256").and_then(Value::as_str).filter(|h| is_hash(h));
                if sha256.is_none() {
                    r.say(here(&at, "sha256"), "must be the file's SHA-256: 64 characters, 0-9 and a-f.");
                }
                if let (Some(name), Some(sha256)) = (name, sha256) {
                    if attachments.iter().any(|a| a.name == name) {
                        r.say(at, "has the same name as another attachment.");
                    } else {
                        attachments.push(Attachment { name, sha256: sha256.to_string(), perceptual });
                    }
                }
            }
        }
        Some(_) => r.say("attachments", format!("must be a list of up to {MAX_ATTACHMENTS} files.")),
    }
    has_words = has_words || !attachments.is_empty();

    let if_words_and_rules_disagree = match map.get("if_words_and_rules_disagree") {
        None => None,
        Some(Value::String(s)) if s == "words" => Some(Wins::Words),
        Some(Value::String(s)) if s == "rules" => Some(Wins::Rules),
        Some(_) => {
            r.say("if_words_and_rules_disagree", "must be \"words\" or \"rules\".");
            None
        }
    };
    if has_words && has_rules && !map.contains_key("if_words_and_rules_disagree") {
        r.say("if_words_and_rules_disagree", "is missing. This agreement has written clauses and rules, so it says which wins if they disagree: \"words\" or \"rules\".");
    }
    let attachment_wins = match map.get("if_document_and_attachment_disagree") {
        None => false,
        Some(Value::String(s)) if s == "document" => false,
        Some(Value::String(s)) if s == "attachment" => true,
        Some(_) => {
            r.say("if_document_and_attachment_disagree", "must be \"document\" or \"attachment\". Left out, the document wins.");
            false
        }
    };
    if attachment_wins && attachments.is_empty() {
        r.say("if_document_and_attachment_disagree", "says an attachment wins, and nothing is attached.");
    }

    let cover = match map.get("cover") {
        None => None,
        Some(Value::Object(cover)) => {
            r.unknown(cover, "cover", &["when", "up_to"]);
            let everyone = match cover.get("when").and_then(Value::as_str) {
                Some("always") => true,
                Some("signer_is_out") => false,
                _ => {
                    r.say("cover.when", "must be \"signer_is_out\" (the maker pays for a signer who has none left) or \"always\" (the maker pays for everyone).");
                    false
                }
            };
            let up_to = r.whole(cover, "cover", "up_to", 1, MAX_COVER, true);
            if made_by.is_none() {
                r.say("cover", "needs \"made_by\": the cover is the maker's.");
            }
            up_to.map(|up_to| Cover { everyone, up_to })
        }
        Some(_) => {
            r.say("cover", "must be an object: {\"when\": \"signer_is_out\" or \"always\", \"up_to\": a number}.");
            None
        }
    };
    let replaces = match map.get("replaces") {
        None => None,
        Some(value) => match value.as_str().filter(|h| is_hash(h)) {
            Some(h) => Some(h.to_string()),
            None => {
                r.say("replaces", "must be the hash of the version this one replaces: 64 characters, 0-9 and a-f.");
                None
            }
        },
    };
    let written_by_program = match map.get("written_by") {
        None => false,
        Some(Value::String(s)) if s == "program" => true,
        Some(_) => {
            r.say("written_by", "can only be \"program\". Leave it out for an agreement a person made in the Vault.");
            false
        }
    };
    let has_custom = match map.get("custom") {
        None => false,
        Some(Value::Object(custom)) => !custom.is_empty(),
        Some(_) => {
            r.say("custom", "must be an object.");
            false
        }
    };

    if !problems.is_empty() {
        return Err(problems);
    }
    let invite_scopes = blocks_people(document).into_iter().filter(|who| did_key(who) != made_by.as_deref().and_then(did_key)).filter_map(|who| invite_scope(document, &who)).collect();
    let agreement = Agreement {
        invite_scopes,
        hash: hash(document),
        title,
        made_by,
        made_at,
        open_until,
        public,
        blocks,
        if_words_and_rules_disagree,
        attachment_wins,
        attachments,
        terms,
        cover,
        replaces,
        written_by_program,
        has_custom,
    };
    // Every reference in the written words points at something that is there.
    let mut unmet = crate::summary::reference_problems(&agreement);
    // And every defined term is defined where it says.
    unmet.extend(crate::summary::term_problems(&agreement));
    if !unmet.is_empty() {
        return Err(unmet);
    }
    Ok(agreement)
}

/// Every identity named as a party, as the document spells them.
fn blocks_people(document: &Value) -> Vec<String> {
    let mut people: Vec<String> = document
        .get("blocks")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|block| block.get("block").and_then(Value::as_str) == Some("parties"))
        .filter_map(|block| block.get("roles")?.as_object())
        .flat_map(|roles| roles.values())
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|party| party.as_str().filter(|did| did_key(did).is_some()).map(str::to_string))
        .collect();
    people.sort();
    people.dedup();
    people
}

impl Agreement {
    /// Each person the document says signs for someone else.
    /// How many clauses the summary numbers: every block but the parties.
    /// A comment is about one of them, by this number.
    pub fn clause_count(&self) -> usize {
        self.blocks.iter().filter(|block| !matches!(block, Block::Parties { .. })).count()
    }

    pub fn signs_for(&self) -> &[SignsFor] {
        self.blocks.iter().find_map(|block| if let Block::Parties { signs_for, .. } = block { Some(signs_for.as_slice()) } else { None }).unwrap_or(&[])
    }

    /// Every role and who holds it.
    pub fn roles(&self) -> &[(String, Vec<Party>)] {
        self.blocks.iter().find_map(|b| if let Block::Parties { roles, .. } = b { Some(roles.as_slice()) } else { None }).unwrap_or(&[])
    }

    /// Every party once, in the order of the document.
    pub fn parties(&self) -> Vec<&Party> {
        let mut found: Vec<&Party> = Vec::new();
        for holder in self.roles().iter().flat_map(|(_, holders)| holders) {
            if !found.contains(&holder) {
                found.push(holder);
            }
        }
        found
    }

    /// The parties who hold any of these roles, each once.
    pub fn holders(&self, roles: &[String]) -> Vec<&Party> {
        let mut found: Vec<&Party> = Vec::new();
        for holder in self.roles().iter().filter(|(role, _)| roles.contains(role)).flat_map(|(_, holders)| holders) {
            if !found.contains(&holder) {
                found.push(holder);
            }
        }
        found
    }

    /// The roles a party holds.
    pub fn roles_of(&self, party: &Party) -> Vec<&str> {
        self.roles().iter().filter(|(_, holders)| holders.contains(party)).map(|(role, _)| role.as_str()).collect()
    }

    /// Every AI the agreement names.
    pub fn ais(&self) -> &[NamedAi] {
        self.blocks.iter().find_map(|b| if let Block::Ais { named } = b { Some(named.as_slice()) } else { None }).unwrap_or(&[])
    }

    /// True when the agreement names this identity as an AI.
    pub fn names_ai(&self, did: &str) -> bool {
        self.ais().iter().any(|ai| ai.ai.as_deref() == Some(did))
    }

    /// What a draft lacks before it can be sent: who made it, when, and
    /// until when it can be signed.
    pub fn before_sending(&self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut missing = |at: &str, says: &str| problems.push(Problem { at: at.to_string(), says: says.to_string() });
        if self.made_by.is_none() {
            missing("made_by", "is missing: the identity of whoever is sending the agreement.");
        }
        if self.made_at.is_none() {
            missing("made_at", "is missing: the moment the agreement was made.");
        }
        if self.open_until.is_none() {
            missing("open_until", "is missing: the moment after which no signature can complete the agreement.");
        }
        problems
    }

    /// What it lacks before any signature counts: everything
    /// [`Agreement::before_sending`] lists, and no place still held open.
    pub fn before_signing(&self) -> Vec<Problem> {
        let mut problems = self.before_sending();
        for (role, holders) in self.roles() {
            for holder in holders {
                if let Party::Open(label) = holder {
                    problems.push(Problem {
                        at: format!("the parties block, role {role}"),
                        says: format!("is held open for \"{label}\". Their identity is filled in, and the maker approves that version, before anyone's signature counts."),
                    });
                }
            }
        }
        problems
    }
}
