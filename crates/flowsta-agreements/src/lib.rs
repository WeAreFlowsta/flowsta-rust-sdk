//! The Flowsta agreement format, `flowsta.agreement.v1`.
//!
//! An agreement is a JSON document made of **blocks**: who is agreeing and
//! as what, dates, how it ends, how it changes, and written clauses. People
//! sign it; the same document is read by people and by software. This crate
//! is the one checker of the format: Flowsta Vault, the `flowsta` tool and
//! the web page that reads an agreement all use it, so a document that
//! passes here passes everywhere.
//!
//! ```json
//! {
//!   "format": "flowsta.agreement.v1",
//!   "title": "Freelance web design",
//!   "blocks": [
//!     { "block": "parties", "roles": { "client": ["did:flowsta:uhCAk..."], "contractor": ["did:flowsta:uhCAk..."] } },
//!     { "block": "dates", "from": "2027-01-10T00:00:00Z", "until": "2027-03-10T00:00:00Z" },
//!     { "block": "ending", "who": ["client", "contractor"], "notice_days": 14 },
//!     { "block": "clause", "text": "The contractor delivers the site design in three stages." }
//!   ],
//!   "if_words_and_rules_disagree": "words"
//! }
//! ```
//!
//! The schema is [`SCHEMA`] (`schema/flowsta.agreement.v1.schema.json`).
//! The schema describes the shape; [`check`] also checks what a schema
//! cannot say (a role that an ending names must exist, an observer is not a
//! party) and answers in sentences that can be handed back to whoever, or
//! whatever, wrote the document.
//!
//! # What the format holds to
//!
//! - **An agreement carries no code.** Its rules are the closed list of
//!   blocks; nothing in a document runs.
//! - **An AI can be named and never signs.** The `ais` block names an AI,
//!   what it may do, until when, and the party who answers for it.
//!   [`check`] refuses a document that lists a named AI as a party, and
//!   [`check_signed`] refuses a record signed by one.
//! - **The summary is the checker's, not the author's.** [`summary`] writes
//!   what is enforced from the blocks, and keeps the author's clauses apart.
//! - **Every date is one stated moment** ([`Moment`]).
//! - **Nothing unknown is carried silently.** A member the format does not
//!   have is refused; extra data goes in `custom`, and a reader is told the
//!   document carries it.
//!
//! # What is signed
//!
//! Every record about an agreement (it was made, signed, declined,
//! withdrawn, ended) is a signature over a short statement that names the
//! document by its hash ([`statement`]). A record is checked with
//! [`check_signed`], and [`standing`] works out from the records where the
//! agreement stands.
//!
//! # Seals
//!
//! A seal is public proof of a date that shows neither what was sealed nor
//! with whom. [`seal_leaf`], [`seal_tree`] and [`SealProof`] are the
//! arithmetic; [`check_seal`] checks a seal's public record.
//!
//! # Kept for later
//!
//! The blocks `roles`, `who_may`, `keeping`, `payment` and `shares` have a
//! place in the format. In this version each carries its sentence in `text`
//! and nothing in it is enforced.

mod check;
mod file;
mod moment;
mod proof;
mod seal;
mod signed;
mod summary;
#[cfg(test)]
mod tests;

pub use check::*;
pub use file::*;
pub use moment::{utc_text, Moment};
pub use proof::*;
pub use seal::*;
pub use signed::*;
pub use summary::*;

/// The JSON Schema of a document.
pub const SCHEMA: &str = include_str!("../schema/flowsta.agreement.v1.schema.json");
