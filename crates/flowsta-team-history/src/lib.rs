//! A Flowsta team's history, read with its times, and what one person may
//! do in one app.
//!
//! [`flowsta_teams`] works out who is in a team from its signed changes.
//! Some changes rest on a time nobody in the team sets: the end of a wait,
//! a date that has come. This crate reads those times from the proofs that
//! travel with a history ([`times`]), and reads the history with them
//! ([`History`]), so Flowsta Vault, a server and a page read the same team
//! the same way, with no network.
//!
//! A server that does not hold a team's history is shown it in a
//! [`ShownTeam`] file, and asks what named people may do in its app
//! ([`ShownTeam::check`]). It remembers the newest change it was told of,
//! and gives that with the next question: a history without that change is
//! refused, so someone who was removed cannot show the team as it was
//! before.
//!
//! A history names everyone in the team. A server that is shown one is
//! asked to keep nothing of it but the answer.

mod history;
mod shown;
#[cfg(test)]
mod tests;
pub mod times;

pub use history::{head_about, proposal_about, Chain, History};
pub use shown::{Answer, Known, Person, Question, Refused, ShownTeam, ENTRIES_MAX, FILE, HEADS_MAX, TEXT_MAX, TIMED_MAX, WHO_MAX};
pub use times::{Holders, Timed, Times};
