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
//! ([`ShownTeam::check`]). It keeps what the answer says it then knows
//! ([`Known`]), and gives that with the next question: a history that
//! leaves it out is refused, so someone who was removed cannot show the
//! team as it was before.
//!
//! A history names everyone in the team. A server that is shown one is
//! asked to keep nothing of it but the answer.
//!
//! What stays so, for whoever builds on it:
//!
//! - **More people win.** Someone removed by one person's signature, with
//!   two friends still in the team, can show a server a line in which they
//!   were not, until the others' Vaults have noted the removal. In the
//!   team itself the same count decides.
//! - **The list of nodes keeps nodes that were retired** ([`Holders`]). A
//!   change that rests on a retired node's word on a time is otherwise
//!   read as not proven, and every change after it with it.
//! - **A time's proofs can be left out** by whoever shows a history. That
//!   holds a change back, and for a notice or a tie it can make a time
//!   that ran out look as if it had not. The team's own Vaults set such a
//!   change aside, and their count settles it.
//! - **A removed device** still signs for its person unless the caller
//!   says which were removed ([`flowsta_certificates::Records`]).

mod history;
mod shown;
#[cfg(test)]
mod tests;
pub mod times;

pub use history::{head_about, proposal_about, Chain, History};
pub use shown::{mark, Answer, Known, Person, Question, Refused, ShownTeam, ENTRIES_MAX, FILE, HEADS_MAX, TEXT_MAX, TIMED_MAX, WHO_MAX};
pub use times::{Holders, Timed, Times};
