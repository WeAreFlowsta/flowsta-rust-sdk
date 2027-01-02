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
//! ([`Known`]), and gives that with the next question. Where what is shown
//! parts from what was known, nobody has more for it, and whoever it put
//! out is out: so someone who was removed cannot show the team as it was
//! before.
//!
//! Someone who is in the team, and holds its history, asks what a person
//! could do earlier ([`History::could`]): what somebody made in an app's
//! space still counts after they leave, if they could make it when they did.
//!
//! A history names everyone in the team. A server that is shown one is
//! asked to keep nothing of it but the answer.
//!
//! What stays so, for whoever builds on it:
//!
//! - **More people settle it.** Where two lines of a team's changes part,
//!   the one more people have moved on to since is taken. Someone removed
//!   by one person's signature, with two friends still in the team, can
//!   have a server take a line in which they were not, until others'
//!   Vaults have noted the removal and a server was shown that.
//! - **Someone who may remove people alone** can show a server that they
//!   did, and not the team. See [`Known`].
//! - **The list of nodes keeps nodes that were retired** ([`Holders`]). A
//!   change that rests on a retired node's word on a time is otherwise
//!   read as not proven, and every change after it with it.
//! - **A time's proofs can be left out** by whoever shows a history. That
//!   holds a change back, and for a notice or a tie it can make a time
//!   that ran out look as if it had not. The team's own Vaults set such a
//!   change aside, and their count settles it.
//! - **A removed device** signs for its person until the team's history says
//!   that it is off: what a person names when they start a team, join it or
//!   come back to it ([`flowsta_teams::PersonKeys`]). The records a caller
//!   passes ([`flowsta_certificates::Records`]) are asked about no person's
//!   device, so that no two readers differ. And a server reads each history
//!   by what that one says: a device that is off in one it was shown still
//!   counts in another that does not say so.

mod could;
mod history;
mod known;
mod shown;
#[cfg(test)]
mod tests;
pub mod times;

pub use could::{Could, Did};
pub use history::{head_about, proposal_about, Chain, History};
pub use known::{mark, Kept, Keys, Known, May, Stands, CHOSEN, FREELY, KEPT_MAX, OUT, PUT_DOWN, PUT_OUT, ROLE, SOME_POWER, UNTIL, YES};
pub use shown::{Answer, Person, Question, Refused, ShownTeam, ENTRIES_MAX, FILE, HEADS_MAX, KNOWN_MAX, TEXT_MAX, TIMED_MAX, WHO_MAX};
pub use times::{Holders, Timed, Times};
