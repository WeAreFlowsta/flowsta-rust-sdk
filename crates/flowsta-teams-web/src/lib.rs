//! The team checker for a server or a page in JavaScript.
//!
//! A plain WebAssembly module with three exports and no imports:
//!
//! - `flowsta_team_alloc(len) -> ptr`: room for UTF-8 text.
//! - `flowsta_team_check(shown_ptr, shown_len, question_ptr, question_len) -> ptr`:
//!   asks the shown team the question. The answer is at the returned
//!   pointer: four bytes of length (little-endian), then that many bytes
//!   of JSON.
//! - `flowsta_team_free(ptr, len)`: gives memory back (an answer's length
//!   is its JSON length plus 4).
//!
//! The question is JSON:
//!
//! ```json
//! { "team": "...", "by": "did:flowsta:...", "who": ["did:flowsta:..."], "app": "my-app", "now": 1799226000000,
//!   "known": null,
//!   "holders": { "need": 2, "keys": ["uhCAk...", "uhCAk..."] } }
//! ```
//!
//! `by` is whoever shows the team: the identity the server knows they are.
//!
//! `known` is the answer's own from the time before, for the same team and
//! the same app, whole and unchanged, and `null` the first time. It is never left out: a store that was asked
//! and did not answer is not a team that was never shown, and with `null`
//! an old history is accepted. Store an answer's `known` only where the one
//! the question was asked with is still what is stored, so that two
//! questions side by side do not undo each other.
//!
//! `holders` is the list of nodes whose time counts, from a node manifest
//! whose signature the caller has checked, with the nodes that were retired
//! kept in it; without it a change that rests on a time waits.
//!
//! In the answer, `stands` is `newest`, `older` (the server knows of changes
//! after this: the Vault reads its team again and shows it again) or
//! `parted` (the server was told of another change at a point where this
//! has its own, and it is not settled which goes on). The people are
//! answered for in all three. Keep `title`, `ended` and `number` only where
//! it is `newest`. `can` is what a person may do for as long as the team
//! stays as it is, and `can_until` what they may do until a moment. A server
//! that keeps an answer for a while stops at that moment, and at `until`.
//!
//! A device somebody removed counts for nothing here once the team's history
//! says it is off. Of a removal the history does not know, the module knows
//! nothing either.

use flowsta_certificates::NoRecords;
use flowsta_team_history::{Holders, Known, Question, Refused, ShownTeam};
use serde_json::{json, Value};

/// A moment as a number JavaScript holds exactly.
fn exact(moment: u64) -> u64 {
    moment.min((1 << 53) - 1)
}

/// Asks `shown` the `question`, both as JSON text. Answers
/// `{ ok: true, team, title, ended, number, stands, known, people }`, or
/// `{ ok: false, refused, says }` with `refused` one of `bad_question`,
/// `not_a_team`, `another_team` and `too_much` (keep what was known before).
pub fn check(shown: &str, question: &str) -> Value {
    let bad = |says: &str| json!({ "ok": false, "refused": "bad_question", "says": says });
    let Ok(asked) = serde_json::from_str::<Value>(question) else { return bad("The question is not JSON.") };
    let text = |key: &str| asked.get(key).and_then(Value::as_str).filter(|text| !text.is_empty());
    let (Some(team), Some(by), Some(app), Some(now)) = (text("team"), text("by"), text("app"), asked.get("now").and_then(Value::as_u64)) else { return bad("The question names a team, who shows it, an app and the time.") };
    let Some(who) = asked.get("who").and_then(Value::as_array).and_then(|who| who.iter().map(|did| did.as_str().map(str::to_string)).collect::<Option<Vec<String>>>()) else { return bad("The question names who it is about.") };
    // What is given and does not read is an error, never taken as left
    // out: without `known`, an old history would be accepted.
    let known = match asked.get("known") {
        None => return bad("The question says what was known before, or null the first time."),
        Some(Value::Null) => None,
        Some(known) => match Known::from_value(known) {
            Some(known) => Some(known),
            None => return bad("What was known before does not read."),
        },
    };
    let holders = match asked.get("holders").filter(|holders| !holders.is_null()).map(Holders::from_value) {
        None => None,
        Some(Ok(holders)) => Some(holders),
        Some(Err(why)) => return bad(&why),
    };
    let refused = |why: Refused| json!({ "ok": false, "refused": why.code(), "says": why.to_string() });
    let shown = match ShownTeam::from_text(shown) {
        Ok(shown) => shown,
        Err(why) => return refused(why),
    };
    match shown.check(&Question { team, by, who: &who, app, known: known.as_ref(), holders: holders.as_ref(), now }, &NoRecords) {
        Ok(answer) => json!({
            "ok": true,
            "team": answer.team,
            "title": answer.title,
            "ended": answer.ended,
            "number": answer.number,
            "stands": answer.stands.code(),
            "known": answer.known.to_value(),
            "people": answer.people.iter().map(|person| json!({ "did": person.did, "in_team": person.in_team, "away": person.away, "by_link": person.by_link, "can": person.can, "can_until": person.can_until.iter().map(|(power, until)| json!({ "power": power, "until": exact(*until) })).collect::<Vec<_>>(), "ask": person.ask, "until": person.until.map(exact) })).collect::<Vec<_>>(),
        }),
        Err(why) => refused(why),
    }
}

/// Room for `len` bytes, for the caller to write text into.
#[no_mangle]
pub extern "C" fn flowsta_team_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len.max(1)].into_boxed_slice()) as *mut u8
}

/// Gives back memory from [`flowsta_team_alloc`] or an answer.
///
/// # Safety
/// `ptr` and `len` must be what `flowsta_team_alloc` was asked for, or an
/// answer's pointer with its JSON length plus 4, and not freed before.
#[no_mangle]
pub unsafe extern "C" fn flowsta_team_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len.max(1))));
    }
}

/// [`check`], for text the caller wrote into the module's memory.
///
/// # Safety
/// Each pointer must point at its length of bytes the caller wrote into
/// room from `flowsta_team_alloc`.
#[no_mangle]
pub unsafe extern "C" fn flowsta_team_check(shown: *const u8, shown_len: usize, question: *const u8, question_len: usize) -> *mut u8 {
    let text = |ptr: *const u8, len: usize| std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).unwrap_or("");
    let body = check(text(shown, shown_len), text(question, question_len)).to_string().into_bytes();
    let mut out = Vec::<u8>::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Box::into_raw(out.into_boxed_slice()) as *mut u8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_question_that_does_not_read_is_never_answered() {
        let good = json!({ "team": "t", "by": "b", "app": "a", "now": 5, "who": [], "known": null });
        let with = |key: &str, value: Value| {
            let mut changed = good.clone();
            changed[key] = value;
            changed.to_string()
        };
        for wrong in ["".to_string(), "{}".into(), with("team", json!("")), with("app", json!(1)), with("now", json!("5")), with("who", json!([1])), with("known", json!({})), with("known", json!("x")), with("known", json!({ "version": 1, "kept": [], "off": {} })), with("known", json!({ "version": 1, "kept": [{ "line": [], "told": [], "stood": {}, "phrases": {}, "took": {}, "gave": {}, "may": {} }] })), with("known", json!({ "version": 1, "kept": [{ "line": ["h"], "told": [], "stood": {}, "phrases": {}, "took": {}, "gave": {}, "may": {} }], "off": {} })), json!({ "team": "t", "by": "b", "app": "a", "now": 5, "who": [] }).to_string(), json!({ "team": "t", "app": "a", "now": 5, "who": [], "known": null }).to_string(), with("holders", json!({}))] {
            assert_eq!(check("{}", &wrong)["refused"], "bad_question", "{wrong}");
        }
        for fine in [good.to_string(), with("known", json!({ "version": 1, "kept": [{ "line": [], "told": [], "stood": {}, "phrases": {}, "took": {}, "gave": {}, "may": {} }], "off": {} })), with("holders", Value::Null)] {
            assert_eq!(check("{}", &fine)["refused"], "not_a_team");
        }
    }
}
