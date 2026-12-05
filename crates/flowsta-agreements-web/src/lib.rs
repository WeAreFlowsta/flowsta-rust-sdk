//! The agreement checker for a web page.
//!
//! The page that opens an agreement from a link, and the page that checks
//! the proof of one, run the same checker as Flowsta Vault, in the reader's
//! browser. [`read`] takes the text of a file and answers with JSON a page
//! can show; nothing in it asks a server anything.
//!
//! Built for the browser it is a plain WebAssembly module with three
//! exports and no imports, so a page loads it with a few lines and no
//! generated glue:
//!
//! ```text
//! cargo build -p flowsta-agreements-web --target wasm32-unknown-unknown --release
//! ```
//!
//! - `flowsta_alloc(len) -> ptr`: room for the file's UTF-8 text.
//! - `flowsta_read(ptr, len, now_ms) -> ptr`: reads it at the time `now_ms`
//!   (a float, unix milliseconds). The answer is at the returned pointer:
//!   four bytes of length (little-endian), then that many bytes of JSON.
//! - `flowsta_free(ptr, len)`: gives memory back (an answer's length is
//!   its JSON length plus 4).

use flowsta_agreements as format;
use flowsta_certificates::NoRecords;
use serde_json::{json, Value};

fn problems(problems: &[format::Problem]) -> Value {
    problems.iter().map(|p| json!({ "at": p.at, "says": p.says })).collect()
}

fn state(state: format::State) -> &'static str {
    match state {
        format::State::Waiting => "waiting",
        format::State::PartlySigned => "partly_signed",
        format::State::InForce => "in_force",
        format::State::Declined => "declined",
        format::State::Withdrawn => "withdrawn",
        format::State::Expired => "expired",
        format::State::Ending => "ending",
        format::State::Ended => "ended",
    }
}

fn summary(agreement: &format::Agreement) -> Value {
    let s = format::summary(agreement, &format::Plain);
    json!({
        "which_wins": s.which_wins,
        "enforced": s.enforced,
        "ais": s.ais,
        "public": s.public,
        "written": s.written.iter().map(|w| json!({ "heading": w.heading, "text": w.text })).collect::<Vec<_>>(),
        "attachments": s.attachments.iter().map(|(name, hash)| json!({ "name": name, "hash": hash })).collect::<Vec<_>>(),
        "notes": s.notes,
    })
}

fn records(checked: &[format::Checked]) -> Value {
    checked
        .iter()
        .map(|c| {
            json!({
                "act": c.signed.act.as_str(),
                "party": c.signed.party,
                "signer": c.signed.signer,
                "at": c.signed.at,
                "username": c.signed.username,
                "stated_name": c.signed.stated_name,
                "note": c.signed.note,
                "covered": c.signed.covered,
                "by_device": c.signed.device_key.is_some(),
            })
        })
        .collect()
}

fn parties(agreement: &format::Agreement, standing: &format::Standing) -> Value {
    standing
        .parties
        .iter()
        .map(|(party, answer)| {
            let (kind, who) = match party {
                format::Party::Person(did) => ("person", did.clone()),
                format::Party::Team(id) => ("team", id.clone()),
                format::Party::Open(label) => ("open", label.clone()),
            };
            let (answer, at) = match answer {
                format::PartyState::Waiting => ("waiting", None),
                format::PartyState::Signed(at) => ("signed", Some(*at)),
                format::PartyState::Declined(at) => ("declined", Some(*at)),
                format::PartyState::HeldOpen => ("held_open", None),
            };
            json!({ "roles": agreement.roles_of(party), "kind": kind, "who": who, "short": if kind == "person" { Some(format::short(&who)) } else { None }, "state": answer, "at": at })
        })
        .collect()
}

/// Reads the text of an agreement (a bare document or an agreement file)
/// or of a proof, at the time `now` (unix ms), and answers as JSON.
///
/// Always: `kind` ("agreement" or "proof") and `ok`. Not ok: `problems`,
/// each `{ at, says }`. Ok: `title`, `hash`, `summary` (written by the
/// checker from the blocks, with the author's own words kept apart in
/// `summary.written`), `state`, `parties`, `records` (the signed records
/// that hold) and `refused` (how many did not). A proof adds `says`, what
/// it proves as sentences, and `proves` (false when a record or a seal in
/// it does not hold, or it carries no signature at all).
pub fn read(text: &str, now: u64) -> Value {
    let is_proof = serde_json::from_str::<Value>(text).ok().and_then(|v| v.get("file").and_then(Value::as_str).map(|f| f == format::PROOF_FORMAT)).unwrap_or(false);
    if is_proof {
        let file = match format::read_proof(text) {
            Ok(file) => file,
            Err(found) => return json!({ "kind": "proof", "ok": false, "problems": problems(&found) }),
        };
        // The public record is not looked up from a page yet: a seal that
        // matches is said to match, and no date is claimed for it.
        let proven = format::check_proof(&file, &NoRecords, None);
        let standing = format::standing(&file.agreement, &proven.records, now, &|_, _, _| None);
        let seals_hold = proven.seals.iter().all(|(_, finding)| matches!(finding, format::SealFinding::Sealed { .. } | format::SealFinding::NotLookedUp));
        return json!({
            "kind": "proof",
            "ok": true,
            "proves": proven.refused == 0 && seals_hold && !proven.records.is_empty(),
            "title": file.agreement.title,
            "hash": file.agreement.hash,
            "says": proven.says(&|did: &str| format::short(did)),
            "summary": summary(&file.agreement),
            "state": state(standing.state),
            "parties": parties(&file.agreement, &standing),
            "records": records(&proven.records),
            "refused": proven.refused,
        });
    }
    let file = match format::read_file(text) {
        Ok(file) => file,
        Err(found) => return json!({ "kind": "agreement", "ok": false, "problems": problems(&found) }),
    };
    let checked: Vec<format::Checked> = file.signed.iter().filter_map(|record| format::check_signed(&file.agreement, record, &NoRecords).ok()).collect();
    let standing = format::standing(&file.agreement, &checked, now, &|_, _, _| None);
    json!({
        "kind": "agreement",
        "ok": true,
        "title": file.agreement.title,
        "hash": file.agreement.hash,
        "written_by_program": file.agreement.written_by_program,
        "made_by": file.agreement.made_by,
        "open_until": file.agreement.open_until.as_ref().map(|m| m.ms),
        "summary": summary(&file.agreement),
        "state": state(standing.state),
        "ends_at": standing.ends_at,
        "parties": parties(&file.agreement, &standing),
        "records": records(&checked),
        "refused": file.signed.len() - checked.len(),
    })
}

/// Room for `len` bytes, for the page to write the file's text into.
#[no_mangle]
pub extern "C" fn flowsta_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len.max(1)].into_boxed_slice()) as *mut u8
}

/// Gives back memory from [`flowsta_alloc`] or an answer of [`flowsta_read`].
///
/// # Safety
/// `ptr` and `len` must be what `flowsta_alloc` was asked for, or an
/// answer's pointer with its JSON length plus 4, and not freed before.
#[no_mangle]
pub unsafe extern "C" fn flowsta_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len.max(1))));
    }
}

/// Reads the text at `ptr` and answers: four bytes of length, then JSON.
///
/// # Safety
/// `ptr` must point at `len` bytes the caller wrote into room from
/// `flowsta_alloc`.
#[no_mangle]
pub unsafe extern "C" fn flowsta_read(ptr: *const u8, len: usize, now_ms: f64) -> *mut u8 {
    let bytes = std::slice::from_raw_parts(ptr, len);
    let now = if now_ms.is_finite() && now_ms > 0.0 { now_ms as u64 } else { 0 };
    let answer = match std::str::from_utf8(bytes) {
        Ok(text) => read(text, now),
        Err(_) => json!({ "kind": "agreement", "ok": false, "problems": [{ "at": "", "says": "The file is not text." }] }),
    };
    let body = answer.to_string().into_bytes();
    let mut out = Vec::<u8>::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Box::into_raw(out.into_boxed_slice()) as *mut u8
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    const ACME: [u8; 32] = [1; 32];
    const DANA: [u8; 32] = [2; 32];
    const NOW: u64 = 1_799_600_000_000;

    fn did(seed: &[u8; 32]) -> String {
        let mut raw = vec![0x84, 0x20, 0x24];
        raw.extend_from_slice(&SigningKey::from_bytes(seed).verifying_key().to_bytes());
        raw.extend_from_slice(&[0; 4]);
        format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
    }

    fn design() -> Value {
        json!({
            "format": "flowsta.agreement.v1",
            "title": "Freelance web design",
            "made_by": did(&ACME),
            "made_at": "2027-01-05T09:00:00Z",
            "open_until": "2027-02-04T09:00:00Z",
            "blocks": [
                { "block": "parties", "roles": { "client": [did(&ACME)], "contractor": [did(&DANA)] } },
                { "block": "ending", "who": ["client", "contractor"], "notice_days": 14 },
                { "block": "clause", "heading": "The work", "text": "Dana delivers the site design in three stages." }
            ],
            "if_words_and_rules_disagree": "words"
        })
    }

    fn record(agreement: &format::Agreement, seed: &[u8; 32], at: u64) -> Value {
        let signer = did(seed);
        let mut signed = format::Signed { act: format::Act::Sign, party: signer.clone(), signer, at, username: Some(if *seed == DANA { "dana" } else { "acme" }.into()), stated_name: None, note: None, covered: false, device_key: None, certificate: None, signature: Vec::new() };
        signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
        signed.to_value()
    }

    #[test]
    fn an_agreement_file_is_read_for_a_page() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let file = format::write_file(&document, &[record(&agreement, &ACME, 1_799_200_000_000)]);
        let found = read(&file, NOW);
        assert_eq!(found["kind"], "agreement");
        assert_eq!(found["ok"], true);
        assert_eq!(found["state"], "partly_signed");
        assert_eq!(found["summary"]["written"][0]["heading"], "The work");
        let parties = found["parties"].as_array().unwrap();
        assert_eq!(parties.len(), 2);
        assert_eq!(parties.iter().filter(|p| p["state"] == "signed").count(), 1);
        assert_eq!(found["records"][0]["username"], "acme");
        assert_eq!(found["refused"], 0);
        assert_eq!(read(&document.to_string(), NOW)["state"], "waiting");
    }

    #[test]
    fn what_is_wrong_is_said() {
        let found = read("{\"format\":\"flowsta.agreement.v1\"}", NOW);
        assert_eq!(found["ok"], false);
        assert!(!found["problems"].as_array().unwrap().is_empty());
        assert_eq!(read("not json", NOW)["ok"], false);
    }

    #[test]
    fn a_proof_says_what_it_proves() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let signed = [record(&agreement, &ACME, 1_799_200_000_000), record(&agreement, &DANA, 1_799_200_000_001)];
        let found = read(&format::write_proof(&document, &signed, &[]), NOW);
        assert_eq!(found["kind"], "proof");
        assert_eq!(found["proves"], true);
        assert_eq!(found["state"], "in_force");
        assert!(found["says"].as_array().unwrap().len() >= 3);
        // A record changed after signing is left out, and the proof says it does not hold whole.
        let mut forged = signed.clone();
        forged[1]["at"] = json!(1_799_200_000_009u64);
        let found = read(&format::write_proof(&document, &forged, &[]), NOW);
        assert_eq!(found["proves"], false);
        assert_eq!(found["refused"], 1);
        assert_eq!(read(&format::write_proof(&document, &[], &[]), NOW)["proves"], false);
    }

    /// The two files `web/check.mjs` reads through the built module: an
    /// agreement file one party signed, and the proof of it signed by both.
    /// Write them again with `FLOWSTA_WRITE_FIXTURES=1 cargo test -p flowsta-agreements-web`.
    #[test]
    fn the_fixtures_the_page_check_reads_are_current() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let (one, two) = (record(&agreement, &ACME, 1_799_200_000_000), record(&agreement, &DANA, 1_799_200_000_001));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("web/fixtures");
        for (name, text) in [("design.flowsta-agreement", format::write_file(&document, &[one.clone()])), ("design.flowsta-proof", format::write_proof(&document, &[one, two], &[]))] {
            let path = dir.join(name);
            if std::env::var_os("FLOWSTA_WRITE_FIXTURES").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &text).unwrap();
            }
            let kept = std::fs::read_to_string(&path).unwrap_or_default();
            assert_eq!(kept.replace("\r\n", "\n"), text, "{name} is out of date");
        }
    }

    #[test]
    fn the_browser_door_answers_the_same() {
        let text = design().to_string();
        unsafe {
            let ptr = flowsta_alloc(text.len());
            std::ptr::copy_nonoverlapping(text.as_ptr(), ptr, text.len());
            let answer = flowsta_read(ptr, text.len(), NOW as f64);
            let len = u32::from_le_bytes(std::slice::from_raw_parts(answer, 4).try_into().unwrap()) as usize;
            let json: Value = serde_json::from_slice(std::slice::from_raw_parts(answer.add(4), len)).unwrap();
            assert_eq!(json, read(&text, NOW));
            flowsta_free(answer, len + 4);
            flowsta_free(ptr, text.len());
        }
    }
}
