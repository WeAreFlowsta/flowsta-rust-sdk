//! The agreement checker for a web page.
//!
//! The page that opens an agreement from a link, and the page that checks
//! the proof of one, run the same checker as Flowsta Vault, in the reader's
//! browser. [`read`] takes the text of a file and answers with JSON a page
//! can show; nothing in it asks a server anything. A proof's seals are
//! looked up by the page: the first answer names the roots (`seal_roots`),
//! the page reads the public record for each, and [`read_with`] checks what
//! it found.
//!
//! Built for the browser it is a plain WebAssembly module with four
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
//! - `flowsta_read_sealed(ptr, len, seals_ptr, seals_len, now_ms) -> ptr`:
//!   the same, with the seals the page looked up: JSON text, an object
//!   from each root (hex) to the list of seals the public record holds for
//!   it (`flowsta_agreements::PublicSeal::from_value` reads one).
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
        "promised": s.promised,
        "ais": s.ais,
        "public": s.public,
        "written": s.written.iter().map(|w| json!({ "heading": w.heading, "text": w.text })).collect::<Vec<_>>(),
        "in_order": s.in_order.iter().map(|section| section.to_value()).collect::<Vec<_>>(),
        "references": s.references.iter().map(|referred| referred.to_value()).collect::<Vec<_>>(),
        "terms": s.terms.iter().map(|term| term.to_value()).collect::<Vec<_>>(),
        "signs_for": s.signs_for.iter().map(|f| serde_json::json!({ "role": f.role, "person": f.person, "for": f.for_whom, "as": f.as_what })).collect::<Vec<_>>(),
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
                "phrase_key": c.signed.to_value().get("phrase_key"),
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
            // Who the agreement says a person signs for, by role: its own claim, never checked.
            let signs_for: Vec<Value> = agreement.signs_for().iter().filter(|stated| kind == "person" && stated.person == who).map(|stated| json!({ "role": stated.role, "for": stated.for_whom, "as": stated.as_what })).collect();
            json!({ "roles": agreement.roles_of(party), "kind": kind, "who": who, "short": if kind == "person" { Some(format::short(&who)) } else { None }, "state": answer, "at": at, "signs_for": signs_for })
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
/// it does not hold, or it carries no signature at all), `seal_roots` (the
/// roots, in hex, of the seals it shows) and `looked_up` (whether the
/// public record was read for them).
pub fn read(text: &str, now: u64) -> Value {
    read_with(text, None, now)
}

/// [`read`], with the seals a page found on the public record: an object
/// from each root (hex) to the list of seals held for it. They are used
/// only when every root the proof shows has its list (an empty list says
/// "looked, none there"); a root left out means the record was not read,
/// and then no seal is said to be on it or missing from it. Each seal is
/// checked here, so a list need not be trusted.
pub fn read_with(text: &str, seals: Option<&Value>, now: u64) -> Value {
    let is_proof = serde_json::from_str::<Value>(text).ok().and_then(|v| v.get("file").and_then(Value::as_str).map(|f| f == format::PROOF_FORMAT)).unwrap_or(false);
    if is_proof {
        let file = match format::read_proof(text) {
            Ok(file) => file,
            Err(found) => return json!({ "kind": "proof", "ok": false, "problems": problems(&found) }),
        };
        let mut roots: Vec<[u8; 32]> = file.seals.iter().map(|shown| shown.root).collect();
        roots.sort();
        roots.dedup();
        let root_text = |root: &[u8; 32]| root.iter().map(|b| format!("{b:02x}")).collect::<String>();
        // Without the public record a seal that matches is said to match,
        // and no date is claimed for it.
        let found: Option<Vec<([u8; 32], Vec<format::PublicSeal>)>> = seals.and_then(Value::as_object).filter(|_| !roots.is_empty()).and_then(|map| {
            roots.iter().map(|root| map.get(&root_text(root)).and_then(Value::as_array).map(|list| (*root, list.iter().filter_map(|seal| format::PublicSeal::from_value(seal).ok()).collect()))).collect()
        });
        let look = |root: &[u8; 32]| found.iter().flatten().find(|(have, _)| have == root).map(|(_, list)| list.clone()).unwrap_or_default();
        let proven = format::check_proof(&file, &NoRecords, found.as_ref().map(|_| &look as &dyn Fn(&[u8; 32]) -> Vec<format::PublicSeal>));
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
            "made": standing.made,
            "parties": parties(&file.agreement, &standing),
            "records": records(&proven.records),
            "refused": proven.refused,
            "seal_roots": roots.iter().map(root_text).collect::<Vec<_>>(),
            "looked_up": found.is_some(),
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
        "made": standing.made,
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
    answer_at(&answer)
}

fn answer_at(answer: &Value) -> *mut u8 {
    let body = answer.to_string().into_bytes();
    let mut out = Vec::<u8>::with_capacity(body.len() + 4);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Box::into_raw(out.into_boxed_slice()) as *mut u8
}

/// [`flowsta_read`] with the seals the page looked up, as JSON text at
/// `seals_ptr`. Seals that do not read as JSON count as not looked up.
///
/// # Safety
/// Each pointer must point at its length of bytes the caller wrote into
/// room from `flowsta_alloc`.
#[no_mangle]
pub unsafe extern "C" fn flowsta_read_sealed(ptr: *const u8, len: usize, seals_ptr: *const u8, seals_len: usize, now_ms: f64) -> *mut u8 {
    let now = if now_ms.is_finite() && now_ms > 0.0 { now_ms as u64 } else { 0 };
    let seals: Option<Value> = serde_json::from_slice(std::slice::from_raw_parts(seals_ptr, seals_len)).ok();
    let answer = match std::str::from_utf8(std::slice::from_raw_parts(ptr, len)) {
        Ok(text) => read_with(text, seals.as_ref(), now),
        Err(_) => json!({ "kind": "agreement", "ok": false, "problems": [{ "at": "", "says": "The file is not text." }] }),
    };
    answer_at(&answer)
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
        flowsta_agreements::did_of(&SigningKey::from_bytes(seed).verifying_key().to_bytes())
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
        record_of(agreement, format::Act::Sign, seed, at)
    }

    /// Acme's record that it made the agreement.
    fn made(agreement: &format::Agreement) -> Value {
        record_of(agreement, format::Act::Made, &ACME, 1_799_199_999_000)
    }

    fn record_of(agreement: &format::Agreement, act: format::Act, seed: &[u8; 32], at: u64) -> Value {
        let signer = did(seed);
        let mut signed = format::Signed { act, party: signer.clone(), signer, at, username: Some(if *seed == DANA { "dana" } else { "acme" }.into()), stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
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
        let clauses = found["summary"]["in_order"].as_array().unwrap();
        assert_eq!(clauses.last().unwrap()["heading"], "The work");
        assert_eq!(clauses[0]["number"], 1);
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
        let signed = [made(&agreement), record(&agreement, &ACME, 1_799_200_000_000), record(&agreement, &DANA, 1_799_200_000_001)];
        let found = read(&format::write_proof(&document, &signed, &[]), NOW);
        assert_eq!(found["kind"], "proof");
        assert_eq!(found["made"], true);
        // Without the maker's own record it is not in force, and the page is told.
        let unmade = read(&format::write_proof(&document, &signed[1..], &[]), NOW);
        assert_eq!((unmade["state"].as_str(), unmade["made"].as_bool()), (Some("partly_signed"), Some(false)));
        assert_eq!(found["proves"], true);
        assert_eq!(found["state"], "in_force");
        assert!(found["says"].as_array().unwrap().len() >= 3);
        // A record changed after signing is left out, and the proof says it does not hold whole.
        let mut forged = signed.clone();
        forged[2]["at"] = json!(1_799_200_000_009u64);
        let found = read(&format::write_proof(&document, &forged, &[]), NOW);
        assert_eq!(found["proves"], false);
        assert_eq!(found["refused"], 1);
        assert_eq!(read(&format::write_proof(&document, &[], &[]), NOW)["proves"], false);
    }

    #[test]
    fn a_proofs_seal_is_checked_against_what_the_page_looked_up() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let signed = [record(&agreement, &ACME, 1_799_200_000_000), record(&agreement, &DANA, 1_799_200_000_001)];
        // Dana seals her signature: one thing in the day's tree.
        let danas = format::check_signed(&agreement, &signed[1], &NoRecords).unwrap();
        let sealed = format::sealed_of_signature(&agreement.hash, &danas.signed.signature);
        let secret = format::seal_secret(&[3; 32], &sealed);
        let (root, steps) = format::seal_tree(&[format::seal_leaf(&sealed, &secret)], 0).unwrap();
        let sealed_at = 1_799_200_100_000u64;
        let shown = format::ShownSeal { signer: did(&DANA), root, sealed_at, proof: format::SealProof { secret, steps } };
        let proof = format::write_proof(&document, &signed, &[shown]);
        let root_hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let identity = SigningKey::from_bytes(&DANA).verifying_key().to_bytes();
        let on_record = |seed: &[u8; 32], at: u64| {
            json!({
                "root": root_hex, "identity": b64(&identity), "writer": b64(&SigningKey::from_bytes(seed).verifying_key().to_bytes()), "sealed_at": at,
                "signature": b64(&SigningKey::from_bytes(seed).sign(format::seal_statement(&root, &identity, at).as_bytes()).to_bytes()), "certificate": null,
            })
        };

        // Not looked up: the page learns which roots to read.
        let first = read(&proof, NOW);
        assert_eq!((first["proves"].clone(), first["looked_up"].clone()), (json!(true), json!(false)));
        assert_eq!(first["seal_roots"], json!([root_hex]));
        // Looked up and there: the date is proved.
        let there = read_with(&proof, Some(&json!({ root_hex.clone(): [on_record(&DANA, sealed_at)] })), NOW);
        assert_eq!((there["proves"].clone(), there["looked_up"].clone()), (json!(true), json!(true)));
        assert_ne!(there["says"], first["says"]);
        // Looked up and not there, or only a seal someone else wrote in her name: it does not hold.
        for list in [json!([]), json!([on_record(&ACME, sealed_at)]), json!([{ "root": root_hex }])] {
            let missing = read_with(&proof, Some(&json!({ root_hex.clone(): list })), NOW);
            assert_eq!((missing["proves"].clone(), missing["looked_up"].clone()), (json!(false), json!(true)));
        }
        // A lookup that did not cover the root counts as not looked up.
        let other = read_with(&proof, Some(&json!({ "ab".repeat(32): [] })), NOW);
        assert_eq!(other, first);
    }

    /// The two files `web/check.mjs` reads through the built module: an
    /// agreement file one party signed, and the proof of it signed by both.
    /// Write them again with `FLOWSTA_WRITE_FIXTURES=1 cargo test -p flowsta-agreements-web`.
    #[test]
    fn the_fixtures_the_page_check_reads_are_current() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let (made, one, two) = (made(&agreement), record(&agreement, &ACME, 1_799_200_000_000), record(&agreement, &DANA, 1_799_200_000_001));
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("web/fixtures");
        for (name, text) in [("design.flowsta-agreement", format::write_file(&document, &[made.clone(), one.clone()])), ("design.flowsta-proof", format::write_proof(&document, &[made, one, two], &[]))] {
            let path = dir.join(name);
            if std::env::var_os("FLOWSTA_WRITE_FIXTURES").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &text).unwrap();
            }
            let kept = std::fs::read_to_string(&path).unwrap_or_default();
            // The order of keys differs with who else is in the build; what
            // the file says does not.
            let (kept, text): (Value, Value) = (serde_json::from_str(&kept).unwrap_or_default(), serde_json::from_str(&text).unwrap());
            assert_eq!(kept, text, "{name} is out of date");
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
