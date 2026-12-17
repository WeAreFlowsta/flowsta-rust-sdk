//! `flowsta agreement check`: reads an agreement, or the proof of one, and
//! says what the shared checker finds. Nothing leaves the computer and the
//! Vault is not needed: a program that drafts an agreement checks its own
//! work here before a person ever sees it.

use flowsta_agreements as format;
use flowsta_certificates::NoRecords;
use serde_json::{json, Value};

/// What a check found: whether the file is what it claims to be, the words
/// for a person, and the same as JSON.
pub struct Checked {
    pub ok: bool,
    pub text: String,
    pub json: Value,
}

fn problems_json(problems: &[format::Problem]) -> Value {
    problems.iter().map(|p| json!({ "at": p.at, "says": p.says })).collect()
}

fn problem_lines(problems: &[format::Problem]) -> Vec<String> {
    problems.iter().map(|p| if p.at.is_empty() { p.says.clone() } else { format!("{} {}", p.at, p.says) }).collect()
}

fn state_word(state: format::State) -> &'static str {
    match state {
        format::State::Waiting => "waiting for signatures",
        format::State::PartlySigned => "partly signed",
        format::State::InForce => "in force",
        format::State::Declined => "declined",
        format::State::Withdrawn => "withdrawn",
        format::State::Expired => "ran out unsigned",
        format::State::Ending => "ending",
        format::State::Ended => "ended",
    }
}

/// Checks the text of a file at the time `now` (unix ms).
pub fn check_text(text: &str, now: u64) -> Checked {
    let is_proof = serde_json::from_str::<Value>(text).ok().and_then(|v| v.get("file").and_then(Value::as_str).map(|f| f == format::PROOF_FORMAT)).unwrap_or(false);
    if is_proof {
        return check_proof_text(text);
    }
    let file = match format::read_file(text) {
        Ok(file) => file,
        Err(problems) => {
            let mut lines = vec!["Not a valid agreement:".to_string()];
            lines.extend(problem_lines(&problems).into_iter().map(|line| format!("  {line}")));
            return Checked { ok: false, text: lines.join("\n"), json: json!({ "ok": false, "problems": problems_json(&problems) }) };
        }
    };
    let agreement = &file.agreement;
    let summary = format::summary(agreement, &format::Plain);
    let mut lines = vec![format!("A valid agreement: {}", agreement.title), format!("  hash {}", agreement.hash)];
    lines.extend(summary.which_wins.iter().map(|line| format!("  {line}")));
    lines.push("Who signs, and what Flowsta Vault enforces:".into());
    lines.extend(summary.enforced.iter().map(|line| format!("  {line}")));
    if !summary.ais.is_empty() {
        lines.push("AIs named in it:".into());
        lines.extend(summary.ais.iter().map(|line| format!("  {line}")));
    }
    if !summary.promised.is_empty() {
        lines.push("What is promised:".into());
        lines.extend(summary.promised.iter().map(|line| format!("  {line}")));
    }
    lines.push(format!("How public: {}", summary.public));
    if !summary.notes.is_empty() {
        lines.extend(summary.notes.iter().map(|line| format!("Note: {line}")));
    }
    let before_sending = agreement.before_sending();
    if !before_sending.is_empty() {
        lines.push("Before it can be sent:".into());
        lines.extend(problem_lines(&before_sending).into_iter().map(|line| format!("  {line}")));
    }
    let mut out = json!({
        "ok": true,
        "hash": agreement.hash,
        "title": agreement.title,
        "which_wins": summary.which_wins,
        "enforced": summary.enforced,
        "ais": summary.ais,
        "promised": summary.promised,
        "public": summary.public,
        "notes": summary.notes,
        "signs_for": summary.signs_for.iter().map(|stated| json!({ "role": stated.role, "person": stated.person, "for": stated.for_whom, "as": stated.as_what })).collect::<Vec<_>>(),
        "before_sending": problems_json(&before_sending),
    });
    if !file.signed.is_empty() {
        let records: Vec<format::Checked> = file.signed.iter().filter_map(|record| format::check_signed(agreement, record, &NoRecords).ok()).collect();
        let refused = file.signed.len() - records.len();
        let standing = format::standing(agreement, &records, now, &|_, _, _| None);
        lines.push(format!("It carries {} that {}: {}.", plural(records.len(), "signed record"), if records.len() == 1 { "holds" } else { "hold" }, state_word(standing.state)));
        if refused > 0 {
            lines.push(format!("{} could not be checked and {} left out.", plural(refused, "record"), if refused == 1 { "was" } else { "were" }));
        }
        if !standing.made {
            lines.push("The record of its maker is missing: nothing shows the one named as its maker made it, so it is not in force whoever signed.".into());
        }
        out["state"] = json!(state_word(standing.state));
        out["made"] = json!(standing.made);
        out["records"] = json!(records.len());
        out["records_refused"] = json!(refused);
    }
    Checked { ok: true, text: lines.join("\n"), json: out }
}

/// What `propose` sends: the document of a file that carries no signatures
/// yet. What is wrong is said here, before the Vault is asked.
pub fn to_propose(text: &str) -> Result<Value, String> {
    let file = format::read_file(text).map_err(|problems| {
        let mut lines = vec!["Not a valid agreement, so nothing was proposed:".to_string()];
        lines.extend(problem_lines(&problems).into_iter().map(|line| format!("  {line}")));
        lines.join("\n")
    })?;
    if !file.signed.is_empty() {
        return Err("This agreement is already signed. Open the file in Flowsta Vault instead: a proposal is a draft nobody has signed.".into());
    }
    Ok(file.document)
}

/// The Vault's answer about a proposal, in words.
pub fn status_text(status: &Value) -> String {
    let word = |state: &str| match state {
        "draft" => "a draft in your Vault, not sent yet".to_string(),
        other => other.replace('_', " "),
    };
    let mut lines = vec![format!("{}: {}", status["title"].as_str().unwrap_or("Untitled"), word(status["state"].as_str().unwrap_or("")))];
    if let Some(hash) = status["hash"].as_str() {
        lines.push(format!("  hash {hash}"));
    }
    for party in status["parties"].as_array().into_iter().flatten() {
        let who = party["who"].as_str().unwrap_or("");
        let who = if party["kind"] == "open" { format!("({who})") } else { format::short(who) };
        lines.push(format!("  {} {}: {}", party["role"].as_str().unwrap_or(""), who, party["state"].as_str().unwrap_or("").replace('_', " ")));
    }
    let before: Vec<&Value> = status["before_sending"].as_array().into_iter().flatten().collect();
    if !before.is_empty() {
        lines.push("Before it can be sent:".into());
        lines.extend(before.iter().map(|p| format!("  {} {}", p["at"].as_str().unwrap_or(""), p["says"].as_str().unwrap_or("")).trim_end().to_string()).map(|line| format!("  {}", line.trim_start())));
    }
    lines.join("\n")
}

fn plural(n: usize, what: &str) -> String {
    if n == 1 {
        format!("1 {what}")
    } else {
        format!("{n} {what}s")
    }
}

fn check_proof_text(text: &str) -> Checked {
    let file = match format::read_proof(text) {
        Ok(file) => file,
        Err(problems) => {
            let mut lines = vec!["Not a valid proof:".to_string()];
            lines.extend(problem_lines(&problems).into_iter().map(|line| format!("  {line}")));
            return Checked { ok: false, text: lines.join("\n"), json: json!({ "ok": false, "problems": problems_json(&problems) }) };
        }
    };
    // The public signing network is not looked up from here yet: a seal
    // that matches is said to match, and no date is claimed for it.
    let proven = format::check_proof(&file, &NoRecords, None);
    let says = proven.says(&|did: &str| format::short(did));
    let holds = proven.refused == 0 && proven.seals.iter().all(|(_, finding)| matches!(finding, format::SealFinding::Sealed { .. } | format::SealFinding::NotLookedUp));
    let mut lines = vec![format!("The proof of: {}", file.agreement.title), format!("  hash {}", file.agreement.hash)];
    lines.extend(says.iter().map(|line| format!("  {line}")));
    Checked {
        ok: holds && !proven.records.is_empty(),
        text: lines.join("\n"),
        json: json!({ "ok": holds && !proven.records.is_empty(), "hash": file.agreement.hash, "title": file.agreement.title, "says": says, "records": proven.records.len(), "records_refused": proven.refused }),
    }
}
