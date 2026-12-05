//! An agreement as a file: the document, and the signed records about it.

use crate::check::{check, Agreement, Problem};
use serde_json::{json, Value};

/// The largest file read.
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
/// The value of a file's `file` member.
pub const FILE_FORMAT: &str = "flowsta.agreement-file.v1";
/// The first line a person sees if they open the file as text.
pub const NEEDS: &str = "This is a Flowsta agreement. Flowsta Vault 2.0 or later opens it: https://flowsta.com/vault";

/// A file that was read: the document as written, the document as checked,
/// and the signed records it carries (not yet checked).
#[derive(Clone, Debug)]
pub struct AgreementFile {
    pub document: Value,
    pub agreement: Agreement,
    pub signed: Vec<Value>,
}

/// Reads a file. It is either the document alone, as a program writes it,
/// or the document with its signed records, as the Vault writes it.
pub fn read_file(text: &str) -> Result<AgreementFile, Vec<Problem>> {
    let whole = |says: String| vec![Problem { at: String::new(), says }];
    if text.len() > MAX_FILE_BYTES {
        return Err(whole(format!("The file is larger than {} MB.", MAX_FILE_BYTES / 1024 / 1024)));
    }
    let value: Value = serde_json::from_str(text).map_err(|e| whole(format!("The file is not JSON (line {}, column {}): {e}", e.line(), e.column())))?;
    let Some(map) = value.as_object() else {
        return Err(whole("An agreement is one JSON object: it starts with { and ends with }.".into()));
    };
    if !map.contains_key("file") {
        return Ok(AgreementFile { agreement: check(&value)?, document: value, signed: Vec::new() });
    }
    if map.get("file").and_then(Value::as_str) != Some(FILE_FORMAT) {
        return Err(whole(format!("\"file\" must be \"{FILE_FORMAT}\".")));
    }
    if let Some(key) = map.keys().find(|key| !["needs", "file", "agreement", "signed"].contains(&key.as_str())) {
        return Err(whole(format!("\"{key}\" is not part of an agreement file.")));
    }
    let document = map.get("agreement").cloned().ok_or_else(|| whole("The file has no \"agreement\".".into()))?;
    let signed = match map.get("signed") {
        None => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return Err(whole("\"signed\" must be a list.".into())),
    };
    Ok(AgreementFile { agreement: check(&document)?, document, signed })
}

/// Writes a file: the line that says what opens it first, then the
/// document and its signed records.
pub fn write_file(document: &Value, signed: &[Value]) -> String {
    let body = json!({ "file": FILE_FORMAT, "agreement": document, "signed": signed });
    let body = serde_json::to_string_pretty(&body).unwrap_or_default();
    // `needs` goes first whatever order the JSON writer keeps.
    format!("{{\n  \"needs\": {},{}", serde_json::to_string(NEEDS).unwrap_or_default(), &body[1..])
}
