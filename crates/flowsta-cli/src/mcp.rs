//! `flowsta mcp`: the same agreement commands, spoken in the tool protocol
//! AI programs use (the Model Context Protocol, over standard input and
//! output, one JSON message a line). An AI can read the format, check a
//! draft, and hand it to the person's Vault, where it waits as a draft:
//! nothing here signs or sends, and no tool can. It can also ask the person
//! to supply one of their team's secrets, which they type in the Vault: the
//! value never comes back here.

use serde_json::{json, Value};

/// The protocol versions this server speaks, newest first.
pub const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

pub const FORMAT_TOOL: &str = "flowsta_agreement_format";
pub const CHECK_TOOL: &str = "flowsta_agreement_check";
pub const PROPOSE_TOOL: &str = "flowsta_agreement_propose";
pub const STATUS_TOOL: &str = "flowsta_agreement_status";
pub const EXPORT_TOOL: &str = "flowsta_agreement_export";
pub const SECRET_TOOL: &str = "flowsta_team_secret_ask";

/// What to do with one message that came in.
#[derive(Debug, PartialEq)]
pub enum Step {
    /// Write this back.
    Reply(Value),
    /// Run a tool, then write back [`tool_result`] with this id.
    Call { id: Value, name: String, arguments: Value },
    /// A notification: nothing is written back.
    Nothing,
}

fn result(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

/// The answer to a tool call: what the tool said, and whether it failed.
pub fn tool_result(id: &Value, ok: bool, text: &str) -> Value {
    result(id, json!({ "content": [{ "type": "text", "text": text }], "isError": !ok }))
}

/// The tools, as the protocol lists them.
pub fn tools() -> Value {
    let agreement = json!({ "type": "object", "description": "The agreement, as a JSON document in the format flowsta.agreement.v1." });
    let proposal = json!({ "type": "string", "description": "The proposal id flowsta_agreement_propose answered with." });
    json!([
        {
            "name": FORMAT_TOOL,
            "description": "The Flowsta agreement format (flowsta.agreement.v1): its JSON Schema and an example. Read this before drafting an agreement.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": CHECK_TOOL,
            "description": "Check a drafted agreement. Says what is wrong in sentences, or what the agreement enforces and what is still missing before it can be sent. Nothing leaves this computer.",
            "inputSchema": { "type": "object", "properties": { "agreement": agreement }, "required": ["agreement"] }
        },
        {
            "name": PROPOSE_TOOL,
            "description": "Hand a drafted agreement to the person's Flowsta Vault. It waits there as a draft marked as written by a program. Nothing is signed or sent: only the person can read it in the Vault and send it. Answers with a proposal id.",
            "inputSchema": { "type": "object", "properties": { "agreement": agreement }, "required": ["agreement"] }
        },
        {
            "name": STATUS_TOOL,
            "description": "Where an agreement you proposed stands: still a draft, or sent, and who has signed.",
            "inputSchema": { "type": "object", "properties": { "proposal": proposal }, "required": ["proposal"] }
        },
        {
            "name": EXPORT_TOOL,
            "description": "The agreement you proposed as an agreement file: the document as the person sent it, and the signatures on it.",
            "inputSchema": { "type": "object", "properties": { "proposal": proposal }, "required": ["proposal"] }
        },
        {
            "name": SECRET_TOOL,
            "description": "Ask the person to supply the value of one of their team's secrets (an API key, a deploy key) when it is not set yet. Their Flowsta Vault opens its own field and they type it there. You are told only that it was set: you never receive the value, and must not ask the person for it in the conversation. Use it with `flowsta run`, which runs a program with the secret.",
            "inputSchema": { "type": "object", "properties": {
                "team": { "type": "string", "description": "The team's name or id." },
                "secret": { "type": "string", "description": "The secret's name in the team's agreement, such as deploy_key." },
                "from": { "type": "string", "description": "One line the person reads beside the field: where the value is found. Shown as your words." }
            }, "required": ["team", "secret"] }
        }
    ])
}

/// What an AI reads before it drafts.
pub fn format_text() -> String {
    let example = json!({
        "format": "flowsta.agreement.v1",
        "title": "Freelance web design",
        "blocks": [
            { "block": "parties", "roles": { "client": [{ "open": "The client" }], "contractor": [{ "open": "The contractor" }] } },
            { "block": "dates", "from": "2027-01-10T00:00:00Z", "until": "2027-03-10T00:00:00Z" },
            { "block": "ending", "who": ["client", "contractor"], "notice_days": 14 },
            { "block": "clause", "heading": "The work", "text": "The contractor delivers the site design in three stages." }
        ],
        "if_words_and_rules_disagree": "words"
    });
    format!(
        "A Flowsta agreement is one JSON document made of blocks. It carries no code. A party is an identity (\"did:flowsta:u...\") or a place held open for the person to fill in ({{\"open\": \"a label\"}}): hold a place open when you do not know someone's identity, never invent one. An AI can be named in an \"ais\" block and never signs. Draft it, check it with {CHECK_TOOL}, then hand it over with {PROPOSE_TOOL}; the person reads it in their Vault and decides.\n\nAn example:\n{}\n\nThe JSON Schema:\n{}",
        serde_json::to_string_pretty(&example).unwrap_or_default(),
        flowsta_agreements::SCHEMA
    )
}

/// What an AI program that does not say its name is connected under: never
/// the tool's own connection, which is the person's.
pub const UNNAMED_AI: &str = "An AI program";

/// What the AI program calls itself when it starts talking: the name it is
/// connected under when none was given with `--as`.
pub fn client_name(message: &Value) -> Option<String> {
    if message["method"].as_str() != Some("initialize") {
        return None;
    }
    let client = &message["params"]["clientInfo"];
    let usable = |name: &Value| {
        let name: String = name.as_str()?.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(crate::PROGRAM_NAME_MAX).collect();
        crate::program_name(&name).ok()
    };
    Some(usable(&client["title"]).or_else(|| usable(&client["name"])).unwrap_or_else(|| UNNAMED_AI.to_string()))
}

/// Reads one message and says what to do with it.
pub fn step(message: &Value) -> Step {
    let Some(method) = message["method"].as_str() else {
        // An answer to something this server never asked: nothing to do.
        return Step::Nothing;
    };
    let Some(id) = message.get("id").filter(|id| !id.is_null()) else {
        return Step::Nothing;
    };
    match method {
        "initialize" => {
            let asked = message["params"]["protocolVersion"].as_str().unwrap_or("");
            let version = if VERSIONS.contains(&asked) { asked } else { VERSIONS[0] };
            Step::Reply(result(
                id,
                json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "flowsta", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "Draft agreements in the format flowsta.agreement.v1 and hand them to the person's Flowsta Vault. You cannot sign or send: the person does that in the Vault. When a team's secret is needed and not set, ask for it with flowsta_team_secret_ask: the person types it in the Vault and you never see it."
                }),
            ))
        }
        "ping" => Step::Reply(result(id, json!({}))),
        "tools/list" => Step::Reply(result(id, json!({ "tools": tools() }))),
        "tools/call" => {
            let name = message["params"]["name"].as_str().unwrap_or("").to_string();
            if ![FORMAT_TOOL, CHECK_TOOL, PROPOSE_TOOL, STATUS_TOOL, EXPORT_TOOL, SECRET_TOOL].contains(&name.as_str()) {
                return Step::Reply(error(id, -32602, &format!("Unknown tool: {name}")));
            }
            Step::Call { id: id.clone(), name, arguments: message["params"]["arguments"].clone() }
        }
        _ => Step::Reply(error(id, -32601, &format!("Method not found: {method}"))),
    }
}

/// The agreement a tool call carries, as text: an object, or JSON in a string.
pub fn agreement_argument(arguments: &Value) -> Result<String, String> {
    match &arguments["agreement"] {
        Value::Object(_) => Ok(arguments["agreement"].to_string()),
        Value::String(text) => Ok(text.clone()),
        _ => Err("Give the agreement as a JSON object in \"agreement\".".into()),
    }
}

/// The proposal id a tool call carries.
pub fn proposal_argument(arguments: &Value) -> Result<String, String> {
    match arguments["proposal"].as_str() {
        Some(id) if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(id.to_string()),
        _ => Err("Give the proposal id flowsta_agreement_propose answered with, in \"proposal\".".into()),
    }
}

/// The team, the secret and the line of where from that a tool call carries.
pub fn secret_arguments(arguments: &Value) -> Result<(String, String, String), String> {
    let text = |key: &str| arguments[key].as_str().map(str::trim).unwrap_or("").to_string();
    let (team, secret) = (text("team"), text("secret"));
    if team.is_empty() || secret.is_empty() {
        return Err("Name the team in \"team\" and the secret in \"secret\".".into());
    }
    Ok((team, secret, text("from")))
}
