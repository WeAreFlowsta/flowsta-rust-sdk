//! `flowsta`: ask the Flowsta Vault on this computer to sign, and check
//! signatures. See `flowsta --help`.

use std::path::Path;
use std::time::Duration;

use flowsta_cli::*;
use flowsta_manifest::Kind;
use flowsta_vault_client::{VaultClient, VaultConfig};
use serde_json::{json, Value};

/// The Vault keeps a request in front of the person for ten minutes.
const APPROVAL_WAIT: Duration = Duration::from_secs(11 * 60);

/// A run that did not do what was asked: what to tell the person.
struct Failed(String);

impl From<String> for Failed {
    fn from(s: String) -> Failed {
        Failed(s)
    }
}
impl From<&str> for Failed {
    fn from(s: &str) -> Failed {
        Failed(s.to_string())
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, options) = match parse(&args) {
        Ok(parsed) => parsed,
        Err(why) => {
            eprintln!("flowsta: {why}\nTry: flowsta --help");
            std::process::exit(2);
        }
    };
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    match runtime.block_on(run(command, &options)) {
        Ok(answer) => {
            if options.json {
                println!("{}", serde_json::to_string_pretty(&answer.json).unwrap_or_default());
            } else {
                println!("{}", answer.text);
            }
            std::process::exit(if answer.ok { 0 } else { 1 });
        }
        Err(Failed(why)) => {
            if options.json {
                println!("{}", json!({ "ok": false, "error": why }));
            }
            eprintln!("flowsta: {why}");
            std::process::exit(1);
        }
    }
}

/// What a command found: the words for a person, the same as JSON, and
/// whether the answer is the good one (a file nobody signed is a true
/// answer and still exits 1, so a script can stand on it).
struct Answer {
    ok: bool,
    text: String,
    json: Value,
}

async fn run(command: Command, options: &Options) -> Result<Answer, Failed> {
    match command {
        Command::Help => Ok(Answer { ok: true, text: USAGE.to_string(), json: json!({ "usage": USAGE }) }),
        Command::Version => {
            let version = env!("CARGO_PKG_VERSION");
            Ok(Answer { ok: true, text: format!("flowsta {version}"), json: json!({ "version": version }) })
        }
        Command::Status => status(options).await,
        Command::Connect { client_id } => connect(options, client_id).await,
        Command::Sign { file, note, publish } => sign(options, &file, note, publish).await,
        Command::Verify { file } => verify(options, &file).await,
        Command::ManifestSign { file, out } => manifest_sign(options, &file, out.as_deref()).await,
        Command::ManifestVerify { file, signers, needed } => manifest_verify(&file, &signers, needed),
        Command::ManifestStatement { file } => {
            let manifest = read_manifest(&file)?;
            let kind = kind_of(&manifest);
            let statement = flowsta_manifest::statement(kind, &manifest).map_err(|e| e.to_string())?;
            Ok(Answer { ok: true, text: statement.clone(), json: json!({ "statement": statement }) })
        }
    }
}

/// The Vault as this run found it.
struct Session {
    home: std::path::PathBuf,
    kept: Kept,
    vault: VaultClient,
    url: String,
    /// `/status` as the Vault answers this tool.
    status: Value,
    /// The identity the Vault holds, unlocked or locked.
    identity: Option<String>,
    /// The tool's own key, as the Vault names an app.
    tool: String,
    /// Whether the Vault holds a connection for this tool under this identity.
    connected: bool,
}

const NO_VAULT: &str = "Flowsta Vault is not running on this computer. Open it and try again.";
const LOCKED: &str = "Flowsta Vault is locked. Unlock it and try again.";
const NOT_CONNECTED: &str = "This tool is not connected to your Vault yet. Run: flowsta connect";

async fn open(options: &Options, client_id_given: Option<&str>) -> Result<Session, Failed> {
    let home = home(&env)?;
    let mut kept = Kept::load(&home);
    if let Some(id) = client_id(client_id_given, &kept, &env) {
        kept.client_id = Some(id);
    }
    let tool = tool_agent_key(&home)?;
    let vault = VaultClient::new(VaultConfig { origin: ORIGIN.to_string(), only_port: options.vault_port, client_id: kept.client_id.clone() })?;
    let probe = vault.find(Duration::from_secs(3)).await.ok_or(NO_VAULT)?;
    // Who the Vault is, asked as a stranger first: the link token belongs
    // to one identity and is sent only once that identity is known.
    let plain: Value = match vault.http().get(format!("{}/status", probe.url)).timeout(Duration::from_secs(5)).send().await {
        Ok(r) => r.json().await.unwrap_or(Value::Null),
        Err(_) => return Err(NO_VAULT.into()),
    };
    let identity = plain["active_identity"].as_str().or(plain["agent_pub_key"].as_str()).map(String::from);
    let mut status = plain;
    let mut connected = false;
    if let Some(token) = identity.as_ref().and_then(|i| kept.links.get(i)) {
        vault.set_link_token(Some(token.clone()));
        if let Ok(r) = vault.get(&format!("{}/status", probe.url)).timeout(Duration::from_secs(5)).send().await {
            if r.status().is_success() {
                status = r.json().await.unwrap_or(status);
            }
        }
        if status["unlocked"].as_bool().unwrap_or(false) {
            let url = format!("{}/link-status?app_agent_pub_key={}", probe.url, tool);
            if let Ok(r) = vault.get(&url).timeout(Duration::from_secs(5)).send().await {
                connected = r.json::<Value>().await.ok().and_then(|v| v["linked"].as_bool()).unwrap_or(false);
            }
        } else {
            // A locked Vault does not say; the token is kept until it does.
            connected = true;
        }
    }
    Ok(Session { home, kept, vault, url: probe.url, status, identity, tool, connected })
}

impl Session {
    fn unlocked(&self) -> bool {
        self.status["unlocked"].as_bool().unwrap_or(false)
    }

    fn ready_to_sign(&self) -> Result<(), Failed> {
        if !self.status["initialized"].as_bool().unwrap_or(true) {
            return Err("Flowsta Vault has no identity yet. Open it and create or restore one.".into());
        }
        if !self.unlocked() {
            return Err(LOCKED.into());
        }
        if !self.connected {
            return Err(NOT_CONNECTED.into());
        }
        Ok(())
    }

    /// POST to the Vault and wait as long as its dialog does.
    async fn ask(&self, path: &str, body: Value) -> Result<Value, Failed> {
        let response = self.vault.post(&format!("{}{path}", self.url), body).timeout(APPROVAL_WAIT).send().await.map_err(|e| {
            if e.is_timeout() {
                Failed("No answer from Flowsta Vault in ten minutes. Nothing was signed.".into())
            } else {
                Failed(format!("Flowsta Vault stopped answering: {e}"))
            }
        })?;
        let code = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if code.is_success() {
            return Ok(answer);
        }
        Err(Failed(refusal(code.as_u16(), &answer)))
    }
}

/// What the Vault's refusal means for the person at the command line.
fn refusal(code: u16, answer: &Value) -> String {
    let error = answer["error"].as_str().unwrap_or("");
    let said = answer["description"].as_str().unwrap_or("");
    match error {
        "vault_locked" => LOCKED.to_string(),
        "user_denied" | "denied" | "rejected" => "Declined in Flowsta Vault. Nothing was signed.".to_string(),
        "link_unknown" | "not_linked" | "app_not_linked" | "link_required" => NOT_CONNECTED.to_string(),
        "origin_not_registered" => format!("This tool's registration does not list the address it calls from ({ORIGIN}). Add it to the app at dev.flowsta.com."),
        "app_not_found" | "missing_client_id" => "That client id is not a registered app. Check it at dev.flowsta.com.".to_string(),
        _ if !said.is_empty() => said.to_string(),
        _ if !error.is_empty() => format!("Flowsta Vault refused: {error}"),
        _ => format!("Flowsta Vault refused (HTTP {code})"),
    }
}

fn waiting(what: &str) {
    eprintln!("Waiting for you in Flowsta Vault: {what}");
}

async fn status(options: &Options) -> Result<Answer, Failed> {
    let s = match open(options, None).await {
        Ok(s) => s,
        Err(Failed(why)) if why == NO_VAULT => {
            return Ok(Answer { ok: false, text: NO_VAULT.to_string(), json: json!({ "ok": false, "running": false }) });
        }
        Err(e) => return Err(e),
    };
    let initialized = s.status["initialized"].as_bool().unwrap_or(true);
    let did = s.status["did"].as_str().map(String::from).or_else(|| s.identity.as_ref().map(|i| format!("did:flowsta:{i}")));
    let name = s.status["web_username"].as_str().map(|u| format!("@{u}")).or_else(|| s.status["display_name"].as_str().map(String::from));
    let mut lines = vec![format!("Flowsta Vault {} is running.", s.status["version"].as_str().unwrap_or(""))];
    if !initialized {
        lines.push("It has no identity yet.".into());
    } else {
        lines.push(if s.unlocked() { "Unlocked.".into() } else { "Locked.".into() });
        if let Some(did) = &did {
            lines.push(match &name {
                Some(name) => format!("Identity: {name}  {did}"),
                None => format!("Identity: {did}"),
            });
        }
        lines.push(if s.connected { "This tool is connected.".into() } else { "This tool is not connected. Run: flowsta connect".into() });
    }
    Ok(Answer {
        ok: initialized && s.unlocked(),
        text: lines.join("\n"),
        json: json!({
            "ok": initialized && s.unlocked(), "running": true, "initialized": initialized, "unlocked": s.unlocked(),
            "version": s.status["version"], "identity": s.identity, "did": did, "name": name, "connected": s.connected,
        }),
    })
}

async fn connect(options: &Options, client_id_given: Option<String>) -> Result<Answer, Failed> {
    let mut s = open(options, client_id_given.as_deref()).await?;
    if !s.status["initialized"].as_bool().unwrap_or(true) {
        return Err("Flowsta Vault has no identity yet. Open it and create or restore one.".into());
    }
    if !s.unlocked() {
        return Err(LOCKED.into());
    }
    let Some(client_id) = s.kept.client_id.clone() else {
        return Err("Which app is this tool? Give its client id once: flowsta connect --client-id <id> (from dev.flowsta.com). It is remembered after that.".into());
    };
    if s.connected {
        s.kept.save(&s.home)?;
        return Ok(Answer { ok: true, text: "Already connected.".into(), json: json!({ "ok": true, "connected": true, "already": true }) });
    }
    waiting("allow this tool to connect.");
    let answer = s.ask("/link-identity", json!({ "app_name": APP_NAME, "client_id": client_id, "app_agent_pub_key": s.tool, "require_link_token": true })).await?;
    let token = answer["link_token"].as_str().filter(|t| !t.is_empty()).ok_or("This Flowsta Vault is too old for the command-line tool. Update it and try again.")?;
    let identity = answer["vault_agent_pub_key"].as_str().map(String::from).or(s.identity.clone()).ok_or("The Vault did not say which identity connected.")?;
    s.kept.links.insert(identity.clone(), token.to_string());
    s.kept.save(&s.home)?;
    Ok(Answer { ok: true, text: format!("Connected to did:flowsta:{identity}."), json: json!({ "ok": true, "connected": true, "identity": identity }) })
}

async fn sign(options: &Options, file: &Path, note: Option<String>, publish: bool) -> Result<Answer, Failed> {
    let hash = file_sha256(file)?;
    let s = open(options, None).await?;
    s.ready_to_sign()?;
    let label = file.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
    waiting(&format!("sign {label}."));
    let mut body = json!({ "file_hash": hash, "label": label, "app_name": APP_NAME, "commit": publish });
    if let Some(note) = note {
        body["comment"] = json!(note);
    }
    let answer = s.ask("/sign-document", body).await?;
    let signer = answer["agent_pub_key"].as_str().unwrap_or("");
    let published = answer["action_hash"].as_str().is_some();
    let mut lines = vec![format!("Signed {label} as did:flowsta:{signer}.")];
    if published {
        lines.push(format!("Anyone can check it: flowsta verify {}", file.display()));
    } else if publish {
        lines.push("The signature was made but could not be published, so others cannot look it up yet.".into());
    } else {
        lines.push(format!("Not published. Signature: {}", answer["signature"].as_str().unwrap_or("")));
    }
    Ok(Answer {
        ok: published || !publish,
        text: lines.join("\n"),
        json: json!({
            "ok": published || !publish, "file": file.display().to_string(), "sha256": hash, "signer": format!("did:flowsta:{signer}"),
            "signature": answer["signature"], "signed_at": answer["signed_at"], "published": published, "record": answer["action_hash"],
        }),
    })
}

async fn verify(options: &Options, file: &Path) -> Result<Answer, Failed> {
    let hash = file_sha256(file)?;
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().map_err(|e| e.to_string())?;
    let response = http
        .get(format!("{}/api/v1/sign-it/verify", options.api))
        .query(&[("hash", hash.as_str())])
        .send()
        .await
        .map_err(|_| "Could not reach Flowsta to look the file up. Check the connection and try again.".to_string())?;
    if !response.status().is_success() {
        return Err(format!("The lookup was refused (HTTP {}). Try again in a minute.", response.status().as_u16()).into());
    }
    let answer: Value = response.json().await.map_err(|_| "The lookup's answer could not be read.".to_string())?;
    let all = answer["signatures"].as_array().cloned().unwrap_or_default();
    let text_of = |v: &Value, names: &[&str]| names.iter().find_map(|n| v[*n].as_str().filter(|s| !s.is_empty()).map(String::from));
    let mut rows = Vec::new();
    let mut lines = Vec::new();
    let mut standing = 0;
    for sig in &all {
        let revoked = sig["revoked"].as_bool().unwrap_or(false);
        let who = text_of(sig, &["signer_username", "username"]).map(|u| format!("@{u}")).or_else(|| text_of(sig, &["signer_display_name", "display_name"]));
        let note = text_of(sig, &["comment"]);
        let did = text_of(sig, &["signer_did", "did"]).or_else(|| text_of(sig, &["signer"]).map(|k| format!("did:flowsta:{k}")));
        let when = when(&sig["signed_at"]);
        if !revoked {
            standing += 1;
        }
        let mut line = match (&who, &did) {
            (Some(who), Some(did)) => format!("  {who}  {did}"),
            (None, Some(did)) => format!("  {did}"),
            (Some(who), None) => format!("  {who}"),
            (None, None) => "  (signer not named)".to_string(),
        };
        if let Some(when) = &when {
            line.push_str(&format!("  {when}"));
        }
        if revoked {
            line.push_str("  WITHDRAWN");
        }
        lines.push(line);
        if let Some(note) = &note {
            lines.push(format!("    \"{note}\""));
        }
        rows.push(json!({ "name": who, "did": did, "signed_at": when, "note": note, "withdrawn": revoked }));
    }
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let head = match (all.len(), standing) {
        (0, _) => format!("Nobody has signed {name} with Flowsta."),
        (_, 0) => format!("Every signature on {name} has been withdrawn:"),
        (_, 1) => format!("{name} is signed by 1 identity:"),
        (_, n) => format!("{name} is signed by {n} identities:"),
    };
    lines.insert(0, head);
    Ok(Answer { ok: standing > 0, text: lines.join("\n"), json: json!({ "ok": standing > 0, "sha256": hash, "signatures": rows }) })
}

async fn manifest_sign(options: &Options, file: &Path, out: Option<&Path>) -> Result<Answer, Failed> {
    let mut manifest = read_manifest(file)?;
    let kind = kind_of(&manifest);
    let statement = flowsta_manifest::statement(kind, &manifest).map_err(|e| e.to_string())?;
    let had_signature = manifest.get("signature").is_some();
    let s = open(options, None).await?;
    s.ready_to_sign()?;
    eprintln!("Statement: {statement}");
    waiting("check the manifest against the statement above, then sign.");
    let route = match kind {
        Kind::Release => "/sign-release-manifest",
        Kind::Node => "/sign-node-manifest",
    };
    let answer = s.ask(route, json!({ "manifest": manifest })).await?;
    // The Vault works the statement out itself; it must be this one.
    if answer["statement"].as_str() != Some(statement.as_str()) {
        return Err(format!("The Vault signed a different statement, so nothing was written.\n  Vault: {}\n  here:  {statement}", answer["statement"].as_str().unwrap_or("")).into());
    }
    let signer = answer["signer_did"].as_str().ok_or("The Vault did not say who signed.")?.to_string();
    let sig = answer["signature"].as_str().and_then(signature_base64).ok_or("The Vault's signature could not be read.")?;
    flowsta_manifest::attach(kind, &mut manifest, &signer, &sig).map_err(|e| format!("The Vault's signature does not check out, so nothing was written: {e}"))?;
    let signers: Vec<String> = flowsta_manifest::signatures(&manifest).map_err(|e| e.to_string())?.into_iter().map(|s| s.signer).collect();
    let path = out.map(Path::to_path_buf).unwrap_or_else(|| signed_path(file, had_signature));
    std::fs::write(&path, format!("{}\n", serde_json::to_string_pretty(&manifest).unwrap_or_default())).map_err(|e| format!("{}: {e}", path.display()))?;
    let count = match signers.len() {
        1 => "1 signature".to_string(),
        n => format!("{n} signatures"),
    };
    Ok(Answer {
        ok: true,
        text: format!("Signed as {signer}.\nWritten: {} ({count})", path.display()),
        json: json!({ "ok": true, "statement": statement, "signer": signer, "signers": signers, "written": path.display().to_string() }),
    })
}

fn manifest_verify(file: &Path, trusted: &[String], needed: usize) -> Result<Answer, Failed> {
    let manifest = read_manifest(file)?;
    let kind = kind_of(&manifest);
    let statement = flowsta_manifest::statement(kind, &manifest).map_err(|e| e.to_string())?;
    if trusted.is_empty() {
        // Nobody named to trust: say whose signatures are on it and hold,
        // which is a fact about the file and no verdict on its signers.
        if manifest["signature"]["statement"].as_str().is_some_and(|claimed| claimed != statement) {
            return Err("The statement the manifest carries is not the one its body gives: it was changed after signing.".into());
        }
        let holds: Vec<String> = flowsta_manifest::signatures(&manifest)
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|s| flowsta_manifest::signed_by(&statement, &s.signer, &s.sig))
            .map(|s| s.signer)
            .collect();
        let mut lines = vec![match holds.len() {
            0 => "No signature on this manifest holds.".to_string(),
            _ => "Signed, unchanged since, by:".to_string(),
        }];
        lines.extend(holds.iter().map(|s| format!("  {s}")));
        if !holds.is_empty() {
            lines.push("To check against the identities you trust: --signer <DID>".into());
        }
        return Ok(Answer { ok: !holds.is_empty(), text: lines.join("\n"), json: json!({ "ok": !holds.is_empty(), "statement": statement, "signers": holds, "trusted": false }) });
    }
    let list: Vec<&str> = trusted.iter().map(String::as_str).collect();
    match flowsta_manifest::verify(kind, &manifest, &list, needed) {
        Ok(v) => {
            let mut lines = vec![format!("Good: signed by {} of the {} you trust ({} needed).", v.signers.len(), list.len(), needed)];
            lines.extend(v.signers.iter().map(|s| format!("  {s}")));
            Ok(Answer { ok: true, text: lines.join("\n"), json: json!({ "ok": true, "statement": v.statement, "signers": v.signers, "needed": needed, "trusted": true }) })
        }
        Err(why) => Ok(Answer { ok: false, text: format!("Not good: {why}."), json: json!({ "ok": false, "statement": statement, "reason": why.to_string(), "needed": needed, "trusted": true }) }),
    }
}
