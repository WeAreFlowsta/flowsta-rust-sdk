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
/// A program run with a secret: the Vault's question, then up to an hour's run.
const RUN_WAIT: Duration = Duration::from_secs(65 * 60);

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
    let (command, mut options) = match parse(&args) {
        Ok(parsed) => parsed,
        Err(why) => {
            eprintln!("flowsta: {why}\nTry: flowsta --help");
            std::process::exit(2);
        }
    };
    if options.program.is_none() {
        if let Some(name) = env("FLOWSTA_AS").filter(|name| !name.trim().is_empty()) {
            match program_name(&name) {
                Ok(name) => options.program = Some(name),
                Err(why) => {
                    eprintln!("flowsta: FLOWSTA_AS: {why}");
                    std::process::exit(2);
                }
            }
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("a runtime");
    if command == Command::Mcp {
        runtime.block_on(mcp(options));
        return;
    }
    if let Command::Run { team, secret, env_name, env, program } = &command {
        // The program's own output and exit code are this command's.
        match runtime.block_on(run_with_secret(&options, team, secret, env_name.as_deref(), env, program)) {
            Ok(ran) => {
                if options.json {
                    println!("{}", serde_json::to_string_pretty(&ran).unwrap_or_default());
                } else {
                    print!("{}", ran["stdout"].as_str().unwrap_or(""));
                    eprint!("{}", ran["stderr"].as_str().unwrap_or(""));
                    if ran["cut_short"].as_bool() == Some(true) {
                        eprintln!("flowsta: the program printed more than is handed back.");
                    }
                    if ran["timed_out"].as_bool() == Some(true) {
                        eprintln!("flowsta: the program ran past its time and was stopped.");
                    }
                }
                std::process::exit(ran["exit_code"].as_i64().map(|code| code as i32).unwrap_or(1));
            }
            Err(Failed(why)) => {
                if options.json {
                    println!("{}", json!({ "ok": false, "error": why }));
                }
                eprintln!("flowsta: {why}");
                // Not the program's own failure: the code a shell gives for "could not run".
                std::process::exit(126);
            }
        }
    }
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
        Command::Sign { file, note, publish, later } => sign(options, &file, note, publish, later).await,
        Command::Request { id } => request(options, &id).await,
        Command::Verify { file } => verify(options, &file).await,
        Command::ManifestSign { file, out } => manifest_sign(options, &file, out.as_deref()).await,
        Command::ManifestVerify { file, signers, needed } => manifest_verify(&file, &signers, needed),
        Command::AgreementCheck { file } => {
            let text = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
            let checked = flowsta_cli::agreement::check_text(&text, now);
            Ok(Answer { ok: checked.ok, text: checked.text, json: checked.json })
        }
        Command::Mcp => Err("mcp runs by itself".into()),
        Command::Run { .. } => Err("run prints the program's own output".into()),
        Command::AgreementPropose { file } => agreement_propose(options, &file).await,
        Command::TeamList => {
            let s = ready(options).await?;
            // The first time, the Vault asks its person: wait as long as its window does.
            let answer = s.ask_get("/team-list").await?;
            Ok(Answer { ok: true, text: flowsta_cli::team_list_text(&answer), json: answer })
        }
        Command::TeamChange { team, what, who, role } => {
            let s = ready(options).await?;
            // The Vault says nothing of a team to a program its person has not let see their teams: ask for the list first (one question, the first time).
            s.ask_get("/team-list").await?;
            let answer = s.ask("/team-change", json!({ "team": team, "what": what, "who": who, "role": role })).await?;
            Ok(Answer { ok: true, text: flowsta_cli::team_change_text(&what, &answer), json: answer })
        }
        Command::SecretSet { team, secret, from } => {
            let s = ready(options).await?;
            let answer = s.ask("/team-secret/set", json!({ "team": team, "secret": secret, "from": from.unwrap_or_default() })).await?;
            Ok(Answer { ok: true, text: flowsta_cli::secret_set_text(&answer), json: answer })
        }
        Command::SecretCheck { paths, if_open } => look_before_commit(options, &paths, if_open).await,
        Command::AgreementStatus { proposal } => {
            let s = ready(options).await?;
            let status = s.read(&format!("/agreements/status?proposal={proposal}")).await?;
            Ok(Answer { ok: true, text: flowsta_cli::agreement::status_text(&status), json: status })
        }
        Command::AgreementExport { proposal, out } => {
            let s = ready(options).await?;
            let answer = s.read(&format!("/agreements/export?proposal={proposal}")).await?;
            let text = answer["file"].as_str().ok_or("The Vault's answer carried no file.")?;
            // The name is the Vault's suggestion: only its last part is used.
            let name = answer["name"].as_str().and_then(|n| Path::new(n).file_name()).map(std::path::PathBuf::from).unwrap_or_else(|| "Agreement.flowsta-agreement".into());
            let path = out.unwrap_or(name);
            std::fs::write(&path, text).map_err(|e| format!("{}: {e}", path.display()))?;
            let draft = answer["draft"].as_bool().unwrap_or(false);
            Ok(Answer {
                ok: true,
                text: format!("Written: {}{}", path.display(), if draft { " (a draft: nobody has signed it yet)" } else { "" }),
                json: json!({ "ok": true, "written": path.display().to_string(), "draft": draft }),
            })
        }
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
    /// The person paused this program.
    paused: bool,
}

const NO_VAULT: &str = "Flowsta Vault is not running on this computer. Open it and try again.";
const LOCKED: &str = "Flowsta Vault is locked. Unlock it and try again.";
const NO_SUCH_REQUEST: &str = "No such request. Its answer was read more than a day ago, it ran out, or Flowsta Vault was restarted since. Ask again.";
/// How long `flowsta sign` itself waits before it leaves the request in the Vault.
const SIGN_WAIT: Duration = Duration::from_secs(10 * 60);
const DECLINED: &str = "Declined in Flowsta Vault. Nothing was signed.";
const NOT_CONNECTED: &str = "Not connected to your Vault, or not any more. Run: flowsta connect (with the same --as, where a program has a name of its own).";

async fn open(options: &Options, client_id_given: Option<&str>) -> Result<Session, Failed> {
    let base = home(&env)?;
    let home = options.program.as_ref().map_or(base.clone(), |name| program_home(&base, name));
    let mut kept = Kept::load(&home);
    // A program connects as the app this tool is, unless it was told otherwise.
    if kept.client_id.is_none() && options.program.is_some() {
        kept.client_id = Kept::load(&base).client_id;
    }
    if let Some(id) = client_id(client_id_given, &kept, &env) {
        kept.client_id = Some(id);
    }
    let vault = VaultClient::new(VaultConfig { origin: ORIGIN.to_string(), only_port: options.vault_port, client_id: kept.client_id.clone() })?;
    let probe = vault.find(Duration::from_secs(3)).await.ok_or(NO_VAULT)?;
    // Who the Vault is, asked as a stranger first: the link token belongs
    // to one identity and is sent only once that identity is known.
    let plain: Value = match vault.http().get(format!("{}/status", probe.url)).timeout(Duration::from_secs(5)).send().await {
        Ok(r) => r.json().await.unwrap_or(Value::Null),
        Err(_) => return Err(NO_VAULT.into()),
    };
    let identity = plain["active_identity"].as_str().or(plain["agent_pub_key"].as_str()).map(String::from);
    let tool = tool_agent_key(&home, identity.as_deref(), identity.is_some() && kept.as_kept == identity)?;
    let mut status = plain;
    let (mut connected, mut paused) = (false, false);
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
                let link = r.json::<Value>().await.unwrap_or(Value::Null);
                (connected, paused) = (link["linked"].as_bool().unwrap_or(false), link["paused"].as_bool().unwrap_or(false));
            }
        } else {
            // A locked Vault does not say; the token is kept until it does.
            connected = true;
        }
    }
    Ok(Session { home, kept, vault, url: probe.url, status, identity, tool, connected, paused })
}

/// The Vault, ready to be asked. A named program that is not connected yet,
/// or no longer is, asks for that first: the person says yes in the Vault.
async fn ready(options: &Options) -> Result<Session, Failed> {
    ready_for(options, false).await
}

async fn ready_for(options: &Options, locked_is_fine: bool) -> Result<Session, Failed> {
    let mut s = open(options, None).await?;
    if options.program.is_some() && !s.connected && s.unlocked() {
        link(options, &mut s).await?;
        s = open(options, None).await?;
    }
    s.ready(locked_is_fine)?;
    Ok(s)
}

impl Session {
    fn unlocked(&self) -> bool {
        self.status["unlocked"].as_bool().unwrap_or(false)
    }

    /// Ready to be asked. A request that is left for later may be made to a
    /// locked Vault: it waits there for the unlock.
    fn ready(&self, locked_is_fine: bool) -> Result<(), Failed> {
        if !self.status["initialized"].as_bool().unwrap_or(true) {
            return Err("Flowsta Vault has no identity yet. Open it and create or restore one.".into());
        }
        if !self.unlocked() && !locked_is_fine {
            return Err(LOCKED.into());
        }
        if !self.connected {
            return Err(NOT_CONNECTED.into());
        }
        Ok(())
    }

    /// Where a request stands: the Vault's record of it.
    async fn job(&self, id: &str) -> Result<Value, Failed> {
        let response = self
            .vault
            .http()
            .get(format!("{}/op-status/{id}", self.url))
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| Failed(format!("Flowsta Vault stopped answering: {e}")))?;
        let code = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if code.is_success() {
            return Ok(answer);
        }
        Err(Failed(refusal(code.as_u16(), &answer)))
    }

    /// GET from the Vault, as this tool.
    async fn read(&self, path: &str) -> Result<Value, Failed> {
        let response = self.vault.get(&format!("{}{path}", self.url)).timeout(Duration::from_secs(15)).send().await.map_err(|e| Failed(format!("Flowsta Vault stopped answering: {e}")))?;
        let code = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if code.is_success() {
            return Ok(answer);
        }
        Err(Failed(refusal(code.as_u16(), &answer)))
    }

    /// GET from the Vault where it may first ask its person something.
    async fn ask_get(&self, path: &str) -> Result<Value, Failed> {
        let response = self.vault.get(&format!("{}{path}", self.url)).timeout(APPROVAL_WAIT).send().await.map_err(|e| Failed(format!("Flowsta Vault stopped answering: {e}")))?;
        let code = response.status();
        let answer: Value = response.json().await.unwrap_or(Value::Null);
        if code.is_success() {
            return Ok(answer);
        }
        Err(Failed(refusal(code.as_u16(), &answer)))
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

/// Serves the agreement tools to an AI program until its input closes.
/// Standard output carries the protocol and nothing else.
async fn mcp(mut options: Options) {
    use flowsta_cli::mcp::*;
    use std::io::{BufRead, Write};
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Err(_) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" } })),
            Ok(message) => {
                // An AI is never this tool's own connection: one that was
                // given no name goes by what it calls itself.
                if options.program.is_none() {
                    options.program = client_name(&message);
                }
                if options.program.is_none() && message["method"].as_str() == Some("tools/call") {
                    options.program = Some(UNNAMED_AI.to_string());
                }
                match step(&message) {
                    Step::Nothing => None,
                    Step::Reply(reply) => Some(reply),
                    Step::Call { id, name, arguments } => {
                        let (ok, text) = match mcp_call(&options, &name, &arguments).await {
                            Ok(answer) => (answer.ok, answer.text),
                            Err(Failed(why)) => (false, why),
                        };
                        Some(tool_result(&id, ok, &text))
                    }
                }
            }
        };
        if let Some(reply) = reply {
            if writeln!(out, "{reply}").and_then(|_| out.flush()).is_err() {
                break;
            }
        }
    }
}

async fn mcp_call(options: &Options, name: &str, arguments: &Value) -> Result<Answer, Failed> {
    use flowsta_cli::mcp::*;
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
    match name {
        FORMAT_TOOL => Ok(Answer { ok: true, text: format_text(), json: Value::Null }),
        CHECK_TOOL => {
            let checked = flowsta_cli::agreement::check_text(&agreement_argument(arguments)?, now());
            Ok(Answer { ok: checked.ok, text: checked.text, json: checked.json })
        }
        PROPOSE_TOOL => propose_text(options, &agreement_argument(arguments)?).await,
        SECRET_TOOL => {
            let (team, secret, from) = secret_arguments(arguments)?;
            let s = ready(options).await?;
            let answer = s.ask("/team-secret/set", json!({ "team": team, "secret": secret, "from": from })).await?;
            Ok(Answer { ok: true, text: flowsta_cli::secret_set_text(&answer), json: answer })
        }
        STATUS_TOOL => {
            let s = ready(options).await?;
            let status = s.read(&format!("/agreements/status?proposal={}", proposal_argument(arguments)?)).await?;
            Ok(Answer { ok: true, text: flowsta_cli::agreement::status_text(&status), json: status })
        }
        EXPORT_TOOL => {
            let s = ready(options).await?;
            let answer = s.read(&format!("/agreements/export?proposal={}", proposal_argument(arguments)?)).await?;
            let text = answer["file"].as_str().ok_or("The Vault's answer carried no file.")?.to_string();
            Ok(Answer { ok: true, text, json: Value::Null })
        }
        _ => Err("Unknown tool.".into()),
    }
}

async fn agreement_propose(options: &Options, file: &Path) -> Result<Answer, Failed> {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    propose_text(options, &text).await
}

async fn propose_text(options: &Options, text: &str) -> Result<Answer, Failed> {
    let document = flowsta_cli::agreement::to_propose(text)?;
    let s = ready(options).await?;
    let answer = s.ask("/agreements/propose", json!({ "document": document })).await?;
    let proposal = answer["proposal"].as_str().ok_or("The Vault did not give the proposal an id.")?.to_string();
    let title = answer["title"].as_str().unwrap_or("Untitled").to_string();
    let mut lines = vec![format!("Proposed: {title}"), "It waits in your Vault's drafts. Nothing is signed or sent until you read it there and send it.".to_string(), format!("Proposal: {proposal}")];
    let before: Vec<String> = answer["before_sending"].as_array().into_iter().flatten().map(|p| format!("  {} {}", p["at"].as_str().unwrap_or(""), p["says"].as_str().unwrap_or("")).trim_end().to_string()).collect();
    if !before.is_empty() {
        lines.push("Before it can be sent:".into());
        lines.extend(before);
    }
    Ok(Answer { ok: true, text: lines.join("\n"), json: json!({ "ok": true, "proposal": proposal, "title": title, "before_sending": answer["before_sending"] }) })
}

/// What the Vault's refusal means for the person at the command line.
fn refusal(code: u16, answer: &Value) -> String {
    let error = answer["error"].as_str().unwrap_or("");
    let said = answer["description"].as_str().unwrap_or("");
    match error {
        "vault_locked" => LOCKED.to_string(),
        "user_denied" | "denied" | "rejected" => DECLINED.to_string(),
        "timeout" => "Nobody answered in Flowsta Vault in time. Nothing was signed.".to_string(),
        "unknown_job" => NO_SUCH_REQUEST.to_string(),
        "link_unknown" | "not_linked" | "app_not_linked" | "link_required" | "invalid_link_token" => NOT_CONNECTED.to_string(),
        "origin_not_registered" => format!("This tool's registration does not list the address it calls from ({ORIGIN}). Add it to the app at dev.flowsta.com."),
        "app_not_found" | "missing_client_id" => "That client id is not a registered app. Check it at dev.flowsta.com.".to_string(),
        // A Vault from before agreements has no such address, and says so with no body.
        "" if code == 404 => "This needs Flowsta Vault 2.0 or later.".to_string(),
        _ if !said.is_empty() => said.to_string(),
        _ if !error.is_empty() => format!("Flowsta Vault refused: {error}"),
        _ => format!("Flowsta Vault refused (HTTP {code})"),
    }
}

/// Asks the Vault to run a program with one of a team's secrets. The
/// Vault shows the person the command and the folder, starts the program
/// itself, and answers with how it ended and what it printed, the secret
/// blanked out. The value never comes to this tool.
async fn run_with_secret(options: &Options, team: &str, secret: &str, env_name: Option<&str>, env: &[(String, String)], program: &[String]) -> Result<Value, Failed> {
    let s = ready(options).await?;
    let cwd = std::env::current_dir().map_err(|e| format!("this folder cannot be read: {e}"))?;
    // The Vault finds the program and gives it a plain environment of its
    // own: only the variables named here go along, and the person sees them.
    let env: serde_json::Map<String, Value> = env.iter().map(|(name, value)| (name.clone(), Value::String(value.clone()))).collect();
    let mut body = json!({ "team": team, "secret": secret, "command": program, "cwd": cwd, "env": env });
    if let Some(name) = env_name {
        body["env_name"] = json!(name);
    }
    waiting(&format!("run {} with the secret {secret}.", program[0]));
    let response = s.vault.post(&format!("{}/team-secret/run", s.url), body).timeout(RUN_WAIT).send().await.map_err(|e| Failed(format!("Flowsta Vault stopped answering: {e}")))?;
    let code = response.status();
    let answer: Value = response.json().await.unwrap_or(Value::Null);
    if code.is_success() {
        return Ok(answer);
    }
    Err(Failed(match answer["error"].as_str().unwrap_or("") {
        "user_denied" => "Declined in Flowsta Vault. Nothing was run.".to_string(),
        "timeout" => "Nobody answered in Flowsta Vault in time. Nothing was run.".to_string(),
        _ => refusal(code.as_u16(), &answer),
    }))
}

/// Hands what is about to go out to the Vault, in batches, to look for the
/// teams' secrets in.
async fn look_before_commit(options: &Options, paths: &[std::path::PathBuf], if_open: bool) -> Result<Answer, Failed> {
    use base64::Engine as _;
    use flowsta_cli::check;
    let (texts, inside) = if paths.is_empty() { check::staged(Path::new("."))? } else { (check::named(paths)?, 0) };
    let mut checked = check::Checked { inside, ..Default::default() };
    if texts.is_empty() {
        return Ok(Answer { ok: true, text: checked.text(), json: checked.json() });
    }
    let s = match ready(options).await {
        Ok(s) => s,
        Err(Failed(why)) if if_open && (why == NO_VAULT || why == LOCKED) => {
            return Ok(Answer { ok: true, text: format!("Not looked at. {why}"), json: json!({ "ok": true, "checked": false, "why": why }) });
        }
        Err(other) => return Err(other),
    };
    // The answer names a team, so its person lets this program see their teams first (one question, the first time).
    let not_looked = |Failed(why): Failed| Failed(why.replace("Nothing was signed", "Nothing was looked at"));
    s.ask_get("/team-list").await.map_err(not_looked)?;
    let (mut pieces, mut sent, mut size): (Vec<String>, Vec<(String, usize)>, usize) = (Vec::new(), Vec::new(), 0);
    for text in &texts {
        let Some(bytes) = text.read() else {
            checked.unread.push(text.name.clone());
            continue;
        };
        checked.files += 1;
        for (before, part) in check::parts(&bytes) {
            if !pieces.is_empty() && (size + part.len() > check::BATCH || pieces.len() >= check::BATCH_PIECES) {
                checked.take(&s.ask("/team-secret/check", json!({ "pieces": std::mem::take(&mut pieces) })).await?, &std::mem::take(&mut sent))?;
                size = 0;
            }
            pieces.push(base64::engine::general_purpose::STANDARD.encode(part));
            sent.push((text.name.clone(), before));
            size += part.len();
        }
    }
    if !pieces.is_empty() {
        checked.take(&s.ask("/team-secret/check", json!({ "pieces": pieces })).await?, &sent)?;
    }
    let ok = if if_open { checked.ok_if_open() } else { checked.ok() };
    let mut json = checked.json();
    json["ok"] = json!(ok);
    Ok(Answer { ok, text: checked.text(), json })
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
        let who = options.program.as_deref().unwrap_or("This tool");
        lines.push(match (s.connected, s.paused) {
            (true, true) => format!("{who} is paused. It can ask again once you resume it in the Vault, under Connections."),
            (true, false) => format!("{who} is connected."),
            (false, _) if options.program.is_some() => format!("{who} is not connected. It asks to connect the first time it needs the Vault."),
            (false, _) => format!("{who} is not connected. Run: flowsta connect"),
        });
    }
    Ok(Answer {
        ok: initialized && s.unlocked(),
        text: lines.join("\n"),
        json: json!({
            "ok": initialized && s.unlocked(), "running": true, "initialized": initialized, "unlocked": s.unlocked(),
            "version": s.status["version"], "identity": s.identity, "did": did, "name": name, "connected": s.connected, "paused": s.paused, "program": options.program,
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
    if s.connected {
        s.kept.save(&s.home)?;
        return Ok(Answer { ok: true, text: "Already connected.".into(), json: json!({ "ok": true, "connected": true, "already": true }) });
    }
    let identity = link(options, &mut s).await?;
    Ok(Answer { ok: true, text: format!("Connected to did:flowsta:{identity}."), json: json!({ "ok": true, "connected": true, "identity": identity }) })
}

/// Asks the person to connect this tool, or the program that uses it by
/// name, and keeps what the Vault gives. Answers with the identity.
async fn link(options: &Options, s: &mut Session) -> Result<String, Failed> {
    if !s.status["initialized"].as_bool().unwrap_or(true) {
        return Err("Flowsta Vault has no identity yet. Open it and create or restore one.".into());
    }
    let client_id = s.kept.client_id.clone().ok_or("Which app is this tool? Give its client id once: flowsta connect --client-id <id> (from dev.flowsta.com). It is remembered after that.")?;
    let mut body = json!({ "app_name": APP_NAME, "client_id": client_id, "app_agent_pub_key": s.tool, "require_link_token": true });
    if let Some(name) = &options.program {
        if !knows_programs(s.status["version"].as_str().unwrap_or("")) {
            return Err("Connecting a program by its name needs Flowsta Vault 2.0 or later.".into());
        }
        body["program_name"] = json!(name);
    }
    waiting(&format!("allow {} to connect.", options.program.as_deref().unwrap_or("this tool")));
    // Not with the token of a connection that is over.
    s.vault.set_link_token(None);
    let answer = s.ask("/link-identity", body).await.map_err(|Failed(why)| Failed(if why == DECLINED { "Not connected: declined in Flowsta Vault. It can ask again in five minutes.".into() } else { why }))?;
    let token = answer["link_token"].as_str().filter(|t| !t.is_empty()).ok_or("This Flowsta Vault is too old for the command-line tool. Update it and try again.")?;
    let identity = answer["vault_agent_pub_key"].as_str().map(String::from).or(s.identity.clone()).ok_or("The Vault did not say which identity connected.")?;
    s.kept.links.insert(identity.clone(), token.to_string());
    s.kept.save(&s.home)?;
    Ok(identity)
}

async fn sign(options: &Options, file: &Path, note: Option<String>, publish: bool, later: bool) -> Result<Answer, Failed> {
    let hash = file_sha256(file)?;
    let s = ready_for(options, later).await?;
    let label = file.file_name().and_then(|n| n.to_str()).unwrap_or("file").to_string();
    // Asked as a request the Vault keeps: if nobody is there to answer, it
    // stays in "Waiting for you" and the answer is read later. A Vault from
    // before kept requests runs it as a short job and says `kept: false`.
    let mut body = json!({ "file_hash": hash, "label": label, "app_name": APP_NAME, "commit": publish, "job": true, "keep": true });
    if let Some(note) = note {
        body["comment"] = json!(note);
    }
    let started = s.ask("/sign-document", body).await?;
    let Some(id) = started["job_id"].as_str().filter(|id| is_request_id(id)).map(String::from) else {
        // A Vault that answered with the signature itself.
        return Ok(signed(&started, Some(file), Some(publish)));
    };
    let kept = started["kept"].as_bool().unwrap_or(false);
    let read_later = format!("Read the answer with: flowsta request {id}");
    if later {
        let mut lines = vec!["Waiting for you in Flowsta Vault.".to_string(), read_later];
        if !kept {
            lines.push("This Flowsta Vault holds a request for about two minutes only. Keeping one for a day needs Flowsta Vault 2.0.".into());
        }
        return Ok(Answer { ok: true, text: lines.join("\n"), json: json!({ "ok": true, "state": "waiting", "request": id, "kept": kept, "sha256": hash }) });
    }
    waiting(&format!("sign {label}."));
    let started_at = std::time::Instant::now();
    loop {
        let record = s.job(&id).await?;
        let standing = Standing::of(record["stage"].as_str().unwrap_or(""));
        if standing.settled() {
            return Ok(settled(&record, Some(file), Some(publish)));
        }
        if started_at.elapsed() >= SIGN_WAIT {
            let text = match kept {
                true => format!("Still waiting for you in Flowsta Vault. It stays there for a day.\n{read_later}"),
                false => "Still waiting for you in Flowsta Vault.".to_string(),
            };
            return Ok(Answer { ok: false, text, json: json!({ "ok": false, "state": standing.word(), "request": id, "kept": kept, "sha256": hash }) });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

async fn request(options: &Options, id: &str) -> Result<Answer, Failed> {
    let s = open(options, None).await?;
    let record = s.job(id).await?;
    let standing = Standing::of(record["stage"].as_str().unwrap_or(""));
    if standing.settled() {
        return Ok(settled(&record, None, None));
    }
    let text = match standing {
        Standing::WaitingForUnlock => "Waiting for Flowsta Vault to be unlocked.",
        Standing::WaitingForYou => "Still waiting for you in Flowsta Vault.",
        _ => "Approved. Flowsta Vault is finishing the signature.",
    };
    Ok(Answer { ok: false, text: text.to_string(), json: json!({ "ok": false, "state": standing.word(), "request": id }) })
}

/// A request that is done or failed, as an answer.
fn settled(record: &Value, file: Option<&Path>, publish: Option<bool>) -> Answer {
    if Standing::of(record["stage"].as_str().unwrap_or("")) == Standing::Done {
        return signed(&record["result"], file, publish);
    }
    let error = record["error"].as_str().unwrap_or("");
    let state = match error {
        "user_denied" => "declined",
        "timeout" => "expired",
        _ => "failed",
    };
    let why = refusal(0, &json!({ "error": error, "description": record["description"] }));
    Answer { ok: false, text: why.clone(), json: json!({ "ok": false, "state": state, "error": why }) }
}

/// The Vault's signature on a file, as an answer. `publish` is what was
/// asked for, when this run knows it.
fn signed(result: &Value, file: Option<&Path>, publish: Option<bool>) -> Answer {
    let signer = result["agent_pub_key"].as_str().unwrap_or("");
    let published = result["action_hash"].as_str().is_some();
    let hash = result["file_hash"].as_str().unwrap_or("");
    let what = match file {
        Some(file) => file.file_name().and_then(|n| n.to_str()).unwrap_or("the file").to_string(),
        None => format!("the file with SHA-256 {hash}"),
    };
    let mut lines = vec![format!("Signed {what} as did:flowsta:{signer}.")];
    match (published, publish, file) {
        (true, _, Some(file)) => lines.push(format!("Anyone can check it: flowsta verify {}", file.display())),
        (true, _, None) => lines.push("Published: anyone with the file can check it with flowsta verify.".into()),
        (false, Some(true), _) => lines.push("The signature was made but could not be published, so others cannot look it up yet.".into()),
        (false, _, _) => lines.push(format!("Not published. Signature: {}", result["signature"].as_str().unwrap_or(""))),
    }
    let ok = published || publish != Some(true);
    Answer {
        ok,
        text: lines.join("\n"),
        json: json!({
            "ok": ok, "state": "signed", "sha256": hash, "signer": format!("did:flowsta:{signer}"),
            "signature": result["signature"], "signed_at": result["signed_at"], "published": published, "record": result["action_hash"],
        }),
    }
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
    let s = ready(options).await?;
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
