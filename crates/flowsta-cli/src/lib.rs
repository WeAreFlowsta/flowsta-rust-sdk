//! The parts of the `flowsta` command-line tool that do not talk to anyone:
//! its own key, what it remembers, reading its arguments, hashing a file.
//!
//! The tool holds no identity key. It asks the Flowsta Vault running on the
//! same computer, the person approves in the Vault's own dialog, and the
//! tool gets the answer. What it keeps in its folder is a key of its own
//! (so the Vault can tell this program from another), the client id it was
//! registered under, and the link token the Vault gave it when the person
//! connected it.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use flowsta_manifest::Kind;
use serde_json::Value;

/// The origin every request to the Vault carries. Not an http origin, so
/// the Vault treats the tool as a program on this computer and asks for
/// its link token on every call.
pub const ORIGIN: &str = "flowsta-cli://tool";

/// The name the Vault shows when the app's registration cannot be read.
pub const APP_NAME: &str = "Flowsta command line";

/// The client id the tool is registered under at dev.flowsta.com. A build
/// of the tool under another name connects as its own app with
/// `flowsta connect --client-id <id>` (or `FLOWSTA_CLI_CLIENT_ID`), which
/// the tool then remembers.
pub const DEFAULT_CLIENT_ID: Option<&str> = Some("flowsta_app_97287abdc6fd7cf38c034ddc31dc43988bf6f730afa70c28633043ad39947b20");

/// Where signatures are looked up.
pub const DEFAULT_API: &str = "https://auth-api.flowsta.com";

pub const USAGE: &str = "flowsta: ask the Flowsta Vault on this computer to sign, and check signatures.
The Vault holds the keys. Every signature is approved in the Vault's own window.

  flowsta status                      Is the Vault running and unlocked, and as whom
  flowsta connect [--client-id ID]    Connect this tool to the Vault (once; approve it there)
  flowsta sign <file> [--note TEXT] [--no-publish] [--later]
                                      Sign a file as you. The file stays here: only its hash is sent.
                                      With --later the request waits in the Vault and this returns at once
  flowsta request <id>                The answer to a request that was left waiting
  flowsta verify <file>               Who has signed this file (looks up its hash, never the file)
  flowsta manifest sign <file> [--out FILE]
                                      Sign a release or node manifest, or add your signature to one
  flowsta manifest verify <file> [--signer DID]... [--needed N]
                                      Check a manifest's signatures against the identities you trust
  flowsta manifest statement <file>   Print the statement a manifest's signatures cover
  flowsta agreement check <file>      Is this a valid agreement (or the proof of one), and what does it say.
                                      Nothing leaves this computer and the Vault is not needed
  flowsta agreement propose <file>    Hand an agreement to your Vault as a draft. Nothing is signed or sent:
                                      you read it in the Vault and send it from there. Prints a proposal id
  flowsta agreement status <id>       Where the agreement behind a proposal id stands
  flowsta agreement export <id>       Write that agreement, with its signatures, as a file (--out <file>)
  flowsta team list                   The teams you are in, your roles there, and the roles you can give
  flowsta team invite <who> --team TEAM --role ROLE
                                      Invite someone by username, identity (did:...) or email address.
                                      You say yes in the Vault, and they answer in theirs
  flowsta team role <who> --team TEAM (--give ROLE | --take ROLE)
                                      Give a member a role or take one away. You say yes in the Vault;
                                      where the team's agreement asks for more people, it waits for them
  flowsta run --team TEAM --secret NAME [--into VARIABLE] [--env NAME=VALUE]... -- <program> [arguments...]
                                      Run a program with one of your team's secrets. You approve the exact
                                      command in the Vault, the Vault starts it here with the secret under
                                      VARIABLE (the secret's name in capitals when not given), and you get
                                      what it prints with the secret blanked out. This tool never sees it.
                                      The program gets a plain environment, not this shell's: pass what it
                                      needs with --env (shown in the Vault with the command)
  flowsta secret set NAME --team TEAM [--from TEXT]
                                      Ask the Vault to take the value of one of your team's secrets. You type
                                      it in the Vault's own field; this tool is told that it was set and never
                                      sees it. TEXT is one line shown beside the field: where the value is found
  flowsta secret check [--if-open] [-- FILE or FOLDER ...]
                                      Is one of your teams' secrets in what is about to be committed (or in the
                                      files named)? The Vault looks for the real values and says which secret
                                      and which line, never the value. Exits 1 when one is there, so it can
                                      stop a commit: in .git/hooks/pre-commit, put this line
                                        flowsta secret check || exit 1
                                      With --if-open a Vault that is closed or locked, or a team it cannot
                                      read just then, lets the commit through, and says so
  flowsta mcp [--as NAME]             The agreement commands, and asking for a team secret, as tools an AI
                                      program can call (the Model Context Protocol, on standard input and
                                      output). No tool signs or sends, and none is given a secret's value

Options for every command:
  --as NAME         The program that uses this tool, such as \"Claude Code\". It connects to the Vault by
                    itself the first time (you say yes there), apart from every other, and you can pause
                    or remove it in the Vault, under Connections. FLOWSTA_AS does the same
  --json            Print the answer as JSON
  --vault-port N    Talk to the Vault on this port only
  --api URL         Where to look up signatures (default https://auth-api.flowsta.com)
  --help, --version";

/// What the person asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    Status,
    Connect { client_id: Option<String> },
    Sign { file: PathBuf, note: Option<String>, publish: bool, later: bool },
    Request { id: String },
    Verify { file: PathBuf },
    ManifestSign { file: PathBuf, out: Option<PathBuf> },
    ManifestVerify { file: PathBuf, signers: Vec<String>, needed: usize },
    ManifestStatement { file: PathBuf },
    AgreementCheck { file: PathBuf },
    Mcp,
    AgreementPropose { file: PathBuf },
    AgreementStatus { proposal: String },
    AgreementExport { proposal: String, out: Option<PathBuf> },
    Run { team: String, secret: String, env_name: Option<String>, env: Vec<(String, String)>, program: Vec<String> },
    TeamList,
    /// `what` is `invite`, `give_role` or `take_role`, as the Vault names them.
    TeamChange { team: String, what: String, who: String, role: String },
    /// Ask the person to supply a team secret's value in the Vault's own field.
    SecretSet { team: String, secret: String, from: Option<String> },
    /// Look for the teams' secrets in these files, or in what is staged
    /// when there are none. `if_open`: a Vault that is not open is no failure.
    SecretCheck { paths: Vec<PathBuf>, if_open: bool },
}

/// The options every command takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub json: bool,
    pub vault_port: Option<u16>,
    pub api: String,
    /// The program that uses the tool, by its own name: a connection of its own.
    pub program: Option<String>,
}

/// The longest name the Vault takes.
const PROGRAM_NAME_MAX: usize = 40;

/// A program's name as it is sent: one line, no spaces around it.
pub fn program_name(given: &str) -> Result<String, String> {
    let name = given.split_whitespace().collect::<Vec<_>>().join(" ");
    match name.chars().count() {
        0 => Err("--as needs the program's name".into()),
        n if n > PROGRAM_NAME_MAX => Err(format!("the program's name is {PROGRAM_NAME_MAX} characters at most")),
        _ => Ok(name),
    }
}

/// Read the arguments (without the program's name).
pub fn parse(args: &[String]) -> Result<(Command, Options), String> {
    let mut options = Options { json: false, vault_port: None, api: DEFAULT_API.to_string(), program: None };
    let mut words: Vec<&str> = Vec::new();
    let mut named: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut flags: Vec<&str> = Vec::new();
    const WITH_VALUE: [&str; 16] = ["--into", "--from", "--vault-port", "--api", "--client-id", "--note", "--out", "--signer", "--needed", "--team", "--secret", "--as", "--env", "--role", "--give", "--take"];
    // Everything after a bare `--` is the program to run and its own
    // arguments, or the files to look at: none of it is an option.
    let (args, program) = match args.iter().position(|a| a == "--") {
        Some(at) => (&args[..at], Some(args[at + 1..].to_vec())),
        None => (args, None),
    };
    const ALONE: [&str; 6] = ["--json", "--no-publish", "--later", "--if-open", "--help", "--version"];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if WITH_VALUE.contains(&a) {
            let value = args.get(i + 1).ok_or(format!("{a} needs a value"))?;
            named.entry(a).or_default().push(value.clone());
            i += 2;
        } else if ALONE.contains(&a) || a == "-h" || a == "-V" {
            flags.push(a);
            i += 1;
        } else if a.starts_with("--") {
            return Err(format!("unknown option {a}"));
        } else {
            words.push(a);
            i += 1;
        }
    }
    let one = |named: &BTreeMap<&str, Vec<String>>, name: &str| -> Result<Option<String>, String> {
        match named.get(name).map(|v| v.as_slice()) {
            None => Ok(None),
            Some([v]) => Ok(Some(v.clone())),
            Some(_) => Err(format!("{name} was given more than once")),
        }
    };
    options.json = flags.contains(&"--json");
    if let Some(port) = one(&named, "--vault-port")? {
        options.vault_port = Some(port.parse().map_err(|_| format!("--vault-port {port} is not a port"))?);
    }
    if let Some(api) = one(&named, "--api")? {
        if !api.starts_with("https://") && !api.starts_with("http://localhost") && !api.starts_with("http://127.0.0.1") {
            return Err("--api must be an https address".into());
        }
        options.api = api.trim_end_matches('/').to_string();
    }
    if let Some(name) = one(&named, "--as")? {
        options.program = Some(program_name(&name)?);
    }
    if flags.contains(&"--help") || flags.contains(&"-h") || words.first() == Some(&"help") {
        return Ok((Command::Help, options));
    }
    if flags.contains(&"--version") || flags.contains(&"-V") {
        return Ok((Command::Version, options));
    }
    // An option that belongs to another command is a mistake worth saying.
    let allow = |names: &[&str]| -> Result<(), String> {
        for name in named.keys().chain(flags.iter()) {
            if !["--json", "--vault-port", "--api", "--as"].contains(name) && !names.contains(name) {
                return Err(format!("{name} does not go with this command"));
            }
        }
        Ok(())
    };
    let file_of = |rest: &[&str]| -> Result<PathBuf, String> {
        match rest {
            [file] => Ok(PathBuf::from(file)),
            [] => Err("which file?".into()),
            _ => Err("one file at a time".into()),
        }
    };
    let none = |rest: &[&str]| if rest.is_empty() { Ok(()) } else { Err(format!("unexpected: {}", rest.join(" "))) };
    if program.is_some() && words.first() != Some(&"run") && !matches!(words.as_slice(), ["secret", "check", ..]) {
        return Err("-- goes with run and secret check only".into());
    }
    let command = match words.as_slice() {
        [] => Command::Help,
        ["status", rest @ ..] | ["whoami", rest @ ..] => {
            allow(&[])?;
            none(rest)?;
            Command::Status
        }
        ["team", "list", rest @ ..] => {
            allow(&[])?;
            none(rest)?;
            Command::TeamList
        }
        ["team", "invite", who] => {
            allow(&["--team", "--role"])?;
            let team = one(&named, "--team")?.ok_or("which team? (--team)")?;
            let role = one(&named, "--role")?.ok_or("as which role? (--role)")?;
            Command::TeamChange { team, what: "invite".into(), who: who.to_string(), role }
        }
        ["team", "role", who] => {
            allow(&["--team", "--give", "--take"])?;
            let team = one(&named, "--team")?.ok_or("which team? (--team)")?;
            let (what, role) = match (one(&named, "--give")?, one(&named, "--take")?) {
                (Some(role), None) => ("give_role", role),
                (None, Some(role)) => ("take_role", role),
                _ => return Err("give a role or take one away: --give ROLE or --take ROLE".into()),
            };
            Command::TeamChange { team, what: what.into(), who: who.to_string(), role }
        }
        ["team", ..] => return Err("flowsta team list, flowsta team invite <who> --team TEAM --role ROLE, or flowsta team role <who> --team TEAM (--give ROLE | --take ROLE)".into()),
        ["secret", "set", name] => {
            allow(&["--team", "--from"])?;
            let team = one(&named, "--team")?.ok_or("which team? (--team)")?;
            Command::SecretSet { team, secret: name.to_string(), from: one(&named, "--from")? }
        }
        ["secret", "check", rest @ ..] => {
            allow(&["--if-open"])?;
            // Nothing after the dashes is a list of files that came out empty, and not "what is staged".
            if rest.is_empty() && program.as_ref().is_some_and(Vec::is_empty) {
                return Err("which files? None are named after --".into());
            }
            let after = program.iter().flatten().map(PathBuf::from);
            Command::SecretCheck { paths: rest.iter().map(PathBuf::from).chain(after).collect(), if_open: flags.contains(&"--if-open") }
        }
        ["secret", ..] => return Err("flowsta secret set NAME --team TEAM [--from TEXT], or flowsta secret check [-- FILE or FOLDER ...]".into()),
        ["run", rest @ ..] => {
            allow(&["--team", "--secret", "--into", "--env"])?;
            let env = named.get("--env").map(|all| all.iter().map(|one| one.split_once('=').filter(|(name, _)| !name.is_empty()).map(|(name, value)| (name.to_string(), value.to_string())).ok_or(format!("--env takes NAME=VALUE, not {one}"))).collect::<Result<Vec<_>, _>>()).transpose()?.unwrap_or_default();
            none(rest)?;
            let team = one(&named, "--team")?.ok_or("which team? (--team)")?;
            let secret = one(&named, "--secret")?.ok_or("which secret? (--secret)")?;
            let program = program.clone().filter(|program| !program.is_empty() && !program[0].is_empty()).ok_or("which program? Put it after -- (flowsta run --team T --secret NAME -- ./deploy.sh)")?;
            Command::Run { team, secret, env_name: one(&named, "--into")?, env, program }
        }
        ["connect", rest @ ..] => {
            allow(&["--client-id"])?;
            none(rest)?;
            Command::Connect { client_id: one(&named, "--client-id")? }
        }
        ["sign", rest @ ..] => {
            allow(&["--note", "--no-publish", "--later"])?;
            let note = one(&named, "--note")?;
            if note.as_deref().is_some_and(|n| n.chars().count() > 280) {
                return Err("a note is 280 characters at most".into());
            }
            Command::Sign { file: file_of(rest)?, note, publish: !flags.contains(&"--no-publish"), later: flags.contains(&"--later") }
        }
        ["request", rest @ ..] => {
            allow(&[])?;
            match rest {
                [id] if is_request_id(id) => Command::Request { id: id.to_string() },
                [_] => return Err("that is not a request id".into()),
                [] => return Err("which request? Give the id flowsta sign --later printed".into()),
                _ => return Err("one request at a time".into()),
            }
        }
        ["verify", rest @ ..] => {
            allow(&[])?;
            Command::Verify { file: file_of(rest)? }
        }
        ["manifest", "sign", rest @ ..] => {
            allow(&["--out"])?;
            Command::ManifestSign { file: file_of(rest)?, out: one(&named, "--out")?.map(PathBuf::from) }
        }
        ["manifest", "verify", rest @ ..] => {
            allow(&["--signer", "--needed"])?;
            let signers = named.get("--signer").cloned().unwrap_or_default();
            let needed = match one(&named, "--needed")? {
                None => 1,
                Some(n) => n.parse::<usize>().ok().filter(|n| *n >= 1).ok_or(format!("--needed {n} is not a number from 1 up"))?,
            };
            if signers.is_empty() && named.contains_key("--needed") {
                return Err("--needed counts the identities named with --signer: name at least one".into());
            }
            Command::ManifestVerify { file: file_of(rest)?, signers, needed }
        }
        ["manifest", "statement", rest @ ..] => {
            allow(&[])?;
            Command::ManifestStatement { file: file_of(rest)? }
        }
        ["manifest", ..] => return Err("manifest sign, manifest verify or manifest statement?".into()),
        ["agreement", "check", rest @ ..] => {
            allow(&[])?;
            Command::AgreementCheck { file: file_of(rest)? }
        }
        ["mcp"] => {
            allow(&[])?;
            Command::Mcp
        }
        ["mcp", ..] => return Err("mcp takes nothing after it".into()),
        ["agreement", "propose", rest @ ..] => {
            allow(&[])?;
            Command::AgreementPropose { file: file_of(rest)? }
        }
        ["agreement", "status", rest @ ..] => {
            allow(&[])?;
            Command::AgreementStatus { proposal: proposal_of(rest)? }
        }
        ["agreement", "export", rest @ ..] => {
            allow(&["--out"])?;
            Command::AgreementExport { proposal: proposal_of(rest)?, out: one(&named, "--out")?.map(PathBuf::from) }
        }
        ["agreement", ..] => return Err("agreement check, propose, status or export?".into()),
        [other, ..] => return Err(format!("unknown command {other}")),
    };
    Ok((command, options))
}

/// A request id as the Vault makes them: letters, digits and dashes. It
/// goes into an address, so nothing else is let through.
pub fn is_request_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 96 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Where a request stands, from the Vault's word for the stage it is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The Vault is locked and the request waits for the unlock.
    WaitingForUnlock,
    /// It is in front of the person, or will be when they look.
    WaitingForYou,
    /// Approved; the Vault is making or publishing the signature.
    Working,
    Done,
    Failed,
}

impl Standing {
    pub fn of(stage: &str) -> Standing {
        match stage {
            "waiting_unlock" => Standing::WaitingForUnlock,
            "awaiting_approval" => Standing::WaitingForYou,
            "done" => Standing::Done,
            "failed" => Standing::Failed,
            // "preparing", "publishing" and any stage a later Vault adds.
            _ => Standing::Working,
        }
    }

    /// The word a script reads in `--json`.
    pub fn word(self) -> &'static str {
        match self {
            Standing::WaitingForUnlock | Standing::WaitingForYou => "waiting",
            Standing::Working => "working",
            Standing::Done => "signed",
            Standing::Failed => "failed",
        }
    }

    pub fn settled(self) -> bool {
        matches!(self, Standing::Done | Standing::Failed)
    }
}

/// The tool's own folder: `FLOWSTA_CLI_HOME`, else `flowsta/cli` under the
/// account's settings folder.
pub fn home(env: &dyn Fn(&str) -> Option<String>) -> Result<PathBuf, String> {
    if let Some(dir) = env("FLOWSTA_CLI_HOME").filter(|d| !d.is_empty()) {
        return Ok(PathBuf::from(dir));
    }
    let base = if cfg!(windows) {
        env("APPDATA").map(PathBuf::from)
    } else {
        env("XDG_CONFIG_HOME").filter(|d| !d.is_empty()).map(PathBuf::from).or_else(|| env("HOME").map(|h| PathBuf::from(h).join(".config")))
    };
    base.map(|b| b.join("flowsta").join("cli")).ok_or_else(|| "no home folder to keep the tool's key in; set FLOWSTA_CLI_HOME".to_string())
}

/// A named program's own folder inside the tool's: its own key and its own
/// connection, so that one program's yes is never another's.
pub fn program_home(home: &Path, name: &str) -> PathBuf {
    use sha2::{Digest, Sha256};
    // The name to read, and its hash so that two names never share a folder.
    let plain: String = name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect();
    let hash = hex::encode(Sha256::digest(name.to_lowercase().as_bytes()));
    home.join("programs").join(format!("{}-{}", plain.trim_matches('-'), &hash[..12]))
}

/// Whether this Vault can connect a program by name: from 2.0.
pub fn knows_programs(version: &str) -> bool {
    version.split('.').next().and_then(|major| major.parse::<u32>().ok()).is_some_and(|major| major >= 2)
}

/// Write a file only this account can read.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no folder")?;
    let mut folders = std::fs::DirBuilder::new();
    folders.recursive(true);
    #[cfg(unix)]
    {
        // Every folder made on the way too: a program's name is in its path.
        use std::os::unix::fs::DirBuilderExt;
        folders.mode(0o700);
    }
    folders.create(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let tmp = path.with_extension("tmp");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The tool's own key as the Vault names an app: `uhCAk...`, the 39 bytes
/// of a Holochain agent key (3-byte prefix, the Ed25519 key, 4 bytes
/// worked out from the key).
pub fn agent_key(public: &[u8; 32]) -> String {
    use base64::Engine;
    use blake2::digest::{Update, VariableOutput};
    let mut hasher = blake2::Blake2bVar::new(16).expect("16 is a blake2b size");
    hasher.update(public);
    let mut hash = [0u8; 16];
    hasher.finalize_variable(&mut hash).expect("16 bytes out");
    let mut location = [hash[0], hash[1], hash[2], hash[3]];
    for i in (4..16).step_by(4) {
        for j in 0..4 {
            location[j] ^= hash[i + j];
        }
    }
    let mut raw = Vec::with_capacity(39);
    raw.extend_from_slice(&[0x84, 0x20, 0x24]);
    raw.extend_from_slice(public);
    raw.extend_from_slice(&location);
    format!("u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw))
}

/// The tool's key under one of the person's identities, made from the one
/// kept in its folder (made on first use). It signs nothing a person relies
/// on: it is how the Vault knows this program. The Vault takes one key under
/// one identity only, so a person with several identities connects the tool
/// under each with a key of its own. `as_kept`: the connection was made with
/// the kept key itself, before there was one for each identity.
pub fn tool_agent_key(home: &Path, identity: Option<&str>, as_kept: bool) -> Result<String, String> {
    let path = home.join("tool.key");
    let seed: [u8; 32] = match std::fs::read_to_string(&path) {
        Ok(text) => hex::decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or(format!("{} is not this tool's key; move it away and connect again", path.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
            write_private(&path, format!("{}\n", hex::encode(seed)).as_bytes())?;
            seed
        }
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let seed: [u8; 32] = match identity.filter(|_| !as_kept) {
        Some(identity) => {
            use sha2::{Digest, Sha256};
            Sha256::new().chain_update(seed).chain_update(b"flowsta-cli identity key v1:").chain_update(identity.as_bytes()).finalize().into()
        }
        None => seed,
    };
    Ok(agent_key(&ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key().to_bytes()))
}

/// What the tool remembers between runs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Kept {
    /// The client id the tool connects as.
    pub client_id: Option<String>,
    /// The link token the Vault gave, by the identity that gave it: a
    /// Vault with several identities has a connection under each.
    pub links: BTreeMap<String, String>,
    /// The identity whose connection was made with the kept key itself.
    pub as_kept: Option<String>,
}

impl Kept {
    pub fn path(home: &Path) -> PathBuf {
        home.join("connection.json")
    }

    pub fn load(home: &Path) -> Kept {
        let Some(v) = std::fs::read_to_string(Kept::path(home)).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) else {
            return Kept::default();
        };
        let links: BTreeMap<String, String> = v["links"].as_object().map(|m| m.iter().filter_map(|(k, t)| Some((k.clone(), t.as_str()?.to_string()))).collect()).unwrap_or_default();
        // A file from before there was a key for each identity says nothing
        // of it: its one connection was made with the kept key.
        let as_kept = match v.get("as_kept") {
            Some(said) => said.as_str().map(String::from),
            None => links.keys().next().cloned(),
        };
        Kept { client_id: v["client_id"].as_str().filter(|c| !c.is_empty()).map(String::from), links, as_kept }
    }

    pub fn save(&self, home: &Path) -> Result<(), String> {
        let v = serde_json::json!({ "client_id": self.client_id, "links": self.links, "as_kept": self.as_kept });
        write_private(&Kept::path(home), format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default()).as_bytes())
    }
}

/// The client id to use: the one given now, else the one remembered, else
/// the one in the environment, else the tool's own.
pub fn client_id(given: Option<&str>, kept: &Kept, env: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    given
        .map(String::from)
        .or_else(|| env("FLOWSTA_CLI_CLIENT_ID"))
        .or_else(|| kept.client_id.clone())
        .or_else(|| DEFAULT_CLIENT_ID.map(String::from))
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
}

/// The SHA-256 of a file, as lowercase hex, read in pieces.
pub fn file_sha256(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
        return Err(format!("{} is not a file", path.display()));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 16];
    loop {
        let n = file.read(&mut buffer).map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Which kind of manifest this is: a release manifest names an app.
pub fn kind_of(manifest: &Value) -> Kind {
    if manifest.get("app").is_some() {
        Kind::Release
    } else {
        Kind::Node
    }
}

/// A manifest read from a file.
pub fn read_manifest(path: &Path) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.display()))?;
    if !v.is_object() {
        return Err(format!("{} is not a manifest", path.display()));
    }
    Ok(v)
}

/// Where a signed manifest is written when no place is named: over the
/// file when it already carried a signature (a signature is being added),
/// else beside it as `<name>.signed.json`.
pub fn signed_path(input: &Path, had_signature: bool) -> PathBuf {
    if had_signature {
        return input.to_path_buf();
    }
    let stem = input.file_stem().and_then(|s| s.to_str()).unwrap_or("manifest");
    input.with_file_name(format!("{stem}.signed.json"))
}

/// The signature the Vault answered with, as standard base64 (an older
/// Vault answered in hex).
pub fn signature_base64(answer: &str) -> Option<String> {
    use base64::Engine;
    let bytes = if answer.len() == 128 && answer.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(answer).ok()?
    } else {
        base64::engine::general_purpose::STANDARD.decode(answer).ok()?
    };
    (bytes.len() == 64).then(|| base64::engine::general_purpose::STANDARD.encode(bytes))
}

/// A moment as the lookup gives it (milliseconds since 1970, as a number
/// or as digits), written `2026-12-05 14:32 UTC`. Text that is not all
/// digits is passed through as it is.
pub fn when(value: &Value) -> Option<String> {
    let millis = match value {
        Value::Number(n) => n.as_i64()?,
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s.parse::<i64>().ok()?,
        Value::String(s) if !s.is_empty() => return Some(s.clone()),
        _ => return None,
    };
    // Seconds were used by older records: anything below year 2001 in
    // milliseconds is read as seconds.
    let seconds = if millis < 1_000_000_000_000 { millis } else { millis / 1000 };
    let (days, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    // Days since 1970-01-01 to a date (the civil-from-days rule).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    Some(format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", rest / 3600, rest % 3600 / 60))
}

/// A proposal id as `flowsta agreement propose` printed it.
fn proposal_of(rest: &[&str]) -> Result<String, String> {
    match rest {
        [id] if !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit()) => Ok(id.to_string()),
        [_] => Err("that is not a proposal id".into()),
        [] => Err("which proposal? Give the id flowsta agreement propose printed".into()),
        _ => Err("one proposal at a time".into()),
    }
}

pub mod agreement;
pub mod check;
pub mod mcp;
#[cfg(test)]
mod tests;

/// What `flowsta team list` prints for the Vault's answer.
pub fn team_list_text(answer: &serde_json::Value) -> String {
    let words = |value: &serde_json::Value| value.as_array().into_iter().flatten().filter_map(|w| w.as_str()).collect::<Vec<_>>().join(", ");
    let teams: Vec<String> = answer["teams"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|team| {
            let mut lines = vec![format!("{}  ({})", team["title"].as_str().unwrap_or("Untitled"), team["team"].as_str().unwrap_or(""))];
            let roles = words(&team["roles"]);
            lines.push(format!("  Your roles: {}", if roles.is_empty() { "none".to_string() } else { roles }));
            for (label, key) in [("You can invite as", "can_invite_as"), ("You can give or take", "can_give")] {
                let list = words(&team[key]);
                if !list.is_empty() {
                    lines.push(format!("  {label}: {list}"));
                }
            }
            lines.join("\n")
        })
        .collect();
    if teams.is_empty() {
        return "You are in no team.".to_string();
    }
    teams.join("\n")
}

/// What a team change prints once the person said yes in the Vault.
pub fn team_change_text(what: &str, answer: &serde_json::Value) -> String {
    let sentence = answer["sentence"].as_str().unwrap_or("The change was made.");
    let then = match (what, answer["done"].as_bool().unwrap_or(false)) {
        ("invite", _) => "They are invited: it waits for their answer in their own Vault.",
        (_, true) => "Done: it is in the team's history.",
        (_, false) => "You signed it. The team's agreement asks for more people: it waits for them in their Vaults.",
    };
    format!("{sentence}\n{then}")
}

/// What supplying a secret prints once the person typed it in the Vault.
pub fn secret_set_text(answer: &serde_json::Value) -> String {
    let (secret, team) = (answer["secret"].as_str().unwrap_or("the secret"), answer["team"].as_str().unwrap_or("the team"));
    format!("{secret} is set in {team}. Its value went from the Vault's own field into the team's home; this tool never saw it.")
}
