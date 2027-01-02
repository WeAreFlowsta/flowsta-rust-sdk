use super::*;
use std::path::PathBuf;

fn args(line: &str) -> Vec<String> {
    line.split_whitespace().map(String::from).collect()
}

fn command(line: &str) -> Command {
    parse(&args(line)).unwrap().0
}

#[test]
fn the_commands_read_as_written() {
    assert_eq!(command(""), Command::Help);
    assert_eq!(command("--help"), Command::Help);
    assert_eq!(command("sign --help"), Command::Help);
    assert_eq!(command("--version"), Command::Version);
    assert_eq!(command("status"), Command::Status);
    assert_eq!(command("whoami"), Command::Status);
    assert_eq!(command("connect"), Command::Connect { client_id: None });
    assert_eq!(command("connect --client-id flowsta_app_1"), Command::Connect { client_id: Some("flowsta_app_1".into()) });
    assert_eq!(command("sign a.pdf"), Command::Sign { file: PathBuf::from("a.pdf"), note: None, publish: true, later: false });
    assert_eq!(command("sign a.pdf --later"), Command::Sign { file: PathBuf::from("a.pdf"), note: None, publish: true, later: true });
    assert_eq!(command("request sign-1796445144-00ff"), Command::Request { id: "sign-1796445144-00ff".into() });
    assert_eq!(command("sign --no-publish a.pdf --note final"), Command::Sign { file: PathBuf::from("a.pdf"), note: Some("final".into()), publish: false, later: false });
    assert_eq!(command("verify a.pdf"), Command::Verify { file: PathBuf::from("a.pdf") });
    assert_eq!(command("manifest sign m.json --out s.json"), Command::ManifestSign { file: PathBuf::from("m.json"), out: Some(PathBuf::from("s.json")) });
    assert_eq!(
        command("manifest verify m.json --signer did:flowsta:a --signer did:flowsta:b --needed 2"),
        Command::ManifestVerify { file: PathBuf::from("m.json"), signers: vec!["did:flowsta:a".into(), "did:flowsta:b".into()], needed: 2 }
    );
    assert_eq!(command("manifest verify m.json"), Command::ManifestVerify { file: PathBuf::from("m.json"), signers: vec![], needed: 1 });
    assert_eq!(command("manifest statement m.json"), Command::ManifestStatement { file: PathBuf::from("m.json") });
    assert_eq!(command("agreement check a.flowsta-agreement"), Command::AgreementCheck { file: PathBuf::from("a.flowsta-agreement") });
    assert_eq!(command("agreement propose a.json"), Command::AgreementPropose { file: PathBuf::from("a.json") });
    assert_eq!(command("agreement status 0a1b"), Command::AgreementStatus { proposal: "0a1b".into() });
    assert_eq!(command("agreement export 0a1b --out x.flowsta-agreement"), Command::AgreementExport { proposal: "0a1b".into(), out: Some(PathBuf::from("x.flowsta-agreement")) });
    assert!(parse(&args("agreement status ../etc")).is_err());
    assert!(parse(&args("agreement export")).is_err());
}

#[test]
fn the_options_for_every_command() {
    let (_, o) = parse(&args("status --json --vault-port 27778 --api https://staging.example/")).unwrap();
    assert_eq!(o, Options { json: true, vault_port: Some(27778), api: "https://staging.example".into(), program: None });
    let (_, o) = parse(&args("status")).unwrap();
    assert_eq!(o, Options { json: false, vault_port: None, api: DEFAULT_API.into(), program: None });
    assert!(parse(&args("status --api http://elsewhere.example")).is_err(), "a lookup goes over https");
    assert!(parse(&args("status --api http://localhost:3000")).is_ok());
    assert!(parse(&args("status --vault-port many")).is_err());
}

#[test]
fn a_mistake_is_said_not_guessed() {
    for line in [
        "sign",
        "sign a b",
        "sign a --out b",
        "verify a --note x",
        "status extra",
        "manifest",
        "manifest sing m.json",
        "frobnicate",
        "sign a --frob",
        "sign a --note",
        "sign a --note x --note y",
        "manifest verify m.json --needed 0",
        "manifest verify m.json --needed 2",
        "connect --no-publish",
        "verify a --later",
        "request",
        "request a b",
        "request ../status",
        "request a?b=c",
    ] {
        assert!(parse(&args(line)).is_err(), "{line}");
    }
    let long = "x".repeat(281);
    assert!(parse(&["sign".into(), "a".into(), "--note".into(), long]).is_err());
}

#[test]
fn the_tools_key_is_written_as_the_vault_names_an_app() {
    // The key 00 01 .. 1f as the Holochain client library writes it: the
    // last four bytes are worked out from the 32 before them.
    let public: [u8; 32] = std::array::from_fn(|i| i as u8);
    assert_eq!(agent_key(&public), "uhCAkAAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-yNE02");
}

#[test]
fn the_key_is_made_once_and_kept_private() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("cli");
    let first = tool_agent_key(&home, None, false).unwrap();
    assert!(first.starts_with("uhCAk") && first.len() == 53);
    assert_eq!(tool_agent_key(&home, None, false).unwrap(), first, "the same key on the next run");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(home.join("tool.key")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    std::fs::write(home.join("tool.key"), "not a key").unwrap();
    assert!(tool_agent_key(&home, None, false).is_err(), "a damaged key is said, never silently replaced");
}

#[test]
fn what_is_kept_comes_back() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(Kept::load(dir.path()), Kept::default());
    let mut kept = Kept { client_id: Some("flowsta_app_1".into()), links: Default::default(), as_kept: Some("uhCAkOne".into()) };
    kept.links.insert("uhCAkOne".into(), "token-one".into());
    kept.links.insert("uhCAkTwo".into(), "token-two".into());
    kept.save(dir.path()).unwrap();
    assert_eq!(Kept::load(dir.path()), kept);
    std::fs::write(Kept::path(dir.path()), "{ not json").unwrap();
    assert_eq!(Kept::load(dir.path()), Kept::default());
}

#[test]
fn the_client_id_given_now_wins() {
    let kept = Kept { client_id: Some("kept".into()), links: Default::default(), as_kept: None };
    let none = |_: &str| None;
    let env = |name: &str| (name == "FLOWSTA_CLI_CLIENT_ID").then(|| "from-env".to_string());
    assert_eq!(client_id(Some("given"), &kept, &env).as_deref(), Some("given"));
    assert_eq!(client_id(None, &kept, &env).as_deref(), Some("from-env"));
    assert_eq!(client_id(None, &kept, &none).as_deref(), Some("kept"));
    assert_eq!(client_id(None, &Kept::default(), &none).as_deref(), DEFAULT_CLIENT_ID);
    assert_eq!(client_id(Some("  "), &Kept::default(), &none), None);
}

#[test]
fn the_tools_folder() {
    let set = |name: &str| (name == "FLOWSTA_CLI_HOME").then(|| "/somewhere/else".to_string());
    assert_eq!(home(&set).unwrap(), PathBuf::from("/somewhere/else"));
    #[cfg(not(windows))]
    {
        let plain = |name: &str| (name == "HOME").then(|| "/home/someone".to_string());
        assert_eq!(home(&plain).unwrap(), PathBuf::from("/home/someone/.config/flowsta/cli"));
        let xdg = |name: &str| (name == "XDG_CONFIG_HOME").then(|| "/cfg".to_string());
        assert_eq!(home(&xdg).unwrap(), PathBuf::from("/cfg/flowsta/cli"));
    }
    assert!(home(&|_| None).is_err());
}

#[test]
fn a_file_is_hashed_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.txt");
    std::fs::write(&path, b"abc").unwrap();
    assert_eq!(file_sha256(&path).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let big = dir.path().join("big");
    std::fs::write(&big, vec![0u8; 200_000]).unwrap();
    assert_eq!(file_sha256(&big).unwrap().len(), 64);
    assert!(file_sha256(dir.path()).is_err(), "a folder is not a file");
    assert!(file_sha256(&dir.path().join("missing")).is_err());
}

#[test]
fn a_manifest_that_names_an_app_is_a_release() {
    assert_eq!(kind_of(&serde_json::json!({ "app": "com.example.app", "channel": "stable" })), Kind::Release);
    assert_eq!(kind_of(&serde_json::json!({ "channel": "stable", "generations": [] })), Kind::Node);
}

#[test]
fn where_the_signed_manifest_goes() {
    assert_eq!(signed_path(&PathBuf::from("manifest/stable.json"), false), PathBuf::from("manifest/stable.signed.json"));
    assert_eq!(signed_path(&PathBuf::from("manifest/stable.signed.json"), true), PathBuf::from("manifest/stable.signed.json"));
}

#[test]
fn a_signature_in_hex_or_base64_comes_out_as_base64() {
    use base64::Engine;
    let bytes = [7u8; 64];
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    assert_eq!(signature_base64(&b64).as_deref(), Some(b64.as_str()));
    assert_eq!(signature_base64(&hex::encode(bytes)).as_deref(), Some(b64.as_str()));
    assert_eq!(signature_base64("short"), None);
    assert_eq!(signature_base64(&base64::engine::general_purpose::STANDARD.encode([7u8; 63])), None);
}

#[test]
fn a_moment_is_written_for_a_person() {
    assert_eq!(when(&serde_json::json!("1796445144000")).as_deref(), Some("2026-12-05 04:32 UTC"));
    assert_eq!(when(&serde_json::json!(1796445144000i64)).as_deref(), Some("2026-12-05 04:32 UTC"));
    assert_eq!(when(&serde_json::json!(1796445144)).as_deref(), Some("2026-12-05 04:32 UTC"), "seconds");
    assert_eq!(when(&serde_json::json!(1709164800000i64)).as_deref(), Some("2024-02-29 00:00 UTC"), "a leap day");
    assert_eq!(when(&serde_json::json!("2026-12-05T03:52:24Z")).as_deref(), Some("2026-12-05T03:52:24Z"));
    assert_eq!(when(&serde_json::Value::Null), None);
    assert_eq!(when(&serde_json::json!("")), None);
}

#[test]
fn where_a_request_stands() {
    assert_eq!(Standing::of("waiting_unlock"), Standing::WaitingForUnlock);
    assert_eq!(Standing::of("awaiting_approval"), Standing::WaitingForYou);
    assert_eq!(Standing::of("preparing"), Standing::Working);
    assert_eq!(Standing::of("publishing"), Standing::Working);
    assert_eq!(Standing::of("a stage from a later Vault"), Standing::Working);
    assert_eq!(Standing::of("done"), Standing::Done);
    assert_eq!(Standing::of("failed"), Standing::Failed);
    assert!(Standing::Done.settled() && Standing::Failed.settled());
    assert!(!Standing::WaitingForYou.settled() && !Standing::Working.settled());
    assert_eq!(Standing::WaitingForUnlock.word(), "waiting");
    assert_eq!(Standing::Done.word(), "signed");
}

#[test]
fn a_request_id_is_letters_digits_and_dashes() {
    assert!(is_request_id("sign-1796445144-5f3a9c0e5f3a9c0e5f3a9c0e5f3a9c0e"));
    assert!(!is_request_id(""));
    assert!(!is_request_id("a/b"));
    assert!(!is_request_id(&"a".repeat(97)));
}

mod agreements {
    use crate::agreement::check_text;
    use ed25519_dalek::{Signer, SigningKey};
    use flowsta_agreements as format;
    use serde_json::{json, Value};

    const ACME: [u8; 32] = [1; 32];
    const DANA: [u8; 32] = [2; 32];
    const NOW: u64 = 1_799_600_000_000;

    fn did(seed: &[u8; 32]) -> String {
        let key = SigningKey::from_bytes(seed).verifying_key().to_bytes();
        flowsta_agreements::did_of(&key)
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
                { "block": "clause", "text": "Dana delivers the site design in three stages." }
            ],
            "if_words_and_rules_disagree": "words"
        })
    }

    fn record(agreement: &format::Agreement, act: format::Act, seed: &[u8; 32], at: u64) -> Value {
        let signer = did(seed);
        let mut signed = format::Signed { act, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
        signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
        signed.to_value()
    }

    #[test]
    fn a_bare_document_is_checked_and_summed_up() {
        let found = check_text(&design().to_string(), NOW);
        assert!(found.ok, "{}", found.text);
        assert!(found.text.starts_with("A valid agreement: Freelance web design"), "{}", found.text);
        assert_eq!(found.json["hash"].as_str().map(str::len), Some(64));
        assert!(found.json["enforced"].as_array().is_some_and(|lines| !lines.is_empty()));
        assert!(found.json.get("state").is_none());
    }

    #[test]
    fn a_wrong_document_is_refused_in_sentences() {
        let mut document = design();
        document["blocks"][1]["who"] = json!(["nobody"]);
        let found = check_text(&document.to_string(), NOW);
        assert!(!found.ok);
        assert!(found.text.starts_with("Not a valid agreement:"), "{}", found.text);
        assert!(found.json["problems"].as_array().is_some_and(|p| !p.is_empty()));
        assert!(!check_text("not json", NOW).ok);
    }

    #[test]
    fn what_is_missing_before_sending_is_listed() {
        let mut document = design();
        document.as_object_mut().unwrap().remove("made_by");
        let found = check_text(&document.to_string(), NOW);
        assert!(found.ok, "a draft is still a valid agreement");
        assert!(found.text.contains("Before it can be sent:"), "{}", found.text);
        assert!(found.json["before_sending"].as_array().is_some_and(|p| !p.is_empty()));
    }

    #[test]
    fn a_file_with_signatures_says_where_it_stands() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let at = 1_799_200_000_000;
        let made = record(&agreement, format::Act::Made, &ACME, at - 1);
        let one = record(&agreement, format::Act::Sign, &ACME, at);
        let partly = check_text(&format::write_file(&document, &[made.clone(), one.clone()]), NOW);
        assert_eq!(partly.json["state"], "partly signed", "{}", partly.text);
        let both = check_text(&format::write_file(&document, &[made, one.clone(), record(&agreement, format::Act::Sign, &DANA, at + 1)]), NOW);
        assert_eq!(both.json["state"], "in force", "{}", both.text);
        assert_eq!(both.json["records"], 3);
        // Signed by everyone, without the maker's own record: not in force, and it says why.
        let unmade = check_text(&format::write_file(&document, &[one.clone(), record(&agreement, format::Act::Sign, &DANA, at + 1)]), NOW);
        assert_eq!((unmade.json["state"].as_str(), unmade.json["made"].as_bool()), (Some("partly signed"), Some(false)), "{}", unmade.text);
        assert!(unmade.text.contains("The record of its maker is missing"), "{}", unmade.text);
        // A record that does not hold is counted, never believed.
        let mut forged = one;
        forged["at"] = json!(at + 5);
        let found = check_text(&format::write_file(&document, &[forged]), NOW);
        assert_eq!(found.json["records"], 0);
        assert_eq!(found.json["records_refused"], 1);
    }

    #[test]
    fn only_an_unsigned_valid_agreement_is_proposed() {
        use crate::agreement::{status_text, to_propose};
        let document = design();
        assert_eq!(to_propose(&document.to_string()).unwrap(), document);
        let mut wrong = design();
        wrong["blocks"][1]["who"] = json!(["nobody"]);
        assert!(to_propose(&wrong.to_string()).unwrap_err().starts_with("Not a valid agreement"));
        let agreement = format::check(&document).unwrap();
        let signed = format::write_file(&document, &[record(&agreement, format::Act::Sign, &ACME, 1_799_200_000_000)]);
        assert!(to_propose(&signed).unwrap_err().contains("already signed"));
        let said = status_text(&json!({
            "state": "partly_signed", "title": "Freelance web design", "hash": "ab",
            "parties": [{ "role": "client", "kind": "person", "who": did(&ACME), "state": "signed" }, { "role": "contractor", "kind": "open", "who": "The designer", "state": "held_open" }],
            "before_sending": []
        }));
        assert!(said.starts_with("Freelance web design: partly signed"), "{said}");
        assert!(said.contains("contractor (The designer): held open"), "{said}");
        assert!(status_text(&json!({ "state": "draft", "title": "T", "parties": [], "before_sending": [{ "at": "made_by", "says": "is missing." }] })).contains("Before it can be sent:\n  made_by is missing."));
    }

    #[test]
    fn a_proof_is_read_as_a_proof() {
        let document = design();
        let agreement = format::check(&document).unwrap();
        let at = 1_799_200_000_000;
        let signed = [record(&agreement, format::Act::Sign, &ACME, at), record(&agreement, format::Act::Sign, &DANA, at + 1)];
        let found = check_text(&format::write_proof(&document, &signed, &[]), NOW);
        assert!(found.ok, "{}", found.text);
        assert!(found.text.starts_with("The proof of: Freelance web design"), "{}", found.text);
        assert_eq!(found.json["records"], 2);
        let empty = check_text(&format::write_proof(&document, &[], &[]), NOW);
        assert!(!empty.ok, "a proof with no signature proves nothing");
    }
}

mod mcp {
    use crate::mcp::*;
    use serde_json::json;

    #[test]
    fn the_handshake_and_the_list() {
        let Step::Reply(hello) = step(&json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-03-26" } })) else { panic!("no reply") };
        assert_eq!(hello["result"]["protocolVersion"], "2025-03-26");
        assert!(hello["result"]["capabilities"]["tools"].is_object());
        let Step::Reply(newer) = step(&json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": { "protocolVersion": "2099-01-01" } })) else { panic!("no reply") };
        assert_eq!(newer["result"]["protocolVersion"], VERSIONS[0]);
        assert_eq!(step(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), Step::Nothing);
        let Step::Reply(list) = step(&json!({ "jsonrpc": "2.0", "id": "a", "method": "tools/list" })) else { panic!("no reply") };
        let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, [FORMAT_TOOL, CHECK_TOOL, PROPOSE_TOOL, STATUS_TOOL, EXPORT_TOOL, SECRET_TOOL]);
        assert_eq!(secret_arguments(&serde_json::json!({ "team": " Acme ", "secret": "deploy_key", "from": "the hosting page" })), Ok(("Acme".into(), "deploy_key".into(), "the hosting page".into())));
        assert_eq!(secret_arguments(&serde_json::json!({ "team": "Acme", "secret": "deploy_key" })).map(|(_, _, from)| from), Ok(String::new()));
        assert!(secret_arguments(&serde_json::json!({ "team": "Acme" })).is_err());
        assert!(list["result"]["tools"].as_array().unwrap().iter().all(|t| t["inputSchema"]["type"] == "object"));
        // No tool signs or sends.
        assert!(names.iter().all(|n| !n.contains("sign") && !n.contains("send")));
    }

    #[test]
    fn a_call_is_passed_on_and_a_wrong_one_is_refused() {
        let call = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": { "name": CHECK_TOOL, "arguments": { "agreement": { "format": "x" } } } });
        assert_eq!(step(&call), Step::Call { id: json!(7), name: CHECK_TOOL.into(), arguments: json!({ "agreement": { "format": "x" } }) });
        let Step::Reply(unknown) = step(&json!({ "jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": { "name": "sign_everything" } })) else { panic!("no reply") };
        assert_eq!(unknown["error"]["code"], -32602);
        let Step::Reply(none) = step(&json!({ "jsonrpc": "2.0", "id": 9, "method": "resources/list" })) else { panic!("no reply") };
        assert_eq!(none["error"]["code"], -32601);
        assert_eq!(tool_result(&json!(7), false, "no")["result"]["isError"], true);
        assert_eq!(tool_result(&json!(7), true, "yes")["result"]["content"][0]["text"], "yes");
    }

    #[test]
    fn what_a_call_carries() {
        assert_eq!(agreement_argument(&json!({ "agreement": { "a": 1 } })).unwrap(), "{\"a\":1}");
        assert_eq!(agreement_argument(&json!({ "agreement": "{}" })).unwrap(), "{}");
        assert!(agreement_argument(&json!({})).is_err());
        assert_eq!(proposal_argument(&json!({ "proposal": "0a1b" })).unwrap(), "0a1b");
        assert!(proposal_argument(&json!({ "proposal": "0a&x=1" })).is_err());
        assert!(format_text().contains("flowsta.agreement.v1"));
    }

    #[test]
    fn the_example_an_ai_is_shown_passes_the_check() {
        let text = format_text();
        let start = text.find("An example:\n").unwrap() + "An example:\n".len();
        let end = text.find("\n\nThe JSON Schema:").unwrap();
        let found = crate::agreement::check_text(&text[start..end], 0);
        assert!(found.ok, "{}", found.text);
    }
}

#[test]
fn run_takes_a_team_a_secret_and_the_program_after_two_dashes() {
    let args = |all: &[&str]| all.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    let (command, options) = parse(&args(&["run", "--team", "uhCkkTeam", "--secret", "deploy_key", "--json", "--", "./deploy.sh", "--json", "--team", "x", "--", "last"])).unwrap();
    assert_eq!(command, Command::Run { team: "uhCkkTeam".into(), secret: "deploy_key".into(), env_name: None, env: Vec::new(), program: args(&["./deploy.sh", "--json", "--team", "x", "--", "last"]) });
    assert!(options.json, "options before the dashes are this tool's; after them, the program's");
    let (named, _) = parse(&args(&["run", "--secret", "k", "--team", "t", "--into", "TOKEN", "--env", "AWS_PROFILE=site", "--env", "X=a=b", "--", "env"])).unwrap();
    assert_eq!(named, Command::Run { team: "t".into(), secret: "k".into(), env_name: Some("TOKEN".into()), env: vec![("AWS_PROFILE".into(), "site".into()), ("X".into(), "a=b".into())], program: args(&["env"]) });
    assert!(parse(&args(&["run", "--secret", "k", "--team", "t", "--env", "NOVALUE", "--", "env"])).is_err());
    for bad in [&["run", "--team", "t", "--secret", "k"][..], &["run", "--team", "t", "--secret", "k", "--"], &["run", "--team", "t", "--", "env"], &["run", "--secret", "k", "--", "env"], &["run", "extra", "--team", "t", "--secret", "k", "--", "env"], &["status", "--", "env"], &["sign", "f", "--team", "t"]] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn team_commands_name_the_team_the_person_and_the_role() {
    let args = |all: &[&str]| all.iter().map(|a| a.to_string()).collect::<Vec<_>>();
    assert_eq!(parse(&args(&["team", "list"])).unwrap().0, Command::TeamList);
    let change = |what: &str, who: &str, role: &str| Command::TeamChange { team: "Acme".into(), what: what.into(), who: who.into(), role: role.into() };
    assert_eq!(parse(&args(&["team", "invite", "@kim", "--team", "Acme", "--role", "member"])).unwrap().0, change("invite", "@kim", "member"));
    assert_eq!(parse(&args(&["team", "invite", "--role", "member", "--team", "Acme", "kim@example.com"])).unwrap().0, change("invite", "kim@example.com", "member"));
    assert_eq!(parse(&args(&["team", "role", "sam", "--team", "Acme", "--give", "editor"])).unwrap().0, change("give_role", "sam", "editor"));
    assert_eq!(parse(&args(&["team", "role", "sam", "--team", "Acme", "--take", "editor"])).unwrap().0, change("take_role", "sam", "editor"));
    for bad in [&["team"][..], &["team", "list", "x"], &["team", "invite", "--team", "Acme", "--role", "member"], &["team", "invite", "kim", "--team", "Acme"], &["team", "invite", "kim", "--role", "member"], &["team", "role", "sam", "--team", "Acme"], &["team", "role", "sam", "--team", "Acme", "--give", "a", "--take", "b"], &["team", "remove", "sam", "--team", "Acme"], &["team", "invite", "kim", "sam", "--team", "Acme", "--role", "member"]] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
}

#[test]
fn team_answers_read_as_sentences() {
    let listed = serde_json::json!({ "teams": [{ "team": "uhCkk1", "title": "Acme", "roles": ["owner"], "can_invite_as": ["editor", "member"], "can_give": ["editor"] }, { "team": "uhCkk2", "title": "Choir", "roles": [], "can_invite_as": [], "can_give": [] }] });
    assert_eq!(team_list_text(&listed), "Acme  (uhCkk1)\n  Your roles: owner\n  You can invite as: editor, member\n  You can give or take: editor\nChoir  (uhCkk2)\n  Your roles: none");
    assert_eq!(team_list_text(&serde_json::json!({ "teams": [] })), "You are in no team.");
    let said = |done: bool| serde_json::json!({ "sentence": "Give @sam the role editor in Acme.", "done": done });
    assert!(team_change_text("give_role", &said(true)).ends_with("Done: it is in the team's history."));
    assert!(team_change_text("give_role", &said(false)).contains("waits for them"));
    assert!(team_change_text("invite", &said(false)).contains("waits for their answer"));
}

#[test]
fn secret_check_takes_files_or_what_is_staged() {
    let of = |words: &[&str]| parse(&words.iter().map(|w| w.to_string()).collect::<Vec<_>>()).map(|(command, _)| command);
    assert_eq!(of(&["secret", "check"]), Ok(Command::SecretCheck { paths: Vec::new(), if_open: false }));
    assert_eq!(of(&["secret", "check", "src", "a.js", "--if-open"]), Ok(Command::SecretCheck { paths: vec!["src".into(), "a.js".into()], if_open: true }));
    // A file called like an option is a file, after the two dashes.
    assert_eq!(of(&["secret", "check", "--", "--help", "--if-open"]), Ok(Command::SecretCheck { paths: vec!["--help".into(), "--if-open".into()], if_open: false }));
    assert!(of(&["status", "--", "x"]).is_err() && of(&["secret", "check", "--"]).is_err());
    assert!(of(&["secret", "check", "--team", "Acme"]).is_err() && of(&["status", "--if-open"]).is_err());
}

#[test]
fn secret_set_names_the_secret_and_the_team_and_takes_one_line_of_where_from() {
    let args = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    let (command, _) = parse(&args(&["secret", "set", "deploy_key", "--team", "Acme", "--from", "the hosting page"])).unwrap();
    assert_eq!(command, Command::SecretSet { team: "Acme".into(), secret: "deploy_key".into(), from: Some("the hosting page".into()) });
    let (command, _) = parse(&args(&["secret", "set", "deploy_key", "--team", "Acme"])).unwrap();
    assert_eq!(command, Command::SecretSet { team: "Acme".into(), secret: "deploy_key".into(), from: None });
    assert!(parse(&args(&["secret", "set", "deploy_key"])).unwrap_err().contains("--team"));
    assert!(parse(&args(&["secret", "set"])).is_err());
    assert!(parse(&args(&["secret", "set", "deploy_key", "--team", "Acme", "--secret", "x"])).is_err());
    let said = crate::secret_set_text(&serde_json::json!({ "set": true, "team": "Acme", "secret": "deploy_key" }));
    assert!(said.starts_with("deploy_key is set in Acme.") && said.contains("never saw it"));
}

#[test]
fn a_program_gives_its_name_with_any_command() {
    let of = |all: &[&str]| parse(&all.iter().map(|a| a.to_string()).collect::<Vec<_>>());
    assert_eq!(of(&["mcp", "--as", "Claude Code"]).unwrap().1.program.as_deref(), Some("Claude Code"));
    assert_eq!(of(&["sign", "a.pdf", "--as", "  Claude \n Code "]).unwrap().1.program.as_deref(), Some("Claude Code"));
    let (command, options) = of(&["run", "--team", "t", "--secret", "k", "--into", "TOKEN", "--as", "Release script", "--", "env"]).unwrap();
    assert!(matches!(command, Command::Run { env_name: Some(name), .. } if name == "TOKEN"));
    assert_eq!(options.program.as_deref(), Some("Release script"));
    assert_eq!(of(&["status"]).unwrap().1.program, None);
    for bad in [&["status", "--as", " "][..], &["status", "--as"], &["status", "--as", "a", "--as", "b"], &["status", "--into", "X"]] {
        assert!(of(bad).is_err(), "{bad:?}");
    }
    assert!(program_name(&"x".repeat(40)).is_ok() && program_name(&"x".repeat(41)).is_err());
}

#[test]
fn two_programs_never_share_a_key_or_a_connection() {
    let dir = tempfile::tempdir().unwrap();
    let home_of = |name: &str| program_home(dir.path(), name);
    assert_eq!(home_of("Claude Code"), home_of("claude code"), "the Vault reads the two as one name");
    assert_ne!(home_of("Claude Code"), home_of("Claude-Code"));
    assert_ne!(home_of("../../etc"), dir.path().join("etc"));
    assert_eq!(home_of("../../etc").parent(), Some(dir.path().join("programs").as_path()), "a name is never a way out of the folder");
    let keys = [tool_agent_key(dir.path(), None, false).unwrap(), tool_agent_key(&home_of("Claude Code"), None, false).unwrap(), tool_agent_key(&home_of("Release script"), None, false).unwrap()];
    assert!(keys[0] != keys[1] && keys[1] != keys[2] && keys[0] != keys[2]);
}

/// The Vault takes one key under one identity: a person with two has the
/// tool connected under each.
#[test]
fn each_identity_has_a_key_of_its_own() {
    let dir = tempfile::tempdir().unwrap();
    let key = |identity: Option<&str>, as_kept: bool| tool_agent_key(dir.path(), identity, as_kept).unwrap();
    let (one, two) = (key(Some("uhCAkOne"), false), key(Some("uhCAkTwo"), false));
    assert!(one != two && one != key(None, false) && one.starts_with("uhCAk") && one.len() == 53);
    assert_eq!(one, key(Some("uhCAkOne"), false), "the same on the next run");
    // A connection made before this keeps the key it was made with.
    assert_eq!(key(Some("uhCAkOne"), true), key(None, false));
    std::fs::write(Kept::path(dir.path()), r#"{"client_id":"c","links":{"uhCAkOne":"t"}}"#).unwrap();
    assert_eq!(Kept::load(dir.path()).as_kept.as_deref(), Some("uhCAkOne"));
    // One made since says so itself.
    let mut kept = Kept::default();
    kept.links.insert("uhCAkTwo".into(), "t".into());
    kept.save(dir.path()).unwrap();
    assert_eq!(Kept::load(dir.path()).as_kept, None);
}

/// The Vault knows who asks by the link token: a route this tool calls
/// that is not sent it is refused for everyone.
#[test]
fn every_route_the_tool_asks_is_sent_its_token() {
    use flowsta_vault_client::{VaultClient, VaultConfig};
    let client = VaultClient::new(VaultConfig { origin: ORIGIN.into(), only_port: None, client_id: Some("c".into()) }).unwrap();
    client.set_link_token(Some("tok".into()));
    let mut routes: Vec<&str> = include_str!("main.rs")
        .split('"')
        .filter_map(|text| text.strip_prefix("{}").unwrap_or(text).split('?').next().filter(|path| path.starts_with('/')))
        .filter(|path| path.len() > 1 && path.bytes().all(|b| b.is_ascii_lowercase() || matches!(b, b'/' | b'-')))
        // Connecting makes the token, and the lookup is not the Vault's.
        .filter(|path| *path != "/link-identity" && !path.starts_with("/api/"))
        .collect();
    routes.sort_unstable();
    routes.dedup();
    assert!(routes.len() >= 11 && routes.contains(&"/team-list") && routes.contains(&"/agreements/export"), "{routes:?}");
    for route in routes {
        let sent = client.get(&format!("http://127.0.0.1:27777{route}")).build().unwrap();
        assert!(sent.url().query().is_some_and(|query| query.contains("link_token=tok")), "{route}");
    }
}

#[test]
fn an_ai_goes_by_what_it_calls_itself() {
    let hello = |client: serde_json::Value| serde_json::json!({ "method": "initialize", "id": 1, "params": { "clientInfo": client } });
    assert_eq!(crate::mcp::client_name(&hello(serde_json::json!({ "name": "claude-code", "version": "2" }))).as_deref(), Some("claude-code"));
    assert_eq!(crate::mcp::client_name(&hello(serde_json::json!({ "name": "claude-code", "title": "Claude Code" }))).as_deref(), Some("Claude Code"));
    // A name that cannot be used is never the person's own connection.
    let long = "x".repeat(60);
    for (client, name) in [
        (serde_json::json!({}), crate::mcp::UNNAMED_AI),
        (serde_json::json!({ "name": "  " }), crate::mcp::UNNAMED_AI),
        (serde_json::json!({ "title": "", "name": "claude-code" }), "claude-code"),
        (serde_json::json!({ "title": long }), &long[..40]),
    ] {
        assert_eq!(crate::mcp::client_name(&hello(client)).as_deref(), Some(name));
    }
    assert_eq!(crate::mcp::client_name(&serde_json::json!({ "method": "ping", "params": { "clientInfo": { "name": "x" } } })), None);
}

#[test]
fn a_vault_from_before_two_is_not_asked_to_connect_a_program() {
    assert!(knows_programs("2.0.0-beta.1") && knows_programs("10.1.0"));
    assert!(!knows_programs("1.8.1") && !knows_programs("") && !knows_programs("x"));
}
