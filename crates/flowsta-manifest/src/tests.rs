use super::*;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::json;

/// A signer made from one byte, so every run has the same keys.
struct Person {
    key: SigningKey,
    did: String,
}

fn person(n: u8) -> Person {
    let key = SigningKey::from_bytes(&[n; 32]);
    let mut raw = vec![0x84, 0x20, 0x24];
    raw.extend_from_slice(key.verifying_key().as_bytes());
    raw.extend_from_slice(&[0, 0, 0, 0]);
    Person { did: format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)), key }
}

impl Person {
    fn sign(&self, statement: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.key.sign(statement.as_bytes()).to_bytes())
    }
}

/// The release fixture every checker shares (the Vault's tests, the update
/// checker's, and the JavaScript tools').
fn release() -> Value {
    json!({
        "v": 1, "app": "com.solar.yourowai", "channel": "stable", "sequence": 12,
        "issued_at": "2026-11-20T03:00:00Z", "version": "0.9.2",
        "notes_url": "https://github.com/WeAreFlowsta/your-own-ai/releases/tag/v0.9.2",
        "holochain": { "lines": ["holochain-0.7"], "changes_line": false },
        "rollout": { "percent": 100 }, "from_version": "0.9.1",
        "files": [
            { "platform": "darwin-aarch64", "kind": "app-tarball", "name": "Your.Own.AI_aarch64.app.tar.gz", "url": "https://example.com/a.tar.gz", "size": 123456, "sha256": "a".repeat(64) },
            { "platform": "windows-x86_64", "kind": "nsis", "name": "Your.Own.AI_0.9.2_x64-setup.exe", "url": "https://example.com/b.exe", "size": 654321, "sha256": "b".repeat(64) }
        ],
        "kit": [{ "line": "holochain-0.7", "target": "x86_64-pc-windows-msvc", "sidecar": "yourowai-holochain-07", "sha256": "c".repeat(64) }]
    })
}

const RELEASE_STATEMENT: &str = "flowsta-release-manifest:v1:com.solar.yourowai:stable:12:58363d398fa0463cbcb947af90a91756c1b0f59d66b476560b9a08a1c08794e8";

/// The node fixture the Vault's tests and the node agent share.
fn node() -> Value {
    json!({
        "v": 1, "channel": "stable", "issued_at": "2026-10-25T00:00:00Z", "sequence": 7,
        "generations": [{ "id": "holochain-0.6", "state": "serving", "holochain": "0.6.1",
            "conductor": { "image": format!("us-docker.pkg.dev/flowsta-475001/public/flowsta-edgenode@sha256:{}", "9".repeat(64)), "admin_port": 4444 },
            "bootstrap": { "url": "https://bootstrap.flowsta.com" }, "dnas": [] }],
        "agent": { "image": format!("us-docker.pkg.dev/flowsta-475001/public/flowsta-dht-node@sha256:{}", "1".repeat(64)) },
        "advisories": [{ "id": "note-1", "severity": "routine", "action": "notice", "text": "Hello, \"world\" & friends / ünïcode" }]
    })
}

const NODE_STATEMENT: &str = "flowsta-node-manifest:v1:stable:7:0204db22b8317758961a97283e78c1ead35f742ae62c739f11cc6b2fe9168c13";

fn signed(kind: Kind, mut manifest: Value, people: &[&Person]) -> Value {
    let statement = statement(kind, &manifest).unwrap();
    for p in people {
        attach(kind, &mut manifest, &p.did, &p.sign(&statement)).unwrap();
    }
    manifest
}

#[test]
fn canonical_json_sorts_keys_and_writes_nothing_else_differently() {
    let v: Value = serde_json::from_str(r#"{ "b": 1, "a": [true, null, { "z": "x", "y": 2 }] }"#).unwrap();
    assert_eq!(canonical_json(&v), r#"{"a":[true,null,{"y":2,"z":"x"}],"b":1}"#);
    assert_eq!(canonical_json(&json!({ "t": "a\"b\\c\n/é", "n": 0.45, "m": -3 })), r#"{"m":-3,"n":0.45,"t":"a\"b\\c\n/é"}"#);
}

#[test]
fn the_statements_are_the_ones_every_other_checker_gives() {
    assert_eq!(statement(Kind::Release, &release()).unwrap(), RELEASE_STATEMENT);
    assert_eq!(statement(Kind::Node, &node()).unwrap(), NODE_STATEMENT);
}

#[test]
fn the_signature_member_never_changes_what_is_signed() {
    let mut m = release();
    m["signature"] = json!({ "signer": "x", "sig": "y", "statement": "z", "also": [{ "signer": "a", "sig": "b" }] });
    assert_eq!(statement(Kind::Release, &m).unwrap(), RELEASE_STATEMENT);
}

#[test]
fn a_manifest_two_programs_could_hash_differently_is_refused() {
    let mut m = release();
    m["rollout"]["percent"] = json!(12.5);
    assert_eq!(statement(Kind::Release, &m), Err(Refused::Shape("manifest.rollout.percent is not a whole number".into())));
    let mut m = release();
    m["files"][0]["size"] = json!(1.0);
    assert!(matches!(statement(Kind::Release, &m), Err(Refused::Shape(why)) if why.starts_with("manifest.files[0].size")));

    // A node manifest carries shares such as 0.45; they are signed as written.
    let mut n = node();
    n["memory_restart"] = json!({ "share": 0.45, "urgent_share": 0.6 });
    assert!(statement(Kind::Node, &n).is_ok());
    n["memory_restart"]["share"] = json!(1e21);
    assert!(matches!(statement(Kind::Node, &n), Err(Refused::Shape(_))));
    let mut n = node();
    n["sequence"] = json!(9_007_199_254_740_993u64);
    assert!(matches!(statement(Kind::Node, &n), Err(Refused::Shape(_))));
}

#[test]
fn a_manifest_without_what_the_statement_names_is_refused() {
    assert_eq!(statement(Kind::Release, &json!([])), Err(Refused::Shape("not an object".into())));
    let mut m = release();
    m.as_object_mut().unwrap().remove("app");
    assert_eq!(statement(Kind::Release, &m), Err(Refused::Shape("app missing".into())));
    let mut m = node();
    m["sequence"] = json!("7");
    assert_eq!(statement(Kind::Node, &m), Err(Refused::Shape("sequence missing".into())));
}

#[test]
fn a_real_identity_decodes_to_its_key() {
    assert!(did_key("did:flowsta:uhCAkWuA-Ehm9EVzcsPE2Wo_vpc9ImljHN8NMMEXpbtG5BdooOV9a").is_some());
    assert!(did_key("did:flowsta:uhCAkWuA").is_none());
    assert!(did_key("did:other:uhCAkWuA-Ehm9EVzcsPE2Wo_vpc9ImljHN8NMMEXpbtG5BdooOV9a").is_none());
    assert_eq!(did_key(&person(7).did), Some(*person(7).key.verifying_key().as_bytes()));
}

#[test]
fn one_signer_reads_exactly_as_a_manifest_always_has() {
    let a = person(1);
    let m = signed(Kind::Release, release(), &[&a]);
    assert_eq!(m["signature"], json!({ "signer": a.did, "sig": a.sign(RELEASE_STATEMENT), "statement": RELEASE_STATEMENT }));
    let ok = verify(Kind::Release, &m, &[&a.did], 1).unwrap();
    assert_eq!(ok, Verified { statement: RELEASE_STATEMENT.into(), signers: vec![a.did.clone()] });
}

#[test]
fn two_of_three_passes_with_any_two_and_fails_with_one() {
    let (a, b, c) = (person(1), person(2), person(3));
    let trusted = [a.did.as_str(), b.did.as_str(), c.did.as_str()];
    for pair in [[&a, &b], [&b, &c], [&c, &a]] {
        let m = signed(Kind::Node, node(), &pair);
        assert_eq!(verify(Kind::Node, &m, &trusted, 2).unwrap().signers, vec![pair[0].did.clone(), pair[1].did.clone()]);
    }
    let one = signed(Kind::Node, node(), &[&b]);
    assert_eq!(verify(Kind::Node, &one, &trusted, 2), Err(Refused::NotEnough { signed: 1, needed: 2 }));
    assert!(verify(Kind::Node, &one, &trusted, 1).is_ok());
}

#[test]
fn the_first_signature_stays_where_an_older_checker_reads_it() {
    let (a, b) = (person(1), person(2));
    let m = signed(Kind::Release, release(), &[&a, &b]);
    assert_eq!(m["signature"]["signer"], json!(a.did));
    assert_eq!(m["signature"]["statement"], json!(RELEASE_STATEMENT));
    assert_eq!(m["signature"]["also"], json!([{ "signer": b.did, "sig": b.sign(RELEASE_STATEMENT) }]));
    // What an older checker does: the first signer, over the statement.
    assert!(signed_by(RELEASE_STATEMENT, m["signature"]["signer"].as_str().unwrap(), m["signature"]["sig"].as_str().unwrap()));
}

#[test]
fn the_same_person_twice_counts_once() {
    let (a, b) = (person(1), person(2));
    let mut m = signed(Kind::Release, release(), &[&a]);
    m["signature"]["also"] = json!([{ "signer": a.did, "sig": a.sign(RELEASE_STATEMENT) }, { "signer": a.did, "sig": a.sign(RELEASE_STATEMENT) }]);
    assert_eq!(verify(Kind::Release, &m, &[&a.did, &b.did], 2), Err(Refused::NotEnough { signed: 1, needed: 2 }));
    // And signing again replaces, never lists twice.
    let mut again = signed(Kind::Release, release(), &[&a, &b]);
    attach(Kind::Release, &mut again, &a.did, &a.sign(RELEASE_STATEMENT)).unwrap();
    assert_eq!(signatures(&again).unwrap().len(), 2);
    // One key written two ways is one signer, even when a list trusts both texts.
    let mut raw = vec![0x84, 0x20, 0x24];
    raw.extend_from_slice(a.key.verifying_key().as_bytes());
    raw.extend_from_slice(&[9, 9, 9, 9]);
    let a_again = format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw));
    let mut two_texts = signed(Kind::Release, release(), &[&a]);
    two_texts["signature"]["also"] = json!([{ "signer": a_again, "sig": a.sign(RELEASE_STATEMENT) }]);
    assert_eq!(verify(Kind::Release, &two_texts, &[&a.did, &a_again], 2), Err(Refused::NotEnough { signed: 1, needed: 2 }));
    attach(Kind::Release, &mut two_texts, &a_again, &a.sign(RELEASE_STATEMENT)).unwrap();
    assert_eq!(signatures(&two_texts).unwrap().len(), 1);
}

#[test]
fn a_stranger_or_a_bad_signature_counts_for_nothing_and_refuses_nothing() {
    let (a, b, stranger) = (person(1), person(2), person(9));
    let mut m = signed(Kind::Release, release(), &[&a, &stranger]);
    let trusted = [a.did.as_str(), b.did.as_str()];
    assert_eq!(verify(Kind::Release, &m, &trusted, 1).unwrap().signers, vec![a.did.clone()]);
    assert_eq!(verify(Kind::Release, &m, &trusted, 2), Err(Refused::NotEnough { signed: 1, needed: 2 }));
    // b's name over someone else's signature.
    m["signature"]["also"] = json!([{ "signer": b.did, "sig": stranger.sign(RELEASE_STATEMENT) }, { "signer": b.did }, "noise", { "signer": b.did, "sig": "not base64!" }]);
    assert_eq!(verify(Kind::Release, &m, &trusted, 2), Err(Refused::NotEnough { signed: 1, needed: 2 }));
    assert!(verify(Kind::Release, &m, &trusted, 1).is_ok());
}

#[test]
fn a_changed_body_or_a_signature_for_another_manifest_fails() {
    let (a, b) = (person(1), person(2));
    let trusted = [a.did.as_str(), b.did.as_str()];
    let mut m = signed(Kind::Release, release(), &[&a, &b]);
    m["version"] = json!("0.9.3");
    assert_eq!(verify(Kind::Release, &m, &trusted, 1), Err(Refused::Statement));
    // Without the carried statement the signatures themselves fail.
    m["signature"].as_object_mut().unwrap().remove("statement");
    assert_eq!(verify(Kind::Release, &m, &trusted, 1), Err(Refused::NotEnough { signed: 0, needed: 1 }));
    // A release signature is not a node signature, and the reverse.
    let n = signed(Kind::Node, node(), &[&a]);
    let mut crossed = release();
    crossed["signature"] = n["signature"].clone();
    assert!(verify(Kind::Release, &crossed, &trusted, 1).is_err());
}

#[test]
fn a_checker_set_up_wrongly_says_so_instead_of_passing() {
    let a = person(1);
    let m = signed(Kind::Release, release(), &[&a]);
    assert!(matches!(verify(Kind::Release, &m, &[], 1), Err(Refused::Trust(_))));
    assert!(matches!(verify(Kind::Release, &m, &[&a.did], 0), Err(Refused::Trust(_))));
    assert!(matches!(verify(Kind::Release, &m, &[&a.did], 2), Err(Refused::Trust(_))));
}

#[test]
fn a_manifest_cannot_be_given_a_signature_that_does_not_verify() {
    let (a, b) = (person(1), person(2));
    let mut m = release();
    assert_eq!(attach(Kind::Release, &mut m, &a.did, &b.sign(RELEASE_STATEMENT)), Err(Refused::Signature));
    assert!(m.get("signature").is_none());
    assert_eq!(verify(Kind::Release, &m, &[&a.did], 1), Err(Refused::Shape("signature missing".into())));
}

#[test]
fn too_many_signatures_is_a_malformed_manifest() {
    let a = person(1);
    let mut m = signed(Kind::Release, release(), &[&a]);
    m["signature"]["also"] = Value::Array((0..MAX_SIGNATURES).map(|_| json!({ "signer": a.did, "sig": "x" })).collect());
    assert!(matches!(verify(Kind::Release, &m, &[&a.did], 1), Err(Refused::Shape(_))));
    m["signature"]["also"] = json!("everyone");
    assert!(matches!(verify(Kind::Release, &m, &[&a.did], 1), Err(Refused::Shape(_))));
}

/// The values the JavaScript checkers are tested against: run with
/// `cargo test -p flowsta-manifest print_vectors -- --ignored --nocapture`.
#[test]
#[ignore]
fn print_vectors() {
    let (a, b) = (person(1), person(2));
    println!("{}", serde_json::to_string_pretty(&json!({
        "signers": [a.did, b.did],
        "release_two": signed(Kind::Release, release(), &[&a, &b]),
        "node_two": signed(Kind::Node, node(), &[&a, &b]),
    })).unwrap());
}
