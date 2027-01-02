use super::*;
use ed25519_dalek::{Signer, SigningKey};
use flowsta_agreements as format;
use format::Needed;
use flowsta_certificates::{public_key, Capability, DeviceCertificate, NoRecords};
use serde_json::{json, Value};

const SAM: [u8; 32] = [1; 32];
const DANA: [u8; 32] = [2; 32];
const ERIN: [u8; 32] = [3; 32];
const NED: [u8; 32] = [4; 32];
const BOT: [u8; 32] = [5; 32];
const MIA: [u8; 32] = [6; 32];
const DEVICE: [u8; 32] = [7; 32];
/// 2027-01-05T09:00:00Z
const T0: u64 = 1_799_139_600_000;

fn did(seed: &[u8; 32]) -> String {
    format::did_of(&public_key(seed))
}

fn dids(seeds: &[&[u8; 32]]) -> Vec<String> {
    seeds.iter().map(|seed| did(seed)).collect()
}

const OWNER: [&str; 9] = ["add_member", "remove_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"];

/// A team's agreement: owners, editors who can invite, and members. Every
/// answer a team's agreement gives is written out; `who_may` changes the
/// ones a test is about (a count under `needed`, or what happens when an
/// owner cannot act).
fn agreement(owners: &[&[u8; 32]], members: &[&[u8; 32]], who_may: Value) -> Value {
    let mut parties = json!({ "owner": dids(owners) });
    if !members.is_empty() {
        parties["member"] = json!(dids(members));
    }
    let mut stated = json!({
        "needed": { "add_member": 1, "remove_member": 1, "give_role": 1, "change_agreement": "all", "end_team": "all", "sign": 1, "tighten": "all" },
        "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 },
        "pause": { "ais": "every_person" }
    });
    for (kind, count) in who_may.get("needed").and_then(Value::as_object).into_iter().flatten() {
        stated["needed"][kind] = count.clone();
    }
    if let Some(choice) = who_may.get("if_someone_cannot_act") {
        stated["if_someone_cannot_act"] = choice.clone();
    }
    for key in ["pause", "how", "a_new_agreement_needs", "objection", "join", "life", "if_nobody_is_left", "removal_notice_days", "tie_breaker", "team_ends", "leave_notice", "who_can_be", "lengths"] {
        if let Some(answer) = who_may.get(key) {
            stated[key] = answer.clone();
        }
    }
    let who_may = stated;
    let keys: serde_json::Map<String, Value> = owners.iter().chain(members).map(|seed| (did(seed), keys_of(seed).to_value())).collect();
    json!({
        "format": "flowsta.agreement.v1",
        "title": "Acme",
        "made_by": did(owners[0]),
        "made_at": "2027-01-05T09:00:00Z",
        "open_until": "2027-02-04T09:00:00Z",
        "blocks": [
            { "block": "parties", "roles": parties },
            { "block": "roles", "text": "Owners run the team. Editors can invite. Members take part.",
              "custom": { "roles": { "owner": OWNER, "editor": ["add_member", "read", "contribute"], "member": ["read", "contribute"] }, "keys": keys } },
            { "block": "who_may", "text": "As set out here.", "custom": who_may },
            { "block": "keeping", "text": "What someone added stays with the team and they may keep a copy. They keep what they had received.",
              "custom": { "added": "team_keeps_and_copy", "received": "keep", "when_ended": "keep", "keep_days": "no_limit" } }
        ]
    })
}

/// The key of a person's device, and the one from their recovery phrase.
fn key_of(seed: &[u8; 32], what: &str) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest([seed.as_slice(), what.as_bytes()].concat()).into()
}

fn device_of(seed: &[u8; 32]) -> [u8; 32] {
    key_of(seed, "device")
}

fn phrase_of(seed: &[u8; 32]) -> [u8; 32] {
    key_of(seed, "phrase")
}

/// The public key from someone's recovery phrase, as an agreement writes it.
fn phrase_key(seed: &[u8; 32]) -> String {
    hex::encode(public_key(&phrase_of(seed)))
}

/// A certificate for another key of this person's, with the phrase typed.
fn certified(seed: &[u8; 32], device: &[u8; 32]) -> DeviceCertificate {
    DeviceCertificate::issue(seed, public_key(device), "install", &[Capability::Login, Capability::Sign, Capability::Approve, Capability::Read], T0 - 30 * DAY_MS).with_enrollment(&phrase_of(seed))
}

thread_local! {
    static CERTIFICATES: std::cell::RefCell<std::collections::HashMap<[u8; 32], DeviceCertificate>> = Default::default();
}

/// The certificate of a person's device. Made once: a test signs a lot.
fn certificate_of(seed: &[u8; 32]) -> DeviceCertificate {
    CERTIFICATES.with(|made| made.borrow_mut().entry(*seed).or_insert_with(|| certified(seed, &device_of(seed))).clone())
}

/// What a person names when they start a team or join one.
fn keys_of(seed: &[u8; 32]) -> PersonKeys {
    PersonKeys { phrase_key: public_key(&phrase_of(seed)), mail_key: None, devices_off: None }
}

fn sign(seed: &[u8; 32], text: &str, at: u64) -> Signature {
    Signature { signer: did(seed), at, device_key: Some(public_key(&device_of(seed))), certificate: Some(certificate_of(seed)), keys: None, signature: SigningKey::from_bytes(&device_of(seed)).sign(text.as_bytes()).to_bytes().to_vec() }
}

/// Someone's signature on a proposed change, with their keys where it
/// brings them into the team.
fn agree(state: &State, proposal: &Proposal, seed: &[u8; 32], at: u64) -> Signature {
    let mut signed = Signature { keys: state.names_keys(proposal, &did(seed)).then(|| keys_of(seed)), ..sign(seed, "", at) };
    signed.signature = SigningKey::from_bytes(&device_of(seed)).sign(signed.agreed_text(&proposal.team, &proposal.hash()).as_bytes()).to_bytes().to_vec();
    signed
}

/// A document's rule blocks, for a later stage: without what is said once.
fn stage_blocks(document: &Value) -> Vec<Value> {
    let mut document = document.clone();
    without_keys(&mut document);
    document["blocks"].as_array().unwrap()[1..4].to_vec()
}

/// The founding agreement signed by these people, with its maker's own
/// record when the maker is among them.
fn signed(document: &Value, seeds: &[&[u8; 32]]) -> Vec<Value> {
    let hash = format::check(document).expect("the agreement reads").hash;
    let record = |seed: &[u8; 32], act: format::Act, at: u64| {
        let signer = did(seed);
        let mut record = format::Signed { act, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: Some(public_key(&device_of(seed))), certificate: Some(certificate_of(seed)), signature: Vec::new() };
        record.signature = SigningKey::from_bytes(&device_of(seed)).sign(record.statement(&hash).as_bytes()).to_bytes().to_vec();
        record.to_value()
    };
    let maker = seeds.iter().find(|seed| document["made_by"].as_str() == Some(did(seed).as_str()));
    maker.into_iter().map(|seed| record(seed, format::Act::Made, T0 + 500)).chain(seeds.iter().map(|seed| record(seed, format::Act::Sign, T0 + 1000))).collect()
}

thread_local! {
    static PEOPLE: std::collections::HashMap<String, [u8; 32]> = (1..=120u8).map(|n| (did(&[n; 32]), [n; 32])).collect();
}

/// Names the keys of everyone who starts the team, and of nobody else. A
/// later version names none.
fn with_keys(document: &mut Value) {
    without_keys(document);
    if document.get("replaces").is_some() {
        return;
    }
    let people: Vec<String> = document["blocks"][0]["roles"].as_object().into_iter().flat_map(|roles| roles.values()).flat_map(|held| held.as_array().into_iter().flatten()).filter_map(Value::as_str).map(str::to_string).collect();
    for who in people {
        if let Some(seed) = PEOPLE.with(|all| all.get(&who).copied()) {
            name_keys(document, &who, &keys_of(&seed));
        }
    }
}

/// Writes the words for every power of an app's own that a role of the
/// document holds, as an agreement must.
fn with_says(document: &mut Value) {
    with_keys(document);
    let powers: Vec<String> = document["blocks"][1]["custom"]["roles"].as_object().into_iter().flat_map(|roles| roles.values()).flat_map(|may| may.as_array().into_iter().flatten()).filter_map(Value::as_str).filter(|may| may.starts_with("app:")).map(str::to_string).collect();
    let says: serde_json::Map<String, Value> = powers.into_iter().map(|power| (power.clone(), json!(format!("Use {power}")))).collect();
    if !says.is_empty() {
        document["blocks"][1]["custom"]["says"] = says.into();
    }
}

fn team(owners: &[&[u8; 32]], members: &[&[u8; 32]], who_may: Value) -> (Value, Vec<Value>, State) {
    let document = agreement(owners, members, who_may);
    let records = signed(&document, &[owners, members].concat());
    let state = found(&document, &records, &NoRecords).expect("the team is founded");
    (document, records, state)
}

/// A change proposed by `by`, signed by `signers`, placed by `placer` after
/// the state's last change.
/// An add or a role given, made under the team's agreement as it
/// stands, unless it already names a version.
fn named(state: &State, act: Act) -> Act {
    match act {
        Act::Add { member, kind, roles, answers_to, answers_to_role, until, agreement } if agreement.is_empty() => Act::Add { member, kind, roles, answers_to, answers_to_role, until, agreement: state.rules.hash.clone() },
        Act::GiveRole { member, role, agreement } if agreement.is_empty() => Act::GiveRole { member, role, agreement: state.rules.hash.clone() },
        Act::ResumeAi { ai, since } if since.is_empty() => Act::ResumeAi { ai, since: state.asks_from.clone() },
        Act::ResumeTool { tool, since } if since.is_empty() => Act::ResumeTool { tool, since: state.asks_from.clone() },
        Act::RenewAi { ai, until, agreement } if agreement.is_empty() => Act::RenewAi { ai, until, agreement: state.rules.hash.clone() },
        Act::RenewRole { member, role, agreement } if agreement.is_empty() => Act::RenewRole { member, role, agreement: state.rules.hash.clone() },
        Act::EndTerm { member, role, agreement } if agreement.is_empty() => Act::EndTerm { member, role, agreement: state.rules.hash.clone() },
        Act::RenewMember { member, until, agreement } if agreement.is_empty() => Act::RenewMember { member, until, agreement: state.rules.hash.clone() },
        Act::EndMember { member, agreement } if agreement.is_empty() => Act::EndMember { member, agreement: state.rules.hash.clone() },
        Act::Suspend { member, agreement } if agreement.is_empty() => Act::Suspend { member, agreement: state.rules.hash.clone() },
        Act::Unsuspend { member, agreement } if agreement.is_empty() => Act::Unsuspend { member, agreement: state.rules.hash.clone() },
        Act::ReplaceStart { who, takes, agreement } if agreement.is_empty() => Act::ReplaceStart { who, takes, agreement: state.rules.hash.clone() },
        Act::Ended { rule, agreement } if agreement.is_empty() => Act::Ended { rule, agreement: state.rules.hash.clone() },
        Act::AskAgain { rule, agreement } if agreement.is_empty() => Act::AskAgain { rule, agreement: state.rules.hash.clone() },
        Act::Looked { rule, agreement } if agreement.is_empty() => Act::Looked { rule, agreement: state.rules.hash.clone() },
        other => other,
    }
}

fn change(state: &State, act: Act, by: &[u8; 32], signers: &[&[u8; 32]], placer: &[u8; 32]) -> Entry {
    let at = T0 + 10_000 + state.number * 1000;
    let proposal = Proposal { team: state.team.clone(), act: named(state, act), by: did(by), at, open_until: None, note: None, using: None, rests_on: None };
    let hash = proposal.hash();
    let signatures: Vec<Signature> = signers.iter().map(|seed| agree(state, &proposal, seed, at + 1)).collect();
    let placed = sign(placer, &place_text(&state.team, &placed_as(&hash, &signatures), &state.head, state.number + 1, &did(placer), at + 2), at + 2);
    Entry { proposal, signatures, previous: state.head.clone(), number: state.number + 1, placed }
}

fn go(state: &State, entry: &Entry) -> Result<State, String> {
    apply(state, entry, &NoRecords, &|_| None)
}

fn add(member: &[u8; 32], role: &str) -> Act {
    Act::Add { member: did(member), kind: Kind::Person, roles: vec![role.into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() }
}

/// A person's own AI, helping in the team.
fn add_ai(answers_to: &[u8; 32], role: &str) -> Act {
    Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec![role.into()], answers_to: Some(did(answers_to)), answers_to_role: None, until: Some(T0 + 90 * DAY_MS), agreement: String::new() }
}

/// A computer that keeps copies for the team.
fn add_keeper() -> Act {
    Act::Add { member: did(&BOT), kind: Kind::Keeper, roles: Vec::new(), answers_to: None, answers_to_role: None, until: None, agreement: String::new() }
}

/// The team's AI: whoever holds `answers_to_role` answers for it.
fn add_team_ai(answers_to_role: &str, role: &str) -> Act {
    Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec![role.into()], answers_to: None, answers_to_role: Some(answers_to_role.into()), until: Some(T0 + 90 * DAY_MS), agreement: String::new() }
}

fn give(member: &[u8; 32], role: &str) -> Act {
    Act::GiveRole { member: did(member), role: role.into(), agreement: String::new() }
}

fn take(member: &[u8; 32], role: &str) -> Act {
    Act::TakeRole { member: did(member), role: role.into() }
}

/// Each member with the roles they hold, as "editor+member".
fn roles_of(state: &State) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = state.members.iter().map(|m| (m.did.clone(), m.roles.join("+"))).collect();
    out.sort();
    out
}

#[test]
fn a_teams_rules_are_read_from_its_agreement() {
    let document = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": 2, "tighten": 1 }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let (rules, mut founders) = crate::rules(&document).unwrap();
    // In the order the document has the roles, which a program may keep or sort.
    founders.sort_by_key(|(who, _)| [did(&ERIN), did(&SAM), did(&DANA)].iter().position(|one| one == who));
    assert_eq!(rules.title, "Acme");
    assert_eq!(rules.hash, format::check(&document).unwrap().hash);
    assert!(rules.may("owner").contains(&May::ChangeAgreement) && !rules.may("member").contains(&May::AddMember));
    assert!(rules.may("nobody").is_empty());
    assert_eq!(rules.needed(May::RemoveMember), Some(format::Needed::Count(2)));
    assert_eq!(rules.needed(May::AddMember), Some(format::Needed::Count(1)));
    assert_eq!(rules.needed(May::ChangeAgreement), Some(format::Needed::All));
    assert_eq!(rules.needed(May::Read), None, "reading is not decided by a count");
    assert_eq!(rules.needed_to_tighten(), Some(format::Needed::Count(1)));
    assert_eq!(rules.if_someone_cannot_act, IfSomeoneCannotAct::TheOthers { days: 30 });
    assert_eq!((rules.added, rules.received, rules.when_ended, rules.keep_days), (Added::TeamKeepsAndCopy, Rights::Keep, Rights::Keep, None));
    assert_eq!(founders, [(did(&ERIN), vec!["member".to_string()]), (did(&SAM), vec!["owner".to_string()]), (did(&DANA), vec!["owner".to_string()])]);
    assert!(rules.within("member", "editor") && !rules.within("editor", "member"));
    assert!(rules.covered(&["editor", "member"], &["owner".to_string()]) && !rules.covered(&["owner"], &["editor".to_string(), "member".to_string()]));
    assert_eq!(rules.may_of(&["editor".to_string(), "member".to_string()]), [May::AddMember, May::Read, May::Contribute]);
    assert!(rules.open_to_an_ai("member") && !rules.open_to_an_ai("editor") && !rules.open_to_an_ai("owner"));

    let refused = |edit: &dyn Fn(&mut Value), expect: &str| {
        let mut changed = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
        edit(&mut changed);
        let found: Vec<String> = crate::rules(&changed).err().unwrap_or_default().iter().map(|p| p.to_string()).collect();
        assert!(found.iter().any(|p| p.contains(expect)), "expected a problem containing {expect:?}, found {found:#?}");
    };
    refused(&|d| d["blocks"][1]["custom"]["roles"]["owner"] = json!(["fly"]), "not one of");
    refused(&|d| d["blocks"][1]["custom"]["extra"] = json!(1), "not something a team's agreement holds");
    refused(
        &|d| {
            d["blocks"].as_array_mut().unwrap().remove(1);
        },
        "no roles block",
    );
    refused(&|d| d["blocks"][0]["roles"]["chair"] = json!([did(&NED)]), "not a role the roles block names");
    refused(&|d| d["blocks"][0]["roles"]["member"] = json!([{ "open": "our next hire" }]), "invited once it exists");
    refused(&|d| d["blocks"][0]["roles"]["member"] = json!([{ "team": "ab".repeat(32) }]), "started by people");
    refused(
        &|d| {
            d["if_words_and_rules_disagree"] = json!("rules");
            d["blocks"].as_array_mut().unwrap().push(json!({ "block": "ending", "who": ["owner"] }));
        },
        "not used in a team's agreement",
    );
    refused(&|d| d["blocks"][2]["custom"] = json!({ "needed": { "remove_member": 0 } }), "whole number from 1");
    refused(&|d| d["blocks"][2]["custom"] = json!({ "needed": { "dance": 1 } }), "not a kind of change");
    refused(&|d| d["blocks"][2]["custom"] = json!({ "if_someone_cannot_act": { "named": did(&SAM), "after_days": 30 } }), "one of the people who may change the agreement");
    refused(&|d| d["blocks"][2]["custom"] = json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 9999 } }), "whole number of days");
    refused(&|d| d["blocks"][3]["custom"]["added"] = json!("everything"), "\"team_keeps_and_copy\"");
    refused(&|d| d["blocks"][3]["custom"]["received"] = json!("some"), "\"keep\" or \"no_rights\"");
    refused(&|d| d["blocks"][3]["custom"]["keep_days"] = json!(0), "or \"no_limit\"");
    refused(&|d| d["blocks"][3]["custom"]["leaver"] = json!("copy"), "not something a team's agreement holds");
    refused(&|d| d["title"] = json!(""), "title");
}

#[test]
fn a_teams_agreement_is_never_silent() {
    let whole = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(crate::rules(&whole).is_ok());
    // A team's agreement names its people as themselves: it can change without each member signing the new text.
    let mut for_a_company = whole.clone();
    let parties = for_a_company["blocks"].as_array_mut().unwrap().iter_mut().find(|block| block["block"] == "parties").unwrap();
    let role = parties["roles"].as_object().unwrap().keys().next().unwrap().clone();
    let first = parties["roles"][&role][0].clone();
    let person = first.as_str().map(str::to_string).unwrap_or_else(|| first["person"].as_str().unwrap().to_string());
    parties["roles"][&role][0] = json!({ "person": person, "for": "Acme Pty Ltd", "as": "Director" });
    assert!(crate::rules(&for_a_company).unwrap_err().iter().any(|p| p.to_string().contains("says a person signs for someone else")));
    // Each answer left out is one problem of its own, which says where it
    // goes and what to write. Nothing is filled in for the people signing.
    let left_out = |edit: &dyn Fn(&mut Value)| -> Vec<String> {
        let mut changed = whole.clone();
        edit(&mut changed);
        crate::rules(&changed).err().unwrap_or_default().iter().map(|p| p.to_string()).collect()
    };
    let drop = |block: usize, path: &[&str]| {
        let path: Vec<String> = path.iter().map(|part| part.to_string()).collect();
        move |d: &mut Value| {
            let mut at = &mut d["blocks"][block]["custom"];
            for part in &path[..path.len() - 1] {
                at = &mut at[part.as_str()];
            }
            at.as_object_mut().unwrap().remove(path.last().unwrap());
        }
    };
    let cases: [(usize, &[&str], &str); 12] = [
        (2, &["needed", "add_member"], "may add members"),
        (2, &["needed", "remove_member"], "may remove members"),
        (2, &["needed", "give_role"], "may give and take away roles"),
        (2, &["needed", "change_agreement"], "may change the agreement"),
        (2, &["needed", "end_team"], "may end the team"),
        (2, &["needed", "sign"], "may sign for the team"),
        (2, &["needed", "tighten"], "only takes powers away"),
        (2, &["if_someone_cannot_act"], "cannot act"),
        (3, &["added"], "what a person added"),
        (3, &["received"], "what others added"),
        (3, &["when_ended"], "when the team ends"),
        (3, &["keep_days"], "how long the team's data is kept"),
    ];
    for (block, path, expect) in cases {
        let found = left_out(&drop(block, path));
        assert_eq!(found.len(), 1, "{path:?}: {found:#?}");
        assert!(found[0].contains("is missing") && found[0].contains(expect) && found[0].contains(path.last().unwrap()), "{path:?}: {found:#?}");
    }
    // A whole block left out: every answer it would hold is asked for.
    let no_keeping = left_out(&|d| {
        d["blocks"].as_array_mut().unwrap().remove(3);
    });
    assert_eq!(no_keeping.len(), 4, "{no_keeping:#?}");
    assert!(no_keeping.iter().all(|p| p.contains("the keeping block (missing)")));
    let no_who_may = left_out(&|d| {
        d["blocks"].as_array_mut().unwrap().remove(2);
    });
    assert_eq!(no_who_may.len(), 9, "{no_who_may:#?}");
    // An answer that is written and does not read has one sentence, not two.
    let unread = left_out(&|d| d["blocks"][3]["custom"]["when_ended"] = json!("burn"));
    assert_eq!(unread.len(), 1, "{unread:#?}");
    // A count is asked only for what some role may do: with nobody able to
    // sign for the team, the agreement need not say how many would.
    let found = left_out(&|d| {
        let owner = d["blocks"][1]["custom"]["roles"]["owner"].as_array_mut().unwrap();
        owner.retain(|may| may != "sign");
        d["blocks"][2]["custom"]["needed"].as_object_mut().unwrap().remove("sign");
    });
    assert!(found.is_empty(), "{found:#?}");

    // What is stated reads back: each choice for what a leaver added, what
    // they had received, and what everyone holds when the team ends.
    for (written, want) in [("team_keeps_and_copy", Added::TeamKeepsAndCopy), ("team_keeps", Added::TeamKeeps)] {
        let mut document = whole.clone();
        document["blocks"][3]["custom"]["added"] = json!(written);
        assert_eq!(crate::rules(&document).unwrap().0.added, want);
        assert_eq!(want.as_str(), written);
    }
    // Nothing takes what someone added away from the team.
    let mut taken = whole.clone();
    taken["blocks"][3]["custom"]["added"] = json!("goes_with_them");
    assert!(crate::rules(&taken).unwrap_err().iter().any(|problem| problem.at.ends_with("added")));
    for (written, want) in [("keep", Rights::Keep), ("no_rights", Rights::NoRights)] {
        let mut document = whole.clone();
        document["blocks"][3]["custom"]["received"] = json!(written);
        document["blocks"][3]["custom"]["when_ended"] = json!(written);
        document["blocks"][3]["custom"]["keep_days"] = json!(2555);
        let (rules, _) = crate::rules(&document).unwrap();
        assert_eq!((rules.received, rules.when_ended, rules.keep_days), (want, want, Some(2555)));
    }
    // Changing any of them is a full change of the agreement, never a tightening.
    let (old, _) = crate::rules(&whole).unwrap();
    let mut stricter = whole.clone();
    stricter["blocks"][3]["custom"]["received"] = json!("no_rights");
    assert!(!old.tightened_by(&crate::rules(&stricter).unwrap().0));
}

#[test]
fn a_team_exists_once_everyone_who_starts_it_has_signed() {
    let document = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    let waiting = found(&document, &signed(&document, &[&SAM, &DANA]), &NoRecords).unwrap_err();
    assert!(waiting.contains("not everyone"), "{waiting}");
    // Everyone signed, and the one named as its maker never recorded making it.
    let unmade: Vec<Value> = signed(&document, &[&SAM, &DANA, &ERIN]).into_iter().filter(|record| record["act"] != "made").collect();
    assert_eq!(unmade.len(), 3);
    assert!(found(&document, &unmade, &NoRecords).unwrap_err().contains("the record of the one who made its agreement is missing"));
    let state = found(&document, &signed(&document, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap();
    assert_eq!(state.team, format::check(&document).unwrap().hash, "a team's id is the hash of its founding agreement");
    assert_eq!((state.number, state.head.as_str(), state.ended), (0, state.team.as_str(), false));
    assert_eq!(roles_of(&state).len(), 3);
    assert!(state.may_change(&did(&SAM)) && !state.may_change(&did(&ERIN)) && !state.may_change(&did(&NED)));
    assert_eq!(state.membership(&did(&ERIN), T0).unwrap().may, [May::Read, May::Contribute]);
    assert!(state.membership(&did(&NED), T0).is_none());

    // A team nobody could ever add to is not founded.
    let mut stuck = agreement(&[&SAM], &[], json!({}));
    stuck["blocks"][1]["custom"]["roles"]["owner"] = json!(["read"]);
    stuck["blocks"][2]["custom"]["if_someone_cannot_act"] = json!("nobody_yet");
    assert!(found(&stuck, &signed(&stuck, &[&SAM]), &NoRecords).unwrap_err().contains("may add a member"));
    // A signature that does not hold founds nothing.
    let mut forged = signed(&document, &[&SAM, &DANA, &ERIN]);
    forged[2]["at"] = json!(T0 + 5);
    assert!(found(&document, &forged, &NoRecords).is_err());
}

/// A record is dated by whoever writes it: one written today can say it is
/// from before the team began.
#[test]
fn nobody_who_started_a_team_ends_it_with_a_record_dated_back() {
    let document = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    let hash = format::check(&document).unwrap().hash;
    let whole = signed(&document, &[&SAM, &DANA, &ERIN]);
    let start = found(&document, &whole, &NoRecords).unwrap();
    for (seed, act) in [(&SAM, format::Act::Withdraw), (&ERIN, format::Act::Decline), (&DANA, format::Act::End)] {
        let mut record = format::Signed::from_value(&signed(&document, &[seed])[usize::from(*seed == SAM)]).unwrap();
        (record.act, record.at) = (act, T0 + 600);
        record.signature = SigningKey::from_bytes(&device_of(seed)).sign(record.statement(&hash).as_bytes()).to_bytes().to_vec();
        assert!(format::check_signed(&format::check(&document).unwrap(), &record.to_value(), &NoRecords).is_ok(), "{act:?}: the record itself holds");
        for with in [[whole.clone(), vec![record.to_value()]].concat(), [vec![record.to_value()], whole.clone()].concat()] {
            assert_eq!(found(&document, &with, &NoRecords).unwrap(), start, "{act:?}");
        }
    }
}

/// Two people can place one change, and both copies hold.
#[test]
fn of_two_copies_that_hold_everybody_reads_the_same_one() {
    let (document, records, start) = team(&[&SAM, &DANA], &[], json!({}));
    let first = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let second = placed(&start, &first.proposal, &[&SAM, &NED], &DANA);
    assert_eq!(first.hash(), second.hash());
    let read = |entries: &[Entry]| crate::read(&document, &records, entries, &[], &NoRecords, &|_| None).unwrap();
    let (one, other) = (read(&[first.clone(), second.clone()]), read(&[second, first]));
    assert_eq!(one.state, other.state);
    assert_eq!(one.state.members.len(), 3);
}

#[test]
fn a_person_joins_by_signing_and_nobody_gives_more_than_they_hold() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    // Sam invites Ned; without Ned's signature nothing happens.
    let unaccepted = change(&start, add(&NED, "member"), &SAM, &[&SAM], &SAM);
    assert!(go(&start, &unaccepted).unwrap_err().contains("not accepted"));
    // Ned accepts while Sam is away, and places it himself.
    let joined = go(&start, &change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED)).unwrap();
    assert_eq!(joined.member(&did(&NED)).map(|m| (m.roles.join("+"), m.since)), Some(("member".to_string(), 1)));
    assert_eq!((joined.number, joined.head != start.head), (1, true));
    // A member cannot add anyone; an outsider cannot place a change.
    assert!(go(&start, &change(&start, add(&NED, "member"), &ERIN, &[&ERIN, &NED], &ERIN)).unwrap_err().contains("0 of 1"));
    assert!(go(&start, &change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &MIA)).unwrap_err().contains("placed"));
    assert!(go(&start, &change(&start, add(&NED, "member"), &MIA, &[&MIA, &NED], &NED)).unwrap_err().contains("not in the team"));
    assert!(go(&start, &change(&start, add(&NED, "captain"), &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("no role called captain"));
    assert!(go(&joined, &change(&joined, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("already"));

    // An editor can invite, as a member or an editor, never as an owner.
    let with_editor = go(&start, &change(&start, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(go(&with_editor, &change(&with_editor, add(&NED, "owner"), &DANA, &[&DANA, &NED], &DANA)).unwrap_err().contains("more than their own"));
    assert!(go(&with_editor, &change(&with_editor, add(&NED, "editor"), &DANA, &[&DANA, &NED], &DANA)).is_ok());

    // The same proposal is never applied twice.
    let mut again = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    let hash = again.proposal.hash();
    again.previous = joined.head.clone();
    again.number = 2;
    again.placed = sign(&NED, &place_text(&start.team, &placed_as(&hash, &again.signatures), &joined.head, 2, &did(&NED), again.placed.at), again.placed.at);
    assert!(go(&joined, &again).unwrap_err().contains("already"));
}

#[test]
fn a_person_is_added_only_under_the_version_of_the_agreement_they_accepted() {
    let (document, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    // Ned accepts an invite made under the agreement as it stands.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    assert!(go(&start, &invite).is_ok());
    // Before it is placed, the owner changes the agreement: a member may now invite people.
    let mut next = document.clone();
    next["replaces"] = json!(start.rules.hash);
    without_keys(&mut next);
    next["made_by"] = json!(did(&SAM));
    next["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "add_member"]);
    with_says(&mut next);
    let changed = go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM], &SAM)).expect("the owner may change it");
    assert_ne!(changed.rules.hash, start.rules.hash);
    // The same invite, with the signatures Ned and Sam gave, does not add Ned under the new version.
    let late = Entry { previous: changed.head.clone(), number: changed.number + 1, placed: sign(&NED, &place_text(&changed.team, &invite.placed_as(), &changed.head, changed.number + 1, &did(&NED), T0 + 20_000), T0 + 20_000), ..invite.clone() };
    assert!(go(&changed, &late).unwrap_err().contains("The team's agreement changed since this invite was made"));
    // Made again under the new version, it does.
    assert!(go(&changed, &change(&changed, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED)).is_ok());
    // An AI is not added under another version either, and an add always names one.
    assert!(go(&changed, &change(&changed, Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec!["member".into()], answers_to: Some(did(&SAM)), answers_to_role: None, until: Some(T0 + 90 * DAY_MS), agreement: start.rules.hash.clone() }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("changed since this was proposed"));
    let mut bare = invite.proposal.to_value();
    bare["change"].as_object_mut().unwrap().remove("agreement");
    assert!(Proposal::from_value(&bare).is_err());
    // A role given is the role as that version describes it: signed under one version, it is not placed under another.
    let given = change(&start, give(&ERIN, "owner"), &SAM, &[&SAM], &SAM);
    assert!(go(&start, &given).is_ok());
    let late = Entry { previous: changed.head.clone(), number: changed.number + 1, placed: sign(&ERIN, &place_text(&changed.team, &given.proposal.hash(), &changed.head, changed.number + 1, &did(&ERIN), T0 + 20_000), T0 + 20_000), ..given.clone() };
    assert!(go(&changed, &late).unwrap_err().contains("changed since this was proposed"));

    // A wait to replace an owner was begun under one version: a new version ends it, even with that rule unchanged.
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let waiting = go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() }, &DANA, &[&DANA], &DANA)).unwrap();
    assert_eq!(waiting.replacing.len(), 1);
    let mut next = document.clone();
    next["replaces"] = json!(waiting.rules.hash);
    without_keys(&mut next);
    next["made_by"] = json!(did(&DANA));
    next["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "add_member"]);
    with_says(&mut next);
    let changed = go(&waiting, &change(&waiting, Act::ChangeAgreement { stage: None, document: next }, &DANA, &[&DANA, &SAM], &DANA)).expect("both owners change it");
    assert_eq!((changed.rules.if_someone_cannot_act == waiting.rules.if_someone_cannot_act, changed.replacing.len()), (true, 0));
    // A wait begins under the version its proposer read: one written under the earlier version does not begin under this one.
    let begin = |under: &State| change(&changed, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: under.rules.hash.clone() }, &DANA, &[&DANA], &DANA);
    assert!(go(&changed, &begin(&start)).unwrap_err().contains("changed since this was proposed"));
    assert_eq!(go(&changed, &begin(&changed)).unwrap().replacing.len(), 1);
    let mut bare = begin(&changed).proposal.to_value();
    bare["change"].as_object_mut().unwrap().remove("agreement");
    assert!(Proposal::from_value(&bare).is_err());
}

#[test]
fn a_change_holds_only_with_signatures_that_hold() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let good = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    assert!(go(&start, &good).is_ok());

    let mut forged = good.clone();
    forged.signatures[1].signature[0] ^= 1;
    assert!(go(&start, &forged).unwrap_err().contains("does not hold"));
    let mut moved = good.clone();
    moved.placed.at += 1;
    assert!(go(&start, &moved).unwrap_err().contains("does not hold"), "the placing is signed too");
    let mut other_change = good.clone();
    other_change.proposal.act = add(&NED, "owner");
    assert!(go(&start, &other_change).unwrap_err().contains("does not hold"), "a signature is for one proposal");
    let mut twice = good.clone();
    twice.signatures.push(twice.signatures[0].clone());
    assert!(go(&start, &twice).unwrap_err().contains("twice"));
    let mut elsewhere = good.clone();
    elsewhere.number = 5;
    assert!(go(&start, &elsewhere).unwrap_err().contains("does not follow"));
    let mut unsigned = good.clone();
    unsigned.signatures.remove(0);
    assert!(go(&start, &unsigned).unwrap_err().contains("proposes a change signs it"));

    // Signed after it stopped being open.
    let mut late = good.clone();
    late.proposal.open_until = Some(late.proposal.at);
    late.signatures = [&SAM, &NED].iter().map(|seed| agree(&start, &late.proposal, seed, late.proposal.at + 1)).collect();
    assert!(go(&start, &late).unwrap_err().contains("stopped being open"));

    // A device signs with its certificate, and not without one.
    let at = good.proposal.at + 1;
    let hash = good.proposal.hash();
    let by_device = |certificate: Option<DeviceCertificate>| {
        let mut entry = good.clone();
        entry.signatures[0] = Signature { signer: did(&SAM), at, device_key: Some(public_key(&DEVICE)), certificate, keys: None, signature: SigningKey::from_bytes(&DEVICE).sign(sign_text(&start.team, &hash, &did(&SAM), at).as_bytes()).to_bytes().to_vec() };
        entry
    };
    let certificate = DeviceCertificate::issue(&SAM, public_key(&DEVICE), "install-1", &[Capability::Login, Capability::Sign], at - DAY_MS);
    assert!(go(&start, &by_device(Some(certificate.clone().with_enrollment(&phrase_of(&SAM))))).is_ok());
    // Nor with one that only the identity's key stands behind: a stolen device holds that key too.
    assert!(go(&start, &by_device(Some(certificate))).unwrap_err().contains("does not hold"));
    assert!(go(&start, &by_device(None)).unwrap_err().contains("does not hold"));
    let cannot_sign = DeviceCertificate::issue(&SAM, public_key(&DEVICE), "install-1", &[Capability::Login], at - DAY_MS).with_enrollment(&phrase_of(&SAM));
    assert!(go(&start, &by_device(Some(cannot_sign))).unwrap_err().contains("does not hold"));
}

#[test]
fn a_change_can_need_two_of_three() {
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({ "needed": { "remove_member": 2 } }));
    let one = change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM);
    assert!(go(&start, &one).unwrap_err().contains("1 of 2 signed"));
    // The second owner signs later and places it; nobody signs twice.
    let two = change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM, &ERIN], &ERIN);
    assert!(go(&start, &two).unwrap().member(&did(&NED)).is_none());
    // While it waits it says where it stands, and who could still sign.
    let waiting = start.progress(&one.proposal.act, &[did(&SAM)]);
    assert_eq!((waiting.have, waiting.needed, waiting.complete()), (1, 2, false));
    assert_eq!(waiting.could_sign, [did(&DANA), did(&ERIN)]);
    assert!(start.progress(&two.proposal.act, &[did(&SAM), did(&ERIN)]).complete());
    // An invite waits for the person invited, whoever else has signed.
    let invite = start.progress(&add(&MIA, "member"), &[did(&SAM)]);
    assert_eq!((invite.have, invite.needed, invite.must_sign.clone(), invite.complete()), (1, 1, vec![did(&MIA)], false));
    assert!(start.progress(&add(&MIA, "member"), &[did(&SAM), did(&MIA)]).complete());
    // Leaving is the leaver's alone: nothing to count.
    assert!(start.progress(&Act::Leave, &[]).complete());
    // Someone who may not do it adds nothing by signing.
    let padded = change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM, &NED, &MIA], &SAM);
    assert!(go(&start, &padded).unwrap_err().contains("not a person in the team signed"));
    // The person a removal is about has no say in it: two of the other two.
    let an_owner = change(&start, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM, &DANA], &SAM);
    assert!(go(&start, &an_owner).unwrap_err().contains("1 of 2 signed"));
    assert!(go(&start, &change(&start, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM, &ERIN], &SAM)).is_ok());
    // Changing the agreement and ending the team take every owner unless the agreement says otherwise.
    assert!(go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("2 of 3 signed"));
    let ended = go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap();
    assert!(ended.ended && ended.membership(&did(&SAM), T0).is_none());
    assert!(go(&ended, &change(&ended, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err().contains("ended"));
}

#[test]
fn two_changes_at_the_same_moment_have_one_outcome() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let read_all = |entries: &[Entry]| read(&document, &records, entries, &[], &NoRecords, &|_| None).unwrap();

    // Sam invites Ned while Dana, offline, removes Erin. The removal goes first.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let removal = change(&start, Act::Remove { member: did(&ERIN) }, &DANA, &[&DANA], &DANA);
    let record = read_all(&[invite.clone(), removal.clone()]);
    assert_eq!(record.applied.iter().map(|a| a.hash.clone()).collect::<Vec<_>>(), [removal.hash()]);
    assert_eq!(record.set_aside.len(), 1);
    assert_eq!(record.set_aside[0].went_first, Some(did(&DANA)));
    assert!(record.state.member(&did(&ERIN)).is_none() && record.state.member(&did(&NED)).is_none());
    // In whatever order the two arrive, every reader has the same history.
    assert_eq!(read_all(&[removal.clone(), invite.clone()]).state, record.state);

    // Sam is told Dana went first and places the same invite again: no new signatures.
    let mut again = invite.clone();
    let hash = again.proposal.hash();
    again.previous = record.state.head.clone();
    again.number = 2;
    again.placed = sign(&SAM, &place_text(&start.team, &placed_as(&hash, &again.signatures), &again.previous, 2, &did(&SAM), invite.placed.at + 60_000), invite.placed.at + 60_000);
    let record = read_all(&[invite.clone(), removal.clone(), again.clone(), again.clone()]);
    assert_eq!(record.applied.len(), 2);
    assert!(record.state.member(&did(&NED)).is_some());

    // Neither takes trust away: the lower hash goes first.
    let other = change(&start, add(&MIA, "member"), &DANA, &[&DANA, &MIA], &DANA);
    let record = read_all(&[invite.clone(), other.clone()]);
    let first = if invite.hash() < other.hash() { &invite } else { &other };
    assert_eq!(record.applied[0].hash, first.hash());
    assert_eq!(record.set_aside[0].went_first, Some(first.placed.signer.clone()));

    // A change that names something not in the history is set aside, and so is one that does not hold.
    let mut orphan = other.clone();
    orphan.previous = "ab".repeat(32);
    let mut forged = other.clone();
    forged.signatures[1].signature[0] ^= 1;
    let record = read_all(&[orphan, forged]);
    assert!(record.applied.is_empty());
    let why: Vec<&str> = record.set_aside.iter().map(|s| s.why.as_str()).collect();
    assert!(why.iter().any(|w| w.contains("not in the team's history")) && why.iter().any(|w| w.contains("does not hold")), "{why:?}");
}

#[test]
fn a_computer_that_keeps_copies_is_in_the_team_and_can_do_nothing_in_it() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    // Whoever may add a member adds it. It signs nothing: it is not asked.
    let kept = go(&start, &change(&start, add_keeper(), &SAM, &[&SAM], &SAM)).unwrap();
    let keeper = kept.member(&did(&BOT)).unwrap();
    assert_eq!((keeper.kind, keeper.roles.len(), keeper.until, keeper.answers_to.clone()), (Kind::Keeper, 0, None, None));
    // It is no person, holds nothing, and is not acting.
    assert!(kept.person(&did(&BOT)).is_none() && !kept.acting(keeper));
    assert!(matches!(kept.held(keeper, "app:proofpoll:vote"), Held::No));
    assert!(kept.membership(&did(&BOT), T0).map_or(true, |m| m.may.is_empty()), "it may do nothing");
    for may in [May::Read, May::Contribute, May::AddMember, May::RemoveMember] {
        assert!(kept.holders(may).iter().all(|m| m.kind == Kind::Person));
    }
    // The written change reads back as it was written, with an empty list of roles.
    let entry = change(&start, add_keeper(), &SAM, &[&SAM], &SAM);
    let written = entry.proposal.to_value();
    assert_eq!((written["change"]["kind"].clone(), written["change"]["roles"].clone()), (json!("keeper"), json!([])));
    assert_eq!(Proposal::from_value(&written).unwrap().act, entry.proposal.act);

    // No role, no end date, nobody to answer to, at the start or later.
    let with = |roles: Vec<String>, answers_to: Option<String>, until: Option<u64>| Act::Add { member: did(&BOT), kind: Kind::Keeper, roles, answers_to, answers_to_role: None, until, agreement: String::new() };
    for wrong in [with(vec!["member".into()], None, None), with(Vec::new(), Some(did(&ERIN)), None), with(Vec::new(), None, Some(T0 + DAY_MS))] {
        assert!(go(&start, &change(&start, wrong, &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("keeps copies"));
    }
    assert!(go(&kept, &change(&kept, give(&BOT, "member"), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("keeps copies"));
    let mut with_a_role = written.clone();
    with_a_role["change"]["roles"] = json!(["owner"]);
    assert!(Proposal::from_value(&with_a_role).unwrap_err().contains("holds no role"));
    let mut person_without = written.clone();
    person_without["change"]["kind"] = json!("person");
    assert!(Proposal::from_value(&person_without).is_err(), "a person holds a role");

    // It proposes nothing, places nothing, and signs nothing.
    assert!(go(&kept, &change(&kept, add(&NED, "member"), &BOT, &[&BOT, &NED], &SAM)).unwrap_err().contains("keeps copies proposed"));
    assert!(go(&kept, &change(&kept, add(&NED, "member"), &SAM, &[&SAM, &NED], &BOT)).unwrap_err().contains("placed"));
    assert!(go(&kept, &change(&kept, Act::EndTeam, &SAM, &[&SAM, &BOT], &SAM)).unwrap_err().contains("not a person in the team signed"));
    // An AI does not answer to it, and it takes over for nobody.
    let under_it = Act::Add { member: did(&MIA), kind: Kind::Ai, roles: vec!["member".into()], answers_to: Some(did(&BOT)), answers_to_role: None, until: Some(T0 + DAY_MS), agreement: String::new() };
    assert!(go(&kept, &change(&kept, under_it, &SAM, &[&SAM], &SAM)).unwrap_err().contains("answers for it"));

    assert!(matches!(kept.held(keeper, "read"), Held::No));
    assert!(!kept.membership(&did(&BOT), T0).is_some_and(|m| m.paused || !m.roles.is_empty() || !m.app_may.is_empty()));
    for key in ["answers_to", "until"] {
        let mut rides = written.clone();
        rides["change"][key] = if key == "until" { json!(T0) } else { json!(did(&ERIN)) };
        assert!(Proposal::from_value(&rides).unwrap_err().contains("answers to nobody"), "{key}");
    }
    let mut no_list = written.clone();
    no_list["change"].as_object_mut().unwrap().remove("roles");
    assert!(Proposal::from_value(&no_list).is_err());

    // Whoever may remove a member removes it; the people stay as they were.
    let gone = go(&kept, &change(&kept, Act::Remove { member: did(&BOT) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(gone.member(&did(&BOT)).is_none());
    assert_eq!(gone.members.len(), start.members.len());
    // A member who may not add members does not add one.
    assert!(go(&start, &change(&start, add_keeper(), &ERIN, &[&ERIN], &ERIN)).is_err());
    // When the last person leaves, the team ends: a computer keeps no team going.
    let (_, _, one) = team(&[&SAM], &[], json!({}));
    let one = go(&one, &change(&one, add_keeper(), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(go(&one, &change(&one, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap().ended);
}

#[test]
fn only_a_person_takes_over() {
    // Others after a wait: Dana begins a wait in which Erin takes Sam's role; Erin is then removed.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let begun = go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() }, &DANA, &[&DANA], &DANA)).unwrap();
    assert_eq!(begun.replacing.len(), 1);
    // The wait goes with the person who was to take the role.
    let removed = go(&begun, &change(&begun, Act::Remove { member: did(&ERIN) }, &DANA, &[&DANA, &SAM], &DANA)).unwrap();
    assert!(removed.replacing.is_empty());
    // While the wait stands, the one who is to take over does not join as anything but a person.
    let as_keeper = Act::Add { member: did(&NED), kind: Kind::Keeper, roles: Vec::new(), answers_to: None, answers_to_role: None, until: None, agreement: String::new() };
    assert!(go(&start, &change(&start, as_keeper.clone(), &SAM, &[&SAM], &SAM)).is_ok(), "nobody waits on Ned");

    // A named person: they are never added as a computer or an AI.
    let (_, _, named) = team(&[&SAM], &[&ERIN], json!({ "if_someone_cannot_act": { "named": did(&NED), "phrase_key": phrase_key(&NED), "after_days": 30 } }));
    assert!(go(&named, &change(&named, as_keeper, &SAM, &[&SAM], &SAM)).unwrap_err().contains("named to take over"));
    let as_ai = Act::Add { member: did(&NED), kind: Kind::Ai, roles: vec!["member".into()], answers_to: Some(did(&ERIN)), answers_to_role: None, until: Some(T0 + DAY_MS), agreement: String::new() };
    assert!(go(&named, &change(&named, as_ai, &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("named to take over"));
}

#[test]
fn there_are_things_no_ai_holds() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    // An AI joins under a person who answers for it, with an end date.
    let with_ai = go(&start, &change(&start, add_ai(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    let bot = with_ai.member(&did(&BOT)).unwrap();
    assert_eq!((bot.kind, bot.answers_to.clone(), bot.until), (Kind::Ai, Some(did(&ERIN)), Some(T0 + 90 * DAY_MS)));
    assert_eq!(with_ai.membership(&did(&BOT), T0).unwrap().may, [May::Read, May::Contribute]);
    assert!(with_ai.membership(&did(&BOT), T0 + 91 * DAY_MS).is_none(), "its membership ends unless a person renews it");

    // It cannot be an owner or an editor, whoever signs.
    for role in ["owner", "editor"] {
        let refused = go(&start, &change(&start, add_ai(&SAM, role), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
        assert!(refused.contains("An AI cannot hold this"), "{refused}");
    }
    assert!(go(&with_ai, &change(&with_ai, give(&BOT, "owner"), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("An AI cannot hold this"));
    // Not without the person it answers to, not under an outsider, not without an end date.
    assert!(go(&start, &change(&start, add_ai(&ERIN, "member"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("has not signed"));
    assert!(go(&start, &change(&start, add_ai(&NED, "member"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("answers for it"));
    assert!(go(&start, &change(&start, add_ai(&NED, "member"), &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("not a person in the team signed"));
    let no_end = Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec!["member".into()], answers_to: Some(did(&ERIN)), answers_to_role: None, until: None, agreement: String::new() };
    assert!(go(&start, &change(&start, no_end, &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("end date"));
    // An AI cannot answer for another AI.
    let second = Act::Add { member: did(&MIA), kind: Kind::Ai, roles: vec!["member".into()], answers_to: Some(did(&BOT)), answers_to_role: None, until: Some(T0 + DAY_MS), agreement: String::new() };
    assert!(go(&with_ai, &change(&with_ai, second, &SAM, &[&SAM], &SAM)).unwrap_err().contains("answers for it"));

    // It proposes nothing, places nothing, and signs nothing.
    assert!(go(&with_ai, &change(&with_ai, add(&NED, "member"), &BOT, &[&BOT, &NED], &SAM)).unwrap_err().contains("An AI proposed"));
    assert!(go(&with_ai, &change(&with_ai, add(&NED, "member"), &SAM, &[&SAM, &NED], &BOT)).unwrap_err().contains("placed"));
    assert!(go(&with_ai, &change(&with_ai, Act::EndTeam, &SAM, &[&SAM, &BOT], &SAM)).unwrap_err().contains("not a person in the team signed"));
    assert!(with_ai.holders(May::Read).iter().all(|m| m.kind == Kind::Person));

    // Any person in the team pauses it; it then may do nothing here.
    let mut pause = change(&with_ai, Act::PauseAi { ai: did(&BOT) }, &DANA, &[], &DANA);
    pause.proposal.note = Some("It is posting the wrong figures.".into());
    let hash = pause.proposal.hash();
    pause.signatures = vec![sign(&DANA, &sign_text(&start.team, &hash, &did(&DANA), pause.proposal.at + 1), pause.proposal.at + 1)];
    pause.placed = sign(&DANA, &place_text(&start.team, &hash, &with_ai.head, 2, &did(&DANA), pause.proposal.at + 2), pause.proposal.at + 2);
    let paused = go(&with_ai, &pause).unwrap();
    assert_eq!(paused.member(&did(&BOT)).unwrap().paused, Some(Paused { by: did(&DANA), why: Some("It is posting the wrong figures.".into()) }));
    let shown = paused.membership(&did(&BOT), T0).unwrap();
    assert!(shown.paused && shown.may.is_empty());
    // The person who paused it or an owner resumes it; nobody else.
    assert!(go(&paused, &change(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("resumed by"));
    assert!(go(&paused, &change(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &SAM, &[&SAM], &SAM)).unwrap().member(&did(&BOT)).unwrap().paused.is_none());
    // A resume or a renewal names the version of the agreement it is made under, and is refused under another.
    let other = "ab".repeat(32);
    assert!(go(&paused, &change(&paused, Act::ResumeAi { ai: did(&BOT), since: other.clone() }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("changed since this resume was written"));
    // A resume lifts the pause its signer saw: written for one pause, it does not lift a later one.
    let first = change(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &SAM, &[&SAM], &SAM);
    let lifted = go(&paused, &change(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &DANA, &[&DANA], &DANA)).unwrap();
    let again = go(&lifted, &change(&lifted, Act::PauseAi { ai: did(&BOT) }, &DANA, &[&DANA], &DANA)).unwrap();
    let replayed = Entry { previous: again.head.clone(), number: again.number + 1, placed: sign(&DANA, &place_text(&again.team, &first.proposal.hash(), &again.head, again.number + 1, &did(&DANA), T0 + 30_000), T0 + 30_000), ..first.clone() };
    assert!(go(&again, &replayed).unwrap_err().contains("changed since this resume was written"));
    assert!(go(&again, &change(&again, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &SAM, &[&SAM], &SAM)).is_ok());
    // A pause carries nothing of the kind: it always works.
    let mut pause_with = change(&with_ai, Act::PauseAi { ai: did(&BOT) }, &DANA, &[&DANA], &DANA).proposal.to_value();
    pause_with["change"]["since"] = json!(other);
    assert!(Proposal::from_value(&pause_with).is_err());
    let mut short = first.proposal.to_value();
    short["change"]["since"] = json!("abc");
    assert!(Proposal::from_value(&short).is_err());
    assert!(go(&with_ai, &change(&with_ai, Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: other.clone() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("changed since this was proposed"));
    for (act, field) in [(Act::ResumeAi { ai: did(&BOT), since: other.clone() }, "since"), (Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: other.clone() }, "agreement"), (Act::ResumeTool { tool: "app:your-own-ai".into(), since: other.clone() }, "since")] {
        let mut bare = change(&paused, act, &SAM, &[&SAM], &SAM).proposal.to_value();
        bare["change"].as_object_mut().unwrap().remove(field);
        assert!(Proposal::from_value(&bare).is_err(), "it always names one");
    }
    // A person renews it: the one it answers to, or an owner.
    let renewed = go(&with_ai, &change(&with_ai, Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(renewed.membership(&did(&BOT), T0 + 91 * DAY_MS).is_some());
    assert!(go(&with_ai, &change(&with_ai, Act::RenewAi { ai: did(&BOT), until: T0 + DAY_MS, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("not later"));

    // When its person leaves or is removed, it goes with them.
    assert!(go(&with_ai, &change(&with_ai, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap().member(&did(&BOT)).is_none());
    assert!(go(&with_ai, &change(&with_ai, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap().member(&did(&BOT)).is_none());

    // No agreement can give an AI's role a power from the list.
    let mut wider = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    wider["replaces"] = json!(start.rules.hash);
    without_keys(&mut wider);
    wider["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "delete"]);
    let refused = go(&with_ai, &change(&with_ai, Act::ChangeAgreement { stage: None, document: wider }, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(refused.contains("An AI cannot hold this"), "{refused}");
}

#[test]
fn a_team_is_never_left_unable_to_go_on() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    // The only owner cannot simply leave, or give up being the owner.
    assert!(go(&start, &change(&start, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap_err().contains("Hand your role on first"));
    let also_member = go(&start, &change(&start, give(&SAM, "member"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(go(&also_member, &change(&also_member, take(&SAM, "owner"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("nobody able to add members"));
    // Handing it on first, they can.
    let handed = go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM], &SAM)).unwrap();
    let left = go(&handed, &change(&handed, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(roles_of(&left), [(did(&ERIN), "member+owner".to_string())]);
    // The last person leaving ends the team.
    let over = go(&left, &change(&left, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(over.ended && over.members.is_empty());
    // A member leaves by their own word alone.
    assert!(go(&start, &change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap().member(&did(&ERIN)).is_none());
}

#[test]
fn someone_can_always_change_a_teams_agreement() {
    // Erin can invite, so the team could go on adding members without Sam.
    // It still cannot be left with nobody able to change its agreement.
    let (document, _, founded) = team(&[&SAM], &[&ERIN], json!({}));
    let start = go(&founded, &change(&founded, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(start.someone_may_change());

    // The last owner does not leave.
    let why = go(&start, &change(&start, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("You are the last person who may change the team's agreement") && why.contains("or end the team"), "{why}");
    // Nor give up the role that makes them one, with another role to fall back on.
    let also_member = go(&start, &change(&start, give(&SAM, "member"), &SAM, &[&SAM], &SAM)).unwrap();
    let why = go(&also_member, &change(&also_member, take(&SAM, "owner"), &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("leave nobody able to change the team's agreement"), "{why}");
    // Nobody else removes them or takes the role from them.
    assert!(go(&start, &change(&start, Act::Remove { member: did(&SAM) }, &ERIN, &[&ERIN], &ERIN)).is_err());
    assert!(go(&also_member, &change(&also_member, take(&SAM, "owner"), &ERIN, &[&ERIN], &ERIN)).is_err());
    // A new agreement under which nobody would be an owner is refused.
    let mut ownerless = document.clone();
    ownerless["replaces"] = json!(start.rules.hash);
    without_keys(&mut ownerless);
    ownerless["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "remove_member", "give_role", "end_team", "sign", "read", "contribute", "pool"]);
    ownerless["blocks"][2]["custom"]["needed"].as_object_mut().unwrap().retain(|kind, _| kind != "change_agreement" && kind != "tighten");
    let why = go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: ownerless.clone() }, &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("nobody in the team could change it"), "{why}");
    // And no team is founded without one.
    ownerless.as_object_mut().unwrap().remove("replaces");
    with_keys(&mut ownerless);
    let why = found(&ownerless, &signed(&ownerless, &[&SAM, &ERIN]), &NoRecords).unwrap_err();
    assert!(why.contains("Someone always can"), "{why}");

    // With two owners, one leaves (neither removes the other alone); the one left then cannot.
    let (_, _, two) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(go(&two, &change(&two, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("Neither removes the other alone"));
    let one = go(&two, &change(&two, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(one.may_change(&did(&DANA)) && one.member(&did(&SAM)).is_none());
    assert!(go(&one, &change(&one, Act::Leave, &DANA, &[&DANA], &DANA)).is_err());

    // What the last owner can do: hand the role on and then leave, or end the team.
    let handed = go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM], &SAM)).unwrap();
    let left = go(&handed, &change(&handed, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(left.may_change(&did(&ERIN)) && left.member(&did(&SAM)).is_none());
    let over = go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(over.ended && over.someone_may_change(), "a team that has ended needs nobody");
    // An AI is never an owner and does not count as one.
    assert!(!start.members.iter().any(|m| m.kind == Kind::Ai && start.may_change(&m.did)));
}

#[test]
fn a_role_is_given_or_taken_only_up_to_the_givers_own() {
    let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
    document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "give_role", "read", "contribute"]);
    let records = signed(&document, &[&SAM, &ERIN]);
    let start = found(&document, &records, &NoRecords).unwrap();
    let with_editor = go(&start, &change(&start, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    // An editor may give roles: up to editor, and never to or from an owner.
    assert!(go(&with_editor, &change(&with_editor, give(&ERIN, "editor"), &DANA, &[&DANA], &DANA)).is_ok());
    assert!(go(&with_editor, &change(&with_editor, give(&ERIN, "owner"), &DANA, &[&DANA], &DANA)).unwrap_err().contains("up to the giver's own"));
    assert!(go(&with_editor, &change(&with_editor, take(&SAM, "owner"), &DANA, &[&DANA], &DANA)).unwrap_err().contains("up to the giver's own"));
    assert!(go(&with_editor, &change(&with_editor, give(&ERIN, "member"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("already hold"));
    // Nor does an editor remove an owner.
    let mut can_remove = document.clone();
    can_remove["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "remove_member", "read", "contribute"]);
    let records = signed(&can_remove, &[&SAM, &ERIN]);
    let start = found(&can_remove, &records, &NoRecords).unwrap();
    let with_editor = go(&start, &change(&start, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(go(&with_editor, &change(&with_editor, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("more than their own"));
    assert!(go(&with_editor, &change(&with_editor, Act::Remove { member: did(&ERIN) }, &DANA, &[&DANA], &DANA)).is_ok());
    // A person who loses a role keeps no AI of their own that could do more than they now can.
    let mut with_pool = document.clone();
    with_pool["blocks"][1]["custom"]["roles"]["pooler"] = json!(["read", "pool"]);
    let records = signed(&with_pool, &[&SAM, &ERIN]);
    let start = found(&with_pool, &records, &NoRecords).unwrap();
    let pooling = go(&start, &change(&start, give(&ERIN, "pooler"), &SAM, &[&SAM], &SAM)).unwrap();
    let with_ai = go(&pooling, &change(&pooling, add_ai(&ERIN, "pooler"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(with_ai.member(&did(&BOT)).is_some());
    let lowered = go(&with_ai, &change(&with_ai, take(&ERIN, "pooler"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(roles_of(&lowered), {
        let mut want = vec![(did(&ERIN), "member".to_string()), (did(&SAM), "owner".to_string())];
        want.sort();
        want
    });
}

#[test]
fn a_person_holds_several_roles_and_may_do_what_any_of_them_allows() {
    // Three roles that each hold something the others do not.
    let mut document = agreement(&[&SAM], &[&ERIN, &DANA], json!({}));
    document["blocks"][1]["custom"]["roles"]["treasurer"] = json!(["read", "pool"]);
    document["blocks"][1]["custom"]["roles"]["recruiter"] = json!(["add_member", "read"]);
    // The founding agreement can itself name a person under two roles.
    document["blocks"][0]["roles"]["treasurer"] = json!([did(&DANA)]);
    let (_, founders) = crate::rules(&document).unwrap();
    assert!(founders.contains(&(did(&DANA), vec!["member".to_string(), "treasurer".to_string()])));
    let start = found(&document, &signed(&document, &[&SAM, &ERIN, &DANA]), &NoRecords).unwrap();
    assert_eq!(start.membership(&did(&DANA), T0).unwrap().may, [May::Read, May::Contribute, May::Pool]);

    // Erin, a member, can invite nobody. Given the recruiter role beside
    // her own, she can; and she is still a member.
    assert!(go(&start, &change(&start, add(&NED, "member"), &ERIN, &[&ERIN, &NED], &ERIN)).unwrap_err().contains("0 of 1"));
    let two = go(&start, &change(&start, give(&ERIN, "recruiter"), &SAM, &[&SAM], &SAM)).unwrap();
    let erin = two.membership(&did(&ERIN), T0).unwrap();
    assert_eq!((erin.roles.clone(), erin.may.clone()), (vec!["member".to_string(), "recruiter".to_string()], vec![May::AddMember, May::Read, May::Contribute]));
    assert_eq!(two.role_holders("recruiter").len(), 1);
    // She invites as a member (through one role she adds, and the role she
    // gives is within what her two hold together), and as both of her own.
    assert!(go(&two, &change(&two, add(&NED, "member"), &ERIN, &[&ERIN, &NED], &ERIN)).is_ok());
    let both = Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["recruiter".into(), "member".into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() };
    let joined = go(&two, &change(&two, both, &ERIN, &[&ERIN, &NED], &NED)).unwrap();
    assert_eq!(joined.member(&did(&NED)).unwrap().roles, ["member", "recruiter"], "kept sorted");
    // What neither of her roles holds she still cannot do or give.
    assert!(go(&two, &change(&two, add(&NED, "treasurer"), &ERIN, &[&ERIN, &NED], &ERIN)).unwrap_err().contains("more than their own"));
    assert!(go(&two, &change(&two, Act::Remove { member: did(&DANA) }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("0 of 1 signed"));
    assert!(go(&two, &change(&two, Act::EndTeam, &ERIN, &[&ERIN], &ERIN)).is_err());
    assert!(!two.may_change(&did(&ERIN)));
    // A role that does not exist, or one named twice, joins nobody.
    let unknown = Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["member".into(), "captain".into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() };
    assert!(go(&two, &change(&two, unknown, &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("no role called captain"));
    let mut twice = change(&two, add(&NED, "member"), &SAM, &[&SAM], &SAM).proposal.to_value();
    twice["change"]["roles"] = json!(["member", "member"]);
    assert!(Proposal::from_value(&twice).unwrap_err().contains("twice"));
    twice["change"]["roles"] = json!([]);
    assert!(Proposal::from_value(&twice).is_err());

    // A role is taken away again: by someone who holds its powers, never by
    // the person it is about counting for themselves, and not the last one.
    assert!(go(&two, &change(&two, take(&ERIN, "recruiter"), &DANA, &[&DANA], &DANA)).unwrap_err().contains("up to the giver's own"));
    let back = go(&two, &change(&two, take(&ERIN, "recruiter"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(back.member(&did(&ERIN)).unwrap().roles, ["member"]);
    assert!(go(&back, &change(&back, take(&ERIN, "member"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("only role they hold"));
    assert!(go(&back, &change(&back, take(&ERIN, "recruiter"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("do not hold"));
    // Anyone gives up a role of their own, alone; it takes trust away, so
    // placed beside another change it goes first.
    let stepped_down = go(&two, &change(&two, take(&ERIN, "recruiter"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert_eq!(stepped_down.member(&did(&ERIN)).unwrap().roles, ["member"]);
    assert!(two.progress(&take(&ERIN, "recruiter"), &[did(&ERIN)]).complete());
    let by_another = two.progress(&take(&ERIN, "recruiter"), &[]);
    assert_eq!((by_another.needed, by_another.could_sign.clone()), (1, vec![did(&SAM)]));
    assert!(take(&ERIN, "recruiter").reduces_trust() && !give(&ERIN, "recruiter").reduces_trust());
    // Removing someone takes a person who holds every power of every role they have.
    let wide = go(&two, &change(&two, give(&DANA, "recruiter"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(wide.member(&did(&DANA)).unwrap().roles, ["member", "recruiter", "treasurer"]);
    assert!(go(&wide, &change(&wide, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM], &SAM)).is_ok());
}

#[test]
fn the_teams_own_ai_answers_to_a_role() {
    let mut document = agreement(&[&SAM], &[&ERIN, &DANA], json!({}));
    document["blocks"][1]["custom"]["roles"]["support"] = json!(["read", "contribute"]);
    document["blocks"][1]["custom"]["roles"]["reader"] = json!(["read"]);
    let start = found(&document, &signed(&document, &[&SAM, &ERIN, &DANA]), &NoRecords).unwrap();
    let one = go(&start, &change(&start, give(&ERIN, "support"), &SAM, &[&SAM], &SAM)).unwrap();

    // It joins with the signature of someone who holds the role: they will
    // answer for it. An owner's signature alone does not stand in for theirs.
    let adding = add_team_ai("support", "reader");
    assert!(go(&one, &change(&one, adding.clone(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("Nobody who holds the role"));
    let waiting = one.progress(&adding, &[did(&SAM)]);
    assert_eq!((waiting.have, waiting.needed, waiting.one_must_sign.clone(), waiting.complete()), (1, 1, vec![did(&ERIN)], false));
    assert!(one.progress(&adding, &[did(&SAM), did(&ERIN)]).complete());
    let with_ai = go(&one, &change(&one, adding.clone(), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    let bot = with_ai.member(&did(&BOT)).unwrap();
    assert_eq!((bot.answers_to.clone(), bot.answers_to_role.as_deref(), bot.roles.clone()), (None, Some("support"), vec!["reader".to_string()]));
    assert_eq!(with_ai.answerers(bot).iter().map(|m| m.did.clone()).collect::<Vec<_>>(), [did(&ERIN)]);
    let shown = with_ai.membership(&did(&BOT), T0).unwrap();
    assert_eq!((shown.paused, shown.may.clone(), shown.answers_to_role.as_deref()), (false, vec![May::Read], Some("support")));

    // Never more than the role it answers to, never a role closed to AIs,
    // never both a person and a role, and only a role the team has.
    assert!(go(&one, &change(&one, add_team_ai("reader", "support"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("more than the role it answers to"));
    assert!(go(&one, &change(&one, add_team_ai("support", "editor"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("An AI cannot hold this"));
    assert!(go(&one, &change(&one, add_team_ai("captain", "reader"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("no role called captain"));
    let both = Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec!["reader".into()], answers_to: Some(did(&ERIN)), answers_to_role: Some("support".into()), until: Some(T0 + 90 * DAY_MS), agreement: String::new() };
    assert!(go(&one, &change(&one, both, &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("not both"));
    let neither = Act::Add { member: did(&BOT), kind: Kind::Ai, roles: vec!["reader".into()], answers_to: None, answers_to_role: None, until: Some(T0 + 90 * DAY_MS), agreement: String::new() };
    assert!(go(&one, &change(&one, neither, &SAM, &[&SAM], &SAM)).unwrap_err().contains("answers for it"));
    // Given a second role, the two together stay within the role it answers to.
    assert!(go(&with_ai, &change(&with_ai, give(&BOT, "support"), &SAM, &[&SAM], &SAM)).is_ok());
    assert!(go(&with_ai, &change(&with_ai, give(&BOT, "member"), &SAM, &[&SAM], &SAM)).is_ok(), "member holds what support holds");
    let mut wider = document.clone();
    wider["blocks"][1]["custom"]["roles"]["support"] = json!(["read"]);
    wider["blocks"][1]["custom"]["roles"]["reader"] = json!(["read", "contribute"]);
    wider["replaces"] = json!(start.rules.hash);
    without_keys(&mut wider);
    let refused = go(&with_ai, &change(&with_ai, Act::ChangeAgreement { stage: None, document: wider }, &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(refused.contains("could do more than the person or the role it answers to"), "{refused}");

    // A holder of the role renews it; someone who does not hold it cannot.
    assert!(go(&with_ai, &change(&with_ai, Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).is_ok());
    assert!(go(&with_ai, &change(&with_ai, Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: String::new() }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("answers for it"));
    // Anyone in the team pauses it, as with any AI.
    let paused = go(&with_ai, &change(&with_ai, Act::PauseAi { ai: did(&BOT) }, &DANA, &[&DANA], &DANA)).unwrap();
    assert!(paused.membership(&did(&BOT), T0).unwrap().paused);

    // The person who answered for it leaves, or is removed, or gives the
    // role up: the AI stays in the team. With nobody holding the role it
    // does not act, and no change is written to say so.
    let stepping_down = go(&with_ai, &change(&with_ai, take(&ERIN, "support"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    for gone in [go(&with_ai, &change(&with_ai, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap(), go(&with_ai, &change(&with_ai, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap(), stepping_down] {
        let bot = gone.member(&did(&BOT)).expect("the team's AI stays");
        assert!(bot.paused.is_none() && gone.answerers(bot).is_empty() && !gone.acting(bot));
        let shown = gone.membership(&did(&BOT), T0).unwrap();
        assert!(shown.paused && shown.may.is_empty() && shown.app_may.is_empty());
        // A website shown its membership reads the same.
        let at = T0 + DAY_MS;
        let head = Head { team: gone.team.clone(), number: gone.number, head: gone.head.clone(), signed: sign(&SAM, &head_text(&gone.team, gone.number, &gone.head, &did(&SAM), at), at) };
        assert!(check_shown(&gone, &did(&BOT), &head, at, &NoRecords).unwrap().may.is_empty());
        // Someone is given the role: they answer for it now, and it acts again.
        let taken_over = go(&gone, &change(&gone, give(&DANA, "support"), &SAM, &[&SAM], &SAM)).unwrap();
        let bot = taken_over.member(&did(&BOT)).unwrap();
        assert_eq!(taken_over.answerers(bot).iter().map(|m| m.did.clone()).collect::<Vec<_>>(), [did(&DANA)]);
        assert_eq!(taken_over.membership(&did(&BOT), T0).unwrap().may, [May::Read]);
        assert!(go(&taken_over, &change(&taken_over, Act::RenewAi { ai: did(&BOT), until: T0 + 180 * DAY_MS, agreement: String::new() }, &DANA, &[&DANA], &DANA)).is_ok());
    }
    // A person's own AI is the other kind: it leaves with them.
    let own = go(&one, &change(&one, add_ai(&ERIN, "reader"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(go(&own, &change(&own, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap().member(&did(&BOT)).is_none());
}

#[test]
fn an_agreement_can_ask_every_person_to_sign_a_new_version_without_making_them_owners() {
    let (document, _, start) = team(&[&SAM], &[&DANA, &ERIN], json!({ "a_new_agreement_needs": "every_person" }));
    assert!(start.rules.a_new_agreement_needs_everyone);
    assert!(!start.rules.may("member").contains(&May::ChangeAgreement), "asking them gives them no power");
    let renamed = {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        next["title"] = json!("Acme Ltd");
        Act::ChangeAgreement { stage: None, document: next }
    };
    // The owner's count is met by the owner alone, and it is not enough.
    assert_eq!(go(&start, &change(&start, renamed.clone(), &SAM, &[&SAM], &SAM)).unwrap_err(), "Under this team's agreement every person in it signs a new version. 2 of them have not.");
    assert!(go(&start, &change(&start, renamed.clone(), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("1 of them has not."));
    // The members' signatures do not stand in for the owner's.
    {
        let (document, _, two) = team(&[&SAM, &NED], &[&DANA, &ERIN], json!({ "a_new_agreement_needs": "every_person" }));
        let mut next = document.clone();
        next["replaces"] = json!(two.rules.hash);
        without_keys(&mut next);
        next["title"] = json!("Acme Ltd");
        let refused = go(&two, &change(&two, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err();
        assert!(refused.contains("1 of 2 signed"), "{refused}");
    }
    let progress = start.progress(&renamed, &[did(&SAM)]);
    assert_eq!((progress.have, progress.needed, progress.must_sign.clone(), progress.complete()), (1, 1, vec![did(&DANA), did(&ERIN)], false));
    let changed = go(&start, &change(&start, renamed.clone(), &SAM, &[&SAM, &DANA, &ERIN], &ERIN)).unwrap();
    assert_eq!(changed.rules.title, "Acme Ltd");
    // A change that only takes powers away is a new version too.
    let tighter = {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        next["blocks"][1]["custom"]["roles"]["member"] = json!(["read"]);
        Act::ChangeAgreement { stage: None, document: next }
    };
    assert!(go(&start, &change(&start, tighter, &SAM, &[&SAM], &SAM)).unwrap_err().contains("every person"));
    // Someone who has left is not asked.
    let two = go(&start, &change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(go(&two, &change(&two, renamed, &SAM, &[&SAM, &DANA], &SAM)).is_ok());
    // Adding the line is not a tightening one owner makes alone, and neither is taking it out.
    {
        let (document, _, three) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "tighten": 1 } }));
        let mut next = document.clone();
        next["replaces"] = json!(three.rules.hash);
        without_keys(&mut next);
        next["blocks"][2]["custom"]["a_new_agreement_needs"] = json!("every_person");
        assert!(go(&three, &change(&three, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    }
    // It is refused where a person could hold a role nobody may remove.
    {
        let mut stuck = document.clone();
        stuck["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "sign"]);
        stuck["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "remove_member", "give_role", "change_agreement", "end_team", "read", "contribute"]);
        let problems = crate::rules::rules(&stuck).unwrap_err();
        assert!(problems.iter().any(|problem| problem.to_string().contains("nobody may remove")), "{problems:?}");
    }
    // Without the line the count alone decides, as before; and it takes one value.
    let (plain, _, without) = team(&[&SAM], &[&DANA], json!({}));
    assert!(!without.rules.a_new_agreement_needs_everyone);
    let mut wrong = plain.clone();
    wrong["blocks"][2]["custom"]["a_new_agreement_needs"] = json!("owners");
    assert!(crate::rules::rules(&wrong).unwrap_err().iter().any(|problem| problem.to_string().contains("a_new_agreement_needs")));
}

#[test]
fn the_agreement_changes_by_its_own_rule_and_tightening_can_take_fewer() {
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "tighten": 1 } }));
    let version = |edit: &dyn Fn(&mut Value)| {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        edit(&mut next);
        Act::ChangeAgreement { stage: None, document: next }
    };
    // Taking a power away from editors is a tightening: one owner.
    let tighter = version(&|d| d["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute"]));
    // The new agreement names its maker, and it is the owner who proposes it: nobody is named as the maker of a version by someone else.
    assert!(go(&start, &change(&start, tighter.clone(), &DANA, &[&DANA], &DANA)).unwrap_err().contains("must name as its maker the member who proposes it"));
    let tightened = go(&start, &change(&start, tighter, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(!tightened.rules.may("editor").contains(&May::AddMember));
    assert_eq!(tightened.team, start.team, "the team's id never changes");
    assert_ne!(tightened.rules.hash, start.rules.hash);
    // Giving members a power is not: every owner.
    let looser = version(&|d| d["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "pool"]));
    assert!(go(&start, &change(&start, looser.clone(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    assert!(go(&start, &change(&start, looser, &SAM, &[&SAM, &DANA], &DANA)).unwrap().rules.may("member").contains(&May::Pool));
    // So is a new name, or needing fewer signatures.
    let renamed = version(&|d| d["title"] = json!("Acme Ltd"));
    assert!(go(&start, &change(&start, renamed, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let fewer = version(&|d| d["blocks"][2]["custom"]["needed"]["change_agreement"] = json!(1));
    assert!(go(&start, &change(&start, fewer, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));

    // Words beside the rules are no tightening, alone or with one.
    let owes = |d: &mut Value, text: &str| {
        d["if_words_and_rules_disagree"] = json!("rules");
        d["blocks"].as_array_mut().unwrap().push(json!({ "block": "clause", "heading": "Dues", "text": text }));
    };
    let alone = version(&|d| owes(d, "Each member owes Dana 1,000 dollars a month."));
    let beside_one = version(&|d| {
        owes(d, "Each member owes Dana 1,000 dollars a month.");
        d["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute"]);
    });
    for worded in [alone.clone(), beside_one] {
        assert!(go(&start, &change(&start, worded, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    }
    // With the clause agreed, rewording it is none either, and taking a power away still is.
    let worded = go(&start, &change(&start, alone.clone(), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    let Act::ChangeAgreement { document: with_words, .. } = alone else { unreachable!() };
    let next = |edit: &dyn Fn(&mut Value)| {
        let mut next = with_words.clone();
        next["replaces"] = json!(worded.rules.hash);
        without_keys(&mut next);
        edit(&mut next);
        Act::ChangeAgreement { stage: None, document: next }
    };
    let last = with_words["blocks"].as_array().unwrap().len() - 1;
    let reworded = next(&|d| d["blocks"][last]["text"] = json!("Each member owes Dana 2,000 dollars a month."));
    assert!(go(&worded, &change(&worded, reworded, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let words_win = next(&|d| d["if_words_and_rules_disagree"] = json!("words"));
    assert!(go(&worded, &change(&worded, words_win, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let tighter = next(&|d| d["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute"]));
    assert!(go(&worded, &change(&worded, tighter, &SAM, &[&SAM], &SAM)).is_ok());

    // It must replace the current one, read as a team's agreement, and keep every role in use.
    let unlinked = Act::ChangeAgreement { stage: None, document: document.clone() };
    assert!(go(&start, &change(&start, unlinked, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("replaces"));
    let broken = version(&|d| d["blocks"][1]["custom"]["roles"]["owner"] = json!(["fly"]));
    assert!(go(&start, &change(&start, broken, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("does not read"));
    let dropped = version(&|d| {
        d["blocks"][0]["roles"].as_object_mut().unwrap().remove("member");
        d["blocks"][1]["custom"]["roles"].as_object_mut().unwrap().remove("member");
    });
    assert!(go(&start, &change(&start, dropped, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("which a member holds"));
    // The next version replaces the one in force, not the founding one.
    let stale = version(&|d| d["title"] = json!("Acme Two"));
    assert!(go(&tightened, &change(&tightened, stale, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("replaces"));
}

#[test]
fn any_order_of_the_same_changes_reads_the_same() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    // A history with a fork at its first step and at its third.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let removal = change(&start, Act::Remove { member: did(&ERIN) }, &DANA, &[&DANA], &DANA);
    let one = go(&start, &removal).unwrap();
    let second = change(&one, add(&NED, "editor"), &SAM, &[&SAM, &NED], &NED);
    let two = go(&one, &second).unwrap();
    let third_a = change(&two, add(&MIA, "member"), &NED, &[&NED, &MIA], &MIA);
    let third_b = change(&two, give(&NED, "member"), &DANA, &[&DANA], &DANA);
    let three = go(&two, if third_a.hash() < third_b.hash() { &third_a } else { &third_b }).unwrap();
    let fourth = change(&three, Act::Leave, &NED, &[&NED], &NED);
    let entries = [invite, removal, second, third_a, third_b, fourth];
    let want = read(&document, &records, &entries, &[], &NoRecords, &|_| None).unwrap();
    assert_eq!(want.applied.len(), 4);
    assert_eq!(want.set_aside.len(), 2);

    // Every rotation and its reverse, and forty shuffles from a fixed seed.
    let mut orders: Vec<Vec<usize>> = Vec::new();
    for shift in 0..entries.len() {
        let rotated: Vec<usize> = (0..entries.len()).map(|i| (i + shift) % entries.len()).collect();
        orders.push(rotated.iter().rev().copied().collect());
        orders.push(rotated);
    }
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..40 {
        let mut order: Vec<usize> = (0..entries.len()).collect();
        for i in (1..order.len()).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            order.swap(i, (seed % (i as u64 + 1)) as usize);
        }
        orders.push(order);
    }
    for order in orders {
        let shuffled: Vec<Entry> = order.iter().map(|i| entries[*i].clone()).collect();
        let got = read(&document, &records, &shuffled, &[], &NoRecords, &|_| None).unwrap();
        assert_eq!(got.state, want.state, "order {order:?}");
        assert_eq!(got.applied, want.applied, "order {order:?}");
        let mut aside: Vec<&str> = got.set_aside.iter().map(|s| s.hash.as_str()).collect();
        aside.sort();
        let mut wanted: Vec<&str> = want.set_aside.iter().map(|s| s.hash.as_str()).collect();
        wanted.sort();
        assert_eq!(aside, wanted, "order {order:?}");
    }
}

#[test]
fn a_role_can_carry_an_apps_own_powers() {
    const VOTE: &str = "app:proofpoll:vote";
    const SEE: &str = "app:proofpoll:see_results";
    let mut document = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "tighten": 1 }, "pause": { "ais": "every_person", "tools": "every_person" }, "how": { "observer": { SEE: "do" } } }));
    document["blocks"][1]["custom"]["roles"]["owner"].as_array_mut().unwrap().extend([json!(VOTE), json!(SEE), json!("app:proofpoll:create_poll")]);
    document["blocks"][1]["custom"]["roles"]["member"].as_array_mut().unwrap().extend([json!(VOTE), json!(SEE)]);
    document["blocks"][1]["custom"]["roles"]["observer"] = json!(["read", SEE]);
    document["blocks"][1]["custom"]["open_to_ais"] = json!([SEE]);
    with_says(&mut document);
    let records = signed(&document, &[&SAM, &DANA, &ERIN]);
    let start = found(&document, &records, &NoRecords).unwrap();
    // The app asks what a member may do in it.
    assert_eq!(start.membership(&did(&ERIN), T0).unwrap().app_may, [SEE, VOTE]);
    assert!(start.membership(&did(&SAM), T0).unwrap().app_may.contains(&"app:proofpoll:create_poll".to_string()));
    assert!(start.rules.app_may("editor").is_empty());

    // Nobody gives a role that holds an app power they lack: an editor cannot invite a voter.
    let with_editor = go(&start, &change(&start, add(&NED, "editor"), &SAM, &[&SAM, &NED], &SAM)).unwrap();
    assert!(go(&with_editor, &change(&with_editor, add(&MIA, "member"), &NED, &[&NED, &MIA], &NED)).unwrap_err().contains("more than their own"));
    assert!(go(&with_editor, &change(&with_editor, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).is_ok());

    // An AI holds an app power only where the agreement opens it to AIs: it can see results and cannot vote.
    assert!(go(&start, &change(&start, add_ai(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("An AI cannot hold this"));
    let with_ai = go(&start, &change(&start, add_ai(&ERIN, "observer"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert_eq!(with_ai.membership(&did(&BOT), T0).unwrap().app_may, [SEE]);
    // Opening a format power to AIs that way is refused outright.
    let mut wrong = document.clone();
    wrong["blocks"][1]["custom"]["open_to_ais"] = json!(["add_member"]);
    assert!(crate::rules(&wrong).unwrap_err().iter().any(|p| p.says.contains("never an AI's")));
    for bad in ["app:proofpoll", "app::vote", "app:ProofPoll:vote", "app:proofpoll:two words", "apps:proofpoll:vote"] {
        let mut wrong = document.clone();
        wrong["blocks"][1]["custom"]["roles"]["member"] = json!(["read", bad]);
        assert!(crate::rules(&wrong).is_err(), "{bad}");
    }

    // Taking an app power away is a tightening; giving one is a full change.
    let version = |edit: &dyn Fn(&mut Value)| {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        edit(&mut next);
        Act::ChangeAgreement { stage: None, document: next }
    };
    let fewer = version(&|d| {
        d["blocks"][1]["custom"]["roles"]["observer"] = json!(["read"]);
        d["blocks"][2]["custom"].as_object_mut().unwrap().remove("how");
    });
    assert!(go(&start, &change(&start, fewer, &SAM, &[&SAM], &SAM)).is_ok());
    let more = version(&|d| d["blocks"][1]["custom"]["roles"]["observer"] = json!(["read", SEE, VOTE]));
    assert!(go(&start, &change(&start, more, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let open_more = version(&|d| {
        d["blocks"][1]["custom"]["open_to_ais"] = json!([SEE, VOTE]);
        d["blocks"][2]["custom"]["how"]["member"] = json!({ SEE: "do", VOTE: "do" });
    });
    assert!(go(&start, &change(&start, open_more, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
}

#[test]
fn a_group_needs_no_setup() {
    let people = dids(&[&SAM, &DANA, &ERIN]);
    let mut document = group_agreement("Friday football", &people, "2027-01-05T09:00:00Z", "2027-02-04T09:00:00Z", &[("app:notes:pin".to_string(), "Pin a note for the group".to_string())]);
    assert_eq!(rules(&document).unwrap().0.says("app:notes:pin"), Some("Pin a note for the group"));
    // Each of them names their keys before anyone signs; until then it reads, and starts no team.
    assert!(found(&document, &signed(&document, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_err().contains("does not name the keys of everyone"));
    for seed in [&SAM, &DANA, &ERIN] {
        name_keys(&mut document, &did(seed), &keys_of(seed));
    }
    let start = found(&document, &signed(&document, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap();
    assert_eq!((&start.rules.pause.ais, start.rules.pause.tools.as_ref()), (&WhoMayPause::EveryPerson, Some(&WhoMayPause::EveryPerson)));
    assert_eq!(start.rules.title, "Friday football");
    let erin = start.membership(&did(&ERIN), T0).unwrap();
    assert_eq!((erin.roles.clone(), erin.app_may.clone()), (vec!["member".to_string()], vec!["app:notes:pin".to_string()]));
    assert_eq!((start.rules.added, start.rules.received, start.rules.when_ended, start.rules.keep_days), (Added::TeamKeepsAndCopy, Rights::Keep, Rights::Keep, None));
    assert_eq!(start.rules.if_someone_cannot_act, IfSomeoneCannotAct::TheOthers { days: 30 });
    // Anyone invites; the person joins by signing.
    let grown = go(&start, &change(&start, add(&NED, "member"), &ERIN, &[&ERIN, &NED], &NED)).unwrap();
    assert_eq!(grown.members.len(), 4);
    // Two together remove a third; one alone does not. Ending it takes everyone.
    assert!(go(&grown, &change(&grown, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    assert!(go(&grown, &change(&grown, Act::Remove { member: did(&NED) }, &SAM, &[&SAM, &DANA], &DANA)).is_ok());
    assert!(go(&grown, &change(&grown, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err().contains("3 of 4 signed"));
    // Anyone leaves by their own word; a group of one is still a group.
    let mut alone = group_agreement("Just me", &dids(&[&SAM]), "2027-01-05T09:00:00Z", "2027-02-04T09:00:00Z", &[]);
    name_keys(&mut alone, &did(&SAM), &keys_of(&SAM));
    assert!(found(&alone, &signed(&alone, &[&SAM]), &NoRecords).is_ok());
}

#[test]
fn what_someone_places_themselves_goes_after_their_own_removal() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let read_with = |entries: &[Entry], heads: &[Head]| read(&document, &records, entries, heads, &NoRecords, &|_| None).unwrap();
    // The same change, written over and over until its hash is the lower one.
    let lower_than = |other: &Entry, act: Act, by: &[u8; 32], signers: &[&[u8; 32]]| {
        (0..)
            .map(|n| {
                let at = T0 + 20_000 + n;
                let proposal = Proposal { team: start.team.clone(), act: named(&start, act.clone()), by: did(by), at, open_until: None, note: None, using: None, rests_on: None };
                let hash = proposal.hash();
                let signatures: Vec<Signature> = signers.iter().map(|seed| agree(&start, &proposal, seed, at + 1)).collect();
                let placed = placed_as(&hash, &signatures);
                Entry { proposal, signatures, previous: start.head.clone(), number: 1, placed: sign(by, &place_text(&start.team, &placed, &start.head, 1, &did(by), at + 2), at + 2) }
            })
            .find(|entry| entry.hash() < other.hash())
            .unwrap()
    };
    for out in [Act::Remove { member: did(&ERIN) }, Act::Suspend { member: did(&ERIN), agreement: String::new() }] {
        let gone = change(&start, out, &SAM, &[&SAM], &SAM);
        let left = lower_than(&gone, Act::Leave, &ERIN, &[&ERIN]);
        assert!(go(&start, &left).is_ok());
        for entries in [[gone.clone(), left.clone()], [left.clone(), gone.clone()]] {
            let record = read_with(&entries, &[]);
            assert_eq!((record.applied.len(), record.applied[0].hash.clone()), (1, gone.hash()));
            // One voice each: the same.
            let even = [vouch(&go(&start, &gone).unwrap(), &SAM), vouch(&go(&start, &left).unwrap(), &ERIN)];
            assert_eq!(read_with(&entries, &even).applied[0].hash, gone.hash());
        }
        // More people behind the leaving, and it stands.
        let more = [vouch(&go(&start, &left).unwrap(), &DANA)];
        assert_eq!(read_with(&[gone.clone(), left.clone()], &more).applied[0].hash, left.hash());
    }
    // Nor at the point before it: the change their removal follows stands.
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let read_with = |entries: &[Entry], heads: &[Head]| read(&document, &records, entries, heads, &NoRecords, &|_| None).unwrap();
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let one = go(&start, &invite).unwrap();
    let gone = change(&one, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
    let two = go(&one, &gone).unwrap();
    let left = change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN);
    let even = [vouch(&two, &SAM), vouch(&go(&start, &left).unwrap(), &ERIN)];
    let record = read_with(&[left.clone(), gone.clone(), invite.clone()], &even);
    assert_eq!(record.applied.iter().map(|a| a.hash.clone()).collect::<Vec<_>>(), [invite.hash(), gone.hash()]);
    // Without the removal, the leaving goes first as it did; nor does one
    // that does not hold there count.
    assert_eq!(read_with(&[left.clone(), invite.clone()], &even[1..]).applied[0].hash, left.hash());
    let mut forged = gone.clone();
    forged.signatures[0].signature[0] ^= 1;
    let both = [vouch(&one, &SAM), even[1].clone()];
    assert_eq!(read_with(&[left.clone(), invite.clone(), forged], &both).applied[0].hash, left.hash());
    // A removal nobody has vouched for yet does not put back a change somebody has.
    let bare = change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
    assert_eq!(read_with(&[left.clone(), bare], &even[1..]).applied[0].hash, left.hash());

    // Nor by placing, at that earlier point, a change others signed: only
    // the person the other way takes out has vouched for it.
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({}));
    let read_with = |entries: &[Entry], heads: &[Head]| read(&document, &records, entries, heads, &NoRecords, &|_| None).unwrap();
    let invite = change(&start, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM);
    let one = go(&start, &invite).unwrap();
    let ned = change(&one, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM);
    let two = go(&one, &ned).unwrap();
    let erin = change(&two, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
    let three = go(&two, &erin).unwrap();
    let (hash, at) = (ned.proposal.hash(), ned.placed.at);
    let moved = Entry { previous: start.head.clone(), number: 1, placed: sign(&ERIN, &place_text(&start.team, &hash, &start.head, 1, &did(&ERIN), at), at), ..ned.clone() };
    let heads = [vouch(&three, &SAM), vouch(&go(&start, &moved).expect("it holds there too"), &ERIN)];
    let record = read_with(&[moved.clone(), invite.clone(), ned.clone(), erin.clone()], &heads);
    assert_eq!(record.applied.iter().map(|a| a.hash.clone()).collect::<Vec<_>>(), [invite.hash(), ned.hash(), erin.hash()]);
    // With someone behind it who is not going, the removal goes first as before.
    let more = [heads.to_vec(), vec![vouch(&go(&start, &moved).unwrap(), &DANA), vouch(&one, &NED)]].concat();
    assert_eq!(read_with(&[moved.clone(), invite.clone(), ned.clone(), erin.clone()], &more).applied[0].hash, moved.hash());

    // A role taken from someone is the same as their place in the team.
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let given = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let one = go(&start, &given).unwrap();
    let taken = change(&one, Act::TakeRole { member: did(&ERIN), role: "editor".into() }, &SAM, &[&SAM], &SAM);
    let left = change(&one, Act::Leave, &ERIN, &[&ERIN], &ERIN);
    let record = read(&document, &records, &[given.clone(), left, taken.clone()], &[], &NoRecords, &|_| None).unwrap();
    assert_eq!(record.applied.last().unwrap().hash, taken.hash());

    // Hundreds of leavings written for one point are read in good time.
    let gone = change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
    let mut flood = vec![gone.clone()];
    for n in 0..400 {
        let at = T0 + 30_000 + n;
        let proposal = Proposal { team: start.team.clone(), act: Act::Leave, by: did(&ERIN), at, open_until: None, note: None, using: None, rests_on: None };
        let hash = proposal.hash();
        flood.push(Entry { proposal, signatures: vec![sign(&ERIN, &sign_text(&start.team, &hash, &did(&ERIN), at), at)], previous: start.head.clone(), number: 1, placed: sign(&ERIN, &place_text(&start.team, &hash, &start.head, 1, &did(&ERIN), at), at) });
    }
    let began = std::time::Instant::now();
    let record = read(&document, &records, &flood, &[], &NoRecords, &|_| None).unwrap();
    assert_eq!((record.applied[0].hash.clone(), record.set_aside.len()), (gone.hash(), 400));
    assert!(began.elapsed() < std::time::Duration::from_secs(60), "took {:?}", began.elapsed());

    // Each removes the other: neither goes after the other by this, and the lower hash goes first.
    let (document, records, three) = team(&[&SAM, &DANA, &MIA], &[], json!({}));
    let one = change(&three, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM, &MIA], &SAM);
    let other = change(&three, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA, &MIA], &DANA);
    let record = read(&document, &records, &[one.clone(), other.clone()], &[], &NoRecords, &|_| None).unwrap();
    assert_eq!(record.applied[0].hash, one.hash().min(other.hash()));
    // Someone else's removal is no reason to put a leaving after it.
    let (document, records, four) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({}));
    let ned = change(&four, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM);
    let erin = change(&four, Act::Leave, &ERIN, &[&ERIN], &ERIN);
    let record = read(&document, &records, &[ned.clone(), erin.clone()], &[], &NoRecords, &|_| None).unwrap();
    assert_eq!(record.applied[0].hash, ned.hash().min(erin.hash()));
}

fn vouch(state: &State, by: &[u8; 32]) -> Head {
    let at = T0 + DAY_MS + state.number;
    Head { team: state.team.clone(), number: state.number, head: state.head.clone(), signed: sign(by, &head_text(&state.team, state.number, &state.head, &did(by), at), at) }
}

#[test]
fn a_change_placed_late_loses_to_the_history_people_have_vouched_for() {
    // Three owners: of a pair, neither removes the other alone.
    let (document, records, start) = team(&[&SAM, &DANA, &MIA], &[&ERIN], json!({}));
    let read_with = |entries: &[Entry], heads: &[Head]| read(&document, &records, entries, heads, &NoRecords, &|_| None).unwrap();

    // The history: Sam invites Ned, then Ned is made an editor.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let one = go(&start, &invite).unwrap();
    let promote = change(&one, give(&NED, "editor"), &SAM, &[&SAM], &SAM);
    let two = go(&one, &promote).unwrap();
    // Much later Dana places a removal of Sam beside the first change. A removal
    // takes trust away, so by the rule alone it would go first and undo all of it.
    let late = change(&start, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA);
    let entries = [invite.clone(), promote.clone(), late.clone()];
    assert_eq!(read_with(&entries, &[]).applied[0].hash, late.hash(), "with nobody vouching, the rule decides");

    // Sam's, Erin's and Mia's devices have each said where the history stands.
    // A note for the second change vouches for the first as well.
    let heads = [vouch(&two, &SAM), vouch(&two, &ERIN), vouch(&one, &MIA)];
    let record = read_with(&entries, &heads);
    assert_eq!(record.applied.iter().map(|a| a.hash.clone()).collect::<Vec<_>>(), [invite.hash(), promote.hash()]);
    assert_eq!(record.set_aside.len(), 1);
    assert!(record.state.may_change(&did(&SAM)));
    // In any order of arrival.
    let reversed: Vec<Entry> = entries.iter().rev().cloned().collect();
    assert_eq!(read_with(&reversed, &heads).state, record.state);

    // Dana vouching for her own change is one voice against three; with one
    // more person behind her it is still fewer.
    let late_state = go(&start, &late).unwrap();
    assert_eq!(read_with(&entries, &[heads.to_vec(), vec![vouch(&late_state, &DANA)]].concat()).state, record.state);
    // Only as many people as stand behind the history could bring it back to the rule.
    let even = [vouch(&two, &SAM), vouch(&late_state, &DANA)];
    assert_eq!(read_with(&entries, &even).applied[0].hash, late.hash(), "one each: the rule decides, and the removal goes first");

    // What does not count: the same person twice, someone who was not in the
    // team at that point, a note that does not hold, a note for no known change.
    let twice = [vouch(&two, &SAM), vouch(&one, &SAM), vouch(&late_state, &DANA)];
    assert_eq!(read_with(&entries, &twice).applied[0].hash, late.hash());
    let outsider = [vouch(&two, &SAM), vouch(&late_state, &DANA), vouch(&late_state, &BOT)];
    assert_eq!(read_with(&entries, &outsider).applied[0].hash, late.hash());
    let joined_later = [vouch(&late_state, &DANA), vouch(&two, &NED)];
    assert_eq!(read_with(&entries, &joined_later).applied[0].hash, late.hash(), "Ned was not in the team where the two part");
    let mut forged = vouch(&late_state, &ERIN);
    forged.signed.at += 1;
    let mut nowhere = vouch(&late_state, &MIA);
    nowhere.head = "ab".repeat(32);
    assert_eq!(read_with(&entries, &[heads.to_vec(), vec![vouch(&late_state, &DANA), forged, nowhere]].concat()).state, record.state);
}

/// A change with its own time from the network, for a wait between two of them.
fn sealed_at(seals: &[(String, u64)]) -> impl Fn(&str) -> Option<u64> + '_ {
    move |hash| seals.iter().find(|(have, _)| have == hash).map(|(_, at)| *at)
}

#[test]
fn someone_who_cannot_act_is_replaced_by_each_of_the_choices() {
    // "Nothing happens" is not a choice: a team always has an owner.
    let silent = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": "nothing" }));
    let problems = rules(&silent).unwrap_err();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].to_string().contains("Someone can always change it, so say who takes over"), "{}", problems[0]);

    // Choice 1: the other owners, after 30 days by the network's time.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() }, &DANA, &[&DANA], &DANA);
    let waiting = go(&start, &begin).unwrap();
    assert_eq!(waiting.replacing.len(), 1);
    assert!(waiting.may_change(&did(&SAM)), "nothing changes while the wait runs");
    // Beginning it is counted as removing Sam is: not by someone who may not remove, not by Sam, once.
    assert!(go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("counted as removing them is"));
    assert!(go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("0 of 1"));
    assert!(go(&waiting, &change(&waiting, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("already begun"));

    let start_hash = begin.proposal.hash();
    let finish = change(&waiting, Act::ReplaceFinish { start: start_hash.clone() }, &DANA, &[&DANA], &DANA);
    let began = T0 + DAY_MS;
    // With no seals found, or too soon, it does not apply. The records' own times are not asked.
    assert!(apply(&waiting, &finish, &NoRecords, &|_| None).unwrap_err().contains("one of those times has not been found"));
    let soon = [(begin.hash(), began), (finish.hash(), began + 29 * DAY_MS)];
    assert!(apply(&waiting, &finish, &NoRecords, &sealed_at(&soon)).unwrap_err().contains("not over"));
    let later = [(begin.hash(), began), (finish.hash(), began + 30 * DAY_MS)];
    let replaced = apply(&waiting, &finish, &NoRecords, &sealed_at(&later)).unwrap();
    // Sam stays in the team, marked away: his role in name, counted in nothing.
    assert_eq!(roles_of(&replaced), {
        let mut want = vec![(did(&DANA), "owner".to_string()), (did(&ERIN), "member+owner".to_string()), (did(&SAM), "owner".to_string())];
        want.sort();
        want
    });
    assert!(replaced.replacing.is_empty());
    assert!(replaced.member(&did(&SAM)).unwrap().away.is_some() && !replaced.may_change(&did(&SAM)) && replaced.holders(May::ChangeAgreement).len() == 2);
    assert!(replaced.membership(&did(&SAM), T0).unwrap().may.iter().all(|may| !COUNTED.contains(may)));
    // Away, he proposes nothing and his signature counts for nothing, until he says he is back: one act of his own.
    assert!(go(&replaced, &change(&replaced, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err().contains("marked away"));
    assert!(go(&replaced, &change(&replaced, Act::Back, &DANA, &[&DANA], &DANA)).unwrap_err().contains("not marked away"));
    let back = go(&replaced, &change(&replaced, Act::Back, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(back.member(&did(&SAM)).unwrap().away.is_none() && back.may_change(&did(&SAM)) && back.holders(May::ChangeAgreement).len() == 3);
    assert!(go(&back, &change(&back, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).is_ok());
    // Whoever is left does not remove him alone while he is away: he is still one of the pair.
    assert!(go(&replaced, &change(&replaced, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).is_ok(), "three owners with Erin: the two present remove by their count");
    assert!(replaced.membership(&did(&SAM), T0).unwrap().away);
    // He can also leave while away.
    assert!(go(&replaced, &change(&replaced, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap().member(&did(&SAM)).is_none());

    // The owner in question cancels it by acting, and nobody else can.
    assert!(go(&waiting, &change(&waiting, Act::ReplaceCancel { start: start_hash.clone() }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("person in question"));
    let cancelled = go(&waiting, &change(&waiting, Act::ReplaceCancel { start: start_hash.clone() }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(cancelled.replacing.is_empty() && cancelled.may_change(&did(&SAM)));
    let finish_after_cancel = change(&cancelled, Act::ReplaceFinish { start: start_hash }, &DANA, &[&DANA], &DANA);
    assert!(go(&cancelled, &finish_after_cancel).unwrap_err().contains("No such wait"));

    // Choice 2: a named person, who is not in the team, takes over a team with one owner.
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({ "if_someone_cannot_act": { "named": did(&NED), "phrase_key": phrase_key(&NED), "after_days": 7 } }));
    assert!(go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("names begins this"));
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &NED, &[&NED], &NED);
    let waiting = go(&start, &begin).unwrap();
    assert_eq!(waiting.replacing[0].takes, Some(did(&NED)));
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &NED, &[&NED], &NED);
    let seals = [(begin.hash(), began), (finish.hash(), began + 7 * DAY_MS)];
    let taken = apply(&waiting, &finish, &NoRecords, &sealed_at(&seals)).unwrap();
    assert!(taken.may_change(&did(&NED)) && taken.member(&did(&SAM)).is_some_and(|sam| sam.away.is_some()) && !taken.may_change(&did(&SAM)) && taken.member(&did(&ERIN)).is_some());
    // The named person can do nothing else in the team before that.
    assert!(go(&start, &change(&start, add(&MIA, "member"), &NED, &[&NED, &MIA], &NED)).unwrap_err().contains("not in the team"));
}

#[test]
fn a_membership_shown_to_a_website_is_good_for_a_day() {
    let (_, _, state) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let now = T0 + 5 * DAY_MS;
    let head = |state: &State, by: &[u8; 32], at: u64| Head { team: state.team.clone(), number: state.number, head: state.head.clone(), signed: sign(by, &head_text(&state.team, state.number, &state.head, &did(by), at), at) };

    // Erin shows the history with a head Sam's device signed an hour ago.
    let shown = check_shown(&state, &did(&ERIN), &head(&state, &SAM, now - 3_600_000), now, &NoRecords).unwrap();
    assert_eq!((shown.roles.clone(), shown.may.clone()), (vec!["member".to_string()], vec![May::Read, May::Contribute]));
    // Not her own word for it, not an outsider's, not a stale or a future one.
    assert!(check_shown(&state, &did(&ERIN), &head(&state, &ERIN, now), now, &NoRecords).unwrap_err().contains("another person"));
    assert!(check_shown(&state, &did(&ERIN), &head(&state, &NED, now), now, &NoRecords).unwrap_err().contains("another person"));
    assert!(check_shown(&state, &did(&ERIN), &head(&state, &SAM, now - 2 * DAY_MS), now, &NoRecords).unwrap_err().contains("more than a day ago"));
    assert!(check_shown(&state, &did(&ERIN), &head(&state, &SAM, now + DAY_MS), now, &NoRecords).unwrap_err().contains("future"));
    let mut forged = head(&state, &SAM, now);
    forged.signed.at -= 1;
    assert!(check_shown(&state, &did(&ERIN), &forged, now, &NoRecords).unwrap_err().contains("does not hold"));
    assert!(check_shown(&state, &did(&NED), &head(&state, &SAM, now), now, &NoRecords).unwrap_err().contains("not a member"));

    // After Erin is removed, a head for the new history does not vouch for the old one she holds.
    let removed = go(&state, &change(&state, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(check_shown(&state, &did(&ERIN), &head(&removed, &SAM, now), now, &NoRecords).unwrap_err().contains("another point"));
    assert!(check_shown(&removed, &did(&ERIN), &head(&removed, &SAM, now), now, &NoRecords).unwrap_err().contains("not a member"));

    // A team of one person vouches for itself.
    let (_, _, alone) = team(&[&SAM], &[], json!({}));
    assert!(check_shown(&alone, &did(&SAM), &head(&alone, &SAM, now), now, &NoRecords).is_ok());
}

#[test]
fn a_team_signs_an_agreement_by_its_own_rule() {
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({ "needed": { "sign": 2 } }));
    // An agreement between the team and Mia.
    let document = json!({
        "format": "flowsta.agreement.v1",
        "title": "Office lease",
        "made_by": did(&MIA),
        "made_at": "2027-01-05T09:00:00Z",
        "open_until": "2027-02-04T09:00:00Z",
        "blocks": [
            { "block": "parties", "roles": { "tenant": [{ "team": start.team }], "landlord": [did(&MIA)] } },
            { "block": "clause", "text": "Acme rents the first floor." }
        ]
    });
    let lease = format::check(&document).unwrap();
    let record_of = |seed: &[u8; 32], act: format::Act, for_team: bool, at: u64| {
        let signer = did(seed);
        let party = if for_team { format!("team:{}", start.team) } else { signer.clone() };
        let mut signed = format::Signed { act, party, signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
        signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&lease.hash).as_bytes()).to_bytes().to_vec();
        format::check_signed(&lease, &signed.to_value(), &NoRecords).expect("the record holds")
    };
    let record = |seed: &[u8; 32], for_team: bool, at: u64| record_of(seed, format::Act::Sign, for_team, at);
    // On the agreement: Mia, who made it, and one record a member made for the team.
    let on_lease = [record_of(&MIA, format::Act::Made, false, T0 + 500), record(&MIA, false, T0 + 1000), record(&SAM, true, T0 + 2000)];
    let stands = |state: &State| format::standing(&lease, &on_lease, T0 + DAY_MS, &signs_for_team(state, &lease.hash));
    let signing = || Act::SignFor { agreement: lease.hash.clone(), does: format::Act::Sign };

    // A member's record on the agreement is not the team signing.
    assert_eq!(stands(&start).state, format::State::PartlySigned);
    // One owner is not the team; a member whose role may not sign adds nothing.
    assert!(go(&start, &change(&start, signing(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2"));
    assert!(go(&start, &change(&start, signing(), &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("1 of 2"));
    // Two of the three owners are.
    let entry = change(&start, signing(), &SAM, &[&SAM, &ERIN], &ERIN);
    let signed = go(&start, &entry).unwrap();
    assert_eq!(stands(&signed).state, format::State::InForce);
    assert_eq!(stands(&signed).complete_at, Some(entry.signatures[1].at), "the team signed when its second owner did");
    assert!(go(&signed, &change(&signed, signing(), &DANA, &[&DANA, &SAM], &DANA)).unwrap_err().contains("already done this"));
    // It is about that agreement only.
    assert_eq!(format::standing(&lease, &on_lease, T0 + DAY_MS, &signs_for_team(&signed, &"ab".repeat(32))).state, format::State::PartlySigned);

    // The team's signature outlasts the people who made it.
    let erin_gone = go(&signed, &change(&signed, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(stands(&erin_gone).state, format::State::InForce);
    // And someone who has been removed cannot sign for the team, whatever date they write.
    let removed_first = go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    let mut late = change(&removed_first, signing(), &SAM, &[&SAM, &ERIN], &SAM);
    late.signatures[1] = sign(&ERIN, &sign_text(&start.team, &late.proposal.hash(), &did(&ERIN), late.proposal.at), late.proposal.at);
    assert!(go(&removed_first, &late).unwrap_err().contains("1 of 2"));
    assert_eq!(stands(&removed_first).state, format::State::PartlySigned);
    // An AI never signs for a team.
    let with_bot = go(&start, &change(&start, add_ai(&SAM, "member"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(go(&with_bot, &change(&with_bot, signing(), &BOT, &[&BOT, &SAM], &SAM)).unwrap_err().contains("An AI"));
}

#[test]
fn a_change_can_be_taken_back_until_it_is_in_the_history() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    // Sam invites Ned, then sees it is the wrong Ned.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    let take_back = |by: &[u8; 32]| change(&start, Act::TakeBack { proposal: invite.proposal.hash() }, by, &[by], by);
    let taken = go(&start, &take_back(&SAM)).unwrap();
    let mut accepted = invite.clone();
    accepted.previous = taken.head.clone();
    accepted.number = 2;
    accepted.placed = sign(&NED, &place_text(&start.team, &invite.placed_as(), &taken.head, 2, &did(&NED), accepted.placed.at), accepted.placed.at);
    assert!(go(&taken, &accepted).unwrap_err().contains("took it back"));
    // A fresh invite to the same person is another proposal, and works.
    assert!(go(&taken, &change(&taken, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED)).is_ok());

    // Only whoever proposed it takes it back: Dana's does nothing to Sam's invite.
    let by_dana = go(&start, &take_back(&DANA)).unwrap();
    let mut still = invite.clone();
    still.previous = by_dana.head.clone();
    still.number = 2;
    still.placed = sign(&NED, &place_text(&start.team, &invite.placed_as(), &by_dana.head, 2, &did(&NED), still.placed.at), still.placed.at);
    assert!(go(&by_dana, &still).is_ok());

    // Once a change is in the history it is undone by a new change, not taken back.
    let joined = go(&start, &invite).unwrap();
    let too_late = change(&joined, Act::TakeBack { proposal: invite.proposal.hash() }, &SAM, &[&SAM], &SAM);
    assert!(go(&joined, &too_late).unwrap_err().contains("already in the team's history"));

    // Taken back and accepted at the same moment: it is taken back, whichever is read first.
    for entries in [vec![invite.clone(), take_back(&SAM)], vec![take_back(&SAM), invite.clone()]] {
        let record = read(&document, &records, &entries, &[], &NoRecords, &|_| None).unwrap();
        assert!(record.state.member(&did(&NED)).is_none());
        assert_eq!((record.applied.len(), record.set_aside.len()), (1, 1));
    }
}

#[test]
fn an_owner_saying_they_can_act_is_not_beaten_by_a_change_placed_beside_it() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &DANA, &[&DANA], &DANA);
    let waiting = go(&start, &begin).unwrap();
    let cancel = change(&waiting, Act::ReplaceCancel { start: begin.proposal.hash() }, &SAM, &[&SAM], &SAM);
    // Dana, who began the wait, places other changes at the same point,
    // as many as it takes for one to sort before the cancel by its hash.
    let mut lower = 0;
    for n in 0..24u8 {
        let beside = change(&waiting, Act::TakeBack { proposal: format!("{n:064x}") }, &DANA, &[&DANA], &DANA);
        lower += usize::from(beside.hash() < cancel.hash());
        for entries in [vec![begin.clone(), cancel.clone(), beside.clone()], vec![begin.clone(), beside.clone(), cancel.clone()]] {
            let record = read(&document, &records, &entries, &[], &NoRecords, &|_| None).unwrap();
            assert!(record.state.replacing.is_empty(), "the wait is cancelled");
            assert_eq!(record.applied.last().map(|applied| applied.hash.clone()), Some(cancel.hash()));
        }
    }
    assert!(lower > 0, "some of them would have gone first by their hash");
}

#[test]
fn a_change_that_rests_on_the_networks_time_is_not_pushed_aside_by_one_made_meanwhile() {
    // Three owners: of a pair, neither removes the other alone.
    let (document, records, start) = team(&[&SAM, &DANA, &MIA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &DANA, &[&DANA], &DANA);
    let waiting = go(&start, &begin).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &DANA, &[&DANA], &DANA);
    let times = [(begin.hash(), T0), (finish.hash(), T0 + 31 * DAY_MS)];
    // Erin places other changes at the same point, some of which would
    // sort first by their hash, and all of which take trust away.
    let mut lower = 0;
    for n in 0..24u8 {
        let beside = change(&waiting, Act::TakeBack { proposal: format!("{n:064x}") }, &ERIN, &[&ERIN], &ERIN);
        lower += usize::from(beside.hash() < finish.hash());
        for entries in [vec![begin.clone(), finish.clone(), beside.clone()], vec![begin.clone(), beside.clone(), finish.clone()]] {
            let record = read(&document, &records, &entries, &[], &NoRecords, &sealed_at(&times)).unwrap();
            assert_eq!(record.applied.last().map(|applied| applied.hash.clone()), Some(finish.hash()));
            assert!(record.state.member(&did(&SAM)).is_some_and(|sam| sam.away.is_some()) && record.set_aside.len() == 1);
        }
    }
    assert!(lower > 0, "some of them would have gone first by their hash");
    // The owner saying they can act still goes before the end of the wait.
    let cancel = change(&waiting, Act::ReplaceCancel { start: begin.proposal.hash() }, &SAM, &[&SAM], &SAM);
    let record = read(&document, &records, &[begin.clone(), finish.clone(), cancel.clone()], &[], &NoRecords, &sealed_at(&times)).unwrap();
    assert!(record.state.replacing.is_empty() && record.state.may_change(&did(&SAM)));
    // Someone removed at the same point goes first, even when they vouch
    // for the end of the wait themselves: Dana, on the way out, does not
    // get the replacement through.
    let removal = change(&waiting, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM], &SAM);
    let at = T0 + 40 * DAY_MS;
    let note = |by: &[u8; 32], of: &Entry| Head { team: start.team.clone(), number: 2, head: of.hash(), signed: sign(by, &head_text(&start.team, 2, &of.hash(), &did(by), at), at) };
    for heads in [vec![], vec![note(&DANA, &finish), note(&SAM, &removal)]] {
        let record = read(&document, &records, &[begin.clone(), finish.clone(), removal.clone()], &heads, &NoRecords, &sealed_at(&times)).unwrap();
        assert_eq!(record.applied.last().map(|applied| applied.hash.clone()), Some(removal.hash()));
        assert!(record.state.member(&did(&DANA)).is_none() && record.state.may_change(&did(&SAM)));
    }
    // A note for the other change still outweighs it: what people's
    // devices have vouched for is not undone by a time found later.
    let beside = change(&waiting, Act::TakeBack { proposal: "ab".repeat(32) }, &ERIN, &[&ERIN], &ERIN);
    let at = T0 + 40 * DAY_MS;
    let vouch = Head { team: start.team.clone(), number: 2, head: beside.hash(), signed: sign(&ERIN, &head_text(&start.team, 2, &beside.hash(), &did(&ERIN), at), at) };
    let record = read(&document, &records, &[begin.clone(), finish.clone(), beside.clone()], &[vouch], &NoRecords, &sealed_at(&times)).unwrap();
    assert_eq!(record.applied.last().map(|applied| applied.hash.clone()), Some(beside.hash()));
}

#[test]
fn a_change_reads_back_as_it_was_written() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let acts = [
        add(&NED, "member"),
        add_ai(&ERIN, "member"),
        add_team_ai("editor", "member"),
        Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["member".into(), "editor".into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() },
        Act::Remove { member: did(&ERIN) },
        Act::Leave,
        give(&ERIN, "editor"),
        take(&ERIN, "editor"),
        Act::ChangeAgreement { stage: None, document: agreement(&[&SAM], &[&ERIN], json!({})) },
        Act::EndTeam,
        Act::PauseAi { ai: did(&BOT) },
        Act::ResumeAi { ai: did(&BOT), since: String::new() },
        Act::PauseTool { tool: "app:your-own-ai:gcloud".into() },
        Act::ResumeTool { tool: "app:your-own-ai".into(), since: String::new() },
        Act::RenewAi { ai: did(&BOT), until: T0 + DAY_MS, agreement: String::new() },
        Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() },
        Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() },
        Act::ReplaceCancel { start: "ab".repeat(32) },
        Act::ReplaceFinish { start: "ab".repeat(32) },
        Act::TakeBack { proposal: "ab".repeat(32) },
        Act::SignFor { agreement: "ab".repeat(32), does: format::Act::Decline },
    ];
    for act in acts {
        let mut entry = change(&start, act, &SAM, &[&SAM], &SAM);
        entry.proposal.open_until = Some(T0 + 30 * DAY_MS);
        entry.proposal.note = Some("Why this change.".into());
        entry.proposal.using = Some("Acme Admin Tool".into());
        entry.proposal.rests_on = Some("the vote that closed on 12 March".into());
        let text = serde_json::to_string(&entry.to_value()).unwrap();
        let back = Entry::from_value(&serde_json::from_str(&text).unwrap()).unwrap();
        assert_eq!(back, entry);
        assert_eq!(back.proposal.hash(), entry.proposal.hash());
        assert_eq!(back.hash(), entry.hash());
    }
    // Nothing the format does not have is carried, so a proposal that reads has one hash.
    let good = change(&start, add(&NED, "member"), &SAM, &[&SAM], &SAM).proposal.to_value();
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut changed = good.clone();
        edit(&mut changed);
        assert!(Proposal::from_value(&changed).is_err(), "{changed}");
    };
    refused(&|v| v["extra"] = json!(1));
    refused(&|v| v["change"]["extra"] = json!(1));
    refused(&|v| v["change"]["act"] = json!("promote"));
    refused(&|v| v["change"]["kind"] = json!("robot"));
    refused(&|v| v["change"]["member"] = json!("dana"));
    refused(&|v| v["change"]["role"] = json!("member"));
    refused(&|v| v["change"]["roles"] = json!("member"));
    refused(&|v| v["change"]["roles"] = json!(["member", ""]));
    refused(&|v| v["change"]["answers_to_role"] = json!(""));
    refused(&|v| v["team"] = json!("short"));
    refused(&|v| v["format"] = json!("flowsta.team-change.v2"));
    refused(&|v| v["note"] = json!("a\u{202e}b"));
    refused(&|v| v["open_until"] = Value::Null);
    refused(&|v| v["using"] = json!("two\nlines"));
    refused(&|v| v["rests_on"] = json!(7));
    // A team does not make or withdraw an agreement: its maker is a person.
    let mut for_team = change(&start, Act::SignFor { agreement: "ab".repeat(32), does: format::Act::Sign }, &SAM, &[&SAM], &SAM).proposal.to_value();
    for_team["change"]["does"] = json!("withdraw");
    assert!(Proposal::from_value(&for_team).is_err());
    // The three kinds of signature can never be taken for each other.
    let (team, hash) = ("ab".repeat(32), "cd".repeat(32));
    let texts = [sign_text(&team, &hash, "x", 1), place_text(&team, &hash, &team, 1, "x", 1), head_text(&team, 1, &hash, "x", 1)];
    assert!(texts[0].starts_with(SIGN_LABEL) && texts[1].starts_with(PLACE_LABEL) && texts[2].starts_with(HEAD_LABEL));
    assert!(texts[0] != texts[1] && texts[1] != texts[2]);
}

#[test]
fn a_role_can_be_held_for_a_time() {
    let with_terms = |owners: &[&[u8; 32]], members: &[&[u8; 32]], who_may: Value, terms: Value| {
        let mut document = agreement(owners, members, who_may);
        document["blocks"][1]["custom"]["terms"] = terms;
        let records = signed(&document, &[owners, members].concat());
        let state = found(&document, &records, &NoRecords).expect("the team is founded");
        (document, state)
    };
    let renew = |member: &[u8; 32], role: &str| Act::RenewRole { member: did(member), role: role.into(), agreement: String::new() };
    let end = |member: &[u8; 32], role: &str| Act::EndTerm { member: did(member), role: role.into(), agreement: String::new() };
    let until = T0 + 200 * DAY_MS;
    let (document, start) = with_terms(&[&SAM, &NED], &[&DANA], json!({}), json!({ "editor": { "days": 365 }, "member": { "until": until } }));
    assert_eq!(start.rules.term("editor"), Some(Term { length: TermLength::Days(365), lapses: false }));
    assert_eq!(start.rules.term("member"), Some(Term { length: TermLength::Until(until), lapses: false }));
    assert_eq!(start.rules.term("owner"), None);
    // Written out and read again, the terms are the same.
    {
        let mut again = document.clone();
        for (at, block) in start.rules.blocks(&|_, _| "As set out here.".into()).into_iter().enumerate() {
            again["blocks"][at + 1] = block;
        }
        assert_eq!(crate::rules::rules(&again).unwrap().0.terms, start.rules.terms);
    }
    // A role held from the start is held since the team's own id; a date holds whenever it was given.
    assert!(start.held.iter().any(|held| held.member == did(&DANA) && held.role == "member" && held.entry == start.team));
    assert_eq!(start.term_ends(&did(&DANA), "member", &|_| None), Some(until));
    assert_eq!(start.term_ends(&did(&SAM), "owner", &|_| Some(T0)), None, "a role with no term never ends");
    // A role held until a date is not renewed: the date is in the agreement.
    assert!(go(&start, &change(&start, renew(&DANA, "member"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("Change the date in the agreement"));
    // Held from the start, a term in days runs from the time given for the team's id, and has no end that reads without one.
    {
        let (_, founded) = with_terms(&[&SAM], &[&DANA], json!({}), json!({ "member": { "days": 10 } }));
        let seals = vec![(founded.team.clone(), T0)];
        assert_eq!(founded.term_ends(&did(&DANA), "member", &sealed_at(&seals)), Some(T0 + 10 * DAY_MS));
        assert_eq!(founded.term_ends(&did(&DANA), "member", &|_| None), None);
        assert_eq!(founded.term_ends(&did(&DANA), "member", &|_| Some(u64::MAX)), Some(u64::MAX), "a time out of range never wraps round to the past");
    }
    // A term in days is counted from the network's time for the change that gave the role.
    let giving = change(&start, give(&DANA, "editor"), &SAM, &[&SAM], &SAM);
    let given = go(&start, &giving).unwrap();
    let seals = vec![(giving.hash(), T0 + 5 * DAY_MS)];
    assert_eq!(given.term_ends(&did(&DANA), "editor", &sealed_at(&seals)), Some(T0 + 370 * DAY_MS));
    assert_eq!(given.term_ends(&did(&DANA), "editor", &|_| None), None, "not known until that time is found");
    // Once it has ended she keeps the role: nothing takes it, and nothing can be placed to take it.
    let late = |entry: &Entry| vec![(giving.hash(), T0 + 5 * DAY_MS), (entry.hash(), T0 + 900 * DAY_MS)];
    let ending = change(&given, end(&DANA, "editor"), &NED, &[&NED], &NED);
    assert!(apply(&given, &ending, &NoRecords, &sealed_at(&late(&ending))).unwrap_err().contains("does not say that role ends by itself"));
    assert!(given.member(&did(&DANA)).unwrap().roles.contains(&"editor".to_string()));
    // It is renewed by those who could give it, never by its holder; then it runs from the renewal.
    let own = go(&given, &change(&given, renew(&DANA, "editor"), &DANA, &[&DANA], &DANA)).unwrap_err();
    assert!(own.contains("not by the person who holds it"), "{own}");
    let renewing = change(&given, renew(&DANA, "editor"), &SAM, &[&SAM], &SAM);
    let renewed = go(&given, &renewing).unwrap();
    let seals = vec![(giving.hash(), T0 + 5 * DAY_MS), (renewing.hash(), T0 + 400 * DAY_MS)];
    assert_eq!(renewed.term_ends(&did(&DANA), "editor", &sealed_at(&seals)), Some(T0 + 765 * DAY_MS));
    assert_eq!(renewed.term_ends(&did(&DANA), "member", &sealed_at(&seals)), Some(until), "her other role is untouched");
    assert!(go(&given, &change(&given, renew(&SAM, "owner"), &NED, &[&NED], &NED)).unwrap_err().contains("nothing to renew"));
    assert!(go(&given, &change(&given, renew(&NED, "editor"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("do not hold that role"));
    // Under another version of the agreement it is proposed again.
    let stale = Act::RenewRole { member: did(&DANA), role: "editor".into(), agreement: "0".repeat(64) };
    assert!(go(&given, &change(&given, stale, &SAM, &[&SAM], &SAM)).unwrap_err().contains("agreement changed"));
    // A role taken away is forgotten; given again, it is held from the new giving.
    let taken = go(&given, &change(&given, take(&DANA, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(!taken.held.iter().any(|held| held.member == did(&DANA) && held.role == "editor"));
    let again = change(&taken, give(&DANA, "editor"), &SAM, &[&SAM], &SAM);
    assert!(go(&taken, &again).unwrap().held.iter().any(|held| held.member == did(&DANA) && held.role == "editor" && held.entry == again.hash()));

    // A new version that changes a role's term: the role is held under the new term from that change on.
    {
        let (document, start) = with_terms(&[&SAM], &[&DANA], json!({ "needed": { "change_agreement": 1 } }), json!({ "member": { "days": 365 } }));
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        next["blocks"][1]["custom"]["terms"] = json!({ "member": { "days": 30 } });
        let changing = change(&start, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM], &SAM);
        let changed = go(&start, &changing).unwrap();
        assert!(changed.held.iter().any(|held| held.member == did(&DANA) && held.role == "member" && held.entry == changing.hash()));
        assert!(changed.held.iter().any(|held| held.member == did(&SAM) && held.role == "owner" && held.entry == start.team), "a role whose term did not change is held as before");
    }
    // Stating a term, changing it or taking it out is never a change that only takes powers away.
    {
        let (document, loose) = with_terms(&[&SAM, &NED], &[&DANA], json!({ "needed": { "tighten": 1 } }), json!({ "editor": { "days": 365 } }));
        for terms in [json!({ "editor": { "days": 30 } }), json!({ "editor": { "days": 3000 } }), json!({ "editor": { "days": 365, "at_end": "lapses" } }), json!({ "editor": { "days": 365 }, "member": { "days": 10 } }), json!({})] {
            let mut next = document.clone();
            next["replaces"] = json!(loose.rules.hash);
            without_keys(&mut next);
            next["blocks"][1]["custom"]["terms"] = terms.clone();
            assert!(go(&loose, &change(&loose, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"), "{terms}");
        }
    }
    // Where changes are shown to the team first, a renewal is too.
    {
        let (_, shows) = with_terms(&[&SAM, &NED], &[&DANA], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }), json!({ "member": { "days": 365 } }));
        let act = named(&shows, renew(&DANA, "member"));
        let entry = change(&shows, act.clone(), &SAM, &[&SAM], &SAM);
        assert_eq!(shows.showing(&act, &entry.proposal.hash(), &[did(&SAM)]), Showing::NotShown);
    }

    // A role the agreement says lapses is taken from its holder once its time has ended, by a change anyone places.
    let (_, start) = with_terms(&[&SAM], &[&DANA, &ERIN], json!({}), json!({ "editor": { "days": 30, "at_end": "lapses" } }));
    assert_eq!(start.rules.term("editor"), Some(Term { length: TermLength::Days(30), lapses: true }));
    let giving = change(&start, give(&DANA, "editor"), &SAM, &[&SAM], &SAM);
    let given = go(&start, &giving).unwrap();
    let ending = change(&given, end(&DANA, "editor"), &ERIN, &[&ERIN], &ERIN);
    let at = |now: u64| vec![(giving.hash(), T0), (ending.hash(), now)];
    assert!(apply(&given, &ending, &NoRecords, &|_| None).unwrap_err().contains("has not been found"));
    let only_now = vec![(ending.hash(), T0 + 90 * DAY_MS)];
    assert!(apply(&given, &ending, &NoRecords, &sealed_at(&only_now)).unwrap_err().contains("gave the role has not been found"));
    assert!(apply(&given, &ending, &NoRecords, &sealed_at(&at(T0 + 30 * DAY_MS - 1))).unwrap_err().contains("has not ended"));
    let ended = apply(&given, &ending, &NoRecords, &sealed_at(&at(T0 + 30 * DAY_MS))).unwrap();
    assert_eq!(ended.member(&did(&DANA)).unwrap().roles, ["member"]);
    assert!(!ended.held.iter().any(|held| held.member == did(&DANA) && held.role == "editor"));
    assert_eq!(ended.asks_from, ending.hash(), "what was asked of her before is asked again");
    // Nobody ends a role its holder does not hold, or one under another version.
    assert!(go(&given, &change(&given, end(&ERIN, "editor"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("do not hold that role"));
    let stale = Act::EndTerm { member: did(&DANA), role: "editor".into(), agreement: "0".repeat(64) };
    assert!(go(&given, &change(&given, stale, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("another version"));
    // Someone who is not in the team places nothing.
    let outside = apply(&given, &change(&given, end(&DANA, "editor"), &NED, &[&NED], &NED), &NoRecords, &sealed_at(&at(T0 + 90 * DAY_MS))).unwrap_err();
    assert!(!outside.contains("has not ended") && !outside.contains("not been found"), "{outside}");
    // Nobody keeps such a role by giving up their others: an only role is never taken that way.
    let dodge = go(&given, &change(&given, take(&DANA, "member"), &DANA, &[&DANA], &DANA)).unwrap_err();
    assert!(dodge.contains("ends by itself"), "{dodge}");
    assert!(go(&given, &change(&given, take(&DANA, "editor"), &DANA, &[&DANA], &DANA)).is_ok(), "the role with the term is given up freely");
    // A role ending and a renewal placed at the same point: the ending is read first.
    assert!(end(&DANA, "editor").reduces_trust() && !renew(&DANA, "editor").reduces_trust());
    // Their only role stays with them, marked as ended, whatever the date.
    let joining = change(&given, add(&NED, "editor"), &SAM, &[&SAM, &NED], &SAM);
    let joined = go(&given, &joining).unwrap();
    let last = change(&joined, end(&NED, "editor"), &ERIN, &[&ERIN], &ERIN);
    let seals = vec![(joining.hash(), T0), (last.hash(), T0 + 90 * DAY_MS)];
    assert!(apply(&joined, &last, &NoRecords, &sealed_at(&seals)).unwrap_err().contains("only role they hold"));

    // What does not read as a term, each said in words; and a role that ends by itself is never the only one that keeps the team going.
    let base = agreement(&[&SAM], &[&DANA], json!({}));
    let refused = |terms: Value| {
        let mut document = base.clone();
        document["blocks"][1]["custom"]["terms"] = terms;
        crate::rules::rules(&document).err().map(|problems| problems.iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" ")).unwrap_or_default()
    };
    assert!(refused(json!({ "treasurer": { "days": 30 } })).contains("names a role the agreement does not have"));
    for wrong in [json!({ "member": { "days": 0 } }), json!({ "member": { "days": 4000 } }), json!({ "member": { "days": 30, "until": T0 } }), json!({ "member": {} }), json!({ "member": { "days": 30, "at_end": "vanishes" } }), json!({ "member": { "days": 30, "more": 1 } }), json!({ "member": 30 }), json!([])] {
        assert!(refused(wrong.clone()).contains("must be"), "{wrong}");
    }
    assert!(refused(json!({ "owner": { "days": 30, "at_end": "lapses" } })).contains("cannot be \"lapses\""));
    assert_eq!(refused(json!({ "owner": { "days": 30 } })), "", "kept and marked, it can be the only such role");
    assert_eq!(refused(json!({ "member": { "days": 30, "at_end": "stays" }, "editor": { "until": T0, "at_end": "lapses" } })), "");
    // A date is in milliseconds, and one a page's numbers can hold.
    for wrong in [json!(5), json!(1_799_139_600u64), json!(1u64 << 53)] {
        assert!(refused(json!({ "member": { "until": wrong } })).contains("must be"), "{wrong}");
    }
}

#[test]
fn a_team_can_count_a_change_of_its_name_by_a_number_of_its_own() {
    let next = |document: &Value, state: &State, by: &[u8; 32], edit: &dyn Fn(&mut Value)| {
        let mut next = document.clone();
        next["replaces"] = json!(state.rules.hash);
        without_keys(&mut next);
        next["made_by"] = json!(did(by));
        next["made_at"] = json!("2027-03-01T09:00:00Z");
        next.as_object_mut().unwrap().remove("open_until");
        edit(&mut next);
        Act::ChangeAgreement { stage: None, document: next }
    };
    let title = |next: &mut Value| next["title"] = json!("Acme Ltd");
    // Nothing stated: a new name is a change to the agreement like any other.
    let (document, _, plain) = team(&[&SAM, &NED], &[&DANA], json!({}));
    assert_eq!(plain.rules.needed_to_name(), None);
    assert!(go(&plain, &change(&plain, next(&document, &plain, &SAM, &title), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    // Stated: one of the two who may change the agreement renames it alone.
    let (document, _, start) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "name": 1 } }));
    assert_eq!(start.rules.needed_to_name(), Some(flowsta_agreements::Needed::Count(1)));
    let renamed = next(&document, &start, &SAM, &title);
    let progress = start.progress(&renamed, &[]);
    assert_eq!((progress.needed, progress.could_sign.clone()), (1, vec![did(&SAM), did(&NED)]));
    let changed = go(&start, &change(&start, renamed, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!((changed.rules.title.as_str(), changed.rules.needed_to_name()), ("Acme Ltd", Some(flowsta_agreements::Needed::Count(1))));
    // What it calls itself is counted the same way, added, changed or taken out.
    let calls = |next: &mut Value| next["blocks"][1]["custom"]["is"] = json!("a cooperative");
    let called = go(&start, &change(&start, next(&document, &start, &NED, &calls), &NED, &[&NED], &NED)).unwrap();
    assert_eq!(called.rules.is_a.as_deref(), Some("a cooperative"));
    let with_word = match &change(&start, next(&document, &start, &NED, &calls), &NED, &[&NED], &NED).proposal.act {
        Act::ChangeAgreement { document, .. } => document.clone(),
        _ => unreachable!(),
    };
    let other_word = |next: &mut Value| next["blocks"][1]["custom"]["is"] = json!("a collective");
    assert_eq!(go(&called, &change(&called, next(&with_word, &called, &SAM, &other_word), &SAM, &[&SAM], &SAM)).unwrap().rules.is_a.as_deref(), Some("a collective"));
    let no_word = |next: &mut Value| drop(next["blocks"][1]["custom"].as_object_mut().unwrap().remove("is"));
    assert_eq!(go(&called, &change(&called, next(&with_word, &called, &SAM, &no_word), &SAM, &[&SAM], &SAM)).unwrap().rules.is_a, None);
    // Someone who may not change the agreement still may not rename it.
    let refused = go(&start, &change(&start, next(&document, &start, &DANA, &title), &DANA, &[&DANA], &DANA)).unwrap_err();
    assert!(refused.contains("0 of 1 signed"), "{refused}");
    // A new name with anything else beside it is counted as the whole change it is.
    let also: [&dyn Fn(&mut Value); 10] = [
        // The words of a block of rules, with every rule as it was.
        &|next| next["blocks"][1]["text"] = json!("Owners run the team and own all it holds."),
        &|next| next["blocks"][2]["text"] = json!("Sam decides."),
        &|next| next["blocks"][3]["text"] = json!("Nobody keeps anything."),
        &|next| next["written_by"] = json!("program"),
        &|next| next["blocks"][1]["custom"]["roles"]["member"] = json!(["read"]),
        &|next| next["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "add_member"]),
        &|next| next["blocks"][2]["custom"]["needed"]["name"] = json!("all"),
        &|next| next["blocks"][2]["custom"]["needed"]["remove_member"] = json!(2),
        &|next| next["blocks"][3]["custom"]["received"] = json!("no_rights"),
        &|next| next["blocks"].as_array_mut().unwrap().push(json!({ "block": "clause", "text": "Whoever holds the name holds the bank account." })),
    ];
    for (at, more) in also.iter().enumerate() {
        let both = next(&document, &start, &SAM, &|next| {
            title(next);
            more(next);
        });
        if let Act::ChangeAgreement { document, .. } = &both {
            assert!(crate::rules::rules(document).is_ok(), "case {at} reads as a team's agreement");
        }
        assert!(go(&start, &change(&start, both, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"), "case {at}");
    }
    // Words beside the rules changed with no new name are no change of name either.
    let words = next(&document, &start, &SAM, &|next| next["blocks"].as_array_mut().unwrap().push(json!({ "block": "clause", "text": "Sam decides." })));
    assert!(go(&start, &change(&start, words, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    // Stating the count, changing it or taking it out is never a change
    // that only takes powers away, which one owner could make alone here.
    let (document, _, loose) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "tighten": 1 } }));
    let states = next(&document, &loose, &SAM, &|next| next["blocks"][2]["custom"]["needed"]["name"] = json!(1));
    assert!(go(&loose, &change(&loose, states, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let (document, _, counts) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "tighten": 1, "name": 2 } }));
    let raised = next(&document, &counts, &SAM, &|next| next["blocks"][2]["custom"]["needed"]["name"] = json!("all"));
    assert!(go(&counts, &change(&counts, raised, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    let taken_out = next(&document, &counts, &SAM, &|next| drop(next["blocks"][2]["custom"]["needed"].as_object_mut().unwrap().remove("name")));
    assert!(go(&counts, &change(&counts, taken_out, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    // Where changes are shown to the team first, a new name is too.
    let (document, _, shows) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "name": 1 }, "objection": { "notice_days": 2, "holds_days": 7 } }));
    let renamed = next(&document, &shows, &SAM, &title);
    let entry = change(&shows, renamed.clone(), &SAM, &[&SAM], &SAM);
    assert_eq!(shows.showing(&renamed, &entry.proposal.hash(), &[did(&SAM)]), Showing::NotShown);
    let held = go(&shows, &entry).unwrap_err();
    assert!(held.contains("shown"), "{held}");
    // A wait to replace someone goes on through a new name: whoever is
    // being replaced cannot end it by renaming the team.
    let (document, _, waits) = team(&[&SAM, &NED], &[&DANA], json!({ "needed": { "name": 1 } }));
    let begun = go(&waits, &change(&waits, Act::ReplaceStart { who: did(&NED), takes: None, agreement: String::new() }, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(begun.replacing.len(), 1);
    let after = go(&begun, &change(&begun, next(&document, &begun, &NED, &title), &NED, &[&NED], &NED)).unwrap();
    assert_eq!((after.rules.title.as_str(), after.replacing.len(), after.asks_from == begun.asks_from), ("Acme Ltd", 1, true));
    // Where every person signs a new version, the count for a name stands by itself.
    let (document, _, all) = team(&[&SAM], &[&DANA, &ERIN], json!({ "a_new_agreement_needs": "every_person", "needed": { "name": 1 } }));
    let renamed = next(&document, &all, &SAM, &title);
    assert!(all.progress(&renamed, &[did(&SAM)]).complete());
    assert_eq!(go(&all, &change(&all, renamed, &SAM, &[&SAM], &SAM)).unwrap().rules.title, "Acme Ltd");
    let other = next(&document, &all, &SAM, &|next| next["blocks"][3]["custom"]["received"] = json!("no_rights"));
    assert!(go(&all, &change(&all, other, &SAM, &[&SAM], &SAM)).unwrap_err().contains("every person"));
    // It reads as a count or not at all.
    let mut wrong = document.clone();
    wrong["blocks"][2]["custom"]["needed"]["name"] = json!("some");
    assert!(crate::rules::rules(&wrong).is_err());
}

#[test]
fn the_schemas_name_what_the_checker_reads() {
    let list = |value: &Value| -> Vec<String> { value.as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect() };
    let schema: Value = serde_json::from_str(crate::AGREEMENT_SCHEMA).expect("the schema is JSON");
    let defs = &schema["$defs"];
    assert_eq!(list(&defs["power"]["enum"]), May::ALL.map(|may| may.as_str().to_string()));
    let mut counted: Vec<String> = defs["who_may"]["properties"]["needed"]["properties"].as_object().unwrap().keys().cloned().collect();
    let mut kinds: Vec<String> = May::ALL.iter().map(|may| may.as_str().to_string()).chain(["tighten".to_string(), "name".to_string()]).collect();
    counted.sort();
    kinds.sort();
    assert_eq!(counted, kinds);
    assert_eq!(defs["roles"]["properties"]["roles"]["maxProperties"], MAX_ROLES);
    assert_eq!(defs["roles"]["properties"]["open_to_ais"]["maxItems"], MAX_APP_POWERS);
    assert_eq!(defs["needed"]["oneOf"][0]["maximum"], MAX_MEMBERS);
    assert_eq!(defs["who_may"]["properties"]["if_someone_cannot_act"]["oneOf"][0]["properties"]["after_days"]["maximum"], MAX_WAIT_DAYS);
    assert_eq!(defs["who_may"]["properties"]["if_someone_cannot_act"]["oneOf"].as_array().unwrap().len(), 3, "the others, a named person, or nobody yet");

    // The example the schema describes reads, with every member it lists.
    let who_may = json!({ "needed": { "remove_member": 1, "change_agreement": "all", "tighten": 1 }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "pause": { "ais": { "roles": ["owner"] }, "tools": "every_person", "for": { "app:proofpoll": { "people": [did(&ERIN)] } } },
        "how": { "member": { "app:proofpoll:vote": { "ask": "ais", "yes_from": ["owner"], "needed": 1, "those_who_answer": "at_most_one", "waits_hours": 24, "standing_yes": { "up_to_hours": 8 }, "emergency": "no" } } } });
    let mut document = agreement(&[&SAM], &[&ERIN], who_may);
    document["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "app:proofpoll:vote"]);
    document["blocks"][1]["custom"]["open_to_ais"] = json!(["app:proofpoll:vote"]);
    with_says(&mut document);
    document["blocks"][3]["custom"] = json!({ "added": "team_keeps", "received": "no_rights", "when_ended": "no_rights", "keep_days": 2555 });
    let (read, _) = rules(&document).expect("the agreement reads");
    assert_eq!((read.keep_days, read.added, read.received, read.when_ended, read.open_to_ais.len()), (Some(2555), Added::TeamKeeps, Rights::NoRights, Rights::NoRights, 1));
    // The schema requires every answer the checker requires, and lists the same choices.
    assert_eq!(list(&defs["who_may"]["required"]), ["needed", "if_someone_cannot_act", "pause"]);
    // Everything the checker reads in who_may is in the schema, and nothing else; the lengths with the same bounds.
    let mut listed: Vec<&str> = defs["who_may"]["properties"].as_object().unwrap().keys().map(String::as_str).collect();
    let mut known = crate::rules::WHO_MAY_KEYS.to_vec();
    listed.sort();
    known.sort();
    assert_eq!(listed, known);
    let lengths = &defs["who_may"]["properties"]["lengths"];
    assert_eq!(lengths["properties"].as_object().unwrap().len(), crate::rules::LENGTHS.len());
    for length in crate::rules::LENGTHS {
        let said = &lengths["properties"][length.name];
        assert_eq!((said["minimum"].clone(), said["maximum"].clone()), (json!(length.least), json!(length.most)), "{}", length.name);
        assert!(said["description"].as_str().unwrap().contains(&format!("{} where nothing is stated", length.unstated)), "{}", length.name);
    }
    let who_can_be = &defs["who_may"]["properties"]["who_can_be"]["properties"];
    assert_eq!((&who_can_be["says"]["maxLength"], &who_can_be["again_every_months"]["maximum"]), (&json!(MAX_WHO_CAN_BE), &json!(MAX_AGAIN_MONTHS)));
    // The kinds the schema lets be counted by steps are the checker's, with its most steps.
    let counts = defs["who_may"]["properties"]["needed"]["properties"].as_object().expect("the counts are listed");
    let mut by_steps: Vec<&str> = counts.iter().filter(|(_, value)| value["$ref"] == "#/$defs/counted").map(|(kind, _)| kind.as_str()).collect();
    by_steps.sort();
    let mut kinds = PATH_KINDS.to_vec();
    kinds.sort();
    assert_eq!(by_steps, kinds);
    assert_eq!(defs["counted"]["oneOf"][1]["properties"]["steps"]["maxItems"], json!(MAX_STEPS));
    // How a power is held: the schema requires what the checker requires, with the same choices and bounds.
    let asks = &defs["how"]["oneOf"][1];
    assert_eq!(read.how("member", "app:proofpoll:vote"), &How::Ask(AskRule { everyone: false, yes_from: vec!["owner".into()], needed: format::Needed::Count(1), those_who_answer: ThoseWhoAnswer::AtMostOne, waits_hours: 24, standing_yes_hours: Some(8), emergency: false }));
    assert_eq!((defs["how"]["oneOf"][0]["const"].clone(), list(&asks["required"])), (json!("do"), ["ask", "yes_from", "needed", "those_who_answer", "waits_hours", "standing_yes", "emergency"].map(String::from).to_vec()));
    assert_eq!((asks["properties"]["waits_hours"]["maximum"].clone(), asks["properties"]["standing_yes"]["oneOf"][1]["properties"]["up_to_hours"]["maximum"].clone()), (json!(MAX_ASK_HOURS), json!(MAX_ASK_HOURS)));
    assert_eq!((asks["properties"]["yes_from"]["maxItems"].clone(), defs["who_may"]["properties"]["how"]["maxProperties"].clone(), defs["who_may"]["properties"]["how"]["additionalProperties"]["maxProperties"].clone()), (json!(MAX_ROLES), json!(MAX_ROLES), json!(MAX_APP_POWERS)));
    for (key, choices) in [("ask", vec!["ais", "everyone"]), ("those_who_answer", vec!["may", "at_most_one", "may_not"]), ("emergency", vec!["no", "one_who_may_change_alone"])] {
        assert_eq!(list(&asks["properties"][key]["enum"]), choices, "{key}");
        for choice in choices {
            let mut other = document.clone();
            other["blocks"][2]["custom"]["how"]["member"]["app:proofpoll:vote"][key] = json!(choice);
            other["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "app:proofpoll:vote"]);
            other["blocks"][1]["custom"]["open_to_ais"] = json!(["app:proofpoll:vote"]);
            assert!(rules(&other).is_ok(), "{key}: {choice}");
        }
    }
    assert_eq!(list(&defs["who_may"]["properties"]["pause"]["required"]), ["ais"]);
    assert_eq!(defs["who_may"]["properties"]["pause"]["properties"]["for"]["maxProperties"], MAX_PAUSE_ANSWERS);
    assert_eq!((defs["who_may_pause"]["oneOf"][1]["properties"]["roles"]["maxItems"].clone(), defs["who_may_pause"]["oneOf"][1]["properties"]["people"]["maxItems"].clone()), (json!(MAX_ROLES), json!(MAX_MEMBERS)));
    assert_eq!(read.pause.for_tool("app:proofpoll:vote"), Some(&WhoMayPause::Named { roles: Vec::new(), people: vec![did(&ERIN)] }));
    assert_eq!((read.pause.for_tool("app:other:tool"), &read.pause.ais), (Some(&WhoMayPause::EveryPerson), &WhoMayPause::Named { roles: vec!["owner".into()], people: Vec::new() }));
    assert_eq!(list(&defs["keeping"]["required"]), ["added", "received", "when_ended", "keep_days"]);
    assert_eq!(list(&defs["keeping"]["properties"]["added"]["enum"]), Added::ALL.map(|added| added.as_str().to_string()));
    for key in ["received", "when_ended"] {
        assert_eq!(list(&defs["keeping"]["properties"][key]["enum"]), Rights::ALL.map(|rights| rights.as_str().to_string()));
    }
    assert!(defs["who_may"]["properties"]["if_someone_cannot_act"].get("default").is_none() && defs["keeping"]["properties"]["added"].get("default").is_none(), "nothing has a default");
    assert_eq!(schema["required"], json!(["roles", "who_may", "keeping"]));

    let change_schema: Value = serde_json::from_str(crate::CHANGE_SCHEMA).expect("the schema is JSON");
    assert_eq!(change_schema["properties"]["format"]["const"], CHANGE_FORMAT);
    assert_eq!(change_schema["properties"]["note"]["maxLength"], MAX_NOTE);
    assert_eq!(change_schema["properties"]["using"]["maxLength"], MAX_PROGRAM_NAME);
    assert_eq!(change_schema["properties"]["rests_on"]["maxLength"], MAX_RESTS_ON);
    // Each kind of change the schema lists reads with exactly the members
    // it requires, and the checker knows no kind the schema leaves out.
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let base = change(&start, Act::Leave, &SAM, &[&SAM], &SAM).proposal.to_value();
    let fill = |name: &str| match name {
        "member" | "ai" | "who" | "takes" | "answers_to" => json!(did(&ERIN)),
        "kind" => json!("person"),
        "role" | "answers_to_role" => json!("member"),
        "roles" => json!(["member"]),
        "until" => json!(T0),
        "document" => json!({}),
        "shows" => change(&start, Act::EndTeam, &SAM, &[&SAM], &SAM).proposal.to_value(),
        "does" => json!("sign"),
        "tool" => json!("app:proofpoll"),
        "power" => json!("app:proofpoll:vote"),
        "event" => json!("we_are_registered"),
        "agreement" => json!("ab".repeat(32)),
        "signed" => json!("ab".repeat(64)),
        "devices_off" => serde_json::to_value(off(&SAM, 1, &[&LAPTOP])).unwrap(),
        "after_number" => json!(1),
        _ => json!("ab".repeat(32)),
    };
    let kinds = change_schema["properties"]["change"]["oneOf"].as_array().unwrap();
    for kind in kinds {
        let mut proposal = base.clone();
        proposal["change"] = json!({ "act": kind["properties"]["act"]["const"] });
        for member in list(&kind["required"]).iter().filter(|m| *m != "act") {
            proposal["change"][member] = fill(member);
        }
        let read = Proposal::from_value(&proposal).unwrap_or_else(|why| panic!("{}: {why}", kind["properties"]["act"]["const"]));
        assert_eq!(read.to_value(), proposal);
        for member in kind["properties"].as_object().unwrap().keys().filter(|m| *m != "act") {
            proposal["change"][member] = fill(member);
            assert!(Proposal::from_value(&proposal).is_ok(), "{member} is in the schema and refused by the checker");
        }
    }
    assert_eq!(kinds.len(), 39);
    assert_eq!(change_schema["properties"]["change"]["oneOf"][0]["properties"]["roles"]["maxItems"], MAX_ROLES_HELD);
    assert_eq!(list(&kinds.last().unwrap()["properties"]["does"]["enum"]), TEAM_ACTS.map(|act| act.as_str().to_string()));
}

/// Sam's invite by email, answered while Sam is away: the change that adds
/// `member`, signed for Sam with the invite's key (`DEVICE` here) under the
/// certificate `grant` gives it, signed and placed by the person joining.
fn by_invite(state: &State, member: &[u8; 32], role: &str, grant: &dyn Fn(&Proposal) -> DeviceCertificate, signed_at: u64) -> Entry {
    let at = T0 + 10_000;
    let proposal = Proposal { team: state.team.clone(), act: named(state, add(member, role)), by: did(&SAM), at, open_until: Some(at + 30 * DAY_MS), note: None, using: None, rests_on: None };
    let hash = proposal.hash();
    let for_sam = with_key(&SAM, &DEVICE, grant(&proposal), &state.team, &hash, signed_at);
    let theirs = agree(state, &proposal, member, signed_at + 1);
    let placed = sign(member, &place_text(&state.team, &placed_as(&hash, std::slice::from_ref(&theirs)), &state.head, state.number + 1, &did(member), signed_at + 2), signed_at + 2);
    Entry { proposal, signatures: vec![for_sam, theirs], previous: state.head.clone(), number: state.number + 1, placed }
}

/// A signature on a change for `signer`, made with `key` under `certificate`.
fn with_key(signer: &[u8; 32], key: &[u8; 32], certificate: DeviceCertificate, team: &str, hash: &str, at: u64) -> Signature {
    Signature { signer: did(signer), at, device_key: Some(public_key(key)), certificate: Some(certificate), keys: None, signature: SigningKey::from_bytes(key).sign(sign_text(team, hash, &did(signer), at).as_bytes()).to_bytes().to_vec() }
}

fn invite_grant(proposal: &Proposal) -> DeviceCertificate {
    DeviceCertificate::issue(&SAM, public_key(&DEVICE), &invite_scope(proposal).expect("an invite can be made for it"), &[Capability::Invite], proposal.at)
}

#[test]
fn an_invites_key_shows_who_invited_the_one_person_it_names() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let at = T0 + 10_000 + DAY_MS;
    let entry = by_invite(&start, &NED, "member", &invite_grant, at);
    let (for_sam, theirs) = (&entry.signatures[0], &entry.signatures[1]);

    // Ned's Vault reads who invited him while Sam is away.
    assert_eq!(for_sam.by_invite(), invite_scope(&entry.proposal).as_deref());
    assert_eq!(for_sam.holds_on(&entry.proposal, &NoRecords), Ok(()));
    // A person's own signature reads there as anywhere, and is no invite's.
    assert_eq!((theirs.by_invite(), theirs.holds_on(&entry.proposal, &NoRecords)), (None, Ok(())));

    // The scope does not say who joins, and says everything else.
    let scope = invite_scope(&entry.proposal).unwrap();
    assert!(scope.starts_with("inv") && scope.len() == 64);
    let other = |change: &dyn Fn(&mut Proposal)| {
        let mut proposal = entry.proposal.clone();
        change(&mut proposal);
        invite_scope(&proposal)
    };
    assert_eq!(other(&|p| p.act = named(&start, add(&MIA, "member"))), Some(scope.clone()));
    for different in [other(&|p| p.act = named(&start, add(&NED, "owner"))), other(&|p| p.act = Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: None, agreement: "0".repeat(64) }), other(&|p| p.at += 1), other(&|p| p.open_until = Some(p.at + DAY_MS)), other(&|p| p.by = did(&DANA)), other(&|p| p.team = "0".repeat(64)), other(&|p| p.note = Some("Hello".into()))] {
        assert!(different.is_some_and(|it| it != scope));
    }
    // Only a change that adds a person and says until when it is open.
    assert_eq!(other(&|p| p.open_until = None), None);
    assert_eq!(other(&|p| p.act = add_ai(&SAM, "member")), None);
    assert_eq!(other(&|p| p.act = Act::Remove { member: did(&ERIN) }), None);
}

/// Sam's public records, for a test: an enrollment key in force from a
/// time on, and a device removed at a time.
struct SamsRecords {
    enrolled_from: u64,
    removed: Option<([u8; 32], u64)>,
}

impl flowsta_certificates::Records for SamsRecords {
    fn enrollment_key(&self, identity: &[u8; 32], at_ms: u64) -> flowsta_certificates::Lookup<Option<[u8; 32]>> {
        flowsta_certificates::Lookup::Known((*identity == public_key(&SAM) && self.enrolled_from <= at_ms).then(|| public_key(&[41; 32])))
    }
    fn removed_at(&self, _: &[u8; 32], hash: &[u8; 32]) -> flowsta_certificates::Lookup<Option<u64>> {
        flowsta_certificates::Lookup::Known(self.removed.filter(|(device, _)| *hash == flowsta_certificates::device_hash(&public_key(device))).map(|(_, at)| at))
    }
}

#[test]
fn an_invite_from_someone_with_a_recovery_key_needs_their_devices_approval() {
    const PHONE: [u8; 32] = [40; 32];
    const ENROLLMENT: [u8; 32] = [41; 32];
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let at = T0 + 10_000 + DAY_MS;
    // Sam has a recovery key on the public record since before the invite.
    let book = SamsRecords { enrolled_from: T0 - 30 * DAY_MS, removed: None };
    // Sam's phone: his by the recovery phrase, and it may approve.
    let phone = |capabilities: &[Capability]| DeviceCertificate::issue(&SAM, public_key(&PHONE), "install-phone", capabilities, T0 - 20 * DAY_MS).with_enrollment(&ENROLLMENT);
    let can_approve = phone(&[Capability::Approve, Capability::Login, Capability::Sign]);

    // The invite's key certified by Sam's identity alone: enough for
    // someone with no recovery key, and not for Sam.
    let bare = by_invite(&start, &NED, "member", &invite_grant, at);
    assert_eq!(bare.signatures[0].holds_on(&bare.proposal, &NoRecords), Ok(()), "nothing was looked up");
    let said = bare.signatures[0].holds_on(&bare.proposal, &book).unwrap_err();
    assert!(said.contains("needs the recovery phrase's signature or another device's approval"), "{said}");

    // With the approval of the phone that sent it, it reads against the same records.
    let approved = |approver: DeviceCertificate| by_invite(&start, &NED, "member", &|proposal: &Proposal| invite_grant(proposal).with_approval(&PHONE, approver.clone()), at);
    let good = approved(can_approve.clone());
    assert_eq!(good.signatures[0].by_invite(), invite_scope(&good.proposal).as_deref());
    assert_eq!(good.signatures[0].holds_on(&good.proposal, &book), Ok(()));
    // The invited person's own signature needs nothing from Sam's records.
    assert_eq!(good.signatures[1].holds_on(&good.proposal, &book), Ok(()));

    // A phone that may not approve cannot stand behind an invite.
    let weak = approved(phone(&[Capability::Login, Capability::Sign]));
    assert!(weak.signatures[0].holds_on(&weak.proposal, &book).is_err());
    // An approval signed by some other key is no approval.
    let forged = by_invite(&start, &NED, "member", &|proposal: &Proposal| invite_grant(proposal).with_approval(&DEVICE, can_approve.clone()), at);
    assert!(forged.signatures[0].holds_on(&forged.proposal, &book).is_err());
    // The phone was removed before the invite was signed: its approval goes with it.
    let gone = SamsRecords { enrolled_from: T0 - 30 * DAY_MS, removed: Some((PHONE, T0 - DAY_MS)) };
    assert!(good.signatures[0].holds_on(&good.proposal, &gone).is_err());
    // An approved invite still never enters the history.
    assert!(apply(&start, &good, &book, &|_| None).is_err());
}

#[test]
fn an_invites_key_signs_nothing_else_and_nothing_in_the_history() {
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({}));
    let at = T0 + 10_000 + DAY_MS;
    let good = by_invite(&start, &NED, "member", &invite_grant, at);
    let grant = invite_grant(&good.proposal);
    let refused = |signature: &Signature, proposal: &Proposal, why: &str| {
        let said = signature.holds_on(proposal, &NoRecords).unwrap_err();
        assert!(said.contains(why), "{said}");
    };
    // The same signature made over another change, as a thief of the key would.
    let over = |proposal: &Proposal, signed_at: u64| with_key(&SAM, &DEVICE, grant.clone(), &start.team, &proposal.hash(), signed_at);
    let changed = |change: &dyn Fn(&mut Proposal)| {
        let mut proposal = good.proposal.clone();
        change(&mut proposal);
        proposal
    };

    // A team's history takes no signature made with an invite's key, as a
    // person's signature or as the one that places a change: Sam signs
    // the change himself before anyone joins.
    assert!(go(&start, &good).unwrap_err().contains("not one a team's history takes"));
    let mut placed = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    placed.proposal.open_until = good.proposal.open_until;
    let hash = placed.proposal.hash();
    placed.signatures = [&SAM, &NED].iter().map(|seed| agree(&start, &placed.proposal, seed, at)).collect();
    let as_placed = placed.placed_as();
    let by_sam = placed.clone();
    placed.placed = Signature { signature: SigningKey::from_bytes(&DEVICE).sign(place_text(&start.team, &as_placed, &start.head, 1, &did(&SAM), at).as_bytes()).to_bytes().to_vec(), ..with_key(&SAM, &DEVICE, invite_grant(&placed.proposal), &start.team, &hash, at) };
    assert!(go(&start, &placed).unwrap_err().contains("does not hold"));
    let mut by_sam = by_sam;
    by_sam.placed = sign(&SAM, &place_text(&start.team, &as_placed, &start.head, 1, &did(&SAM), at), at);
    assert!(go(&start, &by_sam).is_ok(), "the same change, signed and placed by Sam himself");

    // A key certified for one invite does not show another: other roles,
    // a longer time, another team.
    for other in [changed(&|p| p.act = add(&NED, "owner")), changed(&|p| p.open_until = Some(p.at + 60 * DAY_MS)), changed(&|p| p.team = "0".repeat(64))] {
        refused(&over(&other, at), &other, "an invite to something else");
    }
    // Not a change of another kind.
    let removal = changed(&|p| p.act = Act::Remove { member: did(&ERIN) });
    refused(&over(&removal, at), &removal, "only the change that adds the person invited");
    // Only for whoever wrote the change, and never to add them.
    let erins = changed(&|p| p.by = did(&ERIN));
    refused(&over(&erins, at), &erins, "for whoever sent the invite");
    let himself = changed(&|p| p.act = add(&SAM, "member"));
    refused(&over(&himself, at), &himself, "for whoever sent the invite");
    // Dated while the change was open: not before it was written, not after.
    refused(&over(&good.proposal, good.proposal.at + 31 * DAY_MS), &good.proposal, "outside the time");
    refused(&over(&good.proposal, good.proposal.at - DAY_MS), &good.proposal, "outside the time");
    // The certificate is from whoever invites, and for this key.
    let scope = invite_scope(&good.proposal).unwrap();
    let hash = good.proposal.hash();
    let from_dana = DeviceCertificate::issue(&DANA, public_key(&DEVICE), &scope, &[Capability::Invite], good.proposal.at);
    refused(&with_key(&SAM, &DEVICE, from_dana, &start.team, &hash, at), &good.proposal, "does not hold");
    let for_another_key = DeviceCertificate::issue(&SAM, public_key(&MIA), &scope, &[Capability::Invite], good.proposal.at);
    refused(&with_key(&SAM, &DEVICE, for_another_key, &start.team, &hash, at), &good.proposal, "does not hold");
    assert!(with_key(&SAM, &DEVICE, grant.clone(), &start.team, &hash, at).holds_on(&good.proposal, &NoRecords).is_ok());
    // A key that also signs is an ordinary device's, and is read as one.
    let device = DeviceCertificate::issue(&SAM, public_key(&DEVICE), "install-1", &[Capability::Invite, Capability::Sign], good.proposal.at - DAY_MS);
    let ordinary = with_key(&SAM, &DEVICE, device, &start.team, &hash, at);
    assert_eq!((ordinary.by_invite(), ordinary.holds_on(&good.proposal, &NoRecords)), (None, Ok(())));
}

#[test]
fn a_copy_of_a_change_with_its_signatures_taken_out_does_not_stand_in_its_place() {
    let (document, signed, start) = team(&[&SAM], &[&ERIN], json!({}));
    let good = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let mut stripped = good.clone();
    stripped.signatures.clear();
    let mut unplaced = good.clone();
    unplaced.placed.signature = vec![0; 64];
    assert_eq!((stripped.hash(), unplaced.hash()), (good.hash(), good.hash()));
    // Wherever the copies come in the list, the change is in the history once.
    for entries in [vec![stripped.clone(), good.clone()], vec![good.clone(), stripped.clone()], vec![unplaced.clone(), stripped.clone(), good.clone(), good.clone()]] {
        let record = read(&document, &signed, &entries, &[], &NoRecords, &|_| None).unwrap();
        assert!(record.state.member(&did(&ERIN)).unwrap().roles.contains(&"editor".to_string()));
        assert_eq!((record.applied.len(), record.set_aside.len()), (1, 0));
        assert_eq!(record.applied[0].entry, good);
    }
    // With no copy that holds, it is set aside once, and says why.
    let record = read(&document, &signed, &[stripped.clone(), unplaced, stripped], &[], &NoRecords, &|_| None).unwrap();
    assert_eq!((record.applied.len(), record.set_aside.len()), (0, 1));
    assert!(!record.state.member(&did(&ERIN)).unwrap().roles.contains(&"editor".to_string()));

    // Where someone joins, the keys they name are in the change's hash: a copy
    // without them is another change, which does not hold.
    let joins = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let mut nameless = joins.clone();
    nameless.signatures[1] = sign(&NED, &sign_text(&start.team, &joins.proposal.hash(), &did(&NED), joins.signatures[1].at), joins.signatures[1].at);
    assert_ne!(nameless.hash(), joins.hash());
    let record = read(&document, &signed, &[nameless, joins.clone()], &[], &NoRecords, &|_| None).unwrap();
    assert_eq!((record.applied[0].entry.clone(), record.set_aside.len()), (joins, 1));
}

/// A team with a tool in two parts and a poll app, and what `pause` says.
fn team_with_tools(pause: Value) -> State {
    let mut document = agreement(&[&SAM], &[&ERIN, &NED], json!({ "pause": pause, "how": { "member": { "app:your-own-ai:gcloud:deploy_staging": "do", "app:proofpoll:vote": "do" } } }));
    let roles = &mut document["blocks"][1]["custom"]["roles"];
    roles["owner"].as_array_mut().unwrap().extend([json!("app:your-own-ai:gcloud:deploy_staging"), json!("app:your-own-ai:gcloud:deploy_prod"), json!("app:proofpoll:vote")]);
    roles["member"].as_array_mut().unwrap().extend([json!("app:your-own-ai:gcloud:deploy_staging"), json!("app:proofpoll:vote")]);
    roles["ops"] = json!(["read", "app:your-own-ai:gcloud:deploy_staging", "app:your-own-ai:gcloud:deploy_prod"]);
    roles["editor"] = json!(["add_member", "give_role", "read", "contribute", "app:your-own-ai:gcloud:deploy_staging", "app:your-own-ai:gcloud:deploy_prod"]);
    document["blocks"][1]["custom"]["open_to_ais"] = json!(["app:your-own-ai:gcloud:deploy_staging", "app:proofpoll:vote"]);
    document["blocks"][0]["roles"]["ops"] = json!([did(&DANA)]);
    document["blocks"][0]["roles"]["editor"] = json!([did(&MIA)]);
    with_says(&mut document);
    found(&document, &signed(&document, &[&SAM, &ERIN, &NED, &DANA, &MIA]), &NoRecords).expect("the team is founded")
}

#[test]
fn the_agreement_says_who_may_pause_an_ai_or_a_tool() {
    const STAGING: &str = "app:your-own-ai:gcloud:deploy_staging";
    const PROD: &str = "app:your-own-ai:gcloud:deploy_prod";
    const VOTE: &str = "app:proofpoll:vote";
    // Ops may pause an AI; ops and Ned by name may pause a tool; the poll
    // app has its own answer: anyone.
    let start = team_with_tools(json!({ "ais": { "roles": ["ops"] }, "tools": { "roles": ["ops"], "people": [did(&NED)] }, "for": { "app:proofpoll": "every_person" } }));
    let by = |state: &State, act: Act, who: &[u8; 32]| go(state, &change(state, act, who, &[who], who));
    let names = |members: Vec<&Member>| -> Vec<String> {
        let mut all: Vec<String> = members.iter().map(|m| m.did.clone()).collect();
        all.sort();
        all
    };
    let sorted = |seeds: &[&[u8; 32]]| {
        let mut all = dids(seeds);
        all.sort();
        all
    };

    // Erin's own AI joins, answering to her.
    let with_ai = go(&start, &change(&start, add_ai(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    let bot = with_ai.member(&did(&BOT)).unwrap();
    // Who may pause it: ops by the agreement; Erin because she answers for
    // it and Sam because he may change the agreement, whatever it says.
    assert_eq!(names(with_ai.may_pause_ai(bot)), sorted(&[&DANA, &ERIN, &SAM]));
    assert!(by(&with_ai, Act::PauseAi { ai: did(&BOT) }, &NED).unwrap_err().contains("says who may pause an AI"));
    assert!(by(&with_ai, Act::PauseAi { ai: did(&BOT) }, &MIA).unwrap_err().contains("says who may pause an AI"));
    for who in [&DANA, &ERIN, &SAM] {
        assert!(by(&with_ai, Act::PauseAi { ai: did(&BOT) }, who).unwrap().member(&did(&BOT)).unwrap().paused.is_some());
    }
    // Lifted by whoever paused it, or someone who may change the
    // agreement; not by another person who could have paused it, and not
    // by Mia, who may give roles but does not hold all the AI holds (the
    // poll app's vote).
    let paused = by(&with_ai, Act::PauseAi { ai: did(&BOT) }, &DANA).unwrap();
    for who in [&ERIN, &MIA] {
        assert!(by(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, who).unwrap_err().contains("resumed by"));
    }
    for who in [&DANA, &SAM] {
        assert!(by(&paused, Act::ResumeAi { ai: did(&BOT), since: String::new() }, who).unwrap().member(&did(&BOT)).unwrap().paused.is_none());
    }
    // The pauser is removed: the pause stands, and an owner lifts it.
    let gone = by(&paused, Act::Remove { member: did(&DANA) }, &SAM).unwrap();
    assert!(gone.member(&did(&BOT)).unwrap().paused.is_some());
    assert!(by(&gone, Act::ResumeAi { ai: did(&BOT), since: String::new() }, &SAM).unwrap().member(&did(&BOT)).unwrap().paused.is_none());
    // An AI pauses nothing, another AI included.
    assert!(by(&with_ai, Act::PauseAi { ai: did(&BOT) }, &BOT).unwrap_err().contains("An AI proposed"), "an AI proposes no change");

    // A tool: ops and Ned by the agreement, Sam always. Not Erin, not Mia.
    assert_eq!(names(start.may_pause_tool("app:your-own-ai:gcloud")), sorted(&[&DANA, &NED, &SAM]));
    assert_eq!(names(start.may_pause_tool("app:proofpoll")).len(), 5);
    assert_eq!(names(start.may_pause_tool("app:proofpoll:vote")).len(), 5, "its app's answer covers it");
    let gcloud_again = || Act::PauseTool { tool: "app:your-own-ai:gcloud".into() };
    let gcloud = gcloud_again();
    assert!(by(&start, gcloud.clone(), &ERIN).unwrap_err().contains("says who may pause this tool"));
    let mut pause = change(&start, gcloud.clone(), &NED, &[&NED], &NED);
    pause.proposal.note = Some("It deployed the wrong branch.".into());
    let hash = pause.proposal.hash();
    pause.signatures = vec![sign(&NED, &sign_text(&start.team, &hash, &did(&NED), pause.proposal.at + 1), pause.proposal.at + 1)];
    pause.placed = sign(&NED, &place_text(&start.team, &hash, &start.head, 1, &did(&NED), pause.proposal.at + 2), pause.proposal.at + 2);
    let stopped = go(&start, &pause).unwrap();
    assert_eq!(stopped.tool_paused(PROD), Some(&Paused { by: did(&NED), why: Some("It deployed the wrong branch.".into()) }));
    // Nobody holds any part of it while it is paused, person or AI; the
    // rest of what they hold is untouched.
    assert_eq!(stopped.membership(&did(&DANA), T0).unwrap().app_may, Vec::<String>::new());
    assert_eq!(stopped.membership(&did(&SAM), T0).unwrap().app_may, [VOTE]);
    assert_eq!(start.membership(&did(&SAM), T0).unwrap().app_may, [VOTE, PROD, STAGING]);
    assert!(stopped.membership(&did(&SAM), T0).unwrap().may.contains(&May::ChangeAgreement));
    assert_eq!((stopped.tool_paused(VOTE), stopped.tool_paused("app:your-own-ai:gcloudx:deploy")), (None, None));
    // Not twice; and a pause of one part, or of the whole app, stands beside it.
    assert!(by(&stopped, gcloud, &SAM).unwrap_err().contains("already paused"));
    assert!(by(&start, Act::PauseTool { tool: "app:nobody:tool".into() }, &SAM).unwrap_err().contains("No role in the team"));
    let app_too = by(&stopped, Act::PauseTool { tool: "app:your-own-ai".into() }, &SAM).unwrap();
    assert_eq!(app_too.paused_tools.len(), 2);
    // Resumed by Ned who paused it, by Mia who may give roles and holds
    // every power of it, by Sam; not by Dana, who holds it all but gives
    // no roles.
    let resume = Act::ResumeTool { tool: "app:your-own-ai:gcloud".into(), since: String::new() };
    assert!(by(&stopped, resume.clone(), &DANA).unwrap_err().contains("resumed by"));
    for who in [&NED, &MIA, &SAM] {
        assert_eq!(by(&stopped, resume.clone(), who).unwrap().membership(&did(&DANA), T0).unwrap().app_may, [PROD, STAGING]);
    }
    assert!(by(&start, resume.clone(), &SAM).unwrap_err().contains("not paused"));
    // Resuming one of two pauses leaves the other holding.
    let one_left = by(&app_too, resume, &SAM).unwrap();
    assert!(one_left.tool_paused(PROD).is_some() && one_left.paused_tools.len() == 1);
    // Mia may give roles but holds no vote: the poll app is not hers to resume.
    let polls = by(&start, Act::PauseTool { tool: "app:proofpoll".into() }, &ERIN).unwrap();
    assert!(by(&polls, Act::ResumeTool { tool: "app:proofpoll".into(), since: String::new() }, &MIA).unwrap_err().contains("resumed by"));
    // An AI pauses nothing, and while a tool is paused holds no part of it.
    assert!(by(&with_ai, Act::PauseTool { tool: "app:proofpoll".into() }, &BOT).unwrap_err().contains("An AI proposed"));
    assert_eq!(with_ai.membership(&did(&BOT), T0).unwrap().app_may, [VOTE, STAGING]);
    let ai_stopped = by(&with_ai, gcloud_again(), &NED).unwrap();
    assert_eq!(ai_stopped.membership(&did(&BOT), T0).unwrap().app_may, [VOTE]);
    // A website shown the membership reads what is left, not what the roles list.
    let head = Head { team: ai_stopped.team.clone(), head: ai_stopped.head.clone(), number: ai_stopped.number, signed: sign(&SAM, &head_text(&ai_stopped.team, ai_stopped.number, &ai_stopped.head, &did(&SAM), T0), T0) };
    assert_eq!(check_shown(&ai_stopped, &did(&DANA), &head, T0, &NoRecords).unwrap().app_may, Vec::<String>::new());
    // What does not name a tool pauses nothing, however the change was built.
    for bad in ["app", "app:your-own-ai:gcloud:deploy_prod", ""] {
        assert!(by(&start, Act::PauseTool { tool: bad.into() }, &SAM).unwrap_err().contains("names no tool"), "{bad}");
    }

    // The nearest answer is the one read, for a tool or for a power of it.
    let near = team_with_tools(json!({ "ais": "every_person", "tools": "every_person", "for": { "app:your-own-ai:gcloud": { "roles": ["owner"] } } }));
    assert_eq!(near.rules.pause.for_tool(PROD), Some(&WhoMayPause::Named { roles: vec!["owner".into()], people: vec![] }));
    assert_eq!(near.rules.pause.for_tool("app:your-own-ai:files"), Some(&WhoMayPause::EveryPerson));
    assert_eq!(names(near.may_pause_tool("app:your-own-ai:gcloud")), sorted(&[&SAM]));
    // Pausing everything an app does takes being allowed to pause each of
    // its tools: the stricter answer for one is not gone round.
    assert_eq!(names(near.may_pause_tool("app:your-own-ai")), sorted(&[&SAM]));
    assert!(by(&near, Act::PauseTool { tool: "app:your-own-ai".into() }, &ERIN).unwrap_err().contains("says who may pause this tool"));
    assert_eq!(names(near.may_pause_tool("app:proofpoll")).len(), 5);

    // A person named who is not in the team is nobody until they join.
    let later = team_with_tools(json!({ "ais": { "people": [did(&DEVICE)] }, "tools": { "people": [did(&DEVICE)] } }));
    assert_eq!(names(later.may_pause_tool("app:proofpoll")), sorted(&[&SAM]));
    let joined = go(&later, &change(&later, add(&DEVICE, "member"), &SAM, &[&SAM, &DEVICE], &SAM)).unwrap();
    assert_eq!(names(joined.may_pause_tool("app:proofpoll")), sorted(&[&DEVICE, &SAM]));

    // A new agreement that names a role the team lacks under pause is
    // refused; one that drops a paused tool's powers drops its pause.
    let next = |state: &State, edit: &dyn Fn(&mut Value)| {
        let mut document = agreement(&[&SAM], &[&ERIN, &NED], json!({ "pause": { "ais": "every_person", "tools": "every_person" }, "how": { "member": { "app:proofpoll:vote": "do" } } }));
        document["blocks"][1]["custom"]["roles"]["ops"] = json!(["read"]);
        document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "give_role", "read", "contribute"]);
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "app:proofpoll:vote"]);
        document["blocks"][1]["custom"]["open_to_ais"] = json!(["app:proofpoll:vote"]);
        document["blocks"][0]["roles"]["ops"] = json!([did(&DANA)]);
        document["blocks"][0]["roles"]["editor"] = json!([did(&MIA)]);
        document["replaces"] = json!(state.rules.hash);
        without_keys(&mut document);
        edit(&mut document);
        with_says(&mut document);
        go(state, &change(state, Act::ChangeAgreement { stage: None, document }, &SAM, &[&SAM], &SAM))
    };
    assert!(next(&stopped, &|document| document["blocks"][2]["custom"]["pause"]["tools"] = json!({ "roles": ["captain"] })).unwrap_err().contains("names the role captain"));
    let both = by(&stopped, Act::PauseTool { tool: "app:proofpoll".into() }, &SAM).unwrap();
    let dropped = next(&both, &|_| ()).unwrap();
    assert_eq!(dropped.paused_tools.iter().map(|(tool, _)| tool.as_str()).collect::<Vec<_>>(), ["app:proofpoll"]);
}

#[test]
fn who_may_pause_is_never_left_unsaid() {
    let says = |pause: Value| -> String {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "app:proofpoll:vote"]);
        with_says(&mut document);
        match pause {
            Value::Null => document["blocks"][2]["custom"].as_object_mut().unwrap().remove("pause").map(|_| ()).unwrap(),
            pause => document["blocks"][2]["custom"]["pause"] = pause,
        }
        rules(&document).map(|_| String::new()).unwrap_or_else(|problems| problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" | "))
    };
    assert_eq!(says(json!({ "ais": "every_person", "tools": { "roles": ["owner"] } })), "");
    // Each answer left out is asked for, saying what to write.
    let none = says(Value::Null);
    assert!(none.contains("pause.ais: is missing") && none.contains("pause.tools: is missing") && none.contains("every_person"), "{none}");
    assert!(says(json!({ "ais": "every_person" })).contains("pause.tools: is missing"));
    // With no power of an app's own in any role, tools need no answer.
    assert!(rules(&agreement(&[&SAM], &[&ERIN], json!({}))).is_ok());
    // An answer that does not read is said once; nobody and a role the team lacks are refused.
    for bad in [json!("anyone"), json!({}), json!({ "roles": [] }), json!({ "people": ["sam"] }), json!({ "roles": ["owner"], "also": 1 }), json!({ "roles": ["owner", "owner"] })] {
        let said = says(json!({ "ais": bad, "tools": "every_person" }));
        assert!(said.contains("pause.ais: must be") && !said.contains(" | "), "one sentence: {said}");
    }
    // The same for the whole of it, and for an answer under "for".
    for bad in [json!("every_person"), json!([])] {
        let said = says(bad);
        assert!(said.contains("pause: must be an object") && !said.contains(" | "), "one sentence: {said}");
    }
    let said = says(json!({ "ais": "every_person", "tools": "every_person", "for": { "app:proofpoll": "anyone" } }));
    assert!(said.contains("pause.for.app:proofpoll: must be") && !said.contains(" | "), "{said}");
    let many: serde_json::Map<String, Value> = (0..=MAX_PAUSE_ANSWERS).map(|n| (format!("app:a{n}"), json!("every_person"))).collect();
    assert!(says(json!({ "ais": "every_person", "tools": "every_person", "for": many })).contains("at most 64 tools"));
    // A role named with no roles block to read it against is one mistake, said where it is.
    let mut bare = agreement(&[&SAM], &[&ERIN], json!({ "pause": { "ais": { "roles": ["owner"] } } }));
    bare["blocks"].as_array_mut().unwrap().remove(1);
    assert!(!rules(&bare).unwrap_err().iter().any(|p| p.says.contains("names the role")));
    assert!(says(json!({ "ais": { "roles": ["captain"] }, "tools": "every_person" })).contains("names the role captain"));
    assert!(says(json!({ "ais": "every_person", "tools": "every_person", "for": { "proofpoll": "every_person" } })).contains("is not a tool"));
    assert!(says(json!({ "ais": "every_person", "tools": "every_person", "everyone": true })).contains("is not something"));
    // A change to who may pause is a change of the agreement like any other, not a tightening.
    let (old, _) = rules(&agreement(&[&SAM], &[&ERIN], json!({}))).unwrap();
    let (new, _) = rules(&agreement(&[&SAM], &[&ERIN], json!({ "pause": { "ais": { "roles": ["owner"] } } }))).unwrap();
    assert!(!old.tightened_by(&new) && old.tightened_by(&old.clone()));
    // The grammar: an app's own power, or a part of one of its tools; what a pause names.
    for (text, power, tool) in [("app:proofpoll:vote", true, true), ("app:your-own-ai:gcloud:deploy_prod", true, false), ("app:proofpoll", false, true), ("app:a:b:c:d", false, false), ("app:proofpoll:", false, false), ("app::vote", false, false), ("app:proofpoll:Vote", false, false), ("tool:proofpoll:vote", false, false)] {
        assert_eq!((is_app_power(text), is_tool(text)), (power, tool), "{text}");
    }
    assert!(under("app:a:b:c", "app:a:b") && under("app:a:b:c", "app:a") && under("app:a:b", "app:a:b") && !under("app:a:bc:d", "app:a:b") && !under("app:ab:c", "app:a"));
}

const STAGING: &str = "app:your-own-ai:gcloud:deploy_staging";
const PROD: &str = "app:your-own-ai:gcloud:deploy_prod";

/// Sam owns; Dana and Ned are ops; Erin leads them; Mia is an editor.
/// Owners and the lead start deploys; an AI in the helper role starts a staging deploy by
/// itself and a production deploy only with a yes from two of ops, and a
/// person in ops needs one other. `edit` changes the document first.
fn team_that_asks(those_who_answer: &str, edit: &dyn Fn(&mut Value)) -> Result<State, String> {
    let document = agreement_that_asks(those_who_answer, edit);
    let start = found(&document, &signed(&document, &[&SAM, &DANA, &NED, &ERIN, &MIA]), &NoRecords).map_err(|problems| format!("{problems:?}"))?;
    go(&start, &change(&start, add_ai(&ERIN, "helper"), &SAM, &[&SAM, &ERIN], &SAM))
}

fn agreement_that_asks(those_who_answer: &str, edit: &dyn Fn(&mut Value)) -> Value {
    let ask = |who: &str, needed: u32, standing: Value| json!({ "ask": who, "yes_from": ["ops", "lead"], "needed": needed, "those_who_answer": those_who_answer, "waits_hours": 24, "standing_yes": standing, "emergency": "one_who_may_change_alone" });
    let how = json!({ "helper": { STAGING: "do", PROD: ask("ais", 2, json!({ "up_to_hours": 8 })) }, "ops": { PROD: ask("everyone", 1, json!("no")) } });
    let mut document = agreement(&[&SAM], &[], json!({ "pause": { "ais": "every_person", "tools": { "roles": ["owner"] } }, "how": how }));
    let roles = &mut document["blocks"][1]["custom"]["roles"];
    roles["owner"].as_array_mut().unwrap().extend([json!(STAGING), json!(PROD)]);
    roles["ops"] = json!(["add_member", "read", STAGING, PROD]);
    roles["lead"] = json!(["add_member", "read", STAGING, PROD]);
    roles["helper"] = json!(["read", STAGING, PROD]);
    roles["editor"] = json!(["add_member", "read", "contribute"]);
    roles.as_object_mut().unwrap().remove("member");
    document["blocks"][1]["custom"]["open_to_ais"] = json!([STAGING, PROD]);
    document["blocks"][0]["roles"]["ops"] = json!(dids(&[&DANA, &NED]));
    document["blocks"][0]["roles"]["lead"] = json!([did(&ERIN)]);
    document["blocks"][0]["roles"]["editor"] = json!([did(&MIA)]);
    with_says(&mut document);
    edit(&mut document);
    document
}

fn asked(state: &State, by: &[u8; 32], power: &str, at: u64) -> Asked {
    let request = "ab".repeat(32);
    Asked { team: state.team.clone(), since: state.asks_from.clone(), power: power.into(), signed: sign(by, &ask_text(&state.team, &state.asks_from, power, &request, &did(by), at), at), request }
}

fn yes(state: &State, ask: &Asked, by: &[u8; 32], emergency: bool, at: u64) -> Yes {
    Yes { ask: ask.hash(), emergency, signed: sign(by, &yes_text(&state.team, &ask.hash(), emergency, &did(by), at), at) }
}

#[test]
fn a_power_is_held_to_act_on_or_by_asking() {
    let team = team_that_asks("at_most_one", &|_| ()).unwrap();
    let now = T0 + DAY_MS;
    let may = |state: &State, who: &[u8; 32], at: u64| {
        let m = state.membership(&did(who), at).unwrap();
        (m.app_may, m.app_ask)
    };
    let none = Vec::<String>::new();
    // What an app reads: the AI starts a staging deploy itself and asks
    // for production; so does a person in ops; an owner asks nobody.
    assert_eq!(may(&team, &BOT, now), (vec![STAGING.to_string()], vec![PROD.to_string()]));
    assert_eq!(may(&team, &DANA, now), (vec![STAGING.to_string()], vec![PROD.to_string()]));
    assert_eq!(may(&team, &SAM, now), (vec![PROD.to_string(), STAGING.to_string()], none.clone()));
    let names = |members: Vec<&Member>| -> Vec<String> {
        let mut all: Vec<String> = members.iter().map(|m| m.did.clone()).collect();
        all.sort();
        all
    };
    let sorted = |seeds: &[&[u8; 32]]| {
        let mut all = dids(seeds);
        all.sort();
        all
    };
    let bot = team.member(&did(&BOT)).unwrap();
    let dana = team.member(&did(&DANA)).unwrap();
    assert_eq!(names(team.can_say_yes(bot, PROD)), sorted(&[&DANA, &NED, &ERIN]));
    assert_eq!(names(team.can_say_yes(dana, PROD)), sorted(&[&NED, &ERIN]), "nobody says yes to their own ask");
    assert!(team.can_say_yes(bot, STAGING).is_empty());
    // Whoever can say yes to an ask on a tool can stop it, whatever the agreement says of pausing.
    assert_eq!(names(team.may_pause_tool("app:your-own-ai:gcloud")), sorted(&[&SAM, &DANA, &NED, &ERIN]));
    assert_eq!(names(team.may_pause_tool("app:your-own-ai")), sorted(&[&SAM]));

    // The AI asks to start a production deploy. Two of ops say yes.
    let at = now - 3_600_000;
    let ask = asked(&team, &BOT, PROD, at);
    let check = |yeses: &[Yes]| check_ask(&team, &ask, yeses, now, &NoRecords);
    let said = |who: &[u8; 32]| yes(&team, &ask, who, false, at + 60_000);
    assert!(check(&[]).unwrap_err().contains("0 of 2 said yes"));
    assert!(check(&[said(&DANA)]).unwrap_err().contains("1 of 2 said yes"));
    let approved = check(&[said(&DANA), said(&NED)]).unwrap();
    assert_eq!((approved.asker.clone(), approved.power.as_str(), approved.request.clone(), approved.emergency), (did(&BOT), PROD, "ab".repeat(32), false));
    assert_eq!({ let mut by = approved.by.clone(); by.sort(); by }, sorted(&[&DANA, &NED]));
    // Someone past the day they are in the team until says yes to nothing, and their AI asks for nothing.
    let past = |who: &[u8; 32]| {
        let mut team = team.clone();
        team.members.iter_mut().find(|m| m.did == did(who)).unwrap().until = Some(now - 1);
        team
    };
    assert!(check_ask(&past(&NED), &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("1 of 2"));
    assert!(check_ask(&past(&ERIN), &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("paused"));
    // Erin answers for the AI: one of the two yeses may be hers, not both of two that are needed with nobody else.
    assert!(check(&[said(&ERIN), said(&DANA)]).is_ok());
    assert!(check(&[said(&ERIN)]).unwrap_err().contains("1 of 2"));
    // Only a person in a role that can say yes counts: not the owner as such, not an editor, not an AI, not the same person twice.
    assert!(check(&[said(&DANA), said(&SAM)]).unwrap_err().contains("1 of 2"));
    assert!(check(&[said(&DANA), said(&MIA)]).unwrap_err().contains("1 of 2"));
    assert!(check(&[said(&DANA), said(&BOT)]).unwrap_err().contains("1 of 2"));
    assert!(check(&[said(&DANA), said(&DANA)]).unwrap_err().contains("1 of 2"));
    // What is approved is exactly what was asked: a yes to another request, or to another power, does not hold here.
    let mut other = ask.clone();
    other.request = "cd".repeat(32);
    assert!(check(&[said(&DANA), yes(&team, &other, &NED, false, at + 60_000)]).unwrap_err().contains("1 of 2"));
    let other_power = asked(&team, &BOT, STAGING, at);
    assert!(check(&[said(&DANA), yes(&team, &other_power, &NED, false, at + 60_000)]).unwrap_err().contains("1 of 2"));
    // A yes that does not hold is left out and the rest are counted: one bad yes does not spoil an ask.
    assert!(check(&[said(&DANA), yes(&team, &other, &ERIN, false, at + 60_000), said(&NED)]).is_ok());
    // A yes signed as an emergency is not a plain yes, nor the reverse; one dated ahead of now does not count yet.
    let mut flipped = yes(&team, &ask, &NED, true, at + 60_000);
    flipped.emergency = false;
    assert!(check(&[said(&DANA), flipped]).unwrap_err().contains("1 of 2"));
    let mut flipped = yes(&team, &ask, &SAM, false, at + 60_000);
    flipped.emergency = true;
    assert!(check(&[flipped]).unwrap_err().contains("0 of 2"));
    assert!(check(&[said(&DANA), yes(&team, &ask, &NED, false, now + HOUR_MS)]).unwrap_err().contains("1 of 2"));
    assert!(check_ask(&team, &other, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("does not hold"), "the ask was signed for one request");
    // An ask waits a day. A yes after that does not count, and an approved ask does not run late.
    assert!(check(&[said(&DANA), yes(&team, &ask, &NED, false, at + 2 * DAY_MS)]).unwrap_err().contains("1 of 2"));
    assert!(check_ask(&team, &ask, &[said(&DANA), said(&NED)], at + 3 * DAY_MS, &NoRecords).unwrap_err().contains("run out"));
    assert!(check_ask(&team, &asked(&team, &BOT, PROD, now + DAY_MS), &[], now, &NoRecords).unwrap_err().contains("future"));
    // An owner says yes alone only as an emergency, which the agreement here allows, and it is marked.
    let urgent = check(&[yes(&team, &ask, &SAM, true, at + 60_000)]).unwrap();
    assert_eq!((urgent.by, urgent.emergency), (vec![did(&SAM)], true));
    assert!(check(&[yes(&team, &ask, &DANA, true, at + 60_000)]).unwrap_err().contains("0 of 2"), "not an owner");
    let strict = team_that_asks("at_most_one", &|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["emergency"] = json!("no")).unwrap();
    let strict_ask = asked(&strict, &BOT, PROD, at);
    assert!(check_ask(&strict, &strict_ask, &[yes(&strict, &strict_ask, &SAM, true, at + 60_000)], now, &NoRecords).unwrap_err().contains("0 of 2"));

    // An ask and a yes read back as they were written, and nothing else reads as one.
    let ask_schema: Value = serde_json::from_str(crate::ASK_SCHEMA).expect("the schema is JSON");
    assert_eq!((ask_schema["oneOf"][0]["properties"]["format"]["const"].clone(), ask_schema["oneOf"][1]["properties"]["format"]["const"].clone()), (json!(ASK_FORMAT), json!(YES_FORMAT)));
    let (written, a_yes) = (ask.to_value(), said(&DANA).to_value());
    assert_eq!((Asked::from_value(&written).unwrap(), Yes::from_value(&a_yes).unwrap()), (ask.clone(), said(&DANA)));
    for (shape, value) in [(&ask_schema["oneOf"][0], &written), (&ask_schema["oneOf"][1], &a_yes)] {
        let mut keys: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
        let mut required: Vec<String> = shape["required"].as_array().unwrap().iter().map(|k| k.as_str().unwrap().to_string()).collect();
        keys.sort();
        required.sort();
        assert_eq!(keys, required);
    }
    let mut more = written.clone();
    more["also"] = json!(1);
    assert!(Asked::from_value(&more).unwrap_err().contains("not part of it"));
    assert!(Asked::from_value(&a_yes).is_err() && Yes::from_value(&written).is_err());
    // A yes that names another ask is left out, whatever it signs.
    let mut misnamed = said(&NED);
    misnamed.ask = other.hash();
    assert!(check(&[said(&DANA), misnamed]).unwrap_err().contains("1 of 2"));
    // A person in ops asks too, and needs one other: her own yes is none, and an AI's never is.
    let hers = asked(&team, &DANA, PROD, at);
    let to_hers = |who: &[u8; 32]| check_ask(&team, &hers, &[yes(&team, &hers, who, false, at + 60_000)], now, &NoRecords);
    assert!(to_hers(&DANA).unwrap_err().contains("0 of 1"));
    assert!(to_hers(&BOT).unwrap_err().contains("0 of 1"));
    assert_eq!(to_hers(&NED).unwrap().by, vec![did(&NED)]);
    // Someone who acts without asking has nothing to ask; someone without the power, nothing either.
    assert!(check_ask(&team, &asked(&team, &SAM, PROD, at), &[], now, &NoRecords).unwrap_err().contains("nothing to ask"));
    assert!(check_ask(&team, &asked(&team, &BOT, STAGING, at), &[], now, &NoRecords).unwrap_err().contains("nothing to ask"));
    assert!(check_ask(&team, &asked(&team, &MIA, PROD, at), &[], now, &NoRecords).unwrap_err().contains("do not hold"));
    assert!(check_ask(&team, &asked(&team, &DEVICE, PROD, at), &[], now, &NoRecords).unwrap_err().contains("not a member"));

    // The people who answer for an AI: like anyone, or not at all, as the agreement says.
    for (choice, erin_alone_with_dana, erin_counts) in [("may", true, 3), ("may_not", false, 2)] {
        let team = team_that_asks(choice, &|_| ()).unwrap();
        let ask = asked(&team, &BOT, PROD, at);
        let both = [yes(&team, &ask, &ERIN, false, at + 1), yes(&team, &ask, &DANA, false, at + 1)];
        assert_eq!(check_ask(&team, &ask, &both, now, &NoRecords).is_ok(), erin_alone_with_dana, "{choice}");
        assert_eq!(team.can_say_yes(team.member(&did(&BOT)).unwrap(), PROD).len(), erin_counts, "{choice}");
    }

    // While the tool or the AI is paused there is nothing to approve.
    let by = |state: &State, act: Act, who: &[u8; 32], signers: &[&[u8; 32]]| go(state, &change(state, act, who, signers, who));
    let stopped = by(&team, Act::PauseTool { tool: "app:your-own-ai:gcloud".into() }, &NED, &[&NED]).unwrap();
    assert_eq!(may(&stopped, &BOT, now), (none.clone(), none.clone()));
    assert!(check_ask(&stopped, &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("paused"));
    let ai_stopped = by(&team, Act::PauseAi { ai: did(&BOT) }, &MIA, &[&MIA]).unwrap();
    assert!(check_ask(&ai_stopped, &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("paused"));

    // A yes that stands: two of ops allow the AI's production deploys for
    // the next eight hours, which is as long as the agreement lets one stand.
    let begins = T0 + 10_000 + team.number * 1000;
    let standing = |hours: u64| Act::StandingYes { member: did(&BOT), power: PROD.into(), until: begins + hours * HOUR_MS, since: team.asks_from.clone() };
    assert_eq!((team.progress(&standing(8), &[did(&DANA)]).have, team.progress(&standing(8), &[did(&DANA)]).needed), (1, 2));
    assert!(by(&team, standing(8), &DANA, &[&DANA]).unwrap_err().contains("1 of 2 said yes"));
    assert!(by(&team, standing(9), &DANA, &[&DANA, &NED]).unwrap_err().contains("not for so long"));
    assert!(by(&team, standing(0), &DANA, &[&DANA, &NED]).unwrap_err().contains("later than it begins"));
    assert!(by(&team, Act::StandingYes { member: did(&DANA), power: PROD.into(), until: begins + HOUR_MS, since: team.asks_from.clone() }, &NED, &[&NED]).unwrap_err().contains("allows no standing yes"));
    assert!(by(&team, Act::StandingYes { member: did(&SAM), power: PROD.into(), until: begins + HOUR_MS, since: team.asks_from.clone() }, &NED, &[&NED]).unwrap_err().contains("nothing to say yes to"));
    // A person's Vault checks one before it signs: who could say yes, or why not.
    let written = change(&team, standing(8), &DANA, &[&DANA], &DANA).proposal;
    assert_eq!(team.check_standing(&written).unwrap(), sorted(&[&DANA, &NED, &ERIN]));
    assert!(team.check_standing(&change(&team, standing(9), &DANA, &[&DANA], &DANA).proposal).unwrap_err().contains("not for so long"));
    let mut ahead_of_a_pause = written.clone();
    ahead_of_a_pause.act = Act::StandingYes { member: did(&BOT), power: PROD.into(), until: begins + HOUR_MS, since: "ab".repeat(32) };
    assert!(team.check_standing(&ahead_of_a_pause).unwrap_err().contains("put again"));
    let allowed = by(&team, standing(8), &DANA, &[&DANA, &NED]).unwrap();
    assert_eq!((allowed.standing.len(), allowed.standing[0].by.len()), (1, 2));
    assert_eq!(may(&allowed, &BOT, begins + HOUR_MS), (vec![PROD.to_string(), STAGING.to_string()], none.clone()));
    assert_eq!(may(&allowed, &BOT, begins + 9 * HOUR_MS), (vec![STAGING.to_string()], vec![PROD.to_string()]), "it has an end");
    assert_eq!(may(&allowed, &DANA, begins + HOUR_MS).1, [PROD], "it is the AI's, nobody else's");
    // Any pause ends it, and resuming does not bring it back.
    let paused = by(&allowed, Act::PauseTool { tool: "app:your-own-ai:gcloud".into() }, &ERIN, &[&ERIN]).unwrap();
    assert!(paused.standing.is_empty());
    assert!(by(&paused, Act::ResumeTool { tool: "app:your-own-ai:gcloud".into(), since: "ab".repeat(32) }, &ERIN, &[&ERIN]).unwrap_err().contains("changed since this resume was written"));
    let resumed = by(&paused, Act::ResumeTool { tool: "app:your-own-ai:gcloud".into(), since: String::new() }, &ERIN, &[&ERIN]).unwrap();
    assert_eq!(may(&resumed, &BOT, begins + HOUR_MS), (vec![STAGING.to_string()], vec![PROD.to_string()]));
    assert!(by(&allowed, Act::PauseAi { ai: did(&BOT) }, &MIA, &[&MIA]).unwrap().standing.is_empty());
    assert!(by(&paused, standing(8), &DANA, &[&DANA, &NED]).unwrap_err().contains("put again"));
    // One written before the pause is not placed after the resume, and an ask from before it is put again.
    assert!(by(&resumed, standing(8), &DANA, &[&DANA, &NED]).unwrap_err().contains("put again"));
    assert!(check_ask(&resumed, &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("put again"));
    assert_eq!((&team.asks_from, &allowed.asks_from, &paused.asks_from, &resumed.asks_from), (&team.team, &team.team, &paused.head, &resumed.head));
    // So does one from before someone was removed or a role was taken away.
    let without = by(&team, Act::Remove { member: did(&MIA) }, &SAM, &[&SAM]).unwrap();
    assert!(check_ask(&without, &ask, &[said(&DANA), said(&NED)], now, &NoRecords).unwrap_err().contains("put again"));
    // A person's Vault checks an ask before it signs a yes: who could say yes, or why not.
    assert_eq!(check_asked(&team, &ask, now, &NoRecords).unwrap(), sorted(&[&DANA, &NED, &ERIN]));
    assert!(check_asked(&resumed, &ask, now, &NoRecords).unwrap_err().contains("put again"));
    assert!(check_asked(&team, &ask, at + 3 * DAY_MS, &NoRecords).unwrap_err().contains("run out"));
    assert!(check_asked(&team, &other, now, &NoRecords).unwrap_err().contains("does not hold"));
    let again = Act::StandingYes { member: did(&BOT), power: PROD.into(), until: T0 + 10_000 + resumed.number * 1000 + HOUR_MS, since: resumed.asks_from.clone() };
    assert_eq!(by(&resumed, again, &DANA, &[&DANA, &NED]).unwrap().standing.len(), 1);
    // An AI proposes none, for itself or anyone.
    assert!(by(&team, standing(8), &BOT, &[&BOT, &DANA, &NED]).unwrap_err().contains("An AI proposed"));
    // It stands only while the people who gave it are enough to give it: Ned is removed, and it ends.
    assert!(by(&allowed, Act::Remove { member: did(&NED) }, &SAM, &[&SAM]).unwrap().standing.is_empty());
    // One dated ahead counts for nothing until its own beginning, so it is never longer than the agreement allows.
    let ahead = T0 + 400 * DAY_MS;
    let proposal = Proposal { team: team.team.clone(), act: Act::StandingYes { member: did(&BOT), power: PROD.into(), until: ahead + 8 * HOUR_MS, since: team.asks_from.clone() }, by: did(&DANA), at: ahead, open_until: None, note: None, using: None, rests_on: None };
    let hash = proposal.hash();
    let signatures = [&DANA, &NED].iter().map(|seed| sign(*seed, &sign_text(&team.team, &hash, &did(*seed), ahead + 1), ahead + 1)).collect();
    let placed = sign(&DANA, &place_text(&team.team, &hash, &team.head, team.number + 1, &did(&DANA), ahead + 2), ahead + 2);
    let dated_ahead = go(&team, &Entry { proposal, signatures, previous: team.head.clone(), number: team.number + 1, placed }).unwrap();
    assert_eq!(may(&dated_ahead, &BOT, now), (vec![STAGING.to_string()], vec![PROD.to_string()]));
    assert_eq!(may(&dated_ahead, &BOT, T0 + 89 * DAY_MS).1, [PROD]);
    // Ended early by someone who could say yes; not by someone who could not. Gone when the AI is.
    let end = Act::EndStandingYes { member: did(&BOT), power: PROD.into() };
    assert!(by(&allowed, end.clone(), &MIA, &[&MIA]).unwrap_err().contains("ended by"));
    assert!(by(&allowed, end.clone(), &ERIN, &[&ERIN]).unwrap().standing.is_empty());
    assert!(by(&team, end, &ERIN, &[&ERIN]).unwrap_err().contains("no standing yes"));
    assert!(by(&allowed, Act::Remove { member: did(&BOT) }, &SAM, &[&SAM]).unwrap().standing.is_empty());
    // A yes stood under the agreement it was given under: a new agreement ends it.
    let mut next = agreement_that_asks("may_not", &|_| ());
    next["replaces"] = json!(allowed.rules.hash);
    without_keys(&mut next);
    assert!(by(&allowed, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM]).unwrap().standing.is_empty());
    // The count is never made smaller. With Dana and Ned gone, Erin, who
    // answers for the AI, is the only one left who can say yes: one of
    // two, which is not enough.
    let fewer = by(&by(&team, Act::Remove { member: did(&DANA) }, &SAM, &[&SAM]).unwrap(), Act::Remove { member: did(&NED) }, &SAM, &[&SAM]).unwrap();
    let lone = asked(&fewer, &BOT, PROD, at);
    assert!(check_ask(&fewer, &lone, &[yes(&fewer, &lone, &ERIN, false, at + 1)], now, &NoRecords).unwrap_err().contains("1 of 2"));
    // Where everyone must say yes and one may be the answerer's, that is everyone else: Erin's is not required.
    let everyone = team_that_asks("at_most_one", &|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["needed"] = json!("all")).unwrap();
    let to_all = asked(&everyone, &BOT, PROD, at);
    assert!(check_ask(&everyone, &to_all, &[yes(&everyone, &to_all, &DANA, false, at + 1), yes(&everyone, &to_all, &NED, false, at + 1)], now, &NoRecords).is_ok());
    assert!(check_ask(&everyone, &to_all, &[yes(&everyone, &to_all, &DANA, false, at + 1), yes(&everyone, &to_all, &ERIN, false, at + 1)], now, &NoRecords).unwrap_err().contains("1 of 2"));
    // A share is of everyone else too: Erin's yes is not required, and does not stand in for one of theirs.
    let most = team_that_asks("at_most_one", &|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["needed"] = json!("three_quarters")).unwrap();
    let to_most = asked(&most, &BOT, PROD, at);
    assert!(check_ask(&most, &to_most, &[yes(&most, &to_most, &DANA, false, at + 1), yes(&most, &to_most, &NED, false, at + 1)], now, &NoRecords).is_ok());
    assert!(check_ask(&most, &to_most, &[yes(&most, &to_most, &DANA, false, at + 1), yes(&most, &to_most, &ERIN, false, at + 1)], now, &NoRecords).unwrap_err().contains("1 of 2"));
    let half = team_that_asks("at_most_one", &|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["needed"] = json!("more_than_half")).unwrap();
    let to_half = asked(&half, &BOT, PROD, at);
    assert!(check_ask(&half, &to_half, &[yes(&half, &to_half, &DANA, false, at + 1), yes(&half, &to_half, &ERIN, false, at + 1)], now, &NoRecords).unwrap_err().contains("1 of 2"));
    // An owner who answers for the AI does not say yes alone to its ask, unless their yes counts like anyone's.
    for (choice, alone) in [("may_not", false), ("at_most_one", false), ("may", true)] {
        let team = team_that_asks(choice, &|_| ()).unwrap();
        let team = by(&team, give(&ERIN, "owner"), &SAM, &[&SAM]).unwrap();
        let ask = asked(&team, &BOT, PROD, at);
        assert_eq!(check_ask(&team, &ask, &[yes(&team, &ask, &ERIN, true, at + 1)], now, &NoRecords).is_ok(), alone, "{choice}");
        assert!(check_ask(&team, &ask, &[yes(&team, &ask, &SAM, true, at + 1)], now, &NoRecords).unwrap().emergency);
    }
    // An AI never holds a power more freely than who answers for it. The
    // agreement lets the helper role start production deploys itself,
    // but here Erin, who answers for this AI, is in ops and must ask: so
    // it asks as she does, and her own yes to it is none.
    let freer = team_that_asks("may", &|document| {
        document["blocks"][2]["custom"]["how"]["helper"][PROD] = json!("do");
        document["blocks"][0]["roles"]["ops"] = json!(dids(&[&DANA, &NED, &ERIN]));
        document["blocks"][0]["roles"].as_object_mut().unwrap().remove("lead");
    }).unwrap();
    assert_eq!(may(&freer, &BOT, now), (vec![STAGING.to_string()], vec![PROD.to_string()]));
    let its = asked(&freer, &BOT, PROD, at);
    assert!(check_ask(&freer, &its, &[], now, &NoRecords).unwrap_err().contains("0 of 1"));
    assert!(check_ask(&freer, &its, &[yes(&freer, &its, &ERIN, false, at + 1)], now, &NoRecords).unwrap_err().contains("0 of 1"));
    assert_eq!(check_asked(&freer, &its, now, &NoRecords).unwrap(), sorted(&[&DANA, &NED]));
    // The same where the AI's own role asks: someone who must ask for a power says no yes to their AI's use of it.
    // And the AI's own rule still holds: two, neither of them Erin.
    let own = team_that_asks("may", &|document| {
        document["blocks"][0]["roles"]["ops"] = json!(dids(&[&DANA, &NED, &ERIN]));
        document["blocks"][0]["roles"].as_object_mut().unwrap().remove("lead");
    }).unwrap();
    let own_ask = asked(&own, &BOT, PROD, at);
    let to_own = |who: &[&[u8; 32]]| check_ask(&own, &own_ask, &who.iter().map(|seed| yes(&own, &own_ask, seed, false, at + 1)).collect::<Vec<_>>(), now, &NoRecords);
    assert!(to_own(&[&DANA]).unwrap_err().contains("1 of 2"));
    assert!(to_own(&[&DANA, &ERIN]).unwrap_err().contains("1 of 2"));
    assert_eq!(to_own(&[&DANA, &NED]).unwrap().by.len(), 2);
    assert_eq!(own.also_asks(own.member(&did(&BOT)).unwrap(), PROD).len(), 1);
    // Erin's own rule lets no yes stand, so none stands for her AI either.
    let for_bot = Act::StandingYes { member: did(&BOT), power: PROD.into(), until: T0 + 10_000 + own.number * 1000 + HOUR_MS, since: own.asks_from.clone() };
    assert!(own.check_standing(&change(&own, for_bot.clone(), &DANA, &[&DANA], &DANA).proposal).unwrap_err().contains("for them the agreement allows no standing yes"));
    assert!(by(&own, for_bot, &DANA, &[&DANA, &NED]).unwrap_err().contains("for them the agreement allows no standing yes"));
    // Nor does its ask wait longer than hers would: her rule here waits an hour, its own a day.
    let short = team_that_asks("may", &|document| {
        document["blocks"][0]["roles"]["ops"] = json!(dids(&[&DANA, &NED, &ERIN]));
        document["blocks"][0]["roles"].as_object_mut().unwrap().remove("lead");
        document["blocks"][2]["custom"]["how"]["ops"][PROD]["waits_hours"] = json!(1);
    }).unwrap();
    let old = asked(&short, &BOT, PROD, now - 3 * HOUR_MS);
    let fresh = asked(&short, &BOT, PROD, now - HOUR_MS / 2);
    let both = |ask: &Asked| [yes(&short, ask, &DANA, false, ask.signed.at + 1), yes(&short, ask, &NED, false, ask.signed.at + 1)];
    assert!(check_ask(&short, &old, &both(&old), now, &NoRecords).unwrap_err().contains("run out"));
    assert!(check_asked(&short, &old, now, &NoRecords).unwrap_err().contains("run out"));
    assert!(check_ask(&short, &fresh, &both(&fresh), now, &NoRecords).is_ok());
    // An owner's yes alone counts for it only where both rules allow an emergency: here both do.
    assert!(check_ask(&short, &fresh, &[yes(&short, &fresh, &SAM, true, fresh.signed.at + 1)], now, &NoRecords).unwrap().emergency);
    let one_side = team_that_asks("may", &|document| {
        document["blocks"][0]["roles"]["ops"] = json!(dids(&[&DANA, &NED, &ERIN]));
        document["blocks"][0]["roles"].as_object_mut().unwrap().remove("lead");
        document["blocks"][2]["custom"]["how"]["ops"][PROD]["emergency"] = json!("no");
    }).unwrap();
    let urgent = asked(&one_side, &BOT, PROD, at);
    assert!(check_ask(&one_side, &urgent, &[yes(&one_side, &urgent, &SAM, true, at + 1)], now, &NoRecords).is_err());
    assert_eq!(check_ask(&freer, &its, &[yes(&freer, &its, &DANA, false, at + 1)], now, &NoRecords).unwrap().by, vec![did(&DANA)]);
    // Someone in two roles acts without asking where either lets them: Dana, in ops, is made an owner too.
    let both = by(&team, give(&DANA, "owner"), &SAM, &[&SAM]).unwrap();
    assert_eq!(may(&both, &DANA, now), (vec![PROD.to_string(), STAGING.to_string()], none));
    assert_eq!(both.held(both.member(&did(&DANA)).unwrap(), PROD), Held::Do);
}

#[test]
fn how_an_ai_holds_a_power_is_never_left_unsaid() {
    let says = |edit: &dyn Fn(&mut Value)| team_that_asks("may", edit).err().unwrap_or_default();
    let how = |document: &mut Value| document["blocks"][2]["custom"].as_object_mut().unwrap().remove("how");
    assert_eq!(says(&|_| ()), "");
    // A role an AI can be given says how each power of an app's own is held.
    let missing = says(&|document| { document["blocks"][2]["custom"]["how"]["helper"].as_object_mut().unwrap().remove(PROD); });
    assert!(missing.contains(&format!("how.helper.{PROD}")) && missing.contains("is missing. An AI can be given the role helper"), "{missing}");
    let all = says(&|document| { how(document); });
    assert!(all.contains(&format!("how.helper.{STAGING}")) && all.contains(&format!("how.helper.{PROD}")) && !all.contains("how.ops"), "a role no AI can hold needs no answer: {all}");
    // Each part of an ask is asked for by name, and said once.
    for (key, sentence) in [("ask", "who asks"), ("yes_from", "who can say yes"), ("needed", "how many must say yes"), ("those_who_answer", "answer for an AI"), ("waits_hours", "how long an ask waits"), ("standing_yes", "stand for a while"), ("emergency", "cannot be reached")] {
        let said = says(&|document| { document["blocks"][2]["custom"]["how"]["helper"][PROD].as_object_mut().unwrap().remove(key); });
        assert!(said.contains(sentence) && !said.contains("is missing"), "{key}: {said}");
    }
    for (key, bad) in [("yes_from", json!([])), ("yes_from", json!(["ops", "ops"])), ("needed", json!(0)), ("waits_hours", json!(721)), ("standing_yes", json!({ "up_to_hours": 0 })), ("standing_yes", json!(true)), ("emergency", json!("always")), ("ask", json!("people"))] {
        let said = says(&|document| document["blocks"][2]["custom"]["how"]["helper"][PROD][key] = bad.clone());
        assert!(said.contains(&format!("how.helper.{PROD}")) && !said.contains("is missing"), "{key} {bad}: {said}");
    }
    assert!(says(&|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["also"] = json!(1)).contains("not something an ask states"));
    assert!(says(&|document| document["blocks"][2]["custom"]["how"]["helper"][PROD] = json!("ask")).contains("must be \\\"do\\\""));
    // What does not read at all is one sentence, with no "is missing" for each power under it.
    for bad in [("how", None), ("how", Some("helper"))] {
        let said = says(&|document| match bad.1 {
            None => document["blocks"][2]["custom"]["how"] = json!([]),
            Some(role) => document["blocks"][2]["custom"]["how"][role] = json!("do"),
        });
        assert!(said.contains("must be an object") && !said.contains("is missing") && said.matches("blocks[").count() == 1, "{said}");
    }
    // Only of a power the role holds, with a yes from roles the team has.
    assert!(says(&|document| document["blocks"][2]["custom"]["how"]["editor"] = json!({ PROD: "do" })).contains("does not give that role"));
    assert!(says(&|document| document["blocks"][2]["custom"]["how"]["captain"] = json!({ PROD: "do" })).contains("does not give that role"));
    assert!(says(&|document| document["blocks"][2]["custom"]["how"]["helper"][PROD]["yes_from"] = json!(["captain"])).contains("takes a yes from the role captain"));
    // A change to how a power is held is a change of the agreement like any other.
    let (old, new) = (team_that_asks("may", &|_| ()).unwrap().rules, team_that_asks("may_not", &|_| ()).unwrap().rules);
    assert!(!old.tightened_by(&new) && old.tightened_by(&old.clone()));
    assert_eq!((tool_of(PROD), tool_of("app:proofpoll:vote"), tool_of("app:proofpoll")), ("app:your-own-ai:gcloud", "app:proofpoll:vote", "app:proofpoll"));
}

#[test]
fn a_power_of_an_apps_own_is_signed_with_its_words_and_its_limits() {
    let read = |edit: &dyn Fn(&mut Value)| rules(&agreement_that_asks("may", edit)).map(|(rules, _)| rules).map_err(|problems| problems.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(" | "));
    // The words people signed are the agreement's own, whatever the app's listing says later.
    let plain = read(&|document| document["blocks"][1]["custom"]["says"][PROD] = json!("Start a deploy of the website to production")).unwrap();
    assert_eq!((plain.says(PROD), plain.says("app:other:thing")), (Some("Start a deploy of the website to production"), None));
    // Nobody signs for a power they cannot read: each one a role holds has its words, asked for by name.
    let missing = read(&|document| { document["blocks"][1]["custom"]["says"].as_object_mut().unwrap().remove(PROD); }).unwrap_err();
    assert!(missing.contains(&format!("says.{PROD}: is missing")) && !missing.contains(" | "), "{missing}");
    let none = read(&|document| { document["blocks"][1]["custom"].as_object_mut().unwrap().remove("says"); }).unwrap_err();
    assert!(none.contains(&format!("says.{PROD}: is missing")) && none.contains(&format!("says.{STAGING}: is missing")), "{none}");
    for bad in [json!(""), json!("   "), json!(7), json!("x".repeat(MAX_SAYS + 1)), json!("two\nlines"), json!("hidden\u{202E}text")] {
        let said = read(&|document| document["blocks"][1]["custom"]["says"][PROD] = bad.clone()).unwrap_err();
        assert!(said.contains(&format!("says.{PROD}")) && !said.contains("is missing") && !said.contains(" | "), "{bad}: {said}");
    }
    assert!(read(&|document| document["blocks"][1]["custom"]["says"]["app:other:thing"] = json!("Something")).unwrap_err().contains("words for a power no role holds"));
    let not_object = read(&|document| document["blocks"][1]["custom"]["says"] = json!([])).unwrap_err();
    assert!(not_object.contains("says: must be an object") && !not_object.contains(" | "), "{not_object}");

    // An app's own limits on a power as a role holds it: signed and shown, and kept as written for the app to check.
    let limited = read(&|document| document["blocks"][2]["custom"]["limits"] = json!({ "helper": { STAGING: { "times_a_day": 5, "tell": ["ops"], "between": "09:00-17:00" } } })).unwrap();
    assert_eq!(limited.limits("helper", STAGING), Some(r#"{"between":"09:00-17:00","tell":["ops"],"times_a_day":5}"#));
    assert_eq!((limited.limits("ops", STAGING), plain.limits("helper", STAGING)), (None, None));
    for bad in [json!({}), json!("five a day"), json!({ "note": "x".repeat(MAX_LIMITS_BYTES) })] {
        assert!(read(&|document| document["blocks"][2]["custom"]["limits"] = json!({ "helper": { STAGING: bad.clone() } })).unwrap_err().contains(&format!("limits.helper.{STAGING}: must be an object of the app's own")), "{bad}");
    }
    assert!(read(&|document| document["blocks"][2]["custom"]["limits"] = json!({ "editor": { STAGING: { "times_a_day": 5 } } })).unwrap_err().contains("does not give that role"));
    assert!(read(&|document| document["blocks"][2]["custom"]["limits"] = json!([])).unwrap_err().contains("limits: must be an object"));
    // A change to the words or to a limit is a change of the agreement like any other, not a tightening.
    let reworded = read(&|document| document["blocks"][1]["custom"]["says"][PROD] = json!("Start any deploy")).unwrap();
    assert!(!plain.tightened_by(&reworded) && !plain.tightened_by(&limited) && !limited.tightened_by(&plain) && plain.tightened_by(&plain.clone()));
}

#[test]
fn a_team_says_what_it_is_in_its_own_word_and_no_rule_reads_it() {
    let plain = agreement(&[&SAM], &[&DANA], json!({}));
    let (before, _) = rules(&plain).expect("a team's agreement");
    assert_eq!(before.is_a, None);
    let mut named = plain.clone();
    named["blocks"][1]["custom"]["is"] = json!("  a cooperative ");
    let (after, _) = rules(&named).expect("a team's agreement");
    assert_eq!(after.is_a.as_deref(), Some("a cooperative"));
    // Nothing but the word differs: the same roles, counts and keeping.
    assert_eq!((&after.roles, after.needed(May::RemoveMember), &after.pause, after.added), (&before.roles, before.needed(May::RemoveMember), &before.pause, before.added));
    // A new word is a change to the agreement like any other, not a tightening.
    assert!(!before.tightened_by(&after));
    for wrong in [json!(""), json!("   "), json!(7), json!("x".repeat(MAX_IS + 1)), json!("two\nlines")] {
        let mut document = plain.clone();
        document["blocks"][1]["custom"]["is"] = wrong.clone();
        let problems = rules(&document).expect_err("refused");
        assert!(problems.iter().any(|problem| problem.says.contains("what the team calls itself")), "{wrong}: {problems:?}");
    }
}

// ── Rules that come into force later ─────────────────────────────────

/// A later stage: the team's whole rules from then on. `member_may` is
/// what the role member may do in it.
fn stage(id: &str, when: Value, member_may: Value) -> Value {
    json!({ "id": id, "when": when, "says": "From then on every member has a say in changing this agreement.", "blocks": [
        { "block": "roles", "text": "Owners run the team. Editors can invite. Members take part, and have a say.",
          "custom": { "roles": { "owner": OWNER, "editor": ["add_member", "read", "contribute"], "member": member_may } } },
        { "block": "who_may", "text": "As set out here.",
          "custom": { "needed": { "add_member": 1, "remove_member": 1, "give_role": 1, "change_agreement": "all", "end_team": "all", "sign": 1, "tighten": "all" }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "pause": { "ais": "every_person" } } },
        { "block": "keeping", "text": "What someone added stays with the team and they may keep a copy. They keep what they had received.",
          "custom": { "added": "team_keeps_and_copy", "received": "keep", "when_ended": "keep", "keep_days": "no_limit" } }
    ] })
}

/// Saying a stage's event has happened, under the agreement in force.
fn happened(state: &State, event: &str) -> Act {
    Act::Happened { event: event.into(), agreement: state.rules.hash.clone() }
}

fn plain() -> Value {
    json!(["read", "contribute"])
}

fn by_an_owner() -> Value {
    json!({ "confirmed_by": { "roles": ["owner"] }, "needed": 1 })
}

fn with_a_say() -> Value {
    json!(["read", "contribute", "change_agreement"])
}

fn team_with_later(owners: &[&[u8; 32]], members: &[&[u8; 32]], later: Value) -> State {
    let mut document = agreement(owners, members, json!({}));
    document["blocks"][2]["custom"]["later"] = later;
    let records = signed(&document, &[owners, members].concat());
    found(&document, &records, &NoRecords).expect("the team is founded")
}

fn later_problem(later: Value) -> String {
    let mut document = agreement(&[&SAM], &[&DANA], json!({}));
    document["blocks"][2]["custom"]["later"] = later;
    rules(&document).expect_err("refused").iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" | ")
}

#[test]
fn a_stage_that_waits_on_the_teams_size_comes_into_force_by_itself() {
    let state = team_with_later(&[&SAM], &[&DANA], json!([stage("everyone_has_a_say", json!({ "people": 3 }), with_a_say())]));
    assert_eq!((state.to_come().len(), state.happened.len()), (1, 0));
    assert!(!state.may_change(&did(&DANA)), "two people: the first rules hold");
    // The third person joins, and the stage is in force with that change. Nobody signs for it.
    let joins = change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM);
    let grown = go(&state, &joins).unwrap();
    assert_eq!(grown.happened, vec![("everyone_has_a_say".to_string(), joins.hash())]);
    assert!(grown.to_come().is_empty() && grown.rules.later.len() == 1, "it stays listed, and is no longer to come");
    assert!(grown.may_change(&did(&DANA)) && grown.may_change(&did(&ERIN)));
    assert_eq!(grown.asks_from, joins.hash(), "what was asked under the first rules is put again");
    // It cannot be said to have happened: it already has, and never by hand.
    let said = change(&grown, happened(&grown, "everyone_has_a_say"), &SAM, &[&SAM], &SAM);
    assert!(go(&grown, &said).unwrap_err().contains("already in force"));
    let early = change(&state, happened(&state, "everyone_has_a_say"), &SAM, &[&SAM], &SAM);
    assert!(go(&state, &early).unwrap_err().contains("by itself"));
    let unknown = change(&state, happened(&state, "something_else"), &SAM, &[&SAM], &SAM);
    assert!(go(&state, &unknown).unwrap_err().contains("names no such later stage"));
    // A team that starts with enough people starts under the stage.
    let large = team_with_later(&[&SAM], &[&DANA, &ERIN], json!([stage("everyone_has_a_say", json!({ "people": 3 }), with_a_say())]));
    assert_eq!(large.happened, vec![("everyone_has_a_say".to_string(), large.team.clone())]);
    assert!(large.may_change(&did(&ERIN)));
}

#[test]
fn a_stage_that_waits_on_a_date_is_read_from_a_public_seal_never_from_someones_clock() {
    let state = team_with_later(&[&SAM], &[&DANA], json!([stage("opens", json!({ "from": T0 + 30 * DAY_MS }), with_a_say())]));
    // Any person in the team may say the date has come: it is not theirs to decide.
    let says = change(&state, happened(&state, "opens"), &DANA, &[&DANA], &DANA);
    assert!(go(&state, &says).unwrap_err().contains("network's time"));
    let early = [(says.hash(), T0 + 29 * DAY_MS)];
    assert!(apply(&state, &says, &NoRecords, &sealed_at(&early)).unwrap_err().contains("has not come"));
    let on_time = [(says.hash(), T0 + 30 * DAY_MS)];
    let open = apply(&state, &says, &NoRecords, &sealed_at(&on_time)).unwrap();
    assert_eq!(open.happened, vec![("opens".to_string(), says.hash())]);
    assert!(open.may_change(&did(&DANA)));
    // Someone outside the team says nothing about it.
    let outsider = change(&state, happened(&state, "opens"), &MIA, &[&MIA], &MIA);
    assert!(apply(&state, &outsider, &NoRecords, &sealed_at(&[(outsider.hash(), T0 + 40 * DAY_MS)])).is_err());
}

#[test]
fn a_stage_that_waits_on_the_world_takes_the_word_of_the_people_the_agreement_names() {
    let when = json!({ "confirmed_by": { "roles": ["owner"] }, "needed": 2 });
    let state = team_with_later(&[&SAM, &NED], &[&DANA], json!([stage("registered", when.clone(), with_a_say())]));
    let event = || happened(&state, "registered");
    let alone = change(&state, event(), &SAM, &[&SAM], &SAM);
    assert!(go(&state, &alone).unwrap_err().contains("1 of 2 confirmed"));
    assert_eq!((state.progress(&event(), &[did(&SAM)]).have, state.progress(&event(), &[did(&SAM)]).needed, state.progress(&event(), &[did(&SAM)]).could_sign), (1, 2, vec![did(&NED)]));
    // A member the agreement does not name adds nothing by signing.
    let with_member = change(&state, event(), &SAM, &[&SAM, &DANA], &SAM);
    assert!(go(&state, &with_member).unwrap_err().contains("1 of 2 confirmed"));
    let both = change(&state, event(), &SAM, &[&SAM, &NED], &SAM);
    let registered = go(&state, &both).unwrap();
    assert!(registered.may_change(&did(&DANA)) && registered.to_come().is_empty());
    // The number is never made smaller: one owner cannot be two.
    let one_owner = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", when, with_a_say())]));
    let tries = change(&one_owner, happened(&one_owner, "registered"), &SAM, &[&SAM], &SAM);
    assert!(go(&one_owner, &tries).unwrap_err().contains("1 of 2 confirmed"));
    // "All" of people named alone is every one of them: one who has not joined is not confirmed around.
    let absent = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", json!({ "confirmed_by": { "people": [did(&DANA), did(&ERIN)] }, "needed": "all" }), with_a_say())]));
    assert!(go(&absent, &change(&absent, happened(&absent, "registered"), &DANA, &[&DANA], &DANA)).unwrap_err().contains("1 of 2 confirmed"));
    assert_eq!(absent.progress(&happened(&absent, "registered"), &[did(&DANA)]).needed, 2);
    // A role that confirms is one that may change the agreement: an owner's, given as an owner's is.
    assert!(later_problem(json!([stage("registered", json!({ "confirmed_by": { "roles": ["editor"] }, "needed": 1 }), with_a_say())])).contains("names the role editor, which may not change the agreement until then"));
    let mut loses = stage("first", json!({ "people": 9 }), plain());
    loses["blocks"][0]["custom"]["roles"]["board"] = json!(OWNER);
    let mut by_board = stage("registered", json!({ "confirmed_by": { "roles": ["board"] }, "needed": 1 }), plain());
    by_board["blocks"][0]["custom"]["roles"]["board"] = json!(OWNER);
    assert!(later_problem(json!([loses, by_board])).contains("the role board"), "a role the agreement does not start with confirms nothing");
    // A person named, and everyone: both read.
    let named = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", json!({ "confirmed_by": { "people": [did(&DANA)] }, "needed": "all" }), with_a_say())]));
    let by_sam = change(&named, happened(&named, "registered"), &SAM, &[&SAM], &SAM);
    assert!(go(&named, &by_sam).unwrap_err().contains("0 of 1 confirmed"));
    let by_dana = change(&named, happened(&named, "registered"), &DANA, &[&DANA], &DANA);
    assert!(go(&named, &by_dana).is_ok());
}

#[test]
fn an_ai_the_later_rules_do_not_allow_leaves_the_team_with_them() {
    let state = team_with_later(&[&SAM], &[&DANA], json!([stage("everyone_has_a_say", json!({ "people": 3 }), with_a_say())]));
    let with_bot = go(&state, &change(&state, add_ai(&SAM, "member"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(with_bot.members.iter().any(|member| member.did == did(&BOT)) && with_bot.happened.is_empty(), "an AI is not one of the people counted");
    let joins = change(&with_bot, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM);
    let grown = go(&with_bot, &joins).unwrap();
    assert_eq!(grown.happened.len(), 1);
    assert!(!grown.members.iter().any(|member| member.did == did(&BOT)), "a member now changes the agreement, which no AI can: it is not carried into that");
    assert!(!grown.may_change(&did(&BOT)));
}

#[test]
fn a_later_stage_is_checked_when_the_agreement_is_written() {
    let good = || stage("a", json!({ "people": 3 }), with_a_say());
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut stage = good();
        edit(&mut stage);
        later_problem(json!([stage]))
    };
    assert!(edited(&|stage| { stage["blocks"][0]["custom"]["roles"].as_object_mut().unwrap().remove("editor"); }).contains("no role called editor"));
    // (A person is named to take over, so the stage is not refused first for whom the others could replace.)
    let no_changer = edited(&|stage| {
        stage["blocks"][0]["custom"]["roles"]["owner"] = json!(["add_member", "remove_member", "give_role", "end_team", "sign", "read", "contribute"]);
        stage["blocks"][1]["custom"]["if_someone_cannot_act"] = json!({ "named": did(&NED), "after_days": 30 });
    });
    assert!(no_changer.contains("someone can always change the agreement"), "{no_changer}");
    assert!(edited(&|stage| stage["blocks"][1]["custom"]["later"] = json!([])).contains("later stages of its own"));
    assert!(edited(&|stage| { stage["blocks"].as_array_mut().unwrap().pop(); }).contains("each once"));
    assert!(edited(&|stage| stage["blocks"][1]["custom"]["needed"] = json!({})).contains("does not read as a team's rules"));
    assert!(edited(&|stage| stage["when"] = json!({ "people": 1 })).contains("from 2 to"));
    assert!(edited(&|stage| stage["when"] = json!({ "from": 0 })).contains("milliseconds"));
    assert!(edited(&|stage| stage["when"] = json!({ "people": 3, "from": T0 })).contains("when must be one of"));
    assert!(edited(&|stage| stage["when"] = json!({ "confirmed_by": { "roles": ["board"] }, "needed": 1 })).contains("the role board"));
    assert!(edited(&|stage| stage["when"] = json!({ "confirmed_by": "every_person" })).contains("when must be one of"));
    assert!(edited(&|stage| stage["id"] = json!("Two Words")).contains("needs a name"));
    assert!(edited(&|stage| stage["says"] = json!("  ")).contains("in words"));
    // One sentence can name several things that change at once: it has room for that, and an end.
    assert!(edited(&|stage| stage["says"] = json!("x".repeat(MAX_STAGE_SAYS + 1))).contains("in words"));
    assert!(edited(&|stage| stage["extra"] = json!(1)).contains("nothing else"));
    assert!(later_problem(json!([good(), good()])).contains("another stage too"));
    assert!(later_problem(json!([])).contains("1 to 8"));
    assert!(later_problem(json!((0..9).map(|n| stage(&format!("s{n}"), json!({ "people": 3 }), with_a_say())).collect::<Vec<_>>())).contains("1 to 8"));
    // An agreement with a stage is not a tightening of the one without, nor the other way.
    let plain = rules(&agreement(&[&SAM], &[&DANA], json!({}))).unwrap().0;
    let mut document = agreement(&[&SAM], &[&DANA], json!({}));
    document["blocks"][2]["custom"]["later"] = json!([good()]);
    let staged = rules(&document).unwrap().0;
    assert!(staged.later.len() == 1 && staged.later[0].then.later.is_empty() && staged.later[0].then.hash == staged.hash);
    assert!(!plain.tightened_by(&staged) && !staged.tightened_by(&plain));
}

#[test]
fn saying_that_something_happened_is_written_and_read_back_the_same() {
    let state = team_with_later(&[&SAM], &[&DANA], json!([stage("opens", json!({ "from": T0 + DAY_MS }), with_a_say())]));
    let entry = change(&state, happened(&state, "opens"), &SAM, &[&SAM], &SAM);
    assert_eq!(entry.proposal.act.name(), "happened");
    assert_eq!(Proposal::from_value(&entry.proposal.to_value()).unwrap(), entry.proposal);
    let mut wrong = entry.proposal.to_value();
    wrong["change"]["event"] = json!("Not A Name");
    assert!(Proposal::from_value(&wrong).is_err());
    let mut unversioned = entry.proposal.to_value();
    unversioned["change"].as_object_mut().unwrap().remove("agreement");
    assert!(Proposal::from_value(&unversioned).is_err(), "it always says which version of the agreement it is said under");
}

#[test]
fn the_stages_come_in_the_order_the_agreement_lists_them_and_no_other() {
    // A date first, then something confirmed. The confirmed one waits for the date.
    let stages = json!([stage("opens", json!({ "from": T0 + 30 * DAY_MS }), with_a_say()), stage("registered", by_an_owner(), plain())]);
    let state = team_with_later(&[&SAM], &[&DANA], stages);
    assert_eq!(state.to_come().len(), 2);
    let registered = |state: &State| go(state, &change(state, happened(state, "registered"), &SAM, &[&SAM], &SAM));
    assert!(registered(&state).unwrap_err().contains("has not come yet"));
    let says = change(&state, happened(&state, "opens"), &DANA, &[&DANA], &DANA);
    let open = apply(&state, &says, &NoRecords, &sealed_at(&[(says.hash(), T0 + 31 * DAY_MS)])).unwrap();
    assert!(open.may_change(&did(&DANA)) && open.to_come().len() == 1);
    let both = registered(&open).unwrap();
    assert!(!both.may_change(&did(&DANA)) && both.to_come().is_empty());

    // The same behind one that waits on the team's size.
    let stages = json!([stage("grown", json!({ "people": 3 }), with_a_say()), stage("registered", by_an_owner(), plain())]);
    let state = team_with_later(&[&SAM], &[&DANA], stages);
    assert!(registered(&state).unwrap_err().contains("has not come yet"));
    let three = go(&state, &change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert_eq!(three.happened.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["grown"]);
    let both = registered(&three).unwrap();
    assert_eq!(both.happened.len(), 2);
    assert!(!both.may_change(&did(&DANA)) && both.to_come().is_empty(), "the size stage does not come back over it");

    // One that waits on the team's size waits behind a date too, though the team has the people.
    let stages = json!([stage("opens", json!({ "from": T0 + 30 * DAY_MS }), plain()), stage("grown", json!({ "people": 3 }), with_a_say())]);
    let state = team_with_later(&[&SAM], &[&DANA, &ERIN], stages);
    assert!(state.happened.is_empty());
    let says = change(&state, happened(&state, "opens"), &DANA, &[&DANA], &DANA);
    let open = apply(&state, &says, &NoRecords, &sealed_at(&[(says.hash(), T0 + 31 * DAY_MS)])).unwrap();
    assert_eq!(open.happened, vec![("opens".to_string(), says.hash()), ("grown".to_string(), says.hash())], "and comes with the change that brings the date");

    // A team with the people for two size stages goes through both.
    let two = json!([stage("three", json!({ "people": 3 }), with_a_say()), stage("four", json!({ "people": 4 }), plain())]);
    let large = team_with_later(&[&SAM], &[&DANA, &ERIN, &NED], two.clone());
    assert_eq!(large.happened.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(), ["three", "four"]);
    assert!(!large.may_change(&did(&DANA)) && large.to_come().is_empty());
    // One person at a time, each comes in turn.
    let small = team_with_later(&[&SAM], &[&DANA], two);
    let three = go(&small, &change(&small, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(three.may_change(&did(&DANA)));
    let four = go(&three, &change(&three, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM)).unwrap();
    assert_eq!(four.happened.len(), 2);
    assert!(!four.may_change(&did(&DANA)));
    // A person leaving does not undo a stage.
    let fewer = go(&four, &change(&four, Act::Leave, &NED, &[&NED], &NED)).unwrap();
    assert_eq!(fewer.happened.len(), 2);

    // The order is checked when the agreement is written.
    assert!(later_problem(json!([stage("b", json!({ "people": 4 }), plain()), stage("a", json!({ "people": 3 }), plain())])).contains("not more than the number of a stage listed before it"));
    assert!(later_problem(json!([stage("b", json!({ "people": 3 }), plain()), stage("a", json!({ "people": 3 }), plain())])).contains("not more than"));
    assert!(later_problem(json!([stage("b", json!({ "from": T0 + 2 * DAY_MS }), plain()), stage("a", by_an_owner(), plain()), stage("c", json!({ "from": T0 + DAY_MS }), plain())])).contains("not after the date of a stage listed before it"));
    // A role one stage adds, every stage after it keeps.
    let mut adds = stage("a", json!({ "people": 3 }), plain());
    adds["blocks"][0]["custom"]["roles"]["board"] = json!(["read", "contribute"]);
    assert!(later_problem(json!([adds, stage("b", by_an_owner(), plain())])).contains("no role called board, which a stage listed before it has"));
    // Limits on what a stage may wait for.
    assert!(later_problem(json!([stage("a", json!({ "from": (1u64 << 53) }), plain())])).contains("milliseconds"));
    assert!(later_problem(json!([stage("a", json!({ "confirmed_by": { "people": [did(&DANA)] }, "needed": 2 }), plain())])).contains("only 1 can confirm it"));
}

#[test]
fn a_stage_the_team_could_not_go_on_under_waits_until_it_can() {
    // Under the stage only editors invite, and the team has none.
    let mut only_editors = stage("grown", json!({ "people": 3 }), plain());
    only_editors["blocks"][0]["custom"]["roles"]["owner"] = json!(["remove_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    let state = team_with_later(&[&SAM], &[&DANA], json!([only_editors.clone()]));
    let three = go(&state, &change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(three.happened.is_empty() && three.to_come().len() == 1, "nobody could add a member under it: the first rules go on");
    // Someone is made an editor, and it comes with that change.
    let given = change(&three, give(&DANA, "editor"), &SAM, &[&SAM], &SAM);
    let ready = go(&three, &given).unwrap();
    assert_eq!(ready.happened, vec![("grown".to_string(), given.hash())]);
    assert!(!ready.rules.may("owner").contains(&May::AddMember));

    // The same for one that is said: it is refused with what to do, and said again later.
    let mut dated = only_editors;
    dated["when"] = json!({ "from": T0 + DAY_MS });
    let state = team_with_later(&[&SAM], &[&DANA], json!([dated]));
    let says = change(&state, happened(&state, "grown"), &SAM, &[&SAM], &SAM);
    assert!(apply(&state, &says, &NoRecords, &sealed_at(&[(says.hash(), T0 + 2 * DAY_MS)])).unwrap_err().contains("Change who holds which role"));

    // A stage that names someone to take over from an owner does not come while that person is an owner under it.
    let mut names = stage("registered", by_an_owner(), with_a_say());
    names["blocks"][1]["custom"]["if_someone_cannot_act"] = json!({ "named": did(&ERIN), "phrase_key": phrase_key(&ERIN), "after_days": 30 });
    let state = team_with_later(&[&SAM], &[&DANA], json!([names]));
    let with_erin = go(&state, &change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(go(&with_erin, &change(&with_erin, happened(&with_erin, "registered"), &SAM, &[&SAM], &SAM)).is_err(), "every member would be an owner under it, Erin too");
    assert!(go(&state, &change(&state, happened(&state, "registered"), &SAM, &[&SAM], &SAM)).is_ok(), "with Erin outside the team it comes");
}

#[test]
fn a_stage_says_what_it_waits_for_and_takes_no_power_out_of_the_teams_hands() {
    let wait = |state: &State| state.waits_for(&state.rules.later[0]);
    // Under it only editors remove people, and the team has none. Today an owner can.
    let mut by_editors = stage("registered", by_an_owner(), plain());
    by_editors["blocks"][0]["custom"]["roles"]["owner"] = json!(["add_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    by_editors["blocks"][0]["custom"]["roles"]["editor"] = json!(OWNER);
    let state = team_with_later(&[&SAM], &[&DANA], json!([by_editors.clone()]));
    assert_eq!(wait(&state), [Wait::Nobody(May::RemoveMember)]);
    let says = change(&state, happened(&state, "registered"), &SAM, &[&SAM], &SAM);
    let why = go(&state, &says).unwrap_err();
    assert!(why.contains("Nobody in the team could remove anyone then.") && why.contains("Change who holds which role"), "{why}");
    // Someone is made an editor: it waits for nothing, and comes when it is said.
    let ready = go(&state, &change(&state, give(&DANA, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(wait(&ready).is_empty());
    assert!(go(&ready, &change(&ready, happened(&ready, "registered"), &SAM, &[&SAM], &SAM)).is_ok());

    // By the team's size it waits the same way, and comes with the change that fills the role.
    by_editors["when"] = json!({ "people": 3 });
    let state = team_with_later(&[&SAM], &[&DANA], json!([by_editors]));
    let three = go(&state, &change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert!(three.happened.is_empty() && wait(&three) == [Wait::Nobody(May::RemoveMember)]);
    let given = change(&three, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    assert_eq!(go(&three, &given).unwrap().happened, vec![("registered".to_string(), given.hash())]);

    // One that waits for that is not brought in by the last person who could do it today leaving.
    let mut by_editors = stage("registered", json!({ "people": 2 }), plain());
    by_editors["blocks"][0]["custom"]["roles"]["owner"] = json!(["add_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    by_editors["blocks"][0]["custom"]["roles"]["editor"] = json!(OWNER);
    let mut document = agreement(&[&SAM, &NED], &[&DANA], json!({}));
    document["blocks"][1]["custom"]["roles"]["chief"] = json!(OWNER);
    document["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "change_agreement", "read", "contribute"]);
    document["blocks"][0]["roles"]["chief"] = json!([did(&ERIN)]);
    by_editors["blocks"][0]["custom"]["roles"]["chief"] = json!(OWNER);
    document["blocks"][2]["custom"]["later"] = json!([by_editors]);
    with_keys(&mut document);
    let state = found(&document, &signed(&document, &[&SAM, &NED, &DANA, &ERIN]), &NoRecords).expect("the team is founded");
    assert_eq!(state.happened.len(), 1, "a chief can remove people under it, and there is one");
    document["blocks"][2]["custom"]["later"][0]["blocks"][0]["custom"]["roles"]["chief"] = json!(["read", "contribute"]);
    let state = found(&document, &signed(&document, &[&SAM, &NED, &DANA, &ERIN]), &NoRecords).expect("the team is founded");
    assert!(state.happened.is_empty() && wait(&state) == [Wait::Nobody(May::RemoveMember)]);
    let left = go(&state, &change(&state, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(left.happened.is_empty() && wait(&left) == [Wait::Nobody(May::RemoveMember)], "nobody can remove anyone today either, and it still waits");

    // Every reason is said, each by itself.
    let mut nobody = stage("registered", by_an_owner(), plain());
    nobody["blocks"][0]["custom"]["roles"]["owner"] = json!(["change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    nobody["blocks"][0]["custom"]["roles"]["editor"] = json!(OWNER);
    let state = team_with_later(&[&SAM], &[&DANA], json!([nobody]));
    assert_eq!(wait(&state), [Wait::Nobody(May::AddMember), Wait::Nobody(May::RemoveMember), Wait::Nobody(May::GiveRole)]);
    // One that leaves everyone able to do what they could waits for nothing.
    let free = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", by_an_owner(), with_a_say())]));
    assert!(wait(&free).is_empty());
}

#[test]
fn a_role_is_given_by_those_who_can_do_what_it_can_once_a_later_stage_comes() {
    let with = |later: Value| {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
        document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "give_role", "read", "contribute"]);
        if later != Value::Null {
            document["blocks"][2]["custom"]["later"] = later;
        }
        let state = found(&document, &signed(&document, &[&SAM, &ERIN]), &NoRecords).expect("the team is founded");
        let state = go(&state, &change(&state, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
        go(&state, &change(&state, add(&NED, "editor"), &SAM, &[&SAM, &NED], &SAM)).unwrap()
    };
    let gives = |state: &State, who: &[u8; 32]| go(state, &change(state, give(&NED, "member"), who, &[who], who));
    // An editor gives the role of members, who decide nothing.
    let plainly = with(Value::Null);
    assert!(gives(&plainly, &DANA).is_ok());
    // Members are to change the agreement later, and an editor never will: an owner gives it now.
    let says = json!([stage("registered", by_an_owner(), with_a_say())]);
    let state = with(says);
    assert!(gives(&state, &DANA).is_err());
    assert_eq!(state.progress(&give(&NED, "member"), &[did(&DANA)]).could_sign, [did(&SAM)]);
    assert!(gives(&state, &SAM).is_ok());
    // Whoever hands the team over still gives the role that takes it, though they can do less from then on.
    let mut over = stage("registered", by_an_owner(), json!(OWNER));
    over["blocks"][0]["custom"]["roles"]["owner"] = json!(["change_agreement", "read", "contribute"]);
    assert!(gives(&with(json!([over])), &SAM).is_ok());
    // A role nobody could be given until then is refused when the agreement is written.
    let why = later_problem(json!([stage("registered", by_an_owner(), json!(["read", "contribute", "train"]))]));
    assert!(why.contains("gives the role member something") && why.contains("nobody could be given it until then"), "{why}");
}

#[test]
fn a_stage_waits_for_people_in_a_role_and_brings_its_words() {
    let mut waits = stage("registered", by_an_owner(), with_a_say());
    waits["first"] = json!({ "role": "editor", "at_least": 2 });
    waits["blocks"].as_array_mut().unwrap().push(json!({ "block": "clause", "heading": "The office", "text": "The office is open on weekdays." }));
    let state = team_with_later(&[&SAM], &[&DANA, &ERIN], json!([waits.clone()]));
    let says = |state: &State| go(state, &change(state, happened(state, "registered"), &SAM, &[&SAM], &SAM));
    let gives = |state: &State, who: &[u8; 32]| go(state, &change(state, give(who, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    let wait = |more: u32| vec![Wait::TooFewHold { role: "editor".into(), more }];
    assert_eq!(state.waits_for(&state.rules.later[0]), wait(2));
    assert!(says(&state).unwrap_err().contains("2 more people have to hold the role editor first."));
    let one = gives(&state, &DANA);
    assert!(says(&one).unwrap_err().contains("1 more person has to hold"));
    let two = gives(&one, &ERIN);
    assert!(two.words_that_came().is_empty());
    let came = says(&two).unwrap();
    assert!(came.may_change(&did(&DANA)) && came.words_that_came() == [&StageWords { heading: Some("The office".into()), text: "The office is open on weekdays.".into() }]);
    // Someone suspended is not counted.
    let suspends = Act::Suspend { member: did(&ERIN), agreement: two.rules.hash.clone() };
    let out = go(&two, &change(&two, suspends, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(out.waits_for(&out.rules.later[0]), wait(1));
    // By the team's size, it comes with the change that gives the role.
    let mut grown = waits.clone();
    grown["when"] = json!({ "people": 3 });
    let state = team_with_later(&[&SAM], &[&DANA, &ERIN], json!([grown]));
    assert!(state.happened.is_empty());
    assert_eq!(gives(&gives(&state, &DANA), &ERIN).happened.len(), 1);

    // It is written and read back the same.
    let written = state.rules.blocks(&|_, _| "As set out here.".into());
    assert_eq!((&written[1]["custom"]["later"][0]["first"], &written[1]["custom"]["later"][0]["blocks"][3]), (&waits["first"], &waits["blocks"][3]));
    // Its words are read beside the agreement's own, which stay as they are.
    let mut document = agreement(&[&SAM], &[], json!({}));
    document["if_words_and_rules_disagree"] = json!("rules");
    let own = [json!({ "block": "clause", "name": "fee", "text": "Each person pays 10 a month." }), json!({ "block": "clause", "text": "Nobody is late with what [[fee]] says." })];
    document["blocks"].as_array_mut().unwrap().extend(own);
    let mut more = waits.clone();
    more["blocks"][3]["text"] = json!("The office is paid from what [[fee]] says.");
    document["blocks"][2]["custom"]["later"] = json!([more]);
    assert!(rules(&document).is_ok(), "{:?}", rules(&document).err());
    document["blocks"][2]["custom"]["later"][0]["blocks"][3]["text"] = json!("The office is paid from what [[dues]] says.");
    assert!(rules(&document).unwrap_err().iter().any(|problem| problem.to_string().contains("dues")));

    // What it can't say is refused when it is written.
    let edited = |edit: &dyn Fn(&mut Value)| {
        let mut stage = waits.clone();
        edit(&mut stage);
        later_problem(json!([stage]))
    };
    assert!(edited(&|stage| stage["first"]["role"] = json!("board")).contains("nobody could hold it before the stage comes"));
    assert!(edited(&|stage| stage["first"]["at_least"] = json!(0)).contains("first must be"));
    assert!(edited(&|stage| stage["first"]["extra"] = json!(1)).contains("first must be"));
    assert!(edited(&|stage| stage["blocks"][0]["custom"]["holders"] = json!({ "editor": { "at_most": 1 } })).contains("has room for 1"));
    assert!(edited(&|stage| stage["blocks"][3]["name"] = json!("office")).contains("more than a heading and its text"));
    assert!(edited(&|stage| stage["blocks"][3]["text"] = json!("")).contains("does not read as a team's rules"));
    assert!(edited(&|stage| stage["blocks"][3]["block"] = json!("promise")).contains("and no other block"));
    assert!(edited(&|stage| stage["comes"] = json!("now")).contains("comes is"));
}

#[test]
fn a_stage_that_asks_is_due_and_changes_nothing_by_itself() {
    let mut asks = stage("grown", json!({ "people": 3 }), with_a_say());
    asks["comes"] = json!("ask");
    let mut document = agreement(&[&SAM, &NED], &[], json!({ "needed": { "name": 1, "tighten": 1 } }));
    document["blocks"][2]["custom"]["later"] = json!([asks, stage("registered", by_an_owner(), plain())]);
    let state = found(&document, &signed(&document, &[&SAM, &NED]), &NoRecords).unwrap();
    assert!(state.due.is_none());
    let joins = change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM);
    let three = go(&state, &joins).unwrap();
    assert_eq!((three.due.clone(), three.happened.len()), (Some(("grown".to_string(), joins.hash())), 0));
    assert!(!three.may_change(&did(&ERIN)), "its rules are not in force");
    // The one after it waits for the answer, and nobody says it a second time.
    assert!(go(&three, &change(&three, happened(&three, "registered"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("has not come yet"));
    assert!(go(&three, &change(&three, happened(&three, "grown"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("said already"));
    // It stays due when someone leaves again, and another joining does not note it anew.
    let fewer = go(&three, &change(&three, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap();
    let again = go(&fewer, &change(&fewer, add(&DANA, "member"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert_eq!((&fewer.due, &again.due), (&three.due, &three.due));
    // One owner renames the team, and the question stands.
    let version = |edit: &dyn Fn(&mut Value)| {
        let mut next = document.clone();
        next["replaces"] = json!(three.rules.hash);
        without_keys(&mut next);
        edit(&mut next);
        Act::ChangeAgreement { stage: None, document: next }
    };
    let renamed = go(&three, &change(&three, version(&|next| next["title"] = json!("Another name")), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(renamed.due, three.due);
    // A version both sign that leaves it out answers it.
    let without = version(&|next| drop(next["blocks"][2]["custom"].as_object_mut().unwrap().remove("later")));
    assert!(go(&three, &change(&three, without.clone(), &SAM, &[&SAM], &SAM)).is_err());
    assert!(go(&three, &change(&three, without, &SAM, &[&SAM, &NED], &SAM)).unwrap().due.is_none());

    // For one that is confirmed: said once, it is due.
    let mut asks = stage("registered", by_an_owner(), with_a_say());
    asks["comes"] = json!("ask");
    let state = team_with_later(&[&SAM], &[&DANA], json!([asks]));
    let said = change(&state, happened(&state, "registered"), &SAM, &[&SAM], &SAM);
    let due = go(&state, &said).unwrap();
    assert_eq!((due.due.clone(), due.happened.len()), (Some(("registered".to_string(), said.hash())), 0));
    assert!(!due.may_change(&did(&DANA)));
    assert_eq!(due.rules.blocks(&|_, _| "As set out here.".into())[1]["custom"]["later"][0]["comes"], "ask");
    // One that asks or not is no small difference between two versions.
    let plainly = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", by_an_owner(), with_a_say())]));
    assert!(!plainly.rules.tightened_by(&due.rules) && !due.rules.tightened_by(&plainly.rules));
}

#[test]
fn what_an_app_lets_a_role_do_later_is_not_handed_out_by_those_who_cannot_do_it() {
    const RUN: &str = "app:deploy:run";
    // Editors add people, owners add them and give roles. Members may run an app's command from a stage on.
    let with = |join: Value, edit: &dyn Fn(&mut Value, &mut Value)| {
        let mut document = agreement(&[&SAM], &[&ERIN], join);
        let mut later = stage("registered", by_an_owner(), json!(["read", "contribute", RUN]));
        let owner = || OWNER.iter().map(|may| json!(may)).chain([json!(RUN)]).collect::<Vec<_>>();
        document["blocks"][1]["custom"]["roles"]["owner"] = json!(owner());
        later["blocks"][0]["custom"]["roles"]["owner"] = json!(owner());
        document["blocks"][1]["custom"]["says"] = json!({ RUN: "Run a command" });
        later["blocks"][0]["custom"]["says"] = json!({ RUN: "Run a command" });
        document["blocks"][2]["custom"]["pause"]["tools"] = json!("every_person");
        later["blocks"][1]["custom"]["pause"]["tools"] = json!("every_person");
        later["blocks"][1]["custom"]["join"] = document["blocks"][2]["custom"]["join"].clone();
        if later["blocks"][1]["custom"]["join"].is_null() {
            later["blocks"][1]["custom"].as_object_mut().unwrap().remove("join");
        }
        edit(&mut document, &mut later);
        document["blocks"][2]["custom"]["later"] = json!([later]);
        document
    };
    let started = |document: &Value| {
        let state = found(document, &signed(document, &[&SAM, &ERIN]), &NoRecords).expect("the team is founded");
        go(&state, &change(&state, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap()
    };
    let adds = |state: &State, who: &[u8; 32], role: &str| go(state, &change(state, add(&NED, role), who, &[who, &NED], who));
    let state = started(&with(json!({}), &|_, _| {}));
    assert!(adds(&state, &DANA, "member").is_err(), "an editor never can run it, so they bring nobody in who will");
    assert!(adds(&state, &DANA, "editor").is_ok(), "someone who invites still brings in someone who invites");
    assert!(adds(&state, &SAM, "member").is_ok());
    // Keeping someone in the team longer is asked the same.
    let for_a_time = Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: Some(T0 + 30 * DAY_MS), agreement: String::new() };
    let stays = go(&state, &change(&state, for_a_time, &SAM, &[&SAM, &NED], &SAM)).unwrap();
    let longer = |who: &[u8; 32]| go(&stays, &change(&stays, Act::RenewMember { member: did(&NED), until: Some(T0 + 60 * DAY_MS), agreement: String::new() }, who, &[who], who));
    assert!(longer(&DANA).is_err());
    assert!(longer(&SAM).is_ok());

    // A link anyone joins through is opened by those who can do all its role ever can.
    let open = json!({ "join": { "by_link": true, "let_in": ["owner"], "anyone_as": "member" } });
    let state = started(&with(open.clone(), &|_, _| {}));
    let opens = |state: &State, who: &[u8; 32]| go(state, &change(state, Act::OpenLink { key: hex::encode(public_key(&LINK)), until: T0 + 90 * DAY_MS, agreement: state.rules.hash.clone() }, who, &[who], who));
    assert!(opens(&state, &DANA).is_err());
    assert!(opens(&state, &SAM).is_ok());
    // Where only editors add people, and none of them ever can, nobody could open one: refused when it is written.
    let apart = with(open, &|document, later| {
        for roles in [&mut document["blocks"][1]["custom"]["roles"], &mut later["blocks"][0]["custom"]["roles"]] {
            roles["owner"].as_array_mut().unwrap().retain(|may| may != "add_member");
        }
        for who_may in [&mut document["blocks"][2]["custom"], &mut later["blocks"][1]["custom"]] {
            who_may["join"]["let_in"] = json!(["editor"]);
        }
    });
    let why = rules(&apart).expect_err("refused").iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" ");
    assert!(why.contains("nobody could open a link"), "{why}");
}

#[test]
fn someone_a_stage_takes_giving_roles_from_gives_none_with_what_they_only_gain() {
    // Leads give roles and never change the agreement today. From the stage on they do, as members do, and owners alone give roles.
    let with = |still: bool| {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
        document["blocks"][1]["custom"]["roles"]["lead"] = json!(["add_member", "give_role", "read", "contribute"]);
        let mut later = stage("registered", by_an_owner(), with_a_say());
        later["blocks"][0]["custom"]["roles"]["lead"] = if still { json!(["add_member", "give_role", "read", "contribute", "change_agreement"]) } else { json!(["add_member", "read", "contribute", "change_agreement"]) };
        document["blocks"][2]["custom"]["later"] = json!([later]);
        let state = found(&document, &signed(&document, &[&SAM, &ERIN]), &NoRecords).expect("the team is founded");
        let state = go(&state, &change(&state, add(&DANA, "lead"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
        go(&state, &change(&state, add(&NED, "editor"), &SAM, &[&SAM, &NED], &SAM)).unwrap()
    };
    let gives = |state: &State, who: &[u8; 32]| go(state, &change(state, give(&NED, "member"), who, &[who], who));
    assert!(gives(&with(true), &DANA).is_ok(), "a lead gains it with the members, and still gives roles");
    assert!(gives(&with(false), &DANA).is_err(), "a lead does not fill the team for a day they no longer give roles");
    assert!(gives(&with(false), &SAM).is_ok());
}

#[test]
fn the_roles_of_someone_replaced_are_handed_on_by_those_who_could_give_them() {
    // Editors remove people and give roles, and never change the agreement. Clerks will.
    let with = |later: bool| {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
        document["blocks"][1]["custom"]["roles"]["clerk"] = json!(["sign", "read", "contribute"]);
        document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "remove_member", "give_role", "sign", "read", "contribute"]);
        if later {
            let mut stage = stage("registered", by_an_owner(), plain());
            stage["blocks"][0]["custom"]["roles"]["editor"] = document["blocks"][1]["custom"]["roles"]["editor"].clone();
            stage["blocks"][0]["custom"]["roles"]["clerk"] = json!(["sign", "read", "contribute", "change_agreement"]);
            document["blocks"][2]["custom"]["later"] = json!([stage]);
        }
        let state = found(&document, &signed(&document, &[&SAM, &ERIN]), &NoRecords).expect("the team is founded");
        let state = go(&state, &change(&state, add(&DANA, "editor"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
        go(&state, &change(&state, add(&NED, "clerk"), &SAM, &[&SAM, &NED], &SAM)).unwrap()
    };
    let starts = |state: &State, takes: Option<&[u8; 32]>, who: &[u8; 32]| go(state, &change(state, Act::ReplaceStart { who: did(&NED), takes: takes.map(did), agreement: String::new() }, who, &[who], who));
    assert!(starts(&with(false), Some(&ERIN), &DANA).is_ok(), "{:?}", starts(&with(false), Some(&ERIN), &DANA).err());
    assert!(starts(&with(true), Some(&ERIN), &DANA).unwrap_err().contains("Leave out who takes them"));
    assert!(starts(&with(true), None, &DANA).is_ok());
}

#[test]
fn a_version_written_before_a_stage_came_does_not_put_the_rules_before_it_back() {
    let mut document = agreement(&[&SAM], &[&DANA], json!({}));
    document["blocks"][2]["custom"]["later"] = json!([stage("grown", json!({ "people": 3 }), with_a_say())]);
    let state = found(&document, &signed(&document, &[&SAM, &DANA]), &NoRecords).unwrap();
    let grown = go(&state, &change(&state, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    assert_eq!(grown.happened.len(), 1);
    let mut next = document.clone();
    next["replaces"] = json!(state.rules.hash);
    without_keys(&mut next);
    next["title"] = json!("Another name");
    let version = |stage: Option<&str>| Act::ChangeAgreement { stage: stage.map(String::from), document: next.clone() };
    let all: &[&[u8; 32]] = &[&SAM, &DANA, &ERIN];
    let signed_by_all = |state: &State, act: Act| go(state, &change(state, act, &SAM, all, &SAM));
    assert!(signed_by_all(&grown, version(None)).unwrap_err().contains("before the team's later rules came into force"));
    assert!(signed_by_all(&grown, version(Some("other"))).is_err());
    assert!(signed_by_all(&grown, version(Some("grown"))).is_ok());
    assert!(go(&state, &change(&state, version(Some("grown")), &SAM, &[&SAM], &SAM)).is_err(), "nor is it said of one that has not come");
    // It is written and read back the same, and left out where there is none.
    for act in [version(Some("grown")), version(None)] {
        let entry = change(&grown, act, &SAM, all, &SAM);
        assert_eq!(Proposal::from_value(&entry.proposal.to_value()).unwrap(), entry.proposal);
    }
    assert!(change(&grown, version(None), &SAM, all, &SAM).proposal.to_value()["change"].get("stage").is_none());
}

#[test]
fn a_stage_keeps_the_order_of_the_page_and_what_each_role_is_there_for() {
    let mut document = agreement(&[&SAM], &[&DANA], json!({}));
    document["blocks"][1]["custom"]["page"] = json!(["role.owner", "add_member", "role.member"]);
    document["blocks"][1]["custom"]["about"] = json!({ "owner": "Runs the team" });
    document["blocks"][1]["custom"]["is"] = json!("club");
    document["blocks"][2]["custom"]["later"] = json!([stage("registered", by_an_owner(), with_a_say())]);
    document["blocks"][2]["custom"]["life"] = json!({ "agreement": { "another_look": { "from": "every_person", "needed": 2 } } });
    let state = found(&document, &signed(&document, &[&SAM, &DANA]), &NoRecords).expect("the team is founded");
    let registered = go(&state, &change(&state, happened(&state, "registered"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!((&registered.rules.page, &registered.rules.about), (&state.rules.page, &state.rules.about));
    assert_eq!((state.rules.page.len(), state.rules.about.len()), (3, 1));
    assert_eq!(registered.rules.is_a.as_deref(), Some("club"), "and what the team calls itself");
    assert!(registered.rules.another_look().is_some() && registered.rules.another_look() == state.rules.another_look(), "people can still ask for another look");
    // They are written once, for the whole agreement: what is written reads back the same.
    let mut again = document.clone();
    let mut blocks = vec![document["blocks"][0].clone()];
    blocks.extend(state.rules.blocks(&|_, block| format!("The {block} block.")));
    again["blocks"] = json!(blocks);
    let read = rules(&again).expect("what is written reads").0;
    assert!(again["blocks"][2]["custom"]["later"][0]["blocks"][0]["custom"].get("page").is_none());
    assert!(again["blocks"][2]["custom"]["later"][0]["blocks"][0]["custom"].get("is").is_none() && read.later[0].then.is_a.as_deref() == Some("club"));
    assert!(again["blocks"][2]["custom"]["later"][0]["blocks"][1]["custom"].get("life").is_none() && read.later[0].then.life == state.rules.later[0].then.life);
    assert_eq!((&read.page, &read.about, &read.later[0].then.page, &read.later[0].then.about), (&state.rules.page, &state.rules.about, &state.rules.page, &state.rules.about));
}

#[test]
fn what_is_said_to_have_happened_is_said_of_one_version_of_the_agreement() {
    let mut document = agreement(&[&SAM, &NED], &[&DANA], json!({ "needed": { "tighten": 1 } }));
    document["blocks"][2]["custom"]["later"] = json!([stage("registered", by_an_owner(), with_a_say())]);
    let state = found(&document, &signed(&document, &[&SAM, &NED, &DANA]), &NoRecords).unwrap();
    let version = |from: &State, edit: &dyn Fn(&mut Value)| {
        let mut next = document.clone();
        next["replaces"] = json!(from.rules.hash);
        without_keys(&mut next);
        edit(&mut next);
        Act::ChangeAgreement { stage: from.happened.last().map(|(id, _)| id.clone()), document: next }
    };
    // Said under some other version, it is refused.
    let other = Act::Happened { event: "registered".into(), agreement: "ab".repeat(32) };
    assert!(go(&state, &change(&state, other, &SAM, &[&SAM], &SAM)).unwrap_err().contains("another version"));

    // A version that states the same stages and only takes away is a tightening: one owner.
    let tighter = |d: &mut Value| d["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute"]);
    let (old, new) = (rules(&document).unwrap().0, {
        let Act::ChangeAgreement { document, .. } = version(&state, &tighter) else { unreachable!() };
        rules(&document).unwrap().0
    });
    assert!(old.tightened_by(&new) && old.later[0].then.hash != new.later[0].then.hash);
    let tightened = go(&state, &change(&state, version(&state, &tighter), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(tightened.to_come().len(), 1);
    // One that changes a stage is not.
    let moved = version(&state, &|d| {
        tighter(d);
        d["blocks"][2]["custom"]["later"][0]["when"]["needed"] = json!(2);
    });
    assert!(go(&state, &change(&state, moved, &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    // What was said under the first version says nothing under the second.
    let stale = change(&tightened, happened(&state, "registered"), &SAM, &[&SAM], &SAM);
    assert!(go(&tightened, &stale).unwrap_err().contains("another version"));

    // With the stage in force, a new version is never counted as a tightening, and it starts its own stages.
    let said = change(&state, happened(&state, "registered"), &NED, &[&NED], &NED);
    let registered = go(&state, &said).unwrap();
    assert!(go(&registered, &said).is_err(), "the same change is not placed twice");
    assert!(registered.may_change(&did(&DANA)));
    let again = version(&registered, &tighter);
    assert!(go(&registered, &change(&registered, again.clone(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 3 signed"));
    let restarted = go(&registered, &change(&registered, again, &SAM, &[&SAM, &NED, &DANA], &SAM)).unwrap();
    assert!(restarted.happened.is_empty() && restarted.to_come().len() == 1, "the new version's stage has not come");
    assert!(!restarted.may_change(&did(&DANA)), "its first rules hold until it does");
    let under_new = go(&restarted, &change(&restarted, happened(&restarted, "registered"), &SAM, &[&SAM], &SAM)).unwrap();
    assert!(under_new.may_change(&did(&DANA)));
}

#[test]
fn a_stage_coming_into_force_ends_what_stood_under_the_rules_before_it() {
    // The team's own AI, answering to a role: it leaves when its role holds what no AI can.
    let state = team_with_later(&[&SAM], &[&DANA], json!([stage("registered", json!({ "confirmed_by": "every_person", "needed": 2 }), with_a_say())]));
    let mut with_bot = go(&state, &change(&state, add_team_ai("owner", "member"), &SAM, &[&SAM], &SAM)).unwrap();
    // An AI's signature confirms nothing.
    assert_eq!(with_bot.may_confirm(&with_bot.rules.later[0]).len(), 2);
    assert!(go(&with_bot, &change(&with_bot, happened(&with_bot, "registered"), &SAM, &[&SAM, &BOT], &SAM)).is_err());
    assert_eq!(with_bot.progress(&happened(&with_bot, "registered"), &[did(&SAM), did(&BOT)]).have, 1);
    // A yes that stands, given under the first rules.
    with_bot.standing.push(crate::record::Standing { member: did(&BOT), power: "app:proofpoll:publish".into(), from: T0, until: T0 + DAY_MS, by: vec![did(&SAM)], number: with_bot.number });
    let said = change(&with_bot, happened(&with_bot, "registered"), &SAM, &[&SAM, &DANA], &SAM);
    let registered = go(&with_bot, &said).unwrap();
    assert!(!registered.members.iter().any(|member| member.did == did(&BOT)));
    assert!(registered.standing.is_empty(), "a yes stood under the rules it was given under");
    assert_eq!(registered.asks_from, said.hash(), "and what was asked under them is put again");
}

#[test]
fn a_count_can_be_a_share_of_the_people_who_may_as_they_are_on_the_day() {
    use format::Share;
    let of = |share: Share| [0usize, 1, 2, 3, 4, 5, 6, 8, 9].map(|people| share.of(people));
    assert_eq!(of(Share::MoreThanHalf), [0, 1, 2, 2, 3, 3, 4, 5, 5]);
    assert_eq!(of(Share::TwoThirds), [0, 1, 2, 2, 3, 4, 4, 6, 6]);
    assert_eq!(of(Share::ThreeQuarters), [0, 1, 2, 3, 3, 4, 5, 6, 7]);
    for (share, word) in Share::ALL {
        assert_eq!((share.as_str(), Share::parse(word)), (word, Some(share)));
    }

    // Three owners: changing the agreement takes more than half of them, removing someone two thirds.
    let (document, _, start) = team(&[&SAM, &DANA, &NED], &[&ERIN], json!({ "needed": { "change_agreement": "more_than_half", "remove_member": "two_thirds" } }));
    assert_eq!(format!("{:?}", start.rules.needed(May::ChangeAgreement)), "Some(Share(MoreThanHalf))");
    let renamed = || {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        next["title"] = json!("Acme Ltd");
        Act::ChangeAgreement { stage: None, document: next }
    };
    assert!(go(&start, &change(&start, renamed(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    assert_eq!((start.progress(&renamed(), &[did(&SAM)]).have, start.progress(&renamed(), &[did(&SAM)]).needed), (1, 2));
    assert_eq!(go(&start, &change(&start, renamed(), &SAM, &[&SAM, &NED], &SAM)).unwrap().rules.title, "Acme Ltd");
    let remove = |who: &[u8; 32]| Act::Remove { member: did(who) };
    assert!(go(&start, &change(&start, remove(&ERIN), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    assert!(go(&start, &change(&start, remove(&ERIN), &SAM, &[&SAM, &DANA], &SAM)).is_ok());
    // The one being removed is not among those counted: two thirds of the two others is both.
    assert!(go(&start, &change(&start, remove(&NED), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"));
    // Half of four do not become more than half by removing one of the others first.
    {
        let (_, _, four) = team(&[&SAM, &DANA, &NED, &MIA], &[], json!({ "needed": { "remove_member": "more_than_half", "change_agreement": "more_than_half" } }));
        assert!(go(&four, &change(&four, remove(&MIA), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("2 of 3 signed"), "more than half of four is three, whoever it is about");
        assert!(go(&four, &change(&four, remove(&MIA), &SAM, &[&SAM, &DANA, &NED], &SAM)).is_ok());
    }
    // Where only some holders' signatures count for a change, the share is of those.
    {
        let mut document = agreement(&[&SAM, &DANA], &[&ERIN, &NED, &MIA], json!({ "needed": { "give_role": "more_than_half" } }));
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["give_role", "read", "contribute"]);
        let state = found(&document, &signed(&document, &[&SAM, &DANA, &ERIN, &NED, &MIA]), &NoRecords).unwrap();
        // Five people may give a role, and only the two owners may give the owner's: more than half of those two is both.
        let make_owner = Act::GiveRole { member: did(&ERIN), role: "owner".into(), agreement: String::new() };
        assert_eq!((state.progress(&make_owner, &[did(&SAM)]).have, state.progress(&make_owner, &[did(&SAM)]).needed), (1, 2));
        assert!(go(&state, &change(&state, make_owner.clone(), &SAM, &[&SAM, &DANA], &SAM)).is_ok());
        assert!(go(&state, &change(&state, make_owner, &SAM, &[&SAM, &NED, &MIA], &SAM)).unwrap_err().contains("1 of 2 signed"), "a member's signature does not count toward giving a role above their own");
    }
    // The share is of the people there are on the day: with a fourth owner, more than half is three.
    let four = go(&start, &change(&start, add(&MIA, "owner"), &SAM, &[&SAM, &MIA], &SAM)).unwrap();
    let again = {
        let mut next = document.clone();
        next["replaces"] = json!(four.rules.hash);
        without_keys(&mut next);
        next["title"] = json!("Acme Ltd");
        Act::ChangeAgreement { stage: None, document: next }
    };
    assert!(go(&four, &change(&four, again, &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("2 of 3 signed"));

    // A word that is not one of the shares is refused, and the refusal names them.
    let mut wrong = document.clone();
    wrong["blocks"][2]["custom"]["needed"]["change_agreement"] = json!("most");
    assert!(rules(&wrong).unwrap_err().iter().any(|problem| problem.to_string().contains("more_than_half")));

    // Asking for a larger share only takes away; a smaller one, or a number in place of a share, does not.
    let with = |count: Value| rules(&agreement(&[&SAM, &DANA, &NED], &[&ERIN], json!({ "needed": { "change_agreement": count } }))).unwrap().0;
    assert!(with(json!("more_than_half")).tightened_by(&with(json!("two_thirds"))));
    assert!(with(json!("three_quarters")).tightened_by(&with(json!("all"))));
    assert!(!with(json!("two_thirds")).tightened_by(&with(json!("more_than_half"))));
    assert!(!with(json!("all")).tightened_by(&with(json!("three_quarters"))));
    assert!(!with(json!("more_than_half")).tightened_by(&with(json!(3))) && !with(json!(1)).tightened_by(&with(json!("three_quarters"))));

    // A later stage confirmed by a share of every person: more than half of three is two, owners or not.
    let by_share = |by: Value, needed: &str| json!([stage("cooperative", json!({ "confirmed_by": by, "needed": needed }), with_a_say())]);
    let state = team_with_later(&[&SAM], &[&DANA, &ERIN], by_share(json!("every_person"), "more_than_half"));
    assert_eq!(state.confirmations(&state.rules.later[0]), 2);
    assert!(go(&state, &change(&state, happened(&state, "cooperative"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 confirmed"));
    assert!(go(&state, &change(&state, happened(&state, "cooperative"), &DANA, &[&DANA, &ERIN], &DANA)).unwrap().may_change(&did(&ERIN)));
    // Of people named alone, the share is of all of them, in the team or not.
    let named = team_with_later(&[&SAM], &[&DANA, &ERIN], by_share(json!({ "people": [did(&DANA), did(&ERIN), did(&MIA), did(&NED)] }), "three_quarters"));
    assert_eq!(named.confirmations(&named.rules.later[0]), 3);
    assert!(go(&named, &change(&named, happened(&named, "cooperative"), &DANA, &[&DANA, &ERIN], &DANA)).unwrap_err().contains("2 of 3 confirmed"));
}

#[test]
fn replacing_someone_who_cannot_act_takes_the_count_that_removing_them_takes() {
    // Three people who may change the agreement; removing someone takes two.
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({ "needed": { "remove_member": 2 } }));
    let begin = |signers: &[&[u8; 32]]| change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&NED)), agreement: String::new() }, signers[0], signers, signers[0]);
    // One person alone does not begin it, where one alone could not remove.
    let why = go(&start, &begin(&[&DANA])).unwrap_err();
    assert!(why.contains("1 of 2") && why.contains("counted as removing them is"), "{why}");
    // The person it is about does not count, nor does someone who may not remove.
    assert!(go(&start, &begin(&[&DANA, &SAM])).unwrap_err().contains("1 of 2"));
    assert!(go(&start, &begin(&[&DANA, &NED])).unwrap_err().contains("1 of 2"));
    let progress = start.progress(&Act::ReplaceStart { who: did(&SAM), takes: None, agreement: start.rules.hash.clone() }, &[did(&DANA)]);
    assert_eq!((progress.have, progress.needed), (1, 2));
    let started = begin(&[&DANA, &ERIN]);
    let waiting = go(&start, &started).unwrap();
    assert_eq!(waiting.replacing.len(), 1);

    // Finishing takes the same count, among the people who may at that moment.
    let began = T0 + DAY_MS;
    let finish = |state: &State, signers: &[&[u8; 32]]| change(state, Act::ReplaceFinish { start: started.proposal.hash() }, signers[0], signers, signers[0]);
    let alone = finish(&waiting, &[&DANA]);
    let why = apply(&waiting, &alone, &NoRecords, &sealed_at(&[(started.hash(), began), (alone.hash(), began + 30 * DAY_MS)])).unwrap_err();
    assert!(why.contains("1 of 2") && why.contains("who may now"), "{why}");
    let both = finish(&waiting, &[&DANA, &ERIN]);
    let done = apply(&waiting, &both, &NoRecords, &sealed_at(&[(started.hash(), began), (both.hash(), began + 30 * DAY_MS)])).unwrap();
    assert!(done.member(&did(&SAM)).is_some_and(|sam| sam.away.is_some()) && !done.may_change(&did(&SAM)) && done.may_change(&did(&NED)));
}

#[test]
fn whoever_began_a_wait_and_lost_the_role_does_not_finish_it() {
    // Dana begins the wait to replace Sam, then loses the role that let her.
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({}));
    let started = change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: String::new() }, &DANA, &[&DANA], &DANA);
    let waiting = go(&start, &started).unwrap();
    let also_member = go(&waiting, &change(&waiting, give(&DANA, "member"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    let lowered = go(&also_member, &change(&also_member, take(&DANA, "owner"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(!lowered.may_change(&did(&DANA)));
    assert_eq!(lowered.replacing.len(), 1, "the wait is the team's, not hers");
    let began = T0 + DAY_MS;
    let hers = change(&lowered, Act::ReplaceFinish { start: started.proposal.hash() }, &DANA, &[&DANA], &DANA);
    let why = apply(&lowered, &hers, &NoRecords, &sealed_at(&[(started.hash(), began), (hers.hash(), began + 30 * DAY_MS)])).unwrap_err();
    assert!(why.contains("0 of 1") && why.contains("who may now"), "{why}");
    // Someone who holds the say now finishes it.
    let erins = change(&lowered, Act::ReplaceFinish { start: started.proposal.hash() }, &ERIN, &[&ERIN], &ERIN);
    assert!(apply(&lowered, &erins, &NoRecords, &sealed_at(&[(started.hash(), began), (erins.hash(), began + 30 * DAY_MS)])).is_ok());

    // A wait ends when the person it is about no longer may change the agreement.
    let sam_member = go(&waiting, &change(&waiting, give(&SAM, "member"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert_eq!(sam_member.replacing.len(), 1);
    let sam_lowered = go(&sam_member, &change(&sam_member, take(&SAM, "owner"), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(sam_lowered.replacing.is_empty(), "nobody takes the roles of a person for having once been able to change the agreement");
}

#[test]
fn nobody_yet_is_an_answer_only_while_one_person_may_change_the_agreement() {
    // One person runs the team and says nobody takes over yet.
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({ "if_someone_cannot_act": "nobody_yet" }));
    assert_eq!(start.rules.if_someone_cannot_act, IfSomeoneCannotAct::NobodyYet);
    // Nobody can begin replacing them.
    let why = go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err();
    assert!(why.contains("names nobody to take over yet"), "{why}");
    // A second person is not given that power until the agreement says who takes over.
    let why = go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("only while one person may") && why.contains("Change the agreement"), "{why}");
    // Members come and go as usual.
    assert!(go(&start, &change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM)).is_ok());
    // It is refused for a team that starts with two who may.
    let two = agreement(&[&SAM, &DANA], &[], json!({ "if_someone_cannot_act": "nobody_yet" }));
    let problems = rules(&two).unwrap_err();
    assert!(problems.len() == 1 && problems[0].to_string().contains("only while one person may"), "{problems:?}");
}

#[test]
fn the_others_replace_someone_only_where_some_role_may_remove() {
    let mut document = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    document["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    document["blocks"][2]["custom"]["needed"].as_object_mut().unwrap().remove("remove_member");
    let problems = rules(&document).unwrap_err();
    assert!(problems.len() == 1 && problems[0].to_string().contains("no role here may remove a member"), "{problems:?}");
}

#[test]
fn an_agreement_may_say_something_else_for_someone_removed() {
    let (plain, _) = rules(&agreement(&[&SAM], &[&ERIN], json!({}))).unwrap();
    assert_eq!((plain.removed, plain.on_removal()), (None, (Added::TeamKeepsAndCopy, Rights::Keep)));
    let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
    document["blocks"][3]["custom"]["removed"] = json!({ "added": "team_keeps", "received": "no_rights" });
    let (stated, _) = rules(&document).unwrap();
    assert_eq!(stated.on_removal(), (Added::TeamKeeps, Rights::NoRights));
    assert_eq!((stated.added, stated.received), (Added::TeamKeepsAndCopy, Rights::Keep), "leaving is as before");
    // Both answers, or it is left out; and changing it is never only a tightening.
    for wrong in [json!({ "added": "team_keeps" }), json!({ "added": "team_keeps", "received": "maybe" }), json!("team_keeps")] {
        document["blocks"][3]["custom"]["removed"] = wrong;
        assert!(rules(&document).unwrap_err()[0].to_string().contains("Leave it out where being removed gives what leaving gives"));
    }
    let mut same_hash = stated;
    same_hash.hash = plain.hash.clone();
    assert!(!plain.tightened_by(&same_hash));
}

#[test]
fn handing_on_the_roles_of_someone_replaced_takes_the_count_for_giving_a_role() {
    // One person can remove; giving a role takes both of the others.
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({ "needed": { "give_role": 2 } }));
    let begin = |takes: Option<String>, signers: &[&[u8; 32]]| change(&start, Act::ReplaceStart { who: did(&SAM), takes, agreement: String::new() }, signers[0], signers, signers[0]);
    let why = go(&start, &begin(Some(did(&NED)), &[&DANA])).unwrap_err();
    assert!(why.contains("1 of 2") && why.contains("counted as giving a role is"), "{why}");
    // Without handing them on, the removal count is enough; with it, both sign.
    assert!(go(&start, &begin(None, &[&DANA])).is_ok());
    let started = begin(Some(did(&NED)), &[&DANA, &ERIN]);
    let waiting = go(&start, &started).unwrap();
    let began = T0 + DAY_MS;
    let alone = change(&waiting, Act::ReplaceFinish { start: started.proposal.hash() }, &DANA, &[&DANA], &DANA);
    assert!(apply(&waiting, &alone, &NoRecords, &sealed_at(&[(started.hash(), began), (alone.hash(), began + 30 * DAY_MS)])).unwrap_err().contains("counted as giving a role is"));
}

#[test]
fn the_others_replace_only_those_some_remover_could_remove() {
    // A lesser role may change the agreement and remove; the full role holds more: nobody could remove its holder.
    let mut document = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    document["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute", "pool"]);
    document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "remove_member", "read", "contribute"]);
    let problems = rules(&document).unwrap_err();
    assert!(problems.len() == 1 && problems[0].to_string().contains("nobody could remove a holder of the role owner"), "{problems:?}");
}

#[test]
fn a_wait_outlives_whoever_proposed_it_where_the_others_decide() {
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[&NED], json!({}));
    let waiting = go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &DANA, &[&DANA], &DANA)).unwrap();
    let left = go(&waiting, &change(&waiting, Act::Leave, &DANA, &[&DANA], &DANA)).unwrap();
    assert_eq!(left.replacing.len(), 1);
}

/// The document with its three rule blocks written again from the rules
/// it reads as.
fn rewritten(document: &Value) -> Value {
    let (read, _) = rules(document).expect("the agreement reads");
    let mut again = document.clone();
    let written = read.blocks(&|_, block| format!("The {block} of the team."));
    let blocks = again["blocks"].as_array_mut().unwrap();
    blocks.retain(|block| !["roles", "who_may", "keeping"].contains(&block["block"].as_str().unwrap_or("")));
    blocks.extend(written);
    again
}

#[test]
fn rules_written_out_read_back_as_the_same_rules() {
    let mut removed = agreement(&[&SAM], &[&ERIN], json!({ "if_someone_cannot_act": "nobody_yet", "a_new_agreement_needs": "every_person", "needed": { "remove_member": "two_thirds", "change_agreement": 2 } }));
    removed["blocks"][3]["custom"]["removed"] = json!({ "added": "team_keeps", "received": "no_rights" });
    removed["blocks"][3]["custom"]["keep_days"] = json!(400);
    removed["blocks"][1]["custom"]["is"] = json!("a cooperative");
    let mut limited = agreement_that_asks("at_most_one", &|_| {});
    limited["blocks"][2]["custom"]["limits"] = json!({ "ops": { PROD: { "per_day": 2, "tell": ["lead"] } } });
    limited["blocks"][2]["custom"]["pause"]["for"] = json!({ "app:your-own-ai": { "people": [did(&NED)] }, "app:your-own-ai:gcloud": "every_person" });
    let mut staged = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "named": did(&NED), "phrase_key": phrase_key(&NED), "after_days": 7 } }));
    staged["blocks"][2]["custom"]["later"] = json!([
        stage("grown", json!({ "people": 5 }), with_a_say()),
        stage("dated", json!({ "from": T0 + 90 * DAY_MS }), with_a_say()),
        stage("registered", json!({ "confirmed_by": { "roles": ["owner"], "people": [did(&NED)] }, "needed": "more_than_half" }), with_a_say()),
    ]);
    let shown = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }));
    let stopped = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 1, "stops": true } }));
    assert_eq!((rules(&shown).unwrap().0.objection, rules(&stopped).unwrap().0.objection), (Objection::Holds { notice_days: 2, holds_days: 7 }, Objection::Stops { notice_days: 1 }));
    for document in [&shown, &stopped] {
        let (read, _) = rules(document).unwrap();
        let mut again = document.clone();
        for (block, written) in again["blocks"].as_array_mut().unwrap().iter_mut().skip(1).zip(read.blocks(&|_, _| "As set out here.".to_string())) {
            *block = written;
        }
        assert_eq!(rules(&again).unwrap().0.objection, read.objection);
    }
    let documents = [
        agreement(&[&SAM, &DANA], &[&ERIN], json!({})),
        group_agreement("The three of us", &dids(&[&SAM, &DANA, &ERIN]), "2027-01-05T09:00:00Z", "2027-02-04T09:00:00Z", &[("app:proofpoll:vote".to_string(), "Vote in the team's polls.".to_string())]),
        removed,
        limited,
        staged,
    ];
    for document in &documents {
        let (first, founders) = rules(document).unwrap_or_else(|problems| panic!("{problems:?}"));
        let again = rewritten(document);
        let (second, founders_again) = rules(&again).unwrap_or_else(|problems| panic!("written out, it no longer reads: {problems:?}\n{again:#}"));
        // The hash is the document's, and each stage carries it; what
        // stands for the document's own words follows them: all else is the same.
        let same = |rules: &Rules| {
            let mut rules = rules.clone();
            (rules.hash, rules.other) = (String::new(), String::new());
            for stage in &mut rules.later {
                (stage.then.hash, stage.then.other) = (String::new(), String::new());
            }
            rules
        };
        assert_eq!(same(&first), same(&second), "{again:#}");
        assert_eq!(founders, founders_again);
        // Written twice, it is the same document: nothing depends on how the first was spelled.
        assert_eq!(rewritten(&again), again);
    }
}

#[test]
fn a_count_is_set_and_taken_out_before_the_rules_are_written_again() {
    let (mut held, _) = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({}))).unwrap();
    held.set_needed("remove_member", Some(format::Needed::Share(format::Share::parse("two_thirds").unwrap())));
    assert_eq!(held.needed(May::RemoveMember), Some(format::Needed::Share(format::Share::parse("two_thirds").unwrap())));
    let written = held.blocks(&|_, _| "As set out here.".into());
    assert_eq!(written[1]["custom"]["needed"]["remove_member"], "two_thirds");
    held.set_needed("remove_member", None);
    assert!(held.needed(May::RemoveMember).is_none() && held.all_needed().iter().all(|(kind, _)| kind != "remove_member"));
    // Whether what is written still reads is for `rules` to say: a count left out is refused there.
    let mut document = agreement(&[&SAM, &DANA], &[&ERIN], json!({}));
    let blocks = held.blocks(&|_, _| "As set out here.".into());
    document["blocks"] = json!([document["blocks"][0].clone(), blocks[0].clone(), blocks[1].clone(), blocks[2].clone()]);
    assert!(rules(&document).unwrap_err().iter().any(|problem| problem.to_string().contains("needed.remove_member")));
}

/// The same proposal placed after the state's last change: what a change
/// shown to the team earlier is, when its time has come.
fn placed(state: &State, proposal: &Proposal, signers: &[&[u8; 32]], placer: &[u8; 32]) -> Entry {
    let hash = proposal.hash();
    let at = proposal.at + 1;
    let signatures: Vec<Signature> = signers.iter().map(|seed| agree(state, proposal, seed, at)).collect();
    let placed = sign(placer, &place_text(&state.team, &placed_as(&hash, &signatures), &state.head, state.number + 1, &did(placer), at + 1), at + 1);
    Entry { proposal: proposal.clone(), signatures, previous: state.head.clone(), number: state.number + 1, placed }
}

fn open(state: &State, proposal: &Proposal, by: &[u8; 32]) -> Entry {
    change(state, Act::Open { shows: Box::new(proposal.clone()) }, by, &[by], by)
}

#[test]
fn a_change_that_hands_out_trust_is_shown_to_the_team_first_where_the_agreement_says() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    // Signed by enough and never shown: it does not apply.
    assert!(go(&start, &invite).unwrap_err().contains("has not been shown"));
    assert_eq!(start.showing(&invite.proposal.act, &invite.proposal.hash(), &dids(&[&SAM, &NED])), Showing::NotShown);
    // Every person in the team signed it: it is made at once, shown or not.
    let all = placed(&start, &invite.proposal, &[&SAM, &DANA, &ERIN, &NED], &SAM);
    assert_eq!(go(&start, &all).unwrap().members.len(), 4);
    // Only whoever proposed it shows it, once.
    assert!(go(&start, &open(&start, &invite.proposal, &DANA)).unwrap_err().contains("Whoever proposes a change shows it"));
    let shows = open(&start, &invite.proposal, &SAM);
    let shown = go(&start, &shows).unwrap();
    assert_eq!(shown.shown, vec![Shown { proposal: invite.proposal.hash(), entry: shows.hash(), by: did(&SAM), removes: None, notice: false }]);
    assert_eq!(shown.showing(&invite.proposal.act, &invite.proposal.hash(), &dids(&[&SAM, &NED])), Showing::Wait { since: shows.hash(), days: 2 });
    // It is made once it has been shown for the days the agreement states, by the network's time and no other.
    let accept = placed(&shown, &invite.proposal, &[&SAM, &NED], &NED);
    assert!(go(&shown, &accept).unwrap_err().contains("has not been found"));
    let at = |days: u64| vec![(shows.hash(), T0), (accept.hash(), T0 + days * DAY_MS)];
    assert!(apply(&shown, &accept, &NoRecords, &sealed_at(&at(1))).unwrap_err().contains("for 2 days yet"));
    let joined = apply(&shown, &accept, &NoRecords, &sealed_at(&at(2))).unwrap();
    assert!(joined.person(&did(&NED)).is_some() && joined.shown.is_empty());
    // Nothing that takes trust away is slowed, nor anything one person does alone.
    assert!(go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).is_ok());
    assert!(go(&start, &change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN)).is_ok());
    let two = go(&start, &placed(&start, &change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM).proposal, &[&SAM, &DANA, &ERIN], &SAM)).unwrap();
    assert!(go(&two, &change(&two, take(&ERIN, "editor"), &SAM, &[&SAM], &SAM)).is_ok(), "a role is taken away at once");
    // Each kind that hands out trust is held: a role given, the team ended, the team signing.
    for act in [give(&ERIN, "editor"), Act::EndTeam, Act::SignFor { agreement: "ab".repeat(32), does: format::Act::Sign }] {
        let entry = change(&start, act, &SAM, &[&SAM, &DANA], &SAM);
        assert!(go(&start, &entry).unwrap_err().contains("has not been shown"), "{}", entry.proposal.act.name());
        let all = placed(&start, &entry.proposal, &[&SAM, &DANA, &ERIN], &SAM);
        assert!(go(&start, &all).is_ok(), "{}", entry.proposal.act.name());
    }
    // One of the two times found is not enough.
    assert!(apply(&shown, &accept, &NoRecords, &sealed_at(&[(shows.hash(), T0)])).unwrap_err().contains("has not been found"));
    assert!(apply(&shown, &accept, &NoRecords, &sealed_at(&[(accept.hash(), T0 + 9 * DAY_MS)])).unwrap_err().contains("has not been found"));
    // A later time for it never takes a change back out: no time is too late.
    assert!(apply(&shown, &accept, &NoRecords, &sealed_at(&at(400))).is_ok());
    // Showing it again begins its days again.
    let again = open(&shown, &invite.proposal, &SAM);
    let reshown = go(&shown, &again).unwrap();
    assert_eq!(reshown.shown, vec![Shown { proposal: invite.proposal.hash(), entry: again.hash(), by: did(&SAM), removes: None, notice: false }]);
    // Taken back, it is no longer shown, and cannot be shown again.
    let back = go(&shown, &change(&shown, Act::TakeBack { proposal: invite.proposal.hash() }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(back.shown.is_empty());
    assert!(go(&back, &open(&back, &invite.proposal, &SAM)).unwrap_err().contains("took that change back"));
    // Only a change that hands out trust is shown, and a change shown is whole.
    let removal = change(&start, Act::TakeRole { member: did(&ERIN), role: "member".into() }, &SAM, &[&SAM], &SAM).proposal;
    let mut written = open(&start, &invite.proposal, &SAM).proposal.to_value();
    assert_eq!(Proposal::from_value(&written).unwrap().to_value(), written);
    written["change"]["shows"] = removal.to_value();
    assert!(Proposal::from_value(&written).unwrap_err().contains("is shown to the team first"));
    written["change"]["shows"] = open(&start, &invite.proposal, &SAM).proposal.to_value();
    assert!(Proposal::from_value(&written).is_err(), "a showing of a showing");
    // One person cannot fill the list.
    let mut full = start.clone();
    for n in 0..MAX_SHOWN_EACH as u64 {
        let one = Proposal { at: T0 + 50_000 + n, ..invite.proposal.clone() };
        full = go(&full, &open(&full, &one, &SAM)).unwrap();
    }
    assert!(go(&full, &open(&full, &invite.proposal, &SAM)).unwrap_err().contains("which is the most"));
    // A team whose agreement says nothing of it: made as soon as enough have signed, and an objection is not placed.
    let (_, _, plain) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let invite = change(&plain, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    assert!(go(&plain, &invite).is_ok());
    let shown = go(&plain, &open(&plain, &invite.proposal, &SAM)).unwrap();
    assert!(go(&shown, &change(&shown, Act::Object { proposal: invite.proposal.hash() }, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("holds nothing"));
}

#[test]
fn an_objection_holds_a_change_for_the_days_the_agreement_states_or_stops_it() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED).proposal;
    let hash = invite.hash();
    let object = |state: &State, by: &[u8; 32]| change(state, Act::Object { proposal: hash.clone() }, by, &[by], by);
    let withdraw = |state: &State, by: &[u8; 32]| change(state, Act::Withdraw { proposal: hash.clone() }, by, &[by], by);
    // Nothing to object to until it is shown, and only someone in the team objects.
    assert!(go(&start, &object(&start, &ERIN)).unwrap_err().contains("not one shown to the team now"));
    let shows = open(&start, &invite, &SAM);
    let shown = go(&start, &shows).unwrap();
    assert!(go(&shown, &object(&shown, &NED)).unwrap_err().contains("not in the team"));
    // A member with no power at all objects, and the change waits the longer time.
    let objected = go(&shown, &object(&shown, &ERIN)).unwrap();
    assert_eq!(objected.objections, vec![(hash.clone(), did(&ERIN))]);
    assert!(go(&objected, &object(&objected, &ERIN)).unwrap_err().contains("already"));
    assert_eq!(objected.showing(&invite.act, &hash, &dids(&[&SAM, &NED])), Showing::Wait { since: shows.hash(), days: 7 });
    let accept = placed(&objected, &invite, &[&SAM, &NED], &NED);
    let at = |entry: &Entry, days: u64| vec![(shows.hash(), T0), (entry.hash(), T0 + days * DAY_MS)];
    assert!(apply(&objected, &accept, &NoRecords, &sealed_at(&at(&accept, 6))).unwrap_err().contains("for 7 days yet"));
    // The hold is one length from when it was shown: a second objection does not extend it, and then the count decides.
    let twice = go(&objected, &object(&objected, &DANA)).unwrap();
    let late = placed(&twice, &invite, &[&SAM, &NED], &NED);
    assert!(apply(&twice, &late, &NoRecords, &sealed_at(&at(&late, 7))).unwrap().person(&did(&NED)).is_some());
    // Everyone signing still makes it at once, the objector among them.
    let all = placed(&objected, &invite, &[&SAM, &DANA, &ERIN, &NED], &SAM);
    assert!(go(&objected, &all).is_ok());
    // Withdrawn, the shorter time holds again. Only whoever objected withdraws.
    assert!(go(&objected, &withdraw(&objected, &DANA)).unwrap_err().contains("no objection standing"));
    let withdrawn = go(&objected, &withdraw(&objected, &ERIN)).unwrap();
    assert_eq!(withdrawn.showing(&invite.act, &hash, &dids(&[&SAM, &NED])), Showing::Wait { since: shows.hash(), days: 2 });
    // An objection stands only while its author is a person in the team.
    let gone = go(&objected, &change(&objected, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(gone.objections.is_empty() && gone.shown.len() == 1);
    // And a change shown goes with whoever showed it.
    let left = go(&objected, &change(&objected, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(left.shown.is_empty() && left.objections.is_empty());
    // An objection is placed before the change it is about, when both arrive at one point.
    assert!(Act::Object { proposal: hash.clone() }.reduces_trust());

    // Where the agreement says an objection stops a change: not while it stands.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 1, "stops": true } }));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED).proposal;
    let hash = invite.hash();
    let shows = open(&start, &invite, &SAM);
    let shown = go(&start, &shows).unwrap();
    let once = placed(&shown, &invite, &[&SAM, &NED], &NED);
    assert!(apply(&shown, &once, &NoRecords, &sealed_at(&[(shows.hash(), T0), (once.hash(), T0 + DAY_MS)])).is_ok());
    let objected = go(&shown, &change(&shown, Act::Object { proposal: hash.clone() }, &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert_eq!(objected.showing(&invite.act, &hash, &dids(&[&SAM, &NED])), Showing::Stopped { by: vec![did(&ERIN)] });
    let accept = placed(&objected, &invite, &[&SAM, &NED], &NED);
    assert!(apply(&objected, &accept, &NoRecords, &sealed_at(&[(shows.hash(), T0), (accept.hash(), T0 + 400 * DAY_MS)])).unwrap_err().contains("not made while an objection stands"));
    // The way out is the team's own: the objection is withdrawn, or the person is removed, which no objection slows.
    let removed = go(&objected, &change(&objected, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    let after = placed(&removed, &invite, &[&SAM, &NED], &NED);
    assert!(apply(&removed, &after, &NoRecords, &sealed_at(&[(shows.hash(), T0), (after.hash(), T0 + DAY_MS)])).is_ok());
    // So "stops" is an answer only where everyone can be removed: else one person could stop every change for good.
    let mut frozen = agreement(&[&SAM], &[&ERIN], json!({ "objection": { "notice_days": 1, "stops": true }, "if_someone_cannot_act": "nobody_yet" }));
    frozen["blocks"][1]["custom"]["roles"]["owner"] = json!(["add_member", "give_role", "change_agreement", "end_team", "sign", "read", "contribute"]);
    frozen["blocks"][2]["custom"]["needed"].as_object_mut().unwrap().remove("remove_member");
    let problems = rules(&frozen).unwrap_err();
    assert!(problems.iter().any(|problem| problem.says.contains("stop every change for good")), "{problems:?}");
    // Read through the whole history: an objection and the change it is about, placed at one point, come out with the objection first.
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "objection": { "notice_days": 1, "holds_days": 5 } }));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED).proposal;
    let shows = open(&start, &invite, &SAM);
    let shown = go(&start, &shows).unwrap();
    let objects = change(&shown, Act::Object { proposal: invite.hash() }, &ERIN, &[&ERIN], &ERIN);
    let accept = placed(&shown, &invite, &[&SAM, &NED], &NED);
    let times = vec![(shows.hash(), T0), (accept.hash(), T0 + 2 * DAY_MS), (objects.hash(), T0 + 2 * DAY_MS)];
    for entries in [vec![shows.clone(), accept.clone(), objects.clone()], vec![shows.clone(), objects.clone(), accept.clone()]] {
        let record = read(&document, &records, &entries, &[], &NoRecords, &sealed_at(&times)).unwrap();
        assert!(record.state.person(&did(&NED)).is_none() && record.state.objections.len() == 1, "the objection goes first, and the change waits");
    }
}

#[test]
fn joining_by_link_names_roles_that_may_add_members_and_is_never_opened_as_a_tightening() {
    let with = |join: Value| agreement(&[&SAM, &DANA], &[&ERIN], json!({ "join": join }));
    for bad in [
        json!(true),
        json!({ "by_link": true }),
        json!({ "by_link": false, "let_in": ["owner"] }),
        json!({ "by_link": true, "let_in": [] }),
        json!({ "by_link": true, "let_in": "owner" }),
        json!({ "by_link": true, "let_in": ["owner", "owner"] }),
        json!({ "by_link": true, "let_in": [1] }),
        json!({ "by_link": true, "let_in": ["owner"], "needed": 1 }),
        // A role the agreement does not have, and one that may not add members.
        json!({ "by_link": true, "let_in": ["doorkeeper"] }),
        json!({ "by_link": true, "let_in": ["member"] }),
        json!({ "by_link": true, "let_in": ["owner", "member"] }),
        json!({ "by_link": true, "let_in": ["a", "b", "c", "d", "e", "f", "g", "h", "i"] }),
    ] {
        let problems = rules(&with(bad.clone())).unwrap_err();
        assert!(problems.iter().any(|problem| problem.at.contains("join")), "{bad}: {problems:?}");
    }
    let (closed, _) = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({}))).unwrap();
    assert_eq!(closed.join, None);
    let document = with(json!({ "by_link": true, "let_in": ["owner"] }));
    let (open, _) = rules(&document).unwrap();
    assert_eq!(open.join, Some(vec!["owner".to_string()]));
    // It lowers no count: adding a member is counted as it was.
    assert_eq!(open.needed(May::AddMember), closed.needed(May::AddMember));
    // Written out and read again, it is the same.
    {
        let mut again = document.clone();
        for (block, written) in again["blocks"].as_array_mut().unwrap().iter_mut().skip(1).zip(open.blocks(&|_, _| "As set out here.".to_string())) {
            *block = written;
        }
        assert_eq!(rules(&again).unwrap().0.join, open.join);
    }
    // Closing the team to asks only takes away; opening it does not.
    assert!(open.tightened_by(&closed) && !closed.tightened_by(&open) && open.tightened_by(&open.clone()));
    // Another role let in people is more, one fewer is less.
    let two = |let_in: Value| {
        let mut document = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "join": { "by_link": true, "let_in": let_in } }));
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "add_member"]);
        rules(&document).unwrap().0
    };
    let (one, both) = (two(json!(["owner"])), two(json!(["member", "owner"])));
    assert_eq!(both.join, Some(vec!["member".to_string(), "owner".to_string()]));
    assert!(both.tightened_by(&one) && !one.tightened_by(&both));
}

#[test]
fn the_rule_for_showing_a_change_is_read_strictly_and_is_not_loosened_as_a_tightening() {
    let with = |objection: Value| agreement(&[&SAM, &DANA], &[&ERIN], json!({ "objection": objection }));
    for bad in [json!("said"), json!({ "notice_days": 2 }), json!({ "notice_days": 8, "holds_days": 7 }), json!({ "notice_days": 0, "holds_days": 0 }), json!({ "notice_days": 0, "holds_days": 3 }), json!({ "notice_days": 0, "stops": true }), json!({ "notice_days": 91, "stops": true }), json!({ "notice_days": 1, "stops": false }), json!({ "notice_days": 1, "holds_days": 2, "stops": true }), json!({ "notice_days": 1, "holds_days": 2, "more": 1 })] {
        let problems = rules(&with(bad.clone())).unwrap_err();
        assert!(problems.iter().any(|problem| problem.at.ends_with("objection")), "{bad}: {problems:?}");
    }
    // Shortening the time, or dropping the rule, is a change like any other: never counted as only taking powers away.
    let (stated, _) = rules(&with(json!({ "notice_days": 2, "holds_days": 7 }))).unwrap();
    let (shorter, _) = rules(&with(json!({ "notice_days": 1, "holds_days": 1 }))).unwrap();
    let (silent, _) = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({}))).unwrap();
    assert!(stated.tightened_by(&stated.clone()) && !stated.tightened_by(&shorter) && !stated.tightened_by(&silent) && !silent.tightened_by(&stated));

    // A new version that only takes powers away is not held; one that does more is.
    let document = with(json!({ "notice_days": 2, "holds_days": 7 }));
    let records = signed(&document, &[&SAM, &DANA, &ERIN]);
    let start = found(&document, &records, &NoRecords).unwrap();
    let mut tighter = document.clone();
    tighter["replaces"] = json!(start.rules.hash);
    without_keys(&mut tighter);
    tighter["blocks"][1]["custom"]["roles"]["member"] = json!(["read"]);
    let mut wider = tighter.clone();
    wider["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "add_member"]);
    wider["blocks"][2]["custom"]["needed"]["add_member"] = json!(1);
    let narrows = change(&start, Act::ChangeAgreement { stage: None, document: tighter }, &SAM, &[&SAM, &DANA], &SAM);
    let widens = change(&start, Act::ChangeAgreement { stage: None, document: wider }, &SAM, &[&SAM, &DANA], &SAM);
    assert_eq!(start.showing(&narrows.proposal.act, &narrows.proposal.hash(), &dids(&[&SAM, &DANA])), Showing::Free);
    // Taking a counted power from a role can leave it with fewer people: that is shown like any other change.
    let mut fewer = document.clone();
    fewer["replaces"] = json!(start.rules.hash);
    without_keys(&mut fewer);
    fewer["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute"]);
    let takes = change(&start, Act::ChangeAgreement { stage: None, document: fewer }, &SAM, &[&SAM, &DANA], &SAM);
    assert_eq!(start.showing(&takes.proposal.act, &takes.proposal.hash(), &dids(&[&SAM, &DANA])), Showing::NotShown);
    assert!(go(&start, &narrows).is_ok());
    assert!(go(&start, &widens).unwrap_err().contains("has not been shown"));
    // What was shown under one version is shown again under the next.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED).proposal;
    let shown = go(&start, &open(&start, &invite, &SAM)).unwrap();
    // With no objection it is simply forgotten, and shown again.
    let plain = go(&shown, &placed(&shown, &narrows.proposal, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(plain.shown.is_empty());
    // An objection to it stands through the new version: nobody objects twice.
    let objected = go(&shown, &change(&shown, Act::Object { proposal: invite.hash() }, &ERIN, &[&ERIN], &ERIN)).unwrap();
    let changed = go(&objected, &placed(&objected, &narrows.proposal, &[&SAM, &DANA], &SAM)).unwrap();
    assert_eq!(changed.showing(&invite.act, &invite.hash(), &dids(&[&SAM, &NED])), Showing::NotShown);
    assert_eq!(changed.objections, vec![(invite.hash(), did(&ERIN))]);
    let again = go(&changed, &open(&changed, &invite, &SAM)).unwrap();
    assert_eq!((again.shown.len(), again.objections.len()), (1, 1));
    assert!(matches!(again.showing(&invite.act, &invite.hash(), &dids(&[&SAM, &NED])), Showing::Wait { days, .. } if days > 2), "the objection still makes it wait longer");
    // Alone in a team there is nobody to show a change to.
    let (_, _, alone) = team(&[&SAM], &[], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }));
    let early = change(&alone, add(&NED, "member"), &SAM, &[&SAM], &SAM).proposal;
    assert!(go(&alone, &open(&alone, &early, &SAM)).unwrap_err().contains("nobody else in the team"));
}

#[test]
fn a_signal_is_words_beside_a_change_and_never_a_signature_on_it() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM], &SAM).proposal;
    let hash = invite.hash();
    let signal = |seed: &[u8; 32], says: Says, words: Option<&str>, at: u64| Signal { team: start.team.clone(), proposal: hash.clone(), says, words: words.map(str::to_string), signed: sign(seed, &signal_text(&start.team, &hash, says, words, &did(seed), at), at) };
    let concern = signal(&ERIN, Says::Concern, Some("We have not met them."), T0 + 20_000);
    assert_eq!(Signal::from_value(&concern.to_value()).unwrap(), concern);
    assert!(concern.holds(&NoRecords).is_ok());
    // Its words are under the signature, and so is what it says.
    assert!(Signal { words: Some("I am all for it.".into()), ..concern.clone() }.holds(&NoRecords).is_err());
    assert!(Signal { says: Says::Support, ..concern.clone() }.holds(&NoRecords).is_err());
    assert!(Signal { proposal: "ab".repeat(32), ..concern.clone() }.holds(&NoRecords).is_err());
    // A signature on the change is not a signal, and a signal is not a signature on the change.
    let agreed = sign(&ERIN, &sign_text(&start.team, &hash, &did(&ERIN), T0 + 20_000), T0 + 20_000);
    assert!(Signal { signed: agreed, ..concern.clone() }.holds(&NoRecords).is_err());
    assert!(concern.signed.holds(&sign_text(&start.team, &hash, &did(&ERIN), concern.signed.at), &NoRecords).is_err());
    // A person's later signal stands in place of their earlier one, whatever order they arrive in. Someone outside the team has none.
    let support = signal(&ERIN, Says::Support, None, T0 + 30_000);
    let outside = signal(&NED, Says::Objection, Some("No."), T0 + 30_000);
    let danas = signal(&DANA, Says::Objection, Some("Not this month."), T0 + 25_000);
    for given in [vec![concern.clone(), support.clone(), outside.clone(), danas.clone()], vec![danas.clone(), outside.clone(), support.clone(), concern.clone()]] {
        let mut stand: Vec<(String, Says)> = signals(&start, &given, T0 + 40_000, &NoRecords).into_iter().map(|signal| (signal.signed.signer.clone(), signal.says)).collect();
        stand.sort_by(|a, b| a.0.cmp(&b.0));
        let mut expected = vec![(did(&ERIN), Says::Support), (did(&DANA), Says::Objection)];
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(stand, expected);
    }
    // Gone from the team, their signal no longer stands.
    let gone = go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(signals(&gone, &[support.clone(), danas.clone()], T0 + 40_000, &NoRecords).len(), 1);
    // One dated ahead of now does not stand, so it cannot sit over every later word.
    let ahead = signal(&ERIN, Says::Objection, None, T0 + 400 * DAY_MS);
    let given = [ahead, support.clone()];
    let stand = signals(&start, &given, T0 + 40_000, &NoRecords);
    assert_eq!((stand.len(), stand[0].says), (1, Says::Support));
    // Words that would reorder text on a screen are refused, and so is too much of them.
    let mut long = concern.to_value();
    long["words"] = json!("a".repeat(MAX_SIGNAL_WORDS + 1));
    assert!(Signal::from_value(&long).is_err());
    long["words"] = json!("fine\u{202e}reversed");
    assert!(Signal::from_value(&long).is_err());
    // A signal is no entry of the history and no signature there: the team reads the same with any number of them.
    assert!(go(&start, &change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED)).is_ok());
}

#[test]
fn handing_on_the_roles_of_someone_who_cannot_act_waits_at_least_as_long_as_a_change_is_shown() {
    let (_, _, start) = team(&[&SAM, &DANA, &ERIN], &[], json!({ "needed": { "remove_member": 2, "give_role": 2 }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 1 }, "objection": { "notice_days": 10, "holds_days": 20 } }));
    let begins = |takes: Option<String>| change(&start, Act::ReplaceStart { who: did(&SAM), takes, agreement: String::new() }, &DANA, &[&DANA, &ERIN], &DANA);
    // With nobody taking the roles it is a removal, which nothing slows: the agreement's own day is the wait.
    let plain = begins(None);
    let waiting = go(&start, &plain).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: plain.proposal.hash() }, &DANA, &[&DANA, &ERIN], &DANA);
    assert!(apply(&waiting, &finish, &NoRecords, &sealed_at(&[(plain.hash(), T0), (finish.hash(), T0 + DAY_MS)])).is_ok());
    // Handing them to someone hands out trust: the team has the days it is promised.
    let hands = begins(Some(did(&ERIN)));
    let waiting = go(&start, &hands).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: hands.proposal.hash() }, &DANA, &[&DANA, &ERIN], &DANA);
    assert!(apply(&waiting, &finish, &NoRecords, &sealed_at(&[(hands.hash(), T0), (finish.hash(), T0 + 9 * DAY_MS)])).unwrap_err().contains("wait of 10 days"));
    assert!(apply(&waiting, &finish, &NoRecords, &sealed_at(&[(hands.hash(), T0), (finish.hash(), T0 + 10 * DAY_MS)])).is_ok());
}

#[test]
fn a_rule_holds_until_a_day_and_is_then_what_the_agreement_says() {
    use crate::rules::{End, Life, Then};
    let day = T0 + 30 * DAY_MS;
    let with = |life: Value| agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": "all" }, "objection": { "notice_days": 2, "holds_days": 7 }, "join": { "by_link": true, "let_in": ["owner"] }, "life": life }));
    for bad in [
        json!([]),
        json!({}),
        json!({ "needed.remove_member": {} }),
        json!({ "needed.remove_member": { "ends": { "at": day } } }),
        json!({ "needed.remove_member": { "ends": { "at": 5, "then": 1 } } }),
        json!({ "needed.remove_member": { "ends": { "at": day, "then": 1, "more": 1 } } }),
        json!({ "needed.remove_member": { "ends": { "at": day, "then": 1 }, "more": 1 } }),
        // What it is afterwards is what it is now, or nothing a count can be.
        json!({ "needed.remove_member": { "ends": { "at": day, "then": "all" } } }),
        json!({ "needed.remove_member": { "ends": { "at": day, "then": "gone" } } }),
        // A count the agreement does not state, a rule that has no end, and no rule at all.
        json!({ "needed.pause_ai": { "ends": { "at": day, "then": 1 } } }),
        json!({ "role.owner": { "ends": { "at": day, "then": "gone" } } }),
        json!({ "keeping.added": { "ends": { "at": day, "then": "gone" } } }),
        json!({ "objection": { "ends": { "at": day, "then": { "notice_days": 2, "holds_days": 7 } } } }),
        json!({ "objection": { "ends": { "at": day, "then": { "notice_days": 9, "holds_days": 7 } } } }),
        json!({ "join": { "ends": { "at": day, "then": "gone" } } }),
        // Another look is asked of the agreement as a whole, from every person or a role it has.
        json!({ "needed.remove_member": { "another_look": { "from": "every_person", "needed": 2 } } }),
        json!({ "agreement": { "another_look": { "from": "doorkeeper", "needed": 2 } } }),
        json!({ "agreement": { "another_look": { "from": "every_person" } } }),
        json!({ "agreement": { "another_look": { "from": "every_person", "needed": 0 } } }),
        json!({ "agreement": { "ends": { "at": day, "then": "gone" } } }),
    ] {
        let problems = rules(&with(bad.clone())).unwrap_err();
        assert!(problems.iter().any(|problem| problem.at.contains("life")), "{bad}: {problems:?}");
    }
    // More than eight is too many.
    let many: serde_json::Map<String, Value> = ["add_member", "remove_member", "give_role", "change_agreement", "end_team", "sign", "tighten"].iter().map(|kind| (format!("needed.{kind}"), json!({ "ends": { "at": day, "then": 2 } }))).chain([("objection".to_string(), json!({ "ends": { "at": day, "then": "said" } })), ("needed.name".to_string(), json!({ "ends": { "at": day, "then": 2 } }))]).collect();
    let mut nine = with(Value::Object(many.clone()));
    nine["blocks"][2]["custom"]["needed"]["name"] = json!(1);
    assert!(rules(&nine).unwrap_err().iter().any(|problem| problem.at.ends_with("life")));
    // Eight is not.
    let mut eight = nine.clone();
    eight["blocks"][2]["custom"]["life"].as_object_mut().unwrap().remove("needed.name");
    assert_eq!(rules(&eight).expect("eight read").0.life.len(), 8);
    // With later stages there is none.
    {
        let mut staged = with(json!({ "objection": { "ends": { "at": day, "then": "said" } } }));
        let blocks = stage_blocks(&staged);
        staged["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "when": { "people": 5 }, "says": "Once there are five of us.", "blocks": blocks }]);
        assert!(rules(&staged).unwrap_err().iter().any(|problem| problem.at.ends_with("life") && problem.says.contains("later stages")));
        // Nor does a stage state one.
        let mut plain = with(json!({ "agreement": { "another_look": { "from": "every_person", "needed": 2 } } }));
        plain["blocks"][2]["custom"].as_object_mut().unwrap().remove("life");
        let mut stage_blocks = blocks.clone();
        stage_blocks[1]["custom"]["life"] = json!({ "objection": { "ends": { "at": day, "then": "said" } } });
        plain["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "when": { "people": 5 }, "says": "Once there are five of us.", "blocks": stage_blocks }]);
        assert!(rules(&plain).is_err());
    }
    let document = with(json!({
        "needed.remove_member": { "ends": { "at": day, "then": 1 } },
        "objection": { "ends": { "at": day + DAY_MS, "then": "said" } },
        "needed.give_role": { "ends": { "at": day, "then": 2 } },
    }));
    let records = signed(&document, &[&SAM, &DANA, &ERIN]);
    let start = found(&document, &records, &NoRecords).expect("the team is founded");
    assert_eq!(start.rules.life.len(), 3);
    assert_eq!(start.rules.life_of("needed.remove_member"), Some(&Life { ends: Some(End { at: day, then: Then::Needed(format::Needed::Count(1)) }), another_look: None }));
    assert_eq!(start.rules.needed(May::RemoveMember), Some(format::Needed::All));
    // Written out and read again, it is the same.
    {
        let mut again = document.clone();
        for (at, block) in start.rules.blocks(&|_, _| "As set out here.".into()).into_iter().enumerate() {
            again["blocks"][at + 1] = block;
        }
        assert_eq!(crate::rules::rules(&again).unwrap().0.life, start.rules.life);
    }
    // A day added, moved or taken out is never only taking powers away.
    {
        let (plain, _) = rules(&with(json!({ "objection": { "ends": { "at": day, "then": "said" } } }))).unwrap();
        let (moved, _) = rules(&with(json!({ "objection": { "ends": { "at": day + DAY_MS, "then": "said" } } }))).unwrap();
        let mut none = with(json!({ "objection": { "ends": { "at": day, "then": "said" } } }));
        none["blocks"][2]["custom"].as_object_mut().unwrap().remove("life");
        let (none, _) = rules(&none).unwrap();
        assert!(plain.tightened_by(&plain.clone()) && !plain.tightened_by(&moved) && !plain.tightened_by(&none) && !none.tightened_by(&plain));
    }
    let ended = |rule: &str| Act::Ended { rule: rule.into(), agreement: String::new() };
    // Before the day, with no time found, under another version, by a stranger, or of a rule with no day: refused.
    let early = change(&start, ended("needed.remove_member"), &ERIN, &[&ERIN], &ERIN);
    assert!(go(&start, &early).unwrap_err().contains("time has not been found"));
    let seals = vec![(early.hash(), day - 1)];
    assert!(apply(&start, &early, &NoRecords, &sealed_at(&seals)).unwrap_err().contains("has not come"));
    let stale = change(&start, Act::Ended { rule: "objection".into(), agreement: "0".repeat(64) }, &ERIN, &[&ERIN], &ERIN);
    assert!(apply(&start, &stale, &NoRecords, &|_| Some(day)).unwrap_err().contains("another version"));
    assert!(apply(&start, &change(&start, ended("objection"), &NED, &[&NED], &NED), &NoRecords, &|_| Some(day)).is_err());
    assert!(apply(&start, &change(&start, ended("needed.add_member"), &ERIN, &[&ERIN], &ERIN), &NoRecords, &|_| Some(day)).unwrap_err().contains("no day"));
    // On the day, anyone in the team says so, alone: the count is what the agreement said it would be.
    let seals = vec![(early.hash(), day)];
    let after = apply(&start, &early, &NoRecords, &sealed_at(&seals)).expect("the day has come");
    assert_eq!(after.rules.needed(May::RemoveMember), Some(format::Needed::Count(1)));
    assert_eq!(after.rules.hash, start.rules.hash);
    assert_eq!(after.rules.life.len(), 2);
    assert_eq!(after.rules_ended, vec![("needed.remove_member".to_string(), early.hash())]);
    // Not twice.
    assert!(apply(&after, &change(&after, ended("needed.remove_member"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap_err().contains("come already"));
    // The other two end each by itself, in either order, and neither undoes the first.
    let join = apply(&after, &change(&after, ended("needed.give_role"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap();
    assert_eq!((join.rules.needed(May::GiveRole), join.rules.needed(May::RemoveMember), join.rules.objection), (Some(format::Needed::Count(2)), Some(format::Needed::Count(1)), Objection::Holds { notice_days: 2, holds_days: 7 }));
    // In the other order the two come to the same rules.
    {
        let first = apply(&start, &change(&start, ended("needed.give_role"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap();
        let both = apply(&first, &change(&first, ended("needed.remove_member"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap();
        assert_eq!(both.rules, join.rules);
        // Written out and read again, the rules after an end are the same rules.
        let mut again = document.clone();
        for (at, block) in both.rules.blocks(&|_, _| "As set out here.".into()).into_iter().enumerate() {
            again["blocks"][at + 1] = block;
        }
        let (read, _) = crate::rules::rules(&again).unwrap();
        assert_eq!((read.life.clone(), read.needed(May::GiveRole), read.needed(May::RemoveMember)), (both.rules.life.clone(), both.rules.needed(May::GiveRole), both.rules.needed(May::RemoveMember)));
    }
    assert!(apply(&join, &change(&join, ended("objection"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap_err().contains("has not come"));
    let all = apply(&join, &change(&join, ended("objection"), &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day + DAY_MS)).unwrap();
    assert_eq!(all.rules.objection, Objection::Said);
    assert!(all.rules.life.is_empty() && all.rules_ended.len() == 3);
    // From here removing someone takes one owner, as the agreement said it would.
    assert!(go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).is_err());
    assert!(go(&all, &change(&all, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).is_ok());
    // A new agreement has its own days.
    let mut next = document.clone();
    next["replaces"] = json!(all.rules.hash);
    without_keys(&mut next);
    next["blocks"][2]["custom"].as_object_mut().unwrap().remove("life");
    let changed = go(&all, &change(&all, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM, &DANA], &SAM)).expect("both owners change it");
    assert!(changed.rules_ended.is_empty() && changed.rules.needed(May::RemoveMember) == Some(format::Needed::All));
    // A change that stops while someone objects is not what a rule becomes where someone could not be removed.
    {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({ "pause": { "ais": "every_person", "tools": "every_person" }, "life": { "objection": { "ends": { "at": day, "then": { "notice_days": 2, "stops": true } } } } }));
        assert!(rules(&document).is_ok(), "{:?}", rules(&document).err());
        document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "read", "contribute", "app:x:y"]);
        with_says(&mut document);
        let problems = rules(&document).unwrap_err();
        assert!(problems.iter().any(|problem| problem.at == "who_may.life.objection"), "{problems:?}");
    }
}

#[test]
fn people_ask_for_another_look_and_those_who_run_the_team_answer() {
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "change_agreement": "all" }, "life": { "agreement": { "another_look": { "from": "every_person", "needed": "more_than_half" } } } }));
    let look = start.rules.another_look().expect("the agreement takes asks");
    assert_eq!((look.from.clone(), look.needed), (None, crate::rules::Asking::Needed(format::Needed::Share(format::Share::parse("more_than_half").unwrap()))));
    assert_eq!(start.may_ask_again().len(), 4);
    assert_eq!(start.asking_again("agreement"), (Vec::new(), 3));
    let ask = || Act::AskAgain { rule: "agreement".into(), agreement: String::new() };
    let looked = || Act::Looked { rule: "agreement".into(), agreement: String::new() };
    // Nothing to answer yet.
    assert!(go(&start, &change(&start, looked(), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("Not enough people have asked"));
    // Each person asks once, alone; nobody else asks for them, and a stranger does not ask.
    let one = go(&start, &change(&start, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert_eq!(one.asking_again("agreement"), (vec![did(&ERIN).leak() as &str], 3));
    assert!(one.to_look.is_empty());
    assert!(go(&one, &change(&one, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("asked already"));
    assert!(go(&one, &change(&one, ask(), &[9u8; 32], &[&[9u8; 32]], &[9u8; 32])).is_err());
    // Nobody asks for someone else: an ask is its proposer's, whoever signs it.
    let for_ned = go(&one, &change(&one, ask(), &SAM, &[&SAM, &NED], &SAM)).unwrap();
    assert_eq!(for_ned.look_asks.iter().map(|(_, who)| who.clone()).collect::<Vec<_>>(), vec![did(&ERIN), did(&SAM)]);
    // Before enough have asked there is nothing to answer.
    assert!(go(&one, &change(&one, looked(), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("Not enough people have asked"));
    assert!(go(&one, &change(&one, Act::AskAgain { rule: "needed.add_member".into(), agreement: String::new() }, &NED, &[&NED], &NED)).unwrap_err().contains("does not say"));
    assert!(go(&one, &change(&one, Act::AskAgain { rule: "agreement".into(), agreement: "0".repeat(64) }, &NED, &[&NED], &NED)).unwrap_err().contains("another version"));
    let two = go(&one, &change(&one, ask(), &NED, &[&NED], &NED)).unwrap();
    assert!(two.to_look.is_empty());
    // The third makes it more than half: the agreement is marked, and no rule has changed.
    let third = change(&two, ask(), &DANA, &[&DANA], &DANA);
    let three = go(&two, &third).unwrap();
    assert_eq!(three.to_look, vec![("agreement".to_string(), third.hash())]);
    assert_eq!(three.rules, start.rules);
    // One owner does not put it aside alone: it is counted as changing the agreement is.
    assert!(go(&three, &change(&three, looked(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2"));
    let answered = go(&three, &change(&three, looked(), &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(answered.to_look.is_empty() && answered.look_asks.is_empty());
    // They can ask again afterwards.
    assert!(go(&answered, &change(&answered, ask(), &ERIN, &[&ERIN], &ERIN)).is_ok());
    // Someone who leaves no longer asks, and the mark stays until it is answered.
    let left = go(&three, &change(&three, Act::Leave, &NED, &[&NED], &NED)).unwrap();
    assert_eq!(left.asking_again("agreement").0.len(), 2);
    assert_eq!(left.to_look.len(), 1);
    // Two of four asking is not more than half; when one of the others leaves, two of three is, and it is marked then.
    let fewer = go(&two, &change(&two, Act::Leave, &DANA, &[&DANA], &DANA)).unwrap();
    assert_eq!((fewer.asking_again("agreement").0.len(), fewer.asking_again("agreement").1, fewer.to_look.len()), (2, 2, 1));
    // A new agreement answers what was asked of the old one.
    let mut next = document.clone();
    next["replaces"] = json!(three.rules.hash);
    without_keys(&mut next);
    next["title"] = json!("Acme Two");
    let changed = go(&three, &change(&three, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM, &DANA], &SAM)).expect("both owners change it");
    assert!(changed.to_look.is_empty() && changed.look_asks.is_empty());
    // From a role: only its holders ask, and a number is a number of them.
    let (_, _, by_role) = team(&[&SAM], &[&ERIN, &NED], json!({ "life": { "agreement": { "another_look": { "from": "member", "needed": 2 } } } }));
    assert_eq!(by_role.may_ask_again().len(), 2);
    assert!(go(&by_role, &change(&by_role, ask(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("does not count you"));
    let first = go(&by_role, &change(&by_role, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap();
    assert!(first.to_look.is_empty());
    assert_eq!(go(&first, &change(&first, ask(), &NED, &[&NED], &NED)).unwrap().to_look.len(), 1);
    // One in ten of the people who may ask, rounded up, and never nobody.
    {
        use crate::rules::Asking;
        assert_eq!([1, 9, 10, 11, 20, 21, 500].map(|people| Asking::OneIn(10).of(people)), [1, 1, 1, 2, 2, 3, 50]);
        assert_eq!((Asking::OneIn(10).of(0), Asking::Needed(format::Needed::Count(3)).of(1), Asking::Needed(format::Needed::All).of(4)), (1, 1, 4));
        let (written, _, tenth) = team(&[&SAM], &[&ERIN, &NED], json!({ "life": { "agreement": { "another_look": { "from": "every_person", "one_in": 10 } } } }));
        assert_eq!(tenth.rules.another_look().unwrap().needed, Asking::OneIn(10));
        let mut again = written.clone();
        for (at, block) in tenth.rules.blocks(&|_, _| "As set out here.".into()).into_iter().enumerate() {
            again["blocks"][at + 1] = block;
        }
        assert_eq!(crate::rules::rules(&again).unwrap().0.life, tenth.rules.life);
        assert_eq!(go(&tenth, &change(&tenth, ask(), &NED, &[&NED], &NED)).unwrap().to_look.len(), 1);
        for bad in [json!({ "from": "every_person", "one_in": 1 }), json!({ "from": "every_person", "one_in": 101 }), json!({ "from": "every_person", "one_in": 10, "needed": 2 })] {
            assert!(rules(&agreement(&[&SAM], &[&ERIN], json!({ "life": { "agreement": { "another_look": bad } } }))).is_err());
        }
    }
    // Where a new agreement takes every person's signature, so does saying it was looked at.
    {
        let (_, _, every) = team(&[&SAM], &[&ERIN], json!({ "a_new_agreement_needs": "every_person", "life": { "agreement": { "another_look": { "from": "every_person", "needed": 1 } } } }));
        let asked = go(&every, &change(&every, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap();
        assert!(go(&asked, &change(&asked, looked(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("every person's signature"));
        assert!(go(&asked, &change(&asked, looked(), &SAM, &[&SAM, &ERIN], &SAM)).is_ok());
        // And the member who cannot change the agreement is named as one who must sign.
        let hashed = Act::Looked { rule: "agreement".into(), agreement: asked.rules.hash.clone() };
        let waiting = asked.progress(&hashed, &[did(&SAM)]);
        assert_eq!((waiting.must_sign.clone(), waiting.complete()), (vec![did(&ERIN)], false));
        assert!(asked.progress(&hashed, &[did(&SAM), did(&ERIN)]).complete());
    }
    // A change of name alone, passed by its own count, does not put the asks aside.
    {
        let (written, _, named) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "name": 1, "change_agreement": "all" }, "life": { "agreement": { "another_look": { "from": "every_person", "needed": 1 } } } }));
        let asked = go(&named, &change(&named, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap();
        let mut renamed = written.clone();
        renamed["replaces"] = json!(asked.rules.hash);
        without_keys(&mut renamed);
        renamed["title"] = json!("Acme Two");
        let after = go(&asked, &change(&asked, Act::ChangeAgreement { stage: None, document: renamed }, &SAM, &[&SAM], &SAM)).expect("one owner renames it");
        assert_eq!((after.look_asks.len(), after.to_look.len()), (1, 1));
    }
    // An agreement that says nothing of it takes no ask.
    let (_, _, plain) = team(&[&SAM], &[&ERIN], json!({}));
    assert!(go(&plain, &change(&plain, ask(), &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("does not say"));
    // Each kind of change reads back as it was written.
    for act in [Act::Ended { rule: "needed.remove_member".into(), agreement: "a".repeat(64) }, Act::AskAgain { rule: "agreement".into(), agreement: "a".repeat(64) }, Act::Looked { rule: "agreement".into(), agreement: "a".repeat(64) }] {
        let proposal = Proposal { team: start.team.clone(), act, by: did(&SAM), at: T0, open_until: None, note: None, using: None, rests_on: None };
        assert_eq!(Proposal::from_value(&proposal.to_value()).unwrap(), proposal);
    }
}

#[test]
fn a_change_shown_before_the_showing_rule_changes_is_shown_again_under_the_rule_as_it_is() {
    let day = T0 + 30 * DAY_MS;
    // Nothing is shown first until the day; from then a change is shown for 2 days and stops while someone objects.
    let (_, _, start) = team(&[&SAM], &[&ERIN], json!({ "life": { "objection": { "ends": { "at": day, "then": { "notice_days": 2, "stops": true } } } } }));
    assert_eq!(start.rules.objection, Objection::Said);
    let invite = Proposal { team: start.team.clone(), act: named(&start, add(&NED, "member")), by: did(&SAM), at: T0 + 5000, open_until: None, note: None, using: None, rests_on: None };
    // Shown long before the day, when nobody could object.
    let shown = apply(&start, &open(&start, &invite, &SAM), &NoRecords, &|_| Some(T0 + 6000)).unwrap();
    assert_eq!(shown.shown.len(), 1);
    let ended = apply(&shown, &change(&shown, Act::Ended { rule: "objection".into(), agreement: String::new() }, &SAM, &[&SAM], &SAM), &NoRecords, &|_| Some(day)).unwrap();
    assert_eq!(ended.rules.objection, Objection::Stops { notice_days: 2 });
    // The old showing does not count for the new rule: the change is not made on the strength of it.
    assert!(ended.shown.is_empty());
    let why = apply(&ended, &placed(&ended, &invite, &[&SAM, &NED], &SAM), &NoRecords, &|_| Some(day + 1000)).unwrap_err();
    assert!(why.contains("has not been shown"), "{why}");
}

/// A new version of `document` that replaces the one in force.
fn next_version(state: &State, document: &Value, edit: &dyn Fn(&mut Value)) -> Act {
    let mut next = document.clone();
    next["replaces"] = json!(state.rules.hash);
    without_keys(&mut next);
    edit(&mut next);
    Act::ChangeAgreement { stage: None, document: next }
}

#[test]
fn an_agreement_can_count_a_change_by_steps() {
    let steps = json!({ "steps": [{ "of": "member", "needed": "more_than_half" }, { "of": "owner", "needed": "all" }] });
    let document = agreement(&[&SAM, &DANA], &[&ERIN, &NED, &MIA], json!({ "needed": { "change_agreement": steps } }));
    let (read, _) = rules(&document).expect("an agreement with steps reads");
    let path = read.path("change_agreement").expect("the steps are read");
    assert_eq!(path.steps.len(), 2);
    assert_eq!(path.steps[0], Step { of: StepOf::Role("member".into()), needed: Needed::Share(format::Share::MoreThanHalf), says: None });
    assert_eq!(path.roles(), ["member", "owner"]);
    // A kind is counted by steps or by one number, never both.
    assert_eq!(read.needed(May::ChangeAgreement), None);
    assert_eq!(read.needed(May::AddMember), Some(Needed::Count(1)));
    // Written out again, it reads the same.
    let mut again = document.clone();
    for block in read.blocks(&|_, _| String::new()) {
        let kind = block["block"].clone();
        if let Some(have) = again["blocks"].as_array_mut().unwrap().iter_mut().find(|have| have["block"] == kind) {
            have["custom"] = block["custom"].clone();
        }
    }
    assert_eq!(rules(&again).expect("what was written reads").0.all_paths(), read.all_paths());
    // One count stated for it takes the steps away, and the other way round.
    let mut edited = read.clone();
    edited.set_needed("change_agreement", Some(Needed::All));
    assert!(edited.path("change_agreement").is_none() && edited.needed(May::ChangeAgreement) == Some(Needed::All));
    edited.set_path("change_agreement", Some(path.clone()));
    assert!(edited.path("change_agreement").is_some() && edited.needed(May::ChangeAgreement).is_none());

    let refused = |steps: Value, kind: &str| {
        let mut needed = serde_json::Map::new();
        needed.insert(kind.to_string(), steps);
        rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": needed }))).unwrap_err().iter().map(|problem| format!("{} {}", problem.at, problem.says)).collect::<Vec<_>>().join(" | ")
    };
    // No order: the signatures arrive together.
    assert!(refused(json!({ "steps": [{ "of": "owner", "needed": 1 }], "in_order": true }), "change_agreement").contains("in_order"));
    // A step counts a role the team has, once.
    assert!(refused(json!({ "steps": [{ "of": "board", "needed": 1 }] }), "change_agreement").contains("does not have"));
    assert!(refused(json!({ "steps": [{ "of": "owner", "needed": 1 }, { "of": "owner", "needed": 2 }] }), "change_agreement").contains("two steps"));
    // One to six steps, each saying how many.
    assert!(refused(json!({ "steps": [] }), "change_agreement").contains("steps"));
    let seven: Vec<Value> = (0..7).map(|_| json!({ "of": "owner", "needed": 1 })).collect();
    assert!(refused(json!({ "steps": seven }), "change_agreement").contains("steps"));
    assert!(refused(json!({ "steps": [{ "of": "owner" }] }), "change_agreement").contains("how many"));
    assert!(refused(json!({ "steps": [{ "of": "owner", "needed": 1, "says": "x" }] }), "change_agreement").contains("nothing else"));
    // Signing for the team is counted among those who may sign.
    assert!(refused(json!({ "steps": [{ "of": "owner", "needed": 1 }] }), "sign").contains("cannot be counted by steps"));
    // People who confirm are named, and the agreement says what they confirm.
    assert!(refused(json!({ "steps": [{ "confirmed_by": "every_person", "needed": 1, "says": "The poll passed." }] }), "end_team").contains("must name who confirms"));
    assert!(refused(json!({ "steps": [{ "confirmed_by": { "people": [did(&ERIN)] }, "needed": 1 }] }), "end_team").contains("nothing else"));
    assert!(refused(json!({ "steps": [{ "confirmed_by": { "people": [did(&ERIN)] }, "needed": 2, "says": "The poll passed." }] }), "end_team").contains("names only 1"));
    // A count that is counted by steps cannot end on a day.
    let with_life = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "add_member": { "steps": [{ "of": "owner", "needed": 1 }] } }, "life": { "needed.add_member": { "ends": { "at": T0 + 90 * DAY_MS, "then": 2 } } } }));
    assert!(rules(&with_life).is_err());
}

#[test]
fn every_step_has_its_number_among_its_own_people() {
    let steps = json!({ "steps": [{ "of": "member", "needed": "more_than_half" }, { "of": "owner", "needed": "all" }] });
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED, &MIA], json!({ "needed": { "change_agreement": steps } }));
    let looser = next_version(&start, &document, &|d| d["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "pool"]));
    // Both owners are not enough: the members' step has nobody yet.
    let why = go(&start, &change(&start, looser.clone(), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("Not every step") && why.contains("0 of 2 of the role \"member\""), "{why}");
    // Nor are the members without every owner.
    let why = go(&start, &change(&start, looser.clone(), &SAM, &[&SAM, &ERIN, &NED, &MIA], &SAM)).unwrap_err();
    assert!(why.contains("1 of 2 of the role \"owner\""), "{why}");
    // More signatures in one step never make up for another.
    let waiting = start.progress(&looser, &[did(&SAM), did(&ERIN), did(&NED), did(&MIA)]);
    assert_eq!((waiting.have, waiting.needed, waiting.complete()), (3, 4, false));
    assert_eq!(waiting.steps.iter().map(|step| (step.have, step.needed)).collect::<Vec<_>>(), [(3, 2), (1, 2)]);
    assert_eq!(waiting.could_sign, [did(&DANA)]);
    // Two of the three members and both owners: every step has its number.
    let made = go(&start, &change(&start, looser.clone(), &SAM, &[&SAM, &DANA, &ERIN, &NED], &SAM)).unwrap();
    assert!(made.rules.may("member").contains(&May::Pool));
    assert!(start.progress(&looser, &[did(&SAM), did(&DANA), did(&ERIN), did(&NED)]).complete());
    // Being counted in a step gives a member nothing to do alone.
    assert!(!start.may_change(&did(&ERIN)));
    // A change counted by one number has no steps to show.
    assert!(start.progress(&add(&BOT, "member"), &[did(&SAM)]).steps.is_empty());
    // Altering the steps is never "only taking powers away".
    let other_steps = next_version(&start, &document, &|d| d["blocks"][2]["custom"]["needed"]["change_agreement"]["steps"][0]["needed"] = json!("two_thirds"));
    let why = go(&start, &change(&start, other_steps, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("Not every step"), "{why}");
}

#[test]
fn a_role_is_given_by_a_path_only_when_its_steps_together_hold_it() {
    // The members alone never seat an owner.
    let low = json!({ "steps": [{ "of": "member", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "give_role": low } }));
    let why = go(&start, &change(&start, give(&ERIN, "owner"), &NED, &[&NED, &ERIN], &NED)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
    // They can give what the step's role holds itself.
    assert!(go(&start, &change(&start, give(&SAM, "member"), &NED, &[&NED, &SAM], &NED)).is_ok());
    // With the owners in the path, the members' step and the owners' step seat one together.
    let both = json!({ "steps": [{ "of": "member", "needed": 1 }, { "of": "owner", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "give_role": both } }));
    let why = go(&start, &change(&start, give(&ERIN, "owner"), &NED, &[&NED, &ERIN], &NED)).unwrap_err();
    assert!(why.contains("0 of 1 of the role \"owner\""), "{why}");
    let seated = go(&start, &change(&start, give(&ERIN, "owner"), &NED, &[&NED, &ERIN, &SAM], &NED)).unwrap();
    assert!(seated.may_change(&did(&ERIN)));
    // A step with nobody in it is never passed: nobody can make the change.
    let empty = json!({ "steps": [{ "of": "editor", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "give_role": empty } }));
    let why = go(&start, &change(&start, give(&ERIN, "editor"), &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
}

#[test]
fn the_person_a_change_is_about_is_not_counted_in_its_steps() {
    let steps = json!({ "steps": [{ "of": "member", "needed": "all" }, { "of": "owner", "needed": 1 }] });
    // The only member is the one removed: that step is passed over, the owners' step decides.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": steps.clone() } }));
    let waiting = start.progress(&Act::Remove { member: did(&ERIN) }, &[]);
    assert_eq!(waiting.steps.iter().map(|step| (step.passed_over, step.needed)).collect::<Vec<_>>(), [(true, 0), (false, 1)]);
    assert!(go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap().member(&did(&ERIN)).is_none());
    // With other members, they are all counted, and the one removed has no say.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED, &MIA], json!({ "needed": { "remove_member": steps } }));
    let why = go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM, &NED, &ERIN], &SAM)).unwrap_err();
    assert!(why.contains("1 of 2 of the role \"member\""), "{why}");
    assert!(go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM, &NED, &MIA], &SAM)).is_ok());
    // A share is of the step's people with the one removed among them: two of three, so both others.
    let share = json!({ "steps": [{ "of": "member", "needed": "more_than_half" }, { "of": "owner", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED, &MIA], json!({ "needed": { "remove_member": share } }));
    assert!(go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM, &NED], &SAM)).unwrap_err().contains("1 of 2 of the role \"member\""));
    // When every step's only person is the one removed, nobody can.
    let alone = json!({ "steps": [{ "of": "member", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": alone } }));
    let why = go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
}

#[test]
fn no_change_leaves_a_step_the_team_could_not_complete() {
    let adding = json!({ "steps": [{ "of": "member", "needed": 2 }, { "of": "owner", "needed": 1 }] });
    // A team is not started with a step its people could not complete.
    let short = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "add_member": adding.clone() } }));
    let why = found(&short, &signed(&short, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_err();
    assert!(why.contains("could not complete one of them"), "{why}");
    // Nor does a member leave, or get removed, when the step would then be short.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "add_member": adding } }));
    let why = go(&start, &change(&start, Act::Leave, &NED, &[&NED], &NED)).unwrap_err();
    assert!(why.contains("step for adding a member"), "{why}");
    let why = go(&start, &change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("step for adding a member"), "{why}");
    // Adding by the steps works, and with a third member one may leave.
    let why = go(&start, &change(&start, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err();
    assert!(why.contains("0 of 2 of the role \"member\""), "{why}");
    let three = go(&start, &change(&start, add(&MIA, "member"), &SAM, &[&SAM, &MIA, &ERIN, &NED], &SAM)).unwrap();
    assert!(go(&three, &change(&three, Act::Leave, &NED, &[&NED], &NED)).is_ok());
    // The same for the steps a new version of the agreement is counted by.
    let changing = json!({ "steps": [{ "of": "member", "needed": 2 }, { "of": "owner", "needed": "all" }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "change_agreement": changing } }));
    let why = go(&start, &change(&start, Act::Leave, &NED, &[&NED], &NED)).unwrap_err();
    assert!(why.contains("step for changing the agreement"), "{why}");
}

#[test]
fn a_step_can_be_people_who_confirm_something_from_outside() {
    let ending = json!({ "steps": [{ "of": "owner", "needed": "all" }, { "confirmed_by": { "people": [did(&ERIN)] }, "needed": 1, "says": "The members' poll to end the team passed." }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "end_team": ending } }));
    let why = go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("0 of 1 of the people who confirm"), "{why}");
    // Another member is not the person named.
    assert!(go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA, &NED], &SAM)).is_err());
    let waiting = start.progress(&Act::EndTeam, &[did(&SAM), did(&DANA)]);
    assert_eq!(waiting.steps[1].says.as_deref(), Some("The members' poll to end the team passed."));
    assert_eq!(waiting.could_sign, [did(&ERIN)]);
    assert!(go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap().ended);
    // Adding a member and changing the agreement must always be possible, so their steps name roles, never people.
    for kind in ["change_agreement", "add_member"] {
        let mut needed = serde_json::Map::new();
        needed.insert(kind.to_string(), json!({ "steps": [{ "of": "owner", "needed": 1 }, { "confirmed_by": { "people": [did(&ERIN)] }, "needed": 1, "says": "The poll passed." }] }));
        let why = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": needed }))).unwrap_err();
        assert!(why.iter().any(|problem| problem.says.contains("name roles only")), "{why:?}");
    }
    // A role confirming is fine there, and its holders must be enough to confirm.
    let by_role = json!({ "steps": [{ "of": "owner", "needed": "all" }, { "confirmed_by": { "roles": ["member"] }, "needed": 2, "says": "The poll passed." }] });
    let short = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "change_agreement": by_role } }));
    assert!(found(&short, &signed(&short, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_err().contains("could not complete one of them"));
    // What they confirm is words a person reads: nothing hidden in it.
    let hidden = json!({ "steps": [{ "confirmed_by": { "people": [did(&ERIN)] }, "needed": 1, "says": "The poll \u{202E}passed." }] });
    assert!(rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "end_team": hidden } }))).is_err());
    // Written out and read again, a confirming step is the same.
    let (read, _) = rules(&agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "end_team": ending } }))).unwrap();
    let mut again = agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({}));
    for block in read.blocks(&|_, _| String::new()) {
        let kind = block["block"].clone();
        if let Some(have) = again["blocks"].as_array_mut().unwrap().iter_mut().find(|have| have["block"] == kind) {
            have["custom"] = block["custom"].clone();
        }
    }
    assert_eq!(rules(&again).expect("what was written reads").0.all_paths(), read.all_paths());
}

#[test]
fn people_named_to_confirm_are_never_counted_around() {
    // Two are named and both must confirm. One of them never joined: the number stays two, so it cannot be done.
    let both = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "confirmed_by": { "people": [did(&ERIN), did(&MIA)] }, "needed": "all", "says": "Both auditors agree." }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "end_team": both.clone() } }));
    let why = go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err();
    assert!(why.contains("1 of 2 of the people who confirm"), "{why}");
    let waiting = start.progress(&Act::EndTeam, &[did(&SAM), did(&ERIN)]);
    assert_eq!((waiting.steps[1].have, waiting.steps[1].needed, waiting.complete()), (1, 2, false));
    // A named person who is removed does not make the step smaller either.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &MIA], json!({ "needed": { "end_team": both } }));
    let fewer = go(&start, &change(&start, Act::Remove { member: did(&MIA) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(go(&fewer, &change(&fewer, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err().contains("1 of 2 of the people who confirm"));
    // Nor is a confirming step passed over when its only person is the one the change is about.
    let removing = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "confirmed_by": { "people": [did(&ERIN)] }, "needed": 1, "says": "The auditor agrees." }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "remove_member": removing } }));
    let why = go(&start, &change(&start, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
    assert!(go(&start, &change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM, &ERIN], &SAM)).is_ok());
}

#[test]
fn a_lower_body_alone_never_seats_or_removes_a_higher_one() {
    let steps = json!({ "steps": [{ "of": "member", "needed": "all" }, { "of": "owner", "needed": 1 }] });
    // One owner, two members, and an editor who can also add members and change the agreement,
    // so nothing but the steps stands between the members and the owner.
    let mut document = agreement(&[&SAM], &[&ERIN, &NED], json!({ "needed": { "remove_member": steps.clone(), "give_role": steps, "change_agreement": 1, "tighten": 1 } }));
    document["blocks"][0]["roles"]["editor"] = json!([did(&DANA)]);
    document["blocks"][1]["custom"]["roles"]["editor"] = json!(["add_member", "change_agreement", "read", "contribute"]);
    with_keys(&mut document);
    let start = found(&document, &signed(&document, &[&SAM, &ERIN, &NED, &DANA]), &NoRecords).expect("the team is founded");
    // The owner's step would be passed over, as its only person is the one it is about.
    // The members' step alone does not hold what an owner holds: nobody can.
    for act in [Act::Remove { member: did(&SAM) }, take(&SAM, "owner")] {
        let why = go(&start, &change(&start, act.clone(), &ERIN, &[&ERIN, &NED], &ERIN)).unwrap_err();
        assert!(why.contains("Nobody in the team may do this"), "{why}");
        assert_eq!(start.progress(&act, &[did(&ERIN), did(&NED)]).needed, 0);
    }
    // Nor do they seat one of themselves: the owner's step is counted and waits for the owner.
    let why = go(&start, &change(&start, give(&ERIN, "owner"), &NED, &[&NED, &ERIN], &NED)).unwrap_err();
    assert!(why.contains("0 of 1 of the role \"owner\""), "{why}");
    // The person given a role fills no step for their own seat: the other member is all of that step.
    let seat = start.progress(&give(&ERIN, "owner"), &[did(&ERIN), did(&SAM)]);
    assert_eq!(seat.steps.iter().map(|step| (step.have, step.needed)).collect::<Vec<_>>(), [(0, 1), (1, 1)]);
    assert!(go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("0 of 1 of the role \"member\""));
    assert!(go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM, &ERIN, &NED], &SAM)).unwrap().may_change(&did(&ERIN)));
    // Removing a member still works: both steps are counted, and together they hold what a member holds.
    assert!(go(&start, &change(&start, Act::Remove { member: did(&NED) }, &SAM, &[&SAM, &ERIN], &SAM)).is_ok());

    // Roles named only to confirm say nothing of what the signers hold: a member confirming seats nobody.
    let confirm = json!({ "steps": [{ "confirmed_by": { "roles": ["member", "owner"] }, "needed": 1, "says": "The poll passed." }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "give_role": confirm.clone(), "remove_member": confirm } }));
    let why = go(&start, &change(&start, give(&ERIN, "owner"), &NED, &[&NED, &ERIN], &NED)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
    let why = go(&start, &change(&start, Act::Remove { member: did(&SAM) }, &NED, &[&NED, &ERIN], &NED)).unwrap_err();
    assert!(why.contains("Nobody in the team may do this"), "{why}");
    // An agreement that asks every person to sign a new version needs everyone removable by people who are counted.
    let unremovable = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": { "steps": [{ "confirmed_by": { "roles": ["owner"] }, "needed": 1, "says": "The poll passed." }] } }, "a_new_agreement_needs": "every_person" }));
    assert!(rules(&unremovable).is_err());
}

#[test]
fn steps_hold_through_the_other_ways_a_team_changes() {
    let adding = json!({ "steps": [{ "of": "editor", "needed": 1 }, { "of": "owner", "needed": 1 }] });
    let mut document = agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "add_member": adding, "tighten": { "steps": [{ "of": "owner", "needed": "all" }] } } }));
    document["blocks"][0]["roles"]["editor"] = json!([did(&NED)]);
    let start = found(&document, &signed(&document, &[&SAM, &DANA, &ERIN, &NED]), &NoRecords).expect("the team is founded");
    // Taking the role a step counts from its last holder is refused.
    let why = go(&start, &change(&start, take(&NED, "editor"), &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("step for adding a member"), "{why}");
    // So is a new version whose own steps the team could not complete.
    let short = next_version(&start, &document, &|d| d["blocks"][2]["custom"]["needed"]["add_member"]["steps"][0]["needed"] = json!(2));
    let why = go(&start, &change(&start, short, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err();
    assert!(why.contains("step for adding a member"), "{why}");
    // Adding someone straight in as an owner takes steps that hold what an owner holds: here they do, with the owner's step.
    assert!(go(&start, &change(&start, add(&MIA, "owner"), &NED, &[&NED, &MIA], &NED)).unwrap_err().contains("0 of 1 of the role \"owner\""));
    assert!(go(&start, &change(&start, add(&MIA, "owner"), &NED, &[&NED, &MIA, &SAM], &NED)).is_ok());
    // A version that only takes powers away is counted by the steps stated for that.
    let tighter = next_version(&start, &document, &|d| d["blocks"][1]["custom"]["roles"]["member"] = json!(["read"]));
    let why = go(&start, &change(&start, tighter.clone(), &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(why.contains("1 of 2 of the role \"owner\""), "{why}");
    assert!(go(&start, &change(&start, tighter, &SAM, &[&SAM, &DANA], &SAM)).is_ok());
    // Being counted in a step lets nobody pause what only named people may, or confirm, or change the agreement alone.
    assert!(!start.may_change(&did(&NED)) && !start.holders(May::RemoveMember).iter().any(|m| m.did == did(&NED)));
}

#[test]
fn whoever_takes_over_fills_no_step_for_their_own_seat() {
    // Giving a role takes one member and one owner. Dana is replaced and Erin takes her roles.
    let steps = json!({ "steps": [{ "of": "member", "needed": 1 }, { "of": "owner", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "give_role": steps } }));
    let begin = |signers: &[&[u8; 32]]| go(&start, &change(&start, Act::ReplaceStart { who: did(&DANA), takes: Some(did(&ERIN)), agreement: String::new() }, &SAM, signers, &SAM));
    // Erin's own signature is not the members' step: the other member's is.
    let why = begin(&[&SAM, &ERIN]).unwrap_err();
    assert!(why.contains("0 of 1 of the role \"member\""), "{why}");
    assert_eq!(begin(&[&SAM, &NED]).unwrap().replacing.len(), 1);
    // The same for the steps removing is counted by: Erin fills none of them for the replacement that seats her.
    let (_, _, removing) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "remove_member": { "steps": [{ "of": "owner", "needed": 1 }, { "of": "member", "needed": 1 }] } } }));
    let begin_removing = |signers: &[&[u8; 32]]| go(&removing, &change(&removing, Act::ReplaceStart { who: did(&DANA), takes: Some(did(&ERIN)), agreement: String::new() }, &SAM, signers, &SAM));
    let why = begin_removing(&[&SAM, &ERIN]).unwrap_err();
    assert!(why.contains("0 of 1 of the role \"member\"") && why.contains("counted as removing them is"), "{why}");
    assert!(begin_removing(&[&SAM, &NED]).is_ok());
    // With nobody named to take over, only the count for removing is taken.
    assert!(go(&start, &change(&start, Act::ReplaceStart { who: did(&DANA), takes: None, agreement: String::new() }, &SAM, &[&SAM], &SAM)).is_ok());
}

#[test]
fn a_named_person_outside_the_team_is_counted_beside_a_roles_holders() {
    // All of the members and the auditor confirm. The auditor never joined: the number stays two.
    let both = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "confirmed_by": { "roles": ["member"], "people": [did(&MIA)] }, "needed": "all", "says": "The members and the auditor agree." }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "end_team": both.clone() } }));
    let why = go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err();
    assert!(why.contains("1 of 2 of the people who confirm"), "{why}");
    // With the auditor in the team it is two of two.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN, &MIA], json!({ "needed": { "end_team": both } }));
    assert_eq!(start.progress(&Act::EndTeam, &[did(&SAM), did(&ERIN)]).steps[1].needed, 2);
    assert!(go(&start, &change(&start, Act::EndTeam, &SAM, &[&SAM, &ERIN, &MIA], &SAM)).unwrap().ended);
}

#[test]
fn a_team_where_everyone_signs_keeps_removing_free_of_people_who_confirm() {
    // Someone in a confirming step could be a person nobody may remove, and then stop every new version.
    let confirmed = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "confirmed_by": { "roles": ["member"] }, "needed": 1, "says": "A member agrees." }] });
    let stuck = agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "a_new_agreement_needs": "every_person", "needed": { "remove_member": confirmed.clone() } }));
    let problems = rules(&stuck).unwrap_err();
    assert!(problems.iter().any(|problem| problem.to_string().contains("none is of people who confirm")), "{problems:?}");
    // Steps that count roles are fine, and so is the confirming step where not everyone signs a new version.
    let counted = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "of": "member", "needed": 1 }] });
    assert!(rules(&agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "a_new_agreement_needs": "every_person", "needed": { "remove_member": counted } }))).is_ok());
    assert!(rules(&agreement(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "remove_member": confirmed } }))).is_ok());
}

#[test]
fn where_everyone_signs_one_step_of_removing_holds_what_every_role_holds() {
    // Members hold something owners do not. The two steps together hold everything, and neither does alone:
    // a lone member's step would be passed over and the owners' step could not remove them.
    let steps = json!({ "steps": [{ "of": "owner", "needed": 1 }, { "of": "member", "needed": 1 }] });
    let split = |who_may: Value| {
        let mut document = agreement(&[&SAM, &DANA], &[&ERIN, &NED], who_may);
        document["blocks"][1]["custom"]["roles"]["owner"] = json!(OWNER.iter().filter(|may| **may != "pool").collect::<Vec<_>>());
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["read", "contribute", "pool"]);
        rules(&document)
    };
    let problems = split(json!({ "a_new_agreement_needs": "every_person", "needed": { "remove_member": steps.clone() } })).unwrap_err();
    assert!(problems.iter().any(|problem| problem.to_string().contains("one step is of a role that holds every power")), "{problems:?}");
    assert!(split(json!({ "needed": { "remove_member": steps } })).is_ok());
}

#[test]
fn joining_straight_into_a_role_that_runs_the_team_takes_the_steps_for_giving_it() {
    // Any one owner adds a member. Giving a role takes one member and one owner.
    let steps = json!({ "steps": [{ "of": "member", "needed": 1 }, { "of": "owner", "needed": 1 }] });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "give_role": steps } }));
    // Giving a role there takes one owner and one editor; a member is in no step and holds no counted power.
    let plain_steps = json!({ "steps": [{ "of": "owner", "needed": 2 }] });
    let (_, _, apart) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "give_role": plain_steps } }));
    // Joining as a plain member takes only what adding a member takes.
    assert!(go(&apart, &change(&apart, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).is_ok());
    assert!(apart.progress(&named(&apart, add(&MIA, "member")), &[did(&SAM), did(&MIA)]).steps.is_empty());
    // Joining as an editor, who may add members, takes the steps for giving that role too.
    let why = go(&start, &change(&start, add(&MIA, "editor"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err();
    assert!(why.contains("0 of 1 of the role \"member\"") && why.contains("Joining straight into this role"), "{why}");
    let waiting = start.progress(&named(&start, add(&MIA, "editor")), &[did(&SAM), did(&MIA)]);
    assert_eq!(waiting.steps.iter().map(|step| (step.have, step.needed)).collect::<Vec<_>>(), [(1, 1), (0, 1), (1, 1)]);
    assert_eq!((waiting.have, waiting.needed, waiting.complete(), waiting.could_sign.clone()), (2, 3, false, vec![did(&ERIN)]));
    let all = [did(&SAM), did(&MIA), did(&ERIN)];
    assert!(start.progress(&named(&start, add(&MIA, "editor")), &all).complete());
    let joined = go(&start, &change(&start, add(&MIA, "editor"), &SAM, &[&SAM, &MIA, &ERIN], &SAM)).unwrap();
    assert!(joined.holders(May::AddMember).iter().any(|m| m.did == did(&MIA)));
    // A role that only votes in a step is guarded too: the owners do not fill the members' step with people of their choosing.
    let votes = json!({ "steps": [{ "of": "member", "needed": "more_than_half" }, { "of": "owner", "needed": 1 }] });
    let (_, _, voting) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "needed": { "give_role": votes } }));
    let why = go(&voting, &change(&voting, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err();
    assert!(why.contains("0 of 2 of the role \"member\"") && why.contains("Joining straight into this role"), "{why}");
    assert!(go(&voting, &change(&voting, add(&MIA, "member"), &SAM, &[&SAM, &MIA, &ERIN, &NED], &SAM)).is_ok());
    // An editor is in no step there, and holds a counted power: guarded all the same.
    assert!(go(&voting, &change(&voting, add(&MIA, "editor"), &SAM, &[&SAM, &MIA], &SAM)).is_err());
    // Where giving a role is counted by one number, joining into a role is as it was.
    let (_, _, plain) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(go(&plain, &change(&plain, add(&MIA, "editor"), &SAM, &[&SAM, &MIA], &SAM)).is_ok());
}

#[test]
fn joining_straight_into_a_role_that_runs_the_team_takes_what_giving_it_takes() {
    // Three owners: any one invites, giving a role takes more than half.
    let (_, _, start) = team(&[&SAM, &DANA, &NED], &[&ERIN], json!({ "needed": { "add_member": 1, "give_role": "more_than_half" } }));
    // A plain member comes in on one owner's word.
    assert!(go(&start, &change(&start, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM)).is_ok());
    // An owner does not: one owner cannot seat an outsider where a member is seated by two.
    let alone = go(&start, &change(&start, add(&MIA, "owner"), &SAM, &[&SAM, &MIA], &SAM)).unwrap_err();
    assert!(alone.contains("1 of 2 signed") && alone.contains("counted as giving it is"), "{alone}");
    let seat = start.progress(&add(&MIA, "owner"), &[did(&SAM)]);
    assert_eq!((seat.have, seat.needed), (1, 2));
    assert!(seat.could_sign.contains(&did(&DANA)) && seat.steps.is_empty());
    assert!(go(&start, &change(&start, add(&MIA, "owner"), &SAM, &[&SAM, &DANA, &MIA], &SAM)).is_ok());
    assert_eq!(go(&start, &change(&start, give(&ERIN, "owner"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("1 of 2 signed"), true);
}

#[test]
fn neither_of_a_pair_removes_the_other_alone() {
    // Two owners and a member: removing takes more than half, which is one of the others.
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": "more_than_half" } }));
    let remove = |who: &[u8; 32]| Act::Remove { member: did(who) };
    let refused = go(&start, &change(&start, remove(&DANA), &SAM, &[&SAM], &SAM)).unwrap_err();
    assert!(refused.contains("Neither removes the other alone"), "{refused}");
    assert!(go(&start, &change(&start, remove(&SAM), &DANA, &[&DANA], &DANA)).unwrap_err().contains("Neither removes the other alone"));
    // The member is not one of the pair: removed as before.
    assert!(go(&start, &change(&start, remove(&ERIN), &SAM, &[&SAM, &DANA], &SAM)).is_ok());
    let stands = start.progress(&remove(&DANA), &[did(&SAM)]);
    assert_eq!((stands.have, stands.needed, stands.could_sign.len()), (0, 0, 0), "nobody can sign it");
    // Nor by taking the other's role first: Dana is given a second role, and her owner's role is not taken without her.
    let two_roles = go(&start, &change(&start, give(&DANA, "member"), &SAM, &[&SAM], &SAM)).unwrap();
    let take = Act::TakeRole { member: did(&DANA), role: "owner".into() };
    assert!(go(&two_roles, &change(&two_roles, take.clone(), &SAM, &[&SAM], &SAM)).unwrap_err().contains("leave it to the other alone"));
    assert!(go(&two_roles, &change(&two_roles, take.clone(), &SAM, &[&SAM, &DANA], &SAM)).is_ok(), "with her signature it is taken");
    assert!(go(&two_roles, &change(&two_roles, take, &DANA, &[&DANA], &DANA)).is_ok(), "she gives it up herself");
    // Someone above the person removes them as before: an owner and one member who may remove.
    {
        let mut document = agreement(&[&SAM], &[&ERIN], json!({}));
        document["blocks"][1]["custom"]["roles"]["member"] = json!(["remove_member", "read", "contribute"]);
        let state = found(&document, &signed(&document, &[&SAM, &ERIN]), &NoRecords).unwrap();
        assert!(go(&state, &change(&state, remove(&ERIN), &SAM, &[&SAM], &SAM)).is_ok());
    }
    // One of them can still leave.
    assert!(go(&start, &change(&start, Act::Leave, &DANA, &[&DANA], &DANA)).is_ok());
    // With a third owner it is no pair: the two others remove one.
    let (_, _, three) = team(&[&SAM, &DANA, &NED], &[], json!({ "needed": { "remove_member": "more_than_half" } }));
    assert!(go(&three, &change(&three, remove(&NED), &SAM, &[&SAM, &DANA], &SAM)).is_ok());
}

#[test]
fn a_quiet_person_is_marked_away_and_counted_in_nothing_until_they_are_back() {
    // Six who run it together: removing someone takes two thirds, changing the agreement too.
    let all = [&SAM, &DANA, &ERIN, &NED, &MIA, &BOT];
    let (document, _, start) = team(&all, &[], json!({ "needed": { "remove_member": "two_thirds", "change_agreement": "two_thirds" }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    // Marking Bot away is counted as removing is, and never takes more than half of those who can: four of six, not four of the five others by two thirds.
    let begin_act = Act::ReplaceStart { who: did(&BOT), takes: None, agreement: start.rules.hash.clone() };
    let stands = start.progress(&begin_act, &[did(&SAM)]);
    assert_eq!((stands.have, stands.needed), (1, 4));
    assert!(go(&start, &change(&start, begin_act.clone(), &SAM, &[&SAM, &DANA, &ERIN], &SAM)).unwrap_err().contains("3 of 4"));
    let begin = change(&start, begin_act, &SAM, &[&SAM, &DANA, &ERIN, &NED], &SAM);
    let waiting = go(&start, &begin).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &SAM, &[&SAM, &DANA, &ERIN, &NED], &SAM);
    let away = apply(&waiting, &finish, &NoRecords, &sealed_at(&[(begin.hash(), T0), (finish.hash(), T0 + 30 * DAY_MS)])).unwrap();
    assert!(away.member(&did(&BOT)).is_some_and(|m| m.away.is_some()) && away.members.len() == 6);
    // Shares are of the people who are there: two thirds of five is four, where of six it was four as well; mark Mia away too and it is three of four.
    let renamed = |state: &State| {
        let mut next = document.clone();
        next["replaces"] = json!(state.rules.hash);
        without_keys(&mut next);
        next["title"] = json!("Riverside");
        Act::ChangeAgreement { stage: None, document: next }
    };
    assert_eq!(away.progress(&renamed(&away), &[]).needed, 4);
    let begin = change(&away, Act::ReplaceStart { who: did(&MIA), takes: None, agreement: String::new() }, &SAM, &[&SAM, &DANA, &ERIN], &SAM);
    let waiting = go(&away, &begin).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &SAM, &[&SAM, &DANA, &ERIN], &SAM);
    let two_away = apply(&waiting, &finish, &NoRecords, &sealed_at(&[(begin.hash(), T0), (finish.hash(), T0 + 30 * DAY_MS)])).unwrap();
    assert_eq!(two_away.progress(&renamed(&two_away), &[]).needed, 3);
    // An away person's signature does not count, and they are not asked.
    let stands = two_away.progress(&renamed(&two_away), &[did(&MIA), did(&BOT), did(&SAM)]);
    assert_eq!((stands.have, stands.needed, stands.could_sign.contains(&did(&MIA))), (1, 3, false));
    // Mia says she is back: counted again at once.
    let back = go(&two_away, &change(&two_away, Act::Back, &MIA, &[&MIA], &MIA)).unwrap();
    assert_eq!(back.progress(&renamed(&back), &[]).needed, 4);
    // The person the wait is about cancels it while it runs, as before.
    assert!(go(&waiting, &change(&waiting, Act::ReplaceCancel { start: begin.proposal.hash() }, &MIA, &[&MIA], &MIA)).unwrap().replacing.is_empty());
}

#[test]
fn people_who_only_read_never_mark_the_person_who_runs_the_team_away() {
    // One owner and four members who only read and add: no count of theirs begins the wait.
    let (_, _, start) = team(&[&SAM], &[&DANA, &ERIN, &NED, &MIA], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let theirs = change(&start, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: String::new() }, &DANA, &[&DANA, &ERIN, &NED, &MIA], &DANA);
    assert!(go(&start, &theirs).unwrap_err().contains("Nobody in the team may do this"));
    assert_eq!(start.progress(&Act::ReplaceStart { who: did(&SAM), takes: None, agreement: start.rules.hash.clone() }, &[did(&DANA)]).needed, 0);
    // Someone takes over only from a person who helps run the team.
    let plain = change(&start, Act::ReplaceStart { who: did(&ERIN), takes: Some(did(&DANA)), agreement: String::new() }, &SAM, &[&SAM], &SAM);
    assert!(go(&start, &plain).unwrap_err().contains("only from a person who helps run the team"));
}

#[test]
fn whoever_is_left_of_a_pair_does_not_remove_the_one_who_is_away() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &DANA, &[&DANA], &DANA);
    let waiting = go(&start, &begin).unwrap();
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &DANA, &[&DANA], &DANA);
    let away = apply(&waiting, &finish, &NoRecords, &sealed_at(&[(begin.hash(), T0), (finish.hash(), T0 + 30 * DAY_MS)])).unwrap();
    assert!(away.member(&did(&SAM)).is_some_and(|sam| sam.away.is_some()));
    // Dana runs the team alone meanwhile, and still does not remove Sam alone.
    assert!(go(&away, &change(&away, add(&MIA, "member"), &DANA, &[&DANA, &MIA], &DANA)).is_ok());
    assert!(go(&away, &change(&away, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("Neither removes the other alone"));
    // Sam is back with one act of his own, whatever Dana wishes.
    let back = go(&away, &change(&away, Act::Back, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(back.may_change(&did(&SAM)));
}

#[test]
fn when_nobody_who_runs_a_team_is_left_the_rest_name_who_takes_over_where_the_agreement_says_so() {
    let rest = json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "if_nobody_is_left": { "the_rest": "three_quarters", "after_days": 45 } });
    // One owner and four members who only read and add.
    let (_, _, start) = team(&[&SAM], &[&DANA, &ERIN, &NED, &MIA], rest.clone());
    assert_eq!(start.rules.rest_takes_over, Some((Needed::Share(format::Share::ThreeQuarters), 45)));
    assert!(start.rules.blocks(&|_, _| "As set out here.".into()).iter().any(|block| block["custom"]["if_nobody_is_left"] == json!({ "the_rest": "three_quarters", "after_days": 45 })), "written back as it was read");
    let begin = |state: &State, takes: Option<&[u8; 32]>, signers: &[&[u8; 32]]| change(state, Act::ReplaceStart { who: did(&SAM), takes: takes.map(|t| did(t)), agreement: String::new() }, signers[0], signers, signers[0]);
    // Three quarters of the four others: three. Sam's own signature is not one of theirs.
    let stands = start.progress(&Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: start.rules.hash.clone() }, &[did(&DANA)]);
    assert_eq!((stands.have, stands.needed), (1, 3));
    assert!(start.rest_decides(&did(&SAM)) && !start.rest_decides(&did(&DANA)));
    assert!(go(&start, &begin(&start, Some(&DANA), &[&DANA, &ERIN])).unwrap_err().contains("2 of 3"));
    assert!(go(&start, &begin(&start, Some(&DANA), &[&DANA, &SAM, &ERIN])).unwrap_err().contains("2 of 3"));
    // They say who takes over.
    assert!(go(&start, &begin(&start, None, &[&DANA, &ERIN, &NED])).unwrap_err().contains("Name the person who takes over"));
    let started = begin(&start, Some(&DANA), &[&DANA, &ERIN, &NED]);
    let waiting = go(&start, &started).unwrap();
    assert_eq!(waiting.replacing[0].days, 45, "the wait is the rule's own");
    // Sam cancels it by acting.
    assert!(go(&waiting, &change(&waiting, Act::ReplaceCancel { start: started.proposal.hash() }, &SAM, &[&SAM], &SAM)).unwrap().replacing.is_empty());
    // After the wait the same count finishes it: Dana runs the team, Sam is away and still in it.
    let finish = change(&waiting, Act::ReplaceFinish { start: started.proposal.hash() }, &DANA, &[&DANA, &ERIN, &NED], &DANA);
    assert!(apply(&waiting, &finish, &NoRecords, &sealed_at(&[(started.hash(), T0), (finish.hash(), T0 + 44 * DAY_MS)])).unwrap_err().contains("not over"));
    let done = apply(&waiting, &finish, &NoRecords, &sealed_at(&[(started.hash(), T0), (finish.hash(), T0 + 45 * DAY_MS)])).unwrap();
    assert!(done.may_change(&did(&DANA)) && !done.may_change(&did(&SAM)) && done.member(&did(&SAM)).is_some_and(|sam| sam.away.is_some()));
    // Dana does not remove Sam alone afterward, and Sam is back with one act.
    assert!(go(&done, &change(&done, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("Neither removes the other alone"));
    assert!(go(&done, &change(&done, Act::Back, &SAM, &[&SAM], &SAM)).unwrap().may_change(&did(&SAM)));

    // People who came in after Sam last took part are not counted: filling the team carries nothing.
    let mut filled = start.clone();
    for (n, late) in [[21u8; 32], [22; 32], [23; 32], [24; 32], [25; 32], [26; 32], [27; 32], [28; 32], [29; 32], [30; 32], [31; 32], [32; 32]].iter().enumerate() {
        filled.members.push(Member { did: did(late), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: None, paused: None, since: 1 + n as u64, away: None, last: 0 });
    }
    let stands = filled.progress(&Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: filled.rules.hash.clone() }, &[]);
    assert_eq!((stands.needed, stands.could_sign.len()), (3, 4));

    // With someone else who runs the team taking part, the rest have no say: the agreement's count stands.
    let (_, _, two) = team(&[&SAM, &BOT], &[&DANA, &ERIN, &NED, &MIA], rest.clone());
    assert!(go(&two, &begin(&two, Some(&DANA), &[&DANA, &ERIN, &NED, &MIA])).unwrap_err().contains("0 of 1"));
    // And without the rule in the agreement they have none either.
    let (_, _, plain) = team(&[&SAM], &[&DANA, &ERIN, &NED, &MIA], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    assert!(go(&plain, &begin(&plain, Some(&DANA), &[&DANA, &ERIN, &NED, &MIA])).unwrap_err().contains("Nobody in the team may do this"));

    // The rule reads as a share or all, with a wait of a week or more, and never beside a person named.
    let with = |value: Value| rules(&agreement(&[&SAM], &[&DANA], json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "if_nobody_is_left": value })));
    assert!(with(json!({ "the_rest": "all", "after_days": 7 })).is_ok());
    assert!(with(json!({ "the_rest": 2, "after_days": 30 })).is_err());
    assert!(with(json!({ "the_rest": "two_thirds", "after_days": 6 })).is_err());
    let named = rules(&agreement(&[&SAM], &[&DANA], json!({ "if_someone_cannot_act": { "named": did(&NED), "after_days": 30 }, "if_nobody_is_left": { "the_rest": "all", "after_days": 30 } })));
    assert!(named.unwrap_err().iter().any(|problem| problem.to_string().contains("names one way")));
    let nobody = rules(&agreement(&[&SAM], &[&DANA], json!({ "if_someone_cannot_act": "nobody_yet", "if_nobody_is_left": { "the_rest": "all", "after_days": 30 } })));
    assert!(nobody.unwrap_err().iter().any(|problem| problem.to_string().contains("names one way")));
    // Someone who joined and has placed nothing since was last seen joining: everyone there by then is counted.
    let grown = go(&start, &change(&start, add(&BOT, "member"), &SAM, &[&SAM, &BOT], &SAM)).unwrap();
    let handed = go(&grown, &change(&grown, add(&[40; 32], "owner"), &SAM, &[&SAM, &[40; 32]], &SAM)).unwrap();
    let alone = go(&handed, &change(&handed, Act::Leave, &SAM, &[&SAM], &SAM)).unwrap();
    let stands = alone.progress(&Act::ReplaceStart { who: did(&[40; 32]), takes: Some(did(&DANA)), agreement: alone.rules.hash.clone() }, &[]);
    assert_eq!((stands.needed, stands.could_sign.len()), (4, 5), "the four founders who read and Bot, who joined before");
    // The wait is finished the way it began: someone who runs the team coming back ends the rest's say.
    let sam_back = {
        let mut state = waiting.clone();
        state.members.push(Member { did: did(&[41; 32]), kind: Kind::Person, roles: vec!["owner".into()], answers_to: None, answers_to_role: None, until: None, paused: None, since: 9, away: None, last: 0 });
        state
    };
    let late = apply(&sam_back, &finish, &NoRecords, &sealed_at(&[(started.hash(), T0), (finish.hash(), T0 + 45 * DAY_MS)])).unwrap_err();
    assert!(late.contains("Who runs the team changed"), "{late}");
}

#[test]
fn someone_who_runs_little_of_a_team_does_not_keep_the_rest_from_naming_who_takes_over() {
    // Sam is the only owner; Mia has a role of her own; Dana, Erin and Ned only read and add.
    let with = |role: &str, may: Value, more: Value| {
        let mut who_may = json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "if_nobody_is_left": { "the_rest": "three_quarters", "after_days": 45 } });
        who_may.as_object_mut().unwrap().extend(more.as_object().cloned().unwrap_or_default());
        let mut document = agreement(&[&SAM], &[&DANA, &ERIN, &NED], who_may);
        document["blocks"][0]["roles"][role] = json!([did(&MIA)]);
        document["blocks"][1]["custom"]["roles"][role] = may;
        with_keys(&mut document);
        found(&document, &signed(&document, &[&SAM, &DANA, &ERIN, &NED, &MIA]), &NoRecords).expect("the team is founded")
    };
    let begin = |state: &State, takes: &[u8; 32], signers: &[&[u8; 32]]| change(state, Act::ReplaceStart { who: did(&SAM), takes: Some(did(takes)), agreement: String::new() }, signers[0], signers, signers[0]);
    // Mia only signs for the team, or only removes people who can do less: neither could replace Sam.
    for (role, may) in [("officer", json!(["sign", "read", "contribute"])), ("warden", json!(["remove_member", "read", "contribute"]))] {
        let start = with(role, may, json!({}));
        assert!(start.rest_decides(&did(&SAM)), "{role}");
        // It is never a way around Sam to someone the owner can still remove.
        assert!(!start.rest_decides(&did(&MIA)) && !start.rest_decides(&did(&DANA)), "{role}");
        // Three quarters of the four others, Mia among them, and no fewer.
        assert!(go(&start, &begin(&start, &DANA, &[&DANA, &ERIN])).unwrap_err().contains("2 of 3"));
        let started = begin(&start, &DANA, &[&DANA, &ERIN, &MIA]);
        let waiting = go(&start, &started).unwrap();
        assert_eq!((waiting.replacing[0].days, waiting.replacing[0].rest), (45, true));
        // One act of Sam's ends it.
        assert!(go(&waiting, &change(&waiting, Act::ReplaceCancel { start: started.proposal.hash() }, &SAM, &[&SAM], &SAM)).unwrap().replacing.is_empty());
        let finish = change(&waiting, Act::ReplaceFinish { start: started.proposal.hash() }, &DANA, &[&DANA, &ERIN, &MIA], &DANA);
        let over = |days: u64| apply(&waiting, &finish, &NoRecords, &sealed_at(&[(started.hash(), T0), (finish.hash(), T0 + days * DAY_MS)]));
        assert!(over(44).unwrap_err().contains("not over"));
        let done = over(45).unwrap();
        assert!(done.may_change(&did(&DANA)) && !done.may_change(&did(&SAM)) && done.goes_on_without(&did(&SAM)));
    }
    // Someone who could replace Sam is left: it is theirs to do, and the rest have no say.
    let start = with("deputy", json!(OWNER), json!({}));
    assert!(!start.rest_decides(&did(&SAM)) && !start.rest_decides(&did(&MIA)));
    assert!(go(&start, &begin(&start, &DANA, &[&DANA, &ERIN, &NED])).is_err());
    // Someone who could pass a new agreement alone is left: that is the way out, and the rest have no say.
    let chair = |more: Value| with("chair", json!(["change_agreement", "read", "contribute"]), more);
    assert!(!chair(json!({ "needed": { "change_agreement": 1 } })).rest_decides(&did(&SAM)));
    // Where that takes Sam's own signature, as one of all of them or as one of everyone, it is no way out.
    assert!(chair(json!({})).rest_decides(&did(&SAM)));
    assert!(chair(json!({ "needed": { "change_agreement": 1 }, "a_new_agreement_needs": "every_person" })).rest_decides(&did(&SAM)));
    // Without the rule in the agreement, nobody has a say here, as before.
    let mut without = with("officer", json!(["sign", "read", "contribute"]), json!({}));
    without.rules.rest_takes_over = None;
    assert!(!without.rest_decides(&did(&SAM)));
    // Removing is counted in steps: Mia's yes alone does not hold what Sam does.
    let steps = with("officer", json!(["remove_member", "sign", "read", "contribute"]), json!({ "needed": { "remove_member": { "steps": [{ "of": "owner", "needed": 1 }, { "of": "officer", "needed": 1 }] } } }));
    assert!(steps.rules.path("remove_member").is_some() && steps.rest_decides(&did(&SAM)) && !steps.rest_decides(&did(&MIA)));
}

#[test]
fn a_wait_nobody_is_left_to_finish_makes_way_for_the_one_the_rest_begin() {
    let rest = json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "if_nobody_is_left": { "the_rest": "three_quarters", "after_days": 45 } });
    let (_, _, start) = team(&[&SAM, &BOT], &[&DANA, &ERIN, &NED, &MIA], rest.clone());
    // Bot begins the wait as the agreement counts it, and then leaves.
    let begun = go(&start, &change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &BOT, &[&BOT], &BOT)).unwrap();
    let again = |state: &State, signers: &[&[u8; 32]]| change(state, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: String::new() }, signers[0], signers, signers[0]);
    assert!(go(&begun, &again(&begun, &[&BOT])).unwrap_err().contains("already begun"));
    let left = go(&begun, &change(&begun, Act::Leave, &BOT, &[&BOT], &BOT)).unwrap();
    assert!(left.replacing.len() == 1 && !left.replacing[0].rest && left.rest_decides(&did(&SAM)));
    // The rest begin their own, with their own count and days, and it is the only one.
    assert!(go(&left, &again(&left, &[&DANA, &ERIN])).unwrap_err().contains("2 of 3"));
    let waiting = go(&left, &again(&left, &[&DANA, &ERIN, &NED])).unwrap();
    assert_eq!(waiting.replacing.iter().map(|wait| (wait.rest, wait.days)).collect::<Vec<_>>(), [(true, 45)]);
    assert!(go(&waiting, &again(&waiting, &[&DANA, &ERIN, &NED])).unwrap_err().contains("already begun"));

    // Someone suspended takes no part: with the last other owner gone, they are not who could replace Sam.
    let (_, _, three) = team(&[&SAM, &BOT, &MIA], &[&DANA, &ERIN, &NED], rest);
    let suspended = go(&three, &change(&three, Act::Suspend { member: did(&MIA), agreement: String::new() }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(!suspended.rest_decides(&did(&SAM)));
    let left = go(&suspended, &change(&suspended, Act::Leave, &BOT, &[&BOT], &BOT)).unwrap();
    assert!(left.rest_decides(&did(&SAM)));
}

const LINK: [u8; 32] = [41; 32];

/// The joining of someone who has the link: proposed, signed and placed by themselves.
fn join(state: &State, link: &[u8; 32], who: &[u8; 32]) -> Entry {
    let key = hex::encode(public_key(link));
    let signed = hex::encode(SigningKey::from_bytes(link).sign(join_text(&state.team, &key, &did(who), &state.rules.hash).as_bytes()).to_bytes());
    let mut entry = change(state, Act::Join { key, signed, agreement: state.rules.hash.clone() }, who, &[who], who);
    // Open for two days: placed within them by the network's time.
    entry.proposal.open_until = Some(entry.proposal.at + 2 * DAY_MS);
    let hash = entry.proposal.hash();
    let at = entry.proposal.at;
    entry.signatures = vec![agree(state, &entry.proposal, who, at + 1)];
    entry.placed = sign(who, &place_text(&state.team, &placed_as(&hash, &entry.signatures), &state.head, state.number + 1, &did(who), at + 2), at + 2);
    entry
}

/// Applied with the network's time for it a day after the team began.
fn enter(state: &State, entry: &Entry) -> Result<State, String> {
    apply(state, entry, &NoRecords, &|_| Some(T0 + DAY_MS))
}

#[test]
fn anyone_with_a_link_the_team_opened_joins_by_themselves_with_a_role_that_runs_nothing() {
    let open = json!({ "join": { "by_link": true, "let_in": ["owner"], "anyone_as": "member" } });
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], open.clone());
    assert_eq!(start.rules.join_open.as_deref(), Some("member"));
    assert!(start.rules.blocks(&|_, _| "As set out here.".into()).iter().any(|block| block["custom"]["join"] == open["join"]), "written back as it was read");
    // Only a role that runs nothing: one the agreement has, with no say and in no step.
    for (role, why) in [("editor", "has a say"), ("owner", "has a say"), ("guest", "a role the agreement has")] {
        let problems = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({ "join": { "by_link": true, "let_in": ["owner"], "anyone_as": role } }))).unwrap_err();
        assert!(problems.iter().any(|problem| problem.at.ends_with("join.anyone_as") && problem.to_string().contains(why)), "{role}: {problems:?}");
    }
    // Letting anyone in is not only taking powers away.
    let (plain, _) = rules(&agreement(&[&SAM, &DANA], &[&ERIN], json!({ "join": { "by_link": true, "let_in": ["owner"] } }))).unwrap();
    assert!(!plain.tightened_by(&start.rules) && start.rules.tightened_by(&plain));

    let key = hex::encode(public_key(&LINK));
    let until = T0 + 90 * DAY_MS;
    let opening = |state: &State, by: &[u8; 32]| change(state, Act::OpenLink { key: key.clone(), until, agreement: state.rules.hash.clone() }, by, &[by], by);
    // Nobody joins through a link the team has not opened.
    assert!(enter(&start, &join(&start, &LINK, &NED)).unwrap_err().contains("has ended"));
    // Opening one is counted as adding a member is: Erin, a member, cannot.
    assert!(go(&start, &opening(&start, &ERIN)).is_err());
    let opened = go(&start, &opening(&start, &SAM)).unwrap();
    assert_eq!((opened.links.len(), opened.links[0].until), (1, until));
    assert!(go(&opened, &opening(&opened, &DANA)).unwrap_err().contains("open already"));
    // The three changes read back as they were written.
    for entry in [opening(&start, &SAM), join(&opened, &LINK, &NED), change(&opened, Act::EndLink { key: key.clone() }, &SAM, &[&SAM], &SAM)] {
        assert_eq!(Proposal::from_value(&entry.proposal.to_value()).unwrap(), entry.proposal);
    }

    // Ned has the link: he joins by himself, as a member, and nobody in the team signs.
    let joined = enter(&opened, &join(&opened, &LINK, &NED)).unwrap();
    let ned = joined.member(&did(&NED)).unwrap();
    assert_eq!((ned.roles.clone(), ned.kind, ned.since), (vec!["member".to_string()], Kind::ByLink, 2));
    assert!(joined.person(&did(&NED)).is_none(), "counted nowhere the people of a team are counted");
    assert!(joined.membership(&did(&NED), T0).unwrap().by_link && !joined.membership(&did(&ERIN), T0).unwrap().by_link);
    assert!(enter(&joined, &join(&joined, &LINK, &NED)).unwrap_err().contains("nothing in the team but their own leaving"));
    // A signature the link made for someone else, or that another key made, lets nobody in.
    let mut borrowed = join(&opened, &LINK, &NED);
    let Act::Join { signed, .. } = join(&opened, &LINK, &MIA).proposal.act else { unreachable!() };
    borrowed.proposal.act = Act::Join { key: key.clone(), signed, agreement: opened.rules.hash.clone() };
    let hash = borrowed.proposal.hash();
    borrowed.signatures = vec![agree(&opened, &borrowed.proposal, &NED, borrowed.proposal.at + 1)];
    borrowed.placed = sign(&NED, &place_text(&opened.team, &placed_as(&hash, &borrowed.signatures), &opened.head, 2, &did(&NED), borrowed.proposal.at + 2), borrowed.proposal.at + 2);
    assert!(enter(&opened, &borrowed).unwrap_err().contains("not signed by the team's link"));
    let mut other_key = join(&opened, &BOT, &NED);
    if let Act::Join { key: named, .. } = &mut other_key.proposal.act {
        *named = key.clone();
    }
    let hash = other_key.proposal.hash();
    other_key.signatures = vec![agree(&opened, &other_key.proposal, &NED, other_key.proposal.at + 1)];
    other_key.placed = sign(&NED, &place_text(&opened.team, &placed_as(&hash, &other_key.signatures), &opened.head, 2, &did(&NED), other_key.proposal.at + 2), other_key.proposal.at + 2);
    assert!(enter(&opened, &other_key).unwrap_err().contains("not signed by the team's link"));
    // A person in the team may carry someone's joining into the history.
    let mut carried = join(&opened, &LINK, &NED);
    let hash = carried.proposal.hash();
    carried.placed = sign(&ERIN, &place_text(&opened.team, &placed_as(&hash, &carried.signatures), &opened.head, 2, &did(&ERIN), carried.proposal.at + 2), carried.proposal.at + 2);
    let carried_in = enter(&opened, &carried).unwrap();
    assert!(carried_in.member(&did(&NED)).is_some_and(|ned| ned.kind == Kind::ByLink && ned.last == 0), "a person in the team carries it in; it is still Ned's own joining");
    // Someone outside the team carries nobody's joining in.
    let mut by_a_stranger = join(&opened, &LINK, &NED);
    let hash = by_a_stranger.proposal.hash();
    by_a_stranger.placed = sign(&MIA, &place_text(&opened.team, &placed_as(&hash, &by_a_stranger.signatures), &opened.head, 2, &did(&MIA), by_a_stranger.proposal.at + 2), by_a_stranger.proposal.at + 2);
    assert!(enter(&opened, &by_a_stranger).unwrap_err().contains("not a person in the team"));
    // A joining is good for a short time: carried in after that by the network's time, it lets nobody in.
    assert!(apply(&opened, &join(&opened, &LINK, &NED), &NoRecords, &|_| Some(T0 + 3 * DAY_MS)).unwrap_err().contains("Join again"));
    // Without the network's time for it, a joining waits.
    assert!(go(&opened, &join(&opened, &LINK, &NED)).unwrap_err().contains("network's time"));
    // Past its time by the network's time for the joining, the link lets nobody in.
    let (_, _, short_start) = team(&[&SAM, &DANA], &[&ERIN], open.clone());
    let short = go(&short_start, &change(&short_start, Act::OpenLink { key: key.clone(), until: T0 + 10_500, agreement: short_start.rules.hash.clone() }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(enter(&short, &join(&short, &LINK, &NED)).unwrap_err().contains("has ended"));

    // Whoever came in this way runs nothing and proposes nothing that is counted.
    for act in [Act::EndLink { key: key.clone() }, Act::EndTeam, Act::Remove { member: did(&ERIN) }] {
        assert!(go(&joined, &change(&joined, act, &NED, &[&NED], &NED)).unwrap_err().contains("proposes nothing in the team but their own leaving"));
    }
    // Nobody is added as one, and nobody places a change for the team as one.
    let as_one = Act::Add { member: did(&MIA), kind: Kind::ByLink, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: None, agreement: joined.rules.hash.clone() };
    assert!(go(&joined, &change(&joined, as_one, &SAM, &[&SAM, &MIA], &SAM)).is_err());
    assert!(go(&joined, &change(&joined, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &NED)).unwrap_err().contains("not a person in the team"));
    // Their device's word for the history is not counted where two changes meet.
    let quiet = change(&joined, add(&MIA, "member"), &SAM, &[&SAM, &MIA], &SAM);
    let other = change(&joined, add(&BOT, "member"), &DANA, &[&DANA, &BOT], &DANA);
    let (first, second) = if quiet.hash() < other.hash() { (&quiet, &other) } else { (&other, &quiet) };
    let after_second = go(&joined, second).unwrap();
    let history = [opening(&start, &SAM), join(&opened, &LINK, &NED), first.clone(), second.clone()];
    let record = read(&document, &records, &history, &[vouch(&after_second, &NED)], &NoRecords, &|_| Some(T0 + DAY_MS)).unwrap();
    assert_eq!(record.applied.last().unwrap().hash, first.hash(), "the lower hash still goes first");

    // The team gives Ned a role: from then on he is one of its own.
    let given = go(&joined, &change(&joined, give(&NED, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(given.member(&did(&NED)).unwrap().since, 3, "in the team as a person from that change");
    // Their going puts nothing of the team's again, and Erin's going does.
    let ned_left = go(&joined, &change(&joined, Act::Leave, &NED, &[&NED], &NED)).unwrap();
    assert_eq!(ned_left.asks_from, joined.asks_from);
    assert_ne!(go(&joined, &change(&joined, Act::Leave, &ERIN, &[&ERIN], &ERIN)).unwrap().asks_from, joined.asks_from);
    assert_eq!(go(&joined, &change(&joined, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM)).unwrap().asks_from, joined.asks_from);
    assert!(given.person(&did(&NED)).is_some() && !given.membership(&did(&NED), T0).unwrap().by_link);

    // One person who may add or remove members ends the link, and nobody joins through it afterward.
    let ending = change(&joined, Act::EndLink { key: key.clone() }, &DANA, &[&DANA], &DANA);
    let ended = go(&joined, &ending).unwrap();
    assert!(ended.links.is_empty() && ended.member(&did(&NED)).is_some());
    assert!(enter(&ended, &join(&ended, &LINK, &MIA)).unwrap_err().contains("has ended"));
    // Ended at the moment someone joins, the ending goes first.
    let late = join(&joined, &LINK, &MIA);
    let record = read(&document, &records, &[opening(&start, &SAM), join(&opened, &LINK, &NED), late.clone(), ending.clone()], &[], &NoRecords, &|_| Some(T0 + DAY_MS)).unwrap();
    assert!(record.state.member(&did(&MIA)).is_none() && record.state.links.is_empty());
    // And whatever the team's people place at the moment someone joins or leaves through a link goes first.
    let invite = change(&joined, add(&BOT, "member"), &SAM, &[&SAM, &BOT], &SAM);
    for theirs in [join(&joined, &LINK, &MIA), change(&joined, Act::Leave, &NED, &[&NED], &NED)] {
        let record = read(&document, &records, &[opening(&start, &SAM), join(&opened, &LINK, &NED), theirs, invite.clone()], &[], &NoRecords, &|_| Some(T0 + DAY_MS)).unwrap();
        assert_eq!(record.applied[2].hash, invite.hash());
    }

    // Someone the team removed does not come back through the link; the team adds them again.
    let removed = go(&joined, &change(&joined, Act::Remove { member: did(&NED) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert!(enter(&removed, &join(&removed, &LINK, &NED)).unwrap_err().contains("The team removed this person"));
    let back = go(&removed, &change(&removed, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM)).unwrap();
    assert!(back.person(&did(&NED)).is_some() && back.turned_away.is_empty());
    // Someone who left by themselves comes back through it.
    let left = go(&joined, &change(&joined, Act::Leave, &NED, &[&NED], &NED)).unwrap();
    assert!(enter(&left, &join(&left, &LINK, &NED)).is_ok());

    // A new agreement without the rule ends every link.
    let mut closed = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "join": { "by_link": true, "let_in": ["owner"] } }));
    closed["replaces"] = json!(joined.rules.hash);
    without_keys(&mut closed);
    let changed = go(&joined, &change(&joined, Act::ChangeAgreement { stage: None, document: closed }, &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(changed.links.is_empty() && changed.member(&did(&NED)).is_some());
    // A new agreement without their role is not held up by them: they go with it.
    let mut roleless = agreement(&[&SAM, &DANA], &[], json!({}));
    roleless["replaces"] = json!(joined.rules.hash);
    without_keys(&mut roleless);
    roleless["blocks"][1]["custom"]["roles"].as_object_mut().unwrap().remove("member");
    let erin_out = go(&joined, &change(&joined, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).unwrap();
    let mut roleless_now = roleless.clone();
    roleless_now["replaces"] = json!(erin_out.rules.hash);
    without_keys(&mut roleless_now);
    let without = go(&erin_out, &change(&erin_out, Act::ChangeAgreement { stage: None, document: roleless_now }, &SAM, &[&SAM, &DANA], &SAM)).unwrap();
    assert!(without.member(&did(&NED)).is_none() && without.member(&did(&SAM)).is_some());
    assert!(enter(&changed, &join(&changed, &LINK, &MIA)).unwrap_err().contains("does not let anyone with a link join"));
    // And a team whose agreement never had it opens none.
    let (_, _, never) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(go(&never, &opening(&never, &SAM)).unwrap_err().contains("does not let anyone with a link join"));
}

#[test]
fn people_who_came_in_through_a_link_do_not_name_who_takes_over() {
    let rest = json!({ "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 }, "if_nobody_is_left": { "the_rest": "three_quarters", "after_days": 30 }, "join": { "by_link": true, "let_in": ["owner"], "anyone_as": "member" } });
    let (_, _, start) = team(&[&SAM], &[&DANA, &ERIN], rest);
    let key = hex::encode(public_key(&LINK));
    let mut state = go(&start, &change(&start, Act::OpenLink { key, until: T0 + 90 * DAY_MS, agreement: start.rules.hash.clone() }, &SAM, &[&SAM], &SAM)).unwrap();
    for who in [&NED, &MIA, &BOT] {
        state = enter(&state, &join(&state, &LINK, who)).unwrap();
    }
    // Sam acts once more, so everyone was in the team when he last took part.
    let state = go(&state, &change(&state, add(&DEVICE, "member"), &SAM, &[&SAM, &DEVICE], &SAM)).unwrap();
    let stands = state.progress(&Act::ReplaceStart { who: did(&SAM), takes: Some(did(&DANA)), agreement: state.rules.hash.clone() }, &[]);
    // Dana, Erin and the person Sam added: three, of whom three quarters is three. The three who used the link are not among them.
    let mut could = stands.could_sign.clone();
    could.sort();
    let mut expected = dids(&[&DANA, &ERIN, &DEVICE]);
    expected.sort();
    assert_eq!((stands.needed, could), (3, expected));
}

#[test]
fn a_role_can_have_at_least_and_at_most_so_many_holders() {
    let with = |owners: &[&[u8; 32]], members: &[&[u8; 32]], holders: Value| {
        let mut document = agreement(owners, members, json!({}));
        document["blocks"][1]["custom"]["holders"] = holders;
        let records = signed(&document, &[owners, members].concat());
        found(&document, &records, &NoRecords).map(|state| (document, state))
    };
    let add = |who: &[u8; 32], role: &str| Act::Add { member: did(who), kind: Kind::Person, roles: vec![role.into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() };
    let give = |who: &[u8; 32], role: &str| Act::GiveRole { member: did(who), role: role.into(), agreement: String::new() };
    let take = |who: &[u8; 32], role: &str| Act::TakeRole { member: did(who), role: role.into() };
    let remove = |who: &[u8; 32]| Act::Remove { member: did(who) };

    let (document, start) = with(&[&SAM, &NED], &[&DANA], json!({ "owner": { "at_least": 2, "at_most": 2 }, "member": { "at_most": 2 } })).expect("the team is founded");
    assert_eq!(start.rules.holders("owner"), Some(Holders { at_least: Some(2), at_most: Some(2) }));
    assert_eq!(start.rules.holders("member"), Some(Holders { at_least: None, at_most: Some(2) }));
    assert_eq!((start.held_by("owner"), start.held_by("member")), (2, 1));
    assert!(start.short_roles().is_empty());
    // Written out and read again, it is the same.
    {
        let mut again = document.clone();
        for (at, block) in start.rules.blocks(&|_, _| "As set out here.".into()).into_iter().enumerate() {
            again["blocks"][at + 1] = block;
        }
        assert_eq!(crate::rules::rules(&again).expect("reads again").0.holders, start.rules.holders);
    }

    // A third owner is one too many, by giving the role or by adding someone with it.
    let full = go(&start, &change(&start, give(&DANA, "owner"), &SAM, &[&SAM, &NED], &SAM)).unwrap_err();
    assert!(full.contains("The role owner has room for 2, and this would make 3"), "{full}");
    let full = go(&start, &change(&start, add(&ERIN, "owner"), &SAM, &[&SAM, &NED, &ERIN], &SAM)).unwrap_err();
    assert!(full.contains("The role owner has room for 2"), "{full}");
    // The least refuses nothing: the team takes the role, or removes
    // someone, and the role is short until it is given again. So a role
    // with exactly so many holders is handed on: taken, then given.
    let both = go(&start, &change(&start, give(&NED, "member"), &SAM, &[&SAM], &SAM)).expect("an owner is a member too");
    let taken = go(&both, &change(&both, take(&NED, "owner"), &SAM, &[&SAM, &NED], &SAM)).expect("the team takes the role");
    assert_eq!(taken.short_roles(), vec![("owner".to_string(), 1)]);
    let handed = go(&taken, &change(&taken, give(&DANA, "owner"), &SAM, &[&SAM], &SAM)).expect("and gives it to someone else");
    assert!(handed.short_roles().is_empty() && handed.held_by("owner") == 2);
    let (_, three) = with(&[&SAM, &NED, &ERIN], &[], json!({ "owner": { "at_least": 3 } })).expect("three owners");
    let removed = go(&three, &change(&three, remove(&NED), &SAM, &[&SAM, &ERIN], &SAM)).expect("nobody is kept in a team by a number");
    assert_eq!(removed.short_roles(), vec![("owner".to_string(), 1)]);
    // A second member fits, a third does not.
    let two = go(&start, &change(&start, add(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).expect("a second member");
    assert_eq!(two.held_by("member"), 2);
    let third: [u8; 32] = [9; 32];
    let full = go(&two, &change(&two, add(&third, "member"), &SAM, &[&SAM, &third], &SAM)).unwrap_err();
    assert!(full.contains("The role member has room for 2"), "{full}");
    // Someone leaving is held up by nothing either.
    let left = go(&two, &change(&two, Act::Leave, &NED, &[&NED], &NED)).expect("anyone may leave");
    assert_eq!(left.short_roles(), vec![("owner".to_string(), 1)]);
    let filled = go(&left, &change(&left, give(&DANA, "owner"), &SAM, &[&SAM], &SAM)).expect("the role is given again");
    assert!(filled.short_roles().is_empty() && filled.held_by("owner") == 2);
    // Someone marked away fills no place toward the least, and still
    // holds the role in name toward the most: a full role is not given
    // to someone else, or to them, while they are away.
    {
        let mut away = start.clone();
        away.members.iter_mut().find(|member| member.did == did(&NED)).unwrap().away = Some(1);
        assert_eq!((away.held_by("owner"), away.short_roles()), (2, vec![("owner".to_string(), 1)]));
        assert!(go(&away, &change(&away, give(&DANA, "owner"), &SAM, &[&SAM], &SAM)).unwrap_err().contains("has room for 2"));
    }
    // Taking over from an owner who cannot act is never refused for the
    // role being full, and neither is their coming back: the role is
    // one over then, and no further.
    {
        let (_, one) = with(&[&SAM, &DANA], &[&ERIN], json!({ "owner": { "at_least": 2, "at_most": 2 } })).expect("two owners, exactly");
        let begin = change(&one, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() }, &DANA, &[&DANA], &DANA);
        let waiting = go(&one, &begin).expect("the wait begins");
        let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &DANA, &[&DANA], &DANA);
        let times = [(begin.hash(), T0 + DAY_MS), (finish.hash(), T0 + 40 * DAY_MS)];
        let replaced = apply(&waiting, &finish, &NoRecords, &sealed_at(&times)).expect("the role being full does not stop a takeover");
        assert!(replaced.short_roles().is_empty(), "Erin and Dana fill it; Sam, away, holds it in name");
        assert_eq!(replaced.held_by("owner"), 3);
        let back = go(&replaced, &change(&replaced, Act::Back, &SAM, &[&SAM], &SAM)).expect("coming back is never refused");
        assert_eq!(back.held_by("owner"), 3, "one over until the team sorts it out");
        assert!(go(&back, &change(&back, give(&NED, "owner"), &DANA, &[&DANA], &DANA)).is_err(), "and no further");
    }

    // Nobody starts a team with more in a role than it holds; fewer is a team still filling its roles.
    let over = with(&[&SAM, &NED], &[], json!({ "owner": { "at_most": 1 } })).unwrap_err();
    assert!(over.contains("has room for 1") && over.contains("2 start the team"), "{over}");
    {
        let mut draft = agreement(&[&SAM, &NED], &[], json!({}));
        draft["blocks"][1]["custom"]["holders"] = json!({ "owner": { "at_most": 1 } });
        let (read, founders) = crate::rules::rules(&draft).expect("the draft reads");
        assert_eq!(read.over_at_start(&founders).as_deref(), Some(over.as_str()), "a program can say so before anyone signs");
    }
    let (_, few) = with(&[&SAM], &[&DANA], json!({ "owner": { "at_least": 3 } })).expect("a team may start short");
    assert_eq!(few.short_roles(), vec![("owner".to_string(), 2)]);

    // What does not read, each said in words.
    let refused = |holders: Value| {
        let mut document = agreement(&[&SAM], &[&DANA], json!({}));
        document["blocks"][1]["custom"]["holders"] = holders;
        crate::rules::rules(&document).err().map(|problems| problems.iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" ")).unwrap_or_default()
    };
    assert!(refused(json!({ "treasurer": { "at_most": 1 } })).contains("names a role the agreement does not have"));
    for wrong in [json!({ "member": {} }), json!({ "member": { "at_most": 0 } }), json!({ "member": { "at_least": 501 } }), json!({ "member": { "at_least": 3, "at_most": 2 } }), json!({ "member": { "about": 2 } }), json!({ "member": 2 }), json!([])] {
        assert!(refused(wrong.clone()).contains("must be"), "{wrong}");
    }
    assert_eq!(refused(json!({ "member": { "at_least": 1 }, "owner": { "at_most": 3 } })), "");
}

#[test]
fn a_person_can_be_in_the_team_until_a_day() {
    let (_, _, start) = team(&[&SAM, &DANA], &[], json!({}));
    let day = T0 + 30 * DAY_MS;
    let add = |who: &[u8; 32], until: Option<u64>| Act::Add { member: did(who), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until, agreement: String::new() };
    let renew = |who: &[u8; 32], until: Option<u64>| Act::RenewMember { member: did(who), until, agreement: String::new() };
    let end = |who: &[u8; 32]| Act::EndMember { member: did(who), agreement: String::new() };

    // Added until a day, by the count for adding and their own acceptance.
    assert!(go(&start, &change(&start, add(&ERIN, Some(T0 - 1)), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("has passed already"));
    let joined = go(&start, &change(&start, add(&ERIN, Some(day)), &SAM, &[&SAM, &ERIN], &SAM)).expect("a guest joins");
    assert_eq!(joined.member(&did(&ERIN)).unwrap().until, Some(day));
    assert!(joined.membership(&did(&ERIN), day).is_some() && joined.membership(&did(&ERIN), day + 1).is_none(), "past the day they may do nothing");
    // Written and read again, both new kinds of change are the same.
    for act in [renew(&ERIN, Some(day + 1)), renew(&ERIN, None), end(&ERIN)] {
        let proposal = change(&joined, act, &SAM, &[&SAM], &SAM).proposal;
        assert_eq!(Proposal::from_value(&proposal.to_value()).expect("reads again"), proposal);
    }

    // The day has come only by the network's time, and then anyone in the team says so.
    let ending = change(&joined, end(&ERIN), &DANA, &[&DANA], &DANA);
    assert!(apply(&joined, &ending, &NoRecords, &|_| None).unwrap_err().contains("has not been found"));
    assert!(apply(&joined, &ending, &NoRecords, &sealed_at(&[(ending.hash(), day)])).unwrap_err().contains("has not come"));
    let ended = apply(&joined, &ending, &NoRecords, &sealed_at(&[(ending.hash(), day + 1)])).expect("the day has come");
    assert!(ended.member(&did(&ERIN)).is_none() && !ended.turned_away.contains(&did(&ERIN)), "gone, and free to be invited again");
    assert!(end(&ERIN).reduces_trust());
    // Not of someone with no end day, or of nobody.
    let no_day = change(&joined, end(&DANA), &SAM, &[&SAM], &SAM);
    assert!(apply(&joined, &no_day, &NoRecords, &sealed_at(&[(no_day.hash(), day + 1)])).unwrap_err().contains("no end day"));

    // Kept longer by the count for adding, with no say of their own; to a later day, or with no end day.
    assert!(go(&joined, &change(&joined, renew(&ERIN, Some(day)), &SAM, &[&SAM], &SAM)).unwrap_err().contains("not later"));
    assert!(go(&joined, &change(&joined, renew(&ERIN, Some(day + DAY_MS)), &ERIN, &[&ERIN], &ERIN)).is_err(), "nobody keeps themselves in");
    let longer = go(&joined, &change(&joined, renew(&ERIN, Some(day + DAY_MS)), &SAM, &[&SAM], &SAM)).expect("kept longer");
    assert_eq!(longer.member(&did(&ERIN)).unwrap().until, Some(day + DAY_MS));
    let late = change(&longer, end(&ERIN), &DANA, &[&DANA], &DANA);
    assert!(apply(&longer, &late, &NoRecords, &sealed_at(&[(late.hash(), day + 1)])).unwrap_err().contains("has not come"));
    let stays = go(&longer, &change(&longer, renew(&ERIN, None), &SAM, &[&SAM], &SAM)).expect("with no end day");
    assert_eq!(stays.member(&did(&ERIN)).unwrap().until, None);
    assert!(go(&stays, &change(&stays, renew(&ERIN, Some(day * 2)), &SAM, &[&SAM], &SAM)).unwrap_err().contains("no end day already"));
    assert!(go(&joined, &change(&joined, renew(&DANA, None), &SAM, &[&SAM], &SAM)).unwrap_err().contains("no end day already"));

    // Their going puts the team's asks again, as any leaving does.
    assert_eq!(ended.asks_from, ending.hash());

    // Their own AI does nothing once their day has passed, and goes when they do.
    let helped = go(&joined, &change(&joined, add_ai(&ERIN, "member"), &SAM, &[&SAM, &ERIN], &SAM)).expect("their AI joins");
    assert!(!helped.membership(&did(&BOT), day).unwrap().may.is_empty());
    assert!(helped.membership(&did(&BOT), day + 1).unwrap().may.is_empty(), "nobody in the team answers for it now");
    let over = change(&helped, end(&ERIN), &DANA, &[&DANA], &DANA);
    assert!(apply(&helped, &over, &NoRecords, &sealed_at(&[(over.hash(), day + 1)])).unwrap().member(&did(&BOT)).is_none());

    // In a role that helps run the team, keeping them longer takes what giving that role takes.
    let (_, _, counted) = team(&[&SAM, &DANA], &[], json!({ "needed": { "give_role": 2 } }));
    let owner = Act::Add { member: did(&ERIN), kind: Kind::Person, roles: vec!["owner".into()], answers_to: None, answers_to_role: None, until: Some(day), agreement: String::new() };
    let seated = go(&counted, &change(&counted, owner, &SAM, &[&SAM, &DANA, &ERIN], &SAM)).expect("seated by two");
    assert!(go(&seated, &change(&seated, renew(&ERIN, None), &SAM, &[&SAM], &SAM)).unwrap_err().contains("counted as giving it is"));
    assert!(go(&seated, &change(&seated, renew(&ERIN, None), &SAM, &[&SAM, &ERIN], &SAM)).is_err(), "their own signature counts for nothing");
    assert!(go(&seated, &change(&seated, renew(&ERIN, None), &SAM, &[&SAM, &DANA], &SAM)).is_ok());

    // Where changes are shown to the team first, keeping someone longer is one of them.
    let (_, _, careful) = team(&[&SAM, &DANA], &[&NED], json!({ "objection": { "notice_days": 2, "holds_days": 7 } }));
    let guest = placed(&careful, &change(&careful, add(&ERIN, Some(day)), &SAM, &[&SAM], &SAM).proposal, &[&SAM, &DANA, &NED, &ERIN], &SAM);
    let with_guest = go(&careful, &guest).expect("everyone signed");
    let keep = change(&with_guest, renew(&ERIN, None), &SAM, &[&SAM, &DANA], &SAM);
    assert!(renew(&ERIN, None).hands_out_trust());
    assert!(go(&with_guest, &keep).unwrap_err().contains("has not been shown"));
    let shows = open(&with_guest, &keep.proposal, &SAM);
    assert_eq!(Proposal::from_value(&shows.proposal.to_value()).expect("a showing of it reads"), shows.proposal);
    assert!(go(&with_guest, &shows).is_ok());

    // A team that could not go on without them keeps them, and says what to do.
    let (_, _, small) = team(&[&SAM], &[], json!({}));
    let second = Act::Add { member: did(&ERIN), kind: Kind::Person, roles: vec!["owner".into()], answers_to: None, answers_to_role: None, until: Some(day), agreement: String::new() };
    let pair = go(&small, &change(&small, second, &SAM, &[&SAM, &ERIN], &SAM)).expect("a second owner until a day");
    let alone = go(&pair, &change(&pair, Act::Leave, &SAM, &[&SAM], &SAM)).expect("the first owner leaves");
    let last = change(&alone, end(&ERIN), &ERIN, &[&ERIN], &ERIN);
    assert!(apply(&alone, &last, &NoRecords, &sealed_at(&[(last.hash(), day + 1)])).unwrap_err().contains("so they stay"));
    assert!(!alone.goes_on_without(&did(&ERIN)) && joined.goes_on_without(&did(&ERIN)));
    assert!(alone.membership(&did(&ERIN), day + 1).is_some(), "kept by the history, they can still act to mend the team");

    // Nobody with an end day is named to take over from someone.
    let (_, _, others) = team(&[&SAM, &DANA], &[], json!({}));
    let visiting = go(&others, &change(&others, add(&ERIN, Some(day)), &SAM, &[&SAM, &ERIN], &SAM)).unwrap();
    let takeover = change(&visiting, Act::ReplaceStart { who: did(&SAM), takes: Some(did(&ERIN)), agreement: String::new() }, &DANA, &[&DANA], &DANA);
    assert!(go(&visiting, &takeover).unwrap_err().contains("in the team until a day"));
}

#[test]
fn the_team_suspends_a_person_and_only_the_team_lifts_it() {
    let (_, _, start) = team(&[&SAM, &DANA, &NED], &[&ERIN], json!({}));
    let suspend = |who: &[u8; 32]| Act::Suspend { member: did(who), agreement: String::new() };
    let lift = |who: &[u8; 32]| Act::Unsuspend { member: did(who), agreement: String::new() };
    // Written and read again, both kinds are the same; suspending takes trust away, so it goes first.
    for act in [suspend(&ERIN), lift(&ERIN)] {
        let proposal = change(&start, act, &SAM, &[&SAM], &SAM).proposal;
        assert_eq!(Proposal::from_value(&proposal.to_value()).expect("reads again"), proposal);
    }
    assert!(suspend(&ERIN).reduces_trust() && !lift(&ERIN).hands_out_trust());

    // By the count for removing, never by someone whose role may do less, never of oneself.
    assert!(go(&start, &change(&start, suspend(&SAM), &ERIN, &[&ERIN], &ERIN)).is_err(), "a member does not suspend an owner");
    assert!(go(&start, &change(&start, suspend(&SAM), &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("Nobody suspends themselves"));
    assert!(go(&start, &change(&start, lift(&ERIN), &SAM, &[&SAM], &SAM)).unwrap_err().contains("not suspended"));
    let out = go(&start, &change(&start, suspend(&ERIN), &SAM, &[&SAM], &SAM)).expect("suspended");
    assert!(out.is_suspended(&did(&ERIN)) && out.member(&did(&ERIN)).unwrap().away.is_some());
    assert!(go(&out, &change(&out, suspend(&ERIN), &DANA, &[&DANA], &DANA)).unwrap_err().contains("suspended already"));

    // In the team, reading and nothing more; they say nothing in it, and do not say they are back. They can leave.
    let theirs = out.membership(&did(&ERIN), T0).unwrap();
    assert!(theirs.suspended && theirs.away && theirs.may == vec![May::Read] && theirs.app_may.is_empty() && theirs.app_ask.is_empty());
    assert!(!start.membership(&did(&ERIN), T0).unwrap().suspended);
    assert!(go(&out, &change(&out, Act::Back, &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("The team suspended you"));
    assert!(go(&out, &change(&out, lift(&ERIN), &ERIN, &[&ERIN], &ERIN)).unwrap_err().contains("The team suspended you"));
    let left = go(&out, &change(&out, Act::Leave, &ERIN, &[&ERIN], &ERIN)).expect("they can leave");
    assert!(left.suspended.is_empty() && left.member(&did(&ERIN)).is_none());
    let removed = go(&out, &change(&out, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM)).expect("or be removed");
    assert!(removed.suspended.is_empty());

    // The team lifts it, by the same count: they are counted again from then.
    let back = go(&out, &change(&out, lift(&ERIN), &DANA, &[&DANA], &DANA)).expect("lifted");
    assert!(!back.is_suspended(&did(&ERIN)) && back.member(&did(&ERIN)).unwrap().away.is_none());
    assert!(!back.membership(&did(&ERIN), T0).unwrap().suspended);
    assert_eq!(back.asks_from, back.head, "the team's asks are put again");

    // A suspended owner counts for nothing: their signature adds nobody.
    let fewer = go(&start, &change(&start, suspend(&NED), &SAM, &[&SAM], &SAM)).expect("an owner suspended by another");
    assert!(!fewer.may_change(&did(&NED)));
    assert!(go(&fewer, &change(&fewer, add(&MIA, "member"), &NED, &[&NED, &MIA], &MIA)).unwrap_err().contains("The team suspended you"));
    let (_, _, two_needed) = team(&[&SAM, &DANA, &NED], &[&ERIN], json!({ "needed": { "add_member": 2 } }));
    let short = go(&two_needed, &change(&two_needed, suspend(&NED), &SAM, &[&SAM], &SAM)).expect("suspended");
    assert!(go(&short, &change(&short, add(&MIA, "member"), &SAM, &[&SAM, &NED, &MIA], &MIA)).unwrap_err().contains("1 of 2"), "their signature is not counted");
    assert!(go(&short, &change(&short, add(&MIA, "member"), &SAM, &[&SAM, &DANA, &MIA], &NED)).unwrap_err().contains("The team suspended you"), "nor do they place a change");
    assert_eq!(left.turned_away, vec![did(&ERIN)], "leaving while suspended, they do not come back through a link");

    // Whoever the agreement names to take over is not suspended: that is changed in the agreement.
    let (_, _, with_named) = team(&[&SAM, &DANA, &MIA], &[&NED], json!({ "if_someone_cannot_act": { "named": did(&NED), "after_days": 30 } }));
    assert!(go(&with_named, &change(&with_named, suspend(&NED), &SAM, &[&SAM], &SAM)).unwrap_err().contains("names them to take over"));

    // Of two who could each do it to the other, neither does it alone; and never one that leaves nobody to run the team.
    let (_, _, pair) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(go(&pair, &change(&pair, suspend(&DANA), &SAM, &[&SAM], &SAM)).unwrap_err().contains("Neither does it to the other alone"));
}

#[test]
fn a_removal_is_shown_to_the_team_with_its_reason_where_the_agreement_gives_notice() {
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "removal_notice_days": 7 }));
    assert_eq!(start.rules.removal_notice, Some(7));
    // Written back, the agreement says it again; any other number of days is another agreement, not a tightening.
    let blocks = start.rules.blocks(&|_, _| "As set out here.".into());
    assert_eq!(blocks[1]["custom"]["removal_notice_days"], json!(7));
    let mut other = document.clone();
    other["blocks"][2]["custom"]["removal_notice_days"] = json!(0);
    assert!(rules(&other).unwrap_err().iter().any(|problem| problem.to_string().contains("removal_notice_days")));

    // Signed by enough and never shown, it is not made.
    let remove = |state: &State, note: Option<&str>| {
        let mut entry = change(state, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
        entry.proposal.note = note.map(str::to_string);
        placed(state, &entry.proposal, &[&SAM], &SAM)
    };
    let quiet = remove(&start, None);
    assert!(go(&start, &quiet).unwrap_err().contains("has not been shown"));
    assert_eq!(start.showing(&quiet.proposal.act, &quiet.proposal.hash(), &dids(&[&SAM])), Showing::NotShown);
    // It is shown only with its reason.
    assert!(go(&start, &open(&start, &quiet.proposal, &SAM)).unwrap_err().contains("says why"));
    let removal = remove(&start, Some("Has not paid the fee for a year."));
    let shows = open(&start, &removal.proposal, &SAM);
    assert_eq!(Proposal::from_value(&shows.proposal.to_value()).expect("a removal shown reads"), shows.proposal);
    let shown = go(&start, &shows).expect("shown");
    assert_eq!(shown.showing(&removal.proposal.act, &removal.proposal.hash(), &dids(&[&SAM])), Showing::Wait { since: shows.hash(), days: 7 });
    // Made once shown for its days by the network's time, and not before. An objection changes nothing.
    let later = placed(&shown, &removal.proposal, &[&SAM], &SAM);
    let at = |days: u64| vec![(shows.hash(), T0), (later.hash(), T0 + days * DAY_MS)];
    assert!(go(&shown, &later).unwrap_err().contains("has not been found"));
    assert!(apply(&shown, &later, &NoRecords, &sealed_at(&at(6))).unwrap_err().contains("for 7 days yet"));
    let gone = apply(&shown, &later, &NoRecords, &sealed_at(&at(7))).expect("removed after the notice");
    assert!(gone.member(&did(&ERIN)).is_none() && gone.shown.is_empty());
    // The person removed is in the team meanwhile, and the team can suspend them at once.
    assert!(shown.membership(&did(&ERIN), T0).is_some());
    assert!(go(&shown, &change(&shown, Act::Suspend { member: did(&ERIN), agreement: String::new() }, &SAM, &[&SAM], &SAM)).is_ok());
    // Every person signed, the one who goes too: made at once.
    let all = placed(&start, &quiet.proposal, &[&SAM, &DANA, &ERIN, &NED], &SAM);
    assert!(go(&start, &all).is_ok());
    let all_but_them = placed(&start, &quiet.proposal, &[&SAM, &DANA, &NED], &SAM);
    assert!(go(&start, &all_but_them).unwrap_err().contains("has not been shown"));

    // Notice does not keep: shown long ago, it is shown again.
    assert!(apply(&shown, &later, &NoRecords, &sealed_at(&at(7 + 30))).is_ok());
    assert!(apply(&shown, &later, &NoRecords, &sealed_at(&at(7 + 31))).unwrap_err().contains("Show it again"));
    // Only someone who may remove them shows it, and nobody holds it with an objection.
    let by_member = {
        let mut entry = change(&start, Act::Remove { member: did(&ERIN) }, &NED, &[&NED], &NED);
        entry.proposal.note = Some("I do not like them.".into());
        entry.proposal
    };
    assert!(go(&start, &open(&start, &by_member, &NED)).unwrap_err().contains("by someone who may remove"));
    assert_eq!(shown.shown[0].removes, Some(did(&ERIN)));
    // If they leave by themselves, nothing stays shown.
    let left = go(&shown, &change(&shown, Act::Leave, &ERIN, &[&ERIN], &ERIN)).expect("they leave");
    assert!(left.shown.is_empty());
    // A version that drops the notice takes every person's signature; notice already given stays given under one that keeps it.
    let mut dropped = document.clone();
    dropped["replaces"] = json!(shown.rules.hash);
    without_keys(&mut dropped);
    dropped["blocks"][2]["custom"].as_object_mut().unwrap().remove("removal_notice_days");
    dropped["blocks"][2]["custom"]["needed"]["add_member"] = json!(2);
    with_says(&mut dropped);
    let without = change(&shown, Act::ChangeAgreement { stage: None, document: dropped.clone() }, &SAM, &[&SAM, &DANA], &SAM);
    let why = go(&shown, &without).unwrap_err();
    assert!(why.contains("every person in the team"), "{why}");
    let mut kept = document.clone();
    kept["blocks"][2]["custom"]["needed"]["add_member"] = json!(2);
    kept["replaces"] = json!(shown.rules.hash);
    without_keys(&mut kept);
    with_says(&mut kept);
    let with = go(&shown, &change(&shown, Act::ChangeAgreement { stage: None, document: kept }, &SAM, &[&SAM, &DANA], &SAM)).expect("a version that keeps the notice");
    assert_eq!(with.shown.len(), 1, "the notice given is not begun again");
    assert!(!with.shown[0].entry.is_empty());

    // Where the agreement gives no notice, a removal is made at once and is not shown.
    let (_, _, plain) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let plain_removal = change(&plain, Act::Remove { member: did(&ERIN) }, &SAM, &[&SAM], &SAM);
    assert!(go(&plain, &open(&plain, &plain_removal.proposal, &SAM)).unwrap_err().contains("not shown to the team first"));
    assert!(go(&plain, &plain_removal).is_ok());
}

#[test]
fn a_tie_is_settled_by_the_person_the_agreement_names() {
    let half = json!({ "remove_member": "more_than_half", "change_agreement": "more_than_half", "tighten": "more_than_half" });
    let (document, _, start) = team(&[&SAM, &DANA, &ERIN, &NED], &[&BOT], json!({ "needed": half, "tie_breaker": { "who": did(&MIA), "phrase_key": phrase_key(&MIA), "after_days": 7 } }));
    assert_eq!(start.rules.tie_breaker, Some(crate::rules::TieBreaker { who: did(&MIA), phrase_key: Some(public_key(&phrase_of(&MIA))), after_days: 7 }));
    let blocks = start.rules.blocks(&|_, _| "As set out here.".into());
    assert_eq!(blocks[1]["custom"]["tie_breaker"], json!({ "who": did(&MIA), "phrase_key": phrase_key(&MIA), "after_days": 7 }));
    let mut other = document.clone();
    other["blocks"][2]["custom"]["tie_breaker"] = json!({ "who": did(&MIA), "after_days": 0 });
    assert!(rules(&other).unwrap_err().iter().any(|problem| problem.to_string().contains("tie_breaker")));
    other["blocks"][2]["custom"]["tie_breaker"] = json!({ "who": "someone", "after_days": 7 });
    assert!(rules(&other).unwrap_err().iter().any(|problem| problem.to_string().contains("tie_breaker")));

    // Two of four owners want a member removed: exactly half, so it is not made.
    let removal = change(&start, Act::Remove { member: did(&BOT) }, &SAM, &[&SAM, &DANA], &SAM);
    assert!(go(&start, &removal).unwrap_err().contains("exactly half"));
    assert!(start.at_a_tie(&removal.proposal.act, &dids(&[&SAM, &DANA])));
    assert!(!start.at_a_tie(&removal.proposal.act, &dids(&[&SAM])));
    assert!(!start.at_a_tie(&removal.proposal.act, &dids(&[&SAM, &DANA, &ERIN])));
    // The tie-breaker's signature settles nothing that has not been shown to the team.
    assert!(go(&start, &placed(&start, &removal.proposal, &[&SAM, &DANA, &MIA], &SAM)).unwrap_err().contains("exactly half"));
    let shows = open(&start, &removal.proposal, &SAM);
    let shown = go(&start, &shows).expect("shown");
    let settled = placed(&shown, &removal.proposal, &[&SAM, &DANA, &MIA], &SAM);
    let at = |entry: &Entry, days: u64| vec![(shows.hash(), T0), (entry.hash(), T0 + days * DAY_MS)];
    // Not before its days, by the network's time; then it is made.
    assert!(go(&shown, &settled).unwrap_err().contains("exactly half"));
    assert!(apply(&shown, &settled, &NoRecords, &sealed_at(&at(&settled, 6))).unwrap_err().contains("exactly half"));
    let gone = apply(&shown, &settled, &NoRecords, &sealed_at(&at(&settled, 7))).expect("the tie is settled");
    assert!(gone.member(&did(&BOT)).is_none());
    // Without the tie-breaker it stays a tie, and the tie-breaker settles only a tie.
    let unsettled = placed(&shown, &removal.proposal, &[&SAM, &DANA], &SAM);
    assert!(apply(&shown, &unsettled, &NoRecords, &sealed_at(&at(&unsettled, 7))).unwrap_err().contains("exactly half"));
    let few = placed(&shown, &removal.proposal, &[&SAM, &MIA], &SAM);
    assert!(apply(&shown, &few, &NoRecords, &sealed_at(&at(&few, 7))).unwrap_err().contains("1 of 3 signed"));

    // No new version of the agreement is settled this way, whatever it changes, and not ending the team.
    let mut kept = document.clone();
    kept["replaces"] = json!(start.rules.hash);
    without_keys(&mut kept);
    kept["blocks"][2]["custom"]["needed"]["add_member"] = json!(2);
    with_says(&mut kept);
    for act in [Act::ChangeAgreement { stage: None, document: kept }, Act::EndTeam, Act::Suspend { member: did(&BOT), agreement: start.rules.hash.clone() }] {
        assert!(!start.at_a_tie(&act, &dids(&[&SAM, &DANA])));
    }
    let version = change(&start, Act::ChangeAgreement { stage: None, document: { let mut next = document.clone(); next["replaces"] = json!(start.rules.hash); without_keys(&mut next); next["blocks"][2]["custom"]["needed"]["add_member"] = json!(2); with_says(&mut next); next } }, &SAM, &[&SAM, &DANA], &SAM);
    let shows = open(&start, &version.proposal, &SAM);
    let shown_version = go(&start, &shows).expect("shown");
    let entry = placed(&shown_version, &version.proposal, &[&SAM, &DANA, &MIA], &SAM);
    let why = apply(&shown_version, &entry, &NoRecords, &sealed_at(&[(shows.hash(), T0), (entry.hash(), T0 + 7 * DAY_MS)])).unwrap_err();
    assert!(why.contains("2 of 3 signed"), "{why}");
    // A removal settled this way does not keep forever.
    assert!(apply(&shown, &settled, &NoRecords, &sealed_at(&at(&settled, 7 + 30))).is_ok());
    assert!(apply(&shown, &settled, &NoRecords, &sealed_at(&at(&settled, 7 + 31))).unwrap_err().contains("Show it again"));
    // Shown for a tie is not notice: a new version has it shown again.
    assert!(!shown.shown[0].notice);
    assert_eq!(shown.shown[0].removes, Some(did(&BOT)));
    // The tie-breaker joins and is removed by the team: they settle nothing after that.
    let mut turned = shown.clone();
    turned.turned_away.push(did(&MIA));
    assert!(apply(&turned, &settled, &NoRecords, &sealed_at(&at(&settled, 7))).unwrap_err().contains("exactly half"));
    // Adding the tie-breaker themselves is not theirs to settle.
    assert!(!start.at_a_tie(&Act::Add { member: did(&MIA), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: None, agreement: start.rules.hash.clone() }, &dids(&[&SAM, &DANA])));

    // A tie-breaker in the team: their signature among the half settles it, once shown for its days.
    let (_, _, chaired) = team(&[&SAM, &DANA, &ERIN, &NED], &[&BOT], json!({ "needed": half, "tie_breaker": { "who": did(&SAM), "after_days": 3 } }));
    let removal = change(&chaired, Act::Remove { member: did(&BOT) }, &SAM, &[&SAM, &DANA], &SAM);
    assert!(go(&chaired, &removal).unwrap_err().contains("exactly half"));
    let shows = open(&chaired, &removal.proposal, &SAM);
    let shown = go(&chaired, &shows).expect("shown");
    let entry = placed(&shown, &removal.proposal, &[&SAM, &DANA], &SAM);
    assert!(apply(&shown, &entry, &NoRecords, &sealed_at(&[(shows.hash(), T0), (entry.hash(), T0 + 3 * DAY_MS)])).is_ok());
    // The half without them stays a tie.
    let others = change(&shown, Act::Remove { member: did(&BOT) }, &ERIN, &[&ERIN, &NED], &ERIN);
    let shows = open(&shown, &others.proposal, &ERIN);
    let both = go(&shown, &shows).expect("shown");
    let entry = placed(&both, &others.proposal, &[&ERIN, &NED], &ERIN);
    assert!(apply(&both, &entry, &NoRecords, &sealed_at(&[(shows.hash(), T0), (entry.hash(), T0 + 3 * DAY_MS)])).unwrap_err().contains("exactly half"));
    // Of two who count, the tie-breaker's own signature is not a half that settles.
    let (_, _, two) = team(&[&SAM, &DANA], &[&BOT, &NED], json!({ "needed": half, "tie_breaker": { "who": did(&SAM), "after_days": 3 } }));
    let give = Act::GiveRole { member: did(&NED), role: "editor".into(), agreement: two.rules.hash.clone() };
    let mut needs_half = two.clone();
    needs_half.rules = { let (_, _, other) = team(&[&SAM, &DANA], &[&BOT, &NED], json!({ "needed": { "give_role": "more_than_half" }, "tie_breaker": { "who": did(&SAM), "after_days": 3 } })); other.rules };
    assert!(!needs_half.at_a_tie(&give, &dids(&[&SAM])));
    // Nobody settles a tie over a change about themselves.
    let (_, _, plain) = team(&[&SAM, &DANA, &ERIN, &NED], &[&BOT], json!({ "needed": half, "tie_breaker": { "who": did(&BOT), "after_days": 3 } }));
    let removal = change(&plain, Act::Remove { member: did(&BOT) }, &SAM, &[&SAM, &DANA], &SAM);
    assert!(!plain.at_a_tie(&removal.proposal.act, &dids(&[&SAM, &DANA])));
    // The state handed back never carries the settling over to the next change.
    assert!(gone.tie.is_none());
}

#[test]
fn a_team_ends_by_itself_on_its_day_or_with_too_few_people() {
    let day = T0 + 365 * DAY_MS;
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "team_ends": { "on": day, "below": 3, "after_days": 14 } }));
    assert_eq!(start.rules.team_ends, crate::rules::TeamEnds { on: Some(day), below: Some((3, 14)) });
    let blocks = start.rules.blocks(&|_, _| "As set out here.".into());
    assert_eq!(blocks[1]["custom"]["team_ends"], json!({ "on": day, "below": 3, "after_days": 14 }));
    for wrong in [json!({}), json!({ "below": 3 }), json!({ "below": 1, "after_days": 14 }), json!({ "on": 5 }), json!({ "below": 3, "after_days": 366 })] {
        let mut other = document.clone();
        other["blocks"][2]["custom"]["team_ends"] = wrong.clone();
        assert!(rules(&other).unwrap_err().iter().any(|problem| problem.to_string().contains("team_ends")), "{wrong}");
    }
    let says = |state: &State, rule: &str, by: &[u8; 32]| change(state, Act::Ended { rule: rule.into(), agreement: state.rules.hash.clone() }, by, &[by], by);

    // Its day: any person says it has come, by the network's time, and not before.
    let come = says(&start, crate::rules::TEAM_ENDS_ON, &ERIN);
    assert!(go(&start, &come).unwrap_err().contains("has not been found"));
    assert!(apply(&start, &come, &NoRecords, &sealed_at(&[(come.hash(), day - 1)])).unwrap_err().contains("has not come"));
    let over = apply(&start, &come, &NoRecords, &sealed_at(&[(come.hash(), day)])).expect("the team ends on its day");
    assert!(over.ended && over.below_since.is_none());

    // Three people: enough. One leaves, and the days begin with that change.
    assert_eq!(start.below_since, None);
    let few = says(&start, crate::rules::TEAM_ENDS_BELOW, &SAM);
    assert!(apply(&start, &few, &NoRecords, &sealed_at(&[(few.hash(), T0)])).unwrap_err().contains("so it goes on"));
    let leaves = change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN);
    let two = go(&start, &leaves).expect("one leaves");
    assert_eq!(two.below_since, Some(leaves.hash()));
    let few = says(&two, crate::rules::TEAM_ENDS_BELOW, &SAM);
    let at = |days: u64| vec![(crate::since_key(&leaves.hash()), T0), (few.hash(), T0 + days * DAY_MS)];
    // The time the leaving was made by is not what the days count from: that is asked under its own name.
    assert!(apply(&two, &few, &NoRecords, &sealed_at(&[(leaves.hash(), T0), (few.hash(), T0 + 99 * DAY_MS)])).unwrap_err().contains("has not been found"));
    assert!(apply(&two, &few, &NoRecords, &sealed_at(&at(13))).unwrap_err().contains("for 14 days yet"));
    assert!(apply(&two, &few, &NoRecords, &sealed_at(&at(14))).expect("too few for its days").ended);
    // Another change meanwhile does not begin the days again; someone added takes the team back above its number.
    let add = change(&two, Act::Add { member: did(&NED), kind: Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: None, agreement: String::new() }, &SAM, &[&SAM, &NED], &NED);
    let three = go(&two, &add).expect("someone joins");
    assert_eq!(three.below_since, None);
    let few = says(&three, crate::rules::TEAM_ENDS_BELOW, &SAM);
    assert!(apply(&three, &few, &NoRecords, &sealed_at(&[(few.hash(), T0 + 99 * DAY_MS)])).unwrap_err().contains("so it goes on"));

    // A team does not start with fewer people than its number, or on a day already past.
    let small = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "team_ends": { "below": 4, "after_days": 14 } }));
    assert!(found(&small, &signed(&small, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_err().contains("fewer than 4 people"));
    let past = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "team_ends": { "on": T0 - DAY_MS } }));
    assert!(found(&past, &signed(&past, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_err().contains("passed already"));
    // Nor does a new version name a day already past; it can move the day.
    let version = |on: u64| {
        let mut next = document.clone();
        next["replaces"] = json!(start.rules.hash);
        without_keys(&mut next);
        next["blocks"][2]["custom"]["team_ends"]["on"] = json!(on);
        with_says(&mut next);
        change(&start, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM, &DANA], &SAM)
    };
    assert!(go(&start, &version(T0 - DAY_MS)).unwrap_err().contains("passed already"));
    let moved = go(&start, &version(day + DAY_MS)).expect("the day is moved");
    let come = says(&moved, crate::rules::TEAM_ENDS_ON, &SAM);
    assert!(apply(&moved, &come, &NoRecords, &sealed_at(&[(come.hash(), day)])).unwrap_err().contains("has not come"));
    // Someone who came in through a link is not counted, and an AI is not.
    assert_eq!(start.people(), 3);

    // A team whose agreement says neither is not ended this way.
    let (_, _, plain) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let come = says(&plain, crate::rules::TEAM_ENDS_ON, &SAM);
    assert!(apply(&plain, &come, &NoRecords, &sealed_at(&[(come.hash(), day)])).unwrap_err().contains("no day it ends on"));
    let few = says(&plain, crate::rules::TEAM_ENDS_BELOW, &SAM);
    assert!(apply(&plain, &few, &NoRecords, &sealed_at(&[(few.hash(), day)])).unwrap_err().contains("too few people"));
}

#[test]
fn a_person_gives_notice_before_leaving_where_the_agreement_asks_it() {
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN, &NED], json!({ "leave_notice": { "days": 30, "roles": ["owner"] } }));
    assert_eq!(start.rules.leave_notice, Some(crate::rules::LeaveNotice { days: 30, roles: vec!["owner".into()] }));
    let blocks = start.rules.blocks(&|_, _| "As set out here.".into());
    assert_eq!(blocks[1]["custom"]["leave_notice"], json!({ "days": 30, "roles": ["owner"] }));
    for wrong in [json!({}), json!({ "days": 0 }), json!({ "days": 30, "roles": [] }), json!({ "days": 30, "roles": ["nobody"] })] {
        let mut other = document.clone();
        other["blocks"][2]["custom"]["leave_notice"] = wrong.clone();
        assert!(rules(&other).unwrap_err().iter().any(|problem| problem.to_string().contains("leave_notice")), "{wrong}");
    }
    // A member, of whom it is not asked, leaves at once and gives no notice.
    assert_eq!(start.owes_notice(&did(&ERIN)), None);
    assert!(go(&start, &change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN)).is_ok());
    let notice = |state: &State, by: &[u8; 32]| change(state, Act::Notice { agreement: state.rules.hash.clone() }, by, &[by], by);
    assert!(go(&start, &notice(&start, &ERIN)).unwrap_err().contains("you can leave now"));
    // An owner does not leave without it.
    assert_eq!(start.owes_notice(&did(&DANA)), Some(30));
    assert!(go(&start, &change(&start, Act::Leave, &DANA, &[&DANA], &DANA)).unwrap_err().contains("30 days of notice"));
    let says = notice(&start, &DANA);
    let given = go(&start, &says).expect("notice given");
    assert_eq!(given.notices, vec![(did(&DANA), says.hash())]);
    // Said again, its days begin again.
    let again = notice(&given, &DANA);
    assert_eq!(go(&given, &again).expect("said again").notices, vec![(did(&DANA), again.hash())]);
    assert_eq!(given.notice_of(&did(&DANA)), Some((says.hash().as_str(), 30)));
    let leaves = change(&given, Act::Leave, &DANA, &[&DANA], &DANA);
    let at = |days: u64| vec![(says.hash(), T0), (leaves.hash(), T0 + days * DAY_MS)];
    assert!(go(&given, &leaves).unwrap_err().contains("has not been found"));
    assert!(apply(&given, &leaves, &NoRecords, &sealed_at(&at(29))).unwrap_err().contains("for 30 days yet"));
    let left = apply(&given, &leaves, &NoRecords, &sealed_at(&at(30))).expect("left after notice");
    assert!(left.member(&did(&DANA)).is_none() && left.notices.is_empty());
    // It keeps for 30 days after its days, and nobody else places their leaving or their notice.
    assert!(apply(&given, &leaves, &NoRecords, &sealed_at(&at(60))).is_ok());
    assert!(apply(&given, &leaves, &NoRecords, &sealed_at(&at(61))).unwrap_err().contains("Say again"));
    let carried = placed(&given, &leaves.proposal, &[&DANA], &SAM);
    assert!(apply(&given, &carried, &NoRecords, &sealed_at(&[(says.hash(), T0), (carried.hash(), T0 + 30 * DAY_MS)])).unwrap_err().contains("placed by themselves"));
    // Nor a member's, of whom no notice is asked.
    let stale = change(&start, Act::Leave, &ERIN, &[&ERIN], &ERIN);
    assert!(go(&start, &placed(&start, &stale.proposal, &[&ERIN], &SAM)).unwrap_err().contains("placed by themselves"));
    assert!(go(&start, &placed(&start, &says.proposal, &[&DANA], &SAM)).unwrap_err().contains("themselves"));
    // A role that carries notice is given with the signature of whoever gets it.
    let give = |signers: &[&[u8; 32]]| change(&start, Act::GiveRole { member: did(&NED), role: "owner".into(), agreement: start.rules.hash.clone() }, &SAM, signers, &SAM);
    assert!(go(&start, &give(&[&SAM])).unwrap_err().contains("their own signature"));
    let raised = go(&start, &give(&[&SAM, &NED])).expect("given with their signature");
    assert_eq!(raised.owes_notice(&did(&NED)), Some(30));
    // Giving the role up by themselves is held to the same notice.
    let drops = change(&raised, Act::TakeRole { member: did(&NED), role: "owner".into() }, &NED, &[&NED], &NED);
    assert!(go(&raised, &drops).unwrap_err().contains("30 days of notice before you give up this role"));
    // Taken back, it has to be given again.
    let back = go(&given, &change(&given, Act::NoticeBack { agreement: given.rules.hash.clone() }, &DANA, &[&DANA], &DANA)).expect("taken back");
    assert!(back.notices.is_empty());
    assert!(go(&back, &change(&back, Act::NoticeBack { agreement: back.rules.hash.clone() }, &DANA, &[&DANA], &DANA)).unwrap_err().contains("have not said"));
    // With the signature of someone who could remove them, they go at once.
    assert!(go(&start, &change(&start, Act::Leave, &DANA, &[&DANA, &SAM], &DANA)).is_ok());
    // Both kinds read back as written.
    for entry in [&says, &change(&given, Act::NoticeBack { agreement: given.rules.hash.clone() }, &DANA, &[&DANA], &DANA)] {
        assert_eq!(Proposal::from_value(&entry.proposal.to_value()).expect("reads"), entry.proposal);
    }
    // A version that asks it of everyone takes every person's signature.
    let mut wider = document.clone();
    wider["replaces"] = json!(start.rules.hash);
    without_keys(&mut wider);
    wider["blocks"][2]["custom"]["leave_notice"] = json!({ "days": 30 });
    with_says(&mut wider);
    assert!(go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: wider.clone() }, &SAM, &[&SAM, &DANA], &SAM)).unwrap_err().contains("every person in the team"));
    // And says so while it waits: whoever has not signed is still needed, whatever the count.
    let waits = start.progress(&Act::ChangeAgreement { stage: None, document: wider.clone() }, &[did(&SAM), did(&DANA)]);
    assert!(!waits.complete() && waits.must_sign.contains(&did(&ERIN)) && waits.must_sign.contains(&did(&NED)), "{:?}", waits.must_sign);
    assert!(start.progress(&Act::ChangeAgreement { stage: None, document: wider.clone() }, &[did(&SAM), did(&DANA), did(&ERIN), did(&NED)]).complete());
    assert!(go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: wider }, &SAM, &[&SAM, &DANA, &ERIN, &NED], &SAM)).is_ok());
}

#[test]
fn an_agreement_says_how_long_links_asks_ais_reminders_and_a_yes_last() {
    use crate::rules::{Lengths, LENGTHS};
    let (plain, _, unsaid) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert_eq!(unsaid.rules.lengths, Lengths::default());
    let read = unsaid.rules.lengths;
    assert_eq!((read.join_link_days(), read.join_ask_days(), read.ai_days(), read.remind_days(), read.secret_yes_minutes(), read.secret_change_months()), (90, 30, 90, 14, 60, 12));
    assert!(unsaid.rules.blocks(&|_, _| "As set out here.".into())[1]["custom"].get("lengths").is_none(), "nothing is written where nothing is said");

    let stated = json!({ "join_link_days": 7, "secret_yes_minutes": 0 });
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "lengths": stated }));
    let read = start.rules.lengths;
    assert_eq!((read.join_link_days(), read.join_ask_days(), read.secret_yes_minutes(), read.stated("join_ask_days"), read.stated("join_link_days")), (7, 30, 0, None, Some(7)));
    assert_eq!(start.rules.blocks(&|_, _| "As set out here.".into())[1]["custom"]["lengths"], stated);

    // Each end of what a length can be reads, and nothing past it.
    let with = |lengths: Value| {
        let mut other = document.clone();
        other["blocks"][2]["custom"]["lengths"] = lengths;
        rules(&other)
    };
    for crate::rules::Length { name, least, most, unstated } in LENGTHS {
        assert!((least..=most).contains(&unstated), "{name}");
        for good in [least, most] {
            assert_eq!(with(json!({ name: good })).unwrap().0.lengths.stated(name), Some(good), "{name} {good}");
        }
        for wrong in [json!(most + 1), json!(u64::from(u32::MAX) + 1 + u64::from(least.max(1))), json!(-1), json!("7"), json!(1.5), json!(null)] {
            assert!(with(json!({ name: wrong.clone() })).unwrap_err().iter().any(|problem| problem.to_string().contains("lengths")), "{name} {wrong}");
        }
        let mut set = Lengths::default();
        assert!(set.set(name, Some(least)) && !set.set(name, Some(most + 1)) && set.stated(name) == Some(least));
        assert!(set.set(name, None) && set == Lengths::default());
    }
    for wrong in [json!({}), json!({ "join_link": 7 }), json!({ "join_link_days": 7, "other": 1 }), json!(7), json!({ "join_link_days": 0 })] {
        assert!(with(wrong.clone()).unwrap_err().iter().any(|problem| problem.to_string().contains("lengths")), "{wrong}");
    }
    assert!(!Lengths::default().set("other", Some(1)) && Lengths::default().stated("other").is_none());

    // A new version with another length is a change of the agreement, never one that only takes powers away.
    let (longer, _) = with(json!({ "join_link_days": 8, "secret_yes_minutes": 0 })).unwrap();
    assert!(!start.rules.tightened_by(&longer) && start.rules.tightened_by(&start.rules.clone()));
    assert!(!unsaid.rules.tightened_by(&start.rules) && rules(&plain).is_ok());
}

#[test]
fn a_later_stage_says_the_lengths_again_or_goes_back_to_what_they_are_unstated() {
    let stage = |lengths: Option<Value>| {
        let (mut document, ..) = team(&[&SAM, &DANA], &[&ERIN], json!({ "lengths": { "secret_yes_minutes": 0, "secret_change_months": 3 } }));
        let mut then = stage_blocks(&document);
        let custom = then[1]["custom"].as_object_mut().unwrap();
        custom.remove("lengths");
        if let Some(lengths) = lengths {
            custom.insert("lengths".into(), lengths);
        }
        document["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "says": "Once the team has ten people.", "when": { "people": 10 }, "blocks": then }]);
        let (read, _) = rules(&document).unwrap_or_else(|problems| panic!("{problems:?}"));
        assert_eq!((read.lengths.secret_yes_minutes(), read.lengths.secret_change_months()), (0, 3));
        assert_eq!(read.blocks(&|_, _| "As set out here.".into())[1]["custom"]["later"][0]["blocks"][1]["custom"].get("lengths"), document["blocks"][2]["custom"]["later"][0]["blocks"][1]["custom"].get("lengths"));
        read.later[0].then.lengths
    };
    assert_eq!((stage(None).secret_yes_minutes(), stage(None).secret_change_months()), (60, 12));
    assert_eq!(stage(Some(json!({ "ai_days": 7 }))).stated("ai_days"), Some(7));
}

#[test]
fn who_can_be_a_member_is_said_in_the_teams_own_words_and_refuses_nothing() {
    let written = |rules: &Rules| rules.blocks(&|_, _| "As set out here.".into())[1]["custom"].get("who_can_be").cloned();
    let (plain, _, unsaid) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    assert!(unsaid.rules.who_can_be.is_none() && written(&unsaid.rules).is_none());

    let stated = json!({ "says": "People who work here", "again_every_months": 12 });
    let (document, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({ "who_can_be": stated }));
    assert_eq!(start.rules.who_can_be, Some(WhoCanBe { says: "People who work here".into(), again_every_months: Some(12) }));
    assert_eq!(written(&start.rules), Some(stated.clone()));

    let with = |who_can_be: Value| {
        let mut other = document.clone();
        other["blocks"][2]["custom"]["who_can_be"] = who_can_be;
        rules(&other)
    };
    // With no look again, and at each end of what it can be: it reads, and is written out as it was read.
    for good in [json!({ "says": "Anyone" }), json!({ "says": "x".repeat(MAX_WHO_CAN_BE) }), json!({ "says": "A", "again_every_months": 1 }), json!({ "says": "A", "again_every_months": MAX_AGAIN_MONTHS })] {
        assert_eq!(written(&with(good.clone()).unwrap().0), Some(good));
    }
    for wrong in [
        json!({}),
        json!("People who work here"),
        json!({ "says": "" }),
        json!({ "says": " People" }),
        json!({ "says": "x".repeat(MAX_WHO_CAN_BE + 1) }),
        json!({ "says": "One line\nand another" }),
        json!({ "says": "A", "again_every_months": 0 }),
        json!({ "says": "A", "again_every_months": MAX_AGAIN_MONTHS + 1 }),
        json!({ "says": "A", "again_every_months": null }),
        json!({ "again_every_months": 12 }),
        json!({ "says": "A", "counted_by": "hours" }),
    ] {
        assert!(with(wrong.clone()).unwrap_err().iter().any(|problem| problem.to_string().contains("who_can_be")), "{wrong}");
    }

    // Saying it, saying it otherwise and taking it out are changes of the agreement, never ones that only take powers away.
    let (other, _) = with(json!({ "says": "People who live here", "again_every_months": 12 })).unwrap();
    assert!(!start.rules.tightened_by(&other) && !start.rules.tightened_by(&unsaid.rules) && !unsaid.rules.tightened_by(&start.rules));
    assert!(start.rules.tightened_by(&start.rules.clone()) && rules(&plain).is_ok());

    // A later stage says it again, or it no longer holds from then on.
    for again in [None, Some(json!({ "says": "Anyone who asks" }))] {
        let mut staged = document.clone();
        let mut then = stage_blocks(&staged);
        let custom = then[1]["custom"].as_object_mut().unwrap();
        custom.remove("who_can_be");
        if let Some(again) = &again {
            custom.insert("who_can_be".into(), again.clone());
        }
        staged["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "says": "Once the team has ten people.", "when": { "people": 10 }, "blocks": then }]);
        let (read, _) = rules(&staged).unwrap_or_else(|problems| panic!("{problems:?}"));
        assert_eq!(read.who_can_be.as_ref().map(|now| now.says.as_str()), Some("People who work here"));
        assert_eq!(written(&read.later[0].then), again);
    }
}

/// The next version of an agreement with roles called otherwise, as a
/// writer makes it: everywhere in the rules, in the parties block, and
/// said once in the roles block.
fn calling(document: &Value, state: &State, names: &[(&str, &str)]) -> Value {
    let mut rules = state.rules.for_the_next_version();
    let mut next = document.clone();
    for (from, to) in names {
        assert!(rules.rename_role(from, to), "{from} {to}");
        let parties = next["blocks"][0]["roles"].as_object_mut().unwrap();
        if let Some(people) = parties.remove(*from) {
            parties.insert(to.to_string(), people);
        }
    }
    let texts: Vec<Value> = document["blocks"].as_array().unwrap().iter().map(|block| block["text"].clone()).collect();
    for (at, mut block) in rules.blocks(&|_, _| String::new()).into_iter().enumerate() {
        block["text"] = texts[at + 1].clone();
        next["blocks"][at + 1] = block;
    }
    next["replaces"] = json!(state.rules.hash);
    without_keys(&mut next);
    next
}

#[test]
fn a_role_called_by_another_name_is_held_still_by_whoever_held_it() {
    let who_may = json!({
        "needed": { "change_agreement": 1, "tighten": 1, "name": 1, "remove_member": { "steps": [{ "of": "member", "needed": "more_than_half" }] } },
        "join": { "by_link": true, "let_in": ["editor", "owner"] },
        "leave_notice": { "days": 14, "roles": ["member"] },
        "pause": { "ais": { "roles": ["member", "owner"] } },
        "life": { "agreement": { "another_look": { "from": "member", "needed": 2 } } },
    });
    let mut document = agreement(&[&SAM], &[&DANA, &ERIN], who_may);
    document["blocks"][1]["custom"]["terms"] = json!({ "member": { "days": 365 } });
    document["blocks"][1]["custom"]["holders"] = json!({ "member": { "at_most": 3 } });
    let start = found(&document, &signed(&document, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap_or_else(|why| panic!("{why}"));
    let start = go(&start, &change(&start, add_ai(&DANA, "member"), &SAM, &[&SAM, &DANA], &SAM)).unwrap();

    let next = calling(&document, &start, &[("member", "volunteer")]);
    let turn = |state: &State, document: &Value, signers: &[&[u8; 32]]| go(state, &change(state, Act::ChangeAgreement { stage: None, document: document.clone() }, &SAM, signers, &SAM));
    let after = turn(&start, &next, &[&SAM]).unwrap_or_else(|why| panic!("{why}"));
    // Everyone who held it holds it, their AI too, for the time they had it.
    let mut held = vec![(did(&BOT), "volunteer".to_string()), (did(&DANA), "volunteer".into()), (did(&ERIN), "volunteer".into()), (did(&SAM), "owner".into())];
    held.sort();
    assert_eq!(roles_of(&after), held);
    assert!(after.held.iter().any(|held| held.member == did(&DANA) && held.role == "volunteer" && held.entry == start.team), "their time is not begun again");
    assert_eq!(after.rules.was, [("volunteer".to_string(), "member".to_string())]);
    // The rules name it so in every place.
    let named = serde_json::to_string(&after.rules.blocks(&|_, _| String::new())).unwrap();
    assert_eq!(named.matches("\"member\"").count(), 1, "only what it was called: {named}");
    assert_eq!(after.rules.leave_notice.as_ref().unwrap().roles, ["volunteer"]);
    assert_eq!(after.rules.another_look().unwrap().from.as_deref(), Some("volunteer"));
    assert_eq!(after.rules.path("remove_member").unwrap().roles(), ["volunteer"]);

    // Counted as any change of the agreement: never as one of the name, or one that only takes powers away.
    for kind in ["name", "tighten"] {
        let mut strict = document.clone();
        strict["blocks"][2]["custom"]["needed"] = json!({ "add_member": 1, "give_role": 1, "remove_member": 1, "end_team": 1, "sign": 1, "change_agreement": "all", "tighten": "all", "name": "all" });
        strict["blocks"][2]["custom"]["needed"][kind] = json!(1);
        strict["blocks"][1]["custom"]["roles"]["editor"] = json!(OWNER);
        strict["blocks"][0]["roles"] = json!({ "owner": [did(&SAM)], "editor": [did(&DANA)], "member": [did(&ERIN)] });
        let state = found(&strict, &signed(&strict, &[&SAM, &DANA, &ERIN]), &NoRecords).unwrap();
        let named = calling(&strict, &state, &[("member", "volunteer")]);
        assert!(turn(&state, &named, &[&SAM]).unwrap_err().contains("1 of 2 signed"), "{kind}");
        assert!(turn(&state, &named, &[&SAM, &DANA]).is_ok(), "{kind}");
    }

    // The version after does not say it again, and a change of the team's name is still one of the name alone.
    let mut later = next.clone();
    later["blocks"][1]["custom"].as_object_mut().unwrap().remove("was");
    later["replaces"] = json!(after.rules.hash);
    without_keys(&mut later);
    later["title"] = json!("Acme and friends");
    let titled = turn(&after, &later, &[&SAM]).unwrap();
    assert!(after.rules.renamed_by(&titled.rules) && titled.rules.was.is_empty());
    assert_eq!(roles_of(&titled), held);
    // Said again of the version that has the new name already, it is refused.
    let mut again = next.clone();
    again["replaces"] = json!(after.rules.hash);
    without_keys(&mut again);
    assert!(turn(&after, &again, &[&SAM]).unwrap_err().contains("no role by that name"));
}

#[test]
fn a_role_is_called_by_another_name_only_where_that_can_be_read_one_way() {
    let (document, _, start) = team(&[&SAM], &[&DANA], json!({ "needed": { "change_agreement": 1 } }));
    let good = calling(&document, &start, &[("member", "volunteer"), ("owner", "keeper")]);
    let turn = |document: &Value| go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: document.clone() }, &SAM, &[&SAM], &SAM));
    assert_eq!(turn(&good).unwrap().person(&did(&SAM)).unwrap().roles, ["keeper"]);
    let with = |was: Value| {
        let mut other = good.clone();
        other["blocks"][1]["custom"]["was"] = was;
        turn(&other).unwrap_err()
    };
    // Where anyone with the link joins as the role, they join as it by its new name.
    let (open, _, opened) = team(&[&SAM], &[&DANA], json!({ "needed": { "change_agreement": 1 }, "join": { "by_link": true, "let_in": ["owner"], "anyone_as": "member" } }));
    let renamed = go(&opened, &change(&opened, Act::ChangeAgreement { stage: None, document: calling(&open, &opened, &[("member", "volunteer")]) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(renamed.rules.join_open.as_deref(), Some("volunteer"));
    // Without a word of it, people hold a role the version does not have.
    let mut silent = good.clone();
    silent["blocks"][1]["custom"].as_object_mut().unwrap().remove("was");
    assert!(turn(&silent).unwrap_err().contains("has no role called"));
    assert!(with(json!({ "volunteer": "member" })).contains("has no role called owner"));
    for (was, says) in [
        (json!({}), "must be an object"),
        (json!("member"), "must be an object"),
        (json!({ "volunteer": "" }), "must be an object"),
        (json!({ "volunteer": 7 }), "must be an object"),
        (json!({ "volunteer": "x".repeat(65) }), "the team has no role by that name"),
        (json!({ "helper": "member" }), "is not a role the agreement has"),
        (json!({ "volunteer": "editor" }), "still the name of a role"),
        (json!({ "volunteer": "member", "keeper": "member" }), "so does another role"),
        (json!({ "volunteer": "member", "keeper": "chair" }), "the team has no role by that name"),
        // A role that was there already does not take in another one's people.
        (json!({ "volunteer": "member", "keeper": "owner", "editor": "helper" }), "the team has no role by that name"),
    ] {
        assert!(with(was.clone()).contains(says), "{was}: {}", with(was.clone()));
    }
    // Nor does it when the role taken in is gone from the version.
    let mut merged = start.rules.clone();
    assert!(!merged.rename_role("member", "editor") && !merged.rename_role("nobody", "someone") && !merged.rename_role("member", "") && !merged.rename_role("member", " x"));
    // Only a name the parties block takes too, and never the word for everyone.
    for wrong in ["Working member", "Volunteer", "9th", "every_person", &"x".repeat(41)] {
        assert!(!merged.rename_role("member", wrong), "{wrong}");
    }
    assert!(merged == start.rules);
    // Twice in one version is once; back to what it was is nothing to say; and a name just given up is not taken by another role.
    assert!(merged.rename_role("member", "helper") && merged.rename_role("helper", "volunteer") && merged.was == [("volunteer".to_string(), "member".to_string())]);
    assert!(!merged.rename_role("editor", "member"));
    assert!(merged.rename_role("volunteer", "member") && merged.in_one_order() == start.rules.in_one_order());
    let mut taken_in = document.clone();
    taken_in["replaces"] = json!(start.rules.hash);
    without_keys(&mut taken_in);
    taken_in["blocks"][0]["roles"] = json!({ "owner": [did(&SAM)], "editor": [did(&DANA)] });
    taken_in["blocks"][1]["custom"]["roles"].as_object_mut().unwrap().remove("member");
    taken_in["blocks"][1]["custom"]["was"] = json!({ "editor": "member" });
    assert!(turn(&taken_in).unwrap_err().contains("has a role by that name already"));
    // A role of any name today can be given a proper one.
    let mut odd = document.clone();
    odd["blocks"][1]["custom"]["roles"]["Odd one"] = json!(["read"]);
    let odd_start = found(&odd, &signed(&odd, &[&SAM, &DANA]), &NoRecords).unwrap();
    let named = calling(&odd, &odd_start, &[("Odd one", "helper")]);
    assert!(go(&odd_start, &change(&odd_start, Act::ChangeAgreement { stage: None, document: named }, &SAM, &[&SAM], &SAM)).unwrap().rules.has_role("helper"));
    // A first agreement has no version before it, and a stage keeps the agreement's names.
    let mut first = good.clone();
    first.as_object_mut().unwrap().remove("replaces");
    assert!(rules(&first).unwrap_err().iter().any(|problem| problem.to_string().contains("replaces none")));
    let mut staged = good.clone();
    let then = stage_blocks(&staged);
    staged["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "says": "Once the team has ten people.", "when": { "people": 10 }, "blocks": then }]);
    assert!(rules(&staged).unwrap_err().iter().any(|problem| problem.to_string().contains("A stage keeps the names")));
}

#[test]
fn an_agreement_keeps_the_order_of_its_page_and_what_each_role_is_there_for() {
    let plain = agreement(&[&SAM], &[&ERIN], json!({ "needed": { "tighten": 1 } }));
    let with = |key: &str, value: Value| {
        let mut document = plain.clone();
        document["blocks"][1]["custom"][key] = value;
        rules(&document).map(|(rules, _)| rules).map_err(|problems| problems.iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" "))
    };
    // A name no reader knows yet is kept: a kind of part added later breaks nobody.
    let page = json!(["words", "role.member", "role.owner", "add_member", "something_new", "words"]);
    let about = json!({ "owner": "Runs the team.", "member": "Takes part." });
    let paged = with("page", page.clone()).unwrap();
    assert_eq!(json!(paged.page), page);
    let said = with("about", about.clone()).unwrap();
    assert_eq!(said.about, [("member".to_string(), "Takes part.".to_string()), ("owner".to_string(), "Runs the team.".to_string())]);
    // Written back as read.
    assert_eq!(paged.blocks(&|_, _| String::new())[0]["custom"]["page"], page);
    assert_eq!(said.blocks(&|_, _| String::new())[0]["custom"]["about"], about);
    for wrong in [json!([]), json!("words"), json!([1]), json!(["join", "join"]), json!(["Join"]), json!(["a b"]), json!([""]), json!(vec!["words"; MAX_PAGE + 1])] {
        assert!(with("page", wrong.clone()).unwrap_err().contains("the order a page shows"), "{wrong}");
    }
    // A part can be named after an app, whatever its id is.
    let app = format!("app.{}", "flowsta-app.1_".repeat(5).chars().take(64).collect::<String>());
    assert!(with("page", json!([app.clone()])).is_ok() && with("page", json!([format!("{app}xxx")])).is_err());
    for wrong in [json!({}), json!([]), json!({ "owner": "" }), json!({ "owner": "One.\nTwo." }), json!({ "owner": "x".repeat(MAX_ABOUT + 1) })] {
        assert!(with("about", wrong.clone()).unwrap_err().contains("what it is there for"), "{wrong}");
    }
    assert!(with("about", json!({ "treasurer": "Keeps the money." })).unwrap_err().contains("a role this agreement does not have"));

    // Neither changes a rule, and neither is only taking powers away or only a name.
    let (before, _) = rules(&plain).unwrap();
    for other in [&paged, &said] {
        assert!(!before.tightened_by(other) && !other.tightened_by(&before) && !before.renamed_by(other));
        assert!(other.tightened_by(&(*other).clone()));
    }
    // A role called by another name is called so in both.
    let mut renamed = paged.clone();
    renamed.about = said.about.clone();
    assert!(renamed.rename_role("member", "watch"));
    assert_eq!(renamed.page[1], "role.watch");
    assert_eq!(renamed.about[1], ("watch".to_string(), "Takes part.".to_string()));

    // A later stage states neither: it has those of the agreement.
    let stage = |custom: Value| {
        let mut document = plain.clone();
        let mut blocks = stage_blocks(&document);
        for (key, value) in custom.as_object().unwrap() {
            blocks[0]["custom"][key] = value.clone();
        }
        document["blocks"][2]["custom"]["later"] = json!([{ "id": "grown", "when": { "people": 5 }, "says": "Once there are five of us.", "blocks": blocks }]);
        document["blocks"][1]["custom"]["page"] = page.clone();
        rules(&document).map(|(rules, _)| rules).map_err(|problems| problems.iter().map(|problem| problem.to_string()).collect::<Vec<_>>().join(" "))
    };
    let staged = stage(json!({})).unwrap();
    assert!(!staged.page.is_empty() && staged.later[0].then.page == staged.page);
    for custom in [json!({ "page": page }), json!({ "about": about })] {
        assert!(stage(custom).unwrap_err().contains("said once, for the whole agreement"));
    }
    // The schema lists both, with the same bounds.
    let schema: Value = serde_json::from_str(crate::AGREEMENT_SCHEMA).unwrap();
    let listed = &schema["$defs"]["roles"]["properties"];
    assert_eq!((&listed["page"]["maxItems"], &listed["about"]["maxProperties"], &listed["about"]["additionalProperties"]["maxLength"]), (&json!(MAX_PAGE), &json!(MAX_ROLES), &json!(MAX_ABOUT)));
}

#[test]
fn a_rename_reaches_every_rule_every_stage_and_everyone_who_holds_the_role() {
    let who_may = json!({ "needed": { "change_agreement": 1 }, "pause": { "ais": { "roles": ["editor"] }, "tools": { "roles": ["editor"] }, "for": { "app:proofpoll": { "roles": ["editor"] } } } });
    let mut document = agreement(&[&SAM], &[&DANA], who_may);
    document["blocks"][1]["custom"]["roles"]["editor"] = json!(["read", "contribute", "app:proofpoll:vote"]);
    with_says(&mut document);
    let read = rules(&document);
    let Ok((plain, _)) = read else { panic!("{read:?}") };
    let mut whole = plain.clone();
    let WhoMayPause::Named { roles: editors, .. } = plain.pause.ais.clone() else { panic!("a role pauses") };
    // Put straight into the rules, so that this says what each place holds and not how it is spelled.
    whole.limits = vec![("editor".into(), "app:proofpoll:vote".into(), "{}".into())];
    whole.open_to_ais = vec!["app:proofpoll:vote".into()];
    whole.how = vec![("editor".into(), "app:proofpoll:vote".into(), How::Ask(AskRule { everyone: true, yes_from: editors.clone(), needed: Needed::Count(1), those_who_answer: ThoseWhoAnswer::MayNot, waits_hours: 24, standing_yes_hours: None, emergency: false }))];
    whole.join = Some(vec!["editor".into(), "owner".into()]);
    whole.set_path("remove_member", Some(Path { steps: vec![Step { of: StepOf::Role("editor".into()), needed: Needed::All, says: None }, Step { of: StepOf::Confirmed(WhoMayPause::Named { roles: editors.clone(), people: Vec::new() }), needed: Needed::All, says: Some("It happened".into()) }] }));
    let stage = Later { first: Some(("editor".into(), 2)), asks: false, words: Vec::new(), id: "grown".into(), when: When::Confirmed { by: WhoMayPause::Named { roles: editors, people: Vec::new() }, needed: Needed::All }, says: "Grown.".into(), then: whole.clone() };
    whole.later = vec![stage];
    let before = format!("{whole:?}").matches("\"editor\"").count();
    assert!(before > 20, "{before}");
    assert!(whole.rename_role("editor", "writer"));
    let after = format!("{whole:?}");
    assert_eq!((after.matches("\"editor\"").count(), after.matches("\"writer\"").count()), (1, before + 1), "all but what it was called: {after}");

    // Someone in two roles, and an AI that answers to a role: each holds it by its new name, in order.
    let (document, _, start) = team(&[&SAM], &[&DANA], json!({ "needed": { "change_agreement": "all" } }));
    let start = go(&start, &change(&start, give(&SAM, "editor"), &SAM, &[&SAM], &SAM)).unwrap();
    let start = go(&start, &change(&start, add_team_ai("editor", "member"), &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(start.person(&did(&SAM)).unwrap().roles, ["editor", "owner"]);
    let next = Act::ChangeAgreement { stage: None, document: calling(&document, &start, &[("editor", "writer")]) };
    // What it takes is said the same while it waits as when it is made.
    let waits = start.progress(&next, &[]);
    assert_eq!((waits.have, waits.needed, waits.could_sign), (0, 1, vec![did(&SAM)]));
    let after = go(&start, &change(&start, next, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(after.person(&did(&SAM)).unwrap().roles, ["owner", "writer"], "sorted, as everywhere");
    let bot = after.member(&did(&BOT)).unwrap();
    assert_eq!((bot.answers_to_role.as_deref(), after.answerers(bot).len()), (Some("writer"), 1));
    assert!(after.membership(&did(&BOT), T0 + 20_000).is_some_and(|membership| !membership.paused));

    // A version that renames a role and leaves it more people than it has room for is refused only where it makes it worse.
    let mut full = document.clone();
    full["blocks"][1]["custom"]["holders"] = json!({ "member": { "at_most": 1 } });
    full["blocks"][2]["custom"]["needed"]["change_agreement"] = json!(1);
    let start = found(&full, &signed(&full, &[&SAM, &DANA]), &NoRecords).unwrap();
    let renamed = go(&start, &change(&start, Act::ChangeAgreement { stage: None, document: calling(&full, &start, &[("member", "volunteer")]) }, &SAM, &[&SAM], &SAM)).unwrap();
    assert_eq!(renamed.held_by("volunteer"), 1);
    assert!(go(&renamed, &change(&renamed, add(&ERIN, "volunteer"), &SAM, &[&SAM, &ERIN], &SAM)).unwrap_err().contains("has room for 1"));
}

#[test]
fn a_role_and_its_time_can_change_in_one_version_with_its_name() {
    let mut document = agreement(&[&SAM], &[&DANA], json!({ "needed": { "change_agreement": 1 } }));
    document["blocks"][1]["custom"]["terms"] = json!({ "member": { "days": 365 }, "owner": { "days": 365 } });
    let start = found(&document, &signed(&document, &[&SAM, &DANA]), &NoRecords).unwrap();
    let mut next = calling(&document, &start, &[("member", "volunteer"), ("owner", "keeper")]);
    next["blocks"][1]["custom"]["terms"]["volunteer"] = json!({ "days": 30 });
    let entry = change(&start, Act::ChangeAgreement { stage: None, document: next }, &SAM, &[&SAM], &SAM);
    let after = go(&start, &entry).unwrap();
    let since = |member: &[u8; 32], role: &str| after.held.iter().find(|held| held.member == did(member) && held.role == role).map(|held| held.entry.clone());
    assert_eq!(since(&DANA, "volunteer"), Some(entry.hash()), "another time is counted from this version on");
    assert_eq!(since(&SAM, "keeper"), Some(start.team.clone()), "the same time goes on");
}

/// A build of serde_json keeps the order an object was written in or sorts
/// it, by a feature any crate beside this one can turn on. What a change
/// of the agreement counts as is the same either way.
#[test]
fn the_order_an_agreement_is_written_in_changes_no_decision() {
    let document = agreement(&[&SAM, &DANA], &[&ERIN], json!({ "needed": { "remove_member": 2, "change_agreement": 2, "name": 1 }, "if_someone_cannot_act": { "the_others": "remove_count", "after_days": 30 } }));
    let turned = |value: &Value| -> Value { Value::Object(value.as_object().unwrap().iter().rev().map(|(key, value)| (key.clone(), value.clone())).collect()) };
    let mut other = document.clone();
    other["title"] = json!("Acme and friends");
    other["blocks"][0]["roles"] = turned(&document["blocks"][0]["roles"]);
    other["blocks"][1]["custom"]["roles"] = turned(&document["blocks"][1]["custom"]["roles"]);
    other["blocks"][2]["custom"]["needed"] = turned(&document["blocks"][2]["custom"]["needed"]);
    let (was, now) = (crate::rules(&document).unwrap().0, crate::rules(&other).unwrap().0);
    assert!(was.renamed_by(&now) && now.renamed_by(&was));
    assert_eq!(was.other, now.other);
    // And where a rule changed with the name, it is not a change of name alone.
    other["blocks"][2]["custom"]["needed"]["remove_member"] = json!(1);
    assert!(!was.renamed_by(&crate::rules(&other).unwrap().0));
}

// ── The keys a person names ──────────────────────────────────────────

/// The same person's signature, made with another key and certificate.
fn sign_with(seed: &[u8; 32], key: &[u8; 32], certificate: Option<DeviceCertificate>, text: &str, at: u64) -> Signature {
    let device_key = (key != seed).then(|| public_key(key));
    Signature { signer: did(seed), at, device_key, certificate, keys: None, signature: SigningKey::from_bytes(key).sign(text.as_bytes()).to_bytes().to_vec() }
}

/// A statement that these devices of theirs are off.
fn off(seed: &[u8; 32], number: u64, devices: &[&[u8; 32]]) -> flowsta_certificates::DevicesOff {
    flowsta_certificates::DevicesOff::sign(&phrase_of(seed), public_key(seed), number, devices.iter().map(|device| flowsta_certificates::device_hash(&public_key(device))).collect())
}

/// The change with this person naming these keys on it, placed by them.
fn naming(state: &State, entry: &Entry, seed: &[u8; 32], keys: PersonKeys) -> Entry {
    let mut entry = entry.clone();
    let own = entry.signatures.iter_mut().find(|signature| signature.signer == did(seed)).unwrap();
    own.keys = Some(keys);
    own.signature = SigningKey::from_bytes(&device_of(seed)).sign(own.agreed_text(&state.team, &entry.proposal.hash()).as_bytes()).to_bytes().to_vec();
    let at = entry.placed.at;
    entry.placed = sign(seed, &place_text(&state.team, &entry.placed_as(), &entry.previous, entry.number, &did(seed), at), at);
    entry
}

#[test]
fn a_person_signs_in_a_team_with_a_device_that_leads_to_their_phrase() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let good = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let (hash, at) = (good.proposal.hash(), good.signatures[0].at);
    let text = sign_text(&start.team, &hash, &did(&SAM), at);
    // A laptop that was stolen holds Sam's identity's key, and makes itself new devices with it.
    let laptop = [90u8; 32];
    let bare = DeviceCertificate::issue(&SAM, public_key(&laptop), "laptop", &[Capability::Sign, Capability::Approve], T0 - DAY_MS);
    let own_phrase = bare.clone().with_enrollment(&[91; 32]);
    let by_itself = bare.clone().with_approval(&SAM, DeviceCertificate::issue(&SAM, public_key(&SAM), "self", &[Capability::Approve, Capability::Sign], T0 - 2 * DAY_MS).with_enrollment(&phrase_of(&SAM)));
    for refused in [sign_with(&SAM, &SAM, None, &text, at), sign_with(&SAM, &laptop, Some(bare.clone()), &text, at), sign_with(&SAM, &laptop, Some(own_phrase), &text, at), sign_with(&SAM, &laptop, Some(by_itself), &text, at)] {
        let mut entry = good.clone();
        entry.signatures[0] = refused;
        assert!(go(&start, &entry).unwrap_err().contains("does not hold"));
        // The same for whoever places it.
        let mut entry = good.clone();
        let placing = place_text(&start.team, &entry.placed_as(), &entry.previous, 1, &did(&SAM), at);
        entry.placed = match entry.placed.certificate.take() {
            Some(_) => sign_with(&SAM, &SAM, None, &placing, at),
            None => unreachable!(),
        };
        assert!(go(&start, &entry).unwrap_err().contains("does not hold"));
    }
    // One of Sam's devices lets in another: that one counts.
    let added = bare.with_approval(&device_of(&SAM), certificate_of(&SAM));
    let mut entry = good.clone();
    entry.signatures[0] = sign_with(&SAM, &laptop, Some(added), &text, at);
    assert!(go(&start, &entry).is_ok());
    // Whoever asks gets the same answer for a note, an ask or a signal.
    let note = |signed: Signature| Head { team: start.team.clone(), number: 0, head: start.head.clone(), signed };
    let said = head_text(&start.team, 0, &start.head, &did(&DANA), T0);
    assert!(check_shown(&start, &did(&SAM), &note(sign(&DANA, &said, T0)), T0, &NoRecords).is_ok());
    assert!(check_shown(&start, &did(&SAM), &note(sign_with(&DANA, &DANA, None, &said, T0)), T0, &NoRecords).unwrap_err().contains("does not hold"));
    let words = |signed: Signature| [Signal { team: start.team.clone(), proposal: hash.clone(), says: Says::Concern, words: None, signed }];
    let said = signal_text(&start.team, &hash, Says::Concern, None, &did(&DANA), T0);
    assert_eq!(signals(&start, &words(sign(&DANA, &said, T0)), T0, &NoRecords).len(), 1);
    assert!(signals(&start, &words(sign_with(&DANA, &DANA, None, &said, T0)), T0, &NoRecords).is_empty());
}

#[test]
fn a_team_starts_with_everyones_keys_and_their_devices_signatures() {
    let document = agreement(&[&SAM, &DANA], &[], json!({}));
    let records = signed(&document, &[&SAM, &DANA]);
    let start = found(&document, &records, &NoRecords).unwrap();
    assert_eq!(start.keys_of(&did(&SAM)).unwrap().phrase_key, public_key(&phrase_of(&SAM)));
    // Someone's keys are missing, someone's are there who does not start it, or they do not read.
    let broken = |edit: &dyn Fn(&mut Value)| {
        let mut document = document.clone();
        edit(&mut document["blocks"][1]["custom"]["keys"]);
        found(&document, &signed_if_read(&document, &[&SAM, &DANA]), &NoRecords).unwrap_err()
    };
    assert!(broken(&|keys| drop(keys.as_object_mut().unwrap().remove(&did(&DANA)))).contains("does not name the keys of everyone"));
    assert!(broken(&|keys| keys[did(&ERIN)] = keys_of(&ERIN).to_value()).contains("does not start the team"));
    assert!(broken(&|keys| keys[did(&DANA)] = json!({ "phrase_key": "ab" })).contains("not a key"));
    assert!(broken(&|keys| keys[did(&DANA)]["also"] = json!(1)).contains("not part of them"));
    assert!(broken(&|keys| keys[did(&DANA)]["phrase_key"] = json!(hex::encode(public_key(&DANA)))).contains("identity's own"));
    // A later version names none.
    let mut later = document.clone();
    later["replaces"] = json!(start.rules.hash);
    assert!(rules(&later).unwrap_err().iter().any(|problem| problem.at.ends_with("keys") && problem.says.contains("later version")));
    without_keys(&mut later);
    assert!(rules(&later).is_ok());
    // Signed with the identity's key alone, nobody signed.
    let hash = start.rules.hash.clone();
    let mut alone = records.clone();
    let mut record = format::Signed::from_value(&alone[2]).unwrap();
    (record.device_key, record.certificate) = (None, None);
    record.signature = SigningKey::from_bytes(&DANA).sign(record.statement(&hash).as_bytes()).to_bytes().to_vec();
    alone[2] = record.to_value();
    assert!(format::check_signed(&format::check(&document).unwrap(), &alone[2], &NoRecords).is_ok());
    assert!(found(&document, &alone, &NoRecords).unwrap_err().contains("not everyone who starts it has signed"));
    // A founder who took devices off before: one of those signs nothing here.
    let mut cut = document.clone();
    name_keys(&mut cut, &did(&DANA), &PersonKeys { devices_off: Some(off(&DANA, 1, &[&device_of(&DANA)])), mail_key: Some([9; 32]), ..keys_of(&DANA) });
    assert!(found(&cut, &signed(&cut, &[&SAM, &DANA]), &NoRecords).unwrap_err().contains("not everyone who starts it has signed"));
    // With devices off comes a new key for what is meant for her alone.
    name_keys(&mut cut, &did(&DANA), &PersonKeys { devices_off: Some(off(&DANA, 1, &[&[90; 32]])), ..keys_of(&DANA) });
    assert!(found(&cut, &signed_if_read(&cut, &[&SAM, &DANA]), &NoRecords).unwrap_err().contains("names a new mail_key too"));
    name_keys(&mut cut, &did(&DANA), &PersonKeys { devices_off: Some(off(&DANA, 1, &[&[90; 32]])), mail_key: Some([9; 32]), ..keys_of(&DANA) });
    let with_cut = found(&cut, &signed(&cut, &[&SAM, &DANA]), &NoRecords).unwrap();
    assert_eq!((with_cut.keys_of(&did(&DANA)).unwrap().number, with_cut.keys_of(&did(&DANA)).unwrap().off.len()), (1, 1));
}

/// The records of these people, where the document reads as an agreement.
fn signed_if_read(document: &Value, seeds: &[&[u8; 32]]) -> Vec<Value> {
    if format::check(document).is_ok() { signed(document, seeds) } else { Vec::new() }
}

#[test]
fn whoever_joins_names_their_keys_and_is_held_to_them_when_they_come_back() {
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    assert_eq!(Entry::from_value(&invite.to_value()).unwrap(), invite);
    let joined = go(&start, &invite).unwrap();
    assert_eq!(joined.keys_of(&did(&NED)).unwrap().phrase_key, public_key(&phrase_of(&NED)));
    // Without them nobody joins, and nobody else names any.
    let mut nameless = invite.clone();
    nameless.signatures[1] = sign(&NED, &sign_text(&start.team, &invite.proposal.hash(), &did(&NED), invite.signatures[1].at), invite.signatures[1].at);
    assert!(go(&start, &nameless).unwrap_err().contains("names none"));
    let mut others = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    others.signatures[0].keys = Some(keys_of(&SAM));
    assert!(go(&start, &others).unwrap_err().contains("nowhere else"));
    // Nobody puts other keys under Ned's signature, or into a change that was placed.
    let mut other = invite.clone();
    other.signatures[1].keys = Some(PersonKeys { mail_key: Some([9; 32]), ..keys_of(&NED) });
    assert_ne!(other.hash(), invite.hash());
    assert!(go(&start, &other).unwrap_err().contains("does not hold"));
    let mut swapped = naming(&start, &invite, &NED, PersonKeys { mail_key: Some([9; 32]), ..keys_of(&NED) });
    assert!(go(&start, &swapped).is_ok());
    swapped.placed = invite.placed.clone();
    assert!(go(&start, &swapped).unwrap_err().contains("does not hold"));

    // Ned leaves, loses a device, and comes back: the same phrase, and a statement no older than the one known.
    let lost = [92u8; 32];
    let with_cut = |number: u64, devices: &[&[u8; 32]]| PersonKeys { devices_off: Some(off(&NED, number, devices)), mail_key: Some(key_of(&NED, &format!("mail {number} {devices:?}"))), ..keys_of(&NED) };
    let back = |state: &State, keys: PersonKeys| go(state, &naming(state, &change(state, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED), &NED, keys));
    let leave = |state: &State| go(state, &change(state, Act::Leave, &NED, &[&NED], &NED)).unwrap();
    let gone = leave(&joined);
    assert!(gone.keys_of(&did(&NED)).is_some(), "kept after someone left");
    assert!(back(&gone, PersonKeys { phrase_key: public_key(&[93; 32]), ..keys_of(&NED) }).unwrap_err().contains("not the recovery phrase's key the team knows"));
    let again = back(&gone, with_cut(2, &[&lost])).unwrap();
    let gone = leave(&again);
    assert!(back(&gone, keys_of(&NED)).unwrap_err().contains("leaves that out"));
    assert!(back(&gone, with_cut(1, &[&lost])).unwrap_err().contains("a newer one is known"));
    assert!(back(&gone, with_cut(3, &[&[94; 32]])).unwrap_err().contains("leaves out a device"));
    assert_eq!(back(&gone, with_cut(2, &[&[94; 32]])).unwrap().keys_of(&did(&NED)).unwrap().off.len(), 2, "two of one number add up");
    assert!(back(&gone, with_cut(3, &[&lost, &device_of(&NED)])).unwrap_err().contains("removed"));
    // What the lost device signs counts for nothing, whatever day it writes on it.
    let note = |key: &[u8; 32], at: u64| {
        let text = head_text(&again.team, again.number, &again.head, &did(&NED), at);
        Head { team: again.team.clone(), number: again.number, head: again.head.clone(), signed: sign_with(&NED, key, Some(if *key == lost { certified(&NED, &lost) } else { certificate_of(&NED) }), &text, at) }
    };
    assert!(check_shown(&again, &did(&SAM), &note(&device_of(&NED), T0), T0, &NoRecords).is_ok());
    assert!(check_shown(&again, &did(&SAM), &note(&lost, T0), T0, &NoRecords).unwrap_err().contains("removed"));
}

#[test]
fn a_note_from_a_device_that_does_not_count_vouches_for_nothing() {
    let (document, records, start) = team(&[&SAM, &DANA], &[&ERIN], json!({}));
    let first = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let second = change(&start, Act::Remove { member: did(&ERIN) }, &DANA, &[&DANA], &DANA);
    let wins = |heads: &[Head]| read(&document, &records, &[first.clone(), second.clone()], heads, &NoRecords, &|_| None).unwrap().applied[0].hash.clone();
    assert_eq!(wins(&[]), second.hash(), "taking trust away goes first");
    let note = |by: &[u8; 32], key: &[u8; 32], certificate: Option<DeviceCertificate>| {
        let at = T0 + 60_000;
        Head { team: start.team.clone(), number: 1, head: first.hash(), signed: sign_with(by, key, certificate, &head_text(&start.team, 1, &first.hash(), &did(by), at), at) }
    };
    assert_eq!(wins(&[note(&SAM, &device_of(&SAM), Some(certificate_of(&SAM)))]), first.hash());
    let bare = DeviceCertificate::issue(&SAM, public_key(&[90; 32]), "laptop", &[Capability::Sign], T0 - DAY_MS);
    assert_eq!(wins(&[note(&SAM, &SAM, None), note(&SAM, &[90; 32], Some(bare.clone()))]), second.hash());
    // One that does not count takes nothing from one that does, whichever is read first.
    assert_eq!(wins(&[note(&SAM, &[90; 32], Some(bare)), note(&SAM, &device_of(&SAM), Some(certificate_of(&SAM)))]), first.hash());
    // Nor does a copy of a good one with something added that its signature does not cover.
    let good = note(&SAM, &device_of(&SAM), Some(certificate_of(&SAM)));
    let mut spoiled = good.clone();
    spoiled.signed.keys = Some(keys_of(&SAM));
    assert_eq!(wins(&[spoiled.clone()]), second.hash());
    assert_eq!(wins(&[spoiled.clone(), good.clone()]), first.hash());
    assert_eq!(wins(&[good, spoiled]), first.hash());
    // A certificate somebody else wrote for Sam is nobody's.
    let mut made_up = DeviceCertificate::issue(&DANA, public_key(&[90; 32]), "laptop", &[Capability::Sign], T0 - DAY_MS);
    made_up.identity = public_key(&SAM);
    assert_eq!(wins(&[note(&SAM, &[90; 32], Some(made_up))]), second.hash());
}

#[test]
fn someone_outside_the_team_acts_only_by_the_phrase_key_its_agreement_names() {
    let named = |key: Option<String>| {
        let mut choice = json!({ "named": did(&NED), "after_days": 7 });
        if let Some(key) = key {
            choice["phrase_key"] = json!(key);
        }
        let document = agreement(&[&SAM], &[&ERIN], json!({ "if_someone_cannot_act": choice }));
        let records = signed_if_read(&document, &[&SAM, &ERIN]);
        found(&document, &records, &NoRecords)
    };
    assert!(named(None).unwrap_err().contains("does not know them"));
    assert!(named(Some(hex::encode(public_key(&NED)))).unwrap_err().contains("identity's own key"));
    assert!(named(Some("AB".repeat(32))).unwrap_err().contains("public key from that person's recovery phrase"));
    // Someone who starts the team is known already: no key is needed, and another one is refused.
    let erin = |key: Option<&[u8; 32]>| {
        let mut tie = json!({ "who": did(&ERIN), "after_days": 7 });
        if let Some(seed) = key {
            tie["phrase_key"] = json!(phrase_key(seed));
        }
        let document = agreement(&[&SAM], &[&ERIN], json!({ "tie_breaker": tie }));
        found(&document, &signed(&document, &[&SAM, &ERIN]), &NoRecords)
    };
    assert!(erin(None).is_ok() && erin(Some(&ERIN)).is_ok());
    assert!(erin(Some(&NED)).unwrap_err().contains("not the one the team knows them by"));

    let start = named(Some(phrase_key(&NED))).unwrap();
    let begin = change(&start, Act::ReplaceStart { who: did(&SAM), takes: None, agreement: String::new() }, &NED, &[&NED], &NED);
    // Ned's identity key with a phrase of somebody else's: a device that leads to that one is not Ned's here.
    let thief = [95u8; 32];
    let certificate = DeviceCertificate::issue(&NED, public_key(&[96; 32]), "laptop", &[Capability::Sign], T0 - DAY_MS).with_enrollment(&thief);
    let theirs = |entry: &Entry, state: &State| {
        let mut entry = entry.clone();
        let (proposal, at) = (entry.proposal.hash(), entry.signatures[0].at);
        let keys = PersonKeys { phrase_key: public_key(&thief), mail_key: None, devices_off: None };
        let text = crate::accept_text(&state.team, &proposal, &keys, &did(&NED), at);
        entry.signatures[0] = Signature { keys: Some(keys), ..sign_with(&NED, &[96; 32], Some(certificate.clone()), &text, at) };
        let text = place_text(&state.team, &entry.placed_as(), &entry.previous, entry.number, &did(&NED), entry.placed.at);
        entry.placed = sign_with(&NED, &[96; 32], Some(certificate.clone()), &text, entry.placed.at);
        entry
    };
    assert!(go(&start, &theirs(&begin, &start)).unwrap_err().contains("the team's agreement names"));
    // Nor is anyone added as Ned by it.
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &SAM);
    let other = naming(&start, &invite, &NED, PersonKeys { phrase_key: public_key(&thief), ..keys_of(&NED) });
    assert!(go(&start, &other).unwrap_err().contains("the team's agreement names"));
    assert!(go(&start, &invite).is_ok());

    // Whoever places a change can ask first which signatures the history takes.
    assert!(start.would_take(&begin.proposal, &begin.signatures[0]).is_ok());
    assert!(start.would_take(&invite.proposal, &sign(&MIA, "", T0)).unwrap_err().contains("not a person in the team"));
    let inside = go(&start, &invite).unwrap();
    assert!(inside.would_take(&begin.proposal, &begin.signatures[0]).unwrap_err().contains("nowhere else"), "signed from outside, and in the team since");
    // Whoever made the agreement is one of those who start the team.
    let mut elsewhere = agreement(&[&SAM], &[&ERIN], json!({}));
    elsewhere["made_by"] = json!(did(&MIA));
    assert!(found(&elsewhere, &signed(&elsewhere, &[&SAM, &ERIN, &MIA]), &NoRecords).unwrap_err().contains("one of the people who start the team"));

    // Until Ned is in the team, each signature names the keys: a list from after the first is taken, and no older one.
    let waiting = go(&start, &begin).unwrap();
    assert!(waiting.names_keys(&begin.proposal, &did(&NED)));
    let finish = change(&waiting, Act::ReplaceFinish { start: begin.proposal.hash() }, &NED, &[&NED], &NED);
    let with_cut = PersonKeys { devices_off: Some(off(&NED, 1, &[&[92; 32]])), mail_key: Some([9; 32]), ..keys_of(&NED) };
    let finish = naming(&waiting, &finish, &NED, with_cut);
    let seals = [(begin.hash(), T0 + DAY_MS), (finish.hash(), T0 + 8 * DAY_MS)];
    let taken = apply(&waiting, &finish, &NoRecords, &sealed_at(&seals)).unwrap();
    assert_eq!(taken.keys_of(&did(&NED)).unwrap().number, 1);
    assert!(!taken.names_keys(&finish.proposal, &did(&NED)), "in the team, like everyone in it");
}

// ---- Devices taken off with the recovery phrase ----

/// A device somebody stole. Its certificate leads to its owner's phrase.
const LAPTOP: [u8; 32] = [90; 32];

/// The change that takes these devices of theirs off. They stand behind the
/// team's history up to `after`.
fn cut(state: &State, by: &[u8; 32], number: u64, devices: &[&[u8; 32]], after: &State) -> Proposal {
    let at = T0 + 10_000 + state.number * 1000;
    let (off, mail_key) = (off(by, number, devices), key_of(by, &format!("mail {number} {devices:?}")));
    let signed = hex::encode(SigningKey::from_bytes(&phrase_of(by)).sign(devices_off_text(&state.team, &did(by), at, &off, &mail_key, after.number, &after.head).as_bytes()).to_bytes());
    let act = Act::DevicesOff { off, phrase_key: public_key(&phrase_of(by)), mail_key, after_number: after.number, after: after.head.clone(), signed };
    Proposal { team: state.team.clone(), act, by: did(by), at, open_until: None, note: None, using: None, rests_on: None }
}

/// The same word about Sam, signed with another phrase, of this one device.
fn with_phrase(proposal: &mut Proposal, phrase: &[u8; 32], device: &[u8; 32]) {
    let (team, by, at) = (proposal.team.clone(), proposal.by.clone(), proposal.at);
    let Act::DevicesOff { off, phrase_key, mail_key, after_number, after, signed } = &mut proposal.act else { unreachable!() };
    *phrase_key = public_key(phrase);
    *off = flowsta_certificates::DevicesOff::sign(phrase, public_key(&SAM), 1, vec![flowsta_certificates::device_hash(&public_key(device))]);
    *signed = hex::encode(SigningKey::from_bytes(phrase).sign(devices_off_text(&team, &by, at, off, mail_key, *after_number, after).as_bytes()).to_bytes());
}

fn placing(state: &State, proposal: &Proposal, placer: &[u8; 32]) -> Entry {
    let at = proposal.at + 2;
    let placed = sign(placer, &place_text(&state.team, &placed_as(&proposal.hash(), &[]), &state.head, state.number + 1, &did(placer), at), at);
    Entry { proposal: proposal.clone(), signatures: Vec::new(), previous: state.head.clone(), number: state.number + 1, placed }
}

fn sign_on_laptop(who: &[u8; 32], text: &str, at: u64) -> Signature {
    sign_with(who, &LAPTOP, Some(certified(who, &LAPTOP)), text, at)
}

/// The same change, signed and placed on the stolen laptop as `who`.
fn on_laptop(state: &State, act: Act, who: &[u8; 32]) -> Entry {
    let mut entry = change(state, act, who, &[who], who);
    let (hash, at) = (entry.proposal.hash(), entry.signatures[0].at);
    entry.signatures = vec![sign_on_laptop(who, &sign_text(&state.team, &hash, &did(who), at), at)];
    placed_on_laptop(state, entry, who)
}

fn placed_on_laptop(state: &State, mut entry: Entry, who: &[u8; 32]) -> Entry {
    let at = entry.placed.at;
    entry.placed = sign_on_laptop(who, &place_text(&state.team, &entry.placed_as(), &entry.previous, entry.number, &did(who), at), at);
    entry
}

fn note_on_laptop(state: &State, who: &[u8; 32]) -> Head {
    let good = vouch(state, who);
    Head { signed: sign_on_laptop(who, &good.text(), good.signed.at), ..good }
}

/// A team of three owners and a member, with what reads its history.
fn three_owners() -> (State, impl Fn(&[&Entry], &[Head]) -> Record) {
    let (document, records, start) = team(&[&SAM, &DANA, &MIA], &[&ERIN], json!({}));
    let read_with = move |entries: &[&Entry], heads: &[Head]| {
        let entries: Vec<Entry> = entries.iter().map(|entry| (*entry).clone()).collect();
        let record = read(&document, &records, &entries, heads, &NoRecords, &|_| None).unwrap();
        let (entries, heads): (Vec<Entry>, Vec<Head>) = (entries.into_iter().rev().collect(), heads.iter().rev().cloned().collect());
        let other_way = read(&document, &records, &entries, &heads, &NoRecords, &|_| None).unwrap();
        assert_eq!((&other_way.state, &other_way.applied), (&record.state, &record.applied), "in any order of arrival");
        record
    };
    (start, read_with)
}

fn hashes(record: &Record) -> Vec<String> {
    record.applied.iter().map(|applied| applied.hash.clone()).collect()
}

#[test]
fn a_persons_devices_are_taken_off_with_their_phrase_alone() {
    let (_, _, start) = team(&[&SAM, &DANA, &MIA], &[&ERIN], json!({}));
    let said = cut(&start, &SAM, 1, &[&LAPTOP], &start);
    let entry = placing(&start, &said, &ERIN);
    assert_eq!(Entry::from_value(&entry.to_value()).unwrap(), entry);
    assert!(go(&start, &on_laptop(&start, give(&ERIN, "editor"), &SAM)).is_ok());
    let off_now = go(&start, &entry).expect("anyone in the team places it");
    let known = off_now.keys_of(&did(&SAM)).unwrap();
    assert_eq!((known.number, known.off.len(), known.mail_key), (1, 1, Some(key_of(&SAM, &format!("mail 1 {:?}", [&LAPTOP])))));
    assert_eq!(off_now.asks_from, start.asks_from, "what was asked goes on");
    // From here the laptop signs nothing, and Sam's own device goes on.
    assert!(go(&off_now, &on_laptop(&off_now, give(&ERIN, "editor"), &SAM)).unwrap_err().contains("removed"));
    assert!(go(&off_now, &change(&off_now, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM)).is_ok());
    assert!(!off_now.by_person(&note_on_laptop(&start, &SAM).signed, &vouch(&start, &SAM).text()));

    // Nobody outside the team places it, nor the laptop itself.
    assert!(go(&start, &placing(&start, &said, &NED)).unwrap_err().contains("not a person in the team"));
    assert!(go(&start, &placed_on_laptop(&start, placing(&start, &said, &SAM), &SAM)).unwrap_err().contains("removed"));
    // It takes no other signature, and nothing on it is left out of its own.
    let mut signed_too = entry.clone();
    signed_too.signatures = vec![agree(&start, &said, &SAM, said.at + 1)];
    signed_too.placed = sign(&ERIN, &place_text(&start.team, &signed_too.placed_as(), &start.head, 1, &did(&ERIN), said.at + 2), said.at + 2);
    assert!(go(&start, &signed_too).unwrap_err().contains("key alone"));
    let altered = |edit: &dyn Fn(&mut Proposal)| {
        let mut other = said.clone();
        edit(&mut other);
        go(&start, &placing(&start, &other, &DANA)).unwrap_err()
    };
    assert!(altered(&|other| other.note = Some("Lost on a train".into())).contains("carries nothing"));
    assert!(altered(&|other| other.at += 1).contains("not signed for this team"));
    assert!(altered(&|other| other.by = did(&DANA)).contains("another identity's"));
    assert!(altered(&|other| if let Act::DevicesOff { mail_key, .. } = &mut other.act { *mail_key = [9; 32] }).contains("not signed for this team"));
    assert!(altered(&|other| if let Act::DevicesOff { after_number, .. } = &mut other.act { *after_number = 1 }).contains("not signed for this team"));
    // Dana's phrase takes nothing of Sam's off.
    let mut by_dana = said.clone();
    with_phrase(&mut by_dana, &phrase_of(&DANA), &LAPTOP);
    assert!(go(&start, &placing(&start, &by_dana, &DANA)).unwrap_err().contains("the recovery phrase the team knows"));

    // Said once: again is nothing new, an older word is old, and two of one number add up.
    assert!(go(&off_now, &placing(&off_now, &cut(&off_now, &SAM, 1, &[&LAPTOP], &off_now), &DANA)).unwrap_err().contains("knows already"));
    assert!(go(&off_now, &placing(&off_now, &cut(&off_now, &SAM, 2, &[&LAPTOP], &off_now), &DANA)).unwrap_err().contains("knows already"), "a higher number that names no new device");
    let two = go(&off_now, &placing(&off_now, &cut(&off_now, &SAM, 1, &[&[91; 32]], &off_now), &DANA)).unwrap();
    assert_eq!(two.keys_of(&did(&SAM)).unwrap().off.len(), 2);
    let later = go(&off_now, &placing(&off_now, &cut(&off_now, &SAM, 2, &[&LAPTOP, &[91; 32]], &off_now), &DANA)).unwrap();
    assert!(go(&later, &placing(&later, &cut(&later, &SAM, 1, &[&LAPTOP, &[92; 32]], &later), &DANA)).unwrap_err().contains("a newer one is known"));
    // The laptop cannot take it back.
    let taken_back = go(&start, &on_laptop(&start, Act::TakeBack { proposal: said.hash() }, &SAM)).unwrap();
    assert!(go(&taken_back, &placing(&taken_back, &said, &DANA)).is_ok());
}

#[test]
fn a_word_that_a_device_is_off_is_heard_from_any_line() {
    let (start, read_with) = three_owners();
    let own = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let one = go(&start, &own).unwrap();
    let said = cut(&one, &SAM, 1, &[&LAPTOP], &one);
    let off = placing(&one, &said, &DANA);
    // The laptop puts Dana out, beside the first change. By the rule alone that goes first.
    let theirs = on_laptop(&start, Act::Remove { member: did(&DANA) }, &SAM);
    assert_eq!(hashes(&read_with(&[&own, &theirs], &[])), [theirs.hash()]);
    assert_eq!(hashes(&read_with(&[&own, &off, &theirs], &[])), [own.hash(), off.hash()]);
    // Also where the word stands in the laptop's own line only, or in a line that loses.
    let after_theirs = go(&start, &theirs).unwrap();
    for placer in [&MIA, &ERIN] {
        let copied = placing(&after_theirs, &said, placer);
        assert_eq!(hashes(&read_with(&[&own, &theirs, &copied], &[])), [own.hash()]);
    }
    // Its notes stand behind nothing.
    let notes = [note_on_laptop(&after_theirs, &SAM)];
    assert_eq!(hashes(&read_with(&[&own, &theirs], &[notes.to_vec(), vec![vouch(&one, &ERIN)]].concat())), [theirs.hash()]);
    assert_eq!(hashes(&read_with(&[&own, &off, &theirs], &notes)), [own.hash(), off.hash()]);
    // Nor does one person helping whoever has the laptop turn a point where as many stand on the other side.
    let helped = [vouch(&after_theirs, &MIA), vouch(&one, &ERIN)];
    assert_eq!(hashes(&read_with(&[&own, &theirs], &helped)), [theirs.hash()]);
    assert_eq!(hashes(&read_with(&[&own, &off, &theirs], &helped)), [own.hash(), off.hash()]);
    // A word signed with another phrase says nothing of Sam, wherever it is.
    let mut made_up = said.clone();
    with_phrase(&mut made_up, &[95; 32], &device_of(&SAM));
    assert!(made_up.holds_by_phrase().is_ok());
    assert_eq!(hashes(&read_with(&[&own, &placing(&one, &made_up, &DANA)], &[])), [own.hash()]);
}

#[test]
fn taking_a_device_off_takes_nothing_out_of_the_history_by_itself() {
    let (start, read_with) = three_owners();
    let early = on_laptop(&start, give(&ERIN, "editor"), &SAM);
    let one = go(&start, &early).unwrap();
    let next = change(&one, take(&ERIN, "editor"), &DANA, &[&DANA], &DANA);
    let two = go(&one, &next).unwrap();
    // Whether or not Sam stands behind what the laptop signed.
    for after in [&two, &start] {
        let off = placing(&two, &cut(&two, &SAM, 1, &[&LAPTOP], after), &MIA);
        let record = read_with(&[&early, &next, &off], &[]);
        assert_eq!(hashes(&record), [early.hash(), next.hash(), off.hash()]);
        assert!(!record.start.by_person(&note_on_laptop(&start, &SAM).signed, &vouch(&start, &SAM).text()));
        assert!(record.start.by_person_then(&note_on_laptop(&start, &SAM).signed, &vouch(&start, &SAM).text()));
    }
    // Beside another change: what Sam stands behind is as good as any, and the rest goes last.
    let other = change(&start, add(&NED, "member"), &DANA, &[&DANA, &NED], &DANA);
    let plain = read_with(&[&early, &other], &[]).applied[0].hash.clone();
    let stood = placing(&two, &cut(&two, &SAM, 1, &[&LAPTOP], &two), &MIA);
    assert_eq!(read_with(&[&early, &next, &other, &stood], &[]).applied[0].hash, plain);
    let doubted = placing(&two, &cut(&two, &SAM, 1, &[&LAPTOP], &start), &MIA);
    assert_eq!(read_with(&[&early, &next, &other, &doubted], &[]).applied[0].hash, other.hash());
    // More people who saw it decide, as ever.
    assert_eq!(hashes(&read_with(&[&early, &next, &other, &doubted], &[vouch(&two, &ERIN)])), [early.hash(), next.hash(), doubted.hash()]);
    // Right after the last change Sam stands behind, the word itself is enough.
    let beside = placing(&start, &cut(&start, &SAM, 1, &[&LAPTOP], &start), &SAM);
    assert_eq!(hashes(&read_with(&[&early, &beside], &[])), [beside.hash()]);
}

#[test]
fn a_copy_with_a_hand_of_the_device_that_is_off_is_not_the_one_read() {
    let (start, read_with) = three_owners();
    let own = change(&start, give(&ERIN, "editor"), &DANA, &[&DANA], &DANA);
    let one = go(&start, &own).unwrap();
    let off = placing(&one, &cut(&one, &SAM, 1, &[&LAPTOP], &start), &MIA);
    // The same change, placed by the laptop, and with a signature of the laptop's added.
    let mut copy = own.clone();
    copy.placed.at -= 1;
    let copy = placed_on_laptop(&start, copy, &SAM);
    let mut added = own.clone();
    let at = added.signatures[0].at;
    added.signatures.insert(0, sign_on_laptop(&SAM, &sign_text(&start.team, &own.proposal.hash(), &did(&SAM), at), at));
    assert!(copy.hash() == own.hash() && added.hash() == own.hash() && go(&start, &copy).is_ok() && go(&start, &added).is_ok());
    for entries in [[&own, &copy, &added, &off], [&added, &copy, &off, &own]] {
        assert_eq!(read_with(&entries, &[]).applied[0].entry, own);
    }
}

#[test]
fn whoever_was_put_out_undoes_nothing_by_taking_their_own_device_off() {
    let (start, read_with) = three_owners();
    let invite = on_laptop(&start, give(&ERIN, "editor"), &SAM);
    let one = go(&start, &invite).unwrap();
    let put_out = change(&one, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA);
    let two = go(&one, &put_out).unwrap();
    // Sam says the device used back then is off, stands behind nothing, and places that beside the first change.
    let off = placing(&start, &cut(&start, &SAM, 1, &[&LAPTOP], &start), &SAM);
    let sams = go(&start, &off).unwrap();
    let even = [vouch(&two, &DANA), note_on_laptop(&one, &SAM), vouch(&sams, &SAM)];
    assert_eq!(hashes(&read_with(&[&invite, &put_out, &off], &even)), [invite.hash(), put_out.hash()]);
    // Nor with a removal the laptop signed: that puts nobody on the way out.
    let theirs = on_laptop(&start, Act::Remove { member: did(&DANA) }, &SAM);
    let honest = change(&start, give(&ERIN, "editor"), &DANA, &[&DANA], &DANA);
    let after = go(&start, &honest).unwrap();
    let said = placing(&after, &cut(&after, &SAM, 1, &[&LAPTOP], &after), &DANA);
    let helped = [vouch(&go(&start, &theirs).unwrap(), &MIA), vouch(&after, &ERIN)];
    assert_eq!(hashes(&read_with(&[&theirs, &honest, &said], &helped)), [honest.hash(), said.hash()]);
}

#[test]
fn a_copy_placed_later_in_a_line_hides_no_removal_in_it() {
    let (start, read_with) = three_owners();
    let first = on_laptop(&start, give(&ERIN, "editor"), &SAM);
    let one = go(&start, &first).unwrap();
    let put_out = change(&one, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA);
    let two = go(&one, &put_out).unwrap();
    // Sam places a copy of the removal as well, with the device he then says is off.
    let mut copy = put_out.clone();
    copy.placed.at -= 1;
    let copy = placed_on_laptop(&one, copy, &SAM);
    assert!(copy.hash() == put_out.hash() && go(&one, &copy).is_ok());
    let off = placing(&start, &cut(&start, &SAM, 1, &[&LAPTOP], &start), &SAM);
    let even = [vouch(&two, &DANA), vouch(&go(&start, &off).unwrap(), &SAM)];
    for entries in [[&copy, &put_out, &first, &off], [&off, &put_out, &copy, &first]] {
        let record = read_with(&entries, &even);
        assert_eq!(hashes(&record), [first.hash(), put_out.hash()]);
        assert_eq!(record.applied[1].entry, put_out);
    }
}

#[test]
fn a_friend_the_laptop_brought_in_helps_it_only_against_its_owner() {
    let (start, read_with) = three_owners();
    let mut theirs = change(&start, add(&NED, "owner"), &SAM, &[&SAM, &NED], &SAM);
    let (hash, at) = (theirs.proposal.hash(), theirs.signatures[0].at);
    theirs.signatures[0] = sign_on_laptop(&SAM, &sign_text(&start.team, &hash, &did(&SAM), at), at);
    let theirs = placed_on_laptop(&start, theirs, &SAM);
    let a_friend = go(&start, &theirs).unwrap();
    // Mia's device noted the laptop's line, and Dana's the other, which Dana
    // made, or Sam. The friend puts Dana out, or Sam.
    for (maker, who) in [(&DANA, &DANA), (&DANA, &SAM), (&SAM, &DANA), (&SAM, &SAM)] {
        let honest = change(&start, give(&ERIN, "editor"), maker, &[maker], maker);
        let after = go(&start, &honest).unwrap();
        let said = placing(&after, &cut(&after, &SAM, 1, &[&LAPTOP], &after), &DANA);
        let even = [vouch(&a_friend, &MIA), vouch(&after, &DANA)];
        let put_out = change(&a_friend, Act::Remove { member: did(who) }, &NED, &[&NED], &NED);
        assert_eq!(hashes(&read_with(&[&theirs, &put_out, &honest, &said], &even)), [honest.hash(), said.hash()]);
    }
}

#[test]
fn a_list_placed_again_elsewhere_moves_nothing() {
    let (start, read_with) = three_owners();
    let invite = change(&start, add(&NED, "editor"), &SAM, &[&SAM, &NED], &NED);
    let joined = go(&start, &invite).unwrap();
    // Ned left, on the device he says is off when he comes back.
    let left = on_laptop(&joined, Act::Leave, &NED);
    let two = go(&joined, &left).unwrap();
    let keys = PersonKeys { devices_off: Some(off(&NED, 1, &[&LAPTOP])), mail_key: Some([9; 32]), ..keys_of(&NED) };
    let back = naming(&two, &change(&two, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED), &NED, keys);
    let mut again = back.clone();
    (again.previous, again.number) = (start.team.clone(), 1);
    let line = [invite.hash(), left.hash(), back.hash()];
    assert_eq!(hashes(&read_with(&[&invite, &left, &back], &[])), line);
    assert_eq!(hashes(&read_with(&[&invite, &left, &back, &again], &[])), line);
}

#[test]
fn a_thief_does_not_begin_a_team_again_that_one_person_started() {
    let (document, records, start) = team(&[&SAM], &[], json!({}));
    let own = change(&start, add(&DANA, "owner"), &SAM, &[&SAM, &DANA], &SAM);
    let one = go(&start, &own).unwrap();
    let off = placing(&one, &cut(&one, &SAM, 1, &[&LAPTOP], &one), &DANA);
    // The laptop brings in a friend as an owner, who brings in another and puts Sam out.
    let mut theirs = change(&start, add(&MIA, "owner"), &SAM, &[&SAM, &MIA], &SAM);
    let (hash, at) = (theirs.proposal.hash(), theirs.signatures[0].at);
    theirs.signatures[0] = sign_on_laptop(&SAM, &sign_text(&start.team, &hash, &did(&SAM), at), at);
    let theirs = placed_on_laptop(&start, theirs, &SAM);
    let a_friend = go(&start, &theirs).unwrap();
    let another = change(&a_friend, add(&NED, "owner"), &MIA, &[&MIA, &NED], &MIA);
    let friends = go(&a_friend, &another).unwrap();
    let put_out = change(&friends, Act::Remove { member: did(&SAM) }, &MIA, &[&MIA], &MIA);
    let last = go(&friends, &put_out).unwrap();
    let entries = [own.clone(), off.clone(), theirs.clone(), another, put_out];
    let read_with = |heads: &[Head]| hashes(&read(&document, &records, &entries, heads, &NoRecords, &|_| None).unwrap());
    let theirs_noted = [note_on_laptop(&a_friend, &SAM), vouch(&last, &MIA)];
    assert_eq!(read_with(&theirs_noted), [own.hash(), off.hash()]);
    assert_eq!(read_with(&[theirs_noted.to_vec(), vec![vouch(&go(&one, &off).unwrap(), &SAM)]].concat()), [own.hash(), off.hash()]);
}

#[test]
fn a_later_word_brings_back_nothing_an_earlier_one_left_out() {
    let (start, read_with) = three_owners();
    let own = change(&start, give(&ERIN, "editor"), &SAM, &[&SAM], &SAM);
    let one = go(&start, &own).unwrap();
    let theirs = on_laptop(&one, Act::Remove { member: did(&ERIN) }, &SAM);
    let after_theirs = go(&one, &theirs).unwrap();
    let first = placing(&one, &cut(&one, &SAM, 1, &[&LAPTOP], &one), &DANA);
    let two = go(&one, &first).unwrap();
    assert_eq!(hashes(&read_with(&[&own, &first, &theirs], &[])), [own.hash(), first.hash()]);
    // A second word, whose signer was shown the laptop's line as the team's.
    let second = placing(&two, &cut(&two, &SAM, 2, &[&LAPTOP, &[91; 32]], &after_theirs), &DANA);
    assert_eq!(hashes(&read_with(&[&own, &first, &theirs, &second], &[])), [own.hash(), first.hash(), second.hash()]);
}

#[test]
fn whoever_lost_a_device_can_say_so_suspended_away_or_gone() {
    let (_, _, start) = team(&[&SAM, &DANA, &MIA], &[&ERIN], json!({}));
    // Erin is suspended: she places her own word, and nobody else's.
    let out = go(&start, &change(&start, Act::Suspend { member: did(&ERIN), agreement: String::new() }, &SAM, &[&SAM], &SAM)).unwrap();
    let own = go(&out, &placing(&out, &cut(&out, &ERIN, 1, &[&LAPTOP], &out), &ERIN)).unwrap();
    assert_eq!((own.keys_of(&did(&ERIN)).unwrap().number, own.is_suspended(&did(&ERIN))), (1, true));
    assert!(go(&out, &placing(&out, &cut(&out, &SAM, 1, &[&LAPTOP], &out), &ERIN)).unwrap_err().contains("not a person in the team"));
    // Sam was put out: somebody in the team places it, and Sam is held to it on coming back.
    let gone = go(&start, &change(&start, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA)).unwrap();
    let said = cut(&gone, &SAM, 1, &[&LAPTOP], &gone);
    assert!(go(&gone, &placing(&gone, &said, &SAM)).unwrap_err().contains("not a person in the team"));
    let held = go(&gone, &placing(&gone, &said, &DANA)).unwrap();
    assert!(go(&held, &change(&held, add(&SAM, "member"), &DANA, &[&DANA, &SAM], &DANA)).unwrap_err().contains("leaves that out"));
    // Nobody the team never knew.
    assert!(go(&start, &placing(&start, &cut(&start, &NED, 1, &[&LAPTOP], &start), &SAM)).unwrap_err().contains("does not know whose"));
}

#[test]
fn someone_put_out_gets_no_part_of_the_history_back_by_taking_a_device_off() {
    let (start, read_with) = three_owners();
    let put_out = change(&start, Act::Remove { member: did(&SAM) }, &DANA, &[&DANA], &DANA);
    let off = placing(&start, &cut(&start, &SAM, 1, &[&LAPTOP], &start), &SAM);
    assert_eq!(hashes(&read_with(&[&put_out, &off], &[])), [put_out.hash()]);
}

#[test]
fn taking_a_device_off_ends_the_links_opened_as_that_person_and_no_others() {
    let open = json!({ "join": { "by_link": true, "let_in": ["owner"], "anyone_as": "member" } });
    let (_, _, start) = team(&[&SAM, &DANA], &[&ERIN], open);
    let opened = go(&start, &change(&start, Act::OpenLink { key: hex::encode(public_key(&LINK)), until: T0 + 90 * DAY_MS, agreement: start.rules.hash.clone() }, &SAM, &[&SAM], &SAM)).unwrap();
    let joined = enter(&opened, &join(&opened, &LINK, &NED)).unwrap();
    // Ned came in through it. His word ends no link of Sam's.
    let neds = go(&joined, &placing(&joined, &cut(&joined, &NED, 1, &[&LAPTOP], &joined), &NED)).unwrap();
    assert_eq!(neds.links.len(), 1);
    // What a stranger brings along has an end.
    let many: Vec<[u8; 32]> = (100..=150).map(|n| [n; 32]).collect();
    let many: Vec<&[u8; 32]> = many.iter().collect();
    assert!(go(&joined, &placing(&joined, &cut(&joined, &NED, 1, &many[..50], &joined), &NED)).is_ok());
    assert!(go(&joined, &placing(&joined, &cut(&joined, &NED, 1, &many, &joined), &NED)).unwrap_err().contains("50 devices"));
    assert!(go(&joined, &placing(&joined, &cut(&joined, &SAM, 1, &many, &joined), &SAM)).is_ok());
    let list = PersonKeys { devices_off: Some(off(&NED, 1, &many)), mail_key: Some([9; 32]), ..keys_of(&NED) };
    assert!(enter(&opened, &naming(&opened, &join(&opened, &LINK, &NED), &NED, list)).unwrap_err().contains("50 devices"));
    let sams = go(&joined, &placing(&joined, &cut(&joined, &SAM, 1, &[&LAPTOP], &joined), &DANA)).unwrap();
    assert!(sams.links.is_empty());
    assert_eq!(sams.member(&did(&DANA)).unwrap().last, sams.number, "whoever places it was there");
}

#[test]
fn a_list_named_on_coming_back_is_heard_everywhere_too() {
    let (start, read_with) = three_owners();
    let invite = change(&start, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED);
    let joined = go(&start, &invite).unwrap();
    let more = change(&joined, give(&NED, "editor"), &SAM, &[&SAM], &SAM);
    let two = go(&joined, &more).unwrap();
    let leaves = change(&two, Act::Leave, &NED, &[&NED], &NED);
    let gone = go(&two, &leaves).unwrap();
    let keys = PersonKeys { devices_off: Some(off(&NED, 1, &[&LAPTOP])), mail_key: Some([9; 32]), ..keys_of(&NED) };
    let back = naming(&gone, &change(&gone, add(&NED, "member"), &SAM, &[&SAM, &NED], &NED), &NED, keys);
    // The laptop leaves for Ned at the point where he was given a role.
    let theirs = on_laptop(&joined, Act::Leave, &NED);
    assert_eq!(hashes(&read_with(&[&invite, &more, &leaves, &theirs], &[])), [invite.hash(), theirs.hash()]);
    assert_eq!(hashes(&read_with(&[&invite, &more, &leaves, &back, &theirs], &[])), [&invite, &more, &leaves, &back].map(Entry::hash));
}
