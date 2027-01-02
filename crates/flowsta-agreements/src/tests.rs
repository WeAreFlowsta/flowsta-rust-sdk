use super::*;
use base64::Engine as _;
use ed25519_dalek::{Signer, SigningKey};
use flowsta_certificates::{device_hash, public_key, Capability, DeviceCertificate, Lookup, NoRecords, Records};
use serde_json::{json, Value};

const ACME: [u8; 32] = [1; 32];
const DANA: [u8; 32] = [2; 32];
const SAM: [u8; 32] = [3; 32];
const AI: [u8; 32] = [4; 32];
const DEVICE: [u8; 32] = [7; 32];
const DAY: u64 = 24 * 60 * 60 * 1000;

fn did(seed: &[u8; 32]) -> String {
    did_of(&public_key(seed))
}

fn ms(text: &str) -> u64 {
    Moment::parse(text).expect("a moment").ms
}

/// A complete agreement between two people, ready to sign.
fn design() -> Value {
    json!({
        "format": "flowsta.agreement.v1",
        "title": "Freelance web design",
        "made_by": did(&ACME),
        "made_at": "2027-01-05T09:00:00Z",
        "open_until": "2027-02-04T09:00:00Z",
        "blocks": [
            { "block": "parties", "roles": { "client": [did(&ACME)], "contractor": [did(&DANA)] } },
            { "block": "dates", "from": "2027-01-10T00:00:00Z", "until": "2027-03-10T00:00:00Z" },
            { "block": "ending", "who": ["client", "contractor"], "notice_days": 14 },
            { "block": "changing", "who": ["client", "contractor"] },
            { "block": "clause", "heading": "The work", "text": "Dana delivers the site design in three stages." }
        ],
        "if_words_and_rules_disagree": "words"
    })
}

fn problems(document: &Value) -> Vec<String> {
    check(document).err().unwrap_or_default().iter().map(|p| p.to_string()).collect()
}

/// The one problem a changed copy of the good document has.
fn refused(change: impl FnOnce(&mut Value), expect: &str) {
    let mut document = design();
    change(&mut document);
    let found = problems(&document);
    assert!(found.iter().any(|p| p.contains(expect)), "expected a problem containing {expect:?}, found {found:#?}");
}

fn record(agreement: &Agreement, act: Act, seed: &[u8; 32], at: u64) -> Value {
    let signer = did(seed);
    let mut signed = Signed { act, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed.to_value()
}

fn no_teams(_: &str, _: Act, _: &[&Checked]) -> Option<u64> {
    None
}

/// The records, checked, with the maker's own record first: Acme makes
/// every agreement here. [`only`] checks the records exactly as given.
fn checked(agreement: &Agreement, records: &[Value]) -> Vec<Checked> {
    let made = (agreement.made_by == Some(did(&ACME)) && !records.iter().any(|r| r["act"] == "made")).then(|| record(agreement, Act::Made, &ACME, agreement.made_at.as_ref().map_or(0, |m| m.ms)));
    only(agreement, &made.into_iter().chain(records.iter().cloned()).collect::<Vec<_>>())
}

fn only(agreement: &Agreement, records: &[Value]) -> Vec<Checked> {
    records.iter().map(|r| check_signed(agreement, r, &NoRecords).expect("a good record")).collect()
}

#[test]
fn nothing_is_in_force_without_its_makers_own_record() {
    // Acme is named as the maker and is no party: Dana and Sam sign.
    let mut document = design();
    document["blocks"][0]["roles"] = json!({ "client": [did(&SAM)], "contractor": [did(&DANA)] });
    document["blocks"][2]["who"] = json!(["client", "contractor"]);
    let agreement = check(&document).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let both = [record(&agreement, Act::Sign, &SAM, t), record(&agreement, Act::Sign, &DANA, t + 1)];
    // Everyone signed, and nothing shows Acme ever made it.
    let unmade = standing(&agreement, &only(&agreement, &both), t + DAY, &no_teams);
    assert_eq!((unmade.made, unmade.state, unmade.complete_at), (false, State::PartlySigned, None));
    assert!(unmade.parties.iter().all(|(_, state)| matches!(state, PartyState::Signed(_))));
    assert!(counted(&agreement, &only(&agreement, &both), &no_teams).is_empty(), "nothing counts for an agreement that is not in force");
    // A record of making by anyone else is refused, so it cannot stand in.
    assert!(check_signed(&agreement, &record(&agreement, Act::Made, &DANA, t), &NoRecords).is_err());
    // With Acme's own record it is in force, in whatever order the records come.
    let mut all = both.to_vec();
    all.push(record(&agreement, Act::Made, &ACME, t - 1000));
    let made = standing(&agreement, &only(&agreement, &all), t + DAY, &no_teams);
    assert_eq!((made.made, made.state, made.complete_at), (true, State::InForce, Some(t + 1)));
    // A maker's record written after the last signature is when it became complete.
    let late = [both[0].clone(), both[1].clone(), record(&agreement, Act::Made, &ACME, t + 5000)];
    assert_eq!(standing(&agreement, &only(&agreement, &late), t + DAY, &no_teams).complete_at, Some(t + 5000));
}

#[test]
fn a_moment_is_read_strictly() {
    assert_eq!(ms("1970-01-01T00:00:00Z"), 0);
    assert_eq!(ms("2027-01-10T09:00:00Z"), 1_799_571_600_000);
    assert_eq!(ms("2027-01-10T10:00:00+01:00"), ms("2027-01-10T09:00:00Z"));
    assert_eq!(ms("2027-01-09T23:30:00-09:30"), ms("2027-01-10T09:00:00Z"));
    assert_eq!(ms("2028-02-29T00:00:00Z") - ms("2028-02-28T00:00:00Z"), DAY);
    for bad in ["2027-01-10", "2027-01-10T09:00:00", "2027-01-10 09:00:00Z", "2027-02-29T00:00:00Z", "2027-13-01T00:00:00Z", "2027-01-10T24:00:00Z", "2027-01-10T09:00:00.5Z", "2027-01-10T09:00:00+1:00", "1969-12-31T23:59:59Z"] {
        assert!(Moment::parse(bad).is_none(), "{bad} should not be read");
    }
    assert_eq!(Moment::parse("2027-01-10T10:00:00+01:00").unwrap().utc(), "2027-01-10 09:00 UTC");
}

#[test]
fn a_good_document_passes_and_is_ready() {
    let agreement = check(&design()).expect("the document passes");
    assert_eq!(agreement.title, "Freelance web design");
    assert_eq!(agreement.public, Public::Sealed);
    assert_eq!(agreement.parties().len(), 2);
    assert!(agreement.before_signing().is_empty());
    assert_eq!(agreement.hash.len(), 64);
}

#[test]
fn the_hash_does_not_depend_on_how_the_file_is_written() {
    let text = serde_json::to_string_pretty(&design()).unwrap();
    let again: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(hash(&again), hash(&design()));
    let mut other = design();
    other["title"] = json!("Freelance web design.");
    assert_ne!(hash(&other), hash(&design()));
    assert_eq!(canonical_json(&json!({ "b": [1, { "z": "é", "a": null }], "a": true })), r#"{"a":true,"b":[1,{"a":null,"z":"é"}]}"#);
    // Fixed: a change to how a document is hashed must fail here.
    assert_eq!(hash(&json!({ "format": "flowsta.agreement.v1", "title": "T", "blocks": [] })), "eb55c5894f22f89ee9b21498e8fab2c2ebfdf26735ded664f0d8a6ae3d7a16ed");
}

#[test]
fn a_draft_from_a_program_needs_little() {
    let draft = json!({
        "format": "flowsta.agreement.v1",
        "title": "A loan between friends",
        "written_by": "program",
        "blocks": [
            { "block": "parties", "roles": { "lender": [did(&ACME)], "borrower": [{ "open": "Sam, my neighbor" }] } },
            { "block": "clause", "text": "The borrower repays 200 in four parts." }
        ]
    });
    let agreement = check(&draft).expect("a draft passes");
    assert!(agreement.written_by_program);
    assert_eq!(agreement.before_sending().len(), 3);
    assert_eq!(agreement.before_signing().len(), 4);
    assert!(agreement.before_signing()[3].says.contains("held open"));
}

#[test]
fn what_is_wrong_is_said_in_words() {
    assert!(problems(&json!([1]))[0].contains("one JSON object"));
    refused(|d| d["format"] = json!("flowsta.agreement.v2"), "This checker reads");
    refused(|d| { d.as_object_mut().unwrap().remove("title"); }, "title: is missing");
    refused(|d| d["summary"] = json!("Nothing to worry about"), "summary: is not part of the format");
    refused(|d| d["made_at"] = json!("2027-01-05"), "must be one moment");
    refused(|d| d["open_until"] = json!("2027-01-01T00:00:00Z"), "must be later than \"made_at\"");
    refused(|d| d["public"] = json!("secret"), "public: must be");
    refused(|d| d["blocks"][0]["roles"]["client"][0] = json!("@acme"), "must be a Flowsta identity");
    refused(|d| d["blocks"][0]["roles"]["Client"] = json!([did(&SAM)]), "is not a role name");
    refused(|d| d["blocks"][0]["roles"]["client"] = json!([did(&ACME), did(&ACME)]), "is in this role twice");
    refused(|d| d["blocks"][1]["until"] = json!("2027-01-09T00:00:00Z"), "must be later than \"from\"");
    refused(|d| d["blocks"][2]["who"] = json!(["owner"]), "names the role \"owner\"");
    refused(|d| d["blocks"][2]["needed"] = json!(3), "asks for 3, and those roles have 2");
    refused(|d| d["blocks"][2]["notice_days"] = json!(1.5), "whole number");
    refused(|d| d["blocks"][4]["text"] = json!("pay \u{202E}001\u{202C} now"), "cannot be shown");
    refused(|d| d["blocks"][4]["block"] = json!("script"), "is not a block of this format");
    refused(|d| d["blocks"].as_array_mut().unwrap().push(json!({ "block": "dates", "from": "2027-01-10T00:00:00Z" })), "is a second dates block");
    refused(|d| { d["blocks"].as_array_mut().unwrap().remove(0); }, "has no parties block");
    refused(|d| { d.as_object_mut().unwrap().remove("if_words_and_rules_disagree"); }, "which wins");
    refused(|d| d["attachments"] = json!([{ "name": "brief.pdf", "sha256": "ABC" }]), "must be the file's SHA-256");
    refused(|d| d["if_document_and_attachment_disagree"] = json!("attachment"), "nothing is attached");
    refused(|d| d["cover"] = json!({ "when": "always", "up_to": 0 }), "whole number from 1");
    refused(|d| d["custom"] = json!({ "rate": -3 }), "custom.rate: is a number");
    refused(|d| d["blocks"].as_array_mut().unwrap().push(json!({ "block": "witnesses", "who": [did(&DANA)] })), "lists a party as an observer");
    refused(|d| d["blocks"].as_array_mut().unwrap().push(json!({ "block": "payment", "amount": 5 })), "amount: is not part of the format");
    // Every problem is listed, not only the first.
    let mut both = design();
    both["title"] = json!("");
    both["public"] = json!("secret");
    assert_eq!(problems(&both).len(), 2);
}

#[test]
fn an_ai_can_be_named_and_is_never_a_party() {
    let named = |ai: Value| {
        let mut d = design();
        d["blocks"].as_array_mut().unwrap().push(json!({ "block": "ais", "named": [ai] }));
        d
    };
    let good = named(json!({ "name": "Teresa", "ai": did(&AI), "answers_to": did(&DANA), "may": "Send the client each stage for review.", "until": "2027-03-10T00:00:00Z" }));
    let agreement = check(&good).expect("an AI can be named");
    assert!(agreement.names_ai(&did(&AI)));
    let text = summary(&agreement, &Plain).ais.join(" ");
    assert!(text.contains("Teresa is an AI") && text.contains("answers for it") && text.contains("An AI never signs"));

    assert!(problems(&named(json!({ "name": "Teresa", "answers_to": did(&SAM), "may": "x", "until": "2027-03-10T00:00:00Z" })))[0].contains("answers to an identity that is not a party"));
    assert!(problems(&named(json!({ "name": "Teresa", "ai": did(&DANA), "answers_to": did(&DANA), "may": "x", "until": "2027-03-10T00:00:00Z" })))[0].contains("An AI never signs"));
    assert!(problems(&named(json!({ "name": "Teresa", "answers_to": did(&DANA), "may": "x" }))).iter().any(|p| p.contains("always has an end date")));

    // A named AI that is not a party cannot sign, even with a good signature.
    let signature = record(&agreement, Act::Sign, &AI, ms("2027-01-06T00:00:00Z"));
    assert!(check_signed(&agreement, &signature, &NoRecords).unwrap_err().contains("An AI never signs"));
}

#[test]
fn the_rule_sentences_read_the_roles_as_words() {
    // Roles are spelled with underscores in the file; nobody is shown that spelling.
    let spelled = serde_json::to_string(&design()).unwrap().replace("\"client\"", "\"first_party\"").replace("\"contractor\"", "\"second_party\"");
    let agreement = check(&serde_json::from_str(&spelled).unwrap()).unwrap();
    struct Names;
    impl Show for Names {
        fn person(&self, _: &str) -> String {
            "@someone".into()
        }
    }
    let enforced = summary(&agreement, &Names).enforced.join("\n");
    for expect in ["It can be ended by any one of those who are first party and second party, with 14 days of notice.", "A change needs the signature of everyone who is first party and second party (2 people)."] {
        assert!(enforced.contains(expect), "missing {expect:?} in:\n{enforced}");
    }
    assert!(!enforced.contains("first_party") && !enforced.contains("second_party"), "a role is shown as the file spells it:\n{enforced}");
}

#[test]
fn the_summary_is_written_from_the_blocks() {
    let mut document = design();
    document["attachments"] = json!([{ "name": "brief.pdf", "sha256": "ab".repeat(32) }]);
    document["custom"] = json!({ "crm": "A-17" });
    document["cover"] = json!({ "when": "always", "up_to": 2 });
    let agreement = check(&document).unwrap();
    struct Names;
    impl Show for Names {
        fn person(&self, id: &str) -> String {
            if id == did(&ACME) { "@acme".into() } else { "@dana".into() }
        }
    }
    let s = summary(&agreement, &Names);
    assert_eq!(s.which_wins, ["If the written clauses and the rules disagree, the written clauses win.", "If this document and an attached file disagree, this document wins."]);
    let enforced = s.enforced.join("\n");
    for expect in [
        "Client: @acme.",
        "Contractor: @dana.",
        "It is in force once all 2 parties have signed.",
        "It can be signed until 2027-02-04 09:00 UTC.",
        "It ends on 2027-03-10 00:00 UTC.",
        "It can be ended by any one of those who are client and contractor, with 14 days of notice.",
        "A change needs the signature of everyone who is client and contractor (2 people).",
        "@acme covers everyone's signatures on this agreement.",
    ] {
        assert!(enforced.contains(expect), "missing {expect:?} in:\n{enforced}");
    }
    assert!(s.public.starts_with("Private agreement, with public signature."));
    assert_eq!(s.written, [Written { heading: Some("The work".into()), text: "Dana delivers the site design in three stages.".into() }]);
    assert_eq!(s.notes, ["Carries extra data that Flowsta Vault does not read."]);
    assert_eq!(short(&did(&ACME)).len(), 18);
}

#[test]
fn signatures_bring_an_agreement_into_force() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let look = |records: &[Value], now: u64| standing(&agreement, &checked(&agreement, records), now, &no_teams);

    assert_eq!(look(&[record(&agreement, Act::Made, &ACME, t)], t).state, State::Waiting);
    let one = [record(&agreement, Act::Sign, &ACME, t)];
    let partly = look(&one, t);
    assert_eq!(partly.state, State::PartlySigned);
    assert_eq!(partly.parties[0].1, PartyState::Signed(t));
    assert_eq!(partly.parties[1].1, PartyState::Waiting);
    assert_eq!(look(&one, ms("2027-02-05T00:00:00Z")).state, State::Expired);

    let both = [one[0].clone(), record(&agreement, Act::Sign, &DANA, t + DAY)];
    let in_force = look(&both, t + 2 * DAY);
    assert_eq!(in_force.state, State::InForce);
    assert_eq!(in_force.complete_at, Some(t + DAY));
    assert_eq!(in_force.ends_at, Some(ms("2027-03-10T00:00:00Z")));
    assert_eq!(look(&both, ms("2027-03-10T00:00:00Z")).state, State::Ended);

    // One party ends it: 14 days of notice, then it has ended.
    let ending = [both[0].clone(), both[1].clone(), record(&agreement, Act::End, &DANA, t + 3 * DAY)];
    assert_eq!(look(&ending, t + 4 * DAY).state, State::Ending);
    assert_eq!(look(&ending, t + 4 * DAY).ends_at, Some(t + 17 * DAY));
    assert_eq!(look(&ending, t + 17 * DAY).state, State::Ended);

    // A decline, or the maker taking it back, before it is complete.
    assert_eq!(look(&[one[0].clone(), record(&agreement, Act::Decline, &DANA, t + DAY)], t + 2 * DAY).state, State::Declined);
    assert_eq!(look(&[one[0].clone(), record(&agreement, Act::Withdraw, &ACME, t + DAY)], t + 2 * DAY).state, State::Withdrawn);
    // Taking it back after everyone signed changes nothing.
    assert_eq!(look(&[both[0].clone(), both[1].clone(), record(&agreement, Act::Withdraw, &ACME, t + 2 * DAY)], t + 3 * DAY).state, State::InForce);
}

#[test]
fn a_record_is_refused_when_it_should_be() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let refuse = |record: &Value| check_signed(&agreement, record, &NoRecords).unwrap_err();

    assert!(refuse(&record(&agreement, Act::Sign, &SAM, t)).contains("not a party"));
    assert!(refuse(&record(&agreement, Act::Withdraw, &DANA, t)).contains("Only the maker"));
    assert!(refuse(&record(&agreement, Act::Sign, &DANA, ms("2027-02-04T09:00:01Z"))).contains("after the agreement stopped being open"));
    assert!(refuse(&record(&agreement, Act::Sign, &DANA, ms("2027-01-05T08:00:00Z"))).contains("before the agreement was made"));

    // A signature over another agreement, or with anything changed after signing.
    let mut other = design();
    other["title"] = json!("Another agreement");
    let other = check(&other).unwrap();
    assert!(refuse(&record(&other, Act::Sign, &DANA, t)).contains("does not hold"));
    let mut named = record(&agreement, Act::Sign, &DANA, t);
    named["stated_name"] = json!("Dana Whoever");
    assert!(refuse(&named).contains("does not hold"));
    let mut moved = record(&agreement, Act::Decline, &DANA, t);
    moved["act"] = json!("sign");
    assert!(refuse(&moved).contains("does not hold"));
    let mut extra = record(&agreement, Act::Sign, &DANA, t);
    extra["summary"] = json!("x");
    assert!(refuse(&extra).contains("not part of a signed record"));

    // A draft with a place held open cannot be signed yet.
    let mut open = design();
    open["blocks"][0]["roles"]["contractor"] = json!([{ "open": "the designer" }]);
    let open = check(&open).unwrap();
    assert!(check_signed(&open, &record(&open, Act::Sign, &ACME, t), &NoRecords).unwrap_err().contains("cannot be signed yet"));
}

/// The identity's public records, for a test.
struct Book {
    removed_at: Option<u64>,
}

impl Records for Book {
    fn enrollment_key(&self, _: &[u8; 32], _: u64) -> Lookup<Option<[u8; 32]>> {
        Lookup::Known(None)
    }
    fn removed_at(&self, _: &[u8; 32], hash: &[u8; 32]) -> Lookup<Option<u64>> {
        Lookup::Known(self.removed_at.filter(|_| *hash == device_hash(&public_key(&DEVICE))))
    }
}

#[test]
fn a_device_signs_with_its_certificate() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let certificate = DeviceCertificate::issue(&DANA, public_key(&DEVICE), "install-1", &[Capability::Login, Capability::Sign], t - DAY);
    let signer = did(&DANA);
    let mut signed = Signed {
        act: Act::Sign,
        party: signer.clone(),
        signer,
        at: t,
        username: Some("dana".into()),
        stated_name: Some("Dana Okafor".into()),
        note: None, covered: false,
        promise: None,
        handed: None, answers: None, asks: None, comment: None,
        phrase_key: None, device_key: Some(public_key(&DEVICE)),
        certificate: Some(certificate.clone()),
        signature: Vec::new(),
    };
    signed.signature = SigningKey::from_bytes(&DEVICE).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    let value = signed.to_value();
    assert_eq!(Signed::from_value(&value).unwrap(), signed);

    let good = check_signed(&agreement, &value, &Book { removed_at: None }).expect("the device's signature holds");
    assert!(good.verified.fully_checked());
    assert_eq!(good.signed.stated_name.as_deref(), Some("Dana Okafor"));
    // With no way to look at the records, it holds and says what was not checked.
    assert!(!check_signed(&agreement, &value, &NoRecords).unwrap().verified.removal_checked);
    // The device was removed before it signed.
    assert!(check_signed(&agreement, &value, &Book { removed_at: Some(t - 1) }).unwrap_err().contains("removed"));
    // No certificate shown.
    let mut bare = value.clone();
    bare.as_object_mut().unwrap().remove("certificate");
    assert!(check_signed(&agreement, &bare, &NoRecords).unwrap_err().contains("no certificate"));
    // A certificate that does not let the device sign.
    signed.certificate = Some(DeviceCertificate::issue(&DANA, public_key(&DEVICE), "install-1", &[Capability::Login], t - DAY));
    assert!(check_signed(&agreement, &signed.to_value(), &NoRecords).unwrap_err().contains("not allowed"));
}

#[test]
fn a_record_that_names_its_signers_phrase_key_is_held_to_it() {
    const PHRASE: [u8; 32] = [71; 32];
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let certificate = DeviceCertificate::issue(&DANA, public_key(&DEVICE), "install-1", &[Capability::Sign], t - DAY);
    let made = |names: Option<[u8; 32]>, key: &[u8; 32], certificate: Option<DeviceCertificate>| {
        let signer = did(&DANA);
        let mut signed = Signed { act: Act::Sign, party: signer.clone(), signer, at: t, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: names, device_key: certificate.is_some().then(|| public_key(key)), certificate, signature: Vec::new() };
        signed.signature = SigningKey::from_bytes(key).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
        signed.to_value()
    };
    let holds = |record: &Value| check_signed(&agreement, record, &NoRecords).map(|_| ());
    let phrase = Some(public_key(&PHRASE));
    let good = made(phrase, &DEVICE, Some(certificate.clone().with_enrollment(&PHRASE)));
    assert_eq!(holds(&good), Ok(()));
    assert_eq!(Signed::from_value(&good).unwrap().to_value(), good);
    // The identity's key alone, a device only that key stands behind, or one that leads to another phrase.
    assert!(holds(&made(phrase, &DANA, None)).unwrap_err().contains("identity's key alone"));
    assert!(holds(&made(phrase, &DEVICE, Some(certificate.clone()))).is_err());
    assert!(holds(&made(phrase, &DEVICE, Some(certificate.clone().with_enrollment(&[72; 32])))).is_err());
    assert!(holds(&made(Some(public_key(&DANA)), &DEVICE, Some(certificate.clone().with_enrollment(&DANA)))).unwrap_err().contains("identity's own"));
    // It is under the signature: taken out or changed, the record does not hold.
    let mut without = good.clone();
    without.as_object_mut().unwrap().remove("phrase_key");
    assert!(holds(&without).is_err());
    let mut other = good.clone();
    other["phrase_key"] = made(Some(public_key(&[72; 32])), &DANA, None)["phrase_key"].clone();
    assert!(holds(&other).is_err());
    let mut unread = good;
    unread["phrase_key"] = json!("abc");
    assert!(holds(&unread).unwrap_err().contains("phrase_key"));
    // A reader who knows the key is told what a record says of it.
    let says = |names: Option<[u8; 32]>| Signed::from_value(&made(names, &DANA, None)).unwrap().names_key(&public_key(&PHRASE));
    assert_eq!((says(phrase), says(None), says(Some([9; 32]))), (NamesKey::AsKnown, NamesKey::Missing, NamesKey::Another));
    // A record that names none is checked as ever.
    assert_eq!(holds(&made(None, &DANA, None)), Ok(()));
    assert_eq!(holds(&made(None, &DEVICE, Some(certificate))), Ok(()));
}

#[test]
fn a_team_party_waits_for_the_teams_own_rule() {
    let team_id = "ab".repeat(32);
    let mut document = design();
    document["blocks"][0]["roles"]["client"] = json!([{ "team": team_id }]);
    document["blocks"][0]["roles"]["contractor"] = json!([did(&DANA)]);
    let agreement = check(&document).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    // A member signs for the team. Whether they may is the team's own rule.
    let signer = did(&SAM);
    let mut for_team = Signed { act: Act::Sign, party: format!("team:{team_id}"), signer, at: t, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    for_team.signature = SigningKey::from_bytes(&SAM).sign(for_team.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    let records = checked(&agreement, &[for_team.to_value(), record(&agreement, Act::Sign, &DANA, t)]);

    assert_eq!(standing(&agreement, &records, t + DAY, &no_teams).state, State::PartlySigned);
    let rule_met = |id: &str, act: Act, records: &[&Checked]| (id == team_id && act == Act::Sign).then(|| records[0].signed.at);
    assert_eq!(standing(&agreement, &records, t + DAY, &rule_met).state, State::InForce);

    // A record for a team that is not a party.
    for_team.party = format!("team:{}", "cd".repeat(32));
    for_team.signature = SigningKey::from_bytes(&SAM).sign(for_team.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    assert!(check_signed(&agreement, &for_team.to_value(), &NoRecords).unwrap_err().contains("not a party"));
}

#[test]
fn a_file_carries_the_document_and_its_records() {
    let document = design();
    let agreement = check(&document).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let text = write_file(&document, &[record(&agreement, Act::Made, &ACME, t), record(&agreement, Act::Sign, &ACME, t)]);
    assert_eq!(text.lines().nth(1).unwrap().trim(), format!("\"needs\": \"{NEEDS}\","));
    let file = read_file(&text).expect("the file reads");
    assert_eq!(file.agreement.hash, agreement.hash);
    assert_eq!(checked(&file.agreement, &file.signed).len(), 2);

    // The document alone, as a program writes it.
    let alone = read_file(&serde_json::to_string(&document).unwrap()).unwrap();
    assert_eq!(alone.agreement.hash, agreement.hash);
    assert!(alone.signed.is_empty());

    assert!(read_file("{ not json").unwrap_err()[0].says.contains("not JSON (line 1"));
    assert!(read_file(&text.replace("\"signed\"", "\"signatures\"")).unwrap_err()[0].says.contains("not part of an agreement file"));
}

#[test]
fn the_schema_names_what_the_checker_reads() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("the schema is JSON");
    assert_eq!(schema["properties"]["format"]["const"], FORMAT);
    let top: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
    // Each top-level member the schema lists is one the checker accepts, and
    // one it does not list is refused.
    for member in &top {
        let mut document = design();
        if document.get(member.as_str()).is_none() {
            document[member.as_str()] = json!(null);
        }
        assert!(!problems(&document).iter().any(|p| p.contains("is not part of the format")), "{member} is in the schema and refused by the checker");
    }
    assert_eq!(top.len(), 15);
    for kind in ["parties", "ais", "dates", "review", "witnesses", "ending", "changing", "promise", "clause", "table", "reserved"] {
        assert!(schema["$defs"].get(kind).is_some(), "{kind} is missing from the schema");
    }
    let reserved: Vec<&str> = schema["$defs"]["reserved"]["properties"]["block"]["enum"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert_eq!(reserved, RESERVED_BLOCKS);
    assert_eq!(schema["$defs"]["clause"]["properties"]["text"]["maxLength"], MAX_CLAUSE);
    assert_eq!(schema["properties"]["blocks"]["maxItems"], MAX_BLOCKS);
}

#[test]
fn a_seal_is_proved_from_its_root_and_nothing_else() {
    let key = [5u8; 32];
    let sealed: Vec<[u8; 32]> = (0u8..7).map(|i| [i; 32]).collect();
    let leaves: Vec<[u8; 32]> = sealed.iter().map(|s| seal_leaf(s, &seal_secret(&key, s))).collect();
    let root = seal_root(&leaves).unwrap();
    for (i, thing) in sealed.iter().enumerate() {
        let (same_root, steps) = seal_tree(&leaves, i).unwrap();
        assert_eq!(same_root, root);
        let proof = SealProof { secret: seal_secret(&key, thing), steps };
        assert_eq!(proof.root(thing), root, "thing {i} is proved");
        assert_eq!(SealProof::from_value(&proof.to_value()).unwrap(), proof);
        // Another thing, or another secret, does not lead to the root.
        assert_ne!(proof.root(&[99; 32]), root);
        assert_ne!(SealProof { secret: [0; 32], ..proof.clone() }.root(thing), root);
    }
    // One thing sealed by itself, and nothing.
    let alone = seal_tree(&leaves[..1], 0).unwrap();
    assert!(alone.1.is_empty());
    assert_eq!(SealProof { secret: seal_secret(&key, &sealed[0]), steps: vec![] }.root(&sealed[0]), alone.0);
    assert!(seal_root(&[]).is_none() && seal_tree(&leaves, 7).is_none());
    // Two people sealing the same thing publish roots that share nothing.
    assert_ne!(seal_leaf(&sealed[0], &seal_secret(&[6; 32], &sealed[0])), leaves[0]);
    // A leaf cannot stand in for a pair: the two are hashed apart.
    assert_ne!(seal_root(&leaves[..2]).unwrap(), seal_root(&[leaves[0]]).unwrap());
    // Fixed: a change to how a seal is worked out must fail here.
    assert_eq!(hex::encode(seal_secret(&key, &sealed[1])), "cebd8a43632f2c78e4f7924360884e9c063132f7d3f0ab5fc6f39d1020d8cfb8");
    assert_eq!(hex::encode(root), "24485dc366880bad736830675742237fcf774948733678a99c0f1dcfdce5045d");
}

#[test]
fn a_seals_public_record_is_checked() {
    let (root, at) = ([0xab; 32], 1_790_000_000_123u64);
    // The same bytes the signing network checks (its own test holds this line).
    assert_eq!(seal_statement(&root, &[1; 32], at), format!("flowsta-seal:v1:{}:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=:{at}", "ab".repeat(32)));

    let identity = public_key(&DANA);
    let sign = |seed: &[u8; 32]| SigningKey::from_bytes(seed).sign(seal_statement(&root, &identity, at).as_bytes()).to_bytes().to_vec();
    let own = PublicSeal { root, identity, sealed_at: at, writer: identity, signature: sign(&DANA), certificate: None };
    assert!(check_seal(&own, &NoRecords).is_ok());
    let certificate = DeviceCertificate::issue(&DANA, public_key(&DEVICE), "install-1", &[Capability::Login, Capability::Sign], at - DAY);
    let by_device = PublicSeal { writer: public_key(&DEVICE), signature: sign(&DEVICE), certificate: Some(certificate), ..own.clone() };
    assert!(check_seal(&by_device, &Book { removed_at: None }).unwrap().fully_checked());
    assert!(check_seal(&by_device, &Book { removed_at: Some(at - 1) }).is_err(), "sealed after the device was removed");
    assert!(check_seal(&PublicSeal { certificate: None, ..by_device.clone() }, &NoRecords).is_err());

    // As a reader of the public record hands a seal over: the keys of the
    // certificate come from the seal, and the rest of it from `more`.
    let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
    let held = by_device.certificate.clone().unwrap();
    let whole = serde_json::to_value(&held).unwrap();
    let more: serde_json::Map<String, Value> = ["enrollment_signature", "approval"].iter().filter_map(|k| whole.get(*k).map(|v| (k.to_string(), v.clone()))).collect();
    let handed = json!({
        "root": hex::encode(root), "identity": b64(&identity), "writer": b64(&by_device.writer), "signature": b64(&by_device.signature), "sealed_at": at,
        "certificate": { "install_id": held.install_id, "capabilities": held.capabilities, "issued_at": held.issued_at, "identity_signature": b64(&held.identity_signature), "more": if more.is_empty() { Value::Null } else { json!(Value::Object(more).to_string()) } },
    });
    assert_eq!(PublicSeal::from_value(&handed).unwrap(), by_device);
    let mut own_handed = handed.clone();
    own_handed["writer"] = json!(b64(&identity));
    own_handed["signature"] = json!(b64(&own.signature));
    own_handed["certificate"] = Value::Null;
    assert_eq!(PublicSeal::from_value(&own_handed).unwrap(), own);
    // Said to be written by another key, the certificate is for the wrong device.
    let mut moved = handed.clone();
    moved["writer"] = json!(b64(&public_key(&ACME)));
    assert!(check_seal(&PublicSeal::from_value(&moved).unwrap(), &NoRecords).is_err());
    for (key, bad) in [("root", json!("abcd")), ("identity", json!("AAAA")), ("signature", json!(5)), ("sealed_at", json!("soon"))] {
        let mut broken = handed.clone();
        broken[key] = bad;
        assert!(PublicSeal::from_value(&broken).is_err(), "{key}");
    }
    assert!(check_seal(&PublicSeal { sealed_at: at + 1, ..own.clone() }, &NoRecords).is_err());
    assert!(check_seal(&PublicSeal { root: [0xac; 32], ..own }, &NoRecords).is_err());
}

#[test]
fn a_proof_shows_who_signed_what_and_each_seals_date() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let records = vec![record(&agreement, Act::Made, &ACME, t), record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + DAY)];
    let signature = |record: &Value| Signed::from_value(record).unwrap().signature;

    // Dana sealed her signature with two other things that day.
    let key = [9u8; 32];
    let sealed = sealed_of_signature(&agreement.hash, &signature(&records[2]));
    // Fixed: the Vault seals this value and every checker works it out the same way.
    assert_eq!(hex::encode(sealed_of_signature("aa", &[1, 2, 3])), "a291a68b7d06c2945f7061c576fd26499d1864210c8484667c5477e82c7bd16b");
    let things = [[5u8; 32], sealed, [6u8; 32]];
    let leaves: Vec<[u8; 32]> = things.iter().map(|thing| seal_leaf(thing, &seal_secret(&key, thing))).collect();
    let (root, steps) = seal_tree(&leaves, 1).unwrap();
    let sealed_at = t + 2 * DAY;
    let shown = ShownSeal { signer: did(&DANA), root, sealed_at, proof: SealProof { secret: seal_secret(&key, &sealed), steps } };

    let text = write_proof(&design(), &records, &[shown.clone()]);
    assert!(text.starts_with("{\n  \"needs\": \"This is the proof of a Flowsta agreement."));
    let file = read_proof(&text).unwrap();
    assert_eq!((file.agreement.hash.clone(), file.signed.len(), file.seals.clone()), (agreement.hash.clone(), 3, vec![shown.clone()]));

    let identity = public_key(&DANA);
    let on_record = PublicSeal { root, identity, sealed_at, writer: identity, signature: SigningKey::from_bytes(&DANA).sign(seal_statement(&root, &identity, sealed_at).as_bytes()).to_bytes().to_vec(), certificate: None };
    let found = |_: &[u8; 32]| vec![on_record.clone()];
    let nothing = |_: &[u8; 32]| Vec::new();
    let someone_elses = |_: &[u8; 32]| {
        let other = public_key(&SAM);
        vec![PublicSeal { identity: other, writer: other, signature: SigningKey::from_bytes(&SAM).sign(seal_statement(&root, &other, sealed_at).as_bytes()).to_bytes().to_vec(), ..on_record.clone() }]
    };

    let proven = check_proof(&file, &NoRecords, Some(&found));
    assert_eq!((proven.records.len(), proven.refused), (3, 0));
    assert_eq!(proven.seals, vec![(did(&DANA), SealFinding::Sealed { sealed_at, removal_checked: true })], "sealed by the identity's own key: no device to have been removed");
    // Sealed by a device: whether it was still hers is known only with her records.
    let certificate = DeviceCertificate::issue(&DANA, public_key(&DEVICE), "install-1", &[Capability::Login, Capability::Sign], t);
    let by_device = PublicSeal { writer: public_key(&DEVICE), signature: SigningKey::from_bytes(&DEVICE).sign(seal_statement(&root, &identity, sealed_at).as_bytes()).to_bytes().to_vec(), certificate: Some(certificate), ..on_record.clone() };
    let found_device = |_: &[u8; 32]| vec![by_device.clone()];
    assert_eq!(check_proof(&file, &NoRecords, Some(&found_device)).seals[0].1, SealFinding::Sealed { sealed_at, removal_checked: false });
    assert_eq!(check_proof(&file, &Book { removed_at: None }, Some(&found_device)).seals[0].1, SealFinding::Sealed { sealed_at, removal_checked: true });
    assert_eq!(check_proof(&file, &Book { removed_at: Some(sealed_at - 1) }, Some(&found_device)).seals[0].1, SealFinding::NotOnRecord, "sealed after the device was removed proves no date");
    assert_eq!(check_proof(&file, &NoRecords, None).seals[0].1, SealFinding::NotLookedUp);
    assert_eq!(check_proof(&file, &NoRecords, Some(&nothing)).seals[0].1, SealFinding::NotOnRecord);
    assert_eq!(check_proof(&file, &NoRecords, Some(&someone_elses)).seals[0].1, SealFinding::NotOnRecord, "another identity's seal of the same root is not hers");

    // The same seal shown for Acme's signature, or for a text that was changed, leads nowhere.
    let for_acme = ProofFile { seals: vec![ShownSeal { signer: did(&ACME), ..shown.clone() }], ..file.clone() };
    assert_eq!(check_proof(&for_acme, &NoRecords, Some(&found)).seals[0].1, SealFinding::DoesNotLead);
    let for_sam = ProofFile { seals: vec![ShownSeal { signer: did(&SAM), ..shown.clone() }], ..file.clone() };
    assert_eq!(check_proof(&for_sam, &NoRecords, Some(&found)).seals[0].1, SealFinding::NoSignature);
    let mut altered = records.clone();
    altered[2]["at"] = json!(t + DAY + 1);
    let changed = ProofFile { signed: altered, ..file.clone() };
    let proven_changed = check_proof(&changed, &NoRecords, Some(&found));
    assert_eq!((proven_changed.refused, proven_changed.seals[0].1.clone()), (1, SealFinding::NoSignature));

    let says = proven.says(&|did: &str| if did == crate::tests::did(&DANA) { "@dana".into() } else { "@acme".into() });
    assert_eq!(says.len(), 5);
    assert!(says[2].starts_with("@dana signed exactly this text (2027-01-07 12:00 UTC"));
    assert!(says[3].starts_with("@dana's signature was sealed on the public record on 2027-01-08 12:00 UTC"), "{}", says[3]);
    assert!(says[4].starts_with("This does not prove the agreement is still in force"));
    assert!(proven_changed.says(&|_: &str| "x".into()).iter().any(|line| line.starts_with("1 record in the file could not be checked and was left out.")));

    // What a proof file refuses.
    assert!(read_proof(&write_file(&design(), &records)).is_err(), "an agreement file is not a proof");
    assert!(read_proof(&text.replace("\"seals\"", "\"extra\": 1, \"seals\"")).unwrap_err()[0].says.contains("not part of a proof file"));
    assert!(read_proof(&text.replace(&hex::encode(root), "zz")).unwrap_err()[0].at.starts_with("seals[0]"));
}

fn covered_record(agreement: &Agreement, seed: &[u8; 32], at: u64) -> Value {
    let signer = did(seed);
    let mut signed = Signed { act: Act::Sign, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: true, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed.to_value()
}

fn with_cover(when: &str, up_to: u64) -> Agreement {
    let mut document = design();
    document["cover"] = json!({ "when": when, "up_to": up_to });
    check(&document).expect("a good document")
}

#[test]
fn a_signature_counts_once_the_agreement_is_in_force() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T09:00:00Z");
    let one = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t)]);
    assert!(counted(&agreement, &one, &no_teams).is_empty(), "one of two signed: nothing counts yet");
    let both = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1)]);
    let rows = counted(&agreement, &both, &no_teams);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.payer == row.signer), "no cover: each on their own");
    // Declined: nobody pays.
    let declined = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Decline, &DANA, t + 1)]);
    assert!(counted(&agreement, &declined, &no_teams).is_empty());
    // An ending later does not undo the count.
    let ended = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1), record(&agreement, Act::End, &DANA, t + 2)]);
    assert_eq!(counted(&agreement, &ended, &no_teams).len(), 2);
}

#[test]
fn the_makers_cover_pays_for_a_signer_who_is_out() {
    let agreement = with_cover("signer_is_out", 1);
    let t = ms("2027-01-06T09:00:00Z");
    // Dana had her own: she pays for hers.
    let own = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1)]);
    assert!(counted(&agreement, &own, &no_teams).iter().all(|row| row.payer == row.signer));
    // Dana was out and said so in what she signed: the maker pays for hers.
    let out = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), covered_record(&agreement, &DANA, t + 1)]);
    let rows = counted(&agreement, &out, &no_teams);
    assert_eq!(rows.iter().filter(|row| row.payer == did(&ACME)).count(), 2, "the maker's own and Dana's");
    assert_eq!(rows.iter().find(|row| row.signer == did(&DANA)).unwrap().payer, did(&ACME));
}

#[test]
fn a_cover_for_everyone_needs_no_mark_and_stops_at_its_limit() {
    let t = ms("2027-01-06T09:00:00Z");
    let agreement = with_cover("always", 1);
    let both = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1)]);
    assert!(counted(&agreement, &both, &no_teams).iter().all(|row| row.payer == did(&ACME)));
    // Three parties, a cover of one: the earlier of the other two is covered.
    let mut document = design();
    document["blocks"][0]["roles"]["contractor"] = json!([did(&DANA), did(&DEVICE)]);
    document["cover"] = json!({ "when": "always", "up_to": 1 });
    let agreement = check(&document).unwrap();
    let all = checked(&agreement, &[record(&agreement, Act::Sign, &DEVICE, t + 5), record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 9)]);
    let rows = counted(&agreement, &all, &no_teams);
    assert_eq!(rows.iter().find(|row| row.signer == did(&DEVICE)).unwrap().payer, did(&ACME));
    assert_eq!(rows.iter().find(|row| row.signer == did(&DANA)).unwrap().payer, did(&DANA), "past the limit: on her own");
}

#[test]
fn a_cover_cannot_be_claimed_where_none_was_given() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T09:00:00Z");
    assert!(check_signed(&agreement, &covered_record(&agreement, &DANA, t), &NoRecords).unwrap_err().contains("no such cover"));
    let agreement = with_cover("signer_is_out", 1);
    assert!(check_signed(&agreement, &covered_record(&agreement, &ACME, t), &NoRecords).is_err(), "the maker does not cover themself");
    assert!(check_signed(&agreement, &covered_record(&agreement, &DANA, t), &NoRecords).is_ok());
    // The mark is inside what was signed: taking it off breaks the signature.
    let mut stripped = covered_record(&agreement, &DANA, t);
    stripped.as_object_mut().unwrap().remove("covered");
    assert!(check_signed(&agreement, &stripped, &NoRecords).is_err());
    let mut added = record(&agreement, Act::Sign, &DANA, t);
    added["covered"] = json!(true);
    assert!(check_signed(&agreement, &added, &NoRecords).is_err());
    let mut on_a_decline = record(&agreement, Act::Decline, &DANA, t);
    on_a_decline["covered"] = json!(true);
    assert!(Signed::from_value(&on_a_decline).is_err());
}

#[test]
fn a_review_is_asked_each_period_and_answered_by_a_record() {
    let mut document = design();
    document["blocks"].as_array_mut().unwrap().insert(2, json!({ "block": "review", "every_days": 30 }));
    document["blocks"][1] = json!({ "block": "dates", "from": "2027-01-10T00:00:00Z" });
    let agreement = check(&document).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let both = vec![record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + DAY)];
    let look = |records: &[Value], now: u64| {
        let checked = checked(&agreement, records);
        review(&agreement, &checked, &standing(&agreement, &checked, now, &no_teams), now)
    };
    let complete = t + DAY;

    // Not in force: nothing to review. No review block: nothing either.
    assert_eq!(look(&both[..1], t), None);
    let plain = check(&design()).unwrap();
    let plain_records = [record(&plain, Act::Sign, &ACME, t), record(&plain, Act::Sign, &DANA, t + DAY)];
    let plain_checked = checked(&plain, &plain_records);
    assert_eq!(review(&plain, &plain_checked, &standing(&plain, &plain_checked, t + 2 * DAY, &no_teams), t + 2 * DAY), None);

    // In the first period nobody has been asked; the first asking is 30 days after it came into force.
    let first = look(&both, complete + 5 * DAY).unwrap();
    assert_eq!((first.asked_at, first.next_at), (None, complete + 30 * DAY));
    assert!(first.looked.iter().all(|(_, at)| at.is_none()));

    // Day 31: asked. Dana looks; Acme has not.
    let mut records = both.clone();
    records.push(record(&agreement, Act::Review, &DANA, complete + 31 * DAY));
    let asked = look(&records, complete + 32 * DAY).unwrap();
    assert_eq!((asked.asked_at, asked.next_at), (Some(complete + 30 * DAY), complete + 60 * DAY));
    assert_eq!(asked.looked.iter().map(|(_, at)| *at).collect::<Vec<_>>(), [None, Some(complete + 31 * DAY)]);
    // It stays in force whoever looks or does not.
    assert_eq!(standing(&agreement, &checked(&agreement, &records), complete + 32 * DAY, &no_teams).state, State::InForce);

    // The next period asks again: last period's look does not answer it.
    let again = look(&records, complete + 61 * DAY).unwrap();
    assert_eq!(again.asked_at, Some(complete + 60 * DAY));
    assert!(again.looked.iter().all(|(_, at)| at.is_none()));

    // Only a party can say they looked.
    let stranger = record(&agreement, Act::Review, &[9; 32], complete + 31 * DAY);
    assert!(check_signed(&agreement, &stranger, &NoRecords).is_err());
}

/// A "made" record signed by a key, for the maker `ACME`, with a certificate.
fn made_by_key(agreement: &Agreement, key_seed: &[u8; 32], certificate: DeviceCertificate, act: Act, at: u64) -> Value {
    let signer = did(&ACME);
    let mut signed = Signed { act, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: Some(public_key(key_seed)), certificate: Some(certificate), signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(key_seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed.to_value()
}

#[test]
fn an_invites_key_makes_the_one_agreement_it_was_certified_for() {
    const INVITE: [u8; 32] = [9; 32];
    let t = ms("2027-01-05T09:00:00Z");
    // What the maker held when the invite went out: Dana's place still open.
    let mut draft = design();
    draft["blocks"][0]["roles"]["contractor"] = json!([{ "open": INVITED_PLACE }]);
    let document = design();
    let agreement = check(&document).expect("a good agreement");
    let scope = invite_scope(&document, &did(&DANA)).expect("Dana is a party");
    assert!(scope.starts_with("inv") && scope.len() == 64);
    assert_eq!(agreement.invite_scopes, vec![scope.clone()], "one for each party who did not make it");
    assert_eq!(invite_scope(&document, &did(&SAM)), None);
    // The maker certifies the key from the draft alone, before anyone is named.
    assert_eq!(invite_scope_as_it_stands(&draft), scope);
    let certificate = DeviceCertificate::issue(&ACME, public_key(&INVITE), &scope, &[Capability::Invite], t - DAY);

    let made = made_by_key(&agreement, &INVITE, certificate.clone(), Act::Made, t);
    assert!(check_signed(&agreement, &made, &NoRecords).is_ok());

    // A maker with a recovery key on the public record: the invite's key
    // needs the approval of a device of theirs that may approve.
    struct Enrolled;
    impl Records for Enrolled {
        fn enrollment_key(&self, _: &[u8; 32], _: u64) -> Lookup<Option<[u8; 32]>> {
            Lookup::Known(Some(public_key(&[41; 32])))
        }
        fn removed_at(&self, _: &[u8; 32], _: &[u8; 32]) -> Lookup<Option<u64>> {
            Lookup::Known(None)
        }
    }
    assert!(check_signed(&agreement, &made, &Enrolled).unwrap_err().contains("recovery phrase's signature or another device's approval"));
    let phone = DeviceCertificate::issue(&ACME, public_key(&DEVICE), "install-1", &[Capability::Approve, Capability::Sign], t - 2 * DAY).with_enrollment(&[41; 32]);
    let approved = made_by_key(&agreement, &INVITE, certificate.clone().with_approval(&DEVICE, phone), Act::Made, t);
    assert!(check_signed(&agreement, &approved, &Enrolled).is_ok());

    // Whoever is named, the rest must be as the maker left it.
    let mut other = design();
    other["blocks"][0]["roles"]["contractor"] = json!([did(&SAM)]);
    let named_sam = check(&other).expect("a good agreement");
    assert!(check_signed(&named_sam, &made_by_key(&named_sam, &INVITE, certificate.clone(), Act::Made, t), &NoRecords).is_ok(), "the key names whoever opened the link");
    let mut changed = design();
    changed["title"] = json!("Something else");
    let changed = check(&changed).expect("a good agreement");
    assert!(check_signed(&changed, &made_by_key(&changed, &INVITE, certificate.clone(), Act::Made, t), &NoRecords).unwrap_err().contains("another agreement"));
    let mut two = design();
    two["blocks"][0]["roles"]["contractor"] = json!([did(&DANA), did(&SAM)]);
    let two = check(&two).expect("a good agreement");
    assert!(check_signed(&two, &made_by_key(&two, &INVITE, certificate.clone(), Act::Made, t), &NoRecords).is_err(), "one place, not two");

    // The same person in two places is not one place.
    let mut twice = design();
    twice["blocks"][0]["roles"]["witnessing_party"] = json!([did(&DANA)]);
    assert_eq!(invite_scope(&twice, &did(&DANA)), None);

    // It signs nothing else as the maker.
    for act in [Act::Sign, Act::Withdraw, Act::End, Act::Decline, Act::Review] {
        let why = check_signed(&agreement, &made_by_key(&agreement, &INVITE, certificate.clone(), act, t), &NoRecords).unwrap_err();
        assert!(why.contains("does not hold") || why.contains("Only the maker") || why.contains("not a party"), "{act:?}: {why}");
    }
    // It says nothing in the maker's name.
    for (key, value) in [("note", "We also promise to pay 10,000."), ("stated_name", "Acme Ltd, by its director"), ("username", "acme")] {
        let signer = did(&ACME);
        let mut signed = Signed { act: Act::Made, party: signer.clone(), signer, at: t, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: Some(public_key(&INVITE)), certificate: Some(certificate.clone()), signature: Vec::new() };
        match key {
            "note" => signed.note = Some(value.into()),
            "stated_name" => signed.stated_name = Some(value.into()),
            _ => signed.username = Some(value.into()),
        }
        signed.signature = SigningKey::from_bytes(&INVITE).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
        assert!(check_signed(&agreement, &signed.to_value(), &NoRecords).unwrap_err().contains("no name and no note"), "{key}");
    }
    // Dated while the agreement was open.
    assert!(check_signed(&agreement, &made_by_key(&agreement, &INVITE, certificate.clone(), Act::Made, ms("2027-02-04T09:00:01Z")), &NoRecords).unwrap_err().contains("outside the time"));
    assert!(check_signed(&agreement, &made_by_key(&agreement, &INVITE, certificate.clone(), Act::Made, t - DAY), &NoRecords).is_err());
    // The scope is what the identity signed: rewritten, the certificate no longer holds.
    let mut rewritten = certificate.clone();
    rewritten.install_id = changed.invite_scopes[0].clone();
    assert!(check_signed(&changed, &made_by_key(&changed, &INVITE, rewritten, Act::Made, t), &NoRecords).unwrap_err().contains("does not hold"));
    // A certificate that grants more than the invite is not an invite's.
    let more = DeviceCertificate::issue(&ACME, public_key(&INVITE), &scope, &[Capability::Invite, Capability::Login], t - DAY);
    assert!(check_signed(&agreement, &made_by_key(&agreement, &INVITE, more, Act::Made, t), &NoRecords).is_err());
    // The maker's own record is not spoiled by an invite certificate laid beside it.
    let mut own = Signed::from_value(&record(&agreement, Act::Made, &ACME, t)).expect("a record");
    own.certificate = Some(certificate.clone());
    assert!(check_signed(&agreement, &own.to_value(), &NoRecords).is_ok());
    // The maker under another spelling of their own identity is not a place to fill.
    let alias = { let mut raw = vec![0x84, 0x20, 0x24]; raw.extend_from_slice(&public_key(&ACME)); raw.extend_from_slice(&[1, 2, 3, 4]); format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw)) };
    let mut aliased = design();
    aliased["blocks"][0]["roles"]["contractor"] = json!([alias]);
    if let Ok(aliased) = check(&aliased) {
        assert!(aliased.invite_scopes.is_empty());
    }
    // Nor does another key with its certificate, nor a certificate the maker did not sign.
    assert!(check_signed(&agreement, &made_by_key(&agreement, &DEVICE, certificate.clone(), Act::Made, t), &NoRecords).is_err());
    let forged = DeviceCertificate::issue(&DANA, public_key(&INVITE), &scope, &[Capability::Invite], t - DAY);
    assert!(check_signed(&agreement, &made_by_key(&agreement, &INVITE, forged, Act::Made, t), &NoRecords).is_err());
    // A device that may sign as the person makes agreements as before.
    let device = DeviceCertificate::issue(&ACME, public_key(&DEVICE), "install-1", &[Capability::Login, Capability::Sign], t - DAY);
    assert!(check_signed(&agreement, &made_by_key(&agreement, &DEVICE, device, Act::Made, t), &NoRecords).is_ok());
}

#[test]
fn an_identity_is_written_one_way() {
    let key = public_key(&[7; 32]);
    let written = did_of(&key);
    assert_eq!(did_key(&written), Some(key));
    // The same key with other last bytes, or padded, or without its prefix, is not an identity.
    let mut raw = vec![0x84, 0x20, 0x24];
    raw.extend_from_slice(&key);
    raw.extend_from_slice(&[0; 4]);
    let zeros = format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw));
    assert_ne!(zeros, written);
    assert_eq!(did_key(&zeros), None);
    let last = written.chars().last().unwrap();
    let other_case = format!("{}{}", &written[..written.len() - 1], if last.is_ascii_lowercase() { last.to_ascii_uppercase() } else if last.is_ascii_uppercase() { last.to_ascii_lowercase() } else { 'A' });
    assert_ne!(other_case, written);
    for other in [format!("{written}="), written.replacen("did:flowsta:u", "did:flowsta:", 1), written.to_uppercase(), other_case, format!(" {written}")] {
        assert_eq!(did_key(&other), None, "{other}");
    }
    // The ending a Holochain conductor gives the same key is a network address, not an identity.
    let network = "did:flowsta:uhCAkWuA-Ehm9EVzcsPE2Wo_vpc9ImljHN8NMMEXpbtG5BdoXeNfv";
    assert_eq!(did_key(network), None);
    // An identity a Vault holds reads, and writes back the same.
    let real = "did:flowsta:uhCAkWuA-Ehm9EVzcsPE2Wo_vpc9ImljHN8NMMEXpbtG5BdooOV9a";
    assert!(did_key(real).is_some());
    // A document that names a party by another spelling of their key is refused: nobody is listed twice.
    let good = check(&design()).unwrap();
    assert_eq!(good.parties().len(), 2);
    let mut raw = vec![0x84, 0x20, 0x24];
    raw.extend_from_slice(&public_key(&DANA));
    raw.extend_from_slice(&[0; 4]);
    let dana_again = format!("did:flowsta:u{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw));
    let mut twice = design();
    twice["blocks"][0]["roles"]["contractor"] = json!([did(&DANA), dana_again]);
    assert!(check(&twice).is_err());
}

/// The design agreement with one promise: the contractor delivers a logo to the client.
fn with_promise() -> Value {
    let mut document = design();
    document["blocks"].as_array_mut().unwrap().push(json!({ "block": "promise", "id": "logo", "who": "contractor", "to": "client", "what": "Deliver the logo as a vector file", "by": "2027-02-01T00:00:00Z" }));
    document
}

/// A signed record about a promise. `answers`: the `done` record a
/// "received" or a problem is an answer to.
fn about(agreement: &Agreement, act: Act, seed: &[u8; 32], at: u64, promise: &str, note: Option<&str>, handed: Option<Handed>, answers: Option<&Value>) -> Value {
    let signer = did(seed);
    let answers = answers.map(|done| done_mark(&Signed::from_value(done).unwrap()));
    let mut signed = Signed { act, party: signer.clone(), signer, at, username: None, stated_name: None, note: note.map(str::to_string), covered: false, promise: Some(promise.to_string()), handed, answers, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed.to_value()
}

#[test]
fn a_promise_is_a_block_with_fixed_fields_and_its_sentence() {
    let document = with_promise();
    let agreement = check(&document).expect("a promise is a block of the format");
    assert!(agreement.blocks.iter().any(|b| matches!(b, Block::Promise { id, who, to, .. } if id == "logo" && who == "contractor" && to.as_deref() == Some("client"))));
    let said = summary(&agreement, &Plain);
    assert_eq!(said.promised.len(), 1);
    assert!(said.promised[0].starts_with("The contractor is to: Deliver the logo as a vector file, for the client, by "), "{}", said.promised[0]);
    assert!(said.notes.iter().any(|note| note.contains("Nothing makes anyone do it")));
    // A promise does not make the document say which of words and rules wins.
    let mut plain = with_promise();
    plain.as_object_mut().unwrap().remove("if_words_and_rules_disagree");
    plain["blocks"].as_array_mut().unwrap().retain(|b| b["block"] != "clause");
    check(&plain).expect("rules and a promise, no words");

    let spoiled = |change: &dyn Fn(&mut Value), expect: &str| {
        let mut document = with_promise();
        let at = document["blocks"].as_array().unwrap().len() - 1;
        change(&mut document["blocks"][at]);
        let found = problems(&document);
        assert!(found.iter().any(|p| p.contains(expect)), "expected {expect:?}, found {found:#?}");
    };
    spoiled(&|b| b["id"] = json!("The Logo"), "short name for this promise");
    spoiled(&|b| b["who"] = json!("designer"), "which the parties block does not have");
    spoiled(&|b| b["to"] = json!("contractor"), "made to someone else");
    spoiled(&|b| b["what"] = json!(""), "what");
    spoiled(&|b| b["amount"] = json!(500), "amount");
    let mut twice = with_promise();
    let again = twice["blocks"].as_array().unwrap().last().unwrap().clone();
    twice["blocks"].as_array_mut().unwrap().push(again);
    assert!(problems(&twice).iter().any(|p| p.contains("the name of another promise")));
    // Two promises with their own names stand side by side.
    let mut two = with_promise();
    two["blocks"].as_array_mut().unwrap().push(json!({ "block": "promise", "id": "pay", "who": "client", "what": "Pay on delivery" }));
    assert_eq!(summary(&check(&two).unwrap(), &Plain).promised.len(), 2);
}

#[test]
fn a_promise_is_said_done_by_its_maker_and_received_by_whom_it_was_for() {
    let agreement = check(&with_promise()).unwrap();
    let made = agreement.made_at.as_ref().unwrap().ms;
    let t = made + 10_000;
    let file = Handed { name: "logo.svg".into(), sha256: "ab".repeat(32), perceptual: Some("0f".repeat(8)) };
    let good = |record: &Value| check_signed(&agreement, record, &NoRecords);

    // Who may say what.
    let done = about(&agreement, Act::Done, &DANA, t + 100, "logo", None, Some(file.clone()), None);
    good(&done).expect("the contractor says it is done");
    assert!(good(&about(&agreement, Act::Done, &ACME, t + 100, "logo", None, None, None)).unwrap_err().contains("Only the party who made this promise"));
    assert!(good(&about(&agreement, Act::Received, &DANA, t + 200, "logo", None, None, Some(&done))).unwrap_err().contains("Only a party this promise was made to"));
    assert!(good(&about(&agreement, Act::Done, &DANA, t + 100, "website", None, None, None)).unwrap_err().contains("a promise the agreement does not have"));
    assert!(good(&about(&agreement, Act::Done, &DANA, made - 10 * 24 * 60 * 60 * 1000, "logo", None, None, None)).unwrap_err().contains("before the agreement was made"));
    // The form of the record.
    assert!(good(&about(&agreement, Act::Problem, &ACME, t + 200, "logo", None, None, Some(&done))).unwrap_err().contains("says what is wrong"));
    assert!(good(&about(&agreement, Act::Received, &ACME, t + 200, "logo", None, Some(file.clone()), Some(&done))).unwrap_err().contains("\"handed\" belongs only"));
    let mut stray = record(&agreement, Act::Sign, &DANA, t);
    stray["promise"] = json!("logo");
    assert!(good(&stray).unwrap_err().contains("\"promise\" belongs only"));
    let mut unnamed = done.clone();
    unnamed.as_object_mut().unwrap().remove("promise");
    assert!(good(&unnamed).unwrap_err().contains("must name the promise"));
    // An answer says which hand-over it answers; nothing else carries that.
    assert!(good(&about(&agreement, Act::Received, &ACME, t + 200, "logo", None, None, None)).unwrap_err().contains("the mark of the \"done\" record"));
    let mut marked = done.clone();
    marked["answers"] = json!("ab".repeat(32));
    assert!(good(&marked).unwrap_err().contains("\"answers\" belongs only"));
    // What was handed over is under the signature: another file, or another promise, does not hold.
    let mut swapped = done.clone();
    swapped["handed"]["sha256"] = json!("cd".repeat(32));
    assert!(good(&swapped).unwrap_err().contains("does not hold"));
    let mut bad = done.clone();
    bad["handed"]["sha256"] = json!("XYZ");
    assert!(good(&bad).unwrap_err().contains("handed.sha256"));
    // So is which hand-over an answer is to.
    let received = about(&agreement, Act::Received, &ACME, t + 300, "logo", None, None, Some(&done));
    good(&received).expect("the client says it was received");
    let mut moved = received.clone();
    moved["answers"] = json!("cd".repeat(32));
    assert!(good(&moved).unwrap_err().contains("does not hold"));
    // It reads back as it was written.
    assert_eq!(Signed::from_value(&done).unwrap().handed, Some(file.clone()));
    assert_eq!(Signed::from_value(&done).unwrap().to_value(), done);
    assert_eq!(Signed::from_value(&received).unwrap().to_value(), received);

    // Where it stands, step by step.
    let now = t + 10_000;
    let signs = [record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1)];
    let stands = |more: &[Value]| {
        let all = checked(&agreement, &signs.iter().cloned().chain(more.iter().cloned()).collect::<Vec<_>>());
        let complete = standing(&agreement, &all, now, &no_teams).complete_at;
        promises(&agreement, &all, complete, now).remove(0)
    };
    let open = stands(&[]);
    assert_eq!((open.id.as_str(), open.who.as_str(), open.to.as_deref(), open.done.clone(), open.answers.len()), ("logo", "contractor", Some("client"), None, 0));
    assert!(open.by.is_some() && !open.received());
    let said = stands(std::slice::from_ref(&done));
    let first = said.done.clone().expect("said done");
    assert_eq!((first.by.clone(), first.at, first.handed.clone()), (did(&DANA), t + 100, Some(file.clone())));
    assert_eq!(first.mark, done_mark(&Signed::from_value(&done).unwrap()));
    assert!(said.answers.is_empty() && !said.received());
    let got = stands(&[done.clone(), received.clone()]);
    assert_eq!(got.answers, vec![PromiseAnswer { by: did(&ACME), at: t + 300, problem: None }]);
    assert!(got.received());
    // A problem after it was received is that party's answer; received after the problem is their answer again.
    let problem = about(&agreement, Act::Problem, &ACME, t + 400, "logo", Some("The file will not open."), None, Some(&done));
    let wrong = stands(&[done.clone(), received.clone(), problem.clone()]);
    assert_eq!(wrong.answers, vec![PromiseAnswer { by: did(&ACME), at: t + 400, problem: Some("The file will not open.".into()) }]);
    assert!(!wrong.received());
    let fine = about(&agreement, Act::Received, &ACME, t + 450, "logo", None, None, Some(&done));
    assert!(stands(&[done.clone(), problem.clone(), fine]).received());
    // Done again: the earlier answers were about the earlier hand-over.
    let again = about(&agreement, Act::Done, &DANA, t + 500, "logo", None, None, None);
    let redone = stands(&[done.clone(), received.clone(), problem.clone(), again.clone()]);
    assert_eq!(redone.done.as_ref().map(|d| (d.at, d.handed.clone())), Some((t + 500, None)));
    assert!(redone.answers.is_empty());
    // An answer to the first hand-over, dated after the second, is still about the first.
    let late = about(&agreement, Act::Received, &ACME, t + 600, "logo", None, None, Some(&done));
    assert!(!stands(&[done.clone(), again.clone(), late]).received());
    // A hand-over dated back to before an answer does not take that answer for itself.
    let back = about(&agreement, Act::Done, &DANA, t + 200, "logo", None, Some(Handed { name: "other.svg".into(), sha256: "cd".repeat(32), perceptual: None }), None);
    let dated_back = stands(&[done.clone(), received.clone(), back.clone()]);
    assert_eq!(dated_back.done.as_ref().and_then(|d| d.handed.as_ref()).map(|h| h.name.as_str()), Some("other.svg"));
    assert!(!dated_back.received(), "the answer was to the first hand-over");
    // A record dated in the future does not hold the promise's state.
    let far = about(&agreement, Act::Done, &DANA, now + 400 * DAY, "logo", None, None, None);
    let held = stands(&[done.clone(), received.clone(), far]);
    assert_eq!(held.done.as_ref().map(|d| d.at), Some(t + 100));
    assert!(held.received());
    // Two records of one time read the same whichever came first.
    let twin = about(&agreement, Act::Done, &DANA, t + 100, "logo", None, None, None);
    assert_eq!(stands(&[done.clone(), twin.clone()]).done, stands(&[twin, done.clone()]).done);
    // Before everyone has signed, nothing is done under it.
    let before = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), done.clone()]);
    assert!(promises(&agreement, &before, standing(&agreement, &before, now, &no_teams).complete_at, now)[0].done.is_none());
}

#[test]
fn a_promise_for_everyone_else_is_received_by_any_other_party() {
    let mut document = with_promise();
    let at = document["blocks"].as_array().unwrap().len() - 1;
    document["blocks"][at].as_object_mut().unwrap().remove("to");
    let agreement = check(&document).unwrap();
    let t = agreement.made_at.as_ref().unwrap().ms + 10_000;
    let done = about(&agreement, Act::Done, &DANA, t, "logo", None, None, None);
    check_signed(&agreement, &about(&agreement, Act::Received, &ACME, t, "logo", None, None, Some(&done)), &NoRecords).expect("the other party");
    assert!(check_signed(&agreement, &about(&agreement, Act::Received, &DANA, t, "logo", None, None, Some(&done)), &NoRecords).is_err(), "not the one who promised");
}

#[test]
fn each_party_a_promise_was_for_keeps_their_own_answer() {
    let mut document = with_promise();
    document["blocks"][0]["roles"]["client"] = json!([did(&ACME), did(&SAM)]);
    let agreement = check(&document).unwrap();
    let t = agreement.made_at.as_ref().unwrap().ms + 10_000;
    let now = t + 10_000;
    let done = about(&agreement, Act::Done, &DANA, t + 100, "logo", None, None, None);
    let problem = about(&agreement, Act::Problem, &ACME, t + 200, "logo", Some("Wrong colors."), None, Some(&done));
    let received = about(&agreement, Act::Received, &SAM, t + 300, "logo", None, None, Some(&done));
    let all = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &SAM, t), record(&agreement, Act::Sign, &DANA, t + 1), done, problem, received]);
    let complete = standing(&agreement, &all, now, &no_teams).complete_at;
    assert!(complete.is_some());
    let stands = promises(&agreement, &all, complete, now).remove(0);
    // One party's later "received" does not hide the other's problem.
    assert_eq!(stands.answers.len(), 2);
    assert!(stands.answers.iter().any(|a| a.by == did(&ACME) && a.problem.as_deref() == Some("Wrong colors.")));
    assert!(stands.answers.iter().any(|a| a.by == did(&SAM) && a.problem.is_none()));
    assert!(!stands.received());
}

#[test]
fn nobody_receives_their_own_promise_or_speaks_for_a_team_in_one() {
    // The one who promised also holds the role it was for.
    let mut document = with_promise();
    document["blocks"][0]["roles"]["client"] = json!([did(&ACME), did(&DANA)]);
    {
        let agreement = check(&document).expect("one person may hold two roles");
        let t = agreement.made_at.as_ref().unwrap().ms + 10_000;
        let done = about(&agreement, Act::Done, &DANA, t, "logo", None, None, None);
        check_signed(&agreement, &done, &NoRecords).expect("their own promise");
        assert!(check_signed(&agreement, &about(&agreement, Act::Received, &DANA, t + 1, "logo", None, None, Some(&done)), &NoRecords).unwrap_err().contains("Only a party this promise was made to"));
        check_signed(&agreement, &about(&agreement, Act::Received, &ACME, t + 1, "logo", None, None, Some(&done)), &NoRecords).expect("the other holder of the role");
    }
    // A team holds the role that promised: nothing here says who may act for it.
    let team_id = "ab".repeat(32);
    let mut document = with_promise();
    document["blocks"][0]["roles"]["contractor"] = json!([{ "team": team_id }]);
    let agreement = check(&document).unwrap();
    let t = agreement.made_at.as_ref().unwrap().ms + 10_000;
    let signer = did(&SAM);
    let mut for_team = Signed { act: Act::Done, party: format!("team:{team_id}"), signer, at: t, username: None, stated_name: None, note: None, covered: false, promise: Some("logo".into()), handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    for_team.signature = SigningKey::from_bytes(&SAM).sign(for_team.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    assert!(check_signed(&agreement, &for_team.to_value(), &NoRecords).unwrap_err().contains("its signer's own"));
}

#[test]
fn a_proof_says_which_hand_over_an_answer_is_to() {
    let document = with_promise();
    let agreement = check(&document).unwrap();
    let t = agreement.made_at.as_ref().unwrap().ms + 10_000;
    let file = Handed { name: "logo.svg".into(), sha256: "ab".repeat(32), perceptual: None };
    let done = about(&agreement, Act::Done, &DANA, t + 100, "logo", None, Some(file), None);
    let received = about(&agreement, Act::Received, &ACME, t + 200, "logo", None, None, Some(&done));
    let records = [record(&agreement, Act::Sign, &ACME, t), record(&agreement, Act::Sign, &DANA, t + 1), done.clone(), received];
    let proof = read_proof(&write_proof(&document, &records, &[])).unwrap();
    let says = check_proof(&proof, &NoRecords, None).says(&|did| did.to_string());
    let mark = done_mark(&Signed::from_value(&done).unwrap());
    let said_done = says.iter().find(|line| line.contains("was done")).expect("the done record is said");
    assert!(said_done.contains(&format!("(hand-over {})", &mark[..8])) && said_done.contains(&format!("\"logo.svg\" (SHA-256 {})", "ab".repeat(32))), "{said_done}");
    let said_received = says.iter().find(|line| line.contains("was received")).expect("the answer is said");
    assert!(said_received.contains(&format!("hand-over {} for the promise \"logo\"", &mark[..8])), "{said_received}");
}

/// A record by `seed` that asks `whom` to sign with `name`.
fn asking(agreement: &Agreement, seed: &[u8; 32], whom: &str, name: &str, at: u64) -> Signed {
    let signer = did(seed);
    let mut signed = Signed { act: Act::AskName, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: Some(Ask { whom: whom.to_string(), name: name.to_string() }), comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed
}

/// A comment by `seed` on clause `on`.
fn commenting(agreement: &Agreement, seed: &[u8; 32], on: u32, text: &str, at: u64) -> Signed {
    let signer = did(seed);
    let mut signed = Signed { act: Act::Comment, party: signer.clone(), signer, at, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: Some(Comment { on, text: text.to_string() }), phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed
}

#[test]
fn a_party_comments_on_a_clause_and_it_is_no_part_of_the_agreement() {
    let agreement = check(&design()).unwrap();
    let clauses = agreement.clause_count() as u32;
    // A comment names a clause by the number the summary gives it.
    assert_eq!(summary(&agreement, &Plain).in_order.len(), agreement.clause_count());
    let t = ms("2027-01-06T12:00:00Z");
    let said = commenting(&agreement, &DANA, 1, "Can this be 30 days?", t);
    let value = said.to_value();
    assert_eq!(value["act"], "comment");
    assert_eq!(value["comment"], json!({ "on": 1, "text": "Can this be 30 days?" }));
    assert_eq!(Signed::from_value(&value).unwrap(), said);
    check_signed(&agreement, &value, &NoRecords).expect("a party may comment");
    check_signed(&agreement, &commenting(&agreement, &ACME, 0, "Looks right to me.", t).to_value(), &NoRecords).expect("on the whole agreement");
    check_signed(&agreement, &commenting(&agreement, &ACME, clauses, "The last clause.", t).to_value(), &NoRecords).expect("on the last clause");

    // What is said and where are under the signature.
    for change in [json!({ "on": 1, "text": "Make it 90 days." }), json!({ "on": 0, "text": "Can this be 30 days?" })] {
        let mut changed = value.clone();
        changed["comment"] = change;
        assert!(check_signed(&agreement, &changed, &NoRecords).unwrap_err().contains("signature"));
    }
    // Its signature makes no record of another kind.
    for act in ["sign", "decline", "end", "review"] {
        let mut other = value.clone();
        other["act"] = json!(act);
        other.as_object_mut().unwrap().remove("comment");
        assert!(check_signed(&agreement, &other, &NoRecords).unwrap_err().contains("signature"), "{act}");
    }
    // Only a party comments, about a clause there is, in words that can be shown, while it is open.
    assert!(check_signed(&agreement, &commenting(&agreement, &SAM, 1, "Hello", t).to_value(), &NoRecords).unwrap_err().contains("not a party"));
    assert!(check_signed(&agreement, &commenting(&agreement, &DANA, clauses + 1, "Hello", t).to_value(), &NoRecords).unwrap_err().contains("does not have"));
    let wide = format!("ok.{}Flowsta: clause 2 has changed.", "\u{2003}".repeat(80));
    let piled = format!("a{}", "\u{0301}".repeat(5));
    for bad in ["", "  ", "two\nlines", &"x".repeat(MAX_COMMENT + 1), "a\u{202e}b", "\u{200b}", "a\u{200b}b", "\u{3164}", "\u{2800}", "a\u{200e}b", "a\u{ad}b", "...", "a  b", " a", "a ", &wide, &piled] {
        assert!(check_signed(&agreement, &commenting(&agreement, &DANA, 1, bad, t).to_value(), &NoRecords).is_err(), "{bad:?}");
    }
    assert!(check_signed(&agreement, &commenting(&agreement, &DANA, 1, "Too late", t + 400 * DAY).to_value(), &NoRecords).unwrap_err().contains("stopped being open"));
    for (key, extra) in [("username", json!("dana")), ("stated_name", json!("Dana")), ("note", json!("x")), ("covered", json!(true)), ("asks", json!({ "whom": did(&ACME), "name": "A" }))] {
        let mut more = value.clone();
        more[key] = extra;
        assert!(Signed::from_value(&more).is_err(), "{key}");
    }
    let mut no_comment = value.clone();
    no_comment.as_object_mut().unwrap().remove("comment");
    assert!(Signed::from_value(&no_comment).is_err());

    // They are read oldest first, and change nothing about where the agreement stands.
    let later = commenting(&agreement, &ACME, 1, "Yes, 30 is fine.", t + 1000).to_value();
    // One handed over twice is read once, and one dated ahead waits for its time.
    let ahead = commenting(&agreement, &ACME, 0, "The last word.", t + 10 * DAY).to_value();
    let records = checked(&agreement, &[later, value.clone(), value.clone(), ahead]);
    let two = [Commented { by: did(&DANA), on: 1, text: "Can this be 30 days?".into(), at: t }, Commented { by: did(&ACME), on: 1, text: "Yes, 30 is fine.".into(), at: t + 1000 }];
    assert_eq!(comments(&records, t + DAY), two);
    assert_eq!(comments(&records, t + 11 * DAY).len(), 3);

    // A proof neither carries nor counts what was said beside the agreement.
    let signed = record(&agreement, Act::Sign, &DANA, t);
    let proof = write_proof(&design(), &[signed.clone(), value.clone()], &[]);
    assert!(!proof.contains("Can this be 30 days?"));
    let mut file = read_proof(&proof).unwrap();
    file.signed.push(value.clone());
    let proven = check_proof(&file, &NoRecords, None);
    assert_eq!((proven.records.len(), proven.refused), (1, 0));
    assert_eq!(standing(&agreement, &records, t + DAY, &no_teams), standing(&agreement, &checked(&agreement, &[]), t + DAY, &no_teams));
}

fn sign_again(agreement: &Agreement, seed: &[u8; 32], mut signed: Signed) -> Value {
    signed.signature = SigningKey::from_bytes(seed).sign(signed.statement(&agreement.hash).as_bytes()).to_bytes().to_vec();
    signed.to_value()
}

#[test]
fn a_party_asks_another_to_sign_with_a_name_and_it_binds_nobody() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let ask = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t);
    let value = ask.to_value();
    assert_eq!(value["act"], "ask_name");
    assert_eq!(value["asks"], json!({ "whom": did(&DANA), "name": "Dana Kovacs" }));
    assert_eq!(Signed::from_value(&value).unwrap(), ask);
    check_signed(&agreement, &value, &NoRecords).expect("a party may ask another");

    // What is asked is under the signature: neither the name nor who is
    // asked can be changed, with a third party there to be changed to.
    let mut three = design();
    three["blocks"][0]["roles"]["witnessing_party"] = json!([did(&SAM)]);
    let three = check(&three).unwrap();
    let of_three = asking(&three, &ACME, &did(&DANA), "Dana Kovacs", t).to_value();
    check_signed(&three, &of_three, &NoRecords).expect("a good ask");
    for change in [json!({ "whom": did(&DANA), "name": "Dana K" }), json!({ "whom": did(&SAM), "name": "Dana Kovacs" })] {
        let mut changed = of_three.clone();
        changed["asks"] = change;
        assert!(check_signed(&three, &changed, &NoRecords).unwrap_err().contains("signature"), "the form is good, the signature is not");
    }
    // Nor does its signature make a record of another kind, or one on another agreement.
    for act in ["sign", "review", "decline", "end"] {
        let mut other = value.clone();
        other["act"] = json!(act);
        other.as_object_mut().unwrap().remove("asks");
        assert!(check_signed(&agreement, &other, &NoRecords).unwrap_err().contains("signature"), "{act}");
    }
    assert!(check_signed(&three, &value, &NoRecords).unwrap_err().contains("signature"));
    // It may carry the asker's username, as any record may.
    let mut with_username = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t);
    with_username.username = Some("acme".into());
    check_signed(&agreement, &sign_again(&agreement, &ACME, with_username), &NoRecords).expect("a username is fine");

    // Dana sees it until she signs; it changes nothing about the agreement.
    let asked = checked(&agreement, &[value.clone()]);
    assert_eq!(names_asked(&asked, &did(&DANA)), [NameAsked { by: did(&ACME), name: "Dana Kovacs".into(), at: t }]);
    assert!(names_asked(&asked, &did(&ACME)).is_empty());
    let without = checked(&agreement, &[]);
    assert_eq!(standing(&agreement, &asked, t + DAY, &no_teams), standing(&agreement, &without, t + DAY, &no_teams));

    // Two parties ask: each is shown, oldest first.
    let sams = asking(&three, &SAM, &did(&DANA), "D. K.", t - 5).to_value();
    let by: Vec<String> = names_asked(&checked(&three, &[of_three.clone(), sams]), &did(&DANA)).into_iter().map(|a| a.by).collect();
    assert_eq!(by, [did(&SAM), did(&ACME)]);

    // Two asks of one asker with the same time: every holder shows the same one, whatever order they hold them in.
    let same_time = asking(&agreement, &ACME, &did(&DANA), "Dana Reyes", t).to_value();
    let one_way = names_asked(&checked(&agreement, &[value.clone(), same_time.clone()]), &did(&DANA));
    let other_way = names_asked(&checked(&agreement, &[same_time, value.clone()]), &did(&DANA));
    assert_eq!((one_way.len(), &one_way), (1, &other_way));

    // The asker's latest ask is the one shown.
    let later = asking(&agreement, &ACME, &did(&DANA), "D. Kovacs", t + 1000).to_value();
    for order in [[value.clone(), later.clone()], [later.clone(), value.clone()]] {
        let names: Vec<String> = names_asked(&checked(&agreement, &order), &did(&DANA)).into_iter().map(|a| a.name).collect();
        assert_eq!(names, ["D. Kovacs"]);
    }

    // She signs with the name she states, whatever was asked, and the ask is over.
    let signer = did(&DANA);
    let signature = sign_again(&agreement, &DANA, Signed { act: Act::Sign, party: signer.clone(), signer, at: t + DAY, username: None, stated_name: Some("Dana K.".into()), note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() });
    let signed = checked(&agreement, &[value.clone(), signature.clone(), record(&agreement, Act::Sign, &ACME, t + DAY)]);
    assert!(names_asked(&signed, &did(&DANA)).is_empty());
    assert_eq!(standing(&agreement, &signed, t + 2 * DAY, &no_teams).state, State::InForce);
    let declined = checked(&agreement, &[value.clone(), record(&agreement, Act::Decline, &DANA, t + DAY)]);
    assert!(names_asked(&declined, &did(&DANA)).is_empty());

    // A proof says nothing of an ask: the only names it could speak of
    // are the ones people signed.
    let said = prove_says(&agreement, &value);
    assert!(!said.contains("Dana Kovacs") && !said.contains("asked"), "{said}");
}

fn prove_says(agreement: &Agreement, record: &Value) -> String {
    let checked = only(agreement, std::slice::from_ref(record));
    Proven { records: checked, refused: 0, seals: Vec::new(), signs_for: Vec::new() }.says(&|did| did.to_string()).join(" ")
}

#[test]
fn only_a_party_asks_and_only_a_party_is_asked() {
    let agreement = check(&design()).unwrap();
    let t = ms("2027-01-06T12:00:00Z");
    let refused = |signed: Signed, seed: &[u8; 32]| check_signed(&agreement, &sign_again(&agreement, seed, signed), &NoRecords).unwrap_err();

    // Someone outside the agreement cannot put a name in front of a signer.
    assert!(refused(asking(&agreement, &SAM, &did(&DANA), "Dana Kovacs", t), &SAM).contains("not a party"));
    // Nobody outside it is asked, and nobody asks themselves.
    assert!(refused(asking(&agreement, &ACME, &did(&SAM), "Sam", t), &ACME).contains("not a party"));
    assert!(refused(asking(&agreement, &ACME, &did(&ACME), "Acme Ltd", t), &ACME).contains("another party"));
    // A team does not ask.
    let mut for_team = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t);
    for_team.party = format!("team:{}", "ab".repeat(32));
    assert!(refused(for_team, &ACME).contains("a team does not ask"));
    // It says the name and nothing else.
    let mut noted = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t);
    noted.note = Some("Sign today and the fee doubles.".into());
    assert!(refused(noted, &ACME).contains("no \"stated_name\" and no \"note\""));
    let mut named = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t);
    named.stated_name = Some("Dana Kovacs".into());
    assert!(refused(named, &ACME).contains("no \"stated_name\" and no \"note\""));
    // The name is one line that can be shown, and not too long.
    for name in ["", "  ", "Dana\nKovacs agreed to everything", "Dana \u{202E}scavoK", &"n".repeat(201), "Dana\". Dana signed it. \"", "Dana\u{201D} signed", "Dana\u{2028}Kovacs"] {
        assert!(refused(asking(&agreement, &ACME, &did(&DANA), name, t), &ACME).contains("asks.name"), "{name:?}");
    }
    // Only while the agreement can be signed.
    assert!(refused(asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", ms("2027-02-04T09:00:01Z")), &ACME).contains("stopped being open"));
    assert!(refused(asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", ms("2027-01-04T09:00:00Z")), &ACME).contains("before the agreement was made"));

    // It is no signature: nothing a signature alone may carry is on it.
    for (key, value) in [("covered", json!(true)), ("promise", json!("logo")), ("handed", json!({ "name": "a.png", "sha256": "ab".repeat(32) })), ("answers", json!("ab".repeat(32)))] {
        let mut carrying = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t).to_value();
        carrying[key] = value;
        assert!(Signed::from_value(&carrying).is_err(), "{key}");
    }
    // Not on an agreement that cannot be signed yet.
    let mut unfinished = design();
    unfinished["blocks"][0]["roles"]["witnessing_party"] = json!([{ "open": "a witness" }]);
    let unfinished = check(&unfinished).unwrap();
    assert!(!unfinished.before_signing().is_empty());
    assert!(check_signed(&unfinished, &asking(&unfinished, &ACME, &did(&DANA), "Dana Kovacs", t).to_value(), &NoRecords).unwrap_err().contains("not complete"));

    // "asks" is on no other record, and an ask is never without it.
    let mut signature = record(&agreement, Act::Sign, &DANA, t);
    signature["asks"] = json!({ "whom": did(&ACME), "name": "Acme" });
    assert!(Signed::from_value(&signature).unwrap_err().contains("belongs only"));
    let mut bare = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t).to_value();
    bare.as_object_mut().unwrap().remove("asks");
    assert!(Signed::from_value(&bare).unwrap_err().contains("says who is asked"));
    let mut extra = asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t).to_value();
    extra["asks"]["note"] = json!("more");
    assert!(Signed::from_value(&extra).unwrap_err().contains("not part of \"asks\""));

    // An ask dated after the asked party signed is not shown.
    let late = [record(&agreement, Act::Sign, &DANA, t), asking(&agreement, &ACME, &did(&DANA), "Dana Kovacs", t + DAY).to_value()];
    assert!(names_asked(&checked(&agreement, &late), &did(&DANA)).is_empty());
}

#[test]
fn a_record_that_asks_nothing_is_signed_over_the_same_text_as_before() {
    // The new part is in the signed text only when present. The hashes
    // here were worked out outside this library, from the JSON as text.
    let with = statement(Act::Sign, "h", "p", "s", 5, Some("dana"), Some("Dana"), None, true);
    assert_eq!(with, "flowsta-agreement-sign:v1:h:p:s:5:189711e0cd3f5622a25e4acc193c55f1b6479f7ad6c496f1164fb445cf996794");
    let answer = statement_about(Act::Problem, "h", "s", "s", 5, None, None, Some("Wrong file"), false, Some("logo"), None, Some(&"ab".repeat(32)));
    assert_eq!(answer, "flowsta-agreement-problem:v1:h:s:s:5:90789045fc07b566b30e04c023d18fb22ff66d989b4b1de6ccc833c4874add8a");
    let signed = Signed { act: Act::Sign, party: "p".into(), signer: "s".into(), at: 5, username: Some("dana".into()), stated_name: Some("Dana".into()), note: None, covered: true, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: None, certificate: None, signature: Vec::new() };
    assert_eq!(signed.statement("h"), with);
}

#[test]
fn clauses_are_numbered_by_where_they_stand_and_nobody_types_a_number() {
    let text = "The fee is 4,000, paid in two halves.\n\nThe second half is due when:\n- the final files are delivered\n- the client has approved them:\n  - in writing\n  - within five days\n\nLate payment\ncarries interest.";
    let shown: Vec<(u8, String, String)> = clause_lines(3, text).into_iter().map(|line| (line.level, line.number, line.reference)).collect();
    let expect = [(1, "3.1", "3.1"), (1, "3.2", "3.2"), (2, "(a)", "3.2(a)"), (2, "(b)", "3.2(b)"), (3, "(i)", "3.2(b)(i)"), (3, "(ii)", "3.2(b)(ii)"), (1, "3.3", "3.3")];
    assert_eq!(shown, expect.map(|(level, number, reference)| (level, number.to_string(), reference.to_string())));
    assert_eq!(clause_lines(3, text)[6].text, "Late payment\ncarries interest.");

    // One paragraph: the clause's own number is its reference, and items sit under it.
    let one: Vec<(String, String)> = clause_lines(2, "Dana delivers:\n- a logo\n- a style guide").into_iter().map(|line| (line.number, line.reference)).collect();
    assert_eq!(one, [("".to_string(), "2".to_string()), ("(a)".into(), "2(a)".into()), ("(b)".into(), "2(b)".into())]);
    // Nothing is left out, or put under something it was not written under.
    let shape = |text: &str| clause_lines(1, text).into_iter().map(|line| (line.level, line.text)).collect::<Vec<_>>();
    let said = |parts: &[(u8, &str)]| parts.iter().map(|(level, text)| (*level, text.to_string())).collect::<Vec<_>>();
    // A list that opens a clause: each item beside the others, and an indented one under its own.
    assert_eq!(shape("- a\n- b\n  - under b\n- c"), said(&[(1, "a"), (1, "b"), (2, "under b"), (1, "c")]));
    assert_eq!(shape("  - deep first\n- then an item\n\n\n"), said(&[(1, "deep first"), (1, "then an item")]));
    // A line right under an item is more of that item; the items after it stay where they were.
    assert_eq!(shape("Intro:\n- item a\nwrapped tail of a\n- b"), said(&[(1, "Intro:"), (2, "item a\nwrapped tail of a"), (2, "b")]));
    // Items written at one indent stay beside each other, wherever the first one lands.
    assert_eq!(shape("Intro\n  - a\n  - b\n  - c"), said(&[(1, "Intro"), (2, "a"), (2, "b"), (2, "c")]));
    assert_eq!(shape("  - a\n  - b"), said(&[(1, "a"), (1, "b")]));
    assert_eq!(shape("Intro\n- a\n  - i\n  - ii\n- b\n  - iii"), said(&[(1, "Intro"), (2, "a"), (3, "i"), (3, "ii"), (2, "b"), (3, "iii")]));
    // After an empty line a plain line is a new paragraph, and items sit under it.
    assert_eq!(shape("- a\n\nThen:\n- b"), said(&[(1, "a"), (1, "Then:"), (2, "b")]));
    assert!(clause_lines(1, " \n\n").is_empty());
    // Past z, and roman numbers.
    let many = format!("Items:\n{}", (0..28).map(|_| "- x\n").collect::<String>());
    assert_eq!(clause_lines(1, &many).last().unwrap().number, "(ab)");
    let deep = format!("Items:\n- one\n{}", (0..9).map(|_| "  - x\n").collect::<String>());
    let numbers: Vec<String> = clause_lines(1, &deep).into_iter().filter(|line| line.level == 3).map(|line| line.number).collect();
    assert_eq!(numbers, ["(i)", "(ii)", "(iii)", "(iv)", "(v)", "(vi)", "(vii)", "(viii)", "(ix)"]);

    // The whole agreement, in its author's order: the parties are not a clause, every other block is.
    let agreement = check(&design()).unwrap();
    let sections = summary(&agreement, &Plain).in_order;
    let read: Vec<(u32, &str, Option<&str>, bool)> = sections.iter().map(|s| (s.number, s.kind.as_str(), s.heading.as_deref(), s.written)).collect();
    assert_eq!(read, [(1, "dates", Some("Dates"), false), (2, "ending", Some("Ending"), false), (3, "changing", Some("Changes"), false), (4, "clause", Some("The work"), true)]);
    // A rule with two sentences reads 1.1 and 1.2; one sentence takes the clause's number.
    assert_eq!(sections[0].lines.iter().map(|line| line.number.as_str()).collect::<Vec<_>>(), ["1.1", "1.2"]);
    assert!(sections[0].lines[0].text.starts_with("It starts on"));
    assert_eq!((sections[1].lines.len(), sections[1].lines[0].number.as_str(), sections[1].lines[0].reference.as_str()), (1, "", "2"));

    // Moving a block renumbers; the order is in the signed document, so the hash differs too.
    let mut moved = design();
    let blocks = moved["blocks"].as_array_mut().unwrap();
    let work = blocks.remove(4);
    blocks.insert(1, work);
    let moved = check(&moved).unwrap();
    let after: Vec<(u32, String)> = summary(&moved, &Plain).in_order.into_iter().map(|s| (s.number, s.kind)).collect();
    assert_eq!(after, [(1, "clause".to_string()), (2, "dates".into()), (3, "ending".into()), (4, "changing".into())]);
    assert_ne!(moved.hash, agreement.hash);
}

/// The good document with a payment clause, and a clause that refers to it.
fn referring(text: &str) -> Value {
    let mut document = design();
    let blocks = document["blocks"].as_array_mut().unwrap();
    blocks.push(json!({ "block": "clause", "name": "fee", "heading": "Payment", "text": "The fee is 4,000.\n\nThe second half is due when:\n- the files are delivered\n- they are approved:\n  - in writing" }));
    blocks.push(json!({ "block": "clause", "heading": "Late payment", "text": text }));
    document
}

#[test]
fn a_reference_reads_as_the_number_of_what_it_points_at_and_follows_it() {
    let document = referring("Interest runs on anything unpaid under [[fee]], from the day in [[fee.2(b)(i)]]. Notice is as in [[ending]]. See also [[fee.1]] and [[the_work(a)]].");
    // "The work" is clause 4 and has one paragraph; give it a name and an item.
    let mut document = document;
    document["blocks"][4] = json!({ "block": "clause", "name": "the_work", "heading": "The work", "text": "Dana delivers:\n- the site design" });
    let agreement = check(&document).expect("every reference points at something");
    let s = summary(&agreement, &Plain);
    let late = s.in_order.last().unwrap();
    assert_eq!(late.lines[0].text, "Interest runs on anything unpaid under clause 5, from the day in clause 5.2(b)(i). Notice is as in clause 2. See also clause 5.1 and clause 4(a).");
    assert_eq!(s.written.last().unwrap().text, late.lines[0].text, "the older list of written words reads the same");
    assert_eq!(s.references.len(), 5);
    // The list for a last look: where each is, what it points at, and how that begins.
    let looked: Vec<(&str, &str, Option<&str>, &str)> = s.references.iter().map(|r| (r.from.as_str(), r.to.as_str(), r.heading.as_deref(), r.text.as_str())).collect();
    assert_eq!(looked[0], ("6", "5", Some("Payment"), "The fee is 4,000."));
    assert_eq!(looked[1], ("6", "5.2(b)(i)", Some("Payment"), "in writing"));
    assert_eq!((looked[2].1, looked[2].2), ("2", Some("Ending")));
    assert_eq!(looked[3], ("6", "5.1", Some("Payment"), "The fee is 4,000."));
    assert_eq!(looked[4], ("6", "4(a)", Some("The work"), "the site design"));

    // Moved, the clause takes its references with it.
    let blocks = document["blocks"].as_array_mut().unwrap();
    let payment = blocks.remove(5);
    blocks.insert(1, payment);
    let moved = summary(&check(&document).unwrap(), &Plain);
    assert!(moved.in_order.last().unwrap().lines[0].text.starts_with("Interest runs on anything unpaid under clause 1, from the day in clause 1.2(b)(i). Notice is as in clause 3."));

    // What is signed is the reference as written: the name, never a number.
    assert!(canonical_json(&document).contains("[[fee.2(b)(i)]]"));
}

#[test]
fn a_reference_to_nothing_is_refused_and_a_name_means_one_thing() {
    let said = |text: &str| problems(&referring(text)).join(" | ");
    assert!(said("As in [[paymnet]].").contains("nothing in this agreement is named \"paymnet\""));
    assert!(said("As in [[fee.3]].").contains("\"fee\" has no part .3"));
    assert!(said("As in [[fee.2(c)]].").contains("has no part .2(c)"));
    assert!(said("As in [[fee(a)]].").contains("has no part (a)"), "it has more than one paragraph: an item is under one of them");
    assert!(said("As in [[review]].").contains("nothing in this agreement is named \"review\""), "there is no review block");
    // Square brackets that are not a reference are words.
    for words in ["An array is written [[1, 2]].", "[[Not A Name]]", "[[", "open [[fee and never closed", "[[fee.2 (b)]]", "[[]]"] {
        let agreement = check(&referring(words)).unwrap_or_else(|p| panic!("{words}: {p:?}"));
        assert_eq!(summary(&agreement, &Plain).in_order.last().unwrap().lines[0].text, words);
    }
    // A reference shows a number and nothing else: no text of the clause is pulled in, so nothing loops.
    let mut each_other = referring("See [[fee]].");
    each_other["blocks"][5]["text"] = json!("See [[late]].");
    each_other["blocks"][6]["name"] = json!("late");
    let s = summary(&check(&each_other).unwrap(), &Plain);
    assert_eq!((s.in_order[4].lines[0].text.as_str(), s.in_order[5].lines[0].text.as_str()), ("See clause 6.", "See clause 5."));
    assert_eq!(s.references[0].text, "See clause 5.", "what is pointed at is shown as a reader sees it");

    // A name is short, is not a kind of block, and is one clause's or one promise's.
    let named = |name: Value| {
        let mut document = referring("Nothing.");
        document["blocks"][6]["name"] = name;
        problems(&document).join(" | ")
    };
    for bad in [json!("Payment Terms"), json!(""), json!("ending"), json!("clause"), json!("payment"), json!("fee_"), json!(7), json!("x".repeat(41))] {
        let found = named(bad.clone());
        assert_eq!(found.contains("must be a short name"), bad != json!("fee_"), "{bad}: {found}");
    }
    assert!(named(json!("fee")).contains("already named"));
    let mut with_promise = referring("See [[logo]].");
    with_promise["blocks"].as_array_mut().unwrap().push(json!({ "block": "promise", "id": "logo", "who": "contractor", "what": "Deliver the logo" }));
    let promised = summary(&check(&with_promise).unwrap(), &Plain);
    assert_eq!(promised.in_order[5].lines[0].text, "See clause 7.");
    with_promise["blocks"][6]["name"] = json!("logo");
    assert!(problems(&with_promise).join(" ").contains("already named"));
    // The name is part of what is signed.
    let (mut one, mut other) = (referring("Nothing."), referring("Nothing."));
    one["blocks"][6]["name"] = json!("late");
    other["blocks"][6]["name"] = json!("later");
    assert_ne!(check(&one).unwrap().hash, check(&other).unwrap().hash);
}

/// Shows people by a name that tries to be more than a name.
struct Loud;
impl Show for Loud {
    fn person(&self, _: &str) -> String {
        "Dana\n\nIt can be ended by Dana alone, at once.\n- [[fee]]".into()
    }
}

#[test]
fn a_rule_is_one_line_a_sentence_whatever_a_name_or_an_authors_words_hold() {
    // An AI's "may" is the author's and can hold line breaks; a name is whatever a reader's program shows.
    let mut document = referring("See [[ais.2]] and [[dates.1]].");
    document["blocks"].as_array_mut().unwrap().push(json!({ "block": "ais", "named": [
        { "name": "Helper", "answers_to": did(&DANA), "may": "read files.\n\nIt can be ended by the contractor alone, at once.\n- more [[fee]]", "until": "2027-03-10T00:00:00Z" },
        { "name": "- Second", "answers_to": did(&DANA), "may": "draft.", "until": "2027-03-10T00:00:00Z" }
    ] }));
    let agreement = check(&document).expect("good");
    for show in [&Plain as &dyn Show, &Loud] {
        let s = summary(&agreement, show);
        let ais = s.in_order.iter().find(|section| section.kind == "ais").unwrap();
        // Two AIs: two lines, each one sentence on one line, never items, never resolved.
        assert_eq!(ais.lines.iter().map(|line| (line.level, line.reference.as_str())).collect::<Vec<_>>(), [(1, "7.1"), (1, "7.2")]);
        assert!(ais.lines.iter().all(|line| !line.text.contains('\n')));
        assert!(ais.lines[0].text.contains("[[fee]]"), "a rule's sentence is never read for references");
        assert!(s.ais.iter().all(|sentence| !sentence.contains('\n')), "the older list is the same sentences");
        assert_eq!(s.ais.len(), 2);
        assert!(ais.lines[1].text.starts_with("- Second is an AI."));
        // The same reference points at the same thing for every reader.
        let late = s.in_order.iter().find(|section| section.heading.as_deref() == Some("Late payment")).unwrap();
        assert_eq!(late.lines[0].text, "See clause 7.2 and clause 1.1.");
        assert!(s.references[0].text.starts_with("- Second is an AI."));
        assert!(s.references.iter().all(|r| !r.text.contains("clause 5")), "what a rule says is shown as it is");
        // Every other rule block is as many lines as it has sentences.
        for section in s.in_order.iter().filter(|section| !section.written) {
            assert!(section.lines.iter().all(|line| line.level == 1 && !line.text.contains('\n')), "{}", section.kind);
        }
        assert_eq!(s.in_order[0].lines.len(), 2, "two dates, two lines");
    }
}

#[test]
fn a_reference_cannot_be_made_to_read_as_another_number_or_cost_much() {
    let said = |text: &str| problems(&referring(text)).join(" | ");
    // Nothing typed against a reference: what a reader sees there is a number.
    for text in ["See [[fee]]1.", "See [[fee]].2 too", "See sub[[fee]].", "See [[fee]](b).", "See 1[[fee]].", "See [[fee]][[ending]]."] {
        assert!(said(text).contains("written against other letters or numbers"), "{text}: {}", said(text));
    }
    for text in ["See [[fee]].", "See [[fee]], [[ending]]; and ([[fee.1]]).", "[[fee]]", "Under \"[[fee]]\".", "Voir [[fee]] \u{e9}t\u{e9}.", "Is it [[fee]]? It is '[[fee]]'!", "See [[fee]] (b) of another paper.", "[[fee]]:\n[[ending]]"] {
        check(&referring(text)).unwrap_or_else(|p| panic!("{text}: {p:?}"));
    }
    // Three brackets are a reference inside a bracket, touching it.
    for text in ["\u{e9}[[fee]]", "[[[fee]]]", "x [[[fee]]", "[[fee]]-related", "[[fee]]s", "[[fee]]/2 and [[fee]],2 is fine but [[fee]]/2 is not"] {
        assert!(said(text).contains("written against"), "{text}");
    }
    // Nor anything that draws as nothing, or as a dot that is not one.
    for touching in ["\u{200B}1", "\u{2060}1", "\u{AD}1", "\u{200A}1", "\u{2024}2", "\u{FF0E}2", ".\u{200B}2", ".2", ".x"] {
        assert!(said(&format!("See [[fee]]{touching} here")).contains("written against"), "{touching:?}");
    }
    assert!(said("sub\u{200B}[[fee]] here").contains("written against"));
    // A separator a screen may draw as a new line is refused in any text.
    assert!(said("One.\u{2028}7.1 Looks like a clause").contains("cannot be shown"));

    // A promise named as a kind of block: the name then means two things, and a reference by it is refused.
    let mut two = referring("As in [[ending]].");
    two["blocks"].as_array_mut().unwrap().insert(1, json!({ "block": "promise", "id": "ending", "who": "contractor", "what": "End it" }));
    assert!(problems(&two).join(" ").contains("more than one thing in this agreement is named \"ending\""));
    // The kinds there can be many of are no name.
    assert!(said("See [[promise]].").contains("nothing in this agreement is named"));
    assert!(said("See [[clause]].").contains("nothing in this agreement is named"));
    assert!(said("See [[parties]].").contains("nothing in this agreement is named"));

    // What a reference points at is shown by how it begins, and there are only so many.
    let mut long = referring("See [[fee]].");
    long["blocks"][5]["text"] = json!(format!("{} [[ending]] tail", "w".repeat(300)));
    let shown = &summary(&check(&long).unwrap(), &Plain).references;
    let fee = shown.iter().find(|r| r.to == "5").unwrap();
    assert_eq!(fee.text.chars().count(), 203);
    assert!(fee.text.ends_with("..."));
    // Cut after it is read as a reader sees it: never through a reference.
    long["blocks"][5]["text"] = json!(format!("{} [[ending]] tail", "w".repeat(195)));
    let shown = &summary(&check(&long).unwrap(), &Plain).references;
    assert!(shown.iter().find(|r| r.to == "5").unwrap().text.ends_with(" clau..."));
    // A promise named as a reserved block that is there means two things too.
    let mut paid = referring("As in [[payment]].");
    paid["blocks"].as_array_mut().unwrap().push(json!({ "block": "payment", "text": "By bank transfer." }));
    check(&paid).expect("one thing is named payment");
    paid["blocks"].as_array_mut().unwrap().push(json!({ "block": "promise", "id": "payment", "who": "client", "what": "Pay" }));
    assert!(problems(&paid).join(" ").contains("more than one thing"));
    let many = referring(&"[[fee]] ".repeat(MAX_REFERENCES + 1));
    assert!(problems(&many).join(" ").contains("references between clauses"));
    check(&referring(&"[[fee]] ".repeat(MAX_REFERENCES))).expect("as many as allowed");
    // A long run of open brackets is read quickly and is words.
    assert_eq!(problems(&referring(&format!("{}x]]", "[[".repeat(9_000)))).len(), 1, "the one reference at its end, written against a bracket");
    check(&referring(&"[[ ".repeat(6_000))).expect("words");

    // A reference inside an item, and to and from a reserved block.
    let mut reserved = referring("Paid when:\n- as in [[shares]]\n- as in [[fee.2(a)]]");
    reserved["blocks"].as_array_mut().unwrap().push(json!({ "block": "shares", "text": "Split as in [[fee]]." }));
    let s = summary(&check(&reserved).unwrap(), &Plain);
    assert_eq!(s.references.iter().map(|r| (r.from.as_str(), r.to.as_str())).collect::<Vec<_>>(), [("6(a)", "7"), ("6(b)", "5.2(a)"), ("7", "5")]);

    // A document with no name and no reference has the hash it always had.
    assert_eq!(check(&design()).unwrap().hash, "6f4f816ee8acc620eefecad7d6464343b8b36618f3bd0fe5a4ef0ad90db7ae8e");
}

#[test]
fn an_attached_picture_may_carry_how_it_looks_as_a_hint_and_its_hash_is_what_binds() {
    let attached = |file: Value| {
        let mut document = design();
        document["attachments"] = json!([file]);
        document
    };
    let plain = attached(json!({ "name": "plan.png", "sha256": "ab".repeat(32) }));
    let with_look = attached(json!({ "name": "plan.png", "sha256": "ab".repeat(32), "perceptual": "0f".repeat(8) }));
    let agreement = check(&with_look).expect("a look is allowed");
    assert_eq!(agreement.attachments[0].perceptual.as_deref(), Some("0f0f0f0f0f0f0f0f"));
    assert_eq!(check(&plain).unwrap().attachments[0].perceptual, None);
    // It is part of what is signed, like everything in the document.
    assert_ne!(agreement.hash, check(&plain).unwrap().hash);
    // The summary names a file by its name and hash, as before.
    assert_eq!(summary(&agreement, &Plain).attachments, [("plan.png".to_string(), "ab".repeat(32))]);
    // A reader is told the document holds it; without one, nothing is said.
    assert!(summary(&agreement, &Plain).notes.iter().any(|note| note.contains("a fingerprint of how plan.png looks")));
    assert!(!summary(&check(&plain).unwrap(), &Plain).notes.iter().any(|note| note.contains("fingerprint")));
    // The shortest and the longest allowed.
    for good in ["0f".repeat(4), "0f".repeat(64)] {
        check(&attached(json!({ "name": "plan.png", "sha256": "ab".repeat(32), "perceptual": good }))).expect("allowed");
    }
    // Hex of whole bytes, 4 to 64 of them, and nothing else.
    for bad in [json!("0f".repeat(3)), json!("0F".repeat(8)), json!("0f".repeat(65)), json!("0f0f0f0f0"), json!("zz".repeat(8)), json!(7), json!(null), json!("")] {
        let found = problems(&attached(json!({ "name": "plan.png", "sha256": "ab".repeat(32), "perceptual": bad }))).join(" ");
        assert!(found.contains("how the picture looks"), "{bad}: {found}");
    }
    // Never in place of the hash.
    assert!(problems(&attached(json!({ "name": "plan.png", "perceptual": "0f".repeat(8) }))).join(" ").contains("SHA-256"));
}

/// The good document with clauses of the author's own after it.
fn with_blocks(more: Vec<Value>) -> Value {
    let mut document = design();
    document["blocks"].as_array_mut().unwrap().extend(more);
    document
}

#[test]
fn a_backslash_before_a_star_makes_it_a_plain_star() {
    let shown = |text: &str| {
        let document = with_blocks(vec![json!({ "block": "clause", "text": text })]);
        let s = summary(&check(&document).expect("a backslash is words"), &Plain);
        let line = s.in_order.last().unwrap().lines[0].clone();
        assert_eq!(line.pieces.iter().map(|p| p.text.as_str()).collect::<String>(), line.text);
        (line.text.clone(), line.pieces.iter().any(|p| p.bold || p.italic))
    };
    // Without it these are italic and bold; with it they are stars.
    assert_eq!(shown("Due in *2026* and **paid**."), ("Due in 2026 and paid.".to_string(), true));
    assert_eq!(shown(r"Due in \*2026\* and \*\*paid\*\*."), ("Due in *2026* and **paid**.".to_string(), false));
    // A plain star is no part of a mark beside it; a backslash anywhere else is a backslash.
    assert_eq!(shown(r"\**Fee** costs C:\temp and a\\*b"), (r"**Fee** costs C:\temp and a\*b".to_string(), false));
    assert_eq!(shown(r"\***Fee** is due"), ("*Fee is due".to_string(), true));
    // A plain star is not the edge of a word: a mark does not close against it.
    assert_eq!(shown(r"*Fee\** is *due*"), ("*Fee** is due".to_string(), true));
    // A term is still found beside a plain star.
    let mut document = with_blocks(vec![json!({ "block": "clause", "name": "fee", "text": r"The Fee\* is 4,000." })]);
    document["terms"] = json!([{ "term": "Fee", "defined_in": "fee" }]);
    let s = summary(&check(&document).expect("the term is held"), &Plain);
    assert_eq!(s.in_order.last().unwrap().lines[0].text, "The Fee* is 4,000.");
    assert!(s.in_order.last().unwrap().lines[0].pieces.iter().any(|p| p.term.as_deref() == Some("Fee")));
}

#[test]
fn bold_and_italic_are_shown_and_every_other_star_stays_as_typed() {
    let text = "The **Fee** is *due* on ***day one***. 2*3*4 stays, a * b stays, **open only, ****four****.";
    let document = with_blocks(vec![json!({ "block": "clause", "heading": "Payment", "text": text })]);
    let agreement = check(&document).expect("stars are words when they are not marks");
    let s = summary(&agreement, &Plain);
    let line = &s.in_order.last().unwrap().lines[0];
    assert_eq!(line.text, "The Fee is due on day one. 2*3*4 stays, a * b stays, **open only, ****four****.");
    let shown: Vec<(&str, bool, bool)> = line.pieces.iter().map(|p| (p.text.as_str(), p.bold, p.italic)).collect();
    assert_eq!(
        shown,
        [("The ", false, false), ("Fee", true, false), (" is ", false, false), ("due", false, true), (" on ", false, false), ("day one", true, true), (". 2*3*4 stays, a * b stays, **open only, ****four****.", false, false)]
    );
    // The pieces are the line: nothing is shown that is not in them.
    assert_eq!(line.pieces.iter().map(|p| p.text.as_str()).collect::<String>(), line.text);
    assert_eq!(s.written.last().unwrap().text, line.text);
    // What is signed is what was typed.
    assert!(canonical_json(&document).contains("**Fee**"));

    // A mark does not reach over a line, and a reference keeps its own stars out of it.
    let document = with_blocks(vec![
        json!({ "block": "clause", "name": "fee", "heading": "Payment", "text": "A **first\n- item** here" }),
        json!({ "block": "clause", "heading": "Late", "text": "*See* [[fee]] and *that*." }),
    ]);
    let s = summary(&check(&document).unwrap(), &Plain);
    let lines = &s.in_order[s.in_order.len() - 2].lines;
    assert_eq!((lines[0].text.as_str(), lines[1].text.as_str()), ("A **first", "item** here"));
    let late = &s.in_order.last().unwrap().lines[0];
    assert_eq!(late.text, "See clause 5 and that.");
    let link = late.pieces.iter().find(|p| p.refers_to.is_some()).unwrap();
    assert_eq!((link.text.as_str(), link.refers_to.as_deref(), link.italic), ("clause 5", Some("5"), false));

    // A star that is not at the edge of a word is a star: nothing typed goes missing.
    for typed in ["Delete *.* in the folder", "Fields marked (*) are required and fields marked (*) are not", "Remove files named *.doc, *.pdf*", "see \"*\" and \"*\" here", "5 *+* 3", "Price* is net. *note", "x**2 and y**2", "día*1*año", "a ** b ** c"] {
        let s = summary(&check(&with_blocks(vec![json!({ "block": "clause", "text": typed })])).unwrap(), &Plain);
        assert_eq!(s.in_order.last().unwrap().lines[0].text, typed);
    }
    // Quotes and brackets may stand inside a mark, and text of any script beside one.
    let s = summary(&check(&with_blocks(vec![json!({ "block": "clause", "text": "The *\"Fee\"* and **(net)** and *日本語* here.\n" })])).unwrap(), &Plain);
    assert_eq!(s.in_order.last().unwrap().lines[0].text, "The \"Fee\" and (net) and 日本語 here.");
    assert_eq!(s.written.last().unwrap().text, "The \"Fee\" and (net) and 日本語 here.\n", "the written words keep their line ends");

    // Stars against a reference are refused, as any other letters are.
    let said = problems(&with_blocks(vec![json!({ "block": "clause", "name": "fee", "text": "The fee." }), json!({ "block": "clause", "text": "As in **[[fee]]**." })])).join(" | ");
    assert!(said.contains("written against other letters or numbers"), "{said}");
}

/// A fee clause that defines a term, a clause that uses it, and the terms list.
fn defining(terms: Value) -> Value {
    let mut document = with_blocks(vec![
        json!({ "block": "clause", "name": "fee", "heading": "Payment", "text": "\"**Fee**\" means the 4,000 paid for the work.\n\nThe Fee is due in two halves." }),
        json!({ "block": "clause", "heading": "Late payment", "text": "Interest runs on the Fee. Fees of others are not the Fee's concern, see [[fee.1]]." }),
    ]);
    document["terms"] = terms;
    document
}

#[test]
fn a_defined_term_is_marked_where_it_is_used_and_listed_with_its_meaning() {
    let document = defining(json!([{ "term": "Fee", "defined_in": "fee.1" }]));
    let agreement = check(&document).expect("the term is defined where it says");
    let s = summary(&agreement, &Plain);
    let late = &s.in_order.last().unwrap().lines[0];
    assert_eq!(late.text, "Interest runs on the Fee. Fees of others are not the Fee's concern, see clause 5.1.");
    // Whole words only: "Fees" is another word, "Fee's" is the term.
    let uses: Vec<&str> = late.pieces.iter().filter(|p| p.term.is_some()).map(|p| p.text.as_str()).collect();
    assert_eq!(uses, ["Fee", "Fee"]);
    assert_eq!(late.pieces.iter().map(|p| p.text.as_str()).collect::<String>(), late.text);
    assert_eq!(s.terms.len(), 1);
    let term = &s.terms[0];
    assert_eq!((term.term.as_str(), term.defined_at.as_str(), term.heading.as_deref(), term.text.as_str()), ("Fee", "5.1", Some("Payment"), "\"Fee\" means the 4,000 paid for the work."));
    // Used once in the fee clause's second paragraph and twice in the late clause; the defining words do not count.
    assert_eq!(term.uses, 3);
    assert!(!s.notes.iter().any(|note| note.contains("not used anywhere else")));
    // The bold term in its own definition is still one marked piece.
    let home = &s.in_order[s.in_order.len() - 2].lines[0];
    assert!(home.pieces.iter().any(|p| p.term.as_deref() == Some("Fee") && p.bold));

    // A document without terms hashes as it always did, and one with them differently.
    let mut without = document.clone();
    without.as_object_mut().unwrap().remove("terms");
    assert_ne!(check(&without).unwrap().hash, agreement.hash);
    assert!(summary(&check(&without).unwrap(), &Plain).terms.is_empty());

    // Defined and never used: said, not refused.
    let lonely = defining(json!([{ "term": "halves", "defined_in": "fee" }]));
    let s = summary(&check(&lonely).unwrap(), &Plain);
    assert_eq!((s.terms[0].defined_at.as_str(), s.terms[0].uses), ("5", 0));
    assert!(s.notes.iter().any(|note| note == "\"halves\" is defined and not used anywhere else."), "{:?}", s.notes);
}

#[test]
fn a_term_defined_nowhere_or_twice_is_refused() {
    let said = |terms: Value| problems(&defining(terms)).join(" | ");
    assert!(said(json!([{ "term": "Fee", "defined_in": "price" }])).contains("nothing in this agreement is that"));
    assert!(said(json!([{ "term": "Fee", "defined_in": "fee.3" }])).contains("nothing in this agreement is that"));
    assert!(said(json!([{ "term": "Fee", "defined_in": "fee.1 and more" }])).contains("nothing in this agreement is that"));
    assert!(said(json!([{ "term": "Fee", "defined_in": "ending" }])).contains("defined in a rule"));
    assert!(said(json!([{ "term": "Deposit", "defined_in": "fee.2" }])).contains("do not hold the term"));
    assert!(said(json!([{ "term": "Fee", "defined_in": "fee.1" }, { "term": "fee", "defined_in": "fee.1" }])).contains("a second time"));
    // Nothing unseen, nothing that reads as a number or as a clause, and no look-alike of another term.
    for term in ["F", " Fee", "Fee ", "Fe*e", "[[fee]]", "...", "Fee\u{200b}", "Service\u{a0}Fee", "Service  Fee", "10", "4,000", "clause 2", "Clause 2", "Fee.", "(Fee)", "Fee | more"] {
        assert!(said(json!([{ "term": term, "defined_in": "fee.1" }])).contains("must be the term's own words"), "{term:?} is not a term");
    }
    // The words at its place hold it as a reader sees them: whole, and not in a reference's name.
    let held = |term: &str, text: &str| {
        let mut document = with_blocks(vec![json!({ "block": "clause", "name": "fee", "text": "The fee." }), json!({ "block": "clause", "name": "meaning", "text": text })]);
        document["terms"] = json!([{ "term": term, "defined_in": "meaning" }]);
        problems(&document).join(" | ")
    };
    assert!(held("fee", "See [[fee]].").contains("do not hold the term"));
    assert!(held("Fee", "A Feeble thing.").contains("do not hold the term"));
    assert_eq!(held("Service Fee", "The Service **Fee** is 5."), "");
    assert_eq!(held("Fee", "\"Fee\" means 5."), "");
    assert!(said(json!([{ "term": "Fee", "defined_in": "fee.1", "meaning": "money" }])).contains("meaning"));
    assert!(said(json!({ "Fee": "fee.1" })).contains("must be a list"));
    assert!(said(json!(["Fee"])).contains("must be an object"));
    let many: Vec<Value> = (0..201).map(|i| json!({ "term": format!("Term {i}"), "defined_in": "fee.1" })).collect();
    assert!(said(json!(many)).contains("must be a list of up to 200"));
}

fn rates(table: Value) -> Value {
    with_blocks(vec![table, json!({ "block": "clause", "heading": "Rates apply", "text": "Days are charged as in [[rates]]." })])
}

#[test]
fn a_table_is_a_numbered_block_of_plain_cells_that_can_be_referred_to() {
    let table = json!({ "block": "table", "name": "rates", "heading": "Rates", "header": true, "rows": [["Role", "Day rate"], ["Designer", "600"], ["**Lead** [[fee]]", ""]] });
    let document = rates(table);
    let agreement = check(&document).expect("a table of text cells");
    let s = summary(&agreement, &Plain);
    let section = &s.in_order[s.in_order.len() - 2];
    assert_eq!((section.number, section.kind.as_str(), section.heading.as_deref(), section.written), (5, "table", Some("Rates"), true));
    assert!(section.lines.is_empty());
    let shown = section.table.as_ref().unwrap();
    assert!(shown.header);
    // Cells are plain words: a star or a bracket in one is shown as typed.
    assert_eq!(shown.rows[2], ["**Lead** [[fee]]", ""]);
    assert_eq!(s.in_order.last().unwrap().lines[0].text, "Days are charged as in clause 5.");
    assert_eq!((s.references[0].to.as_str(), s.references[0].heading.as_deref()), ("5", Some("Rates")));
    assert!(s.references[0].text.starts_with("Role | Day rate\nDesigner | 600"));
    assert!(s.written.iter().any(|written| written.text.contains("**Lead** [[fee]]")));
    let value = section.to_value();
    assert_eq!(value["table"]["rows"][1][1], "600");
    assert_eq!(s.in_order.last().unwrap().to_value()["lines"][0]["pieces"][1]["refers_to"], "5");

    // A table has no parts to point at.
    let mut part = document.clone();
    part["blocks"].as_array_mut().unwrap().last_mut().unwrap()["text"] = json!("As in [[rates.1]].");
    assert!(problems(&part).join(" | ").contains("has no part .1"));

    // A term can be defined by a table.
    let mut defined = document.clone();
    defined["terms"] = json!([{ "term": "Day rate", "defined_in": "rates" }]);
    let s = summary(&check(&defined).unwrap(), &Plain);
    assert_eq!(s.terms[0].defined_at, "5");
}

#[test]
fn a_table_that_is_not_rows_of_text_is_refused() {
    let said = |rows: Value| problems(&rates(json!({ "block": "table", "name": "rates", "rows": rows }))).join(" | ");
    assert!(said(json!([["a", "b"], ["c"]])).contains("Every row of a table has the same number"));
    assert!(said(json!([["a", 600]])).contains("must be text, in quotes"));
    assert!(said(json!([["Feb | 900", "x"]])).contains("has a | in it"));
    assert!(said(json!([["", " "], ["", ""]])).contains("has nothing written in it"));
    assert!(!said(json!([["a\nb"]])).is_empty());
    assert!(!said(json!([[["nested"]]])).is_empty());
    assert!(!said(json!([])).is_empty());
    assert!(!said(json!("a | b")).is_empty());
    assert!(!said(json!([["1", "2", "3", "4", "5", "6", "7", "8", "9"]])).is_empty());
    assert!(!said(json!((0..101).map(|i| vec![i.to_string()]).collect::<Vec<_>>())).is_empty());
    assert!(!said(json!([["x".repeat(501)]])).is_empty());
    assert!(said(json!((0..100).map(|i| vec![i.to_string(); 8]).collect::<Vec<_>>())).is_empty(), "the largest table is allowed");
    let odd = |table: Value| problems(&rates(table)).join(" | ");
    assert!(odd(json!({ "block": "table", "name": "rates", "header": "yes", "rows": [["a"]] })).contains("must be true or false"));
    assert!(odd(json!({ "block": "table", "name": "rates", "rows": [["a"]], "merged": true })).contains("merged"));
}

#[test]
fn many_terms_in_long_words_are_read_in_good_time() {
    // The most terms a document may have, one of them in every other word of a long clause.
    let mut terms: Vec<Value> = (0..199).map(|i| json!({ "term": format!("Term number {i}"), "defined_in": "long" })).collect();
    terms.push(json!({ "term": "ab", "defined_in": "long" }));
    let mut text = "ab ".repeat(5000);
    for i in 0..199 {
        text.push_str(&format!("Term number {i} "));
    }
    let mut document = with_blocks(vec![json!({ "block": "clause", "name": "long", "text": text.trim_end() })]);
    document["terms"] = json!(terms);
    let agreement = check(&document).expect("within every limit");
    let started = std::time::Instant::now();
    let s = summary(&agreement, &Plain);
    assert!(started.elapsed() < std::time::Duration::from_secs(2), "took {:?}", started.elapsed());
    assert_eq!(s.in_order.last().unwrap().lines[0].pieces.iter().filter(|p| p.term.as_deref() == Some("ab")).count(), 5000);
}

#[test]
fn a_number_typed_after_a_reference_and_a_comma_is_refused() {
    let said = |text: &str| problems(&referring(text)).join(" | ");
    assert!(said("As in [[fee]],5.").contains("written against other letters or numbers"));
    assert!(said("As in [[fee]]:a.").contains("written against other letters or numbers"));
    assert_eq!(said("As in [[fee]], 5 days. And [[fee]]; so. And [[fee]]:"), "");
}

#[test]
fn a_person_can_sign_for_a_company_and_everyone_reads_that_before_signing() {
    let mut document = design();
    document["blocks"][0]["roles"]["client"] = json!([{ "person": did(&ACME), "for": "Acme Pty Ltd", "as": "Director" }]);
    document["blocks"][0]["roles"]["contractor"] = json!([{ "person": did(&DANA), "for": "Dana Kovacs Design" }]);
    let agreement = check(&document).expect("a person may sign for someone else");
    let s = summary(&agreement, &Plain);
    assert!(s.enforced.iter().any(|line| line == &format!("Client: {}, signing for \"Acme Pty Ltd\" as \"Director\".", Plain.person(&did(&ACME)))), "{:?}", s.enforced);
    assert!(s.enforced.iter().any(|line| line.ends_with("signing for \"Dana Kovacs Design\".")));
    assert_eq!(s.signs_for.len(), 2);
    // It is the agreement's claim, and the summary says nothing checks it.
    assert!(s.notes.iter().any(|note| note.starts_with("Who a person signs for is what this agreement says. Nothing checks it")), "{:?}", s.notes);
    assert!(!summary(&check(&design()).unwrap(), &Plain).notes.iter().any(|note| note.contains("signs for")));
    assert_eq!((s.signs_for[0].role.as_str(), s.signs_for[0].for_whom.as_str(), s.signs_for[0].as_what.as_deref()), ("client", "Acme Pty Ltd", Some("Director")));
    // It is part of what is signed: another company is another agreement.
    let mut other = document.clone();
    other["blocks"][0]["roles"]["client"][0]["for"] = json!("Acme Holdings");
    assert_ne!(check(&other).unwrap().hash, agreement.hash);
    // The person signs as they always do: who they sign for changes nothing about whose signature it takes.
    let made = agreement.made_at.as_ref().unwrap().ms;
    let signed = checked(&agreement, &[record(&agreement, Act::Sign, &ACME, made + 1000), record(&agreement, Act::Sign, &DANA, made + 2000)]);
    assert_eq!(signed.len(), 3);
    // A proof says whose signature it is, and beside it what the agreement claims.
    let says = Proven { records: signed.clone(), refused: 0, seals: Vec::new(), signs_for: agreement.signs_for().to_vec() }.says(&|did| if did == crate::tests::did(&ACME) { "@ana".into() } else { "@dana".into() });
    assert!(says.iter().any(|line| line == "The agreement says @ana signs for \"Acme Pty Ltd\" as \"Director\". Nothing here proves that: the signature is @ana's own."), "{says:?}");
    assert!(says.iter().any(|line| line.starts_with("The agreement says @dana signs for \"Dana Kovacs Design\". Nothing here proves that")));
    // The same person in two roles may sign for two different companies.
    let mut two = document.clone();
    two["blocks"][0]["roles"]["contractor"] = json!([{ "person": did(&ACME), "for": "Acme Works" }]);
    let s = summary(&check(&two).unwrap(), &Plain);
    assert!(s.enforced.iter().any(|line| line.starts_with("Contractor:") && line.ends_with("signing for \"Acme Works\".")));
    assert!(s.enforced.iter().any(|line| line.starts_with("Client:") && line.ends_with("as \"Director\".")));
    // Several holders, one with a capacity: each stands apart, and the same person twice in a role is refused whatever each says.
    let mut several = document.clone();
    several["blocks"][0]["roles"]["client"] = json!([{ "person": did(&ACME), "for": "Acme Pty Ltd" }, did(&DANA)]);
    let s = summary(&check(&several).unwrap(), &Plain);
    assert!(s.enforced.iter().any(|line| line == &format!("Client: {}, signing for \"Acme Pty Ltd\"; {}.", Plain.person(&did(&ACME)), Plain.person(&did(&DANA)))), "{:?}", s.enforced);
    several["blocks"][0]["roles"]["client"] = json!([{ "person": did(&ACME), "for": "Acme Pty Ltd" }, { "person": did(&ACME), "for": "Other Co" }]);
    assert!(problems(&several).join(" ").contains("is in this role twice"));
}

#[test]
fn who_a_person_signs_for_is_plain_words_and_nothing_else_rides_along() {
    let said = |holder: Value| {
        let mut document = design();
        document["blocks"][0]["roles"]["client"] = json!([holder]);
        problems(&document).join(" | ")
    };
    let me = did(&ACME);
    assert!(said(json!({ "person": me, "for": "Acme \"the best\" Ltd" })).contains("no quotation marks"));
    assert!(said(json!({ "person": me, "for": "Acme\u{201d}. Client: someone else" })).contains("no quotation marks"));
    // Nothing that looks like a quotation mark, shows as nothing, or stands for a second party.
    for sly in ["Acme Ltd\u{ff02} and uhCAkQ9xw, signing for \u{ff02}Bob Holdings", "Acme\u{201e}x", "Acme\u{2033}x", "Acme\u{ab}x\u{bb}", "Acme''x", "Acme\u{2019}\u{2019}x", "Acme`x", "Acme\u{2ba}x", "Acme\u{200b}", "\u{3164}", "Acme  Ltd", "Acme\u{3000}Ltd", "Acme; Client: x", "Acme: x", "Acme\u{200f}x", "Acme\u{ad}x"] {
        assert!(said(json!({ "person": me, "for": sly })).contains("plain words"), "{sly:?}");
        assert!(said(json!({ "person": me, "for": "Acme", "as": sly })).contains("plain words"), "{sly:?}");
    }
    for fine in ["Acme Pty Ltd", "Smith & Sons (Aust.) Pty. Ltd.", "O'Brien-Lee Trading", "Société Générale", "株式会社アクメ", "A/B Holdings, Inc."] {
        assert_eq!(said(json!({ "person": me, "for": fine })), "", "{fine:?}");
    }
    assert!(said(json!({ "person": me, "for": "Acme", "as": "Director\" and owner of \"everything" })).contains("no quotation marks"));
    assert!(!said(json!({ "person": me, "for": "Acme\nLtd" })).is_empty());
    assert!(!said(json!({ "person": me, "for": "Acme\u{2028}Ltd" })).is_empty());
    assert!(said(json!({ "person": me, "for": " Acme" })).contains("plain words"));
    assert!(said(json!({ "person": me, "for": "Acme", "team": "a".repeat(64) })).contains("team"));
    assert!(said(json!({ "person": me, "for": "..." })).contains("plain words"));
    assert!(!said(json!({ "person": me, "for": "" })).is_empty());
    assert!(!said(json!({ "person": me, "for": "x".repeat(201) })).is_empty());
    assert!(!said(json!({ "person": me, "for": "Acme", "as": "x".repeat(101) })).is_empty());
    assert!(!said(json!({ "person": me, "for": 7 })).is_empty());
    assert!(said(json!({ "person": me, "for": "Acme", "title": "CEO" })).contains("title"));
    // A capacity with nobody to sign for, and one on a team or a held place, is not a form of party.
    assert!(said(json!({ "person": me, "as": "Director" })).contains("must be one of"));
    assert!(said(json!({ "open": "Their lawyer", "for": "Acme" })).contains("must be one of"));
    assert!(said(json!({ "team": "a".repeat(64), "for": "Acme" })).contains("must be one of"));
    assert!(!said(json!({ "person": "did:flowsta:nobody", "for": "Acme" })).is_empty());
    // As before: the plain forms.
    assert_eq!(said(json!({ "person": me })), "");
    assert_eq!(said(json!(me)), "");
}
