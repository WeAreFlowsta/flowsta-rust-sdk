use crate::times::{agreed, checked, sealed_for, word_of, RawRecord, Shown, HELD_ENTRY, SEAL_ENTRY};
use crate::*;
use ed25519_dalek::{Signer, SigningKey};
use flowsta_certificates::NoRecords;
use flowsta_teams as teams;
use holo_hash::{ActionHash, AgentPubKey, EntryHash};
use holochain_integrity_types::prelude::{Action, ActionData, ActionHashed, ActionHeader, AppEntryBytes, AppEntryDef, CreateData, Entry, EntryType, EntryVisibility, Signature, SignedActionHashed, Timestamp};
use holochain_serialized_bytes::{SerializedBytes, UnsafeBytes};
use serde::Serialize;
use serde_json::{json, Value};

const T0: u64 = 1_799_139_600_000;
const DAY: u64 = 24 * 60 * 60 * 1000;
const SEE: &str = "app:flowsta-dev:see";
const KEYS: &str = "app:flowsta-dev:keys";

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn node(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

// ---- Records of the public network ----

fn record(n: u8, entry_index: u8, entry: Vec<u8>, at_ms: i64) -> RawRecord {
    let entry_hash = EntryHash::with_data_sync(&Entry::App(AppEntryBytes(SerializedBytes::from(UnsafeBytes::from(entry.clone())))));
    let action = Action {
        header: ActionHeader { author: AgentPubKey::from_raw_32(node(n).to_vec()), timestamp: Timestamp::from_micros(at_ms * 1000), action_seq: 5, prev_action: Some(ActionHash::from_raw_32(vec![1; 32])) },
        data: ActionData::Create(CreateData { entry_type: EntryType::App(AppEntryDef::new(entry_index.into(), 0.into(), EntryVisibility::Public)), entry_hash }),
    };
    let bytes = holochain_serialized_bytes::encode(&action).unwrap();
    let signature = Signature(key(n).sign(&bytes).to_bytes());
    let hash = ActionHash::from_raw_32(holo_hash::encode::blake2b_256(&bytes));
    let signed = SignedActionHashed::with_presigned(ActionHashed::with_pre_hashed(action, hash.clone()), signature);
    RawRecord { hash: hash.get_raw_39().to_vec(), signed_action: rmp_serde::to_vec_named(&signed).unwrap(), entry: Some(entry) }
}

#[derive(Serialize)]
struct HeldOut {
    held_at: i64,
    records: Vec<ActionHash>,
}

fn held(n: u8, held_at: i64, records: &[ActionHash], written_ms: i64) -> RawRecord {
    record(n, HELD_ENTRY, rmp_serde::to_vec_named(&HeldOut { held_at, records: records.to_vec() }).unwrap(), written_ms)
}

fn hash(n: u8) -> ActionHash {
    ActionHash::from_raw_32(vec![n; 32])
}

fn seal_out(root: &[u8; 32]) -> Vec<u8> {
    #[derive(Serialize)]
    struct Seal {
        #[serde(with = "serde_bytes")]
        root: Vec<u8>,
        sealed_at: i64,
    }
    rmp_serde::to_vec_named(&Seal { root: root.to_vec(), sealed_at: 5 }).unwrap()
}

/// A whole proof of a time for `about`, held by each of `nodes` at its time.
fn timed(about: &str, nodes: &[(u8, i64)]) -> Timed {
    use flowsta_agreements as format;
    let (sealed, other) = (sealed_for(about), [3u8; 32]);
    let mut leaves: Vec<([u8; 32], [u8; 32])> = [sealed, other].iter().map(|thing| (format::seal_leaf(thing, &format::seal_secret(&[4; 32], thing)), *thing)).collect();
    leaves.sort();
    let only: Vec<[u8; 32]> = leaves.iter().map(|(leaf, _)| *leaf).collect();
    let index = leaves.iter().position(|(_, thing)| *thing == sealed).unwrap();
    let (root, steps) = format::seal_tree(&only, index).unwrap();
    let proof = format::SealProof { secret: format::seal_secret(&[4; 32], &sealed), steps };
    let at = nodes.first().map_or(1_800_000_000_000, |(_, at)| *at);
    let seal = record(40, SEAL_ENTRY, seal_out(&root), at - 60_000);
    let seal_hash = ActionHash::from_raw_39(seal.hash.clone());
    let held = nodes.iter().map(|(n, at)| Shown::of(&held(*n, *at, &[hash(2), seal_hash.clone()], *at + 9)).unwrap()).collect();
    Timed { about: about.into(), proof: proof.to_value(), seal: Shown::of(&seal).unwrap(), held }
}

fn holders(need: usize, nodes: &[u8]) -> Holders {
    Holders { need, nodes: nodes.iter().map(|n| node(*n)).collect() }
}

#[test]
fn a_nodes_word_is_read_only_from_a_record_that_node_signed() {
    let at = 1_800_000_000_000;
    let good = held(1, at, &[hash(7), hash(8)], at + 5);
    assert_eq!(word_of(&good, &hash(7)).unwrap(), (node(1), at as u64));
    assert!(word_of(&good, &hash(9)).unwrap_err().contains("does not list"));

    let mut swapped = good.clone();
    swapped.entry = held(1, at - 99_000, &[hash(7)], at).entry;
    assert!(word_of(&swapped, &hash(7)).unwrap_err().contains("not the one its action names"));
    for junk in [vec![0u8; 39], vec![1, 2, 3], Vec::new()] {
        assert!(word_of(&RawRecord { hash: junk, ..good.clone() }, &hash(7)).unwrap_err().contains("does not hash"));
    }
    let other = held(2, at, &[hash(7)], at);
    assert!(word_of(&RawRecord { hash: good.hash.clone(), ..other.clone() }, &hash(7)).unwrap_err().contains("does not hash"));
    assert_eq!(word_of(&other, &hash(7)).unwrap().0, node(2));

    let signed: SignedActionHashed = rmp_serde::from_slice(&good.signed_action).unwrap();
    let signed = SignedActionHashed::with_presigned(signed.hashed.clone(), Signature([9; 64]));
    assert!(word_of(&RawRecord { signed_action: rmp_serde::to_vec_named(&signed).unwrap(), ..good.clone() }, &hash(7)).unwrap_err().contains("did not sign"));
    assert!(word_of(&held(1, at - 3_600_000, &[hash(7)], at), &hash(7)).unwrap_err().contains("not its own record's time"));
    let seal = record(1, SEAL_ENTRY, good.entry.clone().unwrap(), at);
    assert!(word_of(&seal, &hash(7)).unwrap_err().contains("another kind"));
    assert!(checked(&seal, SEAL_ENTRY).is_ok());
}

#[test]
fn a_time_is_read_from_a_whole_proof_and_one_node_alone_cannot_move_it() {
    let at = 1_800_000_000_000;
    let list = holders(2, &[1, 2, 3]);
    let proof = timed("change-a", &[(1, at), (2, at + 400_000), (9, at)]);
    let proof: Timed = serde_json::from_value(serde_json::to_value(&proof).unwrap()).unwrap();
    let words = proof.words(&list);
    assert_eq!(words, vec![(node(1), at as u64), (node(2), at as u64 + 400_000)], "the node off the list says nothing");
    assert_eq!(agreed(&words, &list), Some(Times { from: at as u64 + 400_000, by: at as u64 }));
    assert_eq!(agreed(&words[..1], &list), None);
    assert!(Timed { about: "change-b".into(), ..proof.clone() }.words(&list).is_empty());
    let other = timed("change-b", &[(1, at)]);
    assert!(Timed { seal: other.seal.clone(), ..proof.clone() }.words(&list).is_empty());
    assert!(Timed { held: other.held, ..proof }.words(&list).is_empty());

    let early = agreed(&[(node(1), 1000), (node(2), 1010), (node(3), 1)], &list).unwrap();
    let late = agreed(&[(node(1), 1000), (node(2), 1010), (node(3), 999_999)], &list).unwrap();
    assert_eq!((early.from, late.by), (1000, 1010));
}

#[test]
fn a_list_of_nodes_asks_for_two_wherever_there_are_two() {
    let written = |n: u8| flowsta_agreements::did_of(&node(n)).trim_start_matches("did:flowsta:").to_string();
    let list = |need: u64, nodes: &[u8]| json!({ "need": need, "keys": nodes.iter().map(|n| written(*n)).collect::<Vec<_>>() });
    assert_eq!(Holders::from_value(&list(2, &[1, 2, 3])).unwrap(), holders(2, &[1, 2, 3]));
    assert_eq!(Holders::from_value(&list(1, &[1])).unwrap().need, 1);
    for wrong in [list(1, &[1, 2]), list(3, &[1, 2]), list(2, &[1, 1]), list(0, &[]), json!({}), json!({ "need": 1, "keys": ["junk"] })] {
        assert!(Holders::from_value(&wrong).is_err(), "{wrong}");
    }
}

// ---- A team ----

fn did(seed: u8) -> String {
    flowsta_agreements::did_of(&key(seed).verifying_key().to_bytes())
}

fn sign(seed: u8, text: &str, at: u64) -> teams::Signature {
    teams::Signature { signer: did(seed), at, device_key: Some(device(seed).verifying_key().to_bytes()), certificate: Some(certificate(seed)), keys: None, signature: device(seed).sign(text.as_bytes()).to_bytes().to_vec() }
}

/// The key of a person's device, and the seed of the one from their phrase.
fn device(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[[seed; 16], [101; 16]].concat().try_into().unwrap())
}

fn phrase(seed: u8) -> [u8; 32] {
    [[seed; 16], [102; 16]].concat().try_into().unwrap()
}

thread_local! {
    static CERTIFICATES: std::cell::RefCell<std::collections::HashMap<u8, flowsta_certificates::DeviceCertificate>> = Default::default();
}

/// The certificate of a person's device, with the phrase typed on it.
fn certificate(seed: u8) -> flowsta_certificates::DeviceCertificate {
    use flowsta_certificates::{Capability, DeviceCertificate};
    let made = || DeviceCertificate::issue(&key(seed).to_bytes(), device(seed).verifying_key().to_bytes(), "install", &[Capability::Sign, Capability::Approve], T0 - 30 * DAY).with_enrollment(&phrase(seed));
    CERTIFICATES.with(|all| all.borrow_mut().entry(seed).or_insert_with(made).clone())
}

fn keys(seed: u8) -> teams::PersonKeys {
    teams::PersonKeys { phrase_key: flowsta_certificates::public_key(&phrase(seed)), mail_key: None, devices_off: None }
}

/// Someone's signature on a proposed change, with their keys where it
/// brings them into the team.
fn agree(state: &teams::State, proposal: &teams::Proposal, seed: u8, at: u64) -> teams::Signature {
    let mut signed = teams::Signature { keys: state.names_keys(proposal, &did(seed)).then(|| keys(seed)), ..sign(seed, "", at) };
    signed.signature = device(seed).sign(signed.agreed_text(&proposal.team, &proposal.hash()).as_bytes()).to_bytes().to_vec();
    signed
}

/// A group of these people whose members may see and replace an app's keys.
/// Two of them together remove a third.
fn group(seeds: &[u8]) -> ShownTeam {
    team_removing_with(seeds, 2)
}

/// The same, where this many together remove someone.
fn team_removing_with(seeds: &[u8], count: u32) -> ShownTeam {
    team_needing(seeds, &[("remove_member", count)])
}

/// The same, where each of these changes takes this many.
fn team_needing(seeds: &[u8], counts: &[(&str, u32)]) -> ShownTeam {
    team_with(seeds, counts, |_, _| {})
}

/// The same, with each block of its agreement changed like this, by name.
fn team_with(seeds: &[u8], counts: &[(&str, u32)], edit: impl Fn(&str, &mut Value)) -> ShownTeam {
    let people: Vec<String> = seeds.iter().map(|seed| did(*seed)).collect();
    let powers = [(SEE.to_string(), "See the apps".to_string()), (KEYS.to_string(), "Replace the keys".to_string()), ("app:other:thing".to_string(), "Something else".to_string())];
    let mut founding = teams::group_agreement("Tool Co", &people, "2027-01-05T09:00:00Z", "2027-02-04T09:00:00Z", &powers);
    for block in founding["blocks"].as_array_mut().unwrap() {
        if block["block"] == "who_may" {
            for (change, count) in counts {
                block["custom"]["needed"][*change] = (*count).into();
            }
        }
        let name = block["block"].as_str().unwrap().to_string();
        edit(&name, block);
    }
    for seed in seeds {
        teams::name_keys(&mut founding, &did(*seed), &keys(*seed));
    }
    let hash = flowsta_agreements::check(&founding).expect("the agreement reads").hash;
    let founding_signed = seeds[..1]
        .iter()
        .map(|seed| (seed, flowsta_agreements::Act::Made))
        .chain(seeds.iter().map(|seed| (seed, flowsta_agreements::Act::Sign)))
        .map(|(seed, act)| {
            let signer = did(*seed);
            let mut record = flowsta_agreements::Signed { act, party: signer.clone(), signer, at: T0 + 1000, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, phrase_key: None, device_key: Some(device(*seed).verifying_key().to_bytes()), certificate: Some(certificate(*seed)), signature: Vec::new() };
            record.signature = device(*seed).sign(record.statement(&hash).as_bytes()).to_bytes().to_vec();
            record.to_value()
        })
        .collect();
    ShownTeam { founding, founding_signed, entries: Vec::new(), heads: Vec::new(), timed: Vec::new() }
}

fn team_of(shown: &ShownTeam) -> String {
    flowsta_agreements::check(&shown.founding).unwrap().hash
}

fn state_of(shown: &ShownTeam) -> teams::State {
    teams::read(&shown.founding, &shown.founding_signed, &shown.entries, &shown.heads, &NoRecords, &|_| None).unwrap().state
}

/// A change after the point `after`, signed by `signers` and placed by the
/// first of them.
fn change_after(shown: &ShownTeam, after: (&str, u64), act: teams::Act, signers: &[u8]) -> teams::Entry {
    let team = team_of(shown);
    let at = T0 + 10_000 + after.1 * 1000;
    let proposal = teams::Proposal { team: team.clone(), act, by: did(signers[0]), at, open_until: None, note: None, using: None, rests_on: None };
    let hash = proposal.hash();
    let state = state_of(&ShownTeam { entries: Vec::new(), ..shown.clone() });
    let signatures: Vec<teams::Signature> = signers.iter().map(|seed| agree(&state, &proposal, *seed, at + 1)).collect();
    let placed = sign(signers[0], &teams::place_text(&team, &teams::placed_as(&hash, &signatures), after.0, after.1 + 1, &did(signers[0]), at + 2), at + 2);
    teams::Entry { proposal, signatures, previous: after.0.to_string(), number: after.1 + 1, placed }
}

fn change(shown: &mut ShownTeam, act: teams::Act, signers: &[u8]) -> teams::Entry {
    let state = state_of(shown);
    let entry = change_after(shown, (&state.head, state.number), act, signers);
    shown.entries.push(entry.clone());
    assert_eq!(state_of(shown).number, state.number + 1, "the change holds");
    entry
}

/// The note `by`'s device writes on the point `hash`, on this day.
fn note(shown: &ShownTeam, by: u8, hash: &str, number: u64, day: u64) -> teams::Head {
    let (team, at) = (team_of(shown), T0 + day * DAY - 60_000);
    teams::Head { team: team.clone(), number, head: hash.to_string(), signed: sign(by, &teams::head_text(&team, number, hash, &did(by), at), at) }
}

/// What a server answers on this day when `by` shows the team.
fn ask(shown: &ShownTeam, by: u8, who: &[u8], known: Option<&Known>, day: u64) -> Answer {
    let who: Vec<String> = who.iter().map(|seed| did(*seed)).collect();
    // As a server gets it, and as it keeps what it knows: as text.
    let shown = ShownTeam::from_text(&shown.to_value().to_string()).unwrap();
    let known = known.map(|known| Known::from_value(&serde_json::from_str(&known.to_value().to_string()).unwrap()).unwrap());
    shown.check(&Question { team: &team_of(&shown), by: &did(by), who: &who, app: "flowsta-dev", known: known.as_ref(), holders: None, now: T0 + day * DAY }, &NoRecords).unwrap()
}

/// Which of those asked about are in the team.
fn in_team(answer: &Answer) -> Vec<bool> {
    answer.people.iter().map(|person| person.in_team).collect()
}

fn remove(seed: u8) -> teams::Act {
    teams::Act::Remove { member: did(seed) }
}

#[test]
fn a_server_hears_what_a_person_may_do_in_its_app_and_of_nobody_else() {
    let shown = group(&[1, 2, 3]);
    let answer = ask(&shown, 2, &[2, 9], None, 1);
    assert_eq!((answer.title.as_str(), answer.ended, answer.team == team_of(&shown), answer.number, answer.stands), ("Tool Co", false, true, 0, Stands::Newest));
    assert_eq!(answer.people.len(), 2, "only those asked about");
    let mut both = vec![KEYS.to_string(), SEE.to_string()];
    both.sort();
    assert_eq!(answer.people[0].can, both, "this app's powers and no other's");
    assert_eq!((in_team(&answer), answer.people[1].can.len()), (vec![true, false], 0));
    // What the server keeps names nobody, and holds no other app's powers.
    let kept = answer.known.to_value().to_string();
    assert!(!kept.contains("did:flowsta") && !kept.contains("app:other") && kept.contains(&mark(&team_of(&shown), &did(3))));

    // Another team than the one the server expects.
    let other = ShownTeam::check(&shown, &Question { team: &"0".repeat(64), by: &did(1), who: &[], app: "flowsta-dev", known: None, holders: None, now: T0 }, &NoRecords);
    assert_eq!(other, Err(Refused::AnotherTeam));
}

#[test]
fn a_change_nobody_was_entitled_to_make_changes_nothing() {
    let mut shown = group(&[1, 2, 3]);
    let team = team_of(&shown);
    // One person alone cannot remove another.
    shown.entries.push(change_after(&shown, (&team, 0), remove(3), &[1]));
    assert_eq!(in_team(&ask(&shown, 1, &[3], None, 1)), [true]);
    // Nor can a changed signature, or a founding agreement someone edited.
    let mut entry = change_after(&shown, (&team, 0), remove(3), &[1, 2]);
    entry.signatures[1].signature[0] ^= 1;
    shown.entries.push(entry);
    assert_eq!(in_team(&ask(&shown, 1, &[3], None, 1)), [true]);
    shown.founding["title"] = "Mine".into();
    let edited = shown.check(&Question { team: &team, by: &did(1), who: &[], app: "flowsta-dev", known: None, holders: None, now: T0 + DAY }, &NoRecords);
    assert!(matches!(edited, Err(Refused::NotATeam(_))));
}

/// Takes back a proposal nobody made: a change any person may place alone,
/// and that takes nothing from anyone.
fn nothing(n: u8) -> teams::Act {
    teams::Act::TakeBack { proposal: hex::encode([n; 32]) }
}

/// `shown` with this change in it too, and these people's notes on it,
/// written on this day.
fn with(shown: &ShownTeam, entry: &teams::Entry, noted: &[u8], day: u64) -> ShownTeam {
    let mut with = shown.clone();
    with.entries.push(entry.clone());
    with.heads.extend(noted.iter().map(|seed| note(shown, *seed, &entry.hash(), entry.number, day)));
    with
}

/// This change with one more person's own signature on it: its hash stays.
fn also_signed(entry: &teams::Entry, by: u8) -> teams::Entry {
    let mut entry = entry.clone();
    let (team, hash, at) = (entry.proposal.team.clone(), entry.proposal.hash(), entry.proposal.at + 5);
    entry.signatures.insert(0, sign(by, &teams::sign_text(&team, &hash, &did(by), at), at));
    entry
}

fn add(shown: &ShownTeam, who: u8) -> teams::Act {
    let state = state_of(shown);
    teams::Act::Add { member: did(who), kind: teams::Kind::Person, roles: state.members[0].roles.clone(), answers_to: None, answers_to_role: None, until: None, agreement: state.rules.hash.clone() }
}

#[test]
fn someone_removed_cannot_show_the_team_as_it_was() {
    let team = team_removing_with(&[1, 2, 3, 4], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let after = with(&team, &removal, &[], 1);
    let told = ask(&after, 1, &[1, 3], None, 1);
    assert_eq!((in_team(&told), told.stands), (vec![true, false], Stands::Newest));
    // 3 shows the team from before. It is older, and they stay out.
    let old = ask(&team, 3, &[3, 2], Some(&told.known), 2);
    assert_eq!((in_team(&old), old.stands, &old.known), (vec![false, true], Stands::Older, &told.known));

    // 3 places a change of their own at that point, notes it, signs the
    // removal too, and leaves out whatever anyone else wrote.
    let own = change_after(&team, (&id, 0), nothing(7), &[3]);
    for removal in [removal.clone(), also_signed(&removal, 3)] {
        let doctored = with(&with(&team, &own, &[3], 2), &removal, &[], 2);
        assert_eq!(state_of(&doctored).head, own.hash(), "read by itself, it stands");
        for by in [3, 4] {
            let answer = ask(&doctored, by, &[3, 2], Some(&told.known), 2);
            assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![false, true], Stands::Parted, &told.known));
        }
    }
    // Nor do they bring anyone else in that way.
    let brings = change_after(&team, (&id, 0), add(&team, 8), &[3, 8]);
    assert_eq!(in_team(&ask(&with(&team, &brings, &[3, 8], 2), 4, &[8, 3], Some(&told.known), 2)), [false, false]);
    // Nor with one friend in the team. With two, more people have moved on
    // to theirs than stand behind the removal.
    assert_eq!(in_team(&ask(&with(&team, &own, &[3, 4], 2), 4, &[3], Some(&told.known), 2)), [false]);
    assert_eq!(in_team(&ask(&with(&team, &own, &[3, 4, 2], 2), 4, &[3], Some(&told.known), 2)), [true]);
    // Their notes from before the server was told count for nothing.
    assert_eq!(in_team(&ask(&with(&team, &own, &[3, 4, 2], 1), 4, &[3], Some(&told.known), 2)), [false]);
}

#[test]
fn everyone_who_stood_behind_a_removal_counts_whenever_they_joined() {
    // 3 and 4 began the team; 1, 2 and 5 joined, and 1 removed 3.
    let mut team = team_removing_with(&[3, 4], 1);
    let id = team_of(&team);
    let before = team.clone();
    for who in [1, 2, 5] {
        let act = add(&team, who);
        change(&mut team, act, &[3, who]);
    }
    let state = state_of(&team);
    let removal = change_after(&team, (&state.head, state.number), remove(3), &[1]);
    let told = ask(&with(&team, &removal, &[1, 2, 5], 1), 1, &[3], None, 1).known;
    // A line that parts where only 3 and 4 were in the team: it brings 3
    // back for nobody, and those who joined since are in all the same.
    let own = change_after(&before, (&id, 0), nothing(7), &[3]);
    let answer = ask(&with(&before, &own, &[3, 4], 2), 4, &[3, 2], Some(&told), 2);
    assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![false, true], Stands::Parted, &told));
}

#[test]
fn who_stood_behind_a_change_is_not_forgotten() {
    let team = team_removing_with(&[1, 2, 3, 4, 5], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let told = ask(&with(&team, &removal, &[1, 2], 1), 1, &[3], None, 1).known;
    // 1 leaves; then 4, a friend of 3, shows it with every note left out.
    let leaving = change_after(&team, (&removal.hash(), 1), teams::Act::Leave, &[1]);
    let bare = with(&with(&team, &removal, &[], 2), &leaving, &[], 2);
    let told = ask(&bare, 4, &[4], Some(&told), 2).known;
    assert_eq!((told.kept.len(), told.kept[0].stood.len()), (1, 2));
    let own = change_after(&team, (&id, 0), nothing(7), &[3]);
    assert_eq!(in_team(&ask(&with(&team, &own, &[3, 4, 5], 3), 4, &[3], Some(&told), 3)), [false]);
}

#[test]
fn a_change_shown_to_a_server_alone_holds_up_nobody_and_saves_nobody() {
    // 3 shows the server a change and never puts it in the team.
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let hidden = change_after(&team, (&id, 0), nothing(7), &[3]);
    let told = ask(&with(&team, &hidden, &[3], 1), 3, &[3], None, 1).known;
    let answer = ask(&team, 1, &[1, 2], Some(&told), 2);
    assert_eq!((in_team(&answer), answer.stands), (vec![true, true], Stands::Older));
    // 1 removes them: they are out at once, and stay out when they show
    // theirs again or go on from it.
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let real = with(&team, &removal, &[], 2);
    let now = ask(&real, 1, &[1, 3], Some(&told), 2);
    assert_eq!((in_team(&now), now.stands, now.known.kept.len()), (vec![true, false], Stands::Parted, 2));
    let more = change_after(&team, (&hidden.hash(), 1), nothing(8), &[3]);
    let theirs = with(&with(&team, &hidden, &[3], 3), &more, &[3], 3);
    let now = ask(&theirs, 3, &[3, 1], Some(&now.known), 3);
    assert_eq!(in_team(&now), [false, true]);
    // Someone new waits until it is settled: two have noted the team's own.
    let joins = change_after(&real, (&removal.hash(), 1), add(&real, 5), &[1, 5]);
    let real = with(&real, &joins, &[], 3);
    let waits = ask(&real, 1, &[5, 1], Some(&now.known), 4);
    assert_eq!((in_team(&waits), waits.stands), (vec![false, true], Stands::Parted));
    let settled = ask(&with(&real, &joins, &[1, 2], 5), 2, &[5, 1, 3], Some(&waits.known), 5);
    assert_eq!((in_team(&settled), settled.stands, settled.known.kept.len()), (vec![true, true, false], Stands::Newest, 1));
}

#[test]
fn two_changes_at_one_moment_settle_once_people_have_moved_on() {
    // 1 and 2 remove 3; at the same moment they also remove 4. The server
    // hears of the one that then loses.
    let team = group(&[1, 2, 3, 4]);
    let id = team_of(&team);
    let (a, b) = (change_after(&team, (&id, 0), remove(3), &[1, 2]), change_after(&team, (&id, 0), remove(4), &[1, 2]));
    let both = with(&with(&team, &a, &[], 1), &b, &[], 1);
    let (lost, won, gone) = if state_of(&both).head == a.hash() { (b, a, [3, 4]) } else { (a, b, [4, 3]) };
    let told = ask(&with(&team, &lost, &[], 1), 1, &[1], None, 1).known;
    // Shown both with nobody's note yet, neither is in.
    let answer = ask(&both, 1, &gone, Some(&told), 2);
    assert_eq!((in_team(&answer), answer.stands), (vec![false, false], Stands::Parted));
    // Once both have moved on, only the team's own removal counts.
    let noted = with(&both, &won, &[1, 2], 3);
    let answer = ask(&noted, 1, &gone, Some(&answer.known), 3);
    assert_eq!((in_team(&answer), answer.stands, answer.known.kept.len()), (vec![false, true], Stands::Newest, 1));
}

#[test]
fn a_tool_paused_in_one_line_is_paused_until_it_is_settled() {
    let team = group(&[1, 2, 3]);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(7), &[1]);
    let told = ask(&with(&team, &first, &[], 1), 1, &[], None, 1).known;
    let pause = change_after(&team, (&id, 0), teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[2]);
    let paused = ask(&with(&team, &pause, &[], 2), 2, &[1, 2], Some(&told), 2);
    assert_eq!((in_team(&paused), paused.stands), (vec![true, true], Stands::Parted));
    assert!(paused.people.iter().all(|person| person.can.is_empty() && person.ask.is_empty()));
    // The team went on from the first, and two have noted it since.
    let on = ask(&with(&team, &first, &[1, 3], 3), 1, &[1], Some(&paused.known), 3);
    assert_eq!((on.people[0].can.len(), on.stands), (2, Stands::Newest));
}

#[test]
fn many_lines_are_kept_as_a_few_and_take_what_each_took() {
    let team = team_removing_with(&[1, 2, 3, 4, 5, 6, 7, 8], 1);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(7), &[2]);
    let mut known = ask(&with(&team, &first, &[], 1), 2, &[], None, 1).known;
    for who in 3..=7 {
        let removal = change_after(&team, (&id, 0), remove(who), &[1]);
        known = ask(&with(&team, &removal, &[], 1), 1, &[], Some(&known), 2).known;
        assert!(known.kept.len() <= KEPT_MAX);
    }
    assert_eq!(in_team(&ask(&team, 8, &[3, 4, 5, 6, 7, 8, 1], Some(&known), 3)), [false, false, false, false, false, true, true]);
    // Someone who is in none of them adds nothing to what is kept.
    let pause = change_after(&team, (&id, 0), teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[2]);
    assert_eq!(ask(&with(&team, &pause, &[], 1), 9, &[], Some(&known), 3).known, known);
}

#[test]
fn someone_removed_brings_nobody_in_by_going_on_with_a_line_of_their_own() {
    // 3 shows a harmless change first, so that theirs is the first line.
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let hidden = with(&team, &change_after(&team, (&id, 0), nothing(7), &[3]), &[], 1);
    let told = ask(&hidden, 3, &[], None, 1).known;
    let brings = with(&hidden, &change_after(&hidden, (&state_of(&hidden).head, 1), add(&hidden, 8), &[3, 8]), &[], 2);
    let removal = with(&team, &change_after(&team, (&id, 0), remove(3), &[1]), &[], 2);
    // Before they were removed or after, whoever they add waits with them.
    let known = ask(&removal, 1, &[], Some(&told), 2).known;
    assert_eq!(in_team(&ask(&brings, 3, &[3, 8, 1], Some(&known), 3)), [false, false, true]);
    let known = ask(&brings, 3, &[], Some(&told), 2).known;
    assert_eq!(in_team(&ask(&removal, 1, &[3, 8, 1], Some(&known), 3)), [false, false, true]);
}

#[test]
fn a_later_last_day_counts_only_in_the_line_answers_are_read_from() {
    let mut team = team_removing_with(&[1, 2, 3], 1);
    let state = state_of(&team);
    let (day, agreement) = (T0 + 30 * DAY, state.rules.hash.clone());
    change(&mut team, teams::Act::Add { member: did(4), kind: teams::Kind::Person, roles: state.members[0].roles.clone(), answers_to: None, answers_to_role: None, until: Some(day), agreement: agreement.clone() }, &[1, 4]);
    let head = state_of(&team).head;
    let real = with(&team, &change_after(&team, (&head, 1), remove(2), &[1]), &[], 1);
    let told = ask(&real, 1, &[], None, 1).known;
    // 2, whom the team removed, keeps 4 longer in a line of their own.
    let longer = with(&team, &change_after(&team, (&head, 1), teams::Act::RenewMember { member: did(4), until: Some(day + 30 * DAY), agreement }, &[2]), &[], 1);
    assert_eq!(in_team(&ask(&longer, 2, &[4, 1], None, 31)), [true, true], "read by itself, they are in");
    assert_eq!(in_team(&ask(&longer, 2, &[4, 1], Some(&told), 31)), [false, true]);
    assert_eq!(in_team(&ask(&real, 1, &[4], Some(&told), 29)), [true]);
}

#[test]
fn people_someone_adds_to_a_line_of_their_own_do_not_hold_the_team_up() {
    let team = team_removing_with(&[1, 2, 3, 4, 5], 1);
    let id = team_of(&team);
    let first = with(&team, &change_after(&team, (&id, 0), nothing(7), &[1]), &[], 1);
    let told = ask(&first, 1, &[], None, 1).known;
    let mut hidden = team.clone();
    for who in 11..=14 {
        let act = add(&hidden, who);
        change(&mut hidden, act, &[2, who]);
    }
    change(&mut hidden, teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[2]);
    let paused = ask(&hidden, 2, &[1], Some(&told), 2);
    assert!(paused.people[0].can.is_empty());
    let entry = first.entries[0].clone();
    let on = ask(&with(&first, &entry, &[1, 3], 3), 1, &[1, 11], Some(&paused.known), 3);
    assert_eq!((in_team(&on), on.people[0].can.len(), on.stands), (vec![true, false], 2, Stands::Newest));
}

#[test]
fn lines_put_together_take_nothing_that_was_settled_before_they_parted() {
    // The team paused a tool and started it again, and went on.
    let team = team_removing_with(&[1, 2, 3, 4, 5, 6, 7, 8], 1);
    let id = team_of(&team);
    let mut base = team.clone();
    let pause = change(&mut base, teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[1]);
    change(&mut base, teams::Act::ResumeTool { tool: "app:flowsta-dev".into(), since: pause.hash() }, &[1]);
    let head = state_of(&base).head;
    let first = with(&base, &change_after(&base, (&head, 2), nothing(7), &[1]), &[], 1);
    let mut known = ask(&first, 1, &[], None, 1).known;
    // One line parts from it at the start, and the others after that.
    known = ask(&with(&team, &change_after(&team, (&id, 0), remove(8), &[1]), &[], 1), 1, &[], Some(&known), 2).known;
    for who in [5, 6, 7] {
        known = ask(&with(&base, &change_after(&base, (&head, 2), remove(who), &[1]), &[], 1), 1, &[], Some(&known), 2).known;
    }
    assert!(known.kept.len() <= KEPT_MAX);
    let answer = ask(&first, 1, &[1, 5, 6, 7, 8], Some(&known), 3);
    assert_eq!((in_team(&answer), answer.people[0].can.len()), (vec![true, false, false, false, false], 2));
}

#[test]
fn someone_put_out_has_no_say_in_it_and_adds_nothing_more() {
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    // 3's own harmless change was told first. One note settles it: the
    // other person in the team says nothing, and 3 is not counted.
    let hidden = with(&team, &change_after(&team, (&id, 0), nothing(7), &[3]), &[], 1);
    let told = ask(&hidden, 3, &[], None, 1).known;
    let settled = ask(&with(&team, &removal, &[1], 2), 1, &[1, 3], Some(&told), 2);
    assert_eq!((in_team(&settled), settled.stands, settled.known.kept.len()), (vec![true, false], Stands::Newest, 1));
    // Where it takes two, someone who brought in a second person first
    // could not have removed them at that point: 3 is counted.
    let two = group(&[1, 2, 3, 4]);
    let hidden = with(&two, &change_after(&two, (&team_of(&two), 0), nothing(7), &[3]), &[], 1);
    let told = ask(&hidden, 3, &[], None, 1).known;
    let mut theirs = two.clone();
    let act = add(&two, 11);
    change(&mut theirs, act, &[1, 11]);
    let removal = change(&mut theirs, remove(3), &[1, 11]);
    theirs.heads.push(note(&two, 1, &removal.hash(), 2, 2));
    let answer = ask(&theirs, 1, &[3], Some(&told), 2);
    assert_eq!((answer.stands, answer.known.kept.len()), (Stands::Parted, 2));

    // 3 showed a line that pauses a tool, and the team then removed them:
    // what they add to it changes nothing that is kept.
    let first = with(&team, &change_after(&team, (&id, 0), nothing(8), &[1]), &[], 1);
    let told = ask(&first, 1, &[], None, 1).known;
    let paused = with(&team, &change_after(&team, (&id, 0), teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[3]), &[], 1);
    let known = ask(&paused, 3, &[], Some(&told), 1).known;
    let gone = with(&first, &change_after(&first, (&state_of(&first).head, 1), remove(3), &[1]), &[], 2);
    let known = ask(&gone, 1, &[], Some(&known), 2).known;
    let more = with(&paused, &change_after(&paused, (&state_of(&paused).head, 1), nothing(9), &[3]), &[], 3);
    assert_eq!(ask(&more, 3, &[], Some(&known), 3).known, known);
}

#[test]
fn a_line_that_keeps_growing_is_settled_by_notes_since_it_was_first_told_of() {
    let team = team_removing_with(&[1, 2, 3, 4], 1);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(7), &[1]);
    let told = ask(&with(&team, &first, &[], 1), 1, &[], None, 1).known;
    let mut theirs = with(&team, &change_after(&team, (&id, 0), teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[2]), &[], 1);
    let mut known = ask(&theirs, 2, &[], Some(&told), 2).known;
    for n in 0..3 {
        change(&mut theirs, nothing(20 + n), &[2]);
        known = ask(&theirs, 2, &[], Some(&known), 4).known;
    }
    // Two noted the team's own on the day between.
    let on = ask(&with(&team, &first, &[1, 3], 3), 1, &[1], Some(&known), 5);
    assert_eq!((on.people[0].can.len(), on.stands), (2, Stands::Newest));
}

#[test]
fn whoever_lost_a_power_by_a_new_agreement_does_not_settle_that_either() {
    let team = team_needing(&[1, 2, 3, 4], &[("change_agreement", 1), ("tighten", 1)]);
    let id = team_of(&team);
    let mut document = team.founding.clone();
    document["replaces"] = id.clone().into();
    teams::without_keys(&mut document);
    document["made_at"] = "2027-01-06T09:00:00Z".into();
    for block in document["blocks"].as_array_mut().unwrap() {
        if block["block"] == "roles" {
            block["custom"]["roles"]["member"].as_array_mut().unwrap().retain(|power| power != SEE);
            block["custom"]["says"].as_object_mut().unwrap().remove(SEE);
        }
    }
    let less = with(&team, &change_after(&team, (&id, 0), teams::Act::ChangeAgreement { document, stage: None }, &[1]), &[], 1);
    assert_eq!(state_of(&less).number, 1, "the change holds");
    let told = ask(&less, 1, &[4], None, 1);
    assert_eq!(told.people[0].can, [KEYS]);
    let own = with(&team, &change_after(&team, (&id, 0), nothing(7), &[4]), &[], 2);
    let noted = with(&own, &own.entries[0].clone(), &[3, 4], 2);
    let answer = ask(&noted, 4, &[4], Some(&told.known), 2);
    assert_eq!((answer.people[0].can.clone(), answer.stands), (vec![KEYS.to_string()], Stands::Parted));
}

#[test]
fn someone_whose_role_was_taken_gives_nobody_anything_by_going_on_with_their_own() {
    // 1, 2 and 3 lead; whoever leads holds both powers, and others one.
    let team = team_with(&[1, 2, 3, 4], &[("remove_member", 1), ("give_role", 1)], |name, block| match name {
        "parties" => block["roles"]["lead"] = json!([did(1), did(2), did(3)]),
        "roles" => {
            let mut may = block["custom"]["roles"]["member"].as_array().unwrap().clone();
            may.push("give_role".into());
            block["custom"]["roles"] = json!({ "lead": may, "member": ["read", "contribute", SEE] });
        }
        _ => {}
    });
    let (id, state) = (team_of(&team), state_of(&team));
    let hidden = with(&team, &change_after(&team, (&id, 0), nothing(7), &[3]), &[], 1);
    let told = ask(&hidden, 3, &[], None, 1).known;
    let taken = with(&team, &change_after(&team, (&id, 0), teams::Act::TakeRole { member: did(3), role: "lead".into() }, &[1]), &[], 2);
    assert_eq!(state_of(&taken).number, 1, "the change holds");
    let known = ask(&taken, 1, &[], Some(&told), 2).known;
    let mut theirs = hidden.clone();
    change(&mut theirs, teams::Act::GiveRole { member: did(4), role: "lead".into(), agreement: state.rules.hash.clone() }, &[3, 4]);
    let act = add(&theirs, 8);
    change(&mut theirs, act, &[3, 8]);
    let can = |answer: &Answer| answer.people.iter().map(|person| person.can.len()).collect::<Vec<_>>();
    let alone = ask(&theirs, 3, &[3, 4, 8, 1], None, 3);
    assert_eq!((in_team(&alone)[2], can(&alone)[1]), (true, 2), "read by itself, they have it");
    let answer = ask(&theirs, 3, &[3, 4, 8, 1], Some(&known), 3);
    assert_eq!((in_team(&answer), can(&answer), answer.stands), (vec![true, true, false, true], vec![1, 1, 0, 2], Stands::Parted));
}

#[test]
fn a_yes_someone_removed_puts_again_until_later_does_not_count() {
    let team = team_with(&[1, 2, 3, 4], &[("remove_member", 1)], |name, block| {
        if name == "who_may" {
            block["custom"]["how"] = json!({ "member": { KEYS: { "ask": "everyone", "yes_from": ["member"], "needed": 1, "those_who_answer": "may", "waits_hours": 24, "standing_yes": { "up_to_hours": 720 }, "emergency": "no" }, SEE: "do", "app:other:thing": "do" } });
        }
    });
    let id = team_of(&team);
    let yes = |days: u64| teams::Act::StandingYes { member: did(4), power: KEYS.into(), until: T0 + days * DAY, since: id.clone() };
    let mut base = team.clone();
    change(&mut base, yes(2), &[1]);
    let head = state_of(&base).head;
    let longer = with(&base, &change_after(&base, (&head, 1), yes(20), &[3]), &[], 1);
    let told = ask(&longer, 3, &[4], None, 3);
    assert_eq!(told.people[0].can_until.len(), 1);
    let removal = with(&base, &change_after(&base, (&head, 1), remove(3), &[1]), &[], 1);
    let answer = ask(&removal, 1, &[4, 3], Some(&told.known), 3);
    assert_eq!((in_team(&answer), answer.people[0].can_until.len(), answer.people[0].ask.clone()), (vec![true, false], 0, vec![KEYS.to_string()]));
}

#[test]
fn a_removal_is_heard_from_whoever_shows_it() {
    // The server has never seen the team. 3, removed long ago, is the first
    // to show it, and then 5, who joined since.
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let told = ask(&with(&team, &change_after(&team, (&id, 0), nothing(7), &[3]), &[], 1), 3, &[], None, 1).known;
    let mut real = team.clone();
    change(&mut real, remove(3), &[1]);
    let act = add(&real, 5);
    change(&mut real, act, &[1, 5]);
    change(&mut real, teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[5]);
    let heard = ask(&real, 5, &[3, 5, 1], Some(&told), 2);
    assert_eq!((in_team(&heard), heard.stands, heard.known.kept.len()), (vec![false, false, true], Stands::Parted, 2));
    assert_eq!(heard.people[2].can.len(), 2, "what else it took is not");
    assert_eq!(ask(&real, 5, &[], Some(&heard.known), 3).known, heard.known);
    // One that needed someone who came later is not.
    let two = group(&[1, 2, 3]);
    let told = ask(&with(&two, &change_after(&two, (&team_of(&two), 0), nothing(7), &[3]), &[], 1), 3, &[], None, 1).known;
    let mut real = two.clone();
    let act = add(&two, 5);
    change(&mut real, act, &[1, 5]);
    change(&mut real, remove(3), &[1, 5]);
    assert_eq!(ask(&real, 5, &[], Some(&told), 2).known, told);
}

#[test]
fn a_removal_of_long_ago_is_not_heard_from_someone_who_puts_it_in_a_line_of_their_own() {
    // 1 removed 2, and 2 came back. Later 3 was removed.
    let team = team_removing_with(&[1, 2, 3, 4], 1);
    let id = team_of(&team);
    let mut real = team.clone();
    change(&mut real, nothing(7), &[4]);
    let old = change(&mut real, remove(2), &[1]);
    let act = add(&real, 2);
    change(&mut real, act, &[1, 2]);
    change(&mut real, remove(3), &[1]);
    let told = ask(&real, 1, &[2, 3], None, 1);
    assert_eq!(in_team(&told), [true, false]);
    let hash = old.proposal.hash();
    let placed = sign(3, &teams::place_text(&id, &hash, &id, 1, &did(3), old.placed.at), old.placed.at);
    let theirs = with(&team, &teams::Entry { previous: id.clone(), number: 1, placed, ..old }, &[3], 2);
    assert_eq!(state_of(&theirs).number, 1, "read by itself, it holds");
    let answer = ask(&theirs, 3, &[2, 4], Some(&told.known), 2);
    assert_eq!((in_team(&answer), answer.known), (vec![true, true], told.known));
}

#[test]
fn someone_put_out_puts_nobody_out_by_going_on_with_the_first_line() {
    let team = team_removing_with(&[1, 2, 3, 4], 1);
    let id = team_of(&team);
    let hidden = with(&team, &change_after(&team, (&id, 0), nothing(7), &[3]), &[], 1);
    let told = ask(&hidden, 3, &[], None, 1).known;
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let real = with(&team, &removal, &[], 2);
    let known = ask(&real, 1, &[], Some(&told), 2).known;
    let mut theirs = hidden.clone();
    change(&mut theirs, remove(1), &[3]);
    change(&mut theirs, remove(2), &[3]);
    let answer = ask(&theirs, 3, &[1, 2, 3], Some(&known), 3);
    assert_eq!((in_team(&answer), answer.stands), (vec![true, true, false], Stands::Parted));
    let settled = ask(&with(&team, &removal, &[1, 2], 4), 1, &[1, 2, 3], Some(&answer.known), 4);
    assert_eq!((in_team(&settled), settled.stands, settled.known.kept.len()), (vec![true, true, false], Stands::Newest, 1));
}

#[test]
fn a_team_too_large_to_keep_all_of_still_has_people_put_out_of_it() {
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let told = ask(&with(&team, &change_after(&team, (&id, 0), nothing(7), &[1]), &[], 1), 1, &[], None, 1).known;
    let mut beside = team.clone();
    change(&mut beside, remove(3), &[1]);
    change(&mut beside, teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[1]);
    let known = ask(&beside, 1, &[], Some(&told), 2).known;
    let (size, who) = (known.to_value().to_string().len(), |seed: u8| mark(&id, &did(seed)));
    assert_eq!(known.clone().within(size), Some(known.clone()));
    let less = known.clone().within(size - 1).unwrap();
    assert_eq!((less.gives(&who(3)), less.gives(&who(1)).unwrap().can.len()), (None, 0), "what was paused stays so");
    assert_eq!(known.within(100), None);
}

#[test]
fn a_change_that_rests_on_a_time_counts_with_the_nodes_proof_and_not_without() {
    let mut shown = group(&[1, 2, 3]);
    let list = holders(2, &[1, 2, 3]);
    let day = T0 + 30 * DAY;
    let state = state_of(&shown);
    change(&mut shown, teams::Act::Add { member: did(4), kind: teams::Kind::Person, roles: state.members[0].roles.clone(), answers_to: None, answers_to_role: None, until: Some(day), agreement: state.rules.hash.clone() }, &[1, 4]);
    let state = state_of(&shown);
    let end = change_after(&shown, (&state.head, state.number), teams::Act::EndMember { member: did(4), agreement: state.rules.hash.clone() }, &[2]);
    shown.entries.push(end.clone());
    let team = team_of(&shown);
    let check = |shown: &ShownTeam, now: u64| shown.check(&Question { team: &team, by: &did(1), who: &[did(4)], app: "flowsta-dev", known: None, holders: Some(&list), now }, &NoRecords).unwrap();
    // No proof of the time: the change waits. Their last day still counts.
    assert_eq!(check(&shown, day - 1).number, 1);
    assert!(check(&shown, day - 1).people[0].in_team && !check(&shown, day + 1).people[0].in_team);
    let about = proposal_about(&end.proposal.hash());
    let mut early = shown.clone();
    early.timed.push(timed(&about, &[(1, day as i64 - 5), (2, day as i64 - 5)]));
    assert_eq!(check(&early, day - 1).number, 1, "held before the day");
    let mut alone = shown.clone();
    alone.timed.push(timed(&about, &[(1, day as i64 + 5)]));
    assert_eq!(check(&alone, day - 1).number, 1, "one node's word");
    shown.timed.push(timed(&about, &[(1, day as i64 + 5), (2, day as i64 + 9)]));
    assert_eq!(check(&shown, day - 1).number, 2);
}

#[test]
fn what_is_no_history_is_refused_before_it_is_read() {
    let good = group(&[1, 2]).to_value();
    let with = |key: &str, value: Value| {
        let mut changed = good.clone();
        changed[key] = value;
        changed.to_string()
    };
    for wrong in ["".to_string(), "[]".into(), "{}".into(), with("file", json!("flowsta.agreement.v1")), with("entries", json!("x")), with("entries", json!([{}])), with("heads", json!([1])), with("timed", json!([{}])), with("heads", json!(vec![0; HEADS_MAX + 1])), format!("{good}{}", " ".repeat(TEXT_MAX))] {
        assert!(matches!(ShownTeam::from_text(&wrong), Err(Refused::NotATeam(_))), "{}", &wrong[..wrong.len().min(80)]);
    }
    assert!(ShownTeam::from_text(&good.to_string()).is_ok());
}

/// Writes a shown team and its question for the check of the built module
/// (`flowsta-teams-web/web/check.mjs`), where CI asks for it.
#[test]
fn what_the_built_module_is_checked_with() {
    let Ok(folder) = std::env::var("FLOWSTA_TEAM_FIXTURES") else { return };
    let before = group(&[1, 2, 3]);
    let mut after = before.clone();
    change(&mut after, remove(3), &[1, 2]);
    std::fs::create_dir_all(&folder).unwrap();
    // A year of a team of five: a change every other day, and each
    // person's note every day.
    let mut year = group(&[1, 2, 3, 4, 5]);
    let mut at = (team_of(&year), 0u64);
    for day in 0..365u64 {
        if day % 2 == 0 {
            let entry = change_after(&year, (&at.0, at.1), nothing(day as u8), &[1 + (day % 5) as u8]);
            at = (entry.hash(), entry.number);
            year.entries.push(entry);
        }
        let notes: Vec<_> = (1..=5).map(|by| note(&year, by, &at.0, at.1, day + 1)).collect();
        year.heads.extend(notes);
    }
    let year = json!({ "team": team_of(&year), "people": [did(1)], "changes": at.1, "shown": year.to_value().to_string() });
    let out = json!({ "year": year, "team": team_of(&before), "people": [did(1), did(3)], "now": T0 + 366 * DAY, "before": before.to_value().to_string(), "after": after.to_value().to_string() });
    std::fs::write(std::path::Path::new(&folder).join("team.json"), out.to_string()).unwrap();
}

// ---- What somebody could do earlier ----

/// The answers to these questions, asked on this day.
fn could(shown: &ShownTeam, asked: &[Did], now: u64) -> Vec<Could> {
    let list = holders(2, &[1, 2, 3]);
    let history = History { founding: &shown.founding, founding_signed: &shown.founding_signed, entries: &shown.entries, heads: &shown.heads, proposals: &[], timed: &shown.timed, holders: Some(&list) };
    let (record, times) = history.read(&team_of(shown), &NoRecords).unwrap();
    history.could(&record, &times, asked, &NoRecords, now).unwrap()
}

/// The answer to one, on a day long after.
fn then(shown: &ShownTeam, did: Did) -> Could {
    could(shown, &[did], T0 + 300 * DAY)[0]
}

/// A question about the power to see, done on the day the team began.
fn saw<'a>(who: &'a str, at: &'a str) -> Did<'a> {
    Did { who, power: Some(SEE), at, made: T0 + DAY / 2, not_before: &[], person: true }
}

#[test]
fn what_someone_could_do_when_they_did_it_stands_after_they_go() {
    let mut shown = group(&[1, 2, 3]);
    let id = team_of(&shown);
    let before = change(&mut shown, nothing(7), &[1]).hash();
    let removed = change(&mut shown, remove(3), &[1, 2]).hash();
    let (three, nine) = (did(3), did(9));
    // With no change yet the point is the team itself.
    for at in [&id, &before] {
        assert_eq!(then(&shown, saw(&three, at)), Could::Yes);
        assert_eq!(then(&shown, saw(&nine, at)), Could::No, "never in the team");
    }
    assert_eq!(then(&shown, saw(&three, &removed)), Could::No);
    assert_eq!(then(&shown, Did { power: Some("app:flowsta-dev:burn"), ..saw(&three, &before) }), Could::No, "a power nobody has");
    // Back in the team, they could before and after, and not between.
    let act = add(&shown, 3);
    let back = change(&mut shown, act, &[1, 3]).hash();
    assert_eq!([&before, &removed, &back].map(|at| then(&shown, saw(&three, at))), [Could::Yes, Could::No, Could::Yes]);
    // A point nobody here has heard of is not a no.
    assert_eq!(then(&shown, saw(&three, &"ab".repeat(32))), Could::NotKnown);
    assert_eq!(then(&shown, Did { not_before: &["elsewhere"], ..saw(&three, &back) }), Could::NotKnown);
}

#[test]
fn nobody_names_a_point_from_before_what_they_did_it_to() {
    let mut shown = group(&[1, 2, 3]);
    let before = change(&mut shown, nothing(7), &[1]).hash();
    let removed = change(&mut shown, remove(3), &[1, 2]).hash();
    let three = did(3);
    let id = team_of(&shown);
    assert_eq!(then(&shown, Did { not_before: &[&before], ..saw(&three, &before) }), Could::Yes);
    // The poll was made after they were removed: an older point is no help.
    assert_eq!(then(&shown, Did { not_before: &[&removed], ..saw(&three, &before) }), Could::No);
    // Of several limits each one holds, in whatever order they are named:
    // a poll from before, in a space that began with the removal.
    for limits in [[id.as_str(), removed.as_str()], [removed.as_str(), id.as_str()]] {
        assert_eq!(then(&shown, Did { not_before: &limits, ..saw(&three, &before) }), Could::No);
    }
    assert_eq!(then(&shown, Did { not_before: &[&before, "elsewhere"], ..saw(&three, &before) }), Could::NotKnown);
}

#[test]
fn a_point_that_was_set_aside_is_read_where_it_left_the_history() {
    let team = group(&[1, 2, 3]);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(7), &[1]);
    let base = with(&team, &first, &[1, 2, 3], 1);
    // 3 stood on a change of their own, and on another after it. The team went on with the removal.
    let own = change_after(&base, (&first.hash(), 1), nothing(8), &[3]);
    let more = change_after(&base, (&own.hash(), 2), nothing(9), &[3]);
    let gone = change_after(&base, (&first.hash(), 1), remove(3), &[1, 2]);
    let mut shown = with(&with(&base, &own, &[], 1), &more, &[], 1);
    shown = with(&shown, &gone, &[1, 2], 2);
    assert_eq!(state_of(&shown).head, gone.hash(), "the removal went first");
    let three = did(3);
    for at in [&own, &more] {
        assert_eq!(then(&shown, saw(&three, &at.hash())), Could::Yes);
        assert_eq!(then(&shown, Did { not_before: &[&gone.hash()], ..saw(&three, &at.hash()) }), Could::No, "before the removal all the same");
        // A limit that was set aside is read at the same place.
        assert_eq!(then(&shown, Did { not_before: &[&more.hash()], ..saw(&three, &at.hash()) }), Could::Yes);
    }
    // What a change set aside would have given nobody has: 2 alone put this one there.
    let given = change_after(&base, (&first.hash(), 1), add(&base, 8), &[2, 8]);
    shown.entries.push(given.clone());
    assert_eq!(state_of(&shown).head, gone.hash());
    let read = teams::read(&shown.founding, &shown.founding_signed, &shown.entries, &shown.heads, &NoRecords, &|_| None).unwrap();
    assert!(read.set_aside.iter().any(|aside| aside.hash == given.hash() && aside.went_first.is_some()), "it held, and another went first");
    assert_eq!(then(&shown, saw(&did(8), &given.hash())), Could::No);
}

#[test]
fn a_day_that_passed_since_takes_nothing_back() {
    let mut shown = group(&[1, 2, 3]);
    let state = state_of(&shown);
    let last = T0 + 30 * DAY;
    let act = teams::Act::Add { member: did(4), kind: teams::Kind::Person, roles: state.members[0].roles.clone(), answers_to: None, answers_to_role: None, until: Some(last), agreement: state.rules.hash.clone() };
    let at = change(&mut shown, act, &[1, 4]).hash();
    let four = did(4);
    assert_eq!(then(&shown, Did { made: last - 1, ..saw(&four, &at) }), Could::Yes);
    assert_eq!(then(&shown, Did { made: last + 1, ..saw(&four, &at) }), Could::No, "after their last day, the change that ends it not there yet");
    // A time still to come is no later than now.
    assert_eq!(could(&shown, &[Did { made: last + DAY, ..saw(&four, &at) }], last - DAY), [Could::Yes]);
    // The change that ends it rests on the nodes' time. Before it nothing is another, and after it no time helps.
    let state = state_of(&shown);
    let end = change_after(&shown, (&state.head, state.number), teams::Act::EndMember { member: did(4), agreement: state.rules.hash.clone() }, &[2]);
    shown.entries.push(end.clone());
    let ended = |shown: &ShownTeam| then(shown, Did { made: last - 1, ..saw(&four, &end.hash()) });
    assert_eq!(ended(&shown), Could::Yes, "with no time the change waits, and its point is read before it");
    shown.timed.push(timed(&proposal_about(&end.proposal.hash()), &[(1, last as i64 + 5), (2, last as i64 + 9)]));
    assert_eq!((ended(&shown), then(&shown, Did { made: last - 1, ..saw(&four, &at) })), (Could::No, Could::Yes));
}

/// A team where 1 and 2 lead and hold both powers, 3 is a member who only
/// sees, and a helper is a role an AI can have.
fn led() -> ShownTeam {
    team_with(&[1, 2, 3], &[("remove_member", 1), ("give_role", 1)], |name, block| match name {
        "parties" => block["roles"]["lead"] = json!([did(1), did(2)]),
        "roles" => {
            let mut may = block["custom"]["roles"]["member"].as_array().unwrap().clone();
            may.push("give_role".into());
            block["custom"]["roles"] = json!({ "lead": may, "member": ["read", "contribute", SEE], "helper": ["read", SEE] });
            block["custom"]["open_to_ais"] = json!([SEE]);
        }
        "who_may" => {
            block["custom"]["how"] = json!({ "member": { SEE: "do" }, "helper": { SEE: "do" } });
            block["custom"]["join"] = json!({ "by_link": true, "let_in": ["lead"], "anyone_as": "helper" });
        }
        _ => {}
    })
}

#[test]
fn a_role_taken_and_given_back() {
    let mut shown = led();
    let (id, rules, two) = (team_of(&shown), state_of(&shown).rules.hash.clone(), did(2));
    let taken = change(&mut shown, teams::Act::TakeRole { member: did(2), role: "lead".into() }, &[1, 2]).hash();
    let back = change(&mut shown, teams::Act::GiveRole { member: did(2), role: "lead".into(), agreement: rules }, &[1, 2]).hash();
    let keys = |at| Did { power: Some(KEYS), ..saw(&two, at) };
    assert_eq!([&id, &taken, &back].map(|at| then(&shown, keys(at))), [Could::Yes, Could::No, Could::Yes]);
    assert_eq!(then(&shown, saw(&two, &taken)), Could::Yes, "what their other role lets them do");
}

#[test]
fn someone_who_came_by_a_link_counts_once_the_team_gives_them_a_role() {
    let mut shown = led();
    let (team, rules) = (team_of(&shown), state_of(&shown).rules.hash.clone());
    let link = hex::encode(node(41));
    let opened = change(&mut shown, teams::Act::OpenLink { key: link.clone(), until: T0 + 90 * DAY, agreement: rules.clone() }, &[1]);
    let signed = hex::encode(key(41).sign(teams::join_text(&team, &link, &did(5), &rules).as_bytes()).to_bytes());
    let mut join = change_after(&shown, (&opened.hash(), 1), teams::Act::Join { key: link, signed, agreement: rules.clone() }, &[5]);
    join.proposal.open_until = Some(join.proposal.at + 2 * DAY);
    let (about, at) = (join.proposal.hash(), join.proposal.at);
    join.signatures = vec![agree(&state_of(&shown), &join.proposal, 5, at + 1)];
    join.placed = sign(5, &teams::place_text(&team, &join.placed_as(), &opened.hash(), 2, &did(5), at + 2), at + 2);
    shown.entries.push(join.clone());
    shown.timed.push(timed(&proposal_about(&about), &[(1, (T0 + DAY) as i64), (2, (T0 + DAY) as i64 + 9)]));
    let given = change_after(&shown, (&join.hash(), 2), teams::Act::GiveRole { member: did(5), role: "member".into(), agreement: rules }, &[1, 5]);
    shown.entries.push(given.clone());
    let (five, points) = (did(5), [opened.hash(), join.hash(), given.hash()]);
    let all = |did: Did| points.each_ref().map(|at| then(&shown, Did { at, ..did }));
    assert_eq!(all(saw(&five, "")), [Could::No, Could::No, Could::Yes]);
    assert_eq!(all(Did { power: None, person: false, ..saw(&five, "") }), [Could::No, Could::No, Could::Yes], "nor are they taking part until then");
}

#[test]
fn nobody_could_while_a_tool_was_paused_or_they_were_suspended_or_once_the_team_ended() {
    let mut shown = group(&[1, 2, 3]);
    let (two, rules) = (did(2), state_of(&shown).rules.hash.clone());
    let paused = change(&mut shown, teams::Act::PauseTool { tool: "app:flowsta-dev".into() }, &[1]).hash();
    let since = state_of(&shown).head;
    let on = change(&mut shown, teams::Act::ResumeTool { tool: "app:flowsta-dev".into(), since }, &[1]).hash();
    let suspended = change(&mut shown, teams::Act::Suspend { member: did(2), agreement: rules.clone() }, &[1, 3]).hash();
    let lifted = change(&mut shown, teams::Act::Unsuspend { member: did(2), agreement: rules }, &[1, 3]).hash();
    let ended = change(&mut shown, teams::Act::EndTeam, &[1, 2, 3]).hash();
    // The team has ended, and what was done before still counts.
    let points = [&paused, &on, &suspended, &lifted, &ended];
    assert_eq!(points.map(|at| then(&shown, saw(&two, at))), [Could::No, Could::Yes, Could::No, Could::Yes, Could::No]);
    // Whether they were taking part at all: a paused tool has nothing to do with that.
    assert_eq!(points.map(|at| then(&shown, Did { power: None, ..saw(&two, at) })), [Could::Yes, Could::Yes, Could::No, Could::Yes, Could::No]);
}

#[test]
fn a_new_agreement_takes_a_power_from_then_on() {
    let mut shown = team_needing(&[1, 2, 3, 4], &[("change_agreement", 1), ("tighten", 1)]);
    let id = team_of(&shown);
    let mut document = shown.founding.clone();
    document["replaces"] = id.clone().into();
    teams::without_keys(&mut document);
    document["made_at"] = "2027-01-06T09:00:00Z".into();
    for block in document["blocks"].as_array_mut().unwrap() {
        if block["block"] == "roles" {
            block["custom"]["roles"]["member"].as_array_mut().unwrap().retain(|power| power != SEE);
            block["custom"]["says"].as_object_mut().unwrap().remove(SEE);
        }
    }
    let less = change(&mut shown, teams::Act::ChangeAgreement { document, stage: None }, &[1]).hash();
    let four = did(4);
    assert_eq!([&id, &less].map(|at| then(&shown, saw(&four, at))), [Could::Yes, Could::No]);
    assert_eq!(then(&shown, Did { power: Some(KEYS), ..saw(&four, &less) }), Could::Yes);
}

#[test]
fn a_power_held_by_asking_counts_while_a_yes_stood_for_it() {
    let mut shown = team_with(&[1, 2, 3, 4], &[], |name, block| {
        if name == "who_may" {
            block["custom"]["how"] = json!({ "member": { KEYS: { "ask": "everyone", "yes_from": ["member"], "needed": 1, "those_who_answer": "may", "waits_hours": 24, "standing_yes": { "up_to_hours": 720 }, "emergency": "no" }, SEE: "do", "app:other:thing": "do" } });
        }
    });
    let (id, four) = (team_of(&shown), did(4));
    let yes = change(&mut shown, teams::Act::StandingYes { member: did(4), power: KEYS.into(), until: T0 + 2 * DAY, since: id.clone() }, &[1]).hash();
    let over = change(&mut shown, teams::Act::EndStandingYes { member: did(4), power: KEYS.into() }, &[1]).hash();
    let keys = |at| Did { power: Some(KEYS), made: T0 + DAY, ..saw(&four, at) };
    assert_eq!([&id, &yes, &over].map(|at| then(&shown, keys(at))), [Could::No, Could::Yes, Could::No]);
    assert_eq!(then(&shown, Did { made: T0 + 3 * DAY, ..keys(&yes) }), Could::No, "after its own end");
}

#[test]
fn an_ai_counts_where_anyone_does_and_a_computer_that_keeps_copies_never() {
    let mut shown = led();
    let agreement = state_of(&shown).rules.hash.clone();
    let ai = teams::Act::Add { member: did(8), kind: teams::Kind::Ai, roles: vec!["helper".into()], answers_to: Some(did(3)), answers_to_role: None, until: Some(T0 + 60 * DAY), agreement: agreement.clone() };
    let at = change(&mut shown, ai, &[1, 3]).hash();
    let (eight, nine) = (did(8), did(9));
    let anyone = |at| Did { person: false, ..saw(&eight, at) };
    assert_eq!((then(&shown, anyone(&at)), then(&shown, saw(&eight, &at))), (Could::Yes, Could::No));
    let paused = change(&mut shown, teams::Act::PauseAi { ai: did(8) }, &[1]).hash();
    assert_eq!(then(&shown, anyone(&paused)), Could::No);
    let keeps = change(&mut shown, teams::Act::Add { member: did(9), kind: teams::Kind::Keeper, roles: Vec::new(), answers_to: None, answers_to_role: None, until: None, agreement }, &[1]).hash();
    assert_eq!(then(&shown, Did { person: false, ..saw(&nine, &keeps) }), Could::No);
    // It went when whoever answers for it did, and what it did before stands.
    let gone = change(&mut shown, remove(3), &[1]).hash();
    assert_eq!([&at, &gone].map(|at| then(&shown, anyone(at))), [Could::Yes, Could::No]);
}

#[test]
fn an_ai_can_nothing_once_whoever_answers_for_it_is_past_their_day() {
    let mut shown = led();
    let (agreement, last) = (state_of(&shown).rules.hash.clone(), T0 + 30 * DAY);
    change(&mut shown, teams::Act::Add { member: did(4), kind: teams::Kind::Person, roles: vec!["member".into()], answers_to: None, answers_to_role: None, until: Some(last), agreement: agreement.clone() }, &[1, 4]);
    let ai = teams::Act::Add { member: did(8), kind: teams::Kind::Ai, roles: vec!["helper".into()], answers_to: Some(did(4)), answers_to_role: None, until: Some(T0 + 60 * DAY), agreement };
    let at = change(&mut shown, ai, &[1, 4]).hash();
    let eight = did(8);
    let made = |made| then(&shown, Did { made, person: false, ..saw(&eight, &at) });
    assert_eq!((made(last - 1), made(last + 1)), (Could::Yes, Could::No));
}

#[test]
fn many_questions_are_answered_in_their_order() {
    let mut shown = group(&[1, 2, 3]);
    let removed = change(&mut shown, remove(3), &[1, 2]).hash();
    let id = team_of(&shown);
    let (one, three) = (did(1), did(3));
    let asked = [saw(&three, &removed), saw(&three, &id), saw(&one, "nowhere"), saw(&one, &removed)];
    assert_eq!(could(&shown, &asked, T0 + DAY), [Could::No, Could::Yes, Could::NotKnown, Could::Yes]);
    assert!(could(&shown, &[], T0 + DAY).is_empty());
}

// ---- Whose word a note is ----

/// The same note, signed with the identity's own key: what a stolen device
/// can always make, whatever was taken off.
fn by_the_identitys_key_alone(note: &teams::Head, by: u8) -> teams::Head {
    let mut bare = note.clone();
    (bare.signed.device_key, bare.signed.certificate) = (None, None);
    bare.signed.signature = key(by).sign(note.text().as_bytes()).to_bytes().to_vec();
    bare
}

#[test]
fn a_note_by_an_identitys_key_alone_stands_behind_nothing() {
    let mut shown = group(&[1, 2, 3]);
    let first = change(&mut shown, nothing(1), &[1]);
    let good = note(&shown, 2, &first.hash(), 1, 1);
    let kept = |notes: &[teams::Head]| ask(&ShownTeam { heads: notes.to_vec(), ..shown.clone() }, 1, &[1], None, 2).known.to_value();
    assert_ne!(kept(&[good.clone()]), kept(&[]));
    assert_eq!(kept(&[by_the_identitys_key_alone(&good, 2)]), kept(&[]));
}

#[test]
fn days_begin_by_no_note_an_identitys_key_made_alone() {
    let mut shown = team_with(&[1, 2, 3], &[], |name, block| {
        if name == "who_may" {
            block["custom"]["leave_notice"] = json!({ "days": 7 });
        }
    });
    let agreement = state_of(&shown).rules.hash;
    let notice = change(&mut shown, teams::Act::Notice { agreement }, &[3]);
    let list = holders(2, &[1, 2, 3]);
    let held = |about: &str, day: i64| timed(about, &[(1, T0 as i64 + day * DAY as i64), (2, T0 as i64 + day * DAY as i64)]);
    let (own, other) = (note(&shown, 3, &notice.hash(), 1, 2), note(&shown, 2, &notice.hash(), 1, 3));
    let began = |notes: &[teams::Head]| {
        let mut shown = ShownTeam { heads: notes.to_vec(), ..shown.clone() };
        shown.timed = vec![held(&notice.hash(), 1)];
        shown.timed.extend(notes.iter().map(|note| held(&crate::head_about(note), 4)));
        let history = History { founding: &shown.founding, founding_signed: &shown.founding_signed, entries: &shown.entries, heads: &shown.heads, proposals: &[], timed: &shown.timed, holders: Some(&list) };
        history.read(&team_of(&shown), &NoRecords).unwrap().1.get(&notice.hash()).copied()
    };
    assert_eq!(began(&[own.clone()]), None, "nobody else has seen it");
    assert_eq!(began(&[own.clone(), by_the_identitys_key_alone(&other, 2)]), None);
    assert_eq!(began(&[own, other]), Some(T0 + 4 * DAY));
}

/// The change that takes this person's only device off, standing behind the
/// team up to this point, placed by another after it.
fn device_off(shown: &ShownTeam, after: (&str, u64), who: u8, placer: u8) -> teams::Entry {
    devices_off(shown, after, who, placer, vec![flowsta_certificates::device_hash(&device(who).verifying_key().to_bytes())])
}

/// The same with these devices, by hash.
fn devices_off(shown: &ShownTeam, after: (&str, u64), who: u8, placer: u8, devices: Vec<[u8; 32]>) -> teams::Entry {
    let (team, at) = (team_of(shown), T0 + 10_000 + after.1 * 1000);
    let off = flowsta_certificates::DevicesOff::sign(&phrase(who), key(who).verifying_key().to_bytes(), 1, devices);
    let text = teams::devices_off_text(&team, &did(who), at, &off, &[9; 32], after.1, after.0);
    let signed = hex::encode(SigningKey::from_bytes(&phrase(who)).sign(text.as_bytes()).to_bytes());
    let act = teams::Act::DevicesOff { off, phrase_key: keys(who).phrase_key, mail_key: [9; 32], after_number: after.1, after: after.0.to_string(), signed };
    let proposal = teams::Proposal { team: team.clone(), act, by: did(who), at, open_until: None, note: None, using: None, rests_on: None };
    let placed = sign(placer, &teams::place_text(&team, &teams::placed_as(&proposal.hash(), &[]), after.0, after.1 + 1, &did(placer), at + 2), at + 2);
    teams::Entry { proposal, signatures: Vec::new(), previous: after.0.to_string(), number: after.1 + 1, placed }
}

#[test]
fn days_that_began_do_not_move_when_a_device_that_saw_it_is_taken_off() {
    let mut shown = team_with(&[1, 2, 3], &[], |name, block| {
        if name == "who_may" {
            block["custom"]["leave_notice"] = json!({ "days": 7 });
        }
    });
    let agreement = state_of(&shown).rules.hash;
    let notice = change(&mut shown, teams::Act::Notice { agreement }, &[3]);
    let off = device_off(&shown, (&notice.hash(), 1), 2, 1);
    shown.entries.push(off.clone());
    assert_eq!(state_of(&shown).number, 2);
    let list = holders(2, &[1, 2, 3]);
    let held = |about: &str, day: i64| timed(about, &[(1, T0 as i64 + day * DAY as i64), (2, T0 as i64 + day * DAY as i64)]);
    shown.heads = vec![note(&shown, 3, &notice.hash(), 1, 2), note(&shown, 2, &notice.hash(), 1, 3)];
    let began = |said: Option<i64>| {
        let mut shown = shown.clone();
        shown.timed = vec![held(&notice.hash(), 1), held(&crate::head_about(&shown.heads[0]), 4), held(&crate::head_about(&shown.heads[1]), 4)];
        shown.timed.extend(said.map(|day| held(&off.hash(), day)));
        let history = History { founding: &shown.founding, founding_signed: &shown.founding_signed, entries: &shown.entries, heads: &shown.heads, proposals: &[], timed: &shown.timed, holders: Some(&list) };
        history.read(&team_of(&shown), &NoRecords).unwrap().1.get(&notice.hash()).copied()
    };
    // Whenever that was said, and whenever its time turns up.
    for said in [None, Some(5), Some(3)] {
        assert_eq!(began(said), Some(T0 + 4 * DAY), "{said:?}");
    }
}

#[test]
fn a_device_that_is_off_in_one_line_does_not_speak_in_another() {
    let team = group(&[1, 2, 3]);
    let id = team_of(&team);
    // 1 makes a change, and the word that 2's device is off follows it.
    let first = change_after(&team, (&id, 0), nothing(1), &[1]);
    let real = with(&team, &first, &[1], 1);
    let off = device_off(&real, (&first.hash(), 1), 2, 1);
    let known_off = with(&real, &off, &[1], 1);
    // That device and 3 go on with a line that leaves the word out.
    let theirs = change_after(&team, (&id, 0), nothing(2), &[3]);
    let other = with(&team, &theirs, &[2, 3], 3);
    let leads = |before: &ShownTeam| {
        let told = ask(before, 1, &[1], None, 1).known;
        ask(&other, 3, &[1], Some(&told), 3).known.kept[0].line[0] == theirs.hash()[..32]
    };
    assert!(leads(&real), "two people have moved on, against one");
    assert!(!leads(&known_off), "one of them by a device that is off");
    // What is kept says so without a name or a device in it.
    let known = ask(&known_off, 1, &[1], None, 1).known;
    let text = known.to_value().to_string();
    let hash = flowsta_certificates::device_hash(&device(2).verifying_key().to_bytes());
    let off_of = |known: &Known, who: u8| known.off.get(&known.kept[0].phrases[&mark(&id, &did(who))]).map_or(0, |off| off.len());
    assert_eq!((off_of(&known, 2), off_of(&known, 1)), (1, 0));
    assert!(!text.contains(&did(2)) && !text.contains(&hex::encode(hash)) && !text.contains(&hex::encode(keys(2).phrase_key)));
    // It stays known whatever is shown next.
    let after = ask(&real, 1, &[1], Some(&known), 4).known;
    assert_eq!(off_of(&after, 2), 1);
}

#[test]
fn a_device_that_leads_to_another_phrase_does_not_speak_for_someone_known_by_theirs() {
    let team = group(&[1, 2, 3]);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(1), &[1]);
    let told = ask(&with(&team, &first, &[1], 1), 1, &[1], None, 1).known;
    let theirs = change_after(&team, (&id, 0), nothing(2), &[3]);
    let other = with(&team, &theirs, &[2, 3], 3);
    let leads = |known: &Known| ask(&other, 3, &[1], Some(known), 3).known.kept[0].line[0] == theirs.hash()[..32];
    let mut elsewhere = told.clone();
    elsewhere.kept[0].phrases.insert(mark(&id, &did(2)), mark(&id, "another"));
    assert!(leads(&told) && !leads(&elsewhere));
}

/// This change signed again as `who` on this device, whose certificate has
/// the phrase `seed` typed on it, and placed by `placer`: on that device too
/// where that is `who`.
fn on_device(entry: &teams::Entry, who: u8, device: &SigningKey, seed: &[u8; 32], placer: u8) -> teams::Entry {
    use flowsta_certificates::{Capability, DeviceCertificate};
    let certificate = DeviceCertificate::issue(&key(who).to_bytes(), device.verifying_key().to_bytes(), "install", &[Capability::Sign, Capability::Approve], T0 - 30 * DAY).with_enrollment(seed);
    let signs = |text: &str| (Some(device.verifying_key().to_bytes()), Some(certificate.clone()), device.sign(text.as_bytes()).to_bytes().to_vec());
    let mut entry = entry.clone();
    let signed = entry.signatures.iter_mut().find(|signature| signature.signer == did(who)).unwrap();
    if let Some(keys) = &mut signed.keys {
        keys.phrase_key = flowsta_certificates::public_key(seed);
    }
    (signed.device_key, signed.certificate, signed.signature) = signs(&signed.agreed_text(&entry.proposal.team, &entry.proposal.hash()));
    let at = entry.placed.at;
    let text = teams::place_text(&entry.proposal.team, &entry.placed_as(), &entry.previous, entry.number, &did(placer), at);
    entry.placed = sign(placer, &text, at);
    if placer == who {
        (entry.placed.device_key, entry.placed.certificate, entry.placed.signature) = signs(&text);
    }
    entry
}

/// The same by someone who has only the key of `who`'s identity: with a
/// device, and a recovery phrase, of their own.
fn by_a_thief(entry: &teams::Entry, who: u8, placer: u8) -> teams::Entry {
    on_device(entry, who, &SigningKey::from_bytes(&[77; 32]), &[78; 32], placer)
}

#[test]
fn someone_known_by_two_phrases_says_nothing_between_the_lines_that_differ_in_it() {
    let team = team_removing_with(&[1, 3], 1);
    let id = team_of(&team);
    let real = change_after(&team, (&id, 0), add(&team, 2), &[1, 2]);
    let made_up = by_a_thief(&real, 2, 1);
    assert_ne!(real.hash(), made_up.hash(), "whose keys it names is part of a change");
    // The server hears first of a line where 2 is known by a thief's phrase, and 3 is put out.
    let out = change_after(&team, (&made_up.hash(), 1), remove(3), &[1]);
    let theirs = with(&with(&team, &made_up, &[], 1), &out, &[], 1);
    let told = ask(&theirs, 1, &[1, 2, 3], None, 1);
    assert_eq!(in_team(&told), [true, true, false]);
    // 1 and the real 2 go on with the other. Whoever "2" is in the first does not hold that up.
    for noted in [&[1][..], &[1, 2]] {
        let answer = ask(&with(&team, &real, noted, 2), 1, &[1, 2, 3], Some(&told.known), 2);
        assert_eq!((in_team(&answer), answer.known.kept[0].line[0] == real.hash()[..32]), (vec![true; 3], true), "{noted:?}");
    }
}

#[test]
fn what_a_device_that_is_off_changes_is_not_taken_on_until_someone_else_goes_on_from_it() {
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(1), &[1]);
    let real = with(&team, &first, &[], 1);
    let known_off = with(&real, &device_off(&real, (&first.hash(), 1), 2, 1), &[], 1);
    let (before, after) = (ask(&real, 1, &[], None, 1).known, ask(&known_off, 1, &[], None, 1).known);
    // That device puts 3 out in a line of its own, and the thief shows it as 2.
    let out = change_after(&team, (&id, 0), remove(3), &[2]);
    let theirs = with(&team, &out, &[2], 2);
    assert_eq!(in_team(&ask(&theirs, 2, &[3], Some(&before), 2)), [false], "not known to be off");
    let answer = ask(&theirs, 2, &[3], Some(&after), 2);
    assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![true], Stands::Parted, &after));
    // Nor where that device only placed what somebody else had signed.
    let mut placed = change_after(&team, (&id, 0), remove(3), &[1]);
    let at = placed.placed.at;
    placed.placed = sign(2, &teams::place_text(&id, &placed.placed_as(), &id, 1, &did(2), at), at);
    let answer = ask(&with(&team, &placed, &[], 2), 2, &[3], Some(&after), 2);
    assert_eq!((in_team(&answer), &answer.known), (vec![true], &after));
    // Once somebody else has noted it, it counts as any other line does.
    assert_eq!(in_team(&ask(&with(&team, &out, &[1, 2], 2), 2, &[3], Some(&after), 2)), [false]);

    // The server was told of the thief's line first, and then hears that the device is off.
    let own = change_after(&team, (&id, 0), nothing(2), &[2]);
    let begun = with(&team, &own, &[], 1);
    let told = ask(&begun, 2, &[], None, 1).known;
    let brings = with(&begun, &change_after(&team, (&own.hash(), 1), add(&team, 8), &[2, 8]), &[2, 8], 2);
    assert_eq!(in_team(&ask(&brings, 2, &[8], Some(&told), 2)), [true]);
    let heard = ask(&known_off, 1, &[], Some(&told), 1).known;
    assert_eq!((heard.kept[0].line[0] == own.hash()[..32], heard.off.len()), (true, 1));
    let answer = ask(&brings, 2, &[8], Some(&heard), 2);
    assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![false], Stands::Parted, &heard));
}

#[test]
fn a_thief_who_joins_again_as_someone_by_the_same_invite_changes_nothing() {
    let team = team_removing_with(&[1, 3], 1);
    let id = team_of(&team);
    let real = change_after(&team, (&id, 0), add(&team, 2), &[1, 2]);
    let told = ask(&with(&team, &real, &[1, 2], 1), 1, &[], None, 1).known;
    // The invite 1 signed, with the thief's phrase named on it. As 2 they put 1 out.
    let again = by_a_thief(&real, 2, 2);
    let out = by_a_thief(&change_after(&team, (&again.hash(), 1), remove(1), &[2]), 2, 2);
    let theirs = with(&with(&team, &again, &[], 1), &out, &[], 1);
    assert_eq!(in_team(&ask(&theirs, 2, &[1, 2, 3], None, 2)), [false, true, true], "it holds, read by itself");
    let answer = ask(&theirs, 2, &[1, 2, 3], Some(&told), 2);
    assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![true; 3], Stands::Parted, &told));
}

#[test]
fn a_note_from_before_someone_moved_on_does_not_speak_for_a_device_that_is_off() {
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let first = change_after(&team, (&id, 0), nothing(1), &[1]);
    let real = with(&team, &first, &[], 1);
    let known_off = with(&real, &device_off(&real, (&first.hash(), 1), 2, 1), &[1], 2);
    let told = ask(&known_off, 1, &[], None, 2).known;
    // 1 noted what that device did before anyone knew, and the team's own line since.
    let theirs = with(&team, &change_after(&team, (&id, 0), remove(3), &[2]), &[1], 1);
    let answer = ask(&theirs, 2, &[3], Some(&told), 3);
    assert_eq!((in_team(&answer), answer.stands, &answer.known), (vec![true], Stands::Parted, &told));
}

#[test]
fn someone_alone_in_a_team_goes_on_after_taking_a_device_off() {
    let team = team_removing_with(&[1], 1);
    let id = team_of(&team);
    let told = ask(&team, 1, &[], None, 1).known;
    let laptop = SigningKey::from_bytes(&[79; 32]);
    let early = on_device(&change_after(&team, (&id, 0), nothing(1), &[1]), 1, &laptop, &phrase(1), 1);
    let word = devices_off(&team, (&early.hash(), 1), 1, 1, vec![flowsta_certificates::device_hash(&laptop.verifying_key().to_bytes())]);
    let now = with(&with(&team, &early, &[], 1), &word, &[], 1);
    let answer = ask(&now, 1, &[1], Some(&told), 2);
    assert_eq!((in_team(&answer), answer.stands, answer.known.kept[0].line.len()), (vec![true], Stands::Newest, 2));
}

#[test]
fn nobody_makes_a_team_too_large_by_taking_devices_off() {
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let after = with(&team, &removal, &[], 1);
    let mut told = ask(&after, 1, &[], None, 1).known;
    let size = told.to_value().to_string().len();
    // 3 was put out, and shows words with more and more devices in them.
    for turn in 1..=3u8 {
        let devices: Vec<[u8; 32]> = (0..600u32).map(|n| flowsta_certificates::device_hash(&[&[turn; 28][..], &n.to_be_bytes()].concat().try_into().unwrap())).collect();
        let word = devices_off(&team, (&"ab".repeat(32), 8), 3, 3, devices);
        told = ask(&with(&after, &word, &[], 1), 3, &[], Some(&told), 1).known;
    }
    let phrase = &told.kept[0].phrases[&mark(&id, &did(3))];
    assert_eq!(told.off[phrase].len(), flowsta_certificates::MAX_OFF);
    // Where there is no room, those of whoever is not in the team go.
    let less = told.within(size).unwrap();
    assert_eq!((less.off.len(), less.gives(&mark(&id, &did(3))), less.gives(&mark(&id, &did(2))).is_some()), (0, None, true));
}
