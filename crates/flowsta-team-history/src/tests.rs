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
    teams::Signature { signer: did(seed), at, device_key: None, certificate: None, signature: key(seed).sign(text.as_bytes()).to_bytes().to_vec() }
}

/// A group of these people whose members may see and replace an app's keys.
/// Two of them together remove a third.
fn group(seeds: &[u8]) -> ShownTeam {
    team_removing_with(seeds, 2)
}

/// The same, where this many together remove someone.
fn team_removing_with(seeds: &[u8], count: u32) -> ShownTeam {
    let people: Vec<String> = seeds.iter().map(|seed| did(*seed)).collect();
    let powers = [(SEE.to_string(), "See the apps".to_string()), (KEYS.to_string(), "Replace the keys".to_string()), ("app:other:thing".to_string(), "Something else".to_string())];
    let mut founding = teams::group_agreement("Tool Co", &people, "2027-01-05T09:00:00Z", "2027-02-04T09:00:00Z", &powers);
    for block in founding["blocks"].as_array_mut().unwrap() {
        if block["block"] == "who_may" {
            block["custom"]["needed"]["remove_member"] = count.into();
        }
    }
    let hash = flowsta_agreements::check(&founding).expect("the agreement reads").hash;
    let founding_signed = seeds[..1]
        .iter()
        .map(|seed| (seed, flowsta_agreements::Act::Made))
        .chain(seeds.iter().map(|seed| (seed, flowsta_agreements::Act::Sign)))
        .map(|(seed, act)| {
            let signer = did(*seed);
            let mut record = flowsta_agreements::Signed { act, party: signer.clone(), signer, at: T0 + 1000, username: None, stated_name: None, note: None, covered: false, promise: None, handed: None, answers: None, asks: None, comment: None, device_key: None, certificate: None, signature: Vec::new() };
            record.signature = key(*seed).sign(record.statement(&hash).as_bytes()).to_bytes().to_vec();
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
    let signatures = signers.iter().map(|seed| sign(*seed, &teams::sign_text(&team, &hash, &did(*seed), at + 1), at + 1)).collect();
    let placed = sign(signers[0], &teams::place_text(&team, &hash, after.0, after.1 + 1, &did(signers[0]), at + 2), at + 2);
    teams::Entry { proposal, signatures, previous: after.0.to_string(), number: after.1 + 1, placed }
}

fn change(shown: &mut ShownTeam, act: teams::Act, signers: &[u8]) -> teams::Entry {
    let state = state_of(shown);
    let entry = change_after(shown, (&state.head, state.number), act, signers);
    shown.entries.push(entry.clone());
    assert_eq!(state_of(shown).number, state.number + 1, "the change holds");
    entry
}

/// The note `by`'s device writes on the point `hash`.
fn note(shown: &ShownTeam, by: u8, hash: &str, number: u64) -> teams::Head {
    let (team, at) = (team_of(shown), T0 + 50_000);
    teams::Head { team: team.clone(), number, head: hash.to_string(), signed: sign(by, &teams::head_text(&team, number, hash, &did(by), at), at) }
}

fn ask(shown: &ShownTeam, who: &[u8], known: Option<&Known>) -> Result<Answer, Refused> {
    let who: Vec<String> = who.iter().map(|seed| did(*seed)).collect();
    // As a server gets it: as text.
    let shown = ShownTeam::from_text(&shown.to_value().to_string())?;
    shown.check(&Question { team: &team_of(&shown), who: &who, app: "flowsta-dev", known, holders: None, now: T0 + DAY }, &NoRecords)
}

fn remove(seed: u8) -> teams::Act {
    teams::Act::Remove { member: did(seed) }
}

#[test]
fn a_server_hears_what_a_person_may_do_in_its_app_and_of_nobody_else() {
    let shown = group(&[1, 2, 3]);
    let answer = ask(&shown, &[2, 9], None).unwrap();
    assert_eq!((answer.title.as_str(), answer.ended, answer.team == team_of(&shown)), ("Tool Co", false, true));
    assert_eq!(answer.known, Known::default());
    assert_eq!(answer.people.len(), 2, "only those asked about");
    let mut can = answer.people[0].can.clone();
    can.sort();
    assert!(answer.people[0].in_team);
    assert_eq!(can, vec![KEYS.to_string(), SEE.to_string()], "this app's powers and no other's");
    assert_eq!((answer.people[1].in_team, answer.people[1].can.len()), (false, 0));

    // Another team than the one the server expects.
    let other = ShownTeam::check(&shown, &Question { team: &"0".repeat(64), who: &[], app: "flowsta-dev", known: None, holders: None, now: T0 }, &NoRecords);
    assert_eq!(other, Err(Refused::AnotherTeam));
}

#[test]
fn a_change_nobody_was_entitled_to_make_changes_nothing() {
    let mut shown = group(&[1, 2, 3]);
    let team = team_of(&shown);
    // One person alone cannot remove another.
    shown.entries.push(change_after(&shown, (&team, 0), remove(3), &[1]));
    assert!(ask(&shown, &[3], None).unwrap().people[0].in_team);
    // Nor can a changed signature, or a founding agreement someone edited.
    let mut entry = change_after(&shown, (&team, 0), remove(3), &[1, 2]);
    entry.signatures[1].signature[0] ^= 1;
    shown.entries.push(entry);
    assert!(ask(&shown, &[3], None).unwrap().people[0].in_team);
    shown.founding["title"] = "Mine".into();
    assert!(matches!(ask(&shown, &[1], None), Err(Refused::NotATeam(_))));
}

#[test]
fn someone_removed_cannot_show_the_team_as_it_was() {
    let before = group(&[1, 2, 3]);
    let mut after = before.clone();
    let removal = change(&mut after, remove(3), &[1, 2]);
    // 1's Vault tells the server, which asks about whoever it holds an answer for.
    let told = ask(&after, &[1, 3], None).unwrap();
    assert_eq!((told.people[0].in_team, told.people[1].in_team), (true, false));
    let id = team_of(&after);
    let marks = |seeds: &[u8]| seeds.iter().map(|seed| (mark(&id, &did(*seed)), 1)).collect::<std::collections::BTreeMap<_, _>>();
    assert_eq!(told.known, Known { line: vec![removal.hash()[..32].to_string()], stood: marks(&[1, 2]), out: marks(&[3]), took: 1 }, "both who signed it stand behind it");
    // It is kept as JSON and comes back the same, and names nobody.
    let kept = told.known.to_value().to_string();
    assert_eq!(Known::from_value(&serde_json::from_str(&kept).unwrap()), Some(told.known.clone()));
    assert!(!kept.contains("did:flowsta"));
    // 3 shows the team from before: refused, and the team still reads for the others.
    assert_eq!(ask(&before, &[3], Some(&told.known)), Err(Refused::Older));
    assert!(ask(&after, &[2], Some(&told.known)).unwrap().people[0].in_team);

    // 3 makes a change of their own at that same point, notes it, and
    // leaves out every note of the others: theirs does not win.
    let team = team_of(&before);
    let mut doctored = before.clone();
    let own = change_after(&before, (&team, 0), remove(1), &[3, 9]);
    doctored.entries = vec![own.clone(), removal.clone()];
    doctored.heads = vec![note(&before, 3, &own.hash(), 1)];
    assert!(!ask(&doctored, &[3], Some(&told.known)).unwrap().people[0].in_team, "a change that does not hold is no rival");
    let leaves = change_after(&before, (&team, 0), teams::Act::Leave, &[3]);
    doctored.entries = vec![leaves.clone(), removal.clone()];
    doctored.heads = vec![note(&before, 3, &leaves.hash(), 1)];
    assert_eq!(ask(&doctored, &[3], Some(&told.known)), Err(Refused::Disputed));
}

#[test]
fn two_changes_at_one_moment_settle_once_people_have_moved_on() {
    // 1 and 2 remove 3; at the same moment 1 and 2 also remove 4. The
    // server hears of the one that then loses.
    let team = group(&[1, 2, 3, 4]);
    let id = team_of(&team);
    let (a, b) = (change_after(&team, (&id, 0), remove(3), &[1, 2]), change_after(&team, (&id, 0), remove(4), &[1, 2]));
    let mut both = team.clone();
    both.entries = vec![a.clone(), b.clone()];
    let winner = state_of(&both).head;
    let (lost, won) = if winner == a.hash() { (b, a) } else { (a, b) };
    let mut first = team.clone();
    first.entries = vec![lost.clone()];
    let told = ask(&first, &[1], None).unwrap().known;
    assert_eq!((told.number(), told.stood.len()), (1, 2));
    // Shown both with nobody's note yet, the server keeps what it was told.
    assert_eq!(ask(&both, &[1], Some(&told)), Err(Refused::Disputed));
    // One who stood behind it has noted the other: one left each way.
    both.heads.push(note(&team, 1, &won.hash(), 1));
    assert_eq!(ask(&both, &[1], Some(&told)), Err(Refused::Disputed));
    // The other has too.
    both.heads.push(note(&team, 2, &won.hash(), 1));
    let now = ask(&both, &[1], Some(&told)).unwrap();
    assert_eq!((now.known.line, now.known.stood.len()), (vec![won.hash()[..32].to_string()], 2));
}

/// Takes back a proposal nobody made: a change any person may place alone,
/// and that changes nothing.
fn nothing(n: u8) -> teams::Act {
    teams::Act::TakeBack { proposal: hex::encode([n; 32]) }
}

/// `shown` with this change in it too, and these people's notes on it.
fn with(shown: &ShownTeam, entry: &teams::Entry, noted: &[u8]) -> ShownTeam {
    let mut shown = shown.clone();
    shown.entries.push(entry.clone());
    shown.heads.extend(noted.iter().map(|seed| note(&shown, *seed, &entry.hash(), entry.number)).collect::<Vec<_>>());
    shown
}

/// This change with one more person's own signature on it: its hash stays.
fn also_signed(entry: &teams::Entry, by: u8) -> teams::Entry {
    let mut entry = entry.clone();
    let (team, hash, at) = (entry.proposal.team.clone(), entry.proposal.hash(), entry.proposal.at + 5);
    entry.signatures.insert(0, sign(by, &teams::sign_text(&team, &hash, &did(by), at), at));
    entry
}

#[test]
fn nobody_undoes_their_own_removal() {
    // 1 alone removes 3, and the server is told.
    let team = team_removing_with(&[1, 2, 3, 4], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let told = ask(&with(&team, &removal, &[]), &[3], None).unwrap();
    assert!(!told.people[0].in_team);
    // 3 places a change of their own at that point, notes it, signs the
    // removal too, and leaves out whatever anyone else wrote.
    let own = change_after(&team, (&id, 0), nothing(7), &[3]);
    for removal in [removal.clone(), also_signed(&removal, 3)] {
        for entries in [vec![removal.clone(), own.clone()], vec![own.clone(), removal.clone()]] {
            let mut doctored = with(&team, &own, &[3]);
            doctored.entries = entries;
            assert_eq!(state_of(&doctored).head, own.hash(), "read by itself, it stands");
            assert_eq!(ask(&doctored, &[3], Some(&told.known)), Err(Refused::Disputed));
        }
    }
    // Without the removal in it, it is only older.
    assert_eq!(ask(&with(&team, &own, &[3]), &[3], Some(&told.known)), Err(Refused::Older));
    // Nor with one friend in the team. More people than stood behind the
    // removal win, as they do in the team itself.
    assert_eq!(ask(&with(&with(&team, &removal, &[]), &own, &[3, 4]), &[3], Some(&told.known)), Err(Refused::Disputed));
    assert!(ask(&with(&with(&team, &removal, &[]), &own, &[3, 4, 2]), &[3], Some(&told.known)).is_ok());
}

#[test]
fn who_stood_behind_a_change_is_not_forgotten() {
    let team = team_removing_with(&[1, 2, 3, 4, 5], 1);
    let id = team_of(&team);
    let removal = change_after(&team, (&id, 0), remove(3), &[1]);
    let told = ask(&with(&team, &removal, &[1, 2, 5]), &[3], None).unwrap().known;
    // 4, a friend of 3, makes the next change alone, and the history is
    // shown with everyone's notes left out.
    let next = change_after(&team, (&removal.hash(), 1), nothing(8), &[4]);
    let bare = with(&with(&team, &removal, &[]), &next, &[]);
    let told = ask(&bare, &[4], Some(&told)).unwrap().known;
    assert_eq!((told.number(), told.stood.len()), (2, 4));
    let own = change_after(&team, (&id, 0), nothing(7), &[3]);
    assert_eq!(ask(&with(&bare, &own, &[3, 4]), &[3], Some(&told)), Err(Refused::Disputed));
    // Two of the three who stood behind the removal having noted the
    // other, it is three against one.
    assert!(ask(&with(&bare, &own, &[3, 4, 2, 5]), &[3], Some(&told)).is_ok());
}

#[test]
fn a_change_shown_to_a_server_alone_holds_the_team_up_only_for_a_while() {
    // 3 shows the server a change and never puts it in the team.
    let team = team_removing_with(&[1, 2, 3], 1);
    let id = team_of(&team);
    let hidden = change_after(&team, (&id, 0), nothing(7), &[3]);
    let told = ask(&with(&team, &hidden, &[3]), &[3], None).unwrap().known;
    assert_eq!(ask(&team, &[1], Some(&told)), Err(Refused::Older));
    // The team's next change, once two have noted it, goes on without it.
    let real = change_after(&team, (&id, 0), nothing(9), &[1]);
    assert_eq!(ask(&with(&team, &real, &[1]), &[1], Some(&told)), Err(Refused::Older));
    assert_eq!(ask(&with(&team, &real, &[1, 2]), &[1], Some(&told)).unwrap().known.number(), 1);
    // Removing them is not held up at all: they cannot keep their powers
    // by having shown the server something first, in a team of two either.
    for people in [&[1u8, 2, 3][..], &[1, 3]] {
        let team = team_removing_with(people, 1);
        let id = team_of(&team);
        let hidden = change_after(&team, (&id, 0), nothing(7), &[3]);
        let told = ask(&with(&team, &hidden, &[3]), &[3], None).unwrap().known;
        let removal = change_after(&team, (&id, 0), remove(3), &[1]);
        let now = ask(&with(&team, &removal, &[]), &[3], Some(&told)).unwrap();
        assert!(!now.people[0].in_team);
        // And it stays so when they show theirs again.
        assert!(ask(&with(&with(&team, &removal, &[]), &hidden, &[3]), &[3], Some(&now.known)).is_err());
    }
}

#[test]
fn someone_leaving_holds_up_nobody_they_leave_behind() {
    // 3 shows the server their leaving, and never puts it in the team.
    let team = team_removing_with(&[1, 3], 1);
    let id = team_of(&team);
    let leaving = change_after(&team, (&id, 0), teams::Act::Leave, &[3]);
    let told = ask(&with(&team, &leaving, &[3]), &[3], None).unwrap();
    assert!(!told.people[0].in_team && told.known.stood.is_empty());
    let real = change_after(&team, (&id, 0), nothing(9), &[1]);
    assert!(ask(&with(&team, &real, &[1]), &[1], Some(&told.known)).unwrap().people[0].in_team);
}

#[test]
fn people_added_after_two_lines_part_decide_nothing_between_them() {
    // 3 adds 7 and 8, two of their own, in a line beside the team's.
    let team = team_removing_with(&[1, 2, 3], 1);
    let (id, state) = (team_of(&team), state_of(&team));
    let add = |who: u8| teams::Act::Add { member: did(who), kind: teams::Kind::Person, roles: state.members[0].roles.clone(), answers_to: None, answers_to_role: None, until: None, agreement: state.rules.hash.clone() };
    let first = change_after(&team, (&id, 0), add(7), &[3, 7]);
    let second = change_after(&team, (&first.hash(), 1), add(8), &[3, 8]);
    let theirs = with(&with(&team, &first, &[]), &second, &[3, 7, 8]);
    let told = ask(&theirs, &[7], None).unwrap();
    assert!(told.people[0].in_team);
    assert_eq!(told.known.stood.len(), 3);
    // Two of the team's own against one of them.
    let real = change_after(&team, (&id, 0), nothing(9), &[1]);
    let settled = ask(&with(&team, &real, &[1, 2]), &[7], Some(&told.known)).unwrap();
    assert!(!settled.people[0].in_team);
    // Shown again with the three notes, theirs has one against two.
    assert!(ask(&theirs, &[7], Some(&settled.known)).is_err());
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
    let check = |shown: &ShownTeam, now: u64| shown.check(&Question { team: &team, who: &[did(4)], app: "flowsta-dev", known: None, holders: Some(&list), now }, &NoRecords).unwrap();
    // No proof of the time: the change waits. Their last day still counts.
    assert_eq!(check(&shown, day - 1).known.number(), 1);
    assert!(check(&shown, day - 1).people[0].in_team && !check(&shown, day + 1).people[0].in_team);
    let about = proposal_about(&end.proposal.hash());
    let mut early = shown.clone();
    early.timed.push(timed(&about, &[(1, day as i64 - 5), (2, day as i64 - 5)]));
    assert_eq!(check(&early, day - 1).known.number(), 1, "held before the day");
    let mut alone = shown.clone();
    alone.timed.push(timed(&about, &[(1, day as i64 + 5)]));
    assert_eq!(check(&alone, day - 1).known.number(), 1, "one node's word");
    shown.timed.push(timed(&about, &[(1, day as i64 + 5), (2, day as i64 + 9)]));
    assert_eq!(check(&shown, day - 1).known.number(), 2);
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
        let notes: Vec<_> = (1..=5).map(|by| note(&year, by, &at.0, at.1)).collect();
        year.heads.extend(notes);
    }
    let year = json!({ "team": team_of(&year), "people": [did(1)], "changes": at.1, "shown": year.to_value().to_string() });
    let out = json!({ "year": year, "team": team_of(&before), "people": [did(1), did(3)], "now": T0 + DAY, "before": before.to_value().to_string(), "after": after.to_value().to_string() });
    std::fs::write(std::path::Path::new(&folder).join("team.json"), out.to_string()).unwrap();
}
