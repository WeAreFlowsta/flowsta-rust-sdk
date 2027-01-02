use super::*;
use std::collections::HashMap;

const IDENTITY: [u8; 32] = [1; 32];
const DEVICE: [u8; 32] = [2; 32];
const SECOND: [u8; 32] = [3; 32];
const THIRD: [u8; 32] = [4; 32];
const ENROLLMENT: [u8; 32] = [5; 32];
const STRANGER: [u8; 32] = [9; 32];
const VAULT: [Capability; 4] = [Capability::Login, Capability::Sign, Capability::Approve, Capability::Read];
const T0: u64 = 1_790_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

/// The identity's public records, for a test.
#[derive(Default)]
struct Book {
    /// (enrollment key, in force from)
    enrollment: Option<([u8; 32], u64)>,
    removed: HashMap<[u8; 32], u64>,
}

impl Book {
    fn with_enrollment(mut self, from: u64) -> Self {
        self.enrollment = Some((public_key(&ENROLLMENT), from));
        self
    }
    fn with_removed(mut self, device_seed: &[u8; 32], at: u64) -> Self {
        self.removed.insert(device_hash(&public_key(device_seed)), at);
        self
    }
}

impl Records for Book {
    fn enrollment_key(&self, _: &[u8; 32], at_ms: u64) -> Lookup<Option<[u8; 32]>> {
        Lookup::Known(self.enrollment.filter(|(_, from)| *from <= at_ms).map(|(key, _)| key))
    }
    fn removed_at(&self, _: &[u8; 32], device_hash: &[u8; 32]) -> Lookup<Option<u64>> {
        Lookup::Known(self.removed.get(device_hash).copied())
    }
}

fn certificate(device_seed: &[u8; 32], issued_at: u64) -> DeviceCertificate {
    DeviceCertificate::issue(&IDENTITY, public_key(device_seed), "install-1", &VAULT, issued_at)
}

/// A payload signed by a device, checked as a sign-in at `at_ms`.
fn check(
    device_seed: &[u8; 32],
    certificate: Option<&DeviceCertificate>,
    at_ms: u64,
    records: &impl Records,
) -> Result<Verified, Refused> {
    check_for(device_seed, certificate, Capability::Login, at_ms, records)
}

fn check_for(
    device_seed: &[u8; 32],
    certificate: Option<&DeviceCertificate>,
    needs: Capability,
    at_ms: u64,
    records: &impl Records,
) -> Result<Verified, Refused> {
    let payload = b"flowsta-test:v1:payload";
    let signature = sign(device_seed, "flowsta-test:v1:payload");
    verify(
        &Claim {
            identity: &public_key(&IDENTITY),
            signer: &public_key(device_seed),
            payload,
            signature: &signature,
            certificate,
            needs,
            at_ms,
        },
        records,
    )
}

const FULL: Verified = Verified { by: SignedBy::Device, removal_checked: true, enrollment_checked: true };

#[test]
fn the_statement_is_the_one_every_other_checker_signs() {
    // The Vault, the API and the identity network's rules build this exact
    // text. If it changes here, certificates stop checking everywhere.
    let c = DeviceCertificate {
        identity: [0xAA; 32],
        device_key: [0xBB; 32],
        install_id: "0f8c2c1e".into(),
        capabilities: capabilities_text(&VAULT),
        issued_at: 1_790_000_000_000,
        identity_signature: vec![],
        enrollment_signature: None,
        approval: None,
    };
    assert_eq!(
        c.statement(),
        "flowsta-device-register:v1:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqo=:u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7s=:0f8c2c1e:approve,login,read,sign:1790000000000"
    );
}

#[test]
fn a_fixed_certificate_so_another_implementation_can_be_checked_against_this_one() {
    // Ed25519 signatures are deterministic: the same seed and statement give
    // these bytes in any correct implementation.
    let c = certificate(&DEVICE, T0);
    let json = serde_json::to_value(&c).unwrap();
    assert_eq!(json["identity"], "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=");
    assert_eq!(json["device_key"], "gTl3Dqh9F19Wo1Rmw0x+zMuNipG07jeiXfYPW4/Js5Q=");
    assert_eq!(json["install_id"], "install-1");
    assert_eq!(
        json["identity_signature"],
        "QFb1/b9T1kvZy5kK5NBijQC+Z8wT0H3j3W1Ezh6fApsgAJ1LA8B3grnn/MaKDAoZjqPJjb+B9EvbO2rUMoINDA=="
    );
    assert_eq!(json["capabilities"], "approve,login,read,sign");
    assert_eq!(json["issued_at"], 1_790_000_000_000u64);
    assert!(json.get("enrollment_signature").is_none());
    assert!(json.get("approval").is_none());
    let back: DeviceCertificate = serde_json::from_value(json).unwrap();
    assert_eq!(back, c);
    assert_eq!(check_certificate(&back, &Book::default()), Ok(FULL));
}

#[test]
fn a_device_with_its_certificate_is_the_identitys() {
    let c = certificate(&DEVICE, T0);
    assert_eq!(check(&DEVICE, Some(&c), T0 + 1, &Book::default()), Ok(FULL));
}

#[test]
fn the_identitys_own_key_needs_no_certificate() {
    let v = check(&IDENTITY, None, T0, &Book::default()).unwrap();
    assert_eq!(v.by, SignedBy::Identity);
    assert!(v.fully_checked());
}

#[test]
fn a_signature_over_something_else_is_refused() {
    let c = certificate(&DEVICE, T0);
    let signature = sign(&DEVICE, "another payload");
    let claim = Claim {
        identity: &public_key(&IDENTITY),
        signer: &public_key(&DEVICE),
        payload: b"flowsta-test:v1:payload",
        signature: &signature,
        certificate: Some(&c),
        needs: Capability::Login,
        at_ms: T0,
    };
    assert_eq!(verify(&claim, &Book::default()), Err(Refused::BadSignature));
    // A signature that is not 64 bytes is refused the same way, never a panic.
    assert_eq!(verify(&Claim { signature: &[1, 2, 3], ..claim }, &Book::default()), Err(Refused::BadSignature));
}

#[test]
fn a_device_that_shows_no_certificate_is_refused() {
    assert_eq!(check(&DEVICE, None, T0, &Book::default()), Err(Refused::NoCertificate));
}

#[test]
fn another_devices_certificate_is_refused() {
    let c = certificate(&SECOND, T0);
    assert_eq!(check(&DEVICE, Some(&c), T0, &Book::default()), Err(Refused::OtherDevice));
}

#[test]
fn a_certificate_of_another_identity_is_refused() {
    let c = DeviceCertificate::issue(&STRANGER, public_key(&DEVICE), "install-1", &VAULT, T0);
    assert_eq!(check(&DEVICE, Some(&c), T0, &Book::default()), Err(Refused::OtherIdentity));
}

#[test]
fn a_certificate_nobody_but_the_device_signed_is_refused() {
    // The device makes its own: the identity's name on it, its own signature.
    let mut c = certificate(&DEVICE, T0);
    c.identity_signature = sign(&DEVICE, &c.statement());
    assert_eq!(check(&DEVICE, Some(&c), T0, &Book::default()), Err(Refused::NotSignedByIdentity));
}

#[test]
fn a_changed_certificate_is_refused() {
    let mut more = certificate(&DEVICE, T0);
    more.capabilities = "approve,login,read,replicate,sign".into();
    assert_eq!(check(&DEVICE, Some(&more), T0, &Book::default()), Err(Refused::NotSignedByIdentity));
    let mut earlier = certificate(&DEVICE, T0);
    earlier.issued_at -= DAY;
    assert_eq!(check(&DEVICE, Some(&earlier), T0, &Book::default()), Err(Refused::NotSignedByIdentity));
}

#[test]
fn a_certificate_in_the_wrong_form_is_refused_even_when_signed() {
    for (install_id, capabilities) in [
        ("", "login"),
        ("a:b", "login"),
        ("install-1", ""),
        ("install-1", "sign,login"),      // not sorted
        ("install-1", "login,login"),     // repeated
        ("install-1", "login,"),          // an empty name
        ("install-1", "Login"),           // not lower case
    ] {
        let mut c = DeviceCertificate {
            identity: public_key(&IDENTITY),
            device_key: public_key(&DEVICE),
            install_id: install_id.into(),
            capabilities: capabilities.into(),
            issued_at: T0,
            identity_signature: vec![],
            enrollment_signature: None,
            approval: None,
        };
        c.identity_signature = sign(&IDENTITY, &c.statement());
        assert_eq!(check_certificate(&c, &Book::default()), Err(Refused::BadForm), "{install_id:?} {capabilities:?}");
    }
    let long = DeviceCertificate::issue(&IDENTITY, public_key(&DEVICE), &"x".repeat(65), &VAULT, T0);
    assert_eq!(check_certificate(&long, &Book::default()), Err(Refused::BadForm));
}

#[test]
fn a_server_cannot_sign_in() {
    let server = DeviceCertificate::issue(&IDENTITY, public_key(&DEVICE), "server-1", &[Capability::Replicate], T0);
    assert_eq!(check_for(&DEVICE, Some(&server), Capability::Login, T0, &Book::default()), Err(Refused::NotAllowed));
    assert_eq!(check_for(&DEVICE, Some(&server), Capability::Replicate, T0, &Book::default()), Ok(FULL));
    // "sign" is not found inside another word.
    let reader = DeviceCertificate::issue(&IDENTITY, public_key(&DEVICE), "reader", &[Capability::Read], T0);
    assert_eq!(check_for(&DEVICE, Some(&reader), Capability::Sign, T0, &Book::default()), Err(Refused::NotAllowed));
}

#[test]
fn a_payload_dated_before_the_certificate_is_refused() {
    let c = certificate(&DEVICE, T0);
    assert_eq!(check(&DEVICE, Some(&c), T0 - CLOCK_ALLOWANCE_MS, &Book::default()), Ok(FULL));
    assert_eq!(check(&DEVICE, Some(&c), T0 - CLOCK_ALLOWANCE_MS - 1, &Book::default()), Err(Refused::BeforeIssue));
}

#[test]
fn a_removed_device_is_refused_from_the_removal_on() {
    let c = certificate(&DEVICE, T0);
    let book = Book::default().with_removed(&DEVICE, T0 + DAY);
    // What it signed before it was removed still stands.
    assert_eq!(check(&DEVICE, Some(&c), T0 + DAY - 1, &book), Ok(FULL));
    assert_eq!(check(&DEVICE, Some(&c), T0 + DAY, &book), Err(Refused::Removed));
    assert_eq!(check(&DEVICE, Some(&c), T0 + 9 * DAY, &book), Err(Refused::Removed));
}

#[test]
fn a_removal_is_for_good_a_later_certificate_for_the_same_key_is_refused() {
    let book = Book::default().with_removed(&DEVICE, T0);
    let again = certificate(&DEVICE, T0 + DAY);
    assert_eq!(check_certificate(&again, &book), Err(Refused::Removed));
    assert_eq!(check(&DEVICE, Some(&again), T0 + DAY, &book), Err(Refused::Removed));
}

#[test]
fn without_the_records_the_answer_says_what_was_not_checked() {
    let c = certificate(&DEVICE, T0);
    let v = check(&DEVICE, Some(&c), T0, &NoRecords).unwrap();
    assert_eq!(v, Verified { by: SignedBy::Device, removal_checked: false, enrollment_checked: false });
    assert!(!v.fully_checked());
}

#[test]
fn with_an_enrollment_key_in_force_the_identitys_signature_is_not_enough() {
    let book = Book::default().with_enrollment(T0);
    let bare = certificate(&DEVICE, T0 + DAY);
    assert_eq!(check(&DEVICE, Some(&bare), T0 + DAY, &book), Err(Refused::NeedsEnrollmentOrApproval));
    // A certificate from before the key came into force stands as it is.
    let before = certificate(&DEVICE, T0 - DAY);
    assert_eq!(check(&DEVICE, Some(&before), T0 + DAY, &book), Ok(FULL));
}

#[test]
fn the_recovery_phrase_answers_the_enrollment_key() {
    let book = Book::default().with_enrollment(T0);
    let c = certificate(&DEVICE, T0 + DAY).with_enrollment(&ENROLLMENT);
    assert_eq!(check(&DEVICE, Some(&c), T0 + DAY, &book), Ok(FULL));
    // Somebody else's phrase does not.
    let wrong = certificate(&DEVICE, T0 + DAY).with_enrollment(&STRANGER);
    assert_eq!(check(&DEVICE, Some(&wrong), T0 + DAY, &book), Err(Refused::NeedsEnrollmentOrApproval));
}

#[test]
fn another_device_of_the_identity_answers_the_enrollment_key() {
    let book = Book::default().with_enrollment(T0);
    let first = certificate(&DEVICE, T0 - DAY);
    let second = certificate(&SECOND, T0 + DAY).with_approval(&DEVICE, first);
    assert_eq!(check(&SECOND, Some(&second), T0 + DAY, &book), Ok(FULL));
}

#[test]
fn an_approval_must_be_a_real_one() {
    let book = Book::default().with_enrollment(T0);
    let first = certificate(&DEVICE, T0 - DAY);

    // Signed by a key that is not the approving certificate's.
    let forged = certificate(&SECOND, T0 + DAY).with_approval(&STRANGER, first.clone());
    assert_eq!(check_certificate(&forged, &book), Err(Refused::BadApproval));

    // The approver is a device of another identity.
    let strangers = DeviceCertificate::issue(&STRANGER, public_key(&DEVICE), "install-1", &VAULT, T0 - DAY);
    let borrowed = certificate(&SECOND, T0 + DAY).with_approval(&DEVICE, strangers);
    assert_eq!(check_certificate(&borrowed, &book), Err(Refused::BadApproval));

    // The approver may not approve (a server).
    let server = DeviceCertificate::issue(&IDENTITY, public_key(&DEVICE), "server-1", &[Capability::Replicate], T0 - DAY);
    let by_server = certificate(&SECOND, T0 + DAY).with_approval(&DEVICE, server);
    assert_eq!(check_certificate(&by_server, &book), Err(Refused::BadApproval));

    // A device approves itself.
    let own = certificate(&SECOND, T0 - DAY);
    let by_itself = certificate(&SECOND, T0 + DAY).with_approval(&SECOND, own);
    assert_eq!(check_certificate(&by_itself, &book), Err(Refused::BadApproval));

    // The approver's certificate is newer than the device it approves.
    let later = certificate(&DEVICE, T0 + 3 * DAY).with_enrollment(&ENROLLMENT);
    let backdated = certificate(&SECOND, T0 + DAY).with_approval(&DEVICE, later);
    assert_eq!(check_certificate(&backdated, &book), Err(Refused::BadApproval));

    // The approval was for another certificate (moved from one to another).
    let honest = certificate(&SECOND, T0 + DAY).with_approval(&DEVICE, first.clone());
    let mut moved = certificate(&THIRD, T0 + DAY);
    moved.approval = honest.approval.clone();
    assert_eq!(check_certificate(&moved, &book), Err(Refused::BadApproval));

    // A bad approval is refused even by a checker that cannot read the records.
    assert_eq!(check_certificate(&forged, &NoRecords), Err(Refused::BadApproval));
}

#[test]
fn a_device_removed_before_it_approved_approves_nothing() {
    let first = certificate(&DEVICE, T0 - DAY);
    let second = certificate(&SECOND, T0 + 2 * DAY).with_approval(&DEVICE, first.clone());
    let removed_first = Book::default().with_enrollment(T0).with_removed(&DEVICE, T0 + DAY);
    assert_eq!(check(&SECOND, Some(&second), T0 + 2 * DAY, &removed_first), Err(Refused::Removed));
    // Removed after it approved: the device it added stays.
    let removed_after = Book::default().with_enrollment(T0).with_removed(&DEVICE, T0 + 3 * DAY);
    assert_eq!(check(&SECOND, Some(&second), T0 + 4 * DAY, &removed_after), Ok(FULL));
}

#[test]
fn a_chain_of_approvals_is_checked_link_by_link() {
    let book = Book::default().with_enrollment(T0);
    let first = certificate(&DEVICE, T0 + DAY).with_enrollment(&ENROLLMENT);
    let second = certificate(&SECOND, T0 + 2 * DAY).with_approval(&DEVICE, first);
    let third = certificate(&THIRD, T0 + 3 * DAY).with_approval(&SECOND, second.clone());
    assert_eq!(check(&THIRD, Some(&third), T0 + 3 * DAY, &book), Ok(FULL));

    // The top of the chain has nothing behind it: the whole chain falls.
    let unbacked = certificate(&DEVICE, T0 + DAY);
    let second = certificate(&SECOND, T0 + 2 * DAY).with_approval(&DEVICE, unbacked);
    let third = certificate(&THIRD, T0 + 3 * DAY).with_approval(&SECOND, second);
    assert_eq!(check(&THIRD, Some(&third), T0 + 3 * DAY, &book), Err(Refused::NeedsEnrollmentOrApproval));
}

#[test]
fn a_chain_longer_than_the_limit_is_refused() {
    let book = Book::default().with_enrollment(T0);
    let seed = |n: usize| [100 + n as u8; 32];
    let mut top = DeviceCertificate::issue(&IDENTITY, public_key(&seed(0)), "install-1", &VAULT, T0 + DAY).with_enrollment(&ENROLLMENT);
    for n in 1..MAX_CHAIN {
        top = DeviceCertificate::issue(&IDENTITY, public_key(&seed(n)), "install-1", &VAULT, T0 + DAY + n as u64)
            .with_approval(&seed(n - 1), top);
    }
    assert_eq!(check_certificate(&top, &book), Ok(FULL), "a chain of exactly the limit passes");
    let over = DeviceCertificate::issue(&IDENTITY, public_key(&seed(MAX_CHAIN)), "install-1", &VAULT, T0 + 2 * DAY)
        .with_approval(&seed(MAX_CHAIN - 1), top);
    assert_eq!(check_certificate(&over, &book), Err(Refused::ChainTooLong));
}

#[test]
fn the_text_form_carries_the_whole_chain() {
    let first = certificate(&DEVICE, T0 + DAY).with_enrollment(&ENROLLMENT);
    let second = certificate(&SECOND, T0 + 2 * DAY).with_approval(&DEVICE, first);
    let text = serde_json::to_string(&second).unwrap();
    let back: DeviceCertificate = serde_json::from_str(&text).unwrap();
    assert_eq!(back, second);
    assert_eq!(check_certificate(&back, &Book::default().with_enrollment(T0)), Ok(FULL));
    // A key of the wrong length is not read as a certificate.
    let broken = text.replacen(&serde_json::to_value(&second).unwrap()["device_key"].as_str().unwrap().to_string(), "AAAA", 1);
    assert!(serde_json::from_str::<DeviceCertificate>(&broken).is_err());
}

#[test]
fn a_removal_names_a_device_by_the_hash_of_its_key() {
    // SHA-256 of the 32 key bytes, as the identity network's removal record spells it.
    let hex: String = device_hash(&[0xBB; 32]).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, "4ca14526b2751b640d549ce7caf8ac39438592211a0ec370064d57666a682ad6");
}

// ── Devices that are off ──────────────────────────────────────────────

/// A payload signed by a device, checked by a reader who knows the
/// enrollment key and what is off.
fn check_strictly(device_seed: &[u8; 32], certificate: Option<&DeviceCertificate>, off: &[[u8; 32]]) -> Result<(), Refused> {
    let signature = sign(device_seed, "x");
    let claim = Claim { identity: &public_key(&IDENTITY), signer: &public_key(device_seed), payload: b"x", signature: &signature, certificate, needs: Capability::Sign, at_ms: T0 + DAY };
    verify_device(&claim, &public_key(&ENROLLMENT), off)
}

fn hash_of(seed: &[u8; 32]) -> [u8; 32] {
    device_hash(&public_key(seed))
}

#[test]
fn only_a_device_that_leads_to_the_phrase_counts_for_a_strict_reader() {
    let typed = certificate(&DEVICE, T0).with_enrollment(&ENROLLMENT);
    let added = certificate(&SECOND, T0 + 1).with_approval(&DEVICE, typed.clone());
    assert_eq!(check_strictly(&DEVICE, Some(&typed), &[]), Ok(()));
    assert_eq!(check_strictly(&SECOND, Some(&added), &[]), Ok(()));
    // Everything the identity's key can do by itself, which a stolen device can too.
    assert_eq!(check_strictly(&IDENTITY, None, &[]), Err(Refused::IdentityAlone));
    assert_eq!(check_strictly(&THIRD, Some(&certificate(&THIRD, T0)), &[]), Err(Refused::NeedsEnrollmentOrApproval));
    let by_identity = certificate(&THIRD, T0 + 1).with_approval(&IDENTITY, certificate(&IDENTITY, T0).with_enrollment(&ENROLLMENT));
    assert_eq!(check_strictly(&THIRD, Some(&by_identity), &[]), Err(Refused::Removed));
    let made_up = certificate(&THIRD, T0).with_enrollment(&STRANGER);
    assert_eq!(check_strictly(&THIRD, Some(&made_up), &[]), Err(Refused::NeedsEnrollmentOrApproval));

    // The first device is off: what it signs, whatever the date, and every
    // device that only it vouched for.
    let off = [hash_of(&DEVICE)];
    assert_eq!(check_strictly(&DEVICE, Some(&typed), &off), Err(Refused::Removed));
    assert_eq!(check_strictly(&SECOND, Some(&added), &off), Err(Refused::Removed));
    // The second one types the phrase, and goes on.
    assert_eq!(check_strictly(&SECOND, Some(&certificate(&SECOND, T0 + 2).with_enrollment(&ENROLLMENT)), &off), Ok(()));
}

#[test]
fn a_statement_that_devices_are_off_is_signed_with_the_phrase_and_reads_one_way() {
    let (identity, key) = (public_key(&IDENTITY), public_key(&ENROLLMENT));
    let first = DevicesOff::sign(&ENROLLMENT, identity, 1, vec![hash_of(&SECOND), hash_of(&DEVICE), hash_of(&DEVICE)]);
    assert_eq!((first.holds(&key), first.off.len()), (Ok(()), 2));
    // Every other checker builds this exact text.
    let plain = DevicesOff { identity: [0xAA; 32], number: 7, off: vec![[0xBB; 32], [0xCC; 32]], signature: vec![] };
    assert_eq!(plain.statement(), format!("flowsta-devices-off:v1:{}=:7:{}=,{}=", "qqqq".repeat(10) + "qqo", "u7u7".repeat(10) + "u7s", "zMzM".repeat(10) + "zMw"));
    // A stolen device signs one with what it has.
    assert!(DevicesOff::sign(&IDENTITY, identity, 2, vec![hash_of(&THIRD)]).holds(&key).is_err());
    let changed = |change: &dyn Fn(&mut DevicesOff)| {
        let mut said = first.clone();
        change(&mut said);
        said.signature = sign(&ENROLLMENT, &said.statement());
        said.holds(&key)
    };
    assert_eq!(changed(&|_| ()), Ok(()));
    assert!(changed(&|said| said.off.reverse()).is_err());
    assert!(changed(&|said| said.off[1] = said.off[0]).is_err());
    assert!(changed(&|said| said.off.clear()).is_err());
    assert!(changed(&|said| said.number = 0).is_err());
    assert!(changed(&|said| said.number = MAX_OFF_NUMBER + 1).is_err());
    let mut other = first.clone();
    other.number = 2;
    assert!(other.holds(&key).is_err(), "the number is signed");
    // As JSON, and nothing beside what it has room for.
    let written = serde_json::to_value(&first).unwrap();
    assert_eq!(serde_json::from_value::<DevicesOff>(written.clone()).unwrap(), first);
    let mut more = written;
    more["also"] = serde_json::json!(1);
    assert!(serde_json::from_value::<DevicesOff>(more).is_err());
}

#[test]
fn statements_that_devices_are_off_add_up_and_never_bring_one_back() {
    let identity = public_key(&IDENTITY);
    let say = |number: u64, seeds: &[&[u8; 32]]| DevicesOff::sign(&ENROLLMENT, identity, number, seeds.iter().map(|seed| hash_of(seed)).collect());
    let sorted = |seeds: &[&[u8; 32]]| {
        let mut all: Vec<[u8; 32]> = seeds.iter().map(|seed| hash_of(seed)).collect();
        all.sort_unstable();
        all
    };
    let one = say(1, &[&DEVICE]).after(0, &[]).unwrap();
    assert_eq!(say(2, &[&DEVICE, &SECOND]).after(1, &one), Ok(sorted(&[&DEVICE, &SECOND])));
    assert_eq!(say(2, &[&SECOND]).after(1, &one), Err("it leaves out a device that is off"));
    assert_eq!(say(1, &[&DEVICE]).after(2, &sorted(&[&DEVICE, &SECOND])), Err("a newer one is known"));
    // The phrase typed on two devices at once.
    assert_eq!(say(1, &[&THIRD]).after(1, &one), Ok(sorted(&[&DEVICE, &THIRD])));
}
