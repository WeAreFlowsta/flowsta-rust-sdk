# flowsta-rust-sdk

Rust crates for desktop apps that use Flowsta: finding and talking to
Flowsta Vault on the person's own device, signing in with Flowsta, and
keeping an app's device key backed up in the Vault so the same person can
carry on from a new device.

It is the Rust counterpart of [flowsta-sdk](https://github.com/WeAreFlowsta/flowsta-sdk)
(JavaScript), and sits beside [flowsta-hc-lines](https://github.com/WeAreFlowsta/flowsta-hc-lines),
which runs Holochain inside a desktop app.

## What is in it

### `flowsta-vault-client`

No UI framework and no Holochain crates in its dependencies. Every file,
folder and name that is the app's own is passed in.

| Module | What it does |
|---|---|
| `vault` | Finds the person's Flowsta Vault among the ports it can listen on, ignores a Vault that belongs to another user account of the same computer, and prefers the unlocked one. Says which app each call is from (its origin, client id and link token). Opens the Vault app when it is installed and not running. |
| `identity` | The link between this install and the person's Flowsta identity, kept on the device, and the two checks a write goes through: everyday writes work with the Vault locked or closed; the few that copy from the live Vault need it open as the same identity. |
| `device_seed` | The seed of the app's device key, kept in a file so a Vault backup can carry it and a new device can carry on as the same key. |
| `adopt` | Replacing the device key in an order that cannot leave it half done, and the check that stops a backup from overwriting a key the person still needs. |
| `profiles` | One profile folder per Flowsta identity, so two people (or one person's two identities) on one install never share keys or data. |
| `app_secret` | A secret the Vault gives this app that is the same on every one of the person's devices and different for every app and every person. Used as a DNA's network seed, it makes a private network that only that person's devices join. |
| `teams` | The person's teams that use this app, from their Vault: each team's id and name, the roles the person holds, and what the team's agreement lets them do in the app. The Vault asks the person once. Needs Flowsta Vault 2.0. | `teams::space` gives a team's space for the app: a network seed and a 32-byte key every member's Vault makes the same, and no one outside the team, and no other app, can make. `teams::check` asks the Vault about identities the app met in that space: whether each is in the team, as a person or an AI, and what they may do in the app.
| `seals` | A public date for something the app holds: the app hashes it, the person's Vault seals the hash on the identity's daily public record, and any Vault can check the seal later. The public record says nothing of what was sealed or for which app. The Vault asks the person once. |

```toml
[dependencies]
flowsta-vault-client = { git = "https://github.com/WeAreFlowsta/flowsta-rust-sdk", rev = "<commit>" }
```

```rust
use flowsta_vault_client::{identity, vault, VaultClient, VaultConfig};

// An origin of your app's own, and its Flowsta client id.
let vault = VaultClient::new(VaultConfig {
    origin: "yourapp://app".into(),
    only_port: None,
    client_id: Some("your_client_id".into()),
})?;

// The link token the Vault gave when the person linked your app. Your app
// keeps it in its own storage and sets it at each start, and again after
// each sign-in; `None` forgets it.
vault.set_link_token(stored_link_token);

// Is the person's Vault there, and unlocked as whom?
if let Some(found) = vault.find(std::time::Duration::from_secs(2)).await {
    println!("Vault on port {}, unlocked: {}", found.port, found.unlocked);
}

// Before a write: is this install signed in, and is nobody else's Vault open?
match identity::require_identity_link(&vault, &profile_dir).await {
    Ok(link) => { /* write as link.vault_agent_pub_key's install */ }
    Err(why) => { /* say it in your app's words: identity::Refusal */ }
}
```

The sign-in itself (the person approving the link in their Vault) is done
from the webview with `linkFlowstaIdentity` from
[`@flowsta/holochain`](https://github.com/WeAreFlowsta/flowsta-sdk);
this crate keeps what that sign-in produced and checks it.

How-tos for each module: [docs.flowsta.com/sdk/vault-client](https://docs.flowsta.com/sdk/vault-client).

### Which app a call is from

The Vault tells apps apart by three things a call presents:

- **The origin.** The Vault records the origin a link was made from. Calls
  made from Rust should present an origin of the app's own, for example
  `yourapp://app`.
- **The link token.** The Vault gives one in its answer when the person
  links the app (`link_token`), and from then on it names that one link,
  whatever else presents the same origin. It is accepted only from the
  origin the link was made from. Hand it to `set_link_token`; clones of
  the client share it.
- **The client id.** Without a token, it picks your app among several that
  present one origin.

`vault.get(url)` and `vault.post(url, body)` add the token and the client
id to a call when they are known: query parameters on a GET, fields of the
JSON body on a POST. `find`, `live_identity` and the backup read in `adopt`
go through them. A Vault from before link tokens ignores both, so nothing
changes there. `vault.http()` is the plain client, with the origin only.

**When the link is made from the webview** (the usual case with
`@flowsta/holochain`), the Vault recorded the webview's origin, and a token made
there is accepted only from that origin. The Rust side then has to present
the same origin as the webview: that is what `vault::tauri_origin` is for.

```rust
let vault = VaultClient::new(VaultConfig {
    origin: vault::tauri_origin(tauri::is_dev(), "http://localhost:5173"),
    only_port: None,
    client_id: Some("your_client_id".into()),
})?;
```

Every Tauri app's webview presents that same origin, so an app that uses it
should always set its client id and its link token.

When the Vault refuses a call because of who it is from, its answer is a
403 with an `error` code that `vault::Refused` reads: `invalid_link_token`
(the link is gone or was made again: forget the token and sign in again),
`link_token_required`, `app_ambiguous` (send the client id),
`origin_not_registered` and `not_addressed_here`.

### A private network of the person's own devices

```rust
use flowsta_vault_client::app_secret::{network_secret, DEFAULT_LABEL};

let secret = network_secret(&vault, "My App", DEFAULT_LABEL).await?;
// install the private DNA with `secret.hex()` as its network seed
```

The Vault derives the secret from the person's identity, so every device
they sign in on gets the same one with nothing copied between devices.
Give each device its own key on that network. The Vault must be unlocked
and the app linked; `AppSecretError` names each reason it can refuse
(`VaultLocked`, `NotLinked`, `IdentityMismatch`, ...). A secret an identity
already uses, kept in a Vault backup under the same label, is returned in
preference, so the network seed never changes under a person's data.
`app_secret::derived` is the plain call for any other label, for example a
data key.

### `flowsta-certificates`

Checks that a signature was made by a device of a Flowsta identity, from
the certificate the device shows. Each device of an identity has its own
key; a certificate is the identity's signed statement that the key is one
of its devices and what that device may do (sign in, sign, approve another
device, read, or only pass copies on as a server).

```toml
[dependencies]
flowsta-certificates = { git = "https://github.com/WeAreFlowsta/flowsta-rust-sdk", rev = "<commit>" }
```

```rust
use flowsta_certificates::{verify, Capability, Claim, NoRecords};

let verified = verify(
    &Claim {
        identity: &identity_key,
        signer: &device_key,
        payload: &signed_bytes,
        signature: &signature,
        certificate: Some(&certificate),
        needs: Capability::Sign,
        at_ms: signed_at,
    },
    &NoRecords,
)?;
if !verified.fully_checked() {
    // The signatures hold. Whether the device was removed since could not
    // be looked up: decide what that is good enough for.
}
```

Signatures alone show that the identity issued the certificate. Whether the
device has been removed, and whether the identity had an enrollment key in
force at the time of issue, are public records of the identity. The crate
asks for them through the `Records` trait, so it has no network code and
runs anywhere: pass `NoRecords` when there is nothing to ask, and the
answer says which parts were not checked. "Could not look" is never
treated as "not removed".

A device that was lost or stolen holds the identity's key as well, so
only the recovery phrase can take it off for good. `DevicesOff` is that
statement: signed with the phrase's enrollment key, numbered, naming every
device that is off. `verify_device` is the check for a reader who knows the
enrollment key and that list: the identity's key alone is refused, and a
device's certificate has to lead to the enrollment key through no device
that is off.

It has four small dependencies (`ed25519-dalek`, `sha2`, `base64`, `serde`)
and no Holochain crates. The tests hold a fixed certificate, so an
implementation in another language can be checked against this one.

Flowsta Vault does not hand apps a certificate yet. This crate is the
checker, published first so it can be read and tested.


### `flowsta-names`

Check that a Flowsta username belongs to an identity, without asking
Flowsta. A username is unique because one registry grants it; what the
registry hands out is a statement signed with a key used for nothing else:

```text
flowsta-name-granted:v1:<identity key, base64>:<name hash, hex>:<granted at, unix ms>
flowsta-name-released:v1:<identity key, base64>:<name hash, hex>:<released at, unix ms>
```

The name hash is SHA-256 of the lowercase name: a statement never spells a
name out, so a registry can keep and sign from hashes alone.

The person keeps their own grant, so their name does not depend on the
registry lasting. `Grant::check` and `Release::check` verify one statement;
`standing` reads the statements found for a name the way every reader does
(the latest grant that was not released holds it, and two live grants for
different identities are reported as contested); `name_hash` is also what
a name is filed under on a public network.

Which key may grant names is itself a statement, signed by a root key that
is kept offline and is fixed in the identity network
(`flowsta-names-key:v1:<names key>:<from>`). `Grant::check_under` checks
both steps. If a names key is ever lost or stolen the root key ends it,
and readers on the network take nothing it signed from then on.

```toml
flowsta-names = { git = "https://github.com/WeAreFlowsta/flowsta-rust-sdk", rev = "<commit>" }
```

### `flowsta-agreements`

The agreement format, `flowsta.agreement.v1`, and its one checker. An
agreement is a JSON document made of blocks: who is agreeing and as what,
dates, how it ends, how it changes, promises (one thing a party is to do
for another, with signed records of when it was done and received), and
written clauses. It carries no code.
Any program can write one; the schema is in
[`crates/flowsta-agreements/schema`](crates/flowsta-agreements/schema/flowsta.agreement.v1.schema.json).

```rust
use flowsta_agreements::{check, summary, Plain};

match check(&document) {
    // Every problem, each as a sentence that can be handed back to whoever
    // (or whatever) wrote the document.
    Err(problems) => problems.iter().for_each(|p| eprintln!("{p}")),
    Ok(agreement) => {
        // What is enforced, written from the blocks and never taken from
        // the author; the author's own clauses are kept apart.
        let s = summary(&agreement, &Plain);
        println!("{}", s.enforced.join("\n"));
    }
}
```

| | |
|---|---|
| `check` | Reads a document and lists everything wrong with it. A member the format does not have is refused, so nothing is carried unseen; extra data goes in `custom` and a reader is told it is there. |
| `summary` | The sentences a person reads before signing. |
| `statement`, `check_signed` | What a signature on an agreement is over, and the check of one signed record (made, signed, declined, withdrawn, ended, looked at again), by the identity's own key or by a device with its certificate. A record that names its signer's recovery phrase's key (`phrase_key`) is held to it: a device made it, with a certificate that leads to that key. |
| `review` | Where the review of an agreement in force stands: when the parties were last asked to look at it again, when they are asked next, and who has. |
| `Summary::in_order`, `clause_lines` | The agreement as numbered clauses in its author's order. Nobody types a number: a block's number is its place (the parties block takes none), a paragraph of its text is 3.1, 3.2, a line starting "- " is (a), (b), and one indented under it is (i), (ii). The order is part of the signed document, so a signed agreement's numbers never change. |
| `[[name]]` in a clause's text, `Summary::references` | A reference from one clause to another. A clause may carry a `name`; another clause's text says `[[name]]`, `[[name.2]]` or `[[name.2(b)(i)]]`, and every reader shows the number of what it points at ("clause 3.2(b)(i)"), so the reference follows the clause wherever it is moved. A promise is referred to by its `id` and a block there is one of by its kind (`[[ending]]`). What is signed is the reference as written. A reference to nothing is a problem the check reports. |
| `**words**`, `*words*` in a clause's text, `Line::pieces` | Bold and italic, and nothing else: no underline, colors or sizes. Stars make a mark when they open at the start of a word and close at the end of one on the same line; any other star ("2*3*4", "*.*", "(*)", a star by itself) is shown as typed. A backslash straight before a star (`\*`) makes it a plain star wherever it stands, and the backslash is not shown: `\*2026\*` reads `*2026*`. Each line of the author's words comes as `pieces`: runs of text that say whether they are bold or italic, a reference (`refers_to`, with the text "clause 3.2") or a use of a defined term. The pieces joined are the line's `text`. |
| `terms`, `Summary::terms` | Defined terms. The document lists each term with the clause, or part of one, that says what it means (`{"term": "Fee", "defined_in": "fee.1"}`); the words there must hold the term. A term is letters, numbers, single spaces and `- ' & . , /`, with a letter in it. A reader marks each use, as whole words spelled the same, and can show the meaning there. `Summary::terms` gives each term with where it is defined, how that begins, and how many times it is used elsewhere; a term defined and never used is a note. |
| a `table` block, `Section::table` | A table of the author's own: rows of plain text cells, up to 100 rows of 8, every row the same length, with `header` saying whether the first row names the columns. No merged cells, tables inside tables, or formulas. It takes a number like any block and another clause refers to it whole, by its `name`. Nothing in a cell is read as a mark or a reference, and a cell holds no `|`. |
| `{"person", "for", "as"}` in the parties block, `Summary::signs_for` | A person who signs for someone else: a company, a trust, another person, and in what capacity (`{"person": "did:flowsta:...", "for": "Acme Pty Ltd", "as": "Director"}`). It is part of the document, so everyone who signs has read it, and the summary says it in the party's line with the words in quotes, with a note that nothing checks it; a proof says it beside the signature as the agreement's claim. The two names are plain words (letters, numbers, single spaces and `- ' & . , / ( )`). A team's agreement cannot use it. |
| `attachments[].perceptual` | For an attached picture, an optional fingerprint of how it looks. A hint only: a program can say a copy "looks like the same picture, resized or saved again". The SHA-256 is what binds, and a copy with another hash is never the attached file. |
| `Act::AskName`, `names_asked` | One party asks another, before that one signs, to sign with a certain name. The record is signed like any other, changes nothing about where the agreement stands, and binds nobody: the name a party signs with is the one in their own signature. `names_asked` gives the asks still waiting for a party. A proof says nothing of an ask. |
| `Act::Comment`, `comments` | A party says something about the agreement, or about one clause of it (`comment.on`, 0 for the whole), to the others while it is open for signing: one line, 500 characters at most. The record is signed like any other, so who said it is certain; it is no part of the agreement, nobody signs it, it changes nothing about where the agreement stands, and a proof does not say it. Show it as its writer's words, apart from the clause. |
| `standing` | Where an agreement stands from its records: waiting, partly signed, in force, declined, withdrawn, expired, ending, ended. |
| `counted` | Whose signature allowance each signature counts on, once the agreement is in force: the signer's own, or the maker's under the agreement's `cover`. Every holder of the records works out the same list, so no server is told who covered whom. |
| `read_file`, `write_file` | The document with its signed records, as one file. |
| `write_proof`, `read_proof`, `check_proof` | The proof of an agreement, as one file: the document, its signed records, and for each seal shown the way from a signature to the seal's public record. `Proven::says` writes what it proves as sentences. |
| `sealed_of_signature` | The 32 bytes a seal of a signature is worked out from. |

An AI can be named in an agreement, with what it may do, until when, and the
party who answers for it. It never signs: a document that lists a named AI
as a party is refused, and so is a record signed by one.

### `flowsta-manifest`

What is signed when a Flowsta manifest is signed, and the check that enough
trusted identities signed it. Two kinds: a release manifest (one release of
one app on one channel) and a node manifest (what a Flowsta node runs).

- `canonical_json`, `statement`: the bytes and the short statement a
  signature covers, the same as the JavaScript tools give.
- `verify(kind, &manifest, &trusted, threshold)`: passes when at least
  `threshold` different identities from `trusted` signed. The first
  signature keeps its old place in `signature`, later ones sit in
  `signature.also`, so a checker from before still reads the manifest.
- `attach`: put a checked signature on a manifest.

It knows nothing about what a manifest says (files, versions, images):
each checker keeps its own rules for that.

```toml
flowsta-manifest = { git = "https://github.com/WeAreFlowsta/flowsta-rust-sdk", rev = "<commit>" }
```

### `flowsta-teams`

A team begins with a founding agreement (a `flowsta.agreement.v1` document)
signed by the people who start it. Every change after that (someone joins, a
role is given, someone is removed, the agreement is replaced) is a signed
proposal placed in order in the team's history. This crate is the one checker
of it: plain functions over signatures, with no network and no clock of its
own, so a Vault, a web server and an app's own network reach the same answer.

```rust
use flowsta_teams::{read, check_shown};

// The founding agreement, its signatures, and every change anyone placed.
let record = read(&document, &signed, &entries, &heads, &records, &sealed)?;
record.state.membership(did, now);   // roles and what they may do, if a member
record.set_aside;                    // changes that did not apply, each with why
```

- A team's rules are in the `custom` member of three blocks of its
  agreement: `roles` (each role and what it may do, from a closed list),
  `who_may` (how many must sign each kind of change, and who takes over when
  an owner cannot act) and `keeping` (what becomes of the team's material when
  someone leaves or the team ends). `rules` reads them and answers in
  sentences. The schemas for those three, for a proposed change, and for an
  ask and a yes as programs exchange them are in
  [`crates/flowsta-teams/schema`](crates/flowsta-teams/schema).
- A team always has an owner: a person whose role may change its agreement.
  The agreement says who takes over when an owner cannot act (the other
  owners, or a named person, after a wait), and no change is applied that
  would leave a team that goes on with no owner. The last owner hands the
  role on first, or ends the team.
- A team's agreement is never silent. Nothing has a default: every count,
  what happens when an owner cannot act, and every answer about keeping is
  written in the agreement, and `rules` refuses one that leaves an answer
  out, saying which and what to write. Whoever signs it has read every rule
  the team runs by.
- A member holds one or more roles and may do whatever any of them allows.
  `give_role` adds a role beside the ones held; `take_role` takes one away;
  anyone gives up a role of their own.
- What happens when someone leaves or is removed is the same however they
  go: `added` says whether the team keeps what they added and whether they
  may keep a copy, `received` whether they may keep what they already had.
  No rule can reach into a computer, so these state rights, which the person
  signed when they joined.
- A person joins by signing the change that adds them. Nobody gives, or takes
  away, a role that may do more than their own.
- An AI is its own kind of member, a person always answers for it, and it is
  one of two kinds. A person's own AI answers to that person, never does more
  than they may, and leaves when they leave. The team's AI answers to a role:
  whoever holds that role answers for it, it stays when a holder leaves, and
  it does not act while nobody holds the role. Either has an end date and
  never a power outside read, contribute, pool and train. Its signature never
  counts. No agreement can switch this off.
- A computer can keep copies for the team: a third kind of member that stores
  and passes on what the team writes and is never given a key, so it reads none
  of it. It holds no role, signs nothing and counts toward nothing.
- Agreeing to a change and placing it in the history are separate signatures,
  so a change that waits days for its second signer is placed after the
  latest change and nobody signs twice. When two changes are placed at the
  same point, the one more people's devices have vouched for goes first, then
  the one that takes trust away (what someone proposes goes after their own removal),
  then the lower hash. Devices vouch with a
  daily signed note of where the history stands, so a change placed late
  beside an old one loses to the history everyone has vouched for since.
- A role can also carry powers an app defines for itself, written
  `app:<the app's id>:<word>` (`app:proofpoll:vote`). The crate carries and
  checks them like any other power; only that app gives them a meaning, and
  `membership` hands them to it. An AI holds one only where the agreement
  lists it under `open_to_ais`. A tool an app runs can have parts, each a
  power of its own: `app:<the app's id>:<the tool's id>:<part>`
  (`app:your-own-ai:gcloud:deploy_staging`).
- The agreement says who may pause an AI and who may pause a tool: roles,
  people by name, or every person. Whoever answers for an AI can always pause
  it, and whoever may change the agreement can always pause either. While a
  tool is paused nobody holds any part of it, and `membership` leaves it out.
  Pausing everything an app does takes being allowed to pause each of its
  tools. A pause is lifted by whoever made it, by someone who may give roles
  and holds all of what was paused themselves, or by someone who may change
  the agreement.
- Each power of an app's own that a role holds is signed with a line saying
  what it lets someone do (`roles.custom.says`, read with `Rules::says`), so
  nobody signs for a power they cannot read. An app's own limits on a power
  as a role holds it (`who_may.custom.limits`, read with `Rules::limits`) are
  signed and shown with the agreement; the app reads and enforces them, and
  this library checks none.
- A role holds a power of an app's own to act on, or by asking: the agreement
  can say each use takes a yes from people (`who_may.custom.how`), with who
  asks (an AI only, or a person too), which roles can say yes and how many,
  whether the people who answer for an AI can, how long an ask waits, whether
  a yes can stand for a while, and whether an owner may say yes alone in an
  emergency. A role an AI can be given always says. `membership` lists what
  may be used now (`app_may`) apart from what takes a yes (`app_ask`), and
  the app about to run a request calls `check_ask` with the ask and its
  yeses. A yes names the ask and the ask names the SHA-256 of the exact
  request, so what is approved is what runs. Only a person says yes, never to
  their own ask. The number of yeses asked for is never made smaller, and an
  AI never holds a power more freely than who answers for it. A standing yes
  is a change in the team's history: any pause ends it, and it ends when the
  people who gave it are no longer enough to give it. Someone who answers for
  an AI and must ask for a power themselves never says yes to their AI's use
  of it. An ask or a standing yes from before a pause, a resume, a removal, a
  role taken away or a new agreement is put again (`asks_from`). A person's
  Vault checks an ask with `check_asked` before it signs a yes. `check_ask` passes the
  same approved ask every time until it runs out, so the app keeps the hash
  of each ask it has run and runs none twice. Whoever can say yes to an ask
  on a tool can always pause it.
- `group_agreement` writes the agreement of a group with no setup: one role
  held by everyone, who may each invite, read and contribute, with every
  answer written out like any other team's.
- A change that would leave no person able to add members is refused.
- Whoever proposed a change can take it back until it is in the history, so
  an invite sent to the wrong person stops working.
- A team that is a party to an agreement signs it in its own history, by the
  people whose role may sign for it (`signs_for_team`). So its signature
  outlasts the people who made it, and nobody removed from the team can sign
  for it.
- `check_shown` checks a membership shown to a server that does not hold the
  team's history: the history, and its head signed in the last day by another
  person in the team.

```toml
flowsta-teams = { git = "https://github.com/WeAreFlowsta/flowsta-rust-sdk", rev = "<commit>" }
```

### `flowsta-team-history`

Reads a team's history together with the times the network's nodes gave it,
and answers a server's question about it. Some changes rest on a time nobody
in the team sets (a date that has come, the end of a wait); the proofs of
those times travel with the history and are checked here, with no network.

A server that does not hold a team's history is shown it as a
`flowsta.team-shown.v1` file by a member's Vault, and names who it asks
about:

```rust
use flowsta_team_history::{Question, ShownTeam};

let shown = ShownTeam::from_text(&text)?;
let answer = shown.check(&Question { team, by: signed_in, who: &[signed_in], app: "my-app", known, holders, now }, &records)?;
answer.people[0].can;   // the app's powers they may use now
answer.known;           // keep this, and give it with the next question
```

- `known` is what the server was told of the team in this app. Someone who was
  removed cannot show the team as it was before: where what is shown parts from
  what was known, nobody has more for it, and whoever either put out is out,
  until more people have moved on to one of the two.
- Store an answer's `known` only where the one you asked with is still what is
  stored, and ask again otherwise. Keep nodes that were retired in `holders`.
- A history names everyone in the team. Keep the answer, and nothing of the
  file.
- Ask only about the person who is signed in, and about people you already
  hold an answer for. A file is no proof of who sent it.

### `flowsta-teams-web`

The same check as a WebAssembly module with no imports, for a server or a page
in JavaScript. [`web/flowsta-teams.mjs`](crates/flowsta-teams-web/web/flowsta-teams.mjs)
loads it; each question runs in a fresh copy of the module, so nothing of one
team is left for the next.

```sh
cargo build -p flowsta-teams-web --target wasm32-unknown-unknown --release
```

### `flowsta-agreements-web`

The same checker built for a web page: a WebAssembly module with three
exports and **no imports**, so it cannot reach the network or the page. A
page hands it the text of an agreement file or of a proof and gets JSON to
show: the problems as sentences, or the title, the hash, the checker's own
summary, where the agreement stands and which signed records hold.

```sh
cargo build -p flowsta-agreements-web --target wasm32-unknown-unknown --release
node crates/flowsta-agreements-web/web/check.mjs target/wasm32-unknown-unknown/release/flowsta_agreements_web.wasm
```

[`web/flowsta-agreements.mjs`](crates/flowsta-agreements-web/web/flowsta-agreements.mjs)
is the loader a page uses (`loadChecker`), with the two functions that open
a link in the browser (`readLink`, `openSealed`: the key travels after the
`#` and never reaches a server). CI builds the module, runs it as a page
does and prints its SHA-256.

### `flowsta`, the command-line tool (`flowsta-cli`)

A program that asks the Flowsta Vault running on the same computer to sign,
and checks signatures. It holds no identity key: every signature is
approved in the Vault's own window, and the tool waits for the answer.

```sh
cargo install --git https://github.com/WeAreFlowsta/flowsta-rust-sdk flowsta-cli
```

| Command | What it does |
|---|---|
| `flowsta status` | Is the Vault running and unlocked, and is this tool connected. |
| `flowsta connect` | Connects the tool to the Vault, once. The person allows it in the Vault. With `--as NAME` it connects the program of that name (see below). |
| `flowsta sign <file>` | Signs a file as the person. Only the file's SHA-256 leaves the tool. `--note` adds a note, `--no-publish` returns the signature without publishing it. |
| `flowsta sign <file> --later` | Leaves the request in the Vault's "Waiting for you" and returns at once with a request id: for a program working while nobody is at the computer. Flowsta Vault 2.0 keeps it for a day, through a lock. |
| `flowsta run --team T --secret NAME -- <program> [arguments...]` | Runs a program with one of the team's secrets. The person approves the exact command in the Vault, the Vault finds and starts the program in a plain environment with the secret under `NAME` in capitals (`--into` names it otherwise), and the tool prints what the program printed, the secret blanked out, and exits with its code. The tool never holds the secret. `--env NAME=VALUE` passes a variable the program needs; the Vault shows it with the command. `--team` takes the team's name when only one of the person's teams has it, or its id. In the Vault's window the person can choose "Don't ask for an hour": the same command, from the same folder, with the program and every file it names unchanged, then runs without the window until the hour is over or the Vault is locked. Flowsta Vault 2.0 and later. |
| `flowsta team list` | The teams the person is in: each team's name and id, the roles they hold, and the roles they can invite to or give. Never who else is in a team. The first time, the Vault asks the person whether this program may see their teams. Flowsta Vault 2.0 and later. |
| `flowsta secret set NAME --team T [--from TEXT]` | Asks the Vault to take the value of one of the team's secrets. The person types it in the Vault's own field (the Vault shows TEXT beside it: one line about where the value is found); the value goes into the team's home, and the tool is told only that it was set. Someone the team's agreement does not let set the secret is asked nothing. |
| `flowsta secret check [--if-open] [-- FILE or FOLDER ...]` | Looks for the teams' secrets in what is staged to be committed, or in the files and folders named (for a folder: what git would let out of it; every file where the folder is in no repository or git ignores it, apart from `.git`, `node_modules` and `target` inside it). The text goes to the Vault on this computer, which looks for the real values it can open and answers with the secret's name, its team and the line, never the value. The first time, the Vault asks whether this program may see your teams. Exits 1 when a secret is found, when a file could not be read, or when the Vault could not read one of your teams just then. To stop a commit, put `flowsta secret check \|\| exit 1` in `.git/hooks/pre-commit`. With `--if-open`, a Vault that is closed or locked, or a team it could not read, lets the commit through and says so. A value is found as it is written, in base64 and in UTF-16. Not found: a value under 12 characters, base64 broken over lines or of more than the value, a value with its quotes or backslashes escaped. Not looked at: the commit message, file names, earlier commits, other repositories inside this one, and files kept by Git LFS (only their pointer is staged). |
| `flowsta team invite <who> --team T --role ROLE` | Invites someone, named by username, identity (`did:...`) or email address. The Vault shows the person one sentence ("Invite @kim to Acme as member.") and makes the invite on their yes; the person invited answers in their own Vault. Refused without a question when the team's agreement does not let the person invite to that role. A program is not told who is in a team: a change that does not fit the person it is about gets one answer, whatever the reason. The first time, the Vault asks whether this program may see the person's teams, as for `flowsta team list`. |
| `flowsta team role <who> --team T (--give ROLE \| --take ROLE)` | Gives a member a role or takes one away, the same way: one sentence in the Vault, made on a yes. Where the team's agreement asks for more people, the change waits for them and the tool says so. |
| `flowsta request <id>` | The answer to a request that was left waiting: still waiting, signed, declined or run out. |
| `flowsta verify <file>` | Who has signed this file. Looks up the file's hash; the file is never sent. Needs no Vault. |
| `flowsta manifest sign <file>` | Signs a release or node manifest. A manifest that is already signed gains this signature beside the others. |
| `flowsta manifest verify <file>` | Checks a manifest against the identities named with `--signer`, `--needed` of them. Needs no Vault. |
| `flowsta agreement check <file>` | Says whether a file is a valid agreement (a bare document, an agreement file with its signatures, or the proof of one), what Flowsta Vault would enforce in it, what is missing before it can be sent, and where it stands from the signatures it carries. Needs no Vault; nothing leaves the computer. |
| `flowsta agreement propose <file>` | Hands an agreement to your Vault as a draft, marked as written by a program. Nothing is signed or sent: you read it in the Vault and send it from there. Prints a proposal id. Needs Flowsta Vault 2.0. |
| `flowsta agreement status <id>` | Where the agreement behind a proposal id stands: still a draft, or sent, and who has signed. The tool is told only about agreements it proposed. |
| `flowsta agreement export <id>` | Writes that agreement as an agreement file, with the signatures on it (`--out <file>`). |
| `flowsta mcp --as NAME` | Tools an AI program can call (the Model Context Protocol, over standard input and output): the agreement format, check, propose, status and export, and `flowsta_team_secret_ask`, which asks the person to supply a team secret in the Vault's own field. No tool signs or sends, and none is given a secret's value. |
| `flowsta manifest statement <file>` | Prints the statement a manifest's signatures cover. |

**A program of its own.** An AI program, a script or an editor says who it
is with `--as`, on any command: `flowsta mcp --as "Claude Code"`. (Setting
`FLOWSTA_AS` does the same for every command a script runs.) The first time
it needs the Vault, the Vault asks the person whether that program may
connect, and shows where it runs from. From then on it has a connection of
its own: what the person allows it is allowed to no other program, and they
can pause or remove it in the Vault, under Connections. It asks to connect
again when it runs from another place, and its connection ends after 90 days
without use. `flowsta mcp` without `--as` goes by the name the AI program
gives itself, and by "An AI program" when it gives none. A person with several
identities connects it under each. The name is the program's own claim: a hostile program on the
same account can give another's name, so what protects the person is that the
Vault shows them each thing it asks for. Flowsta Vault 2.0 and later.

Every command takes `--json`, and exits 0 only when the answer is the good
one (signed, verified, connected), so a script can stand on it.

The tool keeps three things in its own folder (`~/.config/flowsta/cli`, or
`FLOWSTA_CLI_HOME`), readable by this account only: a key of its own, which
is how the Vault tells this program from another and which signs nothing a
person relies on; the client id it connects as; and the link token the
Vault gave it. A named program has a folder of its own in there, with its
own key and token. Removing the tool under Connections in the Vault ends what
it can ask for.

### Not here yet

- The record the sign-in writes on the app's Holochain network, and reading
  which keys belong to one identity. They need the app's own Holochain
  client and stay in the app for now.
- The signed-update check has its own crate,
  [flowsta-update-check](https://github.com/WeAreFlowsta/flowsta-update-check).

## Status

`flowsta-vault-client` 0.2.2, `flowsta-certificates` 0.1.0, `flowsta-manifest` 0.1.0, `flowsta-agreements` 0.1.0, `flowsta-agreements-web` 0.1.0, `flowsta-cli` 0.1.0. The API can still change before 1.0; pin a commit.

Since 0.1: `VaultConfig` has a new field, `client_id` (add
`client_id: None` to keep an app as it was); `VaultClient` carries a link
token (`set_link_token`, `link_token`) and has `get` and `post`, which say
which app a call is from; `vault::Refused` names the Vault's refusals about
that.

0.2.1 adds `profiles::select_unbound_profile_root`: the profile to open when
the person asks for the app as an identity the Vault holds and does not
name yet (it names its identity only to an app connected under it).

0.2.2 adds `app_secret`: the Vault's per-app secret (`network_secret`,
`derived`), for a private network of the person's own devices.

## License

MIT
