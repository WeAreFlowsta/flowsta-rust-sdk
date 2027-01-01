//! The person's teams that use this app, from their Flowsta Vault.
//!
//! Teams are made in Flowsta Vault. A team adds an app there, and its
//! agreement then says who can do each thing the app declared in its
//! registration. [`teams`] tells the app, for the person at this
//! computer, which teams those are, the roles they hold in each, and what
//! they may do in the app there. It never lists a team that has not added
//! the app, and never who else is in a team.
//!
//! The first call asks the person once, in the Vault, so it can take up to
//! a minute; later calls answer at once. The Vault must be unlocked and
//! the app linked.

use crate::vault::{Refused, VaultClient};
use std::time::Duration;

/// One thing a team's agreement lets the person do in this app.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Power {
    /// The power as the app declared it: `app:<its id>:<word>` or
    /// `app:<its id>:<tool>:<part>`.
    pub power: String,
    /// The line the team signed for it.
    pub says: String,
    /// "do": the person acts. "ask": it takes a yes from others in the
    /// team each time, asked and answered in Flowsta Vault.
    pub how: String,
}

/// A team that added this app, as the person's Vault tells the app of it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Team {
    /// The team's id: the same for every member.
    pub team: String,
    /// The team's name.
    pub title: String,
    /// The team has ended: nothing new is done in it.
    #[serde(default)]
    pub ended: bool,
    /// The roles the person holds in the team, in the team's own words.
    #[serde(default)]
    pub roles: Vec<String>,
    /// What the person may do in this app in the team.
    #[serde(default)]
    pub can: Vec<Power>,
    /// This app's tools that are paused in the team now (`app:<its id>:<tool>`).
    #[serde(default)]
    pub paused: Vec<String>,
    /// The team's agreement lets the person read what the team keeps.
    #[serde(default)]
    pub read: bool,
    /// The team's agreement lets the person add to what the team keeps.
    #[serde(default)]
    pub contribute: bool,
}

impl Team {
    /// True when the person may do `power` now: the team's agreement gives
    /// it to a role they hold, the team has not ended, and the tool the
    /// power belongs to is not paused.
    pub fn can(&self, power: &str) -> bool {
        if self.ended || !self.can.iter().any(|may| may.power == power) {
            return false;
        }
        // app:<id>:<tool>:<part> belongs to the tool app:<id>:<tool>; app:<id>:<word> is its own tool.
        let tool = power.split(':').take(3).collect::<Vec<_>>().join(":");
        !self.paused.contains(&tool)
    }
}

/// The app's id in teams, and the person's teams that use it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Teams {
    pub app: String,
    #[serde(default)]
    pub teams: Vec<Team>,
}

/// Why no teams came back.
#[derive(Debug, PartialEq, Eq)]
pub enum TeamsError {
    /// No Vault of this user answered.
    VaultNotFound,
    /// The Vault is locked. Ask the person to unlock it, then call again.
    VaultLocked,
    /// The Vault holds another identity than the one this app is linked to.
    IdentityMismatch,
    /// This app is not linked in the Vault. Sign in with Flowsta first.
    NotLinked,
    /// The Vault refused to say which app the call is from: see [`Refused`].
    Refused(Refused),
    /// The person said no. The Vault does not ask again for a few minutes.
    Denied,
    /// The person did not answer the Vault's question within a minute.
    NotAnswered,
    /// The app's registration says nothing of what it lets people do in a team.
    NothingDeclared,
    /// The person is in no such team that uses this app, or it has ended.
    NoSuchTeam,
    /// The team is theirs and its home has not reached this device yet.
    /// Try again shortly.
    NotReady,
    /// This Vault has no teams (it is older than 2.0).
    NotAvailable,
    /// Anything else, with the Vault's own words.
    Other(String),
}

impl std::fmt::Display for TeamsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TeamsError::VaultNotFound => write!(f, "Flowsta Vault is not running on this device."),
            TeamsError::VaultLocked => write!(f, "Flowsta Vault is locked. Unlock it and try again."),
            TeamsError::IdentityMismatch => write!(f, "Flowsta Vault holds a different identity than the one this app is linked to."),
            TeamsError::NotLinked => write!(f, "This app is not linked in Flowsta Vault. Sign in with Flowsta first."),
            TeamsError::Refused(r) => write!(f, "{r}"),
            TeamsError::Denied => write!(f, "You did not let this app see your teams."),
            TeamsError::NotAnswered => write!(f, "Flowsta Vault asked whether this app may see your teams, and got no answer."),
            TeamsError::NothingDeclared => write!(f, "This app's registration says nothing of what it lets people do in a team."),
            TeamsError::NoSuchTeam => write!(f, "You are in no such team that uses this app."),
            TeamsError::NotReady => write!(f, "This team has not reached this device yet. Try again shortly."),
            TeamsError::NotAvailable => write!(f, "This Flowsta Vault has no teams. Update it."),
            TeamsError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TeamsError {}

pub(crate) fn refusal(status: reqwest::StatusCode, body: &serde_json::Value) -> TeamsError {
    if let Some(r) = Refused::from_answer(status, body) {
        return TeamsError::Refused(r);
    }
    let code = body["error"].as_str().unwrap_or("");
    match code {
        "vault_locked" | "vault_never_unlocked" => TeamsError::VaultLocked,
        "identity_mismatch" => TeamsError::IdentityMismatch,
        "not_linked" => TeamsError::NotLinked,
        "user_denied" => TeamsError::Denied,
        "timeout" => TeamsError::NotAnswered,
        "no_team_powers" => TeamsError::NothingDeclared,
        "no_such_team" => TeamsError::NoSuchTeam,
        "not_ready" => TeamsError::NotReady,
        "teams_not_allowed" => TeamsError::Denied,
        _ if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED => TeamsError::NotAvailable,
        _ => TeamsError::Other(body["description"].as_str().unwrap_or(if code.is_empty() { "the Vault refused the request" } else { code }).to_string()),
    }
}

/// The person's teams that use this app. Show what each team's `can`
/// holds and nothing more: [`Team::can`] answers for one power.
pub async fn teams(vault: &VaultClient) -> Result<Teams, TeamsError> {
    let url = format!("{}/teams", vault.base_url().await);
    // The person may be reading the Vault's question.
    let resp = vault.get(&url).timeout(Duration::from_secs(70)).send().await.map_err(|_| TeamsError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    serde_json::from_value(body).map_err(|_| TeamsError::Other("the Vault's answer was not a list of teams".into()))
}

/// A team's space for this app: a network seed and a key that every
/// member's Vault makes the same, and that no one outside the team and no
/// other app can make.
///
/// Install the app's network for the team with `network_seed` and only
/// the team's members can join it; seal what the app keeps for the team
/// with `key`. Keep neither outside the device, and ask again when the
/// app starts: `generation` goes up when the team moves to a new home, as
/// it does after someone is removed. The removed person still knows the
/// old space, so move what the team keeps to the new one. For a short
/// while after a move, members whose Vaults have not caught up are still
/// given the old space.
#[derive(Clone, PartialEq, Eq)]
pub struct Space {
    /// The team's id.
    pub team: String,
    /// The id this app goes by in teams.
    pub app: String,
    /// Which of the team's homes the space comes from. Everything first made
    /// in this space is signed with this number: [`could`] asks for it.
    pub generation: u32,
    /// The point in the team's history this home began at. Nothing in the
    /// space was made before it. Empty from a Vault that does not say.
    pub started: String,
    /// The space's own name. Keep one network for each, and keep the name
    /// with it: [`crate::leaving`] says by this name what is to be removed
    /// once the person is no longer in the team. Empty from a Vault that
    /// does not name its spaces yet.
    pub space: String,
    /// The network seed for the team's own network of this app: 64 hex characters.
    pub network_seed: String,
    /// The space's key.
    pub key: [u8; 32],
    /// The Vault has had the time to hear what the team did while this device
    /// was off, and hears it now. While this is `false` the team may have
    /// moved on from this space already, so what your app finds in it can be
    /// from someone who was removed. Before your app writes down what it held
    /// while the space was the team's, wait until this is `true`. Always
    /// `false` from a Vault that does not say.
    pub caught_up: bool,
}

// Never printed.
impl std::fmt::Debug for Space {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Space {{ team: {}, app: {}, generation: {} }}", self.team, self.app, self.generation)
    }
}

/// As [`space`], and never with a question to the person: an error where they
/// have not let the app see their teams. For what your app does by itself, with
/// nobody looking.
pub async fn space_unasked(vault: &VaultClient, team: &str) -> Result<Space, TeamsError> {
    use base64::Engine;
    let url = format!("{}/team-space", vault.base_url().await);
    let resp = vault.post(&url, serde_json::json!({ "team": team })).timeout(Duration::from_secs(30)).send().await.map_err(|_| TeamsError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    let seed = body["network_seed"].as_str().unwrap_or("");
    let key: Option<[u8; 32]> = base64::engine::general_purpose::STANDARD.decode(body["key"].as_str().unwrap_or("")).ok().and_then(|bytes| bytes.try_into().ok());
    match key {
        Some(key) if seed.len() == 64 && seed.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => Ok(Space {
            team: body["team"].as_str().unwrap_or(team).to_string(),
            app: body["app"].as_str().unwrap_or("").to_string(),
            generation: body["generation"].as_u64().unwrap_or(0) as u32,
            started: body["started"].as_str().unwrap_or("").to_string(),
            space: body["space"].as_str().unwrap_or("").to_string(),
            network_seed: seed.to_string(),
            key,
            caught_up: body["caught_up"] == true,
        }),
        _ => Err(TeamsError::Other("the Vault's answer held no space".into())),
    }
}

/// The space of one of the person's teams for this app. `team` is the id
/// [`teams`] gives. The Vault gives a space only for a team the person is
/// in, that goes on, and whose agreement names the app. If the person has
/// not yet let the app see their teams, the Vault asks them once, as
/// [`teams`] does.
pub async fn space(vault: &VaultClient, team: &str) -> Result<Space, TeamsError> {
    let url = format!("{}/team-space", vault.base_url().await);
    // Asked first without the person: the answer says whether they were ever asked.
    let first = vault.post(&url, serde_json::json!({ "team": team })).timeout(Duration::from_secs(30)).send().await.map_err(|_| TeamsError::VaultNotFound)?;
    if first.status() == reqwest::StatusCode::FORBIDDEN {
        let body = first.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
        if body["error"] != "teams_not_allowed" {
            return Err(refusal(reqwest::StatusCode::FORBIDDEN, &body));
        }
        teams(vault).await?;
    }
    space_unasked(vault, team).await
}

/// The kind of member someone is in a team.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Person,
    Ai,
}

/// What the Vault says of one identity your app asked about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The identity asked about, as its `did:flowsta:` id.
    pub did: String,
    /// A person or an AI in the team. `None` for anyone else.
    pub kind: Option<Kind>,
    /// The powers the team's agreement lets them act on in this app.
    pub can: Vec<String>,
}

/// What the person's Vault says of identities your app met in a team's
/// space, as it reads the team's history now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The team's id.
    pub team: String,
    /// Which of the team's homes this was read from.
    pub generation: u32,
    /// The newest point in the team's history the Vault holds. Sign it into
    /// what the person makes now, so that [`could`] can say later whether
    /// they could. Empty from a Vault that does not say.
    pub point: String,
    /// The team has ended: nothing new is done in it.
    pub ended: bool,
    /// This app's tools that are paused in the team now.
    pub paused: Vec<String>,
    /// One for each identity asked about, in the order asked.
    pub members: Vec<Member>,
}

impl Checked {
    /// What the Vault said of `did`, if it was asked about.
    pub fn member(&self, did: &str) -> Option<&Member> {
        self.members.iter().find(|one| one.did == did)
    }

    /// True when `did` is a person in the team.
    pub fn is_person(&self, did: &str) -> bool {
        self.member(did).is_some_and(|one| one.kind == Some(Kind::Person))
    }

    /// True when `did` may do `power` now: they are in the team, its
    /// agreement gives the power to a role they hold, the team has not
    /// ended, and the tool the power belongs to is not paused.
    pub fn can(&self, did: &str, power: &str) -> bool {
        let tool = power.split(':').take(3).collect::<Vec<_>>().join(":");
        !self.ended && !self.paused.contains(&tool) && self.member(did).is_some_and(|one| one.kind.is_some() && one.can.iter().any(|may| may == power))
    }
}

/// Ask the person's Vault about identities your app met in a team's
/// space: whether each is in the team, as a person or an AI, and what the
/// team's agreement lets them do in this app.
///
/// A team's space is a network anyone holding its seed can write to, and
/// your app's network cannot read the team's history. So before your app
/// shows or counts what someone else wrote there, it asks the Vault of
/// the person in front of it, which holds the team's signed history and
/// checks it. Every member's Vault reads the same history, so every
/// member's copy of your app reaches the same answer.
///
/// This says what they may do **now**. What someone made earlier counts when
/// they could make it then: ask [`could`].
///
/// `team` is the id [`teams`] gives; `who` is 200 identities at most, or
/// none when you only want [`Checked::point`]. The
/// Vault answers only about the identities named: it gives no app the
/// team's list of members.
pub async fn check(vault: &VaultClient, team: &str, who: &[String]) -> Result<Checked, TeamsError> {
    let url = format!("{}/team-check", vault.base_url().await);
    let resp = vault.post(&url, serde_json::json!({ "team": team, "who": who })).timeout(Duration::from_secs(30)).send().await.map_err(|_| TeamsError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    let texts = |value: &serde_json::Value| value.as_array().map(|all| all.iter().filter_map(|one| one.as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default();
    let Some(members) = body["members"].as_array() else {
        return Err(TeamsError::Other("the Vault's answer held no members".into()));
    };
    let members = members
        .iter()
        .map(|one| Member {
            did: one["did"].as_str().unwrap_or("").to_string(),
            kind: match one["kind"].as_str() {
                Some("person") => Some(Kind::Person),
                Some("ai") => Some(Kind::Ai),
                _ => None,
            },
            can: texts(&one["can"]),
        })
        .collect();
    Ok(Checked { team: body["team"].as_str().unwrap_or(team).to_string(), generation: body["generation"].as_u64().unwrap_or(0) as u32, point: body["point"].as_str().unwrap_or("").to_string(), ended: body["ended"].as_bool().unwrap_or(false), paused: texts(&body["paused"]), members })
}

/// Something your app holds of a team, and what you want to know of it:
/// could its author make it when they made it?
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Made {
    /// The identity that made it, as its `did:flowsta:` id. Check their
    /// signature first: the Vault does not see the record.
    pub who: String,
    /// One of your app's own powers. `None` asks only whether they were
    /// taking part in the team.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power: Option<String>,
    /// The [`Checked::point`] the record was signed with.
    pub at: String,
    /// The record's own time, in Unix milliseconds.
    pub made: u64,
    /// The [`Space::generation`] of the space it was first made in, as the
    /// record was signed with it.
    pub generation: u32,
    /// Other points it can't be older than, four at most: for a vote, the
    /// point of its poll.
    pub not_before: Vec<String>,
    /// Only a person counts, no AI.
    pub person: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Could {
    Yes,
    /// They were not in the team then, or could not do that in it: one
    /// answer for both.
    No,
    /// The Vault has not read that point of the team's history yet. Hide
    /// nothing without a word. Ask again once [`Answers::point`] is another
    /// one, and a day later as well: what was missing can arrive without
    /// moving it.
    NotKnown,
}

/// What the Vault answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answers {
    /// The newest point in the history they were read from.
    pub point: String,
    /// One for each record, in the order asked.
    pub could: Vec<Could>,
}

/// Ask the person's Vault whether the authors of what your app holds of a
/// team could make it when they made it. So a poll and its votes stay when
/// someone leaves the team, or may make none any more.
///
/// "When" is a point in the team's history, and not a clock: a time can be
/// written by anyone. So your app signs two things into everything a person
/// makes in a team: [`Checked::point`], asked for just before, and
/// [`Space::generation`]. Ask about a record before you write it, too: an
/// answer of [`Could::No`] then is one the others would get.
///
/// What is left to your app:
///
/// - Give every limit there is in [`Made::not_before`]. Without its poll's
///   point, someone who lost the right to vote can name an older one.
/// - Refuse a record dated before the one it is about.
/// - The answers belong to [`Answers::point`]. A change that reaches this
///   device later can turn one, so keep them with their point and ask again
///   once [`check`] gives another.
/// - Where [`Checked::generation`] is another than the space you hold, ask
///   for the [`space`] again before you write.
/// - An app that asks about many points can narrow down when a change in the
///   team was made. Keep what you learn to what you show.
///
/// Answered for a team your app holds a space of on this device, also once
/// the team has ended or the person is no longer in it, until your app
/// removed it ([`crate::leaving`]). 500 records at most in one call, with
/// 1000 points between them. [`TeamsError::NotAvailable`]: this Vault is too
/// old for the question; say so, and hide nothing without a word.
pub async fn could(vault: &VaultClient, team: &str, records: &[Made]) -> Result<Answers, TeamsError> {
    let url = format!("{}/team-could", vault.base_url().await);
    let resp = vault.post(&url, serde_json::json!({ "team": team, "records": records })).timeout(Duration::from_secs(60)).send().await.map_err(|_| TeamsError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    let could: Vec<Could> = body["answers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|one| match one.as_str() {
            Some("yes") => Could::Yes,
            Some("no") => Could::No,
            _ => Could::NotKnown,
        })
        .collect();
    // One for each, or none can be told from another.
    if could.len() != records.len() {
        return Err(TeamsError::Other("the Vault's answer is not about these records".into()));
    }
    Ok(Answers { point: body["point"].as_str().unwrap_or("").to_string(), could })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{test_vault, VaultConfig};
    use serde_json::json;

    fn client_for(vault: &test_vault::TestVault) -> VaultClient {
        VaultClient::new(VaultConfig { origin: "testapp://app".into(), only_port: Some(vault.port), client_id: Some("flowsta_app_1".into()) }).unwrap()
    }

    /// `/status` as an unlocked Vault of this user answers it; anything
    /// else goes to `other`.
    fn vault_with(other: impl Fn(&test_vault::Seen) -> (u16, serde_json::Value) + Send + 'static) -> test_vault::TestVault {
        test_vault::start(move |seen| {
            if seen.path() == "/status" {
                (200, json!({ "running": true, "unlocked": true, "initialized": true, "agent_pub_key": "uhCAkAda" }))
            } else {
                other(seen)
            }
        })
    }

    #[tokio::test]
    async fn the_teams_that_use_the_app_are_read_with_what_the_person_may_do() {
        let vault = vault_with(|_| {
            (200, json!({ "app": "polls", "teams": [{ "team": "uhCkkTeam", "title": "Tool Co", "ended": false, "roles": ["owner"], "can": [{ "power": "app:polls:polls:create", "says": "Create a poll", "how": "do" }, { "power": "app:polls:export", "says": "Export the results", "how": "ask" }], "paused": ["app:polls:export"], "read": true, "contribute": false }, { "team": "uhCkkOther", "title": "Bare" }] }))
        });
        let client = client_for(&vault);
        client.set_link_token(Some("tok-1".into()));
        let got = teams(&client).await.unwrap();
        assert_eq!((got.app.as_str(), got.teams.len()), ("polls", 2));
        let team = &got.teams[0];
        assert_eq!((team.title.as_str(), team.roles.clone(), team.can[1].how.as_str()), ("Tool Co", vec!["owner".to_string()], "ask"));
        // Held, in a team that goes on, and its tool not paused.
        assert!(team.can("app:polls:polls:create"));
        assert!(!team.can("app:polls:export"), "its tool is paused");
        assert!(!team.can("app:polls:polls:close"), "not held");
        assert!(!Team { ended: true, ..team.clone() }.can("app:polls:polls:create"));
        assert!(!Team { paused: vec!["app:polls:polls".into()], ..team.clone() }.can("app:polls:polls:create"));
        assert_eq!((team.read, team.contribute), (true, false));
        // An answer with parts missing reads as nothing held.
        assert_eq!((got.teams[1].roles.len(), got.teams[1].can.len(), got.teams[1].ended, got.teams[1].read, got.teams[1].contribute), (0, 0, false, false, false));
        // The call says which app it is from.
        let seen = vault.seen_on("/teams");
        assert_eq!((seen.len(), seen[0].method.as_str(), seen[0].query("client_id").as_deref(), seen[0].query("link_token").as_deref()), (1, "GET", Some("flowsta_app_1"), Some("tok-1")));
        assert_eq!(seen[0].origin.as_deref(), Some("testapp://app"));
    }

    #[tokio::test]
    async fn a_teams_space_is_read_and_the_person_is_asked_first_when_they_were_not() {
        use base64::Engine;
        let key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = asked.clone();
        let vault = vault_with(move |seen| {
            if seen.path() == "/teams" {
                return (200, json!({ "app": "polls", "teams": [] }));
            }
            // The first ask comes before the person's yes.
            if count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                return (403, json!({ "error": "teams_not_allowed" }));
            }
            (200, json!({ "team": "uhCkkTeam", "app": "polls", "generation": 2, "space": "one", "network_seed": "ab".repeat(32), "key": key, "caught_up": true }))
        });
        let client = client_for(&vault);
        client.set_link_token(Some("tok-1".into()));
        // With nobody looking the person is asked nothing.
        assert!(matches!(space_unasked(&client, "uhCkkTeam").await, Err(TeamsError::Denied)));
        assert_eq!(vault.seen_on("/teams").len(), 0);
        asked.store(0, std::sync::atomic::Ordering::SeqCst);
        let got = space(&client, "uhCkkTeam").await.unwrap();
        assert_eq!((got.team.as_str(), got.app.as_str(), got.generation, got.network_seed.as_str(), got.key), ("uhCkkTeam", "polls", 2, "ab".repeat(32).as_str(), [7u8; 32]));
        assert_eq!((got.space.as_str(), got.caught_up), ("one", true));
        assert!(!format!("{got:?}").contains("abab"), "never printed");
        assert_eq!((vault.seen_on("/teams").len(), vault.seen_on("/team-space").len()), (1, 3));
        // A POST says which app it is from in its body.
        let seen = &vault.seen_on("/team-space")[0];
        assert_eq!((seen.method.as_str(), &seen.body["team"], &seen.body["client_id"], &seen.body["link_token"]), ("POST", &json!("uhCkkTeam"), &json!("flowsta_app_1"), &json!("tok-1")));
    }

    #[tokio::test]
    async fn the_vault_says_whether_someone_could_make_it_then() {
        let made = |who: &str, power: Option<&str>| Made { who: who.into(), power: power.map(Into::into), at: "p1".into(), made: 5, generation: 1, not_before: vec!["p0".into()], person: true };
        let records = [made("a", Some("app:polls:vote")), made("b", None), made("c", None), made("d", None)];
        let vault = vault_with(|seen| {
            if seen.body["team"] == "old" {
                return (404, json!({}));
            }
            (200, json!({ "team": "uhCkkTeam", "point": "p2", "answers": ["yes", "no", "not_known", "a word of a later Vault"] }))
        });
        let client = client_for(&vault);
        client.set_link_token(Some("tok-1".into()));
        assert_eq!(could(&client, "uhCkkTeam", &records).await.unwrap(), Answers { point: "p2".into(), could: vec![Could::Yes, Could::No, Could::NotKnown, Could::NotKnown] });
        let sent = &vault.seen_on("/team-could")[0].body;
        assert_eq!(sent["records"][0], json!({ "who": "a", "power": "app:polls:vote", "at": "p1", "made": 5, "generation": 1, "not_before": ["p0"], "person": true }));
        assert_eq!((sent["records"][1].get("power"), &sent["link_token"]), (None, &json!("tok-1")));
        // Fewer answers than records: none of them is taken.
        assert!(matches!(could(&client, "uhCkkTeam", &records[..3]).await, Err(TeamsError::Other(_))));
        assert_eq!(could(&client, "old", &records).await, Err(TeamsError::NotAvailable));
    }

    #[tokio::test]
    async fn the_vault_says_who_in_a_team_may_do_what() {
        let vault = vault_with(|_| {
            (
                200,
                json!({ "team": "uhCkkTeam", "generation": 3, "ended": false, "paused": ["app:polls:notes"], "members": [
                    { "did": "did:flowsta:sam", "kind": "person", "can": ["app:polls:polls:create", "app:polls:polls:vote", "app:polls:notes:pin"] },
                    { "did": "did:flowsta:helper", "kind": "ai", "can": ["app:polls:polls:vote"] },
                    { "did": "did:flowsta:stranger", "kind": null, "can": [] },
                ] }),
            )
        });
        let client = client_for(&vault);
        client.set_link_token(Some("tok-1".into()));
        let who = ["did:flowsta:sam".to_string(), "did:flowsta:helper".to_string(), "did:flowsta:stranger".to_string()];
        let got = check(&client, "uhCkkTeam", &who).await.unwrap();
        assert_eq!((got.team.as_str(), got.generation, got.members.len()), ("uhCkkTeam", 3, 3));
        assert!(got.can("did:flowsta:sam", "app:polls:polls:create") && got.is_person("did:flowsta:sam"));
        assert!(!got.can("did:flowsta:sam", "app:polls:notes:pin"), "a paused tool is held by nobody");
        assert!(got.can("did:flowsta:helper", "app:polls:polls:vote") && !got.is_person("did:flowsta:helper"));
        assert!(!got.can("did:flowsta:helper", "app:polls:polls:create"));
        assert!(!got.can("did:flowsta:stranger", "app:polls:polls:vote") && !got.is_person("did:flowsta:stranger"));
        assert!(!got.can("did:flowsta:never-asked", "app:polls:polls:vote"));
        assert!(!Checked { ended: true, ..got.clone() }.can("did:flowsta:sam", "app:polls:polls:create"), "nothing is done in a team that has ended");
        let seen = &vault.seen_on("/team-check")[0];
        assert_eq!((seen.method.as_str(), &seen.body["team"], seen.body["who"].as_array().map(Vec::len), &seen.body["client_id"]), ("POST", &json!("uhCkkTeam"), Some(3), &json!("flowsta_app_1")));
        // A Vault that refuses says why, as for a space.
        let refusing = vault_with(|_| (404, json!({ "error": "no_such_team" })));
        assert_eq!(check(&client_for(&refusing), "uhCkkTeam", &who).await, Err(TeamsError::NoSuchTeam));
    }

    #[tokio::test]
    async fn no_space_says_why() {
        for (status, code, expected) in [
            (404, "no_such_team", TeamsError::NoSuchTeam),
            (503, "not_ready", TeamsError::NotReady),
            (400, "no_team_powers", TeamsError::NothingDeclared),
            (403, "vault_locked", TeamsError::VaultLocked),
            (404, "", TeamsError::NotAvailable),
        ] {
            let vault = vault_with(move |_| (status, if code.is_empty() { serde_json::Value::Null } else { json!({ "error": code }) }));
            assert_eq!(space(&client_for(&vault), "uhCkkTeam").await.unwrap_err(), expected, "{code}");
        }
        // The person says no when asked.
        let vault = vault_with(|seen| (403, json!({ "error": if seen.path() == "/teams" { "user_denied" } else { "teams_not_allowed" } })));
        assert_eq!(space(&client_for(&vault), "uhCkkTeam").await.unwrap_err(), TeamsError::Denied);
        // An answer without a whole key is no space.
        let vault = vault_with(|_| (200, json!({ "team": "t", "app": "polls", "generation": 1, "network_seed": "ab".repeat(32), "key": "c2hvcnQ=" })));
        assert!(matches!(space(&client_for(&vault), "t").await.unwrap_err(), TeamsError::Other(_)));
    }

    #[tokio::test]
    async fn each_refusal_is_named() {
        for (status, code, expected) in [
            (403, "user_denied", TeamsError::Denied),
            (408, "timeout", TeamsError::NotAnswered),
            (400, "no_team_powers", TeamsError::NothingDeclared),
            (403, "vault_locked", TeamsError::VaultLocked),
            (403, "not_linked", TeamsError::NotLinked),
            (403, "link_token_required", TeamsError::Refused(Refused::LinkTokenRequired)),
            (404, "", TeamsError::NotAvailable),
        ] {
            let vault = vault_with(move |_| (status, if code.is_empty() { serde_json::Value::Null } else { json!({ "error": code }) }));
            assert_eq!(teams(&client_for(&vault)).await.unwrap_err(), expected, "{code}");
        }
    }
}
