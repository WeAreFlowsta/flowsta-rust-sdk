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
            TeamsError::NotAvailable => write!(f, "This Flowsta Vault has no teams. Update it."),
            TeamsError::Other(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TeamsError {}

fn refusal(status: reqwest::StatusCode, body: &serde_json::Value) -> TeamsError {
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
            (200, json!({ "app": "polls", "teams": [{ "team": "uhCkkTeam", "title": "Tool Co", "ended": false, "roles": ["owner"], "can": [{ "power": "app:polls:polls:create", "says": "Create a poll", "how": "do" }, { "power": "app:polls:export", "says": "Export the results", "how": "ask" }], "paused": ["app:polls:export"] }, { "team": "uhCkkOther", "title": "Bare" }] }))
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
        // An answer with parts missing reads as nothing held.
        assert_eq!((got.teams[1].roles.len(), got.teams[1].can.len(), got.teams[1].ended), (0, 0, false));
        // The call says which app it is from.
        let seen = vault.seen_on("/teams");
        assert_eq!((seen.len(), seen[0].method.as_str(), seen[0].query("client_id").as_deref(), seen[0].query("link_token").as_deref()), (1, "GET", Some("flowsta_app_1"), Some("tok-1")));
        assert_eq!(seen[0].origin.as_deref(), Some("testapp://app"));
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
