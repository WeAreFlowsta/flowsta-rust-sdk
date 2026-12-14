//! Seals: a public date for something your app holds.
//!
//! Your app hashes what it wants dated (a document, a result, a move in a
//! game) and asks the person's Vault to seal the 32 bytes. The identity's
//! next public record, one a day, then proves that this person's Vault
//! held those bytes at that time. The public record is a single root: it
//! says nothing of what was sealed, how many things, or for which app.
//!
//! The Vault asks the person once per app. A seal is bound to your app's
//! registration: another app cannot have the person seal something that
//! reads as yours.
//!
//! ```no_run
//! # async fn demo(vault: &flowsta_vault_client::vault::VaultClient, hash: [u8; 32]) -> Result<(), flowsta_vault_client::seals::SealError> {
//! use flowsta_vault_client::seals;
//!
//! // Ask. Asking again for the same bytes tells where the seal stands.
//! let asked = seals::seal(vault, &hash, false).await?;
//! if let Some(seal) = asked.seal {
//!     // Keep it, or hand it to anyone: any Vault checks it.
//!     let checked = seals::check(vault, &seal).await?;
//!     for by in checked.sealed_by {
//!         println!("{} held it at {}", by.did, by.sealed_at);
//!     }
//! }
//! # Ok(()) }
//! ```

use crate::vault::{Refused, VaultClient};
use std::time::Duration;

/// Why the Vault gave no answer about a seal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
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
    /// This app has had too many things sealed today. Try again tomorrow.
    TooManyWaiting,
    /// What was handed over is not a seal, or its proof does not hold.
    InvalidSeal(String),
    /// The Vault cannot reach its records or the public record right now.
    /// Try again shortly.
    NotReady,
    /// This Vault has no seals for apps (it is older than 2.0).
    NotAvailable,
    /// Anything else, in the Vault's words.
    Other(String),
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::VaultNotFound => write!(f, "Flowsta Vault is not running."),
            SealError::VaultLocked => write!(f, "Flowsta Vault is locked."),
            SealError::IdentityMismatch => write!(f, "Flowsta Vault holds another identity than this app is linked to."),
            SealError::NotLinked => write!(f, "This app is not linked in Flowsta Vault."),
            SealError::Refused(r) => write!(f, "{r}"),
            SealError::Denied => write!(f, "The person did not let this app seal things for them."),
            SealError::NotAnswered => write!(f, "Flowsta Vault's question was not answered in time."),
            SealError::TooManyWaiting => write!(f, "This app has had too many things sealed today."),
            SealError::InvalidSeal(why) => write!(f, "This seal does not hold: {why}"),
            SealError::NotReady => write!(f, "Flowsta Vault cannot answer about seals yet. Try again shortly."),
            SealError::NotAvailable => write!(f, "This Flowsta Vault is too old to seal things for apps."),
            SealError::Other(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for SealError {}

fn refusal(status: reqwest::StatusCode, body: &serde_json::Value) -> SealError {
    if let Some(r) = Refused::from_answer(status, body) {
        return SealError::Refused(r);
    }
    let code = body["error"].as_str().unwrap_or("");
    let said = || body["description"].as_str().unwrap_or(if code.is_empty() { "the Vault refused the request" } else { code }).to_string();
    match code {
        "vault_locked" | "vault_never_unlocked" => SealError::VaultLocked,
        "identity_mismatch" => SealError::IdentityMismatch,
        "not_linked" => SealError::NotLinked,
        "user_denied" => SealError::Denied,
        "timeout" => SealError::NotAnswered,
        "too_many_waiting" => SealError::TooManyWaiting,
        "invalid_seal" => SealError::InvalidSeal(said()),
        "not_ready" => SealError::NotReady,
        _ if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED => SealError::NotAvailable,
        _ => SealError::Other(said()),
    }
}

/// Where a seal stands.
#[derive(Debug, Clone, PartialEq)]
pub struct Asked {
    /// True once the public record is written.
    pub sealed: bool,
    /// When it was asked for, or the time the public record states (unix ms).
    pub at: u64,
    /// Once sealed: the seal, to keep or hand to anyone. [`check`] reads it.
    pub seal: Option<serde_json::Value>,
}

/// Asks the person's Vault to seal 32 bytes of your app's: a hash of
/// whatever you want a public date for. The Vault asks the person once
/// for your app.
///
/// The seal goes on the identity's next public record, written once a day.
/// With `now` the Vault writes the record at once, a few times a day for
/// each app at most: past that, or soon after your last one, the seal
/// waits for the next record.
/// Ask again with the same bytes to learn where the seal stands: nothing
/// is sealed twice.
pub async fn seal(vault: &VaultClient, hash: &[u8; 32], now: bool) -> Result<Asked, SealError> {
    let url = format!("{}/seal", vault.base_url().await);
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    // The person may be asked, and a record written now is a network write.
    let resp = vault.post(&url, serde_json::json!({ "hash": hex, "now": now })).timeout(Duration::from_secs(120)).send().await.map_err(|_| SealError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    let sealed = body["state"].as_str() == Some("sealed");
    Ok(Asked { sealed, at: body["at"].as_u64().unwrap_or(0), seal: body.get("seal").filter(|seal| sealed && seal.is_object()).cloned() })
}

/// One identity the public record says sealed the thing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBy {
    /// The identity, as a `did:flowsta:` id.
    pub did: String,
    /// The time its public record states (unix ms).
    pub sealed_at: u64,
}

/// A seal, checked against the public record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The registered app the seal was made for.
    pub app: String,
    /// The 32 bytes sealed, in hex: compare with your own hash of the thing.
    pub hash: String,
    /// The identity the seal names, and the time their public record
    /// states. Empty when the public record does not bear the seal out, or
    /// has not reached this device yet. A root is public, so anyone can
    /// write a record of it: only the identity that made the proof is
    /// answered about. The time is set by the sealing device, and the
    /// network holds it to within minutes of its own.
    pub sealed_by: Vec<SealedBy>,
}

impl Checked {
    /// When this identity sealed it, if the public record says so.
    pub fn sealed_at_by(&self, did: &str) -> Option<u64> {
        self.sealed_by.iter().find(|by| by.did == did).map(|by| by.sealed_at)
    }
}

/// Checks a seal, your own or one another person's copy of your app handed
/// over: the Vault follows the proof to the public record and says which
/// identity sealed it and when. The seal names the app and the bytes it
/// is for; compare both with what you expected before trusting the date.
/// Nothing is asked of the person.
pub async fn check(vault: &VaultClient, seal: &serde_json::Value) -> Result<Checked, SealError> {
    let url = format!("{}/seal-check", vault.base_url().await);
    let resp = vault.post(&url, serde_json::json!({ "seal": seal })).timeout(Duration::from_secs(40)).send().await.map_err(|_| SealError::VaultNotFound)?;
    let status = resp.status();
    let body = resp.json::<serde_json::Value>().await.unwrap_or(serde_json::Value::Null);
    if !status.is_success() {
        return Err(refusal(status, &body));
    }
    let sealed_by = body["sealed_by"]
        .as_array()
        .map(|all| all.iter().filter_map(|one| Some(SealedBy { did: one["did"].as_str()?.to_string(), sealed_at: one["sealed_at"].as_u64()? })).collect())
        .unwrap_or_default();
    Ok(Checked { app: body["app"].as_str().unwrap_or("").to_string(), hash: body["hash"].as_str().unwrap_or("").to_string(), sealed_by })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::{test_vault, VaultConfig};
    use serde_json::json;

    fn client_for(vault: &test_vault::TestVault) -> VaultClient {
        VaultClient::new(VaultConfig { origin: "testapp://app".into(), only_port: Some(vault.port), client_id: Some("flowsta_app_1".into()) }).unwrap()
    }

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
    async fn a_seal_is_asked_for_and_waits_or_comes_back_whole() {
        let waiting = vault_with(|_| (200, json!({ "state": "waiting", "hash": "05".repeat(32), "at": 1000 })));
        let client = client_for(&waiting);
        client.set_link_token(Some("tok-1".into()));
        assert_eq!(seal(&client, &[5; 32], false).await.unwrap(), Asked { sealed: false, at: 1000, seal: None });
        let seen = &waiting.seen_on("/seal")[0];
        assert_eq!((seen.method.as_str(), &seen.body["hash"], &seen.body["now"], &seen.body["client_id"], &seen.body["link_token"]), ("POST", &json!("05".repeat(32)), &json!(false), &json!("flowsta_app_1"), &json!("tok-1")));

        let done = vault_with(|_| (200, json!({ "state": "sealed", "hash": "05".repeat(32), "at": 2000, "seal": { "v": 1, "app": "flowsta_app_1" } })));
        let got = seal(&client_for(&done), &[5; 32], true).await.unwrap();
        assert!(got.sealed && got.at == 2000 && got.seal.unwrap()["app"] == "flowsta_app_1");
        assert_eq!(done.seen_on("/seal")[0].body["now"], json!(true));
    }

    #[tokio::test]
    async fn a_seal_is_checked_and_a_refusal_says_why() {
        let vault = vault_with(|_| (200, json!({ "app": "flowsta_app_1", "hash": "05".repeat(32), "sealed_by": [{ "did": "did:flowsta:sam", "sealed_at": 2000 }] })));
        let handed = json!({ "v": 1, "app": "flowsta_app_1" });
        let got = check(&client_for(&vault), &handed).await.unwrap();
        assert_eq!((got.app.as_str(), got.sealed_at_by("did:flowsta:sam"), got.sealed_at_by("did:flowsta:ada")), ("flowsta_app_1", Some(2000), None));
        assert_eq!(vault.seen_on("/seal-check")[0].body["seal"], handed);

        for (status, code, expected) in [
            (403, "user_denied", SealError::Denied),
            (408, "timeout", SealError::NotAnswered),
            (429, "too_many_waiting", SealError::TooManyWaiting),
            (503, "not_ready", SealError::NotReady),
            (403, "not_linked", SealError::NotLinked),
            (404, "", SealError::NotAvailable),
        ] {
            let refusing = vault_with(move |_| (status, json!({ "error": code })));
            assert_eq!(seal(&client_for(&refusing), &[5; 32], false).await, Err(expected), "{code}");
        }
        let forged = vault_with(|_| (400, json!({ "error": "invalid_seal", "description": "the proof does not lead to the seal's record" })));
        assert_eq!(check(&client_for(&forged), &handed).await, Err(SealError::InvalidSeal("the proof does not lead to the seal's record".into())));
    }
}
