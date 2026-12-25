//! The relying party: the challenges it issued, the credentials it stored, and the duties that
//! `passkey-verify` leaves to its caller (README.md, "What it leaves to you").

use passkey_verify::{
    base64url, from_base64url, Algorithm, Attestation, AuthenticationResponse, Credential, Error,
    Flow, RegistrationResponse, RelyingParty, UserVerification,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;

/// A ceremony that was begun: what the relying party remembers until the response comes.
struct Pending {
    kind: String,
    challenge: Vec<u8>,
    user_handle: Option<Vec<u8>>,
}

#[derive(Default)]
pub struct Server {
    pending: HashMap<String, Pending>,
    credentials: HashMap<Vec<u8>, Credential>,
}

type Answer = Result<Value, String>;

/// A refusal: who refused (the crate, or this caller of it) and by which rule. `rule` is the name
/// of the `Error` variant, and `detail` is all of it.
fn refused(by: &str, error: &str) -> Value {
    let rule = error.split(['(', ' ', '{']).next().unwrap_or(error);
    json!({ "accepted": false, "by": by, "rule": rule, "detail": error })
}

fn by_the_crate(error: Error) -> Value {
    refused("passkey-verify", &format!("{error:?}"))
}

fn random(bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = vec![0; bytes];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .map_err(|e| e.to_string())?;
    Ok(out)
}

fn text<'a>(body: &'a Value, name: &str) -> Result<&'a str, String> {
    body[name].as_str().ok_or(format!("no {name}"))
}

fn bytes(body: &Value, name: &str) -> Result<Vec<u8>, String> {
    from_base64url(text(body, name)?).map_err(|e| format!("{name}: {e}"))
}

fn strings(body: &Value) -> Vec<String> {
    let list = body.as_array().map(Vec::as_slice).unwrap_or_default();
    list.iter()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// The relying party that a response is checked by: the crate's defaults, but for what the test
/// names.
fn policy(body: &Value) -> Result<RelyingParty, String> {
    let mut rp = RelyingParty::new(text(body, "rpId")?, text(body, "origin")?);
    rp.top_origins = strings(&body["topOrigins"]);
    if let Some(list) = body["algorithms"].as_array() {
        rp.algorithms = list
            .iter()
            .filter_map(|a| a.as_i64().and_then(Algorithm::from_cose))
            .collect();
    }
    if body["userVerification"] == "preferred" {
        rp.user_verification = UserVerification::Preferred;
    }
    if let Some(accept) = body["acceptUnverifiedAttestation"].as_bool() {
        rp.accept_unverified_attestation = accept;
    }
    Ok(rp)
}

impl Server {
    /// Issues a challenge: `{kind: "create" | "get", userHandle?}`.
    pub fn begin(&mut self, body: &Value) -> Answer {
        let ceremony = base64url(&random(16)?);
        let challenge = random(32)?;
        let answer = json!({ "ceremony": ceremony, "challenge": base64url(&challenge) });
        let user_handle = match body.get("userHandle") {
            Some(_) => Some(bytes(body, "userHandle")?),
            None => None,
        };
        let kind = text(body, "kind")?.to_string();
        self.pending.insert(
            ceremony,
            Pending {
                kind,
                challenge,
                user_handle,
            },
        );
        Ok(answer)
    }

    /// Checks a response: `{ceremony, response, policy}`. A sign-in may name another stored
    /// credential to be checked against (`against`).
    pub fn finish(&mut self, body: &Value) -> Answer {
        let rp = policy(&body["policy"])?;
        // A challenge is good for one response, whatever comes of it.
        let Some(pending) = self.pending.remove(text(body, "ceremony")?) else {
            return Ok(refused("the caller", "ChallengeAlreadyUsed"));
        };
        let response = body["response"].clone();
        if pending.kind == "create" {
            let response: RegistrationResponse =
                serde_json::from_value(response).map_err(|e| e.to_string())?;
            let owner = pending.user_handle.ok_or("a registration has a user")?;
            Ok(match rp.register(&response, &pending.challenge, &owner) {
                Ok(credential) => self.store(credential),
                Err(error) => by_the_crate(error),
            })
        } else {
            let response: AuthenticationResponse =
                serde_json::from_value(response).map_err(|e| e.to_string())?;
            let id = match body.get("against") {
                Some(_) => bytes(body, "against")?,
                None => response.credential_id().map_err(|e| e.to_string())?,
            };
            let Some(credential) = self.credentials.get_mut(&id) else {
                return Ok(refused("the caller", "UnknownCredential"));
            };
            let flow = match &pending.user_handle {
                Some(user) if *user != credential.user_handle => {
                    return Ok(refused("the caller", "AnotherUsersCredential"));
                }
                Some(_) => Flow::UserKnown,
                None => Flow::Discoverable,
            };
            Ok(
                match rp.authenticate(&response, &pending.challenge, credential, flow) {
                    Ok(assertion) => {
                        credential.update(&assertion);
                        json!({
                            "accepted": true,
                            "userHandle": base64url(&credential.user_handle),
                            "signCount": assertion.sign_count,
                            "backupState": assertion.backup_state,
                            "userVerified": assertion.user_verified,
                        })
                    }
                    Err(error) => by_the_crate(error),
                },
            )
        }
    }

    fn store(&mut self, credential: Credential) -> Value {
        if self.credentials.contains_key(&credential.id) {
            return refused("the caller", "AlreadyRegistered");
        }
        let answer = json!({
            "accepted": true,
            "credential": credential,
            "attestation": match &credential.attestation {
                Attestation::None => "none",
                Attestation::SelfAttested => "self",
                Attestation::Unverified { format } => format,
            },
        });
        self.credentials.insert(credential.id.clone(), credential);
        answer
    }

    /// Gives a stored credential to another user: `{id, userHandle}`. The authenticator still
    /// holds the first user's handle, so the two disagree.
    pub fn edit(&mut self, body: &Value) -> Answer {
        let owner = bytes(body, "userHandle")?;
        let credential = self
            .credentials
            .get_mut(&bytes(body, "id")?)
            .ok_or("no such credential")?;
        credential.user_handle = owner;
        Ok(json!({}))
    }
}
