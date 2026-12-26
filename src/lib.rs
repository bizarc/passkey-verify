//! Verifies WebAuthn passkey registrations and sign-ins for a relying party, in pure Rust.
//!
//! This crate is the server half of a passkey ceremony, and only that: it checks what a browser
//! returns from `navigator.credentials.create()` and `navigator.credentials.get()`. It makes no
//! challenges, stores nothing and makes no network calls. Every check follows a numbered step of
//! the W3C WebAuthn Level 3 Recommendation of 25 August 2026 (§7.1 for registration, §7.2 for
//! authentication), and the [`Error`] variants name the step that failed.
//!
//! It is built on the RustCrypto crates, with no OpenSSL, so it builds statically and for
//! WebAssembly.
//!
//! The feature `ml-dsa`, off unless asked for, adds ML-DSA credential keys (RFC 9964, FIPS
//! 204): see [`cose`]. A relying party allows them only once it adds them to
//! [`RelyingParty::algorithms`]. Without the feature such a key is refused.
//!
//! ```no_run
//! use passkey_verify::{AuthenticationResponse, Flow, RegistrationResponse, RelyingParty};
//!
//! let rp = RelyingParty::new("example.com", "https://example.com");
//!
//! // Registration: the challenge you issued, the response the browser gave (as JSON), and the
//! // user handle you put in the creation options.
//! # let (challenge, json, user_handle) = (vec![0u8; 32], "{}", b"user-1".to_vec());
//! let response: RegistrationResponse = serde_json::from_str(json)?;
//! let mut credential = rp.register(&response, &challenge, &user_handle)?;
//! // Store `credential` (it serializes with serde), keyed by `credential.id`.
//!
//! // Sign-in: look the stored credential up by the response's ID, then check it.
//! let response: AuthenticationResponse = serde_json::from_str(json)?;
//! let assertion = rp.authenticate(&response, &challenge, &credential, Flow::Discoverable)?;
//! credential.update(&assertion);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! What it leaves to the caller:
//! - issuing a fresh random challenge for each ceremony and using it once, only for the
//!   ceremony and session it was issued to;
//! - refusing a credential ID that is already registered (§7.1 step 26);
//! - finding the stored credential by the response's ID, and refusing one not in
//!   `allowCredentials` when the caller gave such a list (§7.2 step 5);
//! - with [`Flow::UserKnown`], refusing a credential whose `user_handle` is not the identified
//!   user's (§7.2 step 6): this crate isn't told who that is;
//! - storing the updated counter and backup state after each sign-in (§7.2 step 24).
//!
//! What it doesn't verify: attestation certificate chains (`packed` with `x5c`, `tpm`,
//! `android-key`, `android-safetynet`, `fido-u2f`, `apple`, `compound`). Consumer passkeys are
//! registered with `attestation: "none"`, and browsers then send no chain. A chain that does
//! arrive is reported as [`Attestation::Unverified`], or refused if the relying party says so.

#![forbid(unsafe_code)]

pub mod authdata;
pub mod cbor;
pub mod cose;
mod error;

pub use authdata::AuthenticatorData;
pub use cose::{Algorithm, PublicKey};
pub use error::{Error, Result};

use base64::engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig};
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The largest client data this crate reads.
pub const MAX_CLIENT_DATA: usize = 16 * 1024;
/// The largest attestation object this crate reads.
pub const MAX_ATTESTATION_OBJECT: usize = 128 * 1024;
/// The largest authenticator data this crate reads in a sign-in.
pub const MAX_AUTHENTICATOR_DATA: usize = 16 * 1024;
/// The largest ES256, EdDSA or RS256 signature this crate reads (a 4096-bit RSA signature is
/// 512 bytes).
pub const MAX_SIGNATURE: usize = 1024;
/// The largest signature this crate reads with the feature `ml-dsa`: an ML-DSA-87 signature
/// (FIPS 204, table 2). A key's signature is still held to its own algorithm's size.
#[cfg(feature = "ml-dsa")]
pub const MAX_ML_DSA_SIGNATURE: usize = 4627;
/// The longest user handle WebAuthn allows.
pub const MAX_USER_HANDLE: usize = 64;

const BASE64URL: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// Bytes as base64url, unpadded.
pub fn base64url(bytes: &[u8]) -> String {
    BASE64URL.encode(bytes)
}

/// Bytes from base64url. Padding is optional; stray bits and other alphabets are refused.
pub fn from_base64url(text: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    BASE64URL.decode(text)
}

/// Whether what a browser sent is what the relying party holds: a challenge, a user handle or a
/// credential ID. These are compared before the signature is checked, so anyone can try values.
/// The time tells whether the lengths agree, and not where the first difference is.
fn same(sent: &[u8], held: &[u8]) -> bool {
    sent.ct_eq(held).into()
}

/// A base64url field of a response, refused before decoding if it is larger than `max` bytes.
fn field(text: &str, name: &'static str, max: usize) -> Result<Vec<u8>> {
    if text.len() > max.div_ceil(3) * 4 + 2 {
        return Err(Error::TooLarge(name));
    }
    from_base64url(text).map_err(|_| Error::Base64(name))
}

/// How much the relying party asks of user verification (biometric, PIN or password).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserVerification {
    /// The user-verified flag must be set. Use this when the passkey is the only factor.
    Required,
    /// The flag is reported but not required.
    Preferred,
}

/// A relying party: its ID, the origins its pages are served from, and its policy.
#[derive(Debug, Clone)]
pub struct RelyingParty {
    /// The RP ID: a registrable domain such as `example.com`.
    pub id: String,
    /// The exact origins a ceremony may come from, such as `https://example.com`.
    pub origins: Vec<String>,
    /// The top-level origins allowed to embed a ceremony in a cross-origin frame. Empty by
    /// default: cross-origin frames are refused.
    pub top_origins: Vec<String>,
    /// The algorithms a new credential may use. ES256, EdDSA and RS256 by default. With the
    /// feature `ml-dsa`, add `Algorithm::ML_DSA` to allow ML-DSA keys too.
    pub algorithms: Vec<Algorithm>,
    /// Required by default.
    pub user_verification: UserVerification,
    /// Whether to accept a registration whose attestation this crate can't verify (a
    /// certificate chain), reporting it as [`Attestation::Unverified`]. True by default, since
    /// a relying party that asks for no attestation gains nothing by refusing one.
    pub accept_unverified_attestation: bool,
}

impl RelyingParty {
    /// A relying party with one origin and the defaults: user verification required, ES256,
    /// EdDSA and RS256 allowed, no cross-origin frames, unverifiable attestation reported.
    pub fn new(id: impl Into<String>, origin: impl Into<String>) -> Self {
        RelyingParty {
            id: id.into(),
            origins: vec![origin.into()],
            top_origins: Vec::new(),
            algorithms: Algorithm::ALL.to_vec(),
            user_verification: UserVerification::Required,
            accept_unverified_attestation: true,
        }
    }

    fn rp_id_hash(&self) -> [u8; 32] {
        Sha256::digest(self.id.as_bytes()).into()
    }

    /// The client data's checks (§7.1 steps 5–12, §7.2 steps 8–14 and 20). Gives the SHA-256
    /// of the client data, which the authenticator signed.
    fn client_data(&self, raw: &[u8], kind: &str, challenge: &[u8]) -> Result<[u8; 32]> {
        // §7.1 step 5, §7.2 step 8: the JSON text is the result of UTF-8 decode, which drops a
        // leading byte order mark and turns each invalid sequence into U+FFFD rather than failing
        // (WHATWG Encoding). The hash below is still taken over the bytes as sent.
        let text = String::from_utf8_lossy(raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw));
        let data: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| Error::ClientDataJson)?;
        let data = data.as_object().ok_or(Error::ClientDataJson)?;
        if data.get("type").and_then(|t| t.as_str()) != Some(kind) {
            return Err(Error::ClientDataType);
        }
        // The challenge must be the base64url encoding of the one issued (§7.1 step 8, §7.2 step
        // 11): the same string, so a padded or otherwise re-encoded form is refused.
        let sent = data
            .get("challenge")
            .and_then(|c| c.as_str())
            .ok_or(Error::Challenge)?;
        if !same(sent.as_bytes(), base64url(challenge).as_bytes()) {
            return Err(Error::Challenge);
        }
        let origin = data
            .get("origin")
            .and_then(|o| o.as_str())
            .ok_or(Error::Missing("origin"))?;
        if !self.origins.iter().any(|o| o == origin) {
            return Err(Error::Origin(origin.to_string()));
        }
        let cross = match data.get("crossOrigin") {
            None | Some(serde_json::Value::Null) => false,
            Some(serde_json::Value::Bool(b)) => *b,
            Some(_) => return Err(Error::ClientDataJson),
        };
        let top = match data.get("topOrigin") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(top)) => Some(top.as_str()),
            Some(_) => return Err(Error::ClientDataJson),
        };
        // A cross-origin ceremony must name its top-level origin, and the relying party must
        // allow it; a top-level origin without a cross-origin call makes no sense.
        match (cross, top) {
            (false, None) => {}
            (true, Some(top)) if self.top_origins.iter().any(|o| o == top) => {}
            _ => return Err(Error::CrossOrigin),
        }
        Ok(Sha256::digest(raw).into())
    }

    fn flags(&self, data: &AuthenticatorData) -> Result<()> {
        if data.rp_id_hash != self.rp_id_hash() {
            return Err(Error::RpIdHash);
        }
        if !data.user_present() {
            return Err(Error::UserNotPresent);
        }
        if self.user_verification == UserVerification::Required && !data.user_verified() {
            return Err(Error::UserNotVerified);
        }
        Ok(())
    }

    /// Verifies a registration (§7.1), the response to `navigator.credentials.create()` for
    /// the challenge you issued and the user handle you put in the options. Gives the
    /// credential to store. Refuse it yourself if its ID is already registered (step 26).
    pub fn register(
        &self,
        response: &RegistrationResponse,
        challenge: &[u8],
        user_handle: &[u8],
    ) -> Result<Credential> {
        if response.kind != "public-key" {
            return Err(Error::CredentialType);
        }
        if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE {
            return Err(Error::UserHandle);
        }
        let client_json = field(
            &response.response.client_data_json,
            "clientDataJSON",
            MAX_CLIENT_DATA,
        )?;
        let client_hash = self.client_data(&client_json, "webauthn.create", challenge)?;
        let object_bytes = field(
            &response.response.attestation_object,
            "attestationObject",
            MAX_ATTESTATION_OBJECT,
        )?;

        // Step 13: the attestation object.
        let object = cbor::decode(&object_bytes)?;
        let format = object
            .get_text("fmt")
            .and_then(cbor::Value::as_text)
            .ok_or(Error::AttestationObject)?;
        let auth_bytes = object
            .get_text("authData")
            .and_then(cbor::Value::as_bytes)
            .ok_or(Error::AttestationObject)?;
        let statement = object
            .get_text("attStmt")
            .and_then(cbor::Value::as_map)
            .ok_or(Error::AttestationObject)?;
        let statement_value = object.get_text("attStmt").unwrap();

        // Steps 14–17: the authenticator data and its flags.
        let data = AuthenticatorData::parse(auth_bytes)?;
        self.flags(&data)?;
        let attested = data.attested.as_ref().ok_or(Error::NoCredentialData)?;

        // Step 20: the credential's algorithm, from its public key.
        let key = PublicKey::from_value(&attested.public_key)?;
        if !self.algorithms.contains(&key.algorithm()) {
            return Err(Error::AlgorithmNotAllowed(key.algorithm().cose()));
        }

        // The credential ID the browser reports must be the one the authenticator attested.
        response.check_id(&attested.credential_id)?;

        // Steps 21–24: the attestation statement.
        let attestation = match format {
            "none" => {
                if !statement.is_empty() {
                    return Err(Error::AttestationStatement(
                        "a none statement must be empty",
                    ));
                }
                Attestation::None
            }
            "packed" if statement_value.get_text("x5c").is_none() => {
                // Self attestation: signed by the credential's own key.
                let alg = statement_value
                    .get_text("alg")
                    .and_then(cbor::Value::as_int);
                if alg != Some(key.algorithm().cose() as i128) {
                    return Err(Error::AttestationStatement("alg is not the credential's"));
                }
                let sig = statement_value
                    .get_text("sig")
                    .and_then(cbor::Value::as_bytes)
                    .ok_or(Error::AttestationStatement("no sig"))?;
                let signed = [auth_bytes, &client_hash[..]].concat();
                key.verify(&signed, sig).map_err(|_| {
                    Error::AttestationStatement("the self-attestation signature doesn't verify")
                })?;
                Attestation::SelfAttested
            }
            "packed" | "tpm" | "android-key" | "android-safetynet" | "fido-u2f" | "apple"
            | "compound" => {
                if !self.accept_unverified_attestation {
                    return Err(Error::AttestationNotVerified(format.to_string()));
                }
                Attestation::Unverified {
                    format: format.to_string(),
                }
            }
            other => return Err(Error::UnknownAttestationFormat(other.to_string())),
        };

        let extension = |name: &str, key: &str| {
            response
                .client_extension_results
                .as_ref()
                .and_then(|e| e.get(name))
                .and_then(|e| e.get(key))
                .and_then(|v| v.as_bool())
        };
        Ok(Credential {
            id: attested.credential_id.clone(),
            user_handle: user_handle.to_vec(),
            public_key: attested.public_key_cose.clone(),
            algorithm: key.algorithm(),
            sign_count: data.sign_count,
            backup_eligible: data.backup_eligible(),
            backup_state: data.backup_state(),
            user_verified: data.user_verified(),
            aaguid: attested.aaguid,
            transports: response
                .response
                .transports
                .iter()
                .filter(|t| t.len() <= 32)
                .take(8)
                .cloned()
                .collect(),
            attestation,
            discoverable: extension("credProps", "rk"),
            prf_enabled: extension("prf", "enabled"),
        })
    }

    /// Verifies a sign-in (§7.2), the response to `navigator.credentials.get()` for the
    /// challenge you issued, against the stored credential its ID names. Gives the new counter
    /// and backup state; pass them to [`Credential::update`] and store the result.
    pub fn authenticate(
        &self,
        response: &AuthenticationResponse,
        challenge: &[u8],
        credential: &Credential,
        flow: Flow,
    ) -> Result<Assertion> {
        if response.kind != "public-key" {
            return Err(Error::CredentialType);
        }
        response.check_id(&credential.id)?;

        // Step 6: the user handle, when the authenticator returns one, names the owner.
        match &response.response.user_handle {
            Some(handle) => {
                let handle = field(handle, "userHandle", MAX_USER_HANDLE)?;
                if !same(&handle, &credential.user_handle) {
                    return Err(Error::UserHandle);
                }
            }
            None if flow == Flow::Discoverable => return Err(Error::UserHandle),
            None => {}
        }

        // Steps 8–14 and 20: the client data.
        let client_json = field(
            &response.response.client_data_json,
            "clientDataJSON",
            MAX_CLIENT_DATA,
        )?;
        let client_hash = self.client_data(&client_json, "webauthn.get", challenge)?;

        // Steps 15–19: the authenticator data and its flags.
        let auth_bytes = field(
            &response.response.authenticator_data,
            "authenticatorData",
            MAX_AUTHENTICATOR_DATA,
        )?;
        let data = AuthenticatorData::parse(&auth_bytes)?;
        if data.attested.is_some() {
            return Err(Error::AuthenticatorData(
                "a sign-in carries no attested credential data",
            ));
        }
        self.flags(&data)?;
        if data.backup_eligible() != credential.backup_eligible {
            return Err(Error::BackupEligibilityChanged);
        }

        // Step 21: the signature over the authenticator data and the client data's hash.
        #[cfg(not(feature = "ml-dsa"))]
        let largest = MAX_SIGNATURE;
        #[cfg(feature = "ml-dsa")]
        let largest = MAX_ML_DSA_SIGNATURE;
        let signature = field(&response.response.signature, "signature", largest)?;
        let key = PublicKey::from_cose(&credential.public_key)?;
        if signature.len() > key.algorithm().largest_signature() {
            return Err(Error::TooLarge("signature"));
        }
        key.verify(&[&auth_bytes[..], &client_hash[..]].concat(), &signature)?;

        // Step 22: the counter, when either side keeps one, must go up.
        if (data.sign_count != 0 || credential.sign_count != 0)
            && data.sign_count <= credential.sign_count
        {
            return Err(Error::CounterNotIncreased {
                stored: credential.sign_count,
                received: data.sign_count,
            });
        }

        Ok(Assertion {
            sign_count: data.sign_count,
            backup_state: data.backup_state(),
            user_verified: data.user_verified(),
        })
    }
}

/// How the user was identified before the sign-in (§7.2 step 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// You identified the user first (for example by a username) and offered their
    /// credentials in `allowCredentials`. A returned user handle must still match. Check
    /// yourself that the stored credential's `user_handle` is the user you identified: this
    /// crate isn't told who that is, and accepts another user's credential used validly.
    UserKnown,
    /// The user was identified by the credential they chose. The response must carry a user
    /// handle, and it must be the credential's owner.
    Discoverable,
}

/// How a new credential's attestation was checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum Attestation {
    /// No attestation (format `none`).
    None,
    /// Signed by the credential's own key (format `packed`, no certificate).
    SelfAttested,
    /// A certificate-based attestation this crate doesn't verify.
    Unverified { format: String },
}

/// A registered credential, to store and to check sign-ins against. It serializes with serde,
/// with its bytes as base64url.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    /// The credential ID.
    #[serde(with = "b64")]
    pub id: Vec<u8>,
    /// The user handle given at registration: the owner.
    #[serde(with = "b64")]
    pub user_handle: Vec<u8>,
    /// The credential public key, as the authenticator encoded it (a COSE key).
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    pub algorithm: Algorithm,
    pub sign_count: u32,
    /// Whether the credential can be synced or backed up. It can't change later.
    pub backup_eligible: bool,
    /// Whether it was backed up at the last ceremony.
    pub backup_state: bool,
    /// Whether the user was verified at registration.
    pub user_verified: bool,
    /// The authenticator model's AAGUID (all zeros when the authenticator doesn't say).
    #[serde(with = "b64_16")]
    pub aaguid: [u8; 16],
    /// The transports the browser reported, as hints for later sign-ins.
    #[serde(default)]
    pub transports: Vec<String>,
    pub attestation: Attestation,
    /// Whether the credential is discoverable, if the `credProps` extension said.
    #[serde(default)]
    pub discoverable: Option<bool>,
    /// Whether the authenticator supports the `prf` extension, if the browser said. This crate
    /// never reads PRF outputs: they are secrets for the browser, not the server.
    #[serde(default)]
    pub prf_enabled: Option<bool>,
}

impl Credential {
    /// Takes in what a verified sign-in reported (§7.2 step 24).
    pub fn update(&mut self, assertion: &Assertion) {
        self.sign_count = assertion.sign_count;
        self.backup_state = assertion.backup_state;
    }
}

/// What a verified sign-in reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Assertion {
    pub sign_count: u32,
    pub backup_state: bool,
    pub user_verified: bool,
}

/// The JSON form of a registration response, as `PublicKeyCredential.toJSON()` gives it
/// (`RegistrationResponseJSON`). Fields this crate doesn't use are ignored.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationResponse {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: AttestationResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_extension_results: Option<serde_json::Value>,
}

/// `AuthenticatorAttestationResponseJSON`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub attestation_object: String,
    #[serde(default)]
    pub transports: Vec<String>,
}

/// The JSON form of a sign-in response (`AuthenticationResponseJSON`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticationResponse {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_id: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub response: AssertionResponse,
}

/// `AuthenticatorAssertionResponseJSON`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    pub authenticator_data: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_handle: Option<String>,
}

fn check_id(id: &str, raw_id: Option<&str>, expected: &[u8]) -> Result<()> {
    if !same(&field(id, "id", authdata::MAX_CREDENTIAL_ID)?, expected) {
        return Err(Error::CredentialId);
    }
    if let Some(raw) = raw_id {
        if !same(&field(raw, "rawId", authdata::MAX_CREDENTIAL_ID)?, expected) {
            return Err(Error::CredentialId);
        }
    }
    Ok(())
}

impl RegistrationResponse {
    fn check_id(&self, expected: &[u8]) -> Result<()> {
        check_id(&self.id, self.raw_id.as_deref(), expected)
    }
}

impl AuthenticationResponse {
    /// The credential ID the response names, to look the stored credential up by.
    pub fn credential_id(&self) -> Result<Vec<u8>> {
        field(&self.id, "id", authdata::MAX_CREDENTIAL_ID)
    }

    fn check_id(&self, expected: &[u8]) -> Result<()> {
        check_id(&self.id, self.raw_id.as_deref(), expected)
    }
}

mod b64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::base64url(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        crate::from_base64url(&text).map_err(serde::de::Error::custom)
    }
}

mod b64_16 {
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8; 16], s: S) -> Result<S::Ok, S::Error> {
        super::b64::serialize(bytes, s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 16], D::Error> {
        super::b64::deserialize(d)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("an AAGUID is 16 bytes"))
    }
}
