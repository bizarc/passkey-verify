//! Why a registration or sign-in was refused.

use std::fmt;

/// The result of a check.
pub type Result<T> = std::result::Result<T, Error>;

/// Why a registration or sign-in was refused. Each variant names the check that failed; the
/// step numbers are those of the W3C WebAuthn Level 3 Recommendation of 25 August 2026 (§7.1
/// registration, §7.2 authentication).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A field is not valid base64url (unpadded, URL-safe alphabet, no stray bits).
    Base64(&'static str),
    /// A field the response must carry is missing or has the wrong type.
    Missing(&'static str),
    /// The response is larger than this crate will read.
    TooLarge(&'static str),
    /// The credential's `type` is not `public-key`.
    CredentialType,
    /// `id` and `rawId` disagree, or neither matches the credential.
    CredentialId,
    /// The credential ID is longer than the 1023 bytes WebAuthn allows (§7.1 step 25).
    CredentialIdTooLong,
    /// The client data is not a JSON object (§7.1 step 6, §7.2 step 9).
    ClientDataJson,
    /// The client data's `type` is not the ceremony's (§7.1 step 7, §7.2 step 10).
    ClientDataType,
    /// The client data's `challenge` is not the one the relying party issued (§7.1 step 8,
    /// §7.2 step 11).
    Challenge,
    /// The client data's `origin` is not one of the relying party's (§7.1 step 9, §7.2 step 12).
    Origin(String),
    /// The ceremony ran in a cross-origin frame the relying party doesn't allow (§7.1 steps
    /// 10–11, §7.2 steps 13–14).
    CrossOrigin,
    /// A CBOR structure is malformed or uses something WebAuthn never sends.
    Cbor(&'static str),
    /// The attestation object is not a map of `fmt`, `authData` and `attStmt` (§7.1 step 13).
    AttestationObject,
    /// The authenticator data is malformed: too short, cut short, or followed by stray bytes.
    AuthenticatorData(&'static str),
    /// The authenticator data's RP ID hash is not the hash of the relying party's ID (§7.1
    /// step 14, §7.2 step 15).
    RpIdHash,
    /// The user-present flag is not set (§7.1 step 15, §7.2 step 16).
    UserNotPresent,
    /// User verification was required and the user-verified flag is not set (§7.1 step 16,
    /// §7.2 step 17).
    UserNotVerified,
    /// The backup-state flag is set and the backup-eligible flag is not (§7.1 step 17,
    /// §7.2 step 18).
    BackupFlags,
    /// The backup-eligible flag differs from the one recorded at registration (§7.2 step 19).
    BackupEligibilityChanged,
    /// A registration response holds no attested credential data.
    NoCredentialData,
    /// The credential public key is not a COSE key this crate accepts.
    PublicKey(&'static str),
    /// The credential's algorithm is not one the relying party allows (§7.1 step 20).
    AlgorithmNotAllowed(i64),
    /// The attestation statement format is not one WebAuthn registers (§7.1 step 21).
    UnknownAttestationFormat(String),
    /// The attestation statement is malformed or its signature doesn't verify (§7.1 step 22).
    AttestationStatement(&'static str),
    /// The attestation can't be verified by this crate (a certificate chain), and the relying
    /// party asked to refuse such attestations (§7.1 steps 22–24).
    AttestationNotVerified(String),
    /// The signature is malformed or doesn't verify (§7.2 step 21).
    Signature,
    /// The user handle in the response is not the credential's owner, or is missing where the
    /// user was identified by the credential (§7.2 step 6).
    UserHandle,
    /// The signature counter didn't increase, which can mean a cloned authenticator (§7.2 step
    /// 22).
    CounterNotIncreased { stored: u32, received: u32 },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Base64(field) => write!(f, "{field} is not valid base64url"),
            Error::Missing(field) => write!(f, "the response has no valid {field}"),
            Error::TooLarge(field) => write!(f, "{field} is too large"),
            Error::CredentialType => write!(f, "the credential's type is not public-key"),
            Error::CredentialId => write!(f, "the credential ID doesn't match"),
            Error::CredentialIdTooLong => write!(f, "the credential ID is longer than 1023 bytes"),
            Error::ClientDataJson => write!(f, "the client data is not a JSON object"),
            Error::ClientDataType => write!(f, "the client data is for another ceremony"),
            Error::Challenge => write!(f, "the challenge doesn't match"),
            Error::Origin(origin) => write!(f, "the origin {origin} is not allowed"),
            Error::CrossOrigin => write!(f, "the ceremony ran in a cross-origin frame"),
            Error::Cbor(why) => write!(f, "malformed CBOR: {why}"),
            Error::AttestationObject => write!(f, "the attestation object is malformed"),
            Error::AuthenticatorData(why) => write!(f, "malformed authenticator data: {why}"),
            Error::RpIdHash => write!(f, "the credential belongs to another relying party"),
            Error::UserNotPresent => write!(f, "the user was not present"),
            Error::UserNotVerified => write!(f, "the user was not verified"),
            Error::BackupFlags => write!(f, "backed up but not backup eligible"),
            Error::BackupEligibilityChanged => {
                write!(f, "the credential's backup eligibility changed")
            }
            Error::NoCredentialData => write!(f, "the response holds no new credential"),
            Error::PublicKey(why) => write!(f, "unusable public key: {why}"),
            Error::AlgorithmNotAllowed(alg) => write!(f, "algorithm {alg} is not allowed"),
            Error::UnknownAttestationFormat(fmt_) => {
                write!(f, "unknown attestation format {fmt_}")
            }
            Error::AttestationStatement(why) => write!(f, "bad attestation statement: {why}"),
            Error::AttestationNotVerified(fmt_) => {
                write!(f, "the {fmt_} attestation can't be verified here")
            }
            Error::Signature => write!(f, "the signature doesn't verify"),
            Error::UserHandle => write!(f, "the user handle doesn't match"),
            Error::CounterNotIncreased { stored, received } => write!(
                f,
                "the signature counter went from {stored} to {received}, which can mean a cloned authenticator"
            ),
        }
    }
}

impl std::error::Error for Error {}
