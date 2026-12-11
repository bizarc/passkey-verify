//! Authenticator data (WebAuthn §6.1): the RP ID hash, the flags, the signature counter, and,
//! when the flags say so, the attested credential data and the extension outputs.

use crate::cbor::{self, Value};
use crate::error::{Error, Result};

/// User present.
pub const UP: u8 = 0x01;
/// User verified (biometric, PIN or password).
pub const UV: u8 = 0x04;
/// Backup eligible: the credential can be synced or backed up.
pub const BE: u8 = 0x08;
/// Backup state: the credential is currently backed up.
pub const BS: u8 = 0x10;
/// Attested credential data included.
pub const AT: u8 = 0x40;
/// Extension data included.
pub const ED: u8 = 0x80;

/// The longest credential ID WebAuthn allows.
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// Authenticator data, parsed.
#[derive(Debug, Clone)]
pub struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested: Option<AttestedCredential>,
    pub extensions: Option<Value>,
}

/// Attested credential data: the new credential's authenticator model, ID and public key.
#[derive(Debug, Clone)]
pub struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    /// The credential public key's CBOR, exactly as the authenticator encoded it.
    pub public_key_cose: Vec<u8>,
    pub public_key: Value,
}

impl AuthenticatorData {
    /// Parses authenticator data. The flags must match what follows the fixed part: attested
    /// credential data only with `AT`, extensions only with `ED`, and nothing else after them.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < 37 {
            return Err(Error::AuthenticatorData("shorter than 37 bytes"));
        }
        let rp_id_hash: [u8; 32] = data[..32].try_into().unwrap();
        let flags = data[32];
        let sign_count = u32::from_be_bytes(data[33..37].try_into().unwrap());
        if flags & BS != 0 && flags & BE == 0 {
            return Err(Error::BackupFlags);
        }
        let mut at = 37;
        let attested = if flags & AT != 0 {
            let fixed = data.get(at..at + 18).ok_or(Error::AuthenticatorData(
                "the attested credential data is cut short",
            ))?;
            let aaguid: [u8; 16] = fixed[..16].try_into().unwrap();
            let length = u16::from_be_bytes([fixed[16], fixed[17]]) as usize;
            if length > MAX_CREDENTIAL_ID {
                return Err(Error::CredentialIdTooLong);
            }
            at += 18;
            let credential_id = data
                .get(at..at + length)
                .ok_or(Error::AuthenticatorData("the credential ID is cut short"))?
                .to_vec();
            at += length;
            let (public_key, used) = cbor::decode_prefix(&data[at..])?;
            let public_key_cose = data[at..at + used].to_vec();
            at += used;
            Some(AttestedCredential {
                aaguid,
                credential_id,
                public_key_cose,
                public_key,
            })
        } else {
            None
        };
        let extensions = if flags & ED != 0 {
            let (value, used) = cbor::decode_prefix(&data[at..])?;
            if value.as_map().is_none() {
                return Err(Error::AuthenticatorData(
                    "the extension outputs are not a map",
                ));
            }
            at += used;
            Some(value)
        } else {
            None
        };
        if at != data.len() {
            return Err(Error::AuthenticatorData(
                "bytes follow what the flags announce",
            ));
        }
        Ok(AuthenticatorData {
            rp_id_hash,
            flags,
            sign_count,
            attested,
            extensions,
        })
    }

    pub fn user_present(&self) -> bool {
        self.flags & UP != 0
    }

    pub fn user_verified(&self) -> bool {
        self.flags & UV != 0
    }

    pub fn backup_eligible(&self) -> bool {
        self.flags & BE != 0
    }

    pub fn backup_state(&self) -> bool {
        self.flags & BS != 0
    }
}
