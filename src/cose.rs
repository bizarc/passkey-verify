//! Credential public keys, as COSE keys (RFC 9052, RFC 9053), and their signatures.
//!
//! Three algorithms, the ones browsers ask authenticators for by default:
//!
//! | Algorithm | COSE `alg` | Key | Signature |
//! |---|---|---|---|
//! | ES256 | -7 | EC2 (`kty` 2), P-256 (`crv` 1) | ECDSA with SHA-256, DER-encoded |
//! | EdDSA | -8 | OKP (`kty` 1), Ed25519 (`crv` 6) | Ed25519, 64 bytes, verified strictly |
//! | RS256 | -257 | RSA (`kty` 3), 2048 to 4096 bits, `n` and `e` with no leading zero | RSASSA-PKCS1-v1_5 with SHA-256 |
//!
//! A key that carries private parameters is refused, since an authenticator never sends one.
//!
//! With the feature `ml-dsa`, three more (RFC 9964, FIPS 204), which no relying party allows
//! until it adds them to [`RelyingParty::algorithms`](crate::RelyingParty::algorithms):
//!
//! | Algorithm | COSE `alg` | Key | Signature |
//! |---|---|---|---|
//! | ML-DSA-44 | -48 | AKP (`kty` 7), `pub` of 1312 bytes | ML-DSA, 2420 bytes |
//! | ML-DSA-65 | -49 | AKP (`kty` 7), `pub` of 1952 bytes | ML-DSA, 3309 bytes |
//! | ML-DSA-87 | -50 | AKP (`kty` 7), `pub` of 2592 bytes | ML-DSA, 4627 bytes |
//!
//! The signature is FIPS 204's `ML-DSA.Verify` with an empty context: not HashML-DSA, and no
//! other context. Without the feature such a key is refused, and the reason names the feature.

use crate::cbor::Value;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};

/// A signature algorithm a credential can use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Algorithm {
    /// ECDSA over P-256 with SHA-256 (COSE -7).
    Es256,
    /// Ed25519 (COSE -8).
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (COSE -257).
    Rs256,
    /// ML-DSA-44 of FIPS 204 (COSE -48).
    #[cfg(feature = "ml-dsa")]
    MlDsa44,
    /// ML-DSA-65 of FIPS 204 (COSE -49).
    #[cfg(feature = "ml-dsa")]
    MlDsa65,
    /// ML-DSA-87 of FIPS 204 (COSE -50).
    #[cfg(feature = "ml-dsa")]
    MlDsa87,
}

/// The COSE identifiers of ML-DSA-44, ML-DSA-65 and ML-DSA-87 (RFC 9964 §4).
#[cfg(not(feature = "ml-dsa"))]
const ML_DSA_IDENTIFIERS: std::ops::RangeInclusive<i128> = -50..=-48;

impl Algorithm {
    /// The algorithms a relying party allows unless it says otherwise, in the order browsers
    /// usually list them. The feature `ml-dsa` adds none to it: see `Algorithm::ML_DSA`.
    pub const ALL: [Algorithm; 3] = [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256];

    /// The ML-DSA algorithms, strongest first. A relying party allows none of them until it
    /// adds them to [`RelyingParty::algorithms`](crate::RelyingParty::algorithms).
    #[cfg(feature = "ml-dsa")]
    pub const ML_DSA: [Algorithm; 3] = [Algorithm::MlDsa87, Algorithm::MlDsa65, Algorithm::MlDsa44];

    /// The algorithm's COSE identifier.
    pub fn cose(self) -> i64 {
        match self {
            Algorithm::Es256 => -7,
            Algorithm::EdDsa => -8,
            Algorithm::Rs256 => -257,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa44 => -48,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa65 => -49,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa87 => -50,
        }
    }

    /// The algorithm a COSE identifier names, if this crate verifies it.
    pub fn from_cose(alg: i64) -> Option<Self> {
        match alg {
            -7 => Some(Algorithm::Es256),
            -8 => Some(Algorithm::EdDsa),
            -257 => Some(Algorithm::Rs256),
            #[cfg(feature = "ml-dsa")]
            -48 => Some(Algorithm::MlDsa44),
            #[cfg(feature = "ml-dsa")]
            -49 => Some(Algorithm::MlDsa65),
            #[cfg(feature = "ml-dsa")]
            -50 => Some(Algorithm::MlDsa87),
            _ => None,
        }
    }

    /// The largest signature read for a key of this algorithm. An ML-DSA signature has one
    /// size (FIPS 204, table 2).
    pub(crate) fn largest_signature(self) -> usize {
        match self {
            Algorithm::Es256 | Algorithm::EdDsa | Algorithm::Rs256 => crate::MAX_SIGNATURE,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa44 => 2420,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa65 => 3309,
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa87 => 4627,
        }
    }
}

/// A credential public key, parsed and checked.
#[derive(Debug, Clone)]
pub struct PublicKey {
    algorithm: Algorithm,
    key: Key,
}

#[derive(Debug, Clone)]
enum Key {
    Es256(p256::ecdsa::VerifyingKey),
    EdDsa(ed25519_dalek::VerifyingKey),
    Rs256(rsa::pkcs1v15::VerifyingKey<sha2::Sha256>, usize),
    #[cfg(feature = "ml-dsa")]
    MlDsa44(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa44>>),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>),
    #[cfg(feature = "ml-dsa")]
    MlDsa87(Box<ml_dsa::VerifyingKey<ml_dsa::MlDsa87>>),
}

/// The public key of an AKP key (RFC 9964 §3): `kty` 7, no `priv` (label -2), and a `pub`
/// (label -1) of exactly the size FIPS 204 gives the parameter set (table 2). Every string of
/// that size is a public key: FIPS 204's `pkDecode` refuses none.
#[cfg(feature = "ml-dsa")]
fn akp<P: ml_dsa::MlDsaParams>(
    key: &Value,
    kty: Option<i128>,
) -> Result<Box<ml_dsa::VerifyingKey<P>>> {
    if kty != Some(7) {
        return Err(Error::PublicKey("ML-DSA needs an AKP key"));
    }
    if key.get_int(-2).is_some() {
        return Err(Error::PublicKey("the key carries a private part"));
    }
    let public = bytes(key, -1).ok_or(Error::PublicKey("no pub"))?;
    let encoded = ml_dsa::EncodedVerifyingKey::<P>::try_from(public)
        .map_err(|_| Error::PublicKey("an ML-DSA key of another size than its parameter set's"))?;
    Ok(Box::new(ml_dsa::VerifyingKey::decode(&encoded)))
}

/// FIPS 204's `ML-DSA.Verify` with an empty context, as RFC 9964 §4 has it. A signature of
/// another size, or one that `sigDecode` refuses, is no signature of the key.
#[cfg(feature = "ml-dsa")]
fn ml_dsa_verifies<P: ml_dsa::MlDsaParams>(
    key: &ml_dsa::VerifyingKey<P>,
    message: &[u8],
    signature: &[u8],
) -> bool {
    match ml_dsa::Signature::<P>::try_from(signature) {
        Ok(signature) => key.verify_with_context(message, &[], &signature),
        Err(_) => false,
    }
}

const KTY: i64 = 1;
const ALG: i64 = 3;

fn int(key: &Value, label: i64) -> Option<i128> {
    key.get_int(label).and_then(Value::as_int)
}

fn bytes(key: &Value, label: i64) -> Option<&[u8]> {
    key.get_int(label).and_then(Value::as_bytes)
}

impl PublicKey {
    /// Parses a COSE key from its CBOR encoding.
    pub fn from_cose(cose: &[u8]) -> Result<Self> {
        Self::from_value(&crate::cbor::decode(cose)?)
    }

    pub(crate) fn from_value(key: &Value) -> Result<Self> {
        if key.as_map().is_none() {
            return Err(Error::PublicKey("not a map"));
        }
        let alg = int(key, ALG).ok_or(Error::PublicKey("no alg"))?;
        #[cfg(not(feature = "ml-dsa"))]
        if ML_DSA_IDENTIFIERS.contains(&alg) {
            return Err(Error::PublicKey(
                "an ML-DSA key, which this crate verifies only when built with its feature ml-dsa",
            ));
        }
        let algorithm = i64::try_from(alg)
            .ok()
            .and_then(Algorithm::from_cose)
            .ok_or(Error::PublicKey("an algorithm this crate doesn't verify"))?;
        let kty = int(key, KTY);
        let key = match algorithm {
            Algorithm::Es256 => {
                if kty != Some(2) || int(key, -1) != Some(1) {
                    return Err(Error::PublicKey("ES256 needs an EC2 key on P-256"));
                }
                if key.get_int(-4).is_some() {
                    return Err(Error::PublicKey("the key carries a private part"));
                }
                let x = bytes(key, -2).ok_or(Error::PublicKey("no x"))?;
                let y = bytes(key, -3).ok_or(Error::PublicKey("no y"))?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(Error::PublicKey("coordinates are not 32 bytes"));
                }
                let point = [&[4u8][..], x, y].concat();
                Key::Es256(
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                        .map_err(|_| Error::PublicKey("not a point on P-256"))?,
                )
            }
            Algorithm::EdDsa => {
                if kty != Some(1) || int(key, -1) != Some(6) {
                    return Err(Error::PublicKey("EdDSA needs an OKP key on Ed25519"));
                }
                if key.get_int(-4).is_some() {
                    return Err(Error::PublicKey("the key carries a private part"));
                }
                let x: [u8; 32] = bytes(key, -2)
                    .ok_or(Error::PublicKey("no x"))?
                    .try_into()
                    .map_err(|_| Error::PublicKey("an Ed25519 key is 32 bytes"))?;
                let verifying = ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map_err(|_| Error::PublicKey("not an Ed25519 point"))?;
                if verifying.is_weak() {
                    return Err(Error::PublicKey("a small-order Ed25519 key"));
                }
                Key::EdDsa(verifying)
            }
            Algorithm::Rs256 => {
                if kty != Some(3) {
                    return Err(Error::PublicKey("RS256 needs an RSA key"));
                }
                // RFC 8230's private parameters: d (-3), p, q, dP, dQ, qInv, and the other
                // primes with their r_i, d_i and t_i (-4 to -12). Any one gives a secret away.
                if (-12..=-3).any(|label| key.get_int(label).is_some()) {
                    return Err(Error::PublicKey("the key carries a private part"));
                }
                let n = bytes(key, -1).ok_or(Error::PublicKey("no n"))?;
                let e = bytes(key, -2).ok_or(Error::PublicKey("no e"))?;
                // RFC 8230 §4: each in the minimum number of octets, so no leading zero.
                if [n, e].iter().any(|v| v.first().is_none_or(|b| *b == 0)) {
                    return Err(Error::PublicKey("n or e is not in its fewest bytes"));
                }
                // Public values, so the variable-time decoding is fine.
                let n = rsa::BoxedUint::from_be_slice_vartime(n);
                let e = rsa::BoxedUint::from_be_slice_vartime(e);
                let bits = n.bit_width() as usize;
                if !(2048..=4096).contains(&bits) {
                    return Err(Error::PublicKey("an RSA modulus of 2048 to 4096 bits"));
                }
                let size = bits.div_ceil(8);
                let public = rsa::PublicKey::new_with_size_limits(n, e, 2048..=4096)
                    .map_err(|_| Error::PublicKey("not a valid RSA key"))?;
                Key::Rs256(rsa::pkcs1v15::VerifyingKey::new(public), size)
            }
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa44 => Key::MlDsa44(akp(key, kty)?),
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa65 => Key::MlDsa65(akp(key, kty)?),
            #[cfg(feature = "ml-dsa")]
            Algorithm::MlDsa87 => Key::MlDsa87(akp(key, kty)?),
        };
        Ok(PublicKey { algorithm, key })
    }

    /// The key's algorithm.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Whether `signature` is this key's signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        use p256::ecdsa::signature::Verifier;
        let ok = match &self.key {
            Key::Es256(key) => match p256::ecdsa::Signature::from_der(signature) {
                Ok(sig) => key.verify(message, &sig).is_ok(),
                Err(_) => false,
            },
            Key::EdDsa(key) => match ed25519_dalek::Signature::from_slice(signature) {
                Ok(sig) => key.verify_strict(message, &sig).is_ok(),
                Err(_) => false,
            },
            Key::Rs256(key, size) => {
                signature.len() == *size
                    && match rsa::pkcs1v15::Signature::try_from(signature) {
                        Ok(sig) => key.verify(message, &sig).is_ok(),
                        Err(_) => false,
                    }
            }
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa44(key) => ml_dsa_verifies(key, message, signature),
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa65(key) => ml_dsa_verifies(key, message, signature),
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa87(key) => ml_dsa_verifies(key, message, signature),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::Signature)
        }
    }
}
