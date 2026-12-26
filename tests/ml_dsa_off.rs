//! What a build without the feature `ml-dsa` does with an ML-DSA key: it refuses it, and says
//! which feature would read it. Nothing else of the crate differs from a build before the
//! feature existed: the algorithms are the three, and a signature is read up to 1024 bytes.
#![cfg(not(feature = "ml-dsa"))]

mod common;

use common::*;
use passkey_verify::{Algorithm, Credential, Error, Flow, PublicKey, RelyingParty};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";

const REFUSAL: Error = Error::PublicKey(
    "an ML-DSA key, which this crate verifies only when built with its feature ml-dsa",
);

/// The three parameter sets: COSE identifier, name of the algorithm in a stored credential, and
/// key size.
const SETS: [(i64, &str, usize); 3] = [
    (-48, "MlDsa44", 1312),
    (-49, "MlDsa65", 1952),
    (-50, "MlDsa87", 2592),
];

#[test]
fn the_algorithms_are_the_three() {
    assert_eq!(
        Algorithm::ALL,
        [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256]
    );
    assert_eq!(RelyingParty::new(RP_ID, ORIGIN).algorithms, Algorithm::ALL);
    for (alg, _, _) in SETS {
        assert_eq!(Algorithm::from_cose(alg), None);
    }
    assert_eq!(passkey_verify::MAX_SIGNATURE, 1024);
}

#[test]
fn an_ml_dsa_key_is_refused_and_the_reason_names_the_feature() {
    let authenticator = Authenticator::new(Key::es256());
    for (alg, _, size) in SETS {
        // A well-formed AKP key: any bytes of the right size are an ML-DSA public key.
        let key = cbor(&akp(alg, &vec![0x5a; size]));
        assert_eq!(PublicKey::from_cose(&key).unwrap_err(), REFUSAL);
        assert_eq!(
            REFUSAL.to_string(),
            "unusable public key: an ML-DSA key, which this crate verifies only when built with \
             its feature ml-dsa"
        );

        // In a registration.
        let mut made = authenticator.register(CHALLENGE);
        made.auth_data = authenticator.auth_data(RP_ID, authenticator.flags | AT, Some(&key));
        assert_eq!(
            RelyingParty::new(RP_ID, ORIGIN).register(&made.response(), CHALLENGE, USER),
            Err(REFUSAL)
        );

        // The identifier alone decides it: the same answer for a key that is not AKP at all.
        let mut entries = match Key::es256().cose() {
            C::M(entries) => entries,
            _ => unreachable!(),
        };
        entries[1] = (int(3), int(alg));
        assert_eq!(
            PublicKey::from_cose(&cbor(&C::M(entries))).unwrap_err(),
            REFUSAL
        );
    }
    // The identifiers on either side are any other algorithm this crate doesn't verify.
    for alg in [-47, -51] {
        assert_eq!(
            PublicKey::from_cose(&cbor(&akp(alg, &[0x5a; 1952]))).unwrap_err(),
            Error::PublicKey("an algorithm this crate doesn't verify")
        );
    }
}

/// A credential that a build with the feature stored: its record is not read, and if its key is
/// put under a record that is, the sign-in is refused for the key.
#[test]
fn a_stored_ml_dsa_credential_is_refused() {
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = RelyingParty::new(RP_ID, ORIGIN)
        .register(
            &authenticator.register(CHALLENGE).response(),
            CHALLENGE,
            USER,
        )
        .unwrap();
    let stored = serde_json::to_string(&credential).unwrap();
    assert!(stored.contains("\"algorithm\":\"Es256\""));
    for (alg, name, size) in SETS {
        let renamed = stored.replace(
            "\"algorithm\":\"Es256\"",
            &format!("\"algorithm\":\"{name}\""),
        );
        let error = serde_json::from_str::<Credential>(&renamed).unwrap_err();
        assert!(error.to_string().contains("unknown variant"), "{error}");

        let mut swapped = credential.clone();
        swapped.public_key = cbor(&akp(alg, &vec![0x5a; size]));
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        assert_eq!(
            RelyingParty::new(RP_ID, ORIGIN).authenticate(
                &response,
                CHALLENGE,
                &swapped,
                Flow::Discoverable
            ),
            Err(REFUSAL)
        );
    }
}

/// A signature the size of ML-DSA's is not read: the limit is 1024 bytes, as it was.
#[test]
fn a_signature_past_1024_bytes_is_not_read() {
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = RelyingParty::new(RP_ID, ORIGIN)
        .register(
            &authenticator.register(CHALLENGE).response(),
            CHALLENGE,
            USER,
        )
        .unwrap();
    for (size, expected) in [
        (1024, Error::Signature),
        (1025, Error::TooLarge("signature")),
        (2420, Error::TooLarge("signature")),
        (3309, Error::TooLarge("signature")),
        (4627, Error::TooLarge("signature")),
    ] {
        let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
        response.response.signature = passkey_verify::base64url(&vec![0x30; size]);
        assert_eq!(
            RelyingParty::new(RP_ID, ORIGIN).authenticate(
                &response,
                CHALLENGE,
                &credential,
                Flow::Discoverable
            ),
            Err(expected),
            "{size} bytes"
        );
    }
}
