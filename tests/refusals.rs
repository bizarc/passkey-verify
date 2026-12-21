//! Test plan 3.1: a refusal test for each check no other test reaches. Each test breaks one
//! rule and asserts the exact [`Error`] the check gives, payload included. The last test
//! formats every [`Error`] variant.

mod common;

use common::*;
use passkey_verify::{
    base64url, Credential, Error, Flow, PublicKey, RelyingParty, MAX_USER_HANDLE,
};
use std::collections::HashSet;

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID, ORIGIN)
}

fn registered(authenticator: &Authenticator) -> Credential {
    rp().register(
        &authenticator.register(CHALLENGE).response(),
        CHALLENGE,
        USER,
    )
    .unwrap()
}

/// The refusal a registration gets when its attested credential data holds `key`.
fn registering_with(key: C) -> Error {
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, UP | UV | AT, Some(&cbor(&key)));
    rp().register(&made.response(), CHALLENGE, USER)
        .unwrap_err()
}

/// A key's COSE map entries, to change one.
fn entries(key: &Key) -> Vec<(C, C)> {
    let C::M(entries) = key.cose() else {
        unreachable!()
    };
    entries
}

// COSE keys (src/cose.rs).

#[test]
fn an_es256_key_with_a_short_x_coordinate_is_refused() {
    // An EC2 coordinate on P-256 is 32 bytes.
    let mut key = entries(&Key::es256());
    key[3] = (int(-2), C::B(vec![1; 31]));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("coordinates are not 32 bytes")
    );
}

#[test]
fn an_es256_key_with_a_short_y_coordinate_is_refused() {
    // The x coordinate is right; y is a byte short.
    let mut key = entries(&Key::es256());
    key[4] = (int(-3), C::B(vec![1; 31]));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("coordinates are not 32 bytes")
    );
}

#[test]
fn an_eddsa_key_with_a_private_part_is_refused() {
    // An authenticator never sends the private key `d` (label -4).
    let mut key = entries(&Key::eddsa());
    key.push((int(-4), C::B(vec![9; 32])));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("the key carries a private part")
    );
}

#[test]
fn a_small_order_ed25519_key_is_refused() {
    // The identity point (y = 1) decodes, but a small-order key verifies forged signatures.
    let mut identity = vec![0u8; 32];
    identity[0] = 1;
    let mut key = entries(&Key::eddsa());
    key[3] = (int(-2), C::B(identity));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("a small-order Ed25519 key")
    );
}

#[test]
fn an_rs256_key_that_is_not_an_rsa_key_is_refused() {
    // RS256 needs `kty` 3 (RSA); here it is 2 (EC2).
    let mut key = entries(&Key::rs256());
    key[0] = (int(1), int(2));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("RS256 needs an RSA key")
    );
}

#[test]
fn an_rs256_key_with_a_private_part_is_refused() {
    // An RSA key's private exponent `d` (label -3) must not be sent.
    let mut key = entries(&Key::rs256());
    key.push((int(-3), C::B(vec![5; 256])));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("the key carries a private part")
    );
}

#[test]
fn a_stored_credential_with_a_small_order_key_is_refused_at_sign_in() {
    // The same key checks run on a stored credential's key at sign-in.
    let mut authenticator = Authenticator::new(Key::eddsa());
    let mut credential = registered(&authenticator);
    let mut identity = vec![0u8; 32];
    identity[0] = 1;
    let mut key = entries(&authenticator.key);
    key[3] = (int(-2), C::B(identity));
    credential.public_key = cbor(&C::M(key));
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    assert_eq!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::PublicKey("a small-order Ed25519 key")
    );
    // And directly.
    assert_eq!(
        PublicKey::from_cose(&credential.public_key).unwrap_err(),
        Error::PublicKey("a small-order Ed25519 key")
    );
}

// Registration (src/lib.rs, §7.1).

#[test]
fn a_registration_whose_type_is_not_public_key_is_refused() {
    // The credential's `type` must be `public-key`.
    let mut response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    response.kind = "password".into();
    assert_eq!(
        rp().register(&response, CHALLENGE, USER).unwrap_err(),
        Error::CredentialType
    );
}

#[test]
fn a_registration_with_an_empty_user_handle_is_refused() {
    // WebAuthn's user handle is 1 to 64 bytes.
    let response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    assert_eq!(
        rp().register(&response, CHALLENGE, b"").unwrap_err(),
        Error::UserHandle
    );
}

#[test]
fn a_registration_with_a_user_handle_over_64_bytes_is_refused() {
    // 65 bytes is one more than WebAuthn allows; 64 is accepted.
    let response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    assert_eq!(
        rp().register(&response, CHALLENGE, &[b'u'; MAX_USER_HANDLE + 1])
            .unwrap_err(),
        Error::UserHandle
    );
    assert!(rp()
        .register(&response, CHALLENGE, &[b'u'; MAX_USER_HANDLE])
        .is_ok());
}

// Authentication (src/lib.rs, §7.2).

#[test]
fn a_sign_in_whose_type_is_not_public_key_is_refused() {
    // The credential's `type` must be `public-key`.
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.kind = "Public-Key".into();
    assert_eq!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::CredentialType
    );
}

#[test]
fn a_counter_of_zero_after_a_stored_count_is_refused() {
    // Once the relying party has stored a count above zero, an authenticator that reports
    // zero has not gone up: it may be a clone.
    let mut authenticator = Authenticator::new(Key::eddsa());
    let mut credential = registered(&authenticator);
    credential.sign_count = 3;
    authenticator.counter = 0;
    let get = client_data("webauthn.get", CHALLENGE, ORIGIN);
    let data = authenticator.auth_data(RP_ID, authenticator.flags, None);
    let response = authenticator.assertion(&get, &data, Some(USER));
    assert_eq!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::CounterNotIncreased {
            stored: 3,
            received: 0
        }
    );
}

#[test]
fn an_eddsa_key_that_is_not_32_bytes_is_refused() {
    // An Ed25519 public key is exactly 32 bytes.
    let mut key = entries(&Key::eddsa());
    key[3] = (int(-2), C::B(vec![1; 33]));
    assert_eq!(
        registering_with(C::M(key)),
        Error::PublicKey("an Ed25519 key is 32 bytes")
    );
}

// The client data (src/lib.rs, §7.1 steps 10–11, §7.2 steps 13–14).

#[test]
fn client_data_whose_cross_origin_is_not_a_boolean_is_refused() {
    // `crossOrigin` is a boolean (or absent).
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}","crossOrigin":"false"}}"#,
        base64url(CHALLENGE)
    )
    .into_bytes();
    assert_eq!(
        rp().register(&made.response(), CHALLENGE, USER)
            .unwrap_err(),
        Error::ClientDataJson
    );
}

#[test]
fn client_data_whose_top_origin_is_not_a_string_is_refused() {
    // `topOrigin` is a string (or absent).
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.client_data = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{ORIGIN}","topOrigin":1}}"#,
        base64url(CHALLENGE)
    )
    .into_bytes();
    assert_eq!(
        rp().register(&made.response(), CHALLENGE, USER)
            .unwrap_err(),
        Error::ClientDataJson
    );
}

// Response fields that are not base64url (src/lib.rs).

#[test]
fn a_registration_whose_client_data_is_not_base64url_is_refused() {
    // Fields are unpadded base64url; `+` belongs to the other alphabet.
    let mut response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    response.response.client_data_json = "ab+d".into();
    assert_eq!(
        rp().register(&response, CHALLENGE, USER).unwrap_err(),
        Error::Base64("clientDataJSON")
    );
}

#[test]
fn a_registration_whose_attestation_object_is_not_base64url_is_refused() {
    // The attestation object is base64url too.
    let mut response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    response.response.attestation_object = "o2Nm/A".into();
    assert_eq!(
        rp().register(&response, CHALLENGE, USER).unwrap_err(),
        Error::Base64("attestationObject")
    );
}

#[test]
fn a_sign_in_whose_authenticator_data_is_not_base64url_is_refused() {
    // The authenticator data is base64url.
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.response.authenticator_data = "SZYN!".into();
    assert_eq!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::Base64("authenticatorData")
    );
}

#[test]
fn a_credential_id_to_look_up_is_decoded_and_bounded() {
    // The ID a caller looks the stored credential up by: base64url, at most 1023 bytes.
    let mut authenticator = Authenticator::new(Key::es256());
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    assert_eq!(response.credential_id().unwrap(), authenticator.id);
    response.id = "not base64url!".into();
    assert_eq!(response.credential_id().unwrap_err(), Error::Base64("id"));
    response.id = base64url(&[0; 2048]);
    assert_eq!(response.credential_id().unwrap_err(), Error::TooLarge("id"));
}

// A stored credential (src/lib.rs, its serde).

#[test]
fn a_stored_credential_with_an_aaguid_not_16_bytes_does_not_load() {
    // An AAGUID is 16 bytes; a stored record with another length is refused when read back.
    let credential = registered(&Authenticator::new(Key::es256()));
    let mut json = serde_json::to_value(&credential).unwrap();
    json["aaguid"] = base64url(&[1; 15]).into();
    let error = serde_json::from_value::<Credential>(json).unwrap_err();
    assert!(
        error.to_string().contains("an AAGUID is 16 bytes"),
        "{error}"
    );
}

// The messages (src/error.rs).

#[test]
fn every_error_has_its_own_message() {
    let all = [
        Error::Base64("clientDataJSON"),
        Error::Missing("origin"),
        Error::TooLarge("signature"),
        Error::CredentialType,
        Error::CredentialId,
        Error::CredentialIdTooLong,
        Error::ClientDataJson,
        Error::ClientDataType,
        Error::Challenge,
        Error::Origin("https://evil.example".into()),
        Error::CrossOrigin,
        Error::Cbor("tags are not allowed"),
        Error::AttestationObject,
        Error::AuthenticatorData("too short"),
        Error::RpIdHash,
        Error::UserNotPresent,
        Error::UserNotVerified,
        Error::BackupFlags,
        Error::BackupEligibilityChanged,
        Error::NoCredentialData,
        Error::PublicKey("no alg"),
        Error::AlgorithmNotAllowed(-8),
        Error::UnknownAttestationFormat("x-made-up".into()),
        Error::AttestationStatement("no sig"),
        Error::AttestationNotVerified("tpm".into()),
        Error::Signature,
        Error::UserHandle,
        Error::CounterNotIncreased {
            stored: 6,
            received: 5,
        },
    ];
    let messages: Vec<String> = all.iter().map(ToString::to_string).collect();
    assert!(messages.iter().all(|m| !m.is_empty()));
    assert_eq!(
        messages.iter().collect::<HashSet<_>>().len(),
        all.len(),
        "two errors share a message: {messages:#?}"
    );
    // A payload appears in its message.
    assert!(messages[9].contains("https://evil.example"));
    assert!(messages[27].contains('6') && messages[27].contains('5'));
    // It is a std error, so `?` can carry it.
    let boxed: Box<dyn std::error::Error> = Box::new(Error::Signature);
    assert_eq!(boxed.to_string(), "the signature doesn't verify");
}

// The branches of passkey-verify that no test takes, and why no input reaches them (measured on 20 December 2026 with `cargo llvm-cov --branch`; line numbers at that time).
//
// None: with this file every branch outcome in src/ is taken (112 of 112). The one line that
// still never runs is not a branch llvm-cov counts, but no input reaches it either:
// - src/cose.rs 176, `Err(_) => false` when `rsa::pkcs1v15::Signature::try_from` fails. The
//   condition before it has already required the signature to be the modulus's size, at most
//   512 bytes for a 4096-bit key, and `try_from` refuses only more than `Signature::MAX_LEN`,
//   which is that same 512 bytes.
