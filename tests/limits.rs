//! Test plan 3.2: tests for what `cargo mutants` found no test holds the code to. Each test
//! pins one check to its exact rule: a size limit at its bound, a CBOR head the decoder reads
//! or refuses with its own error, and the two halves of the EdDSA key-type check.

mod common;

use common::*;
use passkey_verify::cbor::{decode, Value, MAX_DEPTH};
use passkey_verify::{Credential, Error, Flow, RelyingParty};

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

// Size limits (src/lib.rs). Each is a bound on what is read, so a response just inside it is
// read in full.

#[test]
fn client_data_of_the_largest_size_read_registers() {
    // MAX_CLIENT_DATA is 16 KiB: client data of exactly that size, padded with a member the
    // relying party ignores, is read and checked like any other. The size is written out, not
    // taken from the constant, so the test holds the constant to it.
    const SIXTEEN_KIB: usize = 16 * 1024;
    assert_eq!(passkey_verify::MAX_CLIENT_DATA, SIXTEEN_KIB);
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    let plain = client_data("webauthn.create", CHALLENGE, ORIGIN);
    let room = SIXTEEN_KIB - plain.len() - r#","pad":"""#.len();
    let mut padded = plain[..plain.len() - 1].to_vec();
    padded.extend(format!(r#","pad":"{}"}}"#, "a".repeat(room)).into_bytes());
    assert_eq!(padded.len(), SIXTEEN_KIB);
    made.client_data = padded;
    rp().register(&made.response(), CHALLENGE, USER).unwrap();
}

#[test]
fn authenticator_data_of_several_kilobytes_signs_in() {
    // MAX_AUTHENTICATOR_DATA is 16 KiB: authenticator data carrying 8 KiB of extension
    // outputs is read, and its signature checked over all of it.
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    authenticator.counter += 1;
    let mut data = authenticator.auth_data(RP_ID, authenticator.flags | ED, None);
    data.extend(cbor(&C::M(vec![(t("pad"), C::B(vec![0; 8 * 1024]))])));
    let client = client_data("webauthn.get", CHALLENGE, ORIGIN);
    let response = authenticator.assertion(&client, &data, Some(USER));
    rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
        .unwrap();
}

#[test]
fn a_field_is_refused_as_too_large_only_past_its_bound() {
    // A field of at most `max` bytes is at most ceil(max / 3) * 4 base64url characters; the
    // check allows two more, for padding. For a credential ID (1023 bytes) that is 1366: text
    // of that length is decoded, and one character more is refused unread.
    let mut authenticator = Authenticator::new(Key::es256());
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.id = "A".repeat(1366);
    assert_eq!(response.credential_id().unwrap(), vec![0; 1024]);
    response.id = "A".repeat(1367);
    assert_eq!(response.credential_id().unwrap_err(), Error::TooLarge("id"));
}

// CBOR heads (src/cbor.rs).

#[test]
fn integers_with_four_and_eight_byte_arguments_are_read() {
    assert_eq!(
        decode(&[0x1a, 0, 1, 0, 0]).unwrap(),
        Value::Unsigned(1 << 16)
    );
    assert_eq!(
        decode(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap(),
        Value::Unsigned(1 << 32)
    );
    assert_eq!(
        decode(&[0x3a, 0, 1, 0, 0]).unwrap(),
        Value::Negative(1 << 16)
    );
}

#[test]
fn an_indefinite_length_is_refused_as_one() {
    // Additional information 31 is an indefinite length, which WebAuthn never sends; 28 to 30
    // are reserved. Each has its own refusal.
    assert_eq!(
        decode(&[0x9f, 0xff]).unwrap_err(),
        Error::Cbor("indefinite lengths are not allowed")
    );
    assert_eq!(
        decode(&[0x1c]).unwrap_err(),
        Error::Cbor("reserved additional information")
    );
}

#[test]
fn a_tag_is_refused_as_one() {
    // Major type 6 is a tag, refused before its content is looked at; it is not read as a
    // simple value.
    assert_eq!(
        decode(&[0xd4, 0x00]).unwrap_err(),
        Error::Cbor("tags are not allowed")
    );
}

#[test]
fn false_true_and_null_are_read() {
    assert_eq!(decode(&[0xf4]).unwrap(), Value::Bool(false));
    assert_eq!(decode(&[0xf5]).unwrap(), Value::Bool(true));
    assert_eq!(decode(&[0xf6]).unwrap(), Value::Null);
    assert_eq!(
        decode(&[0xf7]).unwrap_err(),
        Error::Cbor("only true, false and null are allowed as simple values")
    );
}

#[test]
fn maps_nested_past_the_limit_are_refused_through_keys_and_through_values() {
    // Each map's value is a map, MAX_DEPTH deep and then one deeper.
    let through_values = |depth: usize| {
        let mut bytes = [0xa1, 0x00].repeat(depth);
        bytes.push(0x00);
        decode(&bytes)
    };
    through_values(MAX_DEPTH).unwrap();
    assert_eq!(
        through_values(MAX_DEPTH + 1).unwrap_err(),
        Error::Cbor("nested too deeply")
    );
    // Each map's key is a map.
    let through_keys = |depth: usize| {
        let mut bytes = vec![0xa1; depth];
        bytes.extend(vec![0x00; depth + 1]);
        decode(&bytes)
    };
    through_keys(MAX_DEPTH).unwrap();
    assert_eq!(
        through_keys(MAX_DEPTH + 1).unwrap_err(),
        Error::Cbor("nested too deeply")
    );
}

// The EdDSA key type (src/cose.rs): an OKP key (kty 1) on Ed25519 (crv 6), each half checked.

/// The refusal a registration gets when its attested Ed25519 key has `kty` and `crv` changed.
fn registering_eddsa_with(kty: i64, crv: i64) -> Error {
    let authenticator = Authenticator::new(Key::es256());
    let C::M(entries) = Key::eddsa().cose() else {
        unreachable!()
    };
    let entries = entries
        .into_iter()
        .map(|(k, v)| match &k {
            C::U(1) => (k, int(kty)),
            C::N(-1) => (k, int(crv)),
            _ => (k, v),
        })
        .collect();
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, UP | UV | AT, Some(&cbor(&C::M(entries))));
    rp().register(&made.response(), CHALLENGE, USER)
        .unwrap_err()
}

#[test]
fn an_eddsa_key_on_another_curve_is_refused() {
    // OKP, but crv 7 (Ed448).
    assert_eq!(
        registering_eddsa_with(1, 7),
        Error::PublicKey("EdDSA needs an OKP key on Ed25519")
    );
}

#[test]
fn an_eddsa_key_of_another_key_type_is_refused() {
    // Ed25519's curve, but kty 2 (EC2).
    assert_eq!(
        registering_eddsa_with(2, 6),
        Error::PublicKey("EdDSA needs an OKP key on Ed25519")
    );
}
