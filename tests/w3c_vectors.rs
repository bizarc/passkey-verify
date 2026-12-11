//! The test vectors of the W3C WebAuthn Level 3 specification (§16), made by its editors with
//! real key material: a registration and a sign-in for each attestation format and algorithm.
//! The relying party is `example.org`; none of the vectors sets the user-verified flag, so the
//! relying party here only prefers user verification.

use passkey_verify::{
    base64url, Attestation, AuthenticationResponse, AuthenticatorData, Error, Flow,
    RegistrationResponse, RelyingParty, UserVerification,
};
use serde_json::{json, Value};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<Value> {
    let file: Value = serde_json::from_str(include_str!("data/w3c-test-vectors.json")).unwrap();
    file["vectors"].as_array().unwrap().clone()
}

fn vector(name: &str) -> Value {
    vectors().into_iter().find(|v| v["name"] == name).unwrap()
}

fn rp() -> RelyingParty {
    let mut rp = RelyingParty::new("example.org", "https://example.org");
    rp.user_verification = UserVerification::Preferred;
    rp
}

fn credential_id(vector: &Value) -> Vec<u8> {
    let object = passkey_verify::cbor::decode(&hex(vector["registration"]["attestationObject"]
        .as_str()
        .unwrap()))
    .unwrap();
    let data =
        AuthenticatorData::parse(object.get_text("authData").unwrap().as_bytes().unwrap()).unwrap();
    data.attested.unwrap().credential_id
}

fn registration(vector: &Value) -> (RegistrationResponse, Vec<u8>) {
    let r = &vector["registration"];
    let id = base64url(&credential_id(vector));
    let response = serde_json::from_value(json!({
        "id": id, "rawId": id, "type": "public-key",
        "response": {
            "clientDataJSON": base64url(&hex(r["clientDataJSON"].as_str().unwrap())),
            "attestationObject": base64url(&hex(r["attestationObject"].as_str().unwrap())),
        },
    }))
    .unwrap();
    (response, hex(r["challenge"].as_str().unwrap()))
}

fn authentication(vector: &Value) -> (AuthenticationResponse, Vec<u8>) {
    let a = &vector["authentication"];
    let id = base64url(&credential_id(vector));
    let response = serde_json::from_value(json!({
        "id": id, "rawId": id, "type": "public-key",
        "response": {
            "clientDataJSON": base64url(&hex(a["clientDataJSON"].as_str().unwrap())),
            "authenticatorData": base64url(&hex(a["authenticatorData"].as_str().unwrap())),
            "signature": base64url(&hex(a["signature"].as_str().unwrap())),
        },
    }))
    .unwrap();
    (response, hex(a["challenge"].as_str().unwrap()))
}

/// Registers the vector and signs in with it, under `rp`.
fn both(rp: &RelyingParty, name: &str) -> Result<Attestation, Error> {
    let vector = vector(name);
    let (response, challenge) = registration(&vector);
    let credential = rp.register(&response, &challenge, b"user")?;
    let (response, challenge) = authentication(&vector);
    rp.authenticate(&response, &challenge, &credential, Flow::UserKnown)?;
    Ok(credential.attestation)
}

#[test]
fn every_vector_is_checked() {
    assert_eq!(vectors().len(), 15);
}

#[test]
fn no_attestation_and_self_attestation_register_and_sign_in() {
    assert_eq!(both(&rp(), "none-es256"), Ok(Attestation::None));
    assert_eq!(
        both(&rp(), "none-es256-long-credential-id"),
        Ok(Attestation::None)
    );
    assert_eq!(
        both(&rp(), "packed-self-es256"),
        Ok(Attestation::SelfAttested)
    );
}

#[test]
fn certificate_attestations_are_reported_and_sign_in() {
    for (name, format) in [
        ("packed-es256", "packed"),
        ("packed-rs256", "packed"),
        ("packed-eddsa", "packed"),
        ("tpm-es256", "tpm"),
        ("android-key-es256", "android-key"),
        ("apple-es256", "apple"),
        ("fido-u2f-es256", "fido-u2f"),
    ] {
        assert_eq!(
            both(&rp(), name),
            Ok(Attestation::Unverified {
                format: format.into()
            }),
            "{name}"
        );
    }
}

#[test]
fn algorithms_this_crate_does_not_verify_are_refused() {
    for name in ["packed-es384", "packed-es512", "packed-ed448"] {
        assert!(
            matches!(both(&rp(), name), Err(Error::PublicKey(_))),
            "{name}"
        );
    }
}

#[test]
fn cross_origin_ceremonies_need_an_allowed_top_origin() {
    // Stricter than the specification requires: a cross-origin ceremony that doesn't name its
    // top-level origin is refused, since the relying party can't tell who framed it.
    assert_eq!(
        both(&rp(), "none-es256-crossOrigin"),
        Err(Error::CrossOrigin)
    );
    assert_eq!(both(&rp(), "none-es256-topOrigin"), Err(Error::CrossOrigin));
    let mut framed = rp();
    framed.top_origins.push("https://example.com".into());
    assert_eq!(both(&framed, "none-es256-topOrigin"), Ok(Attestation::None));
    assert_eq!(
        both(&framed, "none-es256-crossOrigin"),
        Err(Error::CrossOrigin)
    );
}

#[test]
fn the_vectors_fail_under_another_relying_party_or_with_user_verification_required() {
    let other = RelyingParty::new("example.com", "https://example.org");
    assert_eq!(both(&other, "none-es256"), Err(Error::RpIdHash));
    let strict = RelyingParty::new("example.org", "https://example.org");
    assert_eq!(both(&strict, "none-es256"), Err(Error::UserNotVerified));
}
