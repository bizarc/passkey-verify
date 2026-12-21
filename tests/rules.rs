//! Test plan 3.3: a test for each rule README.md's "What it checks" and "Where it is stricter
//! than the specification" state, where no other test already holds that rule alone. Each test
//! shows a valid ceremony passing, changes one thing, and asserts the exact [`Error`] it gives.
//! tests/RULES.md maps every rule to its test, here or in another file.

mod common;

use common::*;
use passkey_verify::{
    base64url, Assertion, Attestation, AuthenticationResponse, Credential, Error, Flow,
    RelyingParty, UserVerification,
};
use sha2::{Digest, Sha256};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";
/// The flags of a valid ceremony: user present and verified, backup eligible and backed up.
const VALID: u8 = UP | UV | BE | BS;

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID, ORIGIN)
}

fn register(made: &Made) -> Result<Credential, Error> {
    rp().register(&made.response(), CHALLENGE, USER)
}

fn registered(authenticator: &Authenticator) -> Credential {
    register(&authenticator.register(CHALLENGE)).unwrap()
}

fn authenticate(
    response: &AuthenticationResponse,
    credential: &Credential,
) -> Result<Assertion, Error> {
    rp().authenticate(response, CHALLENGE, credential, Flow::Discoverable)
}

/// A sign-in, signed properly, over the given client data and authenticator data made with
/// `flags` for `rp_id`. The counter goes up first.
fn signed(
    authenticator: &mut Authenticator,
    client: &[u8],
    rp_id: &str,
    flags: u8,
) -> AuthenticationResponse {
    authenticator.counter += 1;
    let data = authenticator.auth_data(rp_id, flags, None);
    authenticator.assertion(client, &data, Some(USER))
}

/// Client data for a ceremony with extra members after the origin.
fn client_json(kind: &str, extra: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}"{extra}}}"#,
        base64url(CHALLENGE)
    )
    .into_bytes()
}

/// Both ceremonies with client data `good` pass under `rp`, and with `broken` give `error`.
/// Each is called with the ceremony's type, `webauthn.create` or `webauthn.get`.
fn client_data_rule(
    rp: &RelyingParty,
    good: impl Fn(&str) -> Vec<u8>,
    broken: impl Fn(&str) -> Vec<u8>,
    error: Error,
) {
    let mut authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.client_data = good("webauthn.create");
    let credential = rp.register(&made.response(), CHALLENGE, USER).unwrap();
    made.client_data = broken("webauthn.create");
    assert_eq!(
        rp.register(&made.response(), CHALLENGE, USER).unwrap_err(),
        error,
        "registration"
    );

    let sign_in = |response: &AuthenticationResponse| {
        rp.authenticate(response, CHALLENGE, &credential, Flow::Discoverable)
    };
    let response = signed(&mut authenticator, &good("webauthn.get"), RP_ID, VALID);
    sign_in(&response).unwrap();
    let response = signed(&mut authenticator, &broken("webauthn.get"), RP_ID, VALID);
    assert_eq!(sign_in(&response).unwrap_err(), error, "sign-in");
}

fn plain(kind: &str) -> Vec<u8> {
    client_data(kind, CHALLENGE, ORIGIN)
}

/// Both ceremonies pass with valid authenticator data, and give `error` when it is made for
/// `rp_id` with `flags` instead.
fn auth_data_rule(rp_id: &str, flags: u8, error: Error) {
    let mut authenticator = Authenticator::new(Key::es256());
    let cose = cbor(&authenticator.key.cose());
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, VALID | AT, Some(&cose));
    let credential = register(&made).unwrap();
    made.auth_data = authenticator.auth_data(rp_id, flags | AT, Some(&cose));
    assert_eq!(register(&made).unwrap_err(), error, "registration");

    let get = plain("webauthn.get");
    let response = signed(&mut authenticator, &get, RP_ID, VALID);
    authenticate(&response, &credential).unwrap();
    let response = signed(&mut authenticator, &get, rp_id, flags);
    assert_eq!(
        authenticate(&response, &credential).unwrap_err(),
        error,
        "sign-in"
    );
}

/// A registration whose attested credential data holds `key`, with attestation `none` (so the
/// key signs nothing at registration).
fn registering_with(key: &C) -> Result<Credential, Error> {
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, VALID | AT, Some(&cbor(key)));
    register(&made)
}

/// A key's COSE map entries, to change one.
fn entries(key: &Key) -> Vec<(C, C)> {
    let C::M(entries) = key.cose() else {
        unreachable!()
    };
    entries
}

// Client data (§7.1 steps 7–10, §7.2 steps 11–14).

#[test]
fn client_data_must_name_the_ceremony_type() {
    // A registration's client data says webauthn.create and a sign-in's webauthn.get; each is
    // refused in the other ceremony.
    let other = |kind: &str| {
        let swapped = if kind == "webauthn.create" {
            "webauthn.get"
        } else {
            "webauthn.create"
        };
        plain(swapped)
    };
    client_data_rule(&rp(), plain, other, Error::ClientDataType);
}

#[test]
fn client_data_must_carry_the_issued_challenge() {
    let another = |kind: &str| client_data(kind, b"a-challenge-of-thirty-two-bytes?", ORIGIN);
    client_data_rule(&rp(), plain, another, Error::Challenge);
}

#[test]
fn client_data_challenge_must_be_the_exact_base64url_string() {
    // §7.1 step 8, §7.2 step 12: C.challenge equals the base64url encoding of the challenge,
    // which has no padding. The same bytes with a trailing `=` are refused. Found by the
    // differential test (differential/): passkey-verify decoded the challenge and compared bytes.
    let padded = |kind: &str| {
        format!(
            r#"{{"type":"{kind}","challenge":"{}=","origin":"{ORIGIN}","crossOrigin":false}}"#,
            base64url(CHALLENGE)
        )
        .into_bytes()
    };
    client_data_rule(&rp(), plain, padded, Error::Challenge);
}

#[test]
fn client_data_origin_must_be_exactly_one_on_the_list() {
    // Near misses of https://example.com: a trailing slash, another scheme, an explicit
    // default port, a subdomain, another case. Each is refused; only the exact string passes.
    for near in [
        "https://example.com/",
        "http://example.com",
        "https://example.com:443",
        "https://www.example.com",
        "https://EXAMPLE.com",
    ] {
        client_data_rule(
            &rp(),
            plain,
            |kind| client_data(kind, CHALLENGE, near),
            Error::Origin(near.into()),
        );
    }
}

#[test]
fn a_cross_origin_frame_is_refused_unless_its_top_origin_is_allowed() {
    // The relying party allows https://shop.example to frame it. The same frame under another
    // top-level origin is refused.
    let mut framed = rp();
    framed.top_origins.push("https://shop.example".into());
    let under = |top: &'static str| {
        move |kind: &str| client_json(kind, &format!(r#","crossOrigin":true,"topOrigin":"{top}""#))
    };
    client_data_rule(
        &framed,
        under("https://shop.example"),
        under("https://evil.example"),
        Error::CrossOrigin,
    );
}

// Authenticator data (§7.1 steps 13–17, §7.2 steps 15–18).

#[test]
fn authenticator_data_must_hash_this_rp_id() {
    auth_data_rule("evil.example", VALID, Error::RpIdHash);
}

#[test]
fn the_user_must_be_present() {
    auth_data_rule(RP_ID, VALID & !UP, Error::UserNotPresent);
}

#[test]
fn the_user_must_be_verified_by_default() {
    auth_data_rule(RP_ID, VALID & !UV, Error::UserNotVerified);
}

#[test]
fn backed_up_needs_backup_eligible() {
    // BS without BE.
    auth_data_rule(RP_ID, VALID & !BE, Error::BackupFlags);
}

#[test]
fn a_credential_id_is_at_most_1023_bytes() {
    let mut authenticator = Authenticator::new(Key::es256());
    authenticator.id = vec![1; 1023];
    register(&authenticator.register(CHALLENGE)).unwrap();
    authenticator.id = vec![1; 1024];
    assert_eq!(
        register(&authenticator.register(CHALLENGE)).unwrap_err(),
        Error::CredentialIdTooLong
    );
}

#[test]
fn nothing_may_follow_what_the_flags_announce() {
    let follows = Error::AuthenticatorData("bytes follow what the flags announce");
    let mut authenticator = Authenticator::new(Key::es256());
    let cose = cbor(&authenticator.key.cose());
    let extensions = cbor(&C::M(vec![(t("credProtect"), int(2))]));
    let mut made = authenticator.register(CHALLENGE);

    // Registration: an extension map with ED passes; one byte more, or the map without ED, is
    // refused.
    let mut data = authenticator.auth_data(RP_ID, VALID | AT | ED, Some(&cose));
    data.extend(&extensions);
    made.auth_data = data.clone();
    let credential = register(&made).unwrap();
    data.push(0);
    made.auth_data = data;
    assert_eq!(register(&made).unwrap_err(), follows);
    let mut data = authenticator.auth_data(RP_ID, VALID | AT, Some(&cose));
    data.extend(&extensions);
    made.auth_data = data;
    assert_eq!(register(&made).unwrap_err(), follows);

    // Sign-in: one byte after the fixed part, signed with it.
    let get = plain("webauthn.get");
    authenticator.counter += 1;
    let data = authenticator.auth_data(RP_ID, VALID, None);
    let response = authenticator.assertion(&get, &data, Some(USER));
    authenticate(&response, &credential).unwrap();
    authenticator.counter += 1;
    let mut data = authenticator.auth_data(RP_ID, VALID, None);
    data.push(0);
    let response = authenticator.assertion(&get, &data, Some(USER));
    assert_eq!(authenticate(&response, &credential).unwrap_err(), follows);
}

// Keys (§7.1 steps 18–19; src/cose.rs).

#[test]
fn an_es256_key_must_be_on_p256() {
    let key = entries(&Key::es256());
    registering_with(&C::M(key.clone())).unwrap();
    let mut other_curve = key;
    other_curve[2] = (int(-1), int(2)); // crv 2 is P-384
    assert_eq!(
        registering_with(&C::M(other_curve)).unwrap_err(),
        Error::PublicKey("ES256 needs an EC2 key on P-256")
    );
}

#[test]
fn eddsa_signatures_are_verified_strictly() {
    // A signature whose R is the identity point (small order), with s = k·a for the
    // credential's secret scalar a: the cofactorless check [s]B = R + [k]A holds, so a lax
    // verifier accepts it. The strict check refuses a small-order R.
    use curve25519_dalek::Scalar;
    use ed25519_dalek::Verifier;
    use sha2::Sha512;

    let mut authenticator = Authenticator::new(Key::eddsa());
    let credential = registered(&authenticator);
    let Key::EdDsa(signing) = &authenticator.key else {
        unreachable!()
    };
    let signing = signing.clone();
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    authenticate(&response, &credential).unwrap();

    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    let data = passkey_verify::from_base64url(&response.response.authenticator_data).unwrap();
    let client = passkey_verify::from_base64url(&response.response.client_data_json).unwrap();
    let message = [&data[..], &Sha256::digest(&client)[..]].concat();
    let mut r = [0u8; 32];
    r[0] = 1; // the identity point
    let public = signing.verifying_key().to_bytes();
    let hash = Sha512::new()
        .chain_update(r)
        .chain_update(public)
        .chain_update(&message)
        .finalize();
    let k = Scalar::from_bytes_mod_order_wide(&hash.as_slice().try_into().unwrap());
    let s = k * signing.to_scalar();
    let forged = [r, s.to_bytes()].concat();

    let signature = ed25519_dalek::Signature::from_slice(&forged).unwrap();
    assert!(signing.verifying_key().verify(&message, &signature).is_ok());
    assert!(signing
        .verifying_key()
        .verify_strict(&message, &signature)
        .is_err());
    response.response.signature = base64url(&forged);
    assert_eq!(
        authenticate(&response, &credential).unwrap_err(),
        Error::Signature
    );
}

#[test]
fn an_rs256_modulus_is_2048_to_4096_bits() {
    let rsa = |n: Vec<u8>| {
        C::M(vec![
            (int(1), int(3)),
            (int(3), int(-257)),
            (int(-1), C::B(n)),
            (int(-2), C::B(vec![1, 0, 1])),
        ])
    };
    let size = Error::PublicKey("an RSA modulus of 2048 to 4096 bits");
    // The test key is 2048 bits; an odd 4096-bit modulus also passes.
    registering_with(&Key::rs256().cose()).unwrap();
    registering_with(&rsa(vec![0xff; 512])).unwrap();
    // 2047 and 4097 bits.
    let mut short = vec![0xff; 256];
    short[0] = 0x7f;
    assert_eq!(registering_with(&rsa(short)).unwrap_err(), size);
    let mut long = vec![0xff; 513];
    long[0] = 0x01;
    assert_eq!(registering_with(&rsa(long)).unwrap_err(), size);
}

#[test]
fn rs256_n_and_e_must_have_no_leading_zero() {
    // RFC 8230 §4: n and e in the minimum number of octets. The test key passes; the same key
    // with a zero byte before n, or before e, is refused. Found by the differential test.
    let key = entries(&Key::rs256());
    registering_with(&C::M(key.clone())).unwrap();
    let error = Error::PublicKey("n or e is not in its fewest bytes");
    for label in [-1, -2] {
        let mut padded = key.clone();
        for (k, v) in padded.iter_mut() {
            if let (C::N(l), C::B(bytes)) = (&*k, v) {
                if *l == label {
                    bytes.insert(0, 0);
                }
            }
        }
        assert_eq!(
            registering_with(&C::M(padded)).unwrap_err(),
            error,
            "{label}"
        );
    }
}

#[test]
fn no_other_algorithm_is_accepted() {
    // The test ES256 key, with only its `alg` changed: ES384, ES512, PS256, ES256K, RS384,
    // RS512 and RS1.
    let key = entries(&Key::es256());
    registering_with(&C::M(key.clone())).unwrap();
    for alg in [-35, -36, -37, -47, -258, -259, -65535] {
        let mut other = key.clone();
        other[1] = (int(3), int(alg));
        assert_eq!(
            registering_with(&C::M(other)).unwrap_err(),
            Error::PublicKey("an algorithm this crate doesn't verify"),
            "alg {alg}"
        );
    }
}

#[test]
fn an_es256_key_with_a_private_part_is_refused() {
    // The private key `d` (label -4) must not be sent.
    let key = entries(&Key::es256());
    registering_with(&C::M(key.clone())).unwrap();
    let mut private = key;
    private.push((int(-4), C::B(vec![7; 32])));
    assert_eq!(
        registering_with(&C::M(private)).unwrap_err(),
        Error::PublicKey("the key carries a private part")
    );
}

#[test]
fn an_rs256_key_with_any_private_parameter_is_refused() {
    // RFC 8230's private parameters beyond `d`: p, q, dP, dQ, qInv, and the other-primes
    // array with its r_i, d_i and t_i (labels -4 to -12). Any one of them, sent alone, gives
    // the key away or part of it.
    let key = entries(&Key::rs256());
    registering_with(&C::M(key.clone())).unwrap();
    for label in -12..=-4 {
        let mut private = key.clone();
        private.push((int(label), C::B(vec![5; 128])));
        assert_eq!(
            registering_with(&C::M(private)).unwrap_err(),
            Error::PublicKey("the key carries a private part"),
            "label {label}"
        );
    }
}

// Attestation (§7.1 steps 20–24).

#[test]
fn a_none_attestation_statement_must_be_empty() {
    let mut made = Authenticator::new(Key::es256()).register(CHALLENGE);
    assert_eq!(register(&made).unwrap().attestation, Attestation::None);
    made.statement = C::M(vec![(t("sig"), C::B(vec![0; 64]))]);
    assert_eq!(
        register(&made).unwrap_err(),
        Error::AttestationStatement("a none statement must be empty")
    );
}

#[test]
fn packed_self_attestation_must_name_the_credentials_algorithm() {
    for key in [Key::es256(), Key::eddsa(), Key::rs256()] {
        // Another algorithm this crate verifies, so only the match is wrong.
        let other = if key.alg() == -7 { -8 } else { -7 };
        let mut made = Authenticator::new(key).register_packed(CHALLENGE);
        assert_eq!(
            register(&made).unwrap().attestation,
            Attestation::SelfAttested
        );
        let C::M(ref mut statement) = made.statement else {
            unreachable!()
        };
        statement[0].1 = int(other);
        assert_eq!(
            register(&made).unwrap_err(),
            Error::AttestationStatement("alg is not the credential's")
        );
    }
}

#[test]
fn packed_self_attestation_must_be_signed_over_this_registration() {
    // The credential's key signs the authenticator data and the hash of other client data;
    // only the signature changes.
    for key in [Key::es256(), Key::eddsa(), Key::rs256()] {
        let authenticator = Authenticator::new(key);
        let mut made = authenticator.register_packed(CHALLENGE);
        register(&made).unwrap();
        let other = client_data("webauthn.create", b"other", ORIGIN);
        let signed = [&made.auth_data[..], &Sha256::digest(&other)[..]].concat();
        made.statement = C::M(vec![
            (t("alg"), int(authenticator.key.alg())),
            (t("sig"), C::B(authenticator.key.sign(&signed))),
        ]);
        assert_eq!(
            register(&made).unwrap_err(),
            Error::AttestationStatement("the self-attestation signature doesn't verify")
        );
    }
}

/// The certificate-based formats, each with a statement this crate doesn't verify.
const CERTIFICATE_FORMATS: [&str; 7] = [
    "packed",
    "tpm",
    "android-key",
    "android-safetynet",
    "fido-u2f",
    "apple",
    "compound",
];

fn certificate_attestation(format: &str) -> Made {
    let mut made = Authenticator::new(Key::es256()).register(CHALLENGE);
    made.fmt = format.into();
    made.statement = C::M(vec![
        (t("alg"), int(-7)),
        (t("sig"), C::B(vec![0; 70])),
        (t("x5c"), C::A(vec![C::B(vec![0x30, 0x00])])),
    ]);
    made
}

#[test]
fn certificate_attestation_is_reported_as_unverified() {
    for format in CERTIFICATE_FORMATS {
        assert_eq!(
            register(&certificate_attestation(format))
                .unwrap()
                .attestation,
            Attestation::Unverified {
                format: format.into()
            }
        );
    }
}

#[test]
fn certificate_attestation_is_refused_when_unverified_attestation_is_not_accepted() {
    let mut strict = rp();
    strict.accept_unverified_attestation = false;
    // What this crate verifies still passes.
    let authenticator = Authenticator::new(Key::es256());
    for made in [
        authenticator.register(CHALLENGE),
        authenticator.register_packed(CHALLENGE),
    ] {
        strict.register(&made.response(), CHALLENGE, USER).unwrap();
    }
    for format in CERTIFICATE_FORMATS {
        assert_eq!(
            strict
                .register(&certificate_attestation(format).response(), CHALLENGE, USER)
                .unwrap_err(),
            Error::AttestationNotVerified(format.into())
        );
    }
}

#[test]
fn an_unknown_attestation_format_is_refused() {
    // Format names are exact: "None" is not "none".
    let mut made = Authenticator::new(Key::es256()).register(CHALLENGE);
    register(&made).unwrap();
    for format in ["made-up", "None", ""] {
        made.fmt = format.into();
        assert_eq!(
            register(&made).unwrap_err(),
            Error::UnknownAttestationFormat(format.into())
        );
    }
}

// Sign-ins (§7.2).

#[test]
fn the_user_handle_must_be_the_credentials_owner() {
    let mut authenticator = Authenticator::new(Key::eddsa());
    let credential = registered(&authenticator);
    for flow in [Flow::Discoverable, Flow::UserKnown] {
        let check = |response: &AuthenticationResponse| {
            rp().authenticate(response, CHALLENGE, &credential, flow)
        };
        check(&authenticator.sign_in(CHALLENGE, Some(USER))).unwrap();
        assert_eq!(
            check(&authenticator.sign_in(CHALLENGE, Some(b"user-1235"))).unwrap_err(),
            Error::UserHandle,
            "{flow:?}"
        );
    }
}

#[test]
fn a_discoverable_sign_in_must_carry_a_user_handle() {
    // Where the credential identified the user, the response must name its owner. Where the
    // relying party identified the user first, the handle may be left out.
    let mut authenticator = Authenticator::new(Key::eddsa());
    let credential = registered(&authenticator);
    authenticate(&authenticator.sign_in(CHALLENGE, Some(USER)), &credential).unwrap();
    let response = authenticator.sign_in(CHALLENGE, None);
    assert_eq!(
        authenticate(&response, &credential).unwrap_err(),
        Error::UserHandle
    );
    rp().authenticate(&response, CHALLENGE, &credential, Flow::UserKnown)
        .unwrap();
}

#[test]
fn the_signature_must_be_the_credentials() {
    // The same authenticator data and client data, signed by another key.
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    let impostor = Authenticator::new(Key::es256_other());
    let get = plain("webauthn.get");
    authenticator.counter += 1;
    let data = authenticator.auth_data(RP_ID, VALID, None);
    authenticate(
        &authenticator.assertion(&get, &data, Some(USER)),
        &credential,
    )
    .unwrap();
    assert_eq!(
        authenticate(&impostor.assertion(&get, &data, Some(USER)), &credential).unwrap_err(),
        Error::Signature
    );
}

#[test]
fn a_counter_that_does_not_go_up_is_refused() {
    // The relying party stored 5. 6 passes; 5 and 4 are refused, as errors.
    let mut authenticator = Authenticator::new(Key::es256());
    let mut credential = registered(&authenticator);
    credential.sign_count = 5;
    for (counter, result) in [
        (6, Ok(6)),
        (
            5,
            Err(Error::CounterNotIncreased {
                stored: 5,
                received: 5,
            }),
        ),
        (
            4,
            Err(Error::CounterNotIncreased {
                stored: 5,
                received: 4,
            }),
        ),
    ] {
        authenticator.counter = counter - 1;
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        assert_eq!(
            authenticate(&response, &credential).map(|a| a.sign_count),
            result
        );
    }
}

#[test]
fn a_counter_neither_side_keeps_is_not_checked() {
    // An authenticator that keeps no counter reports zero every time, and the relying party
    // has stored zero: each sign-in passes.
    let authenticator = Authenticator::new(Key::eddsa());
    let mut credential = registered(&authenticator);
    assert_eq!(credential.sign_count, 0);
    let get = plain("webauthn.get");
    for _ in 0..3 {
        let data = authenticator.auth_data(RP_ID, VALID, None);
        let assertion = authenticate(
            &authenticator.assertion(&get, &data, Some(USER)),
            &credential,
        )
        .unwrap();
        assert_eq!(assertion.sign_count, 0);
        credential.update(&assertion);
    }
}

#[test]
fn backup_eligibility_must_not_change_since_registration() {
    // Backup state may change between sign-ins; eligibility may not, either way.
    for (registered_flags, changed) in [(VALID, UP | UV), (UP | UV, UP | UV | BE)] {
        let mut authenticator = Authenticator::new(Key::es256());
        authenticator.flags = registered_flags;
        let credential = registered(&authenticator);
        let get = plain("webauthn.get");
        let state_changed = registered_flags & !BS;
        authenticate(
            &signed(&mut authenticator, &get, RP_ID, state_changed),
            &credential,
        )
        .unwrap();
        assert_eq!(
            authenticate(
                &signed(&mut authenticator, &get, RP_ID, changed),
                &credential
            )
            .unwrap_err(),
            Error::BackupEligibilityChanged
        );
    }
}

// Extensions.

fn registered_with_extensions(results: Option<serde_json::Value>) -> Credential {
    let mut response = Authenticator::new(Key::es256())
        .register(CHALLENGE)
        .response();
    response.client_extension_results = results;
    rp().register(&response, CHALLENGE, USER).unwrap()
}

#[test]
fn cred_props_rk_is_recorded() {
    use serde_json::json;
    for (results, discoverable) in [
        (Some(json!({ "credProps": { "rk": true } })), Some(true)),
        (Some(json!({ "credProps": { "rk": false } })), Some(false)),
        (Some(json!({ "credProps": {} })), None),
        (Some(json!({ "credProps": { "rk": "yes" } })), None),
        (None, None),
    ] {
        assert_eq!(
            registered_with_extensions(results).discoverable,
            discoverable
        );
    }
}

#[test]
fn prf_enabled_is_recorded() {
    use serde_json::json;
    for (results, enabled) in [
        (Some(json!({ "prf": { "enabled": true } })), Some(true)),
        (Some(json!({ "prf": { "enabled": false } })), Some(false)),
        (Some(json!({ "prf": {} })), None),
        (Some(json!({ "prf": { "enabled": 1 } })), None),
        (None, None),
    ] {
        assert_eq!(registered_with_extensions(results).prf_enabled, enabled);
    }
}

#[test]
fn prf_outputs_are_never_read() {
    // Outputs that are present, different, or not even base64url give the same credential,
    // and the stored credential holds none of them.
    use serde_json::json;
    let without = registered_with_extensions(Some(json!({ "prf": { "enabled": true } })));
    for results in [
        json!({ "first": "c2VjcmV0", "second": "b3RoZXI" }),
        json!({ "first": "c2VjcmV1" }),
        json!({ "first": "not base64url!", "second": 7 }),
        json!(null),
    ] {
        let with = registered_with_extensions(Some(
            json!({ "prf": { "enabled": true, "results": results } }),
        ));
        assert_eq!(with, without);
        let stored = serde_json::to_string(&with).unwrap();
        assert!(!stored.contains("c2VjcmV"), "{stored}");
    }
}

// The CBOR decoder (src/cbor.rs), reached through a registration's attestation object.

/// An attestation object from its members, each value already encoded.
fn attestation_object(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0xa0 | members.len() as u8];
    for (key, value) in members {
        out.extend(cbor(&t(key)));
        out.extend(value);
    }
    out
}

/// The default relying party's answer to `made` with its attestation object replaced.
fn register_object(made: &Made, object: &[u8]) -> Result<Credential, Error> {
    let mut response = made.response();
    response.response.attestation_object = base64url(object);
    rp().register(&response, CHALLENGE, USER)
}

/// An attestation object of format `none`, from `att_stmt` and `auth_data` as encoded.
fn none_object(att_stmt: Vec<u8>, auth_data: Vec<u8>) -> Vec<u8> {
    attestation_object(&[
        ("fmt", cbor(&t("none"))),
        ("attStmt", att_stmt),
        ("authData", auth_data),
    ])
}

#[test]
fn cbor_tags_are_refused() {
    // The authenticator data as a byte string, then as the same byte string under tag 24
    // (embedded CBOR).
    let made = Authenticator::new(Key::es256()).register(CHALLENGE);
    let auth_data = cbor(&C::B(made.auth_data.clone()));
    register_object(&made, &none_object(vec![0xa0], auth_data.clone())).unwrap();
    let tagged = [&[0xd8, 0x18][..], &auth_data].concat();
    assert_eq!(
        register_object(&made, &none_object(vec![0xa0], tagged)).unwrap_err(),
        Error::Cbor("tags are not allowed")
    );
}

#[test]
fn cbor_floats_are_refused() {
    // A packed self-attestation's `alg` as the integer -7, then as the half float -7.0.
    let made = Authenticator::new(Key::es256()).register_packed(CHALLENGE);
    let C::M(ref statement) = made.statement else {
        unreachable!()
    };
    let statement_with = |alg: &[u8]| {
        let mut out = vec![0xa2];
        out.extend(cbor(&t("alg")));
        out.extend(alg);
        out.extend(cbor(&t("sig")));
        out.extend(cbor(&statement[1].1));
        out
    };
    let object = |alg: &[u8]| {
        attestation_object(&[
            ("fmt", cbor(&t("packed"))),
            ("attStmt", statement_with(alg)),
            ("authData", cbor(&C::B(made.auth_data.clone()))),
        ])
    };
    assert_eq!(
        register_object(&made, &object(&cbor(&int(-7))))
            .unwrap()
            .attestation,
        Attestation::SelfAttested
    );
    assert_eq!(
        register_object(&made, &object(&[0xf9, 0xc7, 0x00])).unwrap_err(),
        Error::Cbor("only true, false and null are allowed as simple values")
    );
}

#[test]
fn cbor_numbers_must_be_in_their_shortest_form() {
    // §2.4: decoders SHOULD reject CBOR not in the CTAP2 canonical form. The key's `kty` as
    // 0x02, then as 0x18 0x02 (the same 2 in two bytes), is refused. Found by the differential
    // test: SimpleWebAuthn refuses it.
    let key = cbor(&Key::es256().cose());
    assert_eq!(key[1..3], [0x01, 0x02]);
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, VALID | AT, Some(&key));
    register(&made).unwrap();
    let long = [&key[..2], &[0x18, 0x02], &key[3..]].concat();
    made.auth_data = authenticator.auth_data(RP_ID, VALID | AT, Some(&long));
    assert_eq!(
        register(&made).unwrap_err(),
        Error::Cbor("a number is not in its shortest form")
    );
}

#[test]
fn cbor_indefinite_lengths_are_refused() {
    // The empty `none` statement as a definite map, then as an indefinite one.
    let made = Authenticator::new(Key::es256()).register(CHALLENGE);
    let auth_data = cbor(&C::B(made.auth_data.clone()));
    register_object(&made, &none_object(vec![0xa0], auth_data.clone())).unwrap();
    assert_eq!(
        register_object(&made, &none_object(vec![0xbf, 0xff], auth_data)).unwrap_err(),
        Error::Cbor("indefinite lengths are not allowed")
    );
}

#[test]
fn cbor_duplicate_map_keys_are_refused() {
    // The attestation object with a second `fmt`, which a lax decoder might read either way.
    let made = Authenticator::new(Key::es256()).register(CHALLENGE);
    let auth_data = cbor(&C::B(made.auth_data.clone()));
    let mut members = vec![
        ("fmt", cbor(&t("none"))),
        ("attStmt", vec![0xa0]),
        ("authData", auth_data),
    ];
    register_object(&made, &attestation_object(&members)).unwrap();
    members.push(("fmt", cbor(&t("packed"))));
    assert_eq!(
        register_object(&made, &attestation_object(&members)).unwrap_err(),
        Error::Cbor("a map has a key twice")
    );
}

#[test]
fn cbor_nesting_deeper_than_16_is_refused() {
    // An extension output in the authenticator data: a map (level 0) whose value is arrays
    // nested 15 deep around an integer, at level 16; then one array more.
    let authenticator = Authenticator::new(Key::es256());
    let cose = cbor(&authenticator.key.cose());
    let mut made = authenticator.register(CHALLENGE);
    let with_depth = |arrays: usize| {
        let mut data = authenticator.auth_data(RP_ID, VALID | AT | ED, Some(&cose));
        data.push(0xa1);
        data.extend(cbor(&t("x")));
        data.extend(vec![0x81; arrays]);
        data.push(0x00);
        data
    };
    made.auth_data = with_depth(15);
    register(&made).unwrap();
    made.auth_data = with_depth(16);
    assert_eq!(
        register(&made).unwrap_err(),
        Error::Cbor("nested too deeply")
    );
}

#[test]
fn cbor_lengths_are_checked_before_allocating() {
    // The `none` statement as an empty map, then as a map that claims 2^32 - 1 entries in a
    // few bytes. Allocating for the claim would need hundreds of gigabytes; it is refused
    // first.
    let made = Authenticator::new(Key::es256()).register(CHALLENGE);
    let auth_data = cbor(&C::B(made.auth_data.clone()));
    register_object(&made, &none_object(vec![0xa0], auth_data.clone())).unwrap();
    let huge = vec![0xba, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        register_object(&made, &none_object(huge, auth_data)).unwrap_err(),
        Error::Cbor("a length runs past the end of the input")
    );
}

#[test]
fn client_data_is_read_with_utf_8_decode() {
    // §7.1 step 5 and §7.2 step 9 run UTF-8 decode: a leading byte order mark is dropped and an
    // invalid byte becomes U+FFFD, so neither refuses the client data by itself.
    let bom = |json: Vec<u8>| [&b"\xEF\xBB\xBF"[..], &json].concat();
    client_data_rule(
        &rp(),
        |kind| bom(client_json(kind, "")),
        |kind| {
            bom(client_json(
                if kind == "webauthn.get" {
                    "webauthn.create"
                } else {
                    "webauthn.get"
                },
                "",
            ))
        },
        Error::ClientDataType,
    );
    // An invalid byte in a member that is not checked is harmless; in the challenge it no
    // longer matches the one issued.
    let invalid = |json: Vec<u8>, marker: &[u8]| {
        let at = json
            .windows(marker.len())
            .position(|w| w == marker)
            .unwrap();
        let mut json = json;
        json[at] = 0xff;
        json
    };
    client_data_rule(
        &rp(),
        |kind| invalid(client_json(kind, r##","note":"#ab""##), b"#"),
        |kind| {
            let json = client_json(kind, "");
            let challenge = base64url(CHALLENGE);
            let at = json
                .windows(challenge.len())
                .position(|w| w == challenge.as_bytes())
                .unwrap();
            let mut json = json;
            json[at] = 0xff;
            json
        },
        Error::Challenge,
    );
}

// Where it is stricter than the specification.

#[test]
fn a_cross_origin_ceremony_without_a_top_origin_is_refused() {
    // Even when the relying party allows a top-level origin, a cross-origin ceremony that
    // names none is refused.
    let mut framed = rp();
    framed.top_origins.push("https://shop.example".into());
    client_data_rule(
        &framed,
        |kind| {
            client_json(
                kind,
                r#","crossOrigin":true,"topOrigin":"https://shop.example""#,
            )
        },
        |kind| client_json(kind, r#","crossOrigin":true"#),
        Error::CrossOrigin,
    );
}

#[test]
fn user_verification_is_required_unless_preferred() {
    // The same unverified ceremonies: refused by default, accepted under Preferred, and
    // reported as unverified.
    let mut preferring = rp();
    preferring.user_verification = UserVerification::Preferred;
    let mut authenticator = Authenticator::new(Key::es256());
    authenticator.flags = UP | BE | BS;
    let made = authenticator.register(CHALLENGE);
    assert_eq!(register(&made).unwrap_err(), Error::UserNotVerified);
    let credential = preferring
        .register(&made.response(), CHALLENGE, USER)
        .unwrap();
    assert!(!credential.user_verified);

    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    assert_eq!(
        authenticate(&response, &credential).unwrap_err(),
        Error::UserNotVerified
    );
    let assertion = preferring
        .authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
        .unwrap();
    assert!(!assertion.user_verified);
}
