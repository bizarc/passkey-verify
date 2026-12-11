//! Registration (§7.1) and authentication (§7.2), with a software authenticator: each check is
//! shown to pass on a good response and to refuse a response that breaks it.

mod common;

use common::*;
use passkey_verify::{
    base64url, Algorithm, Attestation, Credential, Error, Flow, RelyingParty, UserVerification,
};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";

fn rp() -> RelyingParty {
    RelyingParty::new(RP_ID, ORIGIN)
}

fn keys() -> Vec<Key> {
    vec![Key::es256(), Key::eddsa(), Key::rs256()]
}

fn registered(authenticator: &Authenticator) -> Credential {
    rp().register(
        &authenticator.register(CHALLENGE).response(),
        CHALLENGE,
        USER,
    )
    .unwrap()
}

fn refused(made: &Made) -> Error {
    rp().register(&made.response(), CHALLENGE, USER)
        .unwrap_err()
}

#[test]
fn each_algorithm_registers_and_signs_in() {
    for key in keys() {
        let alg = key.alg();
        let mut authenticator = Authenticator::new(key);
        let mut credential = registered(&authenticator);
        assert_eq!(credential.algorithm.cose(), alg);
        assert_eq!(credential.id, authenticator.id);
        assert_eq!(credential.user_handle, USER);
        assert_eq!(credential.aaguid, AAGUID);
        assert!(credential.backup_eligible && credential.backup_state && credential.user_verified);
        assert_eq!(credential.attestation, Attestation::None);
        assert_eq!(credential.transports, ["internal", "hybrid"]);
        assert_eq!(credential.discoverable, Some(true));
        assert_eq!(credential.prf_enabled, Some(true));

        for round in 1..=3 {
            let response = authenticator.sign_in(CHALLENGE, Some(USER));
            let assertion = rp()
                .authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
                .unwrap();
            assert_eq!(assertion.sign_count, round);
            credential.update(&assertion);
        }
    }
}

#[test]
fn a_stored_credential_round_trips_through_json() {
    let credential = registered(&Authenticator::new(Key::es256()));
    let json = serde_json::to_string(&credential).unwrap();
    assert!(json.contains(&format!("\"id\":\"{}\"", base64url(&credential.id))));
    let back: Credential = serde_json::from_str(&json).unwrap();
    assert_eq!(back, credential);
}

#[test]
fn the_response_parses_from_browser_json() {
    let made = Authenticator::new(Key::eddsa()).register(CHALLENGE);
    let json = serde_json::to_string(&made.response()).unwrap();
    let response = serde_json::from_str(&json).unwrap();
    assert!(rp().register(&response, CHALLENGE, USER).is_ok());
}

// §7.1 steps 7–10 and §7.2 steps 11–14: the client data.

#[test]
fn the_client_data_must_be_for_this_ceremony_challenge_and_origin() {
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    made.client_data = client_data("webauthn.get", CHALLENGE, ORIGIN);
    assert_eq!(refused(&made), Error::ClientDataType);

    made.client_data = client_data("webauthn.create", b"another challenge", ORIGIN);
    assert_eq!(refused(&made), Error::Challenge);

    made.client_data = client_data("webauthn.create", CHALLENGE, "https://evil.example");
    assert!(matches!(refused(&made), Error::Origin(o) if o == "https://evil.example"));

    made.client_data = b"[1, 2]".to_vec();
    assert_eq!(refused(&made), Error::ClientDataJson);
}

#[test]
fn cross_origin_frames_are_refused_unless_their_top_origin_is_allowed() {
    let authenticator = Authenticator::new(Key::es256());
    let mut made = authenticator.register(CHALLENGE);
    let challenge = base64url(CHALLENGE);
    let framed = |extra: &str| {
        format!(
            r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{ORIGIN}"{extra}}}"#
        )
        .into_bytes()
    };

    made.client_data = framed(r#","crossOrigin":true"#);
    assert_eq!(refused(&made), Error::CrossOrigin);
    made.client_data = framed(r#","crossOrigin":true,"topOrigin":"https://shop.example""#);
    assert_eq!(refused(&made), Error::CrossOrigin);
    made.client_data = framed(r#","topOrigin":"https://shop.example""#);
    assert_eq!(refused(&made), Error::CrossOrigin);

    let mut allowing = rp();
    allowing.top_origins.push("https://shop.example".into());
    made.client_data = framed(r#","crossOrigin":true,"topOrigin":"https://shop.example""#);
    assert!(allowing.register(&made.response(), CHALLENGE, USER).is_ok());
    made.client_data = framed("");
    assert!(allowing.register(&made.response(), CHALLENGE, USER).is_ok());
}

// §7.1 steps 13–17: the authenticator data.

#[test]
fn the_authenticator_data_must_be_for_this_relying_party_with_the_user_present_and_verified() {
    let authenticator = Authenticator::new(Key::es256());
    let cose = cbor(&authenticator.key.cose());
    let mut made = authenticator.register(CHALLENGE);

    made.auth_data = authenticator.auth_data("evil.example", UP | UV | AT, Some(&cose));
    assert_eq!(refused(&made), Error::RpIdHash);

    made.auth_data = authenticator.auth_data(RP_ID, UV | AT, Some(&cose));
    assert_eq!(refused(&made), Error::UserNotPresent);

    made.auth_data = authenticator.auth_data(RP_ID, UP | AT, Some(&cose));
    assert_eq!(refused(&made), Error::UserNotVerified);
    let mut preferring = rp();
    preferring.user_verification = UserVerification::Preferred;
    let credential = preferring
        .register(&made.response(), CHALLENGE, USER)
        .unwrap();
    assert!(!credential.user_verified);

    made.auth_data = authenticator.auth_data(RP_ID, UP | UV | BS | AT, Some(&cose));
    assert_eq!(refused(&made), Error::BackupFlags);

    made.auth_data = authenticator.auth_data(RP_ID, UP | UV, None);
    assert_eq!(refused(&made), Error::NoCredentialData);
}

#[test]
fn nothing_may_follow_what_the_flags_announce() {
    let authenticator = Authenticator::new(Key::es256());
    let cose = cbor(&authenticator.key.cose());
    let mut made = authenticator.register(CHALLENGE);

    let mut data = authenticator.auth_data(RP_ID, UP | UV | AT, Some(&cose));
    data.push(0);
    made.auth_data = data;
    assert!(matches!(refused(&made), Error::AuthenticatorData(_)));

    // With ED, an extension map may follow, and nothing after it.
    let mut data = authenticator.auth_data(RP_ID, UP | UV | AT | ED, Some(&cose));
    data.extend(cbor(&C::M(vec![(t("credProtect"), int(2))])));
    made.auth_data = data.clone();
    assert!(rp().register(&made.response(), CHALLENGE, USER).is_ok());
    data.push(0);
    made.auth_data = data;
    assert!(matches!(refused(&made), Error::AuthenticatorData(_)));

    // ED with no extensions after it.
    made.auth_data = authenticator.auth_data(RP_ID, UP | UV | AT | ED, Some(&cose));
    assert!(matches!(refused(&made), Error::Cbor(_)));

    // A cut-short credential ID.
    let mut data = authenticator.auth_data(RP_ID, UP | UV | AT, Some(&cose));
    data.truncate(37 + 18 + 10);
    made.auth_data = data;
    assert!(matches!(refused(&made), Error::AuthenticatorData(_)));
}

#[test]
fn the_credential_id_must_match_and_be_at_most_1023_bytes() {
    let mut authenticator = Authenticator::new(Key::es256());
    let mut response = authenticator.register(CHALLENGE).response();
    response.id = base64url(b"another id");
    assert_eq!(
        rp().register(&response, CHALLENGE, USER).unwrap_err(),
        Error::CredentialId
    );

    let mut response = authenticator.register(CHALLENGE).response();
    response.raw_id = Some(base64url(b"another id"));
    assert_eq!(
        rp().register(&response, CHALLENGE, USER).unwrap_err(),
        Error::CredentialId
    );

    let mut response = authenticator.register(CHALLENGE).response();
    response.raw_id = None;
    assert!(rp().register(&response, CHALLENGE, USER).is_ok());

    authenticator.id = vec![1; 1023];
    assert!(rp()
        .register(
            &authenticator.register(CHALLENGE).response(),
            CHALLENGE,
            USER
        )
        .is_ok());
    authenticator.id = vec![1; 1024];
    assert_eq!(
        refused(&authenticator.register(CHALLENGE)),
        Error::CredentialIdTooLong
    );
}

// §7.1 steps 18–19: the credential's algorithm and key.

#[test]
fn only_allowed_algorithms_register() {
    let mut only_es256 = rp();
    only_es256.algorithms = vec![Algorithm::Es256];
    let made = Authenticator::new(Key::eddsa()).register(CHALLENGE);
    assert_eq!(
        only_es256
            .register(&made.response(), CHALLENGE, USER)
            .unwrap_err(),
        Error::AlgorithmNotAllowed(-8)
    );
}

#[test]
fn malformed_or_private_keys_are_refused() {
    let authenticator = Authenticator::new(Key::es256());
    let C::M(mut entries) = authenticator.key.cose() else {
        unreachable!()
    };
    let mut made = authenticator.register(CHALLENGE);
    let with_key = |entries: Vec<(C, C)>| {
        authenticator.auth_data(RP_ID, UP | UV | AT, Some(&cbor(&C::M(entries))))
    };

    let mut private = entries.clone();
    private.push((int(-4), C::B(vec![7; 32])));
    made.auth_data = with_key(private);
    assert!(matches!(refused(&made), Error::PublicKey(_)));

    let mut wrong_curve = entries.clone();
    wrong_curve[2] = (int(-1), int(2));
    made.auth_data = with_key(wrong_curve);
    assert!(matches!(refused(&made), Error::PublicKey(_)));

    // A point that is not on the curve.
    entries[4] = (int(-3), C::B(vec![1; 32]));
    made.auth_data = with_key(entries);
    assert!(matches!(refused(&made), Error::PublicKey(_)));

    // An RSA modulus of 1024 bits.
    made.auth_data = with_key(vec![
        (int(1), int(3)),
        (int(3), int(-257)),
        (int(-1), C::B(vec![0xc3; 128])),
        (int(-2), C::B(vec![1, 0, 1])),
    ]);
    assert!(matches!(refused(&made), Error::PublicKey(_)));

    // An algorithm this crate doesn't verify (ES384).
    made.auth_data = with_key(vec![(int(1), int(2)), (int(3), int(-35))]);
    assert!(matches!(refused(&made), Error::PublicKey(_)));
}

// §7.1 steps 20–24: the attestation statement.

#[test]
fn packed_self_attestation_is_verified() {
    for key in keys() {
        let authenticator = Authenticator::new(key);
        let made = authenticator.register_packed(CHALLENGE);
        let credential = rp().register(&made.response(), CHALLENGE, USER).unwrap();
        assert_eq!(credential.attestation, Attestation::SelfAttested);

        let mut wrong_alg = made.clone();
        let C::M(ref mut statement) = wrong_alg.statement else {
            unreachable!()
        };
        statement[0].1 = int(-36);
        assert!(matches!(
            refused(&wrong_alg),
            Error::AttestationStatement(_)
        ));

        // Signed over other client data.
        let mut resigned = made.clone();
        resigned.client_data = client_data("webauthn.create", b"other", ORIGIN);
        authenticator.self_attest(&mut resigned);
        resigned.client_data = made.client_data.clone();
        assert!(matches!(refused(&resigned), Error::AttestationStatement(_)));
    }
}

#[test]
fn certificate_attestation_is_reported_or_refused() {
    let mut made = Authenticator::new(Key::es256()).register(CHALLENGE);
    made.fmt = "packed".into();
    made.statement = C::M(vec![
        (t("alg"), int(-7)),
        (t("sig"), C::B(vec![0; 70])),
        (t("x5c"), C::A(vec![C::B(vec![0x30, 0x00])])),
    ]);
    let credential = rp().register(&made.response(), CHALLENGE, USER).unwrap();
    assert_eq!(
        credential.attestation,
        Attestation::Unverified {
            format: "packed".into()
        }
    );

    let mut strict = rp();
    strict.accept_unverified_attestation = false;
    assert_eq!(
        strict
            .register(&made.response(), CHALLENGE, USER)
            .unwrap_err(),
        Error::AttestationNotVerified("packed".into())
    );

    made.fmt = "made-up".into();
    assert_eq!(
        refused(&made),
        Error::UnknownAttestationFormat("made-up".into())
    );

    made.fmt = "none".into();
    assert!(matches!(refused(&made), Error::AttestationStatement(_)));
}

// §7.2: sign-ins.

#[test]
fn a_sign_in_must_be_signed_by_the_credential_over_this_challenge_and_origin() {
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    let check = |response| rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable);

    let response = authenticator.sign_in(b"another challenge", Some(USER));
    assert_eq!(check(response).unwrap_err(), Error::Challenge);

    authenticator.counter += 1;
    let data = authenticator.auth_data(RP_ID, UP | UV | BE, None);
    let create = client_data("webauthn.create", CHALLENGE, ORIGIN);
    assert_eq!(
        check(authenticator.assertion(&create, &data, Some(USER))).unwrap_err(),
        Error::ClientDataType
    );

    let elsewhere = client_data("webauthn.get", CHALLENGE, "https://evil.example");
    assert!(matches!(
        check(authenticator.assertion(&elsewhere, &data, Some(USER))).unwrap_err(),
        Error::Origin(_)
    ));

    let other_site = authenticator.auth_data("evil.example", UP | UV | BE, None);
    let get = client_data("webauthn.get", CHALLENGE, ORIGIN);
    assert_eq!(
        check(authenticator.assertion(&get, &other_site, Some(USER))).unwrap_err(),
        Error::RpIdHash
    );

    let unverified = authenticator.auth_data(RP_ID, UP | BE, None);
    assert_eq!(
        check(authenticator.assertion(&get, &unverified, Some(USER))).unwrap_err(),
        Error::UserNotVerified
    );

    // Another key's signature.
    let impostor = Authenticator {
        key: Key::es256_other(),
        ..Authenticator::new(Key::es256())
    };
    let mut response = impostor.assertion(&get, &data, Some(USER));
    response.id = base64url(&authenticator.id);
    assert_eq!(check(response).unwrap_err(), Error::Signature);

    // A signature that is not DER.
    let mut response = authenticator.assertion(&get, &data, Some(USER));
    response.response.signature = base64url(&[0x30; 64]);
    assert_eq!(check(response).unwrap_err(), Error::Signature);

    assert!(check(authenticator.assertion(&get, &data, Some(USER))).is_ok());
}

#[test]
fn the_user_handle_must_name_the_owner() {
    let mut authenticator = Authenticator::new(Key::eddsa());
    let credential = registered(&authenticator);
    let rp = rp();

    let response = authenticator.sign_in(CHALLENGE, Some(b"someone-else"));
    assert_eq!(
        rp.authenticate(&response, CHALLENGE, &credential, Flow::UserKnown)
            .unwrap_err(),
        Error::UserHandle
    );

    let response = authenticator.sign_in(CHALLENGE, None);
    assert_eq!(
        rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::UserHandle
    );
    assert!(rp
        .authenticate(&response, CHALLENGE, &credential, Flow::UserKnown)
        .is_ok());
}

#[test]
fn the_credential_id_must_be_the_stored_credentials() {
    let mut authenticator = Authenticator::new(Key::eddsa());
    let credential = registered(&authenticator);
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.id = base64url(b"another credential");
    assert_eq!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::CredentialId
    );
}

#[test]
fn the_counter_must_go_up_when_either_side_keeps_one() {
    let mut authenticator = Authenticator::new(Key::es256());
    let mut credential = registered(&authenticator);
    let rp = rp();

    authenticator.counter = 5;
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    credential.update(
        &rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap(),
    );
    assert_eq!(credential.sign_count, 6);

    authenticator.counter = 5;
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    assert_eq!(
        rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::CounterNotIncreased {
            stored: 6,
            received: 6
        }
    );

    // An authenticator that keeps no counter (always zero) is fine.
    let mut synced = Authenticator::new(Key::eddsa());
    let credential = registered(&synced);
    for _ in 0..3 {
        synced.counter = 0;
        let get = client_data("webauthn.get", CHALLENGE, ORIGIN);
        let data = synced.auth_data(RP_ID, synced.flags, None);
        let response = synced.assertion(&get, &data, Some(USER));
        assert_eq!(
            rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
                .unwrap()
                .sign_count,
            0
        );
    }
}

#[test]
fn backup_eligibility_cannot_change_and_backup_state_is_tracked() {
    let mut authenticator = Authenticator::new(Key::es256());
    let mut credential = registered(&authenticator);
    let rp = rp();

    authenticator.flags = UP | UV | BE;
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    credential.update(
        &rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap(),
    );
    assert!(!credential.backup_state);

    authenticator.flags = UP | UV;
    let response = authenticator.sign_in(CHALLENGE, Some(USER));
    assert_eq!(
        rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::BackupEligibilityChanged
    );
}

#[test]
fn a_sign_in_carries_no_new_credential() {
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    authenticator.counter += 1;
    let data = authenticator.auth_data(
        RP_ID,
        UP | UV | BE | BS | AT,
        Some(&cbor(&authenticator.key.cose())),
    );
    let get = client_data("webauthn.get", CHALLENGE, ORIGIN);
    let response = authenticator.assertion(&get, &data, Some(USER));
    assert!(matches!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::AuthenticatorData(_)
    ));
}

#[test]
fn oversized_fields_are_refused_before_decoding() {
    let mut authenticator = Authenticator::new(Key::es256());
    let credential = registered(&authenticator);
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.response.client_data_json = "A".repeat(passkey_verify::MAX_CLIENT_DATA * 2);
    assert!(matches!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::TooLarge(_)
    ));
    let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
    response.response.signature = "not base64!".into();
    assert!(matches!(
        rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
            .unwrap_err(),
        Error::Base64(_)
    ));
}
