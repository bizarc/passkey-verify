//! ML-DSA credential keys (feature `ml-dsa`): each parameter set registers and signs in, and
//! each rule of an AKP key (RFC 9964) and of its signature (FIPS 204) has a test that breaks
//! only that rule. `tests/ml_dsa_vectors.rs` holds the known answers from outside, and
//! `tests/ml_dsa_off.rs` what a build without the feature refuses.
#![cfg(feature = "ml-dsa")]

mod common;

use common::*;
use passkey_verify::{
    Algorithm, Attestation, Credential, Error, Flow, PublicKey, RegistrationResponse, RelyingParty,
};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";

/// Each parameter set: its number, COSE identifier, algorithm, key size and signature size
/// (FIPS 204, table 2).
const SETS: [(u32, i64, Algorithm, usize, usize); 3] = [
    (44, -48, Algorithm::MlDsa44, 1312, 2420),
    (65, -49, Algorithm::MlDsa65, 1952, 3309),
    (87, -50, Algorithm::MlDsa87, 2592, 4627),
];

/// A relying party that allows ML-DSA keys beside the default three.
fn rp() -> RelyingParty {
    let mut rp = RelyingParty::new(RP_ID, ORIGIN);
    rp.algorithms.extend(Algorithm::ML_DSA);
    rp
}

fn registered(authenticator: &Authenticator) -> Credential {
    rp().register(
        &authenticator.register(CHALLENGE).response(),
        CHALLENGE,
        USER,
    )
    .unwrap()
}

/// A registration whose credential key is `key`, in place of the authenticator's own.
fn registration_with(authenticator: &Authenticator, key: &C) -> RegistrationResponse {
    let mut made = authenticator.register(CHALLENGE);
    made.auth_data = authenticator.auth_data(RP_ID, authenticator.flags | AT, Some(&cbor(key)));
    made.response()
}

fn refused_key(authenticator: &Authenticator, key: &C) -> Error {
    let error = rp()
        .register(&registration_with(authenticator, key), CHALLENGE, USER)
        .unwrap_err();
    // The same key is refused when read from a store.
    assert_eq!(PublicKey::from_cose(&cbor(key)).unwrap_err(), error);
    error
}

/// The sign-in with its signature replaced.
fn with_signature(
    mut response: passkey_verify::AuthenticationResponse,
    signature: &[u8],
) -> passkey_verify::AuthenticationResponse {
    response.response.signature = passkey_verify::base64url(signature);
    response
}

// ---- ceremonies ----

#[test]
fn each_parameter_set_registers_and_signs_in() {
    for (set, alg, algorithm, key_size, signature_size) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        assert_eq!(authenticator.key.ml_dsa_public().len(), key_size);
        let mut credential = registered(&authenticator);
        assert_eq!(credential.algorithm, algorithm);
        assert_eq!(algorithm.cose(), alg);
        assert_eq!(Algorithm::from_cose(alg), Some(algorithm));
        assert_eq!(credential.attestation, Attestation::None);
        assert_eq!(credential.public_key, cbor(&authenticator.key.cose()));

        // The credential is stored and read back, as a relying party does between ceremonies.
        let stored = serde_json::to_string(&credential).unwrap();
        assert!(stored.contains(&format!("\"algorithm\":\"MlDsa{set}\"")));
        let read: Credential = serde_json::from_str(&stored).unwrap();
        assert_eq!(read, credential);

        for count in 1..=2 {
            let response = authenticator.sign_in(CHALLENGE, Some(USER));
            let signature = passkey_verify::from_base64url(&response.response.signature).unwrap();
            assert_eq!(signature.len(), signature_size);
            let assertion = rp()
                .authenticate(&response, CHALLENGE, &read, Flow::Discoverable)
                .unwrap();
            assert_eq!(assertion.sign_count, count);
            credential.update(&assertion);
        }
    }
}

#[test]
fn each_parameter_set_registers_with_packed_self_attestation() {
    for (set, _, algorithm, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let made = authenticator.register_packed(CHALLENGE);
        let credential = rp().register(&made.response(), CHALLENGE, USER).unwrap();
        assert_eq!(credential.algorithm, algorithm);
        assert_eq!(credential.attestation, Attestation::SelfAttested);
    }
}

// ---- the relying party's list ----

/// The feature alone allows nothing: a relying party with the defaults refuses an ML-DSA key,
/// and one that allows a single parameter set refuses the other two.
#[test]
fn an_ml_dsa_key_is_refused_unless_the_relying_party_allows_its_algorithm() {
    assert_eq!(
        Algorithm::ALL,
        [Algorithm::Es256, Algorithm::EdDsa, Algorithm::Rs256]
    );
    assert_eq!(RelyingParty::new(RP_ID, ORIGIN).algorithms, Algorithm::ALL);
    for (set, alg, algorithm, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let response = authenticator.register(CHALLENGE).response();
        assert_eq!(
            RelyingParty::new(RP_ID, ORIGIN)
                .register(&response, CHALLENGE, USER)
                .unwrap_err(),
            Error::AlgorithmNotAllowed(alg)
        );
        for (_, _, allowed, _, _) in SETS {
            let mut only = RelyingParty::new(RP_ID, ORIGIN);
            only.algorithms = vec![allowed];
            let result = only.register(&response, CHALLENGE, USER);
            if allowed == algorithm {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err(), Error::AlgorithmNotAllowed(alg));
            }
        }
    }
}

// ---- the key (RFC 9964 §3 to §5) ----

#[test]
fn an_ml_dsa_key_must_be_an_akp_key() {
    for (set, alg, _, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let public = authenticator.key.ml_dsa_public();
        // OKP (1), EC2 (2), RSA (3), and no key type at all.
        for kty in [Some(1), Some(2), Some(3), Some(6), Some(8), None] {
            let mut entries = vec![(int(3), int(alg)), (int(-1), C::B(public.clone()))];
            if let Some(kty) = kty {
                entries.push((int(1), int(kty)));
            }
            assert_eq!(
                refused_key(&authenticator, &C::M(entries)),
                Error::PublicKey("ML-DSA needs an AKP key"),
                "kty {kty:?}"
            );
        }
    }
}

#[test]
fn an_akp_key_must_name_its_algorithm() {
    // RFC 9964 §3: alg is REQUIRED for all AKP keys.
    let authenticator = Authenticator::new(Key::ml_dsa(65, 7));
    let key = C::M(vec![
        (int(1), int(7)),
        (int(-1), C::B(authenticator.key.ml_dsa_public())),
    ]);
    assert_eq!(
        refused_key(&authenticator, &key),
        Error::PublicKey("no alg")
    );
}

#[test]
fn an_akp_key_of_another_algorithm_is_refused() {
    // AKP is a key type for any algorithm that names one; this crate verifies ML-DSA's three.
    let authenticator = Authenticator::new(Key::ml_dsa(65, 7));
    for alg in [-47, -51, -7, -8, -257] {
        let key = akp(alg, &authenticator.key.ml_dsa_public());
        let error = refused_key(&authenticator, &key);
        assert!(matches!(error, Error::PublicKey(_)), "alg {alg}: {error:?}");
    }
    assert_eq!(
        refused_key(&authenticator, &akp(-51, &[0; 1952])),
        Error::PublicKey("an algorithm this crate doesn't verify")
    );
}

#[test]
fn an_ml_dsa_key_with_a_private_part_is_refused() {
    // RFC 9964 §3: priv MUST NOT be present in public keys.
    for (set, alg, _, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let key = C::M(vec![
            (int(1), int(7)),
            (int(3), int(alg)),
            (int(-1), C::B(authenticator.key.ml_dsa_public())),
            (int(-2), C::B(vec![7; 32])),
        ]);
        assert_eq!(
            refused_key(&authenticator, &key),
            Error::PublicKey("the key carries a private part")
        );
    }
}

#[test]
fn an_ml_dsa_key_must_carry_its_public_key() {
    // RFC 9964 §3: pub is REQUIRED, and it is a byte string.
    for (set, alg, _, size, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let missing = C::M(vec![(int(1), int(7)), (int(3), int(alg))]);
        let text = C::M(vec![
            (int(1), int(7)),
            (int(3), int(alg)),
            (int(-1), C::T("a".repeat(size))),
        ]);
        // The public key under OKP's label for it, and none under AKP's.
        let elsewhere = C::M(vec![
            (int(1), int(7)),
            (int(3), int(alg)),
            (int(-2), C::B(authenticator.key.ml_dsa_public())),
        ]);
        assert_eq!(
            refused_key(&authenticator, &missing),
            Error::PublicKey("no pub")
        );
        assert_eq!(
            refused_key(&authenticator, &text),
            Error::PublicKey("no pub")
        );
        assert_eq!(
            refused_key(&authenticator, &elsewhere),
            Error::PublicKey("the key carries a private part")
        );
    }
}

#[test]
fn an_ml_dsa_key_must_be_the_size_of_its_parameter_set() {
    // RFC 9964 §5 and FIPS 204 table 2: 1312, 1952 and 2592 bytes. A key one byte short or
    // long, an empty one, and a key of each other parameter set under this one's identifier.
    for (set, alg, _, size, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let public = authenticator.key.ml_dsa_public();
        let mut wrong = vec![
            public[..size - 1].to_vec(),
            [&public[..], &[0]].concat(),
            vec![],
        ];
        for (other, _, _, _, _) in SETS {
            if other != set {
                wrong.push(Key::ml_dsa(other, 7).ml_dsa_public());
            }
        }
        for public in wrong {
            assert_eq!(
                refused_key(&authenticator, &akp(alg, &public)),
                Error::PublicKey("an ML-DSA key of another size than its parameter set's"),
                "ML-DSA-{set} with {} bytes",
                public.len()
            );
        }
    }
}

// ---- the signature (RFC 9964 §5, FIPS 204) ----

#[test]
fn an_ml_dsa_signature_must_be_the_credentials() {
    for (set, _, _, _, _) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let credential = registered(&authenticator);
        // The same bytes, signed by another key of the same parameter set.
        let mut impostor = Authenticator::new(Key::ml_dsa(set, 8));
        let response = impostor.sign_in(CHALLENGE, Some(USER));
        assert_eq!(
            rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable),
            Err(Error::Signature)
        );
        // The credential's own signature, over another challenge.
        let response = authenticator.sign_in(b"another-challenge-of-32-bytes!!!", Some(USER));
        assert_eq!(
            rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable),
            Err(Error::Challenge)
        );
        let mut response = authenticator.sign_in(CHALLENGE, Some(USER));
        let other = authenticator.sign_in(CHALLENGE, Some(USER));
        response.response.signature = other.response.signature;
        assert_eq!(
            rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable),
            Err(Error::Signature)
        );
    }
}

/// RFC 9964 §5: the context MUST be the empty string. A signature that is valid under any other
/// context, WebAuthn-flavoured or not, is refused.
#[test]
fn an_ml_dsa_signature_under_a_context_is_refused() {
    for (set, _, _, _, _) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let credential = registered(&authenticator);
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        let data = passkey_verify::from_base64url(&response.response.authenticator_data).unwrap();
        let client = passkey_verify::from_base64url(&response.response.client_data_json).unwrap();
        use sha2::Digest;
        let signed = [&data[..], &sha2::Sha256::digest(&client)[..]].concat();
        for context in [&b"webauthn"[..], b"\0", RP_ID.as_bytes(), &[0x61; 255]] {
            let signature = authenticator.key.ml_dsa_sign_with_context(&signed, context);
            assert_eq!(
                rp().authenticate(
                    &with_signature(response.clone(), &signature),
                    CHALLENGE,
                    &credential,
                    Flow::Discoverable
                ),
                Err(Error::Signature),
                "ML-DSA-{set}, a context of {} bytes",
                context.len()
            );
        }
        // And the same bytes signed with the empty context are the sign-in itself.
        let signature = authenticator.key.ml_dsa_sign_with_context(&signed, &[]);
        rp().authenticate(
            &with_signature(response, &signature),
            CHALLENGE,
            &credential,
            Flow::Discoverable,
        )
        .unwrap();
    }
}

/// FIPS 204 table 2: a signature has one size. One byte short, or the size of another parameter
/// set's when that is shorter, is no signature; anything longer than the key's own size is not
/// read at all.
#[test]
fn an_ml_dsa_signature_must_be_the_size_of_its_parameter_set() {
    for (set, _, _, _, size) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let credential = registered(&authenticator);
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        let signature = passkey_verify::from_base64url(&response.response.signature).unwrap();
        let check = |signature: &[u8]| {
            rp().authenticate(
                &with_signature(response.clone(), signature),
                CHALLENGE,
                &credential,
                Flow::Discoverable,
            )
        };
        assert_eq!(check(&signature[..size - 1]), Err(Error::Signature));
        assert_eq!(check(&[]), Err(Error::Signature));
        assert_eq!(
            check(&[&signature[..], &[0]].concat()),
            Err(Error::TooLarge("signature"))
        );
        for (_, _, _, _, other) in SETS {
            let padded = [&signature[..], &vec![0; 4627][..]].concat();
            let expected = match other.cmp(&size) {
                std::cmp::Ordering::Less => Err(Error::Signature),
                std::cmp::Ordering::Greater => Err(Error::TooLarge("signature")),
                std::cmp::Ordering::Equal => continue,
            };
            assert_eq!(
                check(&padded[..other]),
                expected,
                "ML-DSA-{set}, {other} bytes"
            );
        }
        assert_eq!(passkey_verify::MAX_ML_DSA_SIGNATURE, 4627);
        assert_eq!(
            check(&vec![0; 4628]),
            Err(Error::TooLarge("signature")),
            "past the largest signature read"
        );
        check(&signature).unwrap();
    }
}

/// With the feature built, a key of the default three is still held to its own limit of 1024
/// bytes: the larger limit is ML-DSA's alone.
#[test]
fn a_classical_key_keeps_its_signature_limit() {
    assert_eq!(passkey_verify::MAX_SIGNATURE, 1024);
    for key in [Key::es256(), Key::eddsa(), Key::rs256()] {
        let mut authenticator = Authenticator::new(key);
        let credential = registered(&authenticator);
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        for (size, expected) in [
            (1024, Error::Signature),
            (1025, Error::TooLarge("signature")),
            (2420, Error::TooLarge("signature")),
            (4627, Error::TooLarge("signature")),
            (4628, Error::TooLarge("signature")),
        ] {
            assert_eq!(
                rp().authenticate(
                    &with_signature(response.clone(), &vec![0x30; size]),
                    CHALLENGE,
                    &credential,
                    Flow::Discoverable
                ),
                Err(expected),
                "{size} bytes"
            );
        }
    }
}

/// A signature of one parameter set is no signature under a key of another, and no ML-DSA
/// signature is one under a key of the default three, nor the other way round.
#[test]
fn a_signature_of_another_algorithm_is_refused() {
    let keys = || {
        vec![
            Key::es256(),
            Key::eddsa(),
            Key::rs256(),
            Key::ml_dsa(44, 7),
            Key::ml_dsa(65, 7),
            Key::ml_dsa(87, 7),
        ]
    };
    for (i, key) in keys().into_iter().enumerate() {
        let authenticator = Authenticator::new(key);
        let credential = registered(&authenticator);
        for (j, other) in keys().into_iter().enumerate() {
            if i == j {
                continue;
            }
            let mut other = Authenticator::new(other);
            let response = other.sign_in(CHALLENGE, Some(USER));
            let result = rp().authenticate(&response, CHALLENGE, &credential, Flow::Discoverable);
            assert!(
                matches!(
                    result,
                    Err(Error::Signature) | Err(Error::TooLarge("signature"))
                ),
                "key {i}, signature {j}: {result:?}"
            );
        }
    }
}

/// Every single bit of a signature matters: 64 bits spread over each signature, changed one at
/// a time, and the last bit of each of its three parts (the challenge hash, `z` and the hints).
#[test]
fn an_ml_dsa_signature_with_one_bit_changed_is_refused() {
    for (set, _, _, _, size) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let credential = registered(&authenticator);
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        let signature = passkey_verify::from_base64url(&response.response.signature).unwrap();
        let mut bits: Vec<usize> = (0..64).map(|i| i * (size * 8 - 1) / 63).collect();
        bits.extend([0, 7, 8 * 32, size * 8 - 1]);
        for bit in bits {
            let mut changed = signature.clone();
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(
                rp().authenticate(
                    &with_signature(response.clone(), &changed),
                    CHALLENGE,
                    &credential,
                    Flow::Discoverable
                ),
                Err(Error::Signature),
                "ML-DSA-{set}, bit {bit}"
            );
        }
    }
}

/// Random single changes to a signed sign-in (a flipped bit, a changed, cut or added byte, in
/// the signature, the authenticator data or the client data): nothing panics, and none that
/// changes what was sent still verifies.
#[test]
fn no_changed_ml_dsa_sign_in_verifies() {
    for (set, _, _, _, _) in SETS {
        let mut authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let credential = registered(&authenticator);
        let response = authenticator.sign_in(CHALLENGE, Some(USER));
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ set as u64);
        for round in 0..300 {
            let mut changed = response.clone();
            let field = match round % 3 {
                0 => &mut changed.response.signature,
                1 => &mut changed.response.authenticator_data,
                _ => &mut changed.response.client_data_json,
            };
            let before = passkey_verify::from_base64url(field).unwrap();
            let after = rng.mutate(&before);
            if after == before {
                continue;
            }
            *field = passkey_verify::base64url(&after);
            let result = rp().authenticate(&changed, CHALLENGE, &credential, Flow::Discoverable);
            assert!(result.is_err(), "ML-DSA-{set}, round {round}");
        }
    }
}

// ---- packed self-attestation ----

#[test]
fn ml_dsa_self_attestation_must_name_the_credentials_algorithm() {
    for (set, alg, _, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let made = authenticator.register_packed(CHALLENGE);
        for other in [-48, -49, -50, -7, -8, -257] {
            if other == alg {
                continue;
            }
            let mut changed = made.clone();
            let C::M(statement) = &mut changed.statement else {
                unreachable!()
            };
            statement[0] = (t("alg"), int(other));
            assert_eq!(
                rp().register(&changed.response(), CHALLENGE, USER),
                Err(Error::AttestationStatement("alg is not the credential's"))
            );
        }
    }
}

#[test]
fn ml_dsa_self_attestation_must_be_signed_over_this_registration() {
    for (set, _, _, _, _) in SETS {
        let authenticator = Authenticator::new(Key::ml_dsa(set, 7));
        let made = authenticator.register_packed(CHALLENGE);
        // The statement of a registration for another challenge, by the same key.
        let mut changed = made.clone();
        changed.statement = authenticator
            .register_packed(b"another-challenge-of-32-bytes!!!")
            .statement;
        assert_eq!(
            rp().register(&changed.response(), CHALLENGE, USER),
            Err(Error::AttestationStatement(
                "the self-attestation signature doesn't verify"
            ))
        );
        // The statement of another key of the same parameter set.
        let mut changed = made.clone();
        changed.statement = Authenticator::new(Key::ml_dsa(set, 8))
            .register_packed(CHALLENGE)
            .statement;
        assert_eq!(
            rp().register(&changed.response(), CHALLENGE, USER),
            Err(Error::AttestationStatement(
                "the self-attestation signature doesn't verify"
            ))
        );
    }
}
