//! Known answers for ML-DSA from outside this project, through `PublicKey::from_cose` and
//! `PublicKey::verify`: Project Wycheproof's verification vectors and NIST's ACVP vectors, for
//! ML-DSA-44, ML-DSA-65 and ML-DSA-87. `tests/data/ml-dsa/README.md` names each file's source.
//!
//! A credential key verifies FIPS 204's `ML-DSA.Verify` with an empty context and nothing else
//! (RFC 9964 §4). So a vector is accepted here exactly when its source calls it valid, its
//! context is empty and it is not HashML-DSA; every other vector is refused.
#![cfg(feature = "ml-dsa")]

mod common;

use common::{akp, cbor};
use passkey_verify::{Algorithm, Error, PublicKey};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hexadecimal");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    unhex(value[name].as_str().unwrap())
}

/// The parameter set's COSE identifier, key size and algorithm.
fn set(name: &str) -> (i64, usize, Algorithm) {
    match name {
        "ML-DSA-44" => (-48, 1312, Algorithm::MlDsa44),
        "ML-DSA-65" => (-49, 1952, Algorithm::MlDsa65),
        "ML-DSA-87" => (-50, 2592, Algorithm::MlDsa87),
        other => panic!("no parameter set {other}"),
    }
}

/// What the run of a file found.
#[derive(Debug, Default, PartialEq)]
struct Found {
    verified: usize,
    refused: usize,
    /// Keys of another size than the parameter set's, refused before any signature is read.
    keys_refused: usize,
}

fn wycheproof(text: &str, name: &str) -> Found {
    let file: Value = serde_json::from_str(text).unwrap();
    assert_eq!(file["algorithm"], name);
    let (alg, size, algorithm) = set(name);
    let mut found = Found::default();
    let mut cases = 0;
    for group in file["testGroups"].as_array().unwrap() {
        let public = bytes(group, "publicKey");
        let key = PublicKey::from_cose(&cbor(&akp(alg, &public)));
        for test in group["tests"].as_array().unwrap() {
            cases += 1;
            let id = &test["tcId"];
            let Ok(key) = &key else {
                assert_ne!(public.len(), size, "tcId {id}");
                assert_eq!(
                    key.as_ref().unwrap_err(),
                    &Error::PublicKey("an ML-DSA key of another size than its parameter set's")
                );
                assert_eq!(test["result"], "invalid", "tcId {id}");
                found.keys_refused += 1;
                continue;
            };
            assert_eq!(key.algorithm(), algorithm);
            let context = test.get("ctx").map(|c| unhex(c.as_str().unwrap()));
            let valid = match test["result"].as_str().unwrap() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {id}: result {other}"),
            };
            let expected = valid && context.is_none_or(|c| c.is_empty());
            let result = key.verify(&bytes(test, "msg"), &bytes(test, "sig"));
            if expected {
                assert_eq!(result, Ok(()), "tcId {id}: {}", test["comment"]);
                found.verified += 1;
            } else {
                assert_eq!(
                    result,
                    Err(Error::Signature),
                    "tcId {id}: {}",
                    test["comment"]
                );
                found.refused += 1;
            }
        }
    }
    assert_eq!(cases, file["numberOfTests"].as_u64().unwrap() as usize);
    found
}

#[test]
fn wycheproofs_ml_dsa_44_vectors() {
    let found = wycheproof(
        include_str!("data/ml-dsa/mldsa_44_verify_test.json"),
        "ML-DSA-44",
    );
    // 180 cases: 75 valid with no context; 94 invalid, 2 valid under a context and 5 invalid
    // under one; 4 with a key of 1311 or 1313 bytes.
    assert_eq!(
        found,
        Found {
            verified: 75,
            refused: 101,
            keys_refused: 4
        }
    );
}

#[test]
fn wycheproofs_ml_dsa_65_vectors() {
    let found = wycheproof(
        include_str!("data/ml-dsa/mldsa_65_verify_test.json"),
        "ML-DSA-65",
    );
    // 210 cases: 77 valid with no context; 122 invalid, 2 valid under a context and 5 invalid
    // under one; 4 with a key of 1951 or 1953 bytes.
    assert_eq!(
        found,
        Found {
            verified: 77,
            refused: 129,
            keys_refused: 4
        }
    );
}

#[test]
fn wycheproofs_ml_dsa_87_vectors() {
    let found = wycheproof(
        include_str!("data/ml-dsa/mldsa_87_verify_test.json"),
        "ML-DSA-87",
    );
    // 241 cases: 69 valid with no context; 161 invalid, 2 valid under a context and 5 invalid
    // under one; 4 with a key of 2591 or 2593 bytes.
    assert_eq!(
        found,
        Found {
            verified: 69,
            refused: 168,
            keys_refused: 4
        }
    );
}

/// NIST's vectors for the external interface. The six signatures its generators made with pure
/// ML-DSA and an empty context verify, three of them deterministic and three hedged. Of its 90
/// verification cases none is valid as WebAuthn's: of the 18 that NIST calls valid, 9 are valid
/// under a context of their own and 9 as HashML-DSA (one of those with an empty context), and
/// they are refused with the rest.
#[test]
fn nists_vectors() {
    let file: Value = serde_json::from_str(include_str!("data/ml-dsa/nist.json")).unwrap();
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 96);
    let (mut verified, mut hedged, mut valid_elsewhere, mut refused) = (0, 0, 0, 0);
    for case in cases {
        let id = format!(
            "{} tgId {} tcId {}",
            case["source"], case["tgId"], case["tcId"]
        );
        let (alg, _, _) = set(case["parameterSet"].as_str().unwrap());
        let key = PublicKey::from_cose(&cbor(&akp(alg, &bytes(case, "pk")))).unwrap();
        let passed = case["testPassed"].as_bool().unwrap();
        let pure = case["preHash"] == "pure";
        let expected = passed && pure && case["context"] == "";
        let result = key.verify(&bytes(case, "message"), &bytes(case, "signature"));
        if expected {
            assert_eq!(result, Ok(()), "{id}");
            verified += 1;
            hedged += usize::from(case["deterministic"] == false);
        } else {
            assert_eq!(result, Err(Error::Signature), "{id}");
            refused += 1;
            valid_elsewhere += usize::from(passed);
        }
    }
    assert_eq!((verified, hedged), (6, 3));
    assert_eq!((refused, valid_elsewhere), (90, 18));
}

/// RFC 9964's own examples (appendix A, figures 3 to 8): the signature of each verifies under
/// its public key as an AKP key. The key of each COSE example, as the RFC encodes it, has the
/// labels and values this crate reads (`kty` 7, the `alg`, `pub` under -1), and is refused as
/// it stands, since it is a private key (`priv` under -2).
#[test]
fn rfc_9964s_examples() {
    let file: Value = serde_json::from_str(include_str!("data/ml-dsa/rfc9964.json")).unwrap();
    let examples = file["examples"].as_array().unwrap();
    assert_eq!(examples.len(), 6);
    let mut keys = 0;
    for example in examples {
        let figure = &example["figure"];
        let (alg, size, algorithm) = set(example["name"].as_str().unwrap());
        let public = bytes(example, "raw_public_key");
        assert_eq!(public.len(), size, "figure {figure}");
        let key = PublicKey::from_cose(&cbor(&akp(alg, &public))).unwrap();
        assert_eq!(key.algorithm(), algorithm);
        let signed = bytes(example, "raw_to_be_signed");
        let signature = bytes(example, "raw_signature");
        assert_eq!(key.verify(&signed, &signature), Ok(()), "figure {figure}");
        assert_eq!(
            key.verify(&signed[1..], &signature),
            Err(Error::Signature),
            "figure {figure}"
        );
        if example.get("key").is_some() {
            let encoded = bytes(example, "key");
            let map = passkey_verify::cbor::decode(&encoded).unwrap();
            let int = |label| map.get_int(label).and_then(|v| v.as_int());
            assert_eq!(int(1), Some(7), "figure {figure}");
            assert_eq!(int(3), Some(alg as i128), "figure {figure}");
            assert_eq!(
                map.get_int(-1).and_then(|v| v.as_bytes()),
                Some(&public[..])
            );
            assert_eq!(
                map.get_int(-2).and_then(|v| v.as_bytes()).map(<[u8]>::len),
                Some(32)
            );
            assert_eq!(
                PublicKey::from_cose(&encoded).unwrap_err(),
                Error::PublicKey("the key carries a private part"),
                "figure {figure}"
            );
            keys += 1;
        }
    }
    assert_eq!(keys, 3);
}
