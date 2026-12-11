//! Fuzz-style tests on stable Rust: thousands of random single changes to valid responses.
//! Nothing may panic, and no change to a signed sign-in may still verify.

mod common;

use common::*;
use passkey_verify::{base64url, cbor, AuthenticatorData, Flow, PublicKey, RelyingParty};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";
const ROUNDS: usize = 3000;

#[test]
fn a_changed_sign_in_never_verifies() {
    let rp = RelyingParty::new(RP_ID, ORIGIN);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for key in [Key::es256(), Key::eddsa(), Key::rs256()] {
        let mut authenticator = Authenticator::new(key);
        let credential = rp
            .register(
                &authenticator.register(CHALLENGE).response(),
                CHALLENGE,
                USER,
            )
            .unwrap();
        let good = authenticator.sign_in(CHALLENGE, Some(USER));
        assert!(rp
            .authenticate(&good, CHALLENGE, &credential, Flow::Discoverable)
            .is_ok());
        let parts = [
            passkey_verify::from_base64url(&good.response.client_data_json).unwrap(),
            passkey_verify::from_base64url(&good.response.authenticator_data).unwrap(),
            passkey_verify::from_base64url(&good.response.signature).unwrap(),
        ];
        for _ in 0..ROUNDS {
            let which = rng.below(3);
            let changed = rng.mutate(&parts[which]);
            if changed == parts[which] {
                continue;
            }
            let mut response = good.clone();
            let field = match which {
                0 => &mut response.response.client_data_json,
                1 => &mut response.response.authenticator_data,
                _ => &mut response.response.signature,
            };
            *field = base64url(&changed);
            assert!(
                rp.authenticate(&response, CHALLENGE, &credential, Flow::Discoverable)
                    .is_err(),
                "a change to part {which} still verified: {changed:02x?}"
            );
        }
    }
}

#[test]
fn changed_registrations_never_panic() {
    let rp = RelyingParty::new(RP_ID, ORIGIN);
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for key in [Key::es256(), Key::eddsa(), Key::rs256()] {
        let authenticator = Authenticator::new(key);
        for made in [
            authenticator.register(CHALLENGE),
            authenticator.register_packed(CHALLENGE),
        ] {
            let good = made.response();
            let object = passkey_verify::from_base64url(&good.response.attestation_object).unwrap();
            for _ in 0..ROUNDS {
                let mut response = good.clone();
                if rng.below(2) == 0 {
                    response.response.attestation_object = base64url(&rng.mutate(&object));
                } else {
                    response.response.client_data_json = base64url(&rng.mutate(&made.client_data));
                }
                let _ = rp.register(&response, CHALLENGE, USER);
            }
            // A packed self-attestation signs the authenticator data: changing it must fail.
            if made.fmt == "packed" {
                for _ in 0..ROUNDS / 10 {
                    let mut changed = made.clone();
                    changed.auth_data = rng.mutate(&made.auth_data);
                    if changed.auth_data != made.auth_data {
                        assert!(rp.register(&changed.response(), CHALLENGE, USER).is_err());
                    }
                }
            }
        }
    }
}

#[test]
fn random_bytes_never_panic_the_parsers() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    for _ in 0..20_000 {
        let len = rng.below(96);
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = cbor::decode(&bytes);
        let _ = PublicKey::from_cose(&bytes);
        let mut data = vec![0u8; 32];
        data.push(rng.next() as u8);
        data.extend(&bytes);
        let _ = AuthenticatorData::parse(&data);
    }
}
