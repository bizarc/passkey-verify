//! On stable Rust, with `cargo test` in `fuzz/`: every finding committed under `regressions/`
//! replayed through its target, and checks that the targets take the world's own ceremonies and
//! that the "never accepts" oracles see a forgery.

use std::fs;
use std::path::Path;

use passkey_verify::{Flow, UserVerification};
use passkey_verify_fuzz::targets::{
    self, encode_cose, kind, the_world, Change, FuzzChanges, FuzzRegistration, FuzzSignIn,
};
use passkey_verify_fuzz::world::{key_identity_of, Signed};
use passkey_verify_fuzz::{oracle, world};

type Target = fn(&[u8]);

const TARGETS: &[(&str, Target)] = &[
    ("cbor", targets::cbor),
    ("authdata", targets::authdata),
    ("cose", targets::cose),
    ("register", targets::register),
    ("authenticate", targets::authenticate),
    ("never_accepts", targets::never_accepts),
];

#[test]
fn every_committed_finding_passes_its_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
    let mut replayed = 0;
    for (name, target) in TARGETS {
        let Ok(entries) = fs::read_dir(root.join(name)) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|e| e == "md") {
                continue;
            }
            let data = fs::read(&path).expect("a finding");
            println!("{name}: {}", path.display());
            target(&data);
            replayed += 1;
        }
    }
    println!("{replayed} findings replayed");
}

#[test]
fn every_regressions_folder_names_a_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries {
        let entry = entry.expect("an entry");
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                TARGETS.iter().any(|(t, _)| *t == name),
                "no target named {name}"
            );
        }
    }
}

#[test]
fn the_world_is_what_the_targets_expect() {
    let world = the_world();
    // Our four credentials and the vectors that sign in: none-es256, packed-self-es256,
    // none-es256-topOrigin, none-es256-long-credential-id, and the seven certificate formats.
    assert_eq!(world.stored.len(), 4 + 11);
    assert_eq!(world.sign_ins.len(), 8 + 11);
    assert_eq!(world.registrations.len(), 8 + 15);
    // Distinct credentials and keys, so that a sign-in can verify against one credential only.
    for (i, a) in world.stored.iter().enumerate() {
        for b in &world.stored[i + 1..] {
            assert_ne!(
                a.credential.id, b.credential.id,
                "{} and {}",
                a.name, b.name
            );
            assert_ne!(
                key_identity_of(&a.credential.public_key),
                key_identity_of(&b.credential.public_key),
                "{} and {} share a key",
                a.name,
                b.name
            );
        }
    }
    // Every sign-in verifies, and passes the oracle.
    for s in &world.sign_ins {
        let stored = &world.stored[s.stored];
        let assertion = stored
            .rp
            .authenticate(&s.response, &s.challenge, &stored.credential, s.flow)
            .unwrap_or_else(|e| panic!("{}: {e:?}", stored.name));
        oracle::sign_in_accepted(
            world,
            &stored.rp,
            &stored.credential,
            &s.response,
            &s.challenge,
            s.flow,
            &assertion,
        );
    }
}

#[test]
fn every_target_takes_the_world_s_ceremonies() {
    let world = the_world();
    for r in &world.registrations {
        targets::register(&FuzzRegistration::of(r).encode());
    }
    for s in &world.sign_ins {
        targets::authenticate(&FuzzSignIn::of(world, s).encode());
        targets::authdata(&s.auth_data);
        targets::cbor(&world.stored[s.stored].credential.public_key);
        let message = Signed {
            key: (0, Vec::new()),
            auth_data: s.auth_data.clone(),
            client_data: s.client_data.clone(),
        }
        .message();
        targets::cose(&encode_cose(
            &world.stored[s.stored].credential.public_key,
            &s.signature,
            &message,
        ));
    }
    for ceremony in 0..(world.sign_ins.len() + world.registrations.len()) {
        targets::never_accepts(
            &FuzzChanges {
                ceremony: ceremony as u8,
                ..FuzzChanges::default()
            }
            .encode(),
        );
    }
    for (_, target) in TARGETS {
        target(&[]);
        target(&[0]);
        target(&[0xff; 64]);
    }
}

#[test]
fn the_world_s_ceremonies_reach_acceptance_through_the_targets() {
    // A target must reach acceptance, or its oracle never runs.
    let world = the_world();
    for s in &world.sign_ins {
        let fields = FuzzSignIn::of(world, s);
        assert!(targets::authenticate_accepts(&fields.encode()));
        let json = FuzzSignIn {
            flags: fields.flags | 64,
            json: serde_json::to_vec(&s.response).unwrap(),
            ..fields
        };
        assert!(targets::authenticate_accepts(&json.encode()));
    }
    // Every registration but the three algorithms this crate doesn't verify and the
    // cross-origin vector without a top origin.
    let refused = [
        "packed-es384",
        "packed-es512",
        "packed-ed448",
        "none-es256-crossOrigin",
    ];
    for r in &world.registrations {
        let fields = FuzzRegistration::of(r);
        let expected = !refused.contains(&r.name.as_str());
        assert_eq!(
            targets::register_accepts(&fields.encode()),
            expected,
            "{}",
            r.name
        );
    }
    let mut accepted = 0;
    for ceremony in 0..(world.sign_ins.len() + world.registrations.len()) {
        let unchanged = FuzzChanges {
            ceremony: ceremony as u8,
            ..FuzzChanges::default()
        };
        accepted += targets::never_accepts_accepts(&unchanged.encode()) as usize;
    }
    // Every sign-in, and the registrations that need no top origin.
    assert_eq!(
        accepted,
        world.sign_ins.len() + world.registrations.len() - 5
    );
    // Our first sign-in is discoverable, under a relying party that requires verification.
    assert_eq!(world.sign_ins[0].flow, Flow::Discoverable);
    assert_eq!(
        world.stored[0].rp.user_verification,
        UserVerification::Required
    );
}

#[test]
#[should_panic(expected = "never signed")]
fn the_sign_in_oracle_sees_a_sign_in_the_world_never_signed() {
    // A sign-in made with the credential's own key, but not one the world made: the oracle must
    // call it a forgery, as it would one the crate let through.
    let world = the_world();
    let stored = &world.stored[0];
    let key = world::Key::es256(7);
    let client = world::client_data("webauthn.get", b"forged", world::ORIGIN);
    let data = world::auth_data(world::RP_ID, world::UP | world::UV | world::BE, 9, None);
    let message = Signed {
        key: (0, Vec::new()),
        auth_data: data.clone(),
        client_data: client.clone(),
    }
    .message();
    let response = passkey_verify::AuthenticationResponse {
        id: passkey_verify::base64url(&stored.credential.id),
        raw_id: None,
        kind: "public-key".into(),
        response: passkey_verify::AssertionResponse {
            client_data_json: passkey_verify::base64url(&client),
            authenticator_data: passkey_verify::base64url(&data),
            signature: passkey_verify::base64url(&key.sign(&message)),
            user_handle: None,
        },
    };
    let assertion = stored
        .rp
        .authenticate(&response, b"forged", &stored.credential, Flow::UserKnown)
        .expect("a sign-in by the credential's own key verifies");
    oracle::sign_in_accepted(
        world,
        &stored.rp,
        &stored.credential,
        &response,
        b"forged",
        Flow::UserKnown,
        &assertion,
    );
}

#[test]
#[should_panic(expected = "never made")]
fn the_cose_oracle_sees_a_signature_the_world_never_made() {
    let world = the_world();
    let key = world::Key::eddsa(9);
    let message = b"a message the world never signed";
    targets::cose(&encode_cose(
        &world.stored[1].credential.public_key,
        &key.sign(message),
        message,
    ));
}

#[test]
fn changes_to_a_world_sign_in_are_refused() {
    // Each part flipped, each part spliced from another sign-in: none may pass the oracle, and
    // the target must not panic.
    let world = the_world();
    for ceremony in 0..world.sign_ins.len() as u8 {
        for part in 0..16 {
            for kind in [kind::FLIP, kind::SPLICE, kind::TOGGLE, kind::CUT] {
                for value in [1, 3] {
                    targets::never_accepts(
                        &FuzzChanges {
                            ceremony,
                            flags: 0,
                            counter: 0,
                            changes: vec![Change {
                                part,
                                kind,
                                at: 40,
                                value,
                            }],
                        }
                        .encode(),
                    );
                }
            }
        }
    }
}
