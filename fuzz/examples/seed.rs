//! Writes each target's starting corpus into `fuzz/corpus/<target>/`: the W3C test vectors in
//! `tests/data/` and the world's own registrations and sign-ins (`src/world.rs`), the same
//! ceremonies the crate's tests build. Run from `fuzz/`:
//!
//! ```text
//! cargo run --release --example seed
//! ```
//!
//! The corpora are not committed; this program is, so every run starts from the same seeds.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use passkey_verify::cbor;
use passkey_verify_fuzz::targets::{
    encode_cose, kind, the_world, Change, FuzzChanges, FuzzRegistration, FuzzSignIn,
};
use passkey_verify_fuzz::world::{encode, Signed};

fn put(target: &str, seeds: impl IntoIterator<Item = Vec<u8>>) {
    let dir = Path::new("corpus").join(target);
    fs::create_dir_all(&dir).expect("the corpus folder");
    let unique: BTreeSet<Vec<u8>> = seeds.into_iter().filter(|s| !s.is_empty()).collect();
    for (n, seed) in unique.iter().enumerate() {
        fs::write(dir.join(format!("seed-{n:04}")), seed).expect("a seed file");
    }
    println!("{target}: {} seeds", unique.len());
}

fn main() {
    let world = the_world();

    let objects: Vec<Vec<u8>> = world
        .registrations
        .iter()
        .map(|r| r.attestation_object())
        .collect();
    let auth_datas: Vec<Vec<u8>> = world
        .registrations
        .iter()
        .map(|r| r.auth_data.clone())
        .chain(world.sign_ins.iter().map(|s| s.auth_data.clone()))
        .collect();
    let keys: Vec<Vec<u8>> = world
        .stored
        .iter()
        .map(|s| s.credential.public_key.clone())
        .collect();

    // cbor: attestation objects, statements, keys, and an extension map.
    let extensions = encode(&cbor::Value::Map(vec![(
        cbor::Value::Text("credProtect".into()),
        cbor::Value::Unsigned(2),
    )]));
    put(
        "cbor",
        objects
            .iter()
            .cloned()
            .chain(world.registrations.iter().map(|r| r.statement.clone()))
            .chain(keys.iter().cloned())
            .chain([extensions.clone()]),
    );

    // authdata: every registration's and sign-in's, and one with extensions.
    let mut with_extensions = world.sign_ins[0].auth_data.clone();
    with_extensions[32] |= 0x80;
    with_extensions.extend(&extensions);
    put(
        "authdata",
        auth_datas.iter().cloned().chain([with_extensions]),
    );

    // cose: each stored key with each of the world's signatures it made, and the keys alone.
    let mut cose = Vec::new();
    for s in &world.sign_ins {
        let key = &world.stored[s.stored].credential.public_key;
        let message = Signed {
            key: (0, Vec::new()),
            auth_data: s.auth_data.clone(),
            client_data: s.client_data.clone(),
        }
        .message();
        cose.push(encode_cose(key, &s.signature, &message));
    }
    cose.extend(keys.iter().map(|k| encode_cose(k, &[], &[])));
    put("cose", cose);

    // register: every registration, as fields and as JSON.
    let mut register = Vec::new();
    for r in &world.registrations {
        let fields = FuzzRegistration::of(r);
        register.push(fields.encode());
        register.push(
            FuzzRegistration {
                flags: 32,
                json: serde_json::to_vec(&r.response).unwrap(),
                ..fields
            }
            .encode(),
        );
    }
    put("register", register);

    // authenticate: every sign-in, as fields and as JSON.
    let mut authenticate = Vec::new();
    for s in &world.sign_ins {
        let fields = FuzzSignIn::of(world, s);
        authenticate.push(fields.encode());
        authenticate.push(
            FuzzSignIn {
                flags: fields.flags | 64,
                json: serde_json::to_vec(&s.response).unwrap(),
                ..fields
            }
            .encode(),
        );
    }
    put("authenticate", authenticate);

    // never_accepts: every ceremony unchanged, and each with one change to each part.
    let ceremonies = world.sign_ins.len() + world.registrations.len();
    let mut never = Vec::new();
    for ceremony in 0..ceremonies {
        let base = FuzzChanges {
            ceremony: ceremony as u8,
            ..FuzzChanges::default()
        };
        never.push(base.encode());
        for part in 0..16 {
            never.push(
                FuzzChanges {
                    changes: vec![Change {
                        part,
                        kind: kind::FLIP,
                        at: 40,
                        value: 0,
                    }],
                    ..base.clone()
                }
                .encode(),
            );
        }
        never.push(
            FuzzChanges {
                changes: vec![Change {
                    part: 0,
                    kind: kind::SPLICE,
                    at: 0,
                    value: (ceremony + 1) as u8,
                }],
                ..base.clone()
            }
            .encode(),
        );
    }
    put("never_accepts", never);
}
