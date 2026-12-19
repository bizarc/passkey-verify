//! The world the targets start from: credentials registered with real ES256, EdDSA and RS256
//! keys, the sign-ins and self-attested registrations they signed, and the W3C test vectors.
//! Everything the world's keys (and the vectors' keys) signed is listed in [`World::signed`], so
//! a target can tell a genuine signature from a forgery.
//!
//! The software authenticator follows `../tests/common/mod.rs`.

use passkey_verify::cbor::{self, Value};
use passkey_verify::{
    base64url, AssertionResponse, AttestationResponse, AuthenticationResponse, AuthenticatorData,
    Credential, Flow, RegistrationResponse, RelyingParty, UserVerification,
};
use serde_json::json;
use sha2::{Digest, Sha256};

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";
/// The relying party of the W3C test vectors.
pub const VECTOR_RP_ID: &str = "example.org";
pub const VECTOR_ORIGIN: &str = "https://example.org";
pub const AAGUID: [u8; 16] = *b"test-authentictr";

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;

const VECTORS: &str = include_str!("../../tests/data/w3c-test-vectors.json");
const RSA_KEY: &str = include_str!("../../tests/data/rsa2048-test-only.pem");

/// CBOR in its shortest form.
pub fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn head(out: &mut Vec<u8>, major: u8, n: u64) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(m | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

fn encode_into(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Unsigned(n) => head(out, 0, *n),
        Value::Negative(n) => head(out, 1, *n),
        Value::Bytes(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        Value::Text(t) => {
            head(out, 3, t.len() as u64);
            out.extend(t.as_bytes());
        }
        Value::Array(items) => {
            head(out, 4, items.len() as u64);
            items.iter().for_each(|i| encode_into(i, out));
        }
        Value::Map(entries) => {
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode_into(k, out);
                encode_into(v, out);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
}

pub fn int(n: i64) -> Value {
    if n >= 0 {
        Value::Unsigned(n as u64)
    } else {
        Value::Negative((-1 - n) as u64)
    }
}

pub fn text(s: &str) -> Value {
    Value::Text(s.to_string())
}

/// An attestation object, with its statement as raw CBOR so that a target can damage it.
pub fn attestation_object(fmt: &[u8], statement: &[u8], auth_data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xa3];
    encode_into(&text("fmt"), &mut out);
    head(&mut out, 3, fmt.len() as u64);
    out.extend(fmt);
    encode_into(&text("attStmt"), &mut out);
    out.extend(statement);
    encode_into(&text("authData"), &mut out);
    encode_into(&Value::Bytes(auth_data.to_vec()), &mut out);
    out
}

/// What identifies a public key, whatever its COSE encoding: the algorithm and the key
/// material (an RSA modulus and exponent without leading zero bytes, as the verifier reads them).
pub fn key_identity(key: &Value) -> Option<(i128, Vec<u8>)> {
    let alg = key.get_int(3)?.as_int()?;
    let get = |label| key.get_int(label).and_then(Value::as_bytes);
    let trim = |b: &[u8]| {
        b.iter()
            .skip_while(|&&x| x == 0)
            .copied()
            .collect::<Vec<u8>>()
    };
    let material = match alg {
        -7 => [get(-2)?, get(-3)?].concat(),
        -8 => get(-2)?.to_vec(),
        -257 => {
            let n = trim(get(-1)?);
            let e = trim(get(-2)?);
            [&(n.len() as u32).to_be_bytes()[..], &n, &e].concat()
        }
        _ => return None,
    };
    Some((alg, material))
}

/// [`key_identity`] of a COSE key's encoding.
pub fn key_identity_of(cose: &[u8]) -> Option<(i128, Vec<u8>)> {
    key_identity(&cbor::decode(cose).ok()?)
}

pub enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    Rs256(Box<rsa::PrivateKey>),
}

impl Key {
    pub fn es256(seed: u8) -> Self {
        Key::Es256(p256::ecdsa::SigningKey::from_bytes(&[seed; 32].into()).unwrap())
    }

    pub fn eddsa(seed: u8) -> Self {
        Key::EdDsa(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    pub fn rs256() -> Self {
        use rsa::pkcs8::DecodePrivateKey;
        Key::Rs256(Box::new(rsa::PrivateKey::from_pkcs8_pem(RSA_KEY).unwrap()))
    }

    pub fn alg(&self) -> i64 {
        match self {
            Key::Es256(_) => -7,
            Key::EdDsa(_) => -8,
            Key::Rs256(_) => -257,
        }
    }

    pub fn cose(&self) -> Value {
        match self {
            Key::Es256(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                Value::Map(vec![
                    (int(1), int(2)),
                    (int(3), int(-7)),
                    (int(-1), int(1)),
                    (int(-2), Value::Bytes(point.x().unwrap().to_vec())),
                    (int(-3), Value::Bytes(point.y().unwrap().to_vec())),
                ])
            }
            Key::EdDsa(k) => Value::Map(vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (int(-2), Value::Bytes(k.verifying_key().to_bytes().to_vec())),
            ]),
            Key::Rs256(k) => {
                use rsa::traits::PublicKeyParts;
                Value::Map(vec![
                    (int(1), int(3)),
                    (int(3), int(-257)),
                    (
                        int(-1),
                        Value::Bytes(k.n().as_ref().to_be_bytes_trimmed_vartime().to_vec()),
                    ),
                    (
                        int(-2),
                        Value::Bytes(k.e().to_be_bytes_trimmed_vartime().to_vec()),
                    ),
                ])
            }
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Key::Es256(k) => {
                use p256::ecdsa::signature::Signer;
                let sig: p256::ecdsa::Signature = k.sign(message);
                sig.to_der().as_bytes().to_vec()
            }
            Key::EdDsa(k) => {
                use ed25519_dalek::Signer;
                k.sign(message).to_bytes().to_vec()
            }
            Key::Rs256(k) => {
                use rsa::signature::{SignatureEncoding, Signer};
                let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new((**k).clone());
                signer.sign(message).to_vec()
            }
        }
    }
}

pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        base64url(challenge)
    )
    .into_bytes()
}

pub fn auth_data(
    rp_id: &str,
    flags: u8,
    counter: u32,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend(counter.to_be_bytes());
    if let Some((id, cose)) = attested {
        out.extend(AAGUID);
        out.extend((id.len() as u16).to_be_bytes());
        out.extend(id);
        out.extend(cose);
    }
    out
}

/// What a key signed: authenticator data and the client data whose hash follows it.
#[derive(Debug, Clone)]
pub struct Signed {
    pub key: (i128, Vec<u8>),
    pub auth_data: Vec<u8>,
    pub client_data: Vec<u8>,
}

impl Signed {
    pub fn message(&self) -> Vec<u8> {
        [&self.auth_data[..], &Sha256::digest(&self.client_data)[..]].concat()
    }
}

/// A registered credential and the relying party it is registered with.
pub struct Stored {
    pub name: String,
    pub rp: RelyingParty,
    pub credential: Credential,
}

/// A genuine sign-in for a stored credential.
#[derive(Clone)]
pub struct SignIn {
    pub stored: usize,
    pub flow: Flow,
    pub challenge: Vec<u8>,
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
    pub response: AuthenticationResponse,
}

/// A genuine registration, its parts kept so that a target can change one and rebuild it.
#[derive(Clone)]
pub struct Registration {
    pub name: String,
    /// Index into [`World::rps`].
    pub rp: usize,
    pub challenge: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub client_data: Vec<u8>,
    pub fmt: String,
    pub statement: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub id: Vec<u8>,
    pub response: RegistrationResponse,
}

impl Registration {
    pub fn attestation_object(&self) -> Vec<u8> {
        attestation_object(self.fmt.as_bytes(), &self.statement, &self.auth_data)
    }
}

pub struct World {
    /// The relying parties: ours, and the vectors' (which prefers user verification).
    pub rps: Vec<RelyingParty>,
    pub stored: Vec<Stored>,
    pub sign_ins: Vec<SignIn>,
    pub registrations: Vec<Registration>,
    /// Everything the world's keys and the vectors' keys signed.
    pub signed: Vec<Signed>,
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn decode_b64(text: &str) -> Vec<u8> {
    passkey_verify::from_base64url(text).unwrap()
}

fn assertion(
    id: &[u8],
    client: &[u8],
    data: &[u8],
    signature: &[u8],
    user_handle: Option<&[u8]>,
) -> AuthenticationResponse {
    AuthenticationResponse {
        id: base64url(id),
        raw_id: Some(base64url(id)),
        kind: "public-key".into(),
        response: AssertionResponse {
            client_data_json: base64url(client),
            authenticator_data: base64url(data),
            signature: base64url(signature),
            user_handle: user_handle.map(base64url),
        },
    }
}

fn registration_response(
    id: &[u8],
    client: &[u8],
    object: &[u8],
    extensions: bool,
) -> RegistrationResponse {
    RegistrationResponse {
        id: base64url(id),
        raw_id: Some(base64url(id)),
        kind: "public-key".into(),
        response: AttestationResponse {
            client_data_json: base64url(client),
            attestation_object: base64url(object),
            transports: vec!["internal".into(), "hybrid".into()],
        },
        client_extension_results: extensions.then(|| {
            json!({
                "credProps": { "rk": true },
                "prf": { "enabled": true, "results": { "first": "c2VjcmV0" } }
            })
        }),
    }
}

impl World {
    pub fn new() -> World {
        let ours = RelyingParty::new(RP_ID, ORIGIN);
        let mut vectors_rp = RelyingParty::new(VECTOR_RP_ID, VECTOR_ORIGIN);
        vectors_rp.user_verification = UserVerification::Preferred;
        let mut world = World {
            rps: vec![ours, vectors_rp],
            stored: Vec::new(),
            sign_ins: Vec::new(),
            registrations: Vec::new(),
            signed: Vec::new(),
        };

        // Our authenticators: each key with its own credential ID and owner. One keeps no
        // counter, one is not backup eligible.
        let authenticators: [(&str, Key, u8, u8, bool); 4] = [
            ("es256", Key::es256(7), 0xc1, UP | UV | BE | BS, true),
            ("eddsa", Key::eddsa(9), 0xc2, UP | UV | BE, false),
            ("rs256", Key::rs256(), 0xc3, UP | UV, true),
            ("es256-other", Key::es256(8), 0xc4, UP | UV | BE | BS, true),
        ];
        for (n, (name, key, id_byte, flags, counts)) in authenticators.into_iter().enumerate() {
            let id = vec![id_byte; 16 + 8 * n];
            let user = format!("user-{name}").into_bytes();
            let cose = encode(&key.cose());
            let identity = key_identity(&key.cose()).unwrap();
            let challenge = format!("registration-challenge-{name}").into_bytes();
            let client = client_data("webauthn.create", &challenge, ORIGIN);
            let data = auth_data(RP_ID, flags | AT, 0, Some((&id, &cose)));

            // A registration with no attestation, and one self-attested.
            let none = Registration {
                name: format!("{name}-none"),
                rp: 0,
                challenge: challenge.clone(),
                user_handle: user.clone(),
                client_data: client.clone(),
                fmt: "none".into(),
                statement: encode(&Value::Map(vec![])),
                auth_data: data.clone(),
                id: id.clone(),
                response: registration_response(&[], &[], &[], true),
            };
            let signed = Signed {
                key: identity.clone(),
                auth_data: data.clone(),
                client_data: client.clone(),
            };
            let statement = encode(&Value::Map(vec![
                (text("alg"), int(key.alg())),
                (text("sig"), Value::Bytes(key.sign(&signed.message()))),
            ]));
            world.signed.push(signed);
            let packed = Registration {
                name: format!("{name}-packed"),
                fmt: "packed".into(),
                statement,
                ..none.clone()
            };
            for mut r in [none, packed] {
                r.response = registration_response(
                    &r.id,
                    &r.client_data,
                    &r.attestation_object(),
                    r.fmt == "none",
                );
                world.registrations.push(r);
            }

            let credential = world.rps[0]
                .register(
                    &world.registrations.last().unwrap().response,
                    &challenge,
                    &user,
                )
                .expect("the world's registration is accepted");
            let stored = world.stored.len();
            world.stored.push(Stored {
                name: name.into(),
                rp: world.rps[0].clone(),
                credential,
            });

            // Two sign-ins, one in each flow; an authenticator that keeps no counter sends 0.
            for (round, flow) in [(1u32, Flow::Discoverable), (2, Flow::UserKnown)] {
                let counter = if counts { round } else { 0 };
                let challenge = format!("sign-in-challenge-{name}-{round}").into_bytes();
                let client = client_data("webauthn.get", &challenge, ORIGIN);
                let data = auth_data(RP_ID, flags, counter, None);
                let signed = Signed {
                    key: identity.clone(),
                    auth_data: data.clone(),
                    client_data: client.clone(),
                };
                let signature = key.sign(&signed.message());
                world.signed.push(signed);
                let user_handle = (flow == Flow::Discoverable).then(|| user.clone());
                world.sign_ins.push(SignIn {
                    stored,
                    flow,
                    response: assertion(&id, &client, &data, &signature, user_handle.as_deref()),
                    challenge,
                    client_data: client,
                    auth_data: data,
                    signature,
                    user_handle,
                });
            }
        }

        world.add_vectors();
        world
    }

    /// The W3C vectors whose algorithm this crate verifies: each registration, and each
    /// sign-in against the credential it registered.
    fn add_vectors(&mut self) {
        let file: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        for v in file["vectors"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap().to_string();
            let r = &v["registration"];
            let a = &v["authentication"];
            let challenge = hex(r["challenge"].as_str().unwrap());
            let client = hex(r["clientDataJSON"].as_str().unwrap());
            let object_bytes = hex(r["attestationObject"].as_str().unwrap());
            let object = cbor::decode(&object_bytes).unwrap();
            let data = object
                .get_text("authData")
                .unwrap()
                .as_bytes()
                .unwrap()
                .to_vec();
            let fmt = object
                .get_text("fmt")
                .unwrap()
                .as_text()
                .unwrap()
                .to_string();
            let statement = encode(object.get_text("attStmt").unwrap());
            let parsed = AuthenticatorData::parse(&data).unwrap();
            let attested = parsed.attested.unwrap();
            let Some(identity) = key_identity(&attested.public_key) else {
                // ES384, ES512 and Ed448: kept as registrations, which must be refused.
                self.push_vector_registration(
                    name,
                    challenge,
                    client,
                    fmt,
                    statement,
                    data,
                    attested.credential_id,
                );
                continue;
            };
            if fmt == "packed"
                && object
                    .get_text("attStmt")
                    .unwrap()
                    .get_text("x5c")
                    .is_none()
            {
                self.signed.push(Signed {
                    key: identity.clone(),
                    auth_data: data.clone(),
                    client_data: client.clone(),
                });
            }
            let id = attested.credential_id.clone();
            self.push_vector_registration(
                name.clone(),
                challenge.clone(),
                client,
                fmt,
                statement,
                data,
                id.clone(),
            );
            let registration = self.registrations.last().unwrap();
            let mut rp = self.rps[1].clone();
            if name == "none-es256-topOrigin" {
                rp.top_origins.push("https://example.com".into());
            }
            let Ok(credential) = rp.register(
                &registration.response,
                &registration.challenge,
                &registration.user_handle,
            ) else {
                // The cross-origin vector without a top origin is refused, as the tests show.
                continue;
            };

            let challenge = hex(a["challenge"].as_str().unwrap());
            let client = hex(a["clientDataJSON"].as_str().unwrap());
            let data = hex(a["authenticatorData"].as_str().unwrap());
            let signature = hex(a["signature"].as_str().unwrap());
            self.signed.push(Signed {
                key: identity,
                auth_data: data.clone(),
                client_data: client.clone(),
            });
            let stored = self.stored.len();
            self.stored.push(Stored {
                name: name.clone(),
                rp,
                credential,
            });
            self.sign_ins.push(SignIn {
                stored,
                flow: Flow::UserKnown,
                response: assertion(&id, &client, &data, &signature, None),
                challenge,
                client_data: client,
                auth_data: data,
                signature,
                user_handle: None,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_vector_registration(
        &mut self,
        name: String,
        challenge: Vec<u8>,
        client: Vec<u8>,
        fmt: String,
        statement: Vec<u8>,
        data: Vec<u8>,
        id: Vec<u8>,
    ) {
        let mut r = Registration {
            name,
            rp: 1,
            challenge,
            user_handle: b"user".to_vec(),
            client_data: client,
            fmt,
            statement,
            auth_data: data,
            id,
            response: registration_response(&[], &[], &[], false),
        };
        r.response = registration_response(&r.id, &r.client_data, &r.attestation_object(), false);
        self.registrations.push(r);
    }

    /// Whether the world signed this authenticator data and client data with this key.
    pub fn signed_by(&self, key: &(i128, Vec<u8>), auth_data: &[u8], client_data: &[u8]) -> bool {
        self.signed
            .iter()
            .any(|s| s.key == *key && s.auth_data == auth_data && s.client_data == client_data)
    }

    /// Whether the world signed this message with this key.
    pub fn signed_message(&self, key: &(i128, Vec<u8>), message: &[u8]) -> bool {
        self.signed
            .iter()
            .any(|s| s.key == *key && s.message() == message)
    }

    /// Decodes a base64url field the crate already accepted.
    pub fn field(text: &str) -> Vec<u8> {
        decode_b64(text)
    }
}

impl Default for World {
    fn default() -> Self {
        World::new()
    }
}
