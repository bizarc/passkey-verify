//! A software authenticator and browser, for tests: it makes registration and sign-in
//! responses as a browser would return them, signed with real ES256, EdDSA and RS256 keys, and with
//! ML-DSA keys where the feature `ml-dsa` is built.
#![allow(dead_code)]

use passkey_verify::{
    base64url, AssertionResponse, AttestationResponse, AuthenticationResponse, RegistrationResponse,
};
use sha2::{Digest, Sha256};

pub const RP_ID: &str = "example.com";
pub const ORIGIN: &str = "https://example.com";
pub const USER: &[u8] = b"user-1234";
pub const AAGUID: [u8; 16] = *b"test-authentictr";

pub const UP: u8 = 0x01;
pub const UV: u8 = 0x04;
pub const BE: u8 = 0x08;
pub const BS: u8 = 0x10;
pub const AT: u8 = 0x40;
pub const ED: u8 = 0x80;

/// A little CBOR, enough to build what an authenticator sends.
#[derive(Clone, Debug)]
pub enum C {
    U(u64),
    N(i64),
    B(Vec<u8>),
    T(String),
    A(Vec<C>),
    M(Vec<(C, C)>),
    Bool(bool),
}

pub fn t(s: &str) -> C {
    C::T(s.to_string())
}

pub fn int(n: i64) -> C {
    if n >= 0 {
        C::U(n as u64)
    } else {
        C::N(n)
    }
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

pub fn cbor(c: &C) -> Vec<u8> {
    let mut out = Vec::new();
    encode(c, &mut out);
    out
}

fn encode(c: &C, out: &mut Vec<u8>) {
    match c {
        C::U(n) => head(out, 0, *n),
        C::N(n) => head(out, 1, (-1 - *n) as u64),
        C::B(b) => {
            head(out, 2, b.len() as u64);
            out.extend(b);
        }
        C::T(s) => {
            head(out, 3, s.len() as u64);
            out.extend(s.as_bytes());
        }
        C::A(items) => {
            head(out, 4, items.len() as u64);
            items.iter().for_each(|i| encode(i, out));
        }
        C::M(entries) => {
            head(out, 5, entries.len() as u64);
            for (k, v) in entries {
                encode(k, out);
                encode(v, out);
            }
        }
        C::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
    }
}

pub enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    Rs256(Box<rsa::PrivateKey>),
    #[cfg(feature = "ml-dsa")]
    MlDsa44(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>),
    #[cfg(feature = "ml-dsa")]
    MlDsa87(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa87>>),
}

/// An AKP key (RFC 9964): `kty` 7, the algorithm, and the public key under label -1.
pub fn akp(alg: i64, public: &[u8]) -> C {
    C::M(vec![
        (int(1), int(7)),
        (int(3), int(alg)),
        (int(-1), C::B(public.to_vec())),
    ])
}

/// An ML-DSA signature over `message` under a context, made deterministically. WebAuthn's is
/// the one with the empty context.
#[cfg(feature = "ml-dsa")]
pub fn ml_dsa_sign<P: ml_dsa::MlDsaParams>(
    key: &ml_dsa::ExpandedSigningKey<P>,
    message: &[u8],
    context: &[u8],
) -> Vec<u8> {
    key.sign_deterministic(message, context)
        .unwrap()
        .encode()
        .to_vec()
}

impl Key {
    pub fn es256() -> Self {
        Key::Es256(p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap())
    }

    /// Another ES256 key, for an impostor.
    pub fn es256_other() -> Self {
        Key::Es256(p256::ecdsa::SigningKey::from_bytes(&[8u8; 32].into()).unwrap())
    }

    pub fn eddsa() -> Self {
        Key::EdDsa(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]))
    }

    pub fn rs256() -> Self {
        use rsa::pkcs8::DecodePrivateKey;
        let pem = include_str!("../data/rsa2048-test-only.pem");
        Key::Rs256(Box::new(rsa::PrivateKey::from_pkcs8_pem(pem).unwrap()))
    }

    /// An ML-DSA key of a parameter set (44, 65 or 87), from a seed of 32 bytes of `seed`.
    #[cfg(feature = "ml-dsa")]
    pub fn ml_dsa(set: u32, seed: u8) -> Self {
        let seed = [seed; 32].into();
        match set {
            44 => Key::MlDsa44(Box::new(ml_dsa::ExpandedSigningKey::from_seed(&seed))),
            65 => Key::MlDsa65(Box::new(ml_dsa::ExpandedSigningKey::from_seed(&seed))),
            87 => Key::MlDsa87(Box::new(ml_dsa::ExpandedSigningKey::from_seed(&seed))),
            _ => panic!("no ML-DSA-{set}"),
        }
    }

    /// The ML-DSA public key, as FIPS 204 encodes it.
    #[cfg(feature = "ml-dsa")]
    pub fn ml_dsa_public(&self) -> Vec<u8> {
        match self {
            Key::MlDsa44(k) => k.verifying_key().encode().to_vec(),
            Key::MlDsa65(k) => k.verifying_key().encode().to_vec(),
            Key::MlDsa87(k) => k.verifying_key().encode().to_vec(),
            _ => panic!("not an ML-DSA key"),
        }
    }

    /// An ML-DSA signature under a context of the caller's.
    #[cfg(feature = "ml-dsa")]
    pub fn ml_dsa_sign_with_context(&self, message: &[u8], context: &[u8]) -> Vec<u8> {
        match self {
            Key::MlDsa44(k) => ml_dsa_sign(k, message, context),
            Key::MlDsa65(k) => ml_dsa_sign(k, message, context),
            Key::MlDsa87(k) => ml_dsa_sign(k, message, context),
            _ => panic!("not an ML-DSA key"),
        }
    }

    pub fn alg(&self) -> i64 {
        match self {
            Key::Es256(_) => -7,
            Key::EdDsa(_) => -8,
            Key::Rs256(_) => -257,
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa44(_) => -48,
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa65(_) => -49,
            #[cfg(feature = "ml-dsa")]
            Key::MlDsa87(_) => -50,
        }
    }

    pub fn cose(&self) -> C {
        match self {
            Key::Es256(k) => {
                let point = k.verifying_key().to_sec1_point(false);
                C::M(vec![
                    (int(1), int(2)),
                    (int(3), int(-7)),
                    (int(-1), int(1)),
                    (int(-2), C::B(point.x().unwrap().to_vec())),
                    (int(-3), C::B(point.y().unwrap().to_vec())),
                ])
            }
            Key::EdDsa(k) => C::M(vec![
                (int(1), int(1)),
                (int(3), int(-8)),
                (int(-1), int(6)),
                (int(-2), C::B(k.verifying_key().to_bytes().to_vec())),
            ]),
            Key::Rs256(k) => {
                use rsa::traits::PublicKeyParts;
                C::M(vec![
                    (int(1), int(3)),
                    (int(3), int(-257)),
                    (
                        int(-1),
                        C::B(k.n().as_ref().to_be_bytes_trimmed_vartime().to_vec()),
                    ),
                    (int(-2), C::B(k.e().to_be_bytes_trimmed_vartime().to_vec())),
                ])
            }
            #[cfg(feature = "ml-dsa")]
            _ => akp(self.alg(), &self.ml_dsa_public()),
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
            #[cfg(feature = "ml-dsa")]
            _ => self.ml_dsa_sign_with_context(message, &[]),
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

/// A registration as its parts, so a test can change one and rebuild the response.
#[derive(Clone)]
pub struct Made {
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub fmt: String,
    pub statement: C,
    pub id: Vec<u8>,
}

impl Made {
    pub fn response(&self) -> RegistrationResponse {
        let object = C::M(vec![
            (t("fmt"), t(&self.fmt)),
            (t("attStmt"), self.statement.clone()),
            (t("authData"), C::B(self.auth_data.clone())),
        ]);
        RegistrationResponse {
            id: base64url(&self.id),
            raw_id: Some(base64url(&self.id)),
            kind: "public-key".into(),
            response: AttestationResponse {
                client_data_json: base64url(&self.client_data),
                attestation_object: base64url(&cbor(&object)),
                transports: vec!["internal".into(), "hybrid".into()],
            },
            client_extension_results: Some(serde_json::json!({
                "credProps": { "rk": true },
                "prf": { "enabled": true, "results": { "first": "c2VjcmV0" } }
            })),
        }
    }
}

pub struct Authenticator {
    pub key: Key,
    pub id: Vec<u8>,
    pub counter: u32,
    pub flags: u8,
}

impl Authenticator {
    pub fn new(key: Key) -> Self {
        Authenticator {
            key,
            id: vec![0xc1; 32],
            counter: 0,
            flags: UP | UV | BE | BS,
        }
    }

    pub fn auth_data(&self, rp_id: &str, flags: u8, attested: Option<&[u8]>) -> Vec<u8> {
        let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend(self.counter.to_be_bytes());
        if let Some(cose) = attested {
            out.extend(AAGUID);
            out.extend((self.id.len() as u16).to_be_bytes());
            out.extend(&self.id);
            out.extend(cose);
        }
        out
    }

    /// A registration with attestation format `none`.
    pub fn register(&self, challenge: &[u8]) -> Made {
        Made {
            client_data: client_data("webauthn.create", challenge, ORIGIN),
            auth_data: self.auth_data(RP_ID, self.flags | AT, Some(&cbor(&self.key.cose()))),
            fmt: "none".into(),
            statement: C::M(vec![]),
            id: self.id.clone(),
        }
    }

    /// A registration with packed self attestation.
    pub fn register_packed(&self, challenge: &[u8]) -> Made {
        let mut made = self.register(challenge);
        self.self_attest(&mut made);
        made
    }

    /// Signs (or signs again) a registration's packed self-attestation statement.
    pub fn self_attest(&self, made: &mut Made) {
        let signed = [&made.auth_data[..], &Sha256::digest(&made.client_data)[..]].concat();
        made.fmt = "packed".into();
        made.statement = C::M(vec![
            (t("alg"), int(self.key.alg())),
            (t("sig"), C::B(self.key.sign(&signed))),
        ]);
    }

    /// A sign-in: the counter goes up first, as an authenticator that keeps one does.
    pub fn sign_in(
        &mut self,
        challenge: &[u8],
        user_handle: Option<&[u8]>,
    ) -> AuthenticationResponse {
        self.counter += 1;
        let client = client_data("webauthn.get", challenge, ORIGIN);
        let data = self.auth_data(RP_ID, self.flags, None);
        self.assertion(&client, &data, user_handle)
    }

    /// An assertion over given client data and authenticator data, signed properly.
    pub fn assertion(
        &self,
        client: &[u8],
        data: &[u8],
        user_handle: Option<&[u8]>,
    ) -> AuthenticationResponse {
        let signed = [data, &Sha256::digest(client)[..]].concat();
        AuthenticationResponse {
            id: base64url(&self.id),
            raw_id: Some(base64url(&self.id)),
            kind: "public-key".into(),
            response: AssertionResponse {
                client_data_json: base64url(client),
                authenticator_data: base64url(data),
                signature: base64url(&self.key.sign(&signed)),
                user_handle: user_handle.map(base64url),
            },
        }
    }
}

/// A small deterministic random generator for the mutation tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// The bytes with one random change: a flipped bit, a changed byte, a byte cut, or a byte
    /// added.
    pub fn mutate(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        if out.is_empty() {
            return vec![self.next() as u8];
        }
        let at = self.below(out.len());
        match self.below(4) {
            0 => out[at] ^= 1 << self.below(8),
            1 => out[at] = self.next() as u8,
            2 => {
                out.remove(at);
            }
            _ => out.insert(at, self.next() as u8),
        }
        out
    }
}
