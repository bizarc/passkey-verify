//! The body of each fuzz target. A target in `fuzz_targets/` calls one of these, and so does the
//! test that replays each committed finding on stable Rust.
//!
//! A target fails by panicking: a panic in the code under test, or an assertion here that a
//! round trip or a "never accepts" rule broke.

use std::sync::OnceLock;

use passkey_verify::cbor::{self, Value};
use passkey_verify::{
    base64url, Algorithm, AssertionResponse, AttestationResponse, AuthenticationResponse,
    AuthenticatorData, Flow, PublicKey, RegistrationResponse, UserVerification,
};

use crate::input::{Input, Output};
use crate::oracle;
use crate::world::{self, attestation_object, encode, key_identity, World, AT, BE, BS, UP, UV};

/// The world, made once per process.
pub fn the_world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(World::new)
}

// ---- cbor ----

/// Arbitrary bytes through `cbor::decode` and `cbor::decode_prefix`. A prefix that decodes must
/// lie inside the input and decode alone to the same value; `decode` must succeed exactly when
/// the prefix is the whole input; and the value, written in its shortest form, must decode to
/// itself in no more bytes than it was read from.
pub fn cbor(data: &[u8]) {
    let whole = cbor::decode(data);
    match cbor::decode_prefix(data) {
        Ok((value, used)) => {
            assert!(
                (1..=data.len()).contains(&used),
                "used {used} of {} bytes",
                data.len()
            );
            assert_eq!(
                cbor::decode(&data[..used]).ok().as_ref(),
                Some(&value),
                "the prefix alone decodes to another value"
            );
            assert_eq!(
                whole.is_ok(),
                used == data.len(),
                "decode and decode_prefix disagree"
            );
            if let Ok(whole) = &whole {
                assert_eq!(*whole, value);
            }
            let again = encode(&value);
            assert!(
                again.len() <= used,
                "the shortest form is longer than the input"
            );
            assert_eq!(
                cbor::decode(&again).ok().as_ref(),
                Some(&value),
                "a value does not read back from its shortest form"
            );
        }
        Err(_) => assert!(whole.is_err(), "decode takes what decode_prefix refuses"),
    }
}

// ---- authdata ----

/// Arbitrary bytes through `AuthenticatorData::parse`. What it gives must be what the bytes say,
/// and must account for every byte.
pub fn authdata(data: &[u8]) {
    let Ok(parsed) = AuthenticatorData::parse(data) else {
        return;
    };
    assert!(data.len() >= 37);
    assert_eq!(parsed.rp_id_hash[..], data[..32]);
    assert_eq!(parsed.flags, data[32]);
    assert_eq!(
        parsed.sign_count,
        u32::from_be_bytes(data[33..37].try_into().unwrap())
    );
    let flags = parsed.flags;
    assert_eq!(parsed.user_present(), flags & UP != 0);
    assert_eq!(parsed.user_verified(), flags & UV != 0);
    assert_eq!(parsed.backup_eligible(), flags & BE != 0);
    assert_eq!(parsed.backup_state(), flags & BS != 0);
    assert!(
        flags & BS == 0 || flags & BE != 0,
        "backup state without eligibility"
    );
    let mut at = 37;
    match &parsed.attested {
        Some(a) => {
            assert!(flags & AT != 0, "attested credential data without AT");
            assert_eq!(a.aaguid[..], data[37..53]);
            let length = u16::from_be_bytes([data[53], data[54]]) as usize;
            assert_eq!(a.credential_id.len(), length);
            assert!(length <= passkey_verify::authdata::MAX_CREDENTIAL_ID);
            assert_eq!(a.credential_id[..], data[55..55 + length]);
            at = 55 + length;
            assert!(data[at..].starts_with(&a.public_key_cose));
            assert_eq!(
                cbor::decode(&a.public_key_cose).ok(),
                Some(a.public_key.clone())
            );
            at += a.public_key_cose.len();
        }
        None => assert!(flags & AT == 0, "AT without attested credential data"),
    }
    match &parsed.extensions {
        Some(e) => {
            assert!(flags & 0x80 != 0, "extensions without ED");
            assert!(e.as_map().is_some());
            assert_eq!(
                cbor::decode(&data[at..]).ok().as_ref(),
                Some(e),
                "the extensions are not the rest of the bytes"
            );
        }
        None => {
            assert!(flags & 0x80 == 0, "ED without extensions");
            assert_eq!(at, data.len(), "bytes follow what the flags announce");
        }
    }
}

// ---- cose ----

/// A COSE key, a signature and a message: a two-byte length and the key, a two-byte length and
/// the signature, then the message.
pub fn encode_cose(key: &[u8], signature: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Output::default();
    out.chunk(key).chunk(signature).bytes(message);
    out.0
}

/// `PublicKey::from_cose`, then `verify`. A key that parses must name its algorithm; a signature
/// that verifies must be one the world made over that message with that key.
pub fn cose(data: &[u8]) {
    let mut input = Input::new(data);
    let key = input.chunk();
    let signature = input.chunk();
    let message = input.rest();
    let Ok(public) = PublicKey::from_cose(key) else {
        return;
    };
    let value = cbor::decode(key).expect("a key that parsed decodes");
    assert_eq!(
        value.get_int(3).and_then(Value::as_int),
        Some(public.algorithm().cose() as i128),
        "a key parsed as another algorithm than its alg"
    );
    if public.verify(message, signature).is_ok() {
        let identity = key_identity(&value).expect("a key that parsed has an identity");
        assert!(
            the_world().signed_message(&identity, message),
            "verified a signature the world never made: key {key:02x?}, signature \
             {signature:02x?}, message {message:02x?}"
        );
    }
}

// ---- register ----

/// A registration, as the `register` target reads it.
#[derive(Debug, Clone, Default)]
pub struct FuzzRegistration {
    /// Which relying party of the world's.
    pub rp: u8,
    /// 1: `rawId` present; 2: extension results present; 4: user verification preferred;
    /// 8: refuse unverified attestation; 16: allow the top origin `https://example.com`;
    /// 32: the response is JSON; 64: only the algorithms in `algorithms`; 128: transports.
    pub flags: u8,
    /// Bits 0, 1 and 2: ES256, EdDSA and RS256.
    pub algorithms: u8,
    /// The fields given as text, as they are, rather than as bytes to encode: 1 `id`, 2 `rawId`,
    /// 4 `clientDataJSON`, 8 `attestationObject`.
    pub text: u8,
    pub kind: Vec<u8>,
    pub id: Vec<u8>,
    pub raw_id: Vec<u8>,
    pub client_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    /// Comma-separated.
    pub transports: Vec<u8>,
    /// JSON.
    pub extensions: Vec<u8>,
    pub challenge: Vec<u8>,
    pub user_handle: Vec<u8>,
    /// With flag 32: the response as JSON, in place of the fields above.
    pub json: Vec<u8>,
}

impl FuzzRegistration {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Output::default();
        out.byte(self.rp).byte(self.flags);
        if self.flags & 64 != 0 {
            out.byte(self.algorithms);
        }
        if self.flags & 32 != 0 {
            out.chunk(&self.challenge)
                .chunk(&self.user_handle)
                .bytes(&self.json);
            return out.0;
        }
        out.byte(self.text)
            .chunk(&self.kind)
            .chunk(&self.id)
            .chunk(&self.raw_id)
            .chunk(&self.client_data)
            .chunk(&self.attestation_object)
            .chunk(&self.transports)
            .chunk(&self.extensions)
            .chunk(&self.challenge)
            .chunk(&self.user_handle);
        out.0
    }

    /// The world's registration, as given.
    pub fn of(r: &world::Registration) -> Self {
        FuzzRegistration {
            rp: r.rp as u8,
            flags: 1
                | 128
                | if r.response.client_extension_results.is_some() {
                    2
                } else {
                    0
                }
                | if r.name == "none-es256-topOrigin" {
                    16
                } else {
                    0
                },
            kind: b"public-key".to_vec(),
            id: r.id.clone(),
            raw_id: r.id.clone(),
            client_data: r.client_data.clone(),
            attestation_object: r.attestation_object(),
            transports: b"internal,hybrid".to_vec(),
            extensions: r
                .response
                .client_extension_results
                .as_ref()
                .map(|e| e.to_string().into_bytes())
                .unwrap_or_default(),
            challenge: r.challenge.clone(),
            user_handle: r.user_handle.clone(),
            ..Self::default()
        }
    }
}

fn text_or_b64(input: &mut Input, as_text: bool) -> String {
    if as_text {
        input.text()
    } else {
        base64url(input.chunk())
    }
}

fn kind(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        "public-key".into()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn algorithms(mask: u8) -> Vec<Algorithm> {
    Algorithm::ALL
        .into_iter()
        .enumerate()
        .filter(|(i, _)| mask >> i & 1 != 0)
        .map(|(_, a)| a)
        .collect()
}

/// `RelyingParty::register` on a fuzzed response, challenge and user handle. A registration it
/// accepts must pass every check again in `oracle::registration_accepted`, and a
/// self-attestation must be one the world signed.
pub fn register(data: &[u8]) {
    register_accepts(data);
}

/// [`register`], saying whether the crate accepted the registration.
pub fn register_accepts(data: &[u8]) -> bool {
    let world = the_world();
    let mut input = Input::new(data);
    let mut rp = world.rps[input.byte() as usize % world.rps.len()].clone();
    let flags = input.byte();
    if flags & 4 != 0 {
        rp.user_verification = UserVerification::Preferred;
    }
    if flags & 8 != 0 {
        rp.accept_unverified_attestation = false;
    }
    if flags & 16 != 0 {
        rp.top_origins.push("https://example.com".into());
    }
    if flags & 64 != 0 {
        rp.algorithms = algorithms(input.byte());
    }
    let (response, challenge, user_handle) = if flags & 32 != 0 {
        let challenge = input.chunk().to_vec();
        let user_handle = input.chunk().to_vec();
        let Ok(response) = serde_json::from_slice::<RegistrationResponse>(input.rest()) else {
            return false;
        };
        (response, challenge, user_handle)
    } else {
        let text = input.byte();
        let kind = kind(input.chunk());
        let id = text_or_b64(&mut input, text & 1 != 0);
        let raw_id = text_or_b64(&mut input, text & 2 != 0);
        let client_data_json = text_or_b64(&mut input, text & 4 != 0);
        let attestation_object = text_or_b64(&mut input, text & 8 != 0);
        let transports = input.text();
        let extensions = input.chunk();
        let response = RegistrationResponse {
            id,
            raw_id: (flags & 1 != 0).then_some(raw_id),
            kind,
            response: AttestationResponse {
                client_data_json,
                attestation_object,
                transports: if flags & 128 != 0 {
                    transports.split(',').map(str::to_string).collect()
                } else {
                    Vec::new()
                },
            },
            client_extension_results: if flags & 2 != 0 {
                serde_json::from_slice(extensions).ok()
            } else {
                None
            },
        };
        (response, input.chunk().to_vec(), input.chunk().to_vec())
    };
    let Ok(credential) = rp.register(&response, &challenge, &user_handle) else {
        return false;
    };
    oracle::registration_accepted(world, &rp, &response, &challenge, &user_handle, &credential);
    true
}

// ---- authenticate ----

/// A sign-in, as the `authenticate` target reads it.
#[derive(Debug, Clone, Default)]
pub struct FuzzSignIn {
    /// Which of the world's stored credentials it is checked against.
    pub stored: u8,
    /// 1: discoverable flow; 2: `rawId` present; 4: user handle present; 8: user verification
    /// preferred; 16: the stored counter is `counter`; 32: the stored credential's backup
    /// eligibility flipped; 64: the response is JSON.
    pub flags: u8,
    pub counter: u32,
    /// The fields given as text, as they are, rather than as bytes to encode: 1 `id`, 2 `rawId`,
    /// 4 `clientDataJSON`, 8 `authenticatorData`, 16 `signature`, 32 `userHandle`.
    pub text: u8,
    pub kind: Vec<u8>,
    pub id: Vec<u8>,
    pub raw_id: Vec<u8>,
    pub client_data: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub challenge: Vec<u8>,
    /// With flag 64: the response as JSON, in place of the fields above.
    pub json: Vec<u8>,
}

impl FuzzSignIn {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Output::default();
        out.byte(self.stored).byte(self.flags);
        if self.flags & 16 != 0 {
            out.u32(self.counter);
        }
        if self.flags & 64 != 0 {
            out.chunk(&self.challenge).bytes(&self.json);
            return out.0;
        }
        out.byte(self.text)
            .chunk(&self.kind)
            .chunk(&self.id)
            .chunk(&self.raw_id)
            .chunk(&self.client_data)
            .chunk(&self.auth_data)
            .chunk(&self.signature)
            .chunk(&self.user_handle)
            .chunk(&self.challenge);
        out.0
    }

    /// The world's sign-in, as given.
    pub fn of(world: &World, s: &world::SignIn) -> Self {
        let id = world.stored[s.stored].credential.id.clone();
        FuzzSignIn {
            stored: s.stored as u8,
            flags: 2
                | if s.flow == Flow::Discoverable { 1 } else { 0 }
                | if s.user_handle.is_some() { 4 } else { 0 },
            kind: b"public-key".to_vec(),
            raw_id: id.clone(),
            id,
            client_data: s.client_data.clone(),
            auth_data: s.auth_data.clone(),
            signature: s.signature.clone(),
            user_handle: s.user_handle.clone().unwrap_or_default(),
            challenge: s.challenge.clone(),
            ..Self::default()
        }
    }
}

/// `RelyingParty::authenticate` on a fuzzed response and challenge, against one of the world's
/// stored credentials. A sign-in it accepts must pass every check again in
/// `oracle::sign_in_accepted`, which also requires that the world signed it.
pub fn authenticate(data: &[u8]) {
    authenticate_accepts(data);
}

/// [`authenticate`], saying whether the crate accepted the sign-in.
pub fn authenticate_accepts(data: &[u8]) -> bool {
    let world = the_world();
    let mut input = Input::new(data);
    let stored = &world.stored[input.byte() as usize % world.stored.len()];
    let (mut rp, mut credential) = (stored.rp.clone(), stored.credential.clone());
    let flags = input.byte();
    let flow = if flags & 1 != 0 {
        Flow::Discoverable
    } else {
        Flow::UserKnown
    };
    if flags & 8 != 0 {
        rp.user_verification = UserVerification::Preferred;
    }
    if flags & 16 != 0 {
        credential.sign_count = input.u32();
    }
    if flags & 32 != 0 {
        credential.backup_eligible = !credential.backup_eligible;
    }
    let (response, challenge) = if flags & 64 != 0 {
        let challenge = input.chunk().to_vec();
        let Ok(response) = serde_json::from_slice::<AuthenticationResponse>(input.rest()) else {
            return false;
        };
        (response, challenge)
    } else {
        let text = input.byte();
        let kind = kind(input.chunk());
        let id = text_or_b64(&mut input, text & 1 != 0);
        let raw_id = text_or_b64(&mut input, text & 2 != 0);
        let client_data_json = text_or_b64(&mut input, text & 4 != 0);
        let authenticator_data = text_or_b64(&mut input, text & 8 != 0);
        let signature = text_or_b64(&mut input, text & 16 != 0);
        let user_handle = text_or_b64(&mut input, text & 32 != 0);
        let response = AuthenticationResponse {
            id,
            raw_id: (flags & 2 != 0).then_some(raw_id),
            kind,
            response: AssertionResponse {
                client_data_json,
                authenticator_data,
                signature,
                user_handle: (flags & 4 != 0).then_some(user_handle),
            },
        };
        (response, input.chunk().to_vec())
    };
    let _ = response.credential_id();
    let Ok(assertion) = rp.authenticate(&response, &challenge, &credential, flow) else {
        return false;
    };
    oracle::sign_in_accepted(
        world,
        &rp,
        &credential,
        &response,
        &challenge,
        flow,
        &assertion,
    );
    let mut updated = credential.clone();
    updated.update(&assertion);
    assert_eq!(updated.sign_count, assertion.sign_count);
    assert_eq!(updated.backup_state, assertion.backup_state);
    true
}

// ---- never_accepts ----

/// One change the `never_accepts` target makes: to which part, what kind, where, and a byte.
#[derive(Debug, Clone, Copy)]
pub struct Change {
    pub part: u8,
    pub kind: u8,
    pub at: u16,
    pub value: u8,
}

/// The kinds of change.
pub mod kind {
    /// Flip bit `value % 8` of the byte at `at`.
    pub const FLIP: u8 = 0;
    /// Set the byte at `at` to `value`.
    pub const SET: u8 = 1;
    /// Insert `value` before `at`.
    pub const INSERT: u8 = 2;
    /// Remove the byte at `at`.
    pub const REMOVE: u8 = 3;
    /// Cut the part to `at` bytes.
    pub const CUT: u8 = 4;
    /// Put in the same part of the world's ceremony number `value`.
    pub const SPLICE: u8 = 5;
    /// Add `value` at the end.
    pub const APPEND: u8 = 6;
    /// Take an optional part away, or put an empty one in.
    pub const TOGGLE: u8 = 7;
    pub const COUNT: u8 = 8;
}

/// A world ceremony to change and the changes, as the `never_accepts` target reads them.
#[derive(Debug, Clone, Default)]
pub struct FuzzChanges {
    /// Which of the world's ceremonies: its sign-ins, then its registrations.
    pub ceremony: u8,
    /// For a sign-in: 1 the other flow; bits 1–3 check it against the stored credential that
    /// many places on; 16 the stored counter is `counter`; 32 user verification preferred.
    /// For a registration: 1 refuse unverified attestation; 2 user verification preferred;
    /// bits 2–3 the relying party that many places on.
    pub flags: u8,
    pub counter: u32,
    pub changes: Vec<Change>,
}

impl FuzzChanges {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Output::default();
        out.byte(self.ceremony).byte(self.flags).u32(self.counter);
        for c in &self.changes {
            out.byte(c.part).byte(c.kind).u16(c.at).byte(c.value);
        }
        out.0
    }
}

/// A ceremony's parts: some bytes, some optional. A part also has a text form, its base64url,
/// which a change may alter in place of the bytes.
struct Parts {
    parts: Vec<Option<Vec<u8>>>,
    /// How many parts have a text form: the first ones.
    encoded: usize,
    texts: Vec<Option<Vec<u8>>>,
}

impl Parts {
    fn new(parts: Vec<Option<Vec<u8>>>, encoded: usize) -> Self {
        Parts {
            texts: vec![None; encoded],
            parts,
            encoded,
        }
    }

    fn count(&self) -> usize {
        self.parts.len() + self.encoded
    }

    /// Applies one change. `other` gives the same part of another ceremony, for a splice.
    fn apply(&mut self, change: Change, other: impl Fn(usize, u8) -> Option<Vec<u8>>) {
        let index = change.part as usize % self.count();
        let target = if index < self.parts.len() {
            if change.kind % kind::COUNT == kind::SPLICE {
                self.parts[index] = other(index, change.value);
                if let Some(text) = self.texts.get_mut(index) {
                    *text = None;
                }
                return;
            }
            &mut self.parts[index]
        } else {
            let of = index - self.parts.len();
            if self.texts[of].is_none() {
                self.texts[of] =
                    Some(base64url(self.parts[of].as_deref().unwrap_or_default()).into_bytes());
            }
            if change.kind % kind::COUNT == kind::SPLICE {
                self.texts[of] = other(of, change.value).map(|b| base64url(&b).into_bytes());
                return;
            }
            &mut self.texts[of]
        };
        if change.kind % kind::COUNT == kind::TOGGLE {
            *target = match target {
                Some(_) => None,
                None => Some(Vec::new()),
            };
            return;
        }
        let bytes = target.get_or_insert_with(Vec::new);
        let at = change.at as usize % (bytes.len() + 1);
        match change.kind % kind::COUNT {
            kind::FLIP if at < bytes.len() => bytes[at] ^= 1 << (change.value % 8),
            kind::SET if at < bytes.len() => bytes[at] = change.value,
            kind::INSERT => bytes.insert(at, change.value),
            kind::REMOVE if at < bytes.len() => {
                bytes.remove(at);
            }
            kind::CUT => bytes.truncate(at),
            kind::APPEND => bytes.push(change.value),
            _ => {}
        }
    }

    fn bytes(&self, index: usize) -> Option<Vec<u8>> {
        self.parts[index].clone()
    }

    /// A part as the response carries it: its text form if a change made one, else its bytes
    /// in base64url.
    fn field(&self, index: usize) -> Option<String> {
        match self.texts.get(index).cloned().flatten() {
            Some(text) => Some(String::from_utf8_lossy(&text).into_owned()),
            None => self.parts[index].as_deref().map(base64url),
        }
    }
}

fn changes(input: &mut Input) -> Vec<Change> {
    let mut out = Vec::new();
    while !input.is_empty() {
        out.push(Change {
            part: input.byte(),
            kind: input.byte(),
            at: input.u16(),
            value: input.byte(),
        });
    }
    out
}

/// Plan 2.3. One of the world's valid, signed ceremonies, changed by the fuzzer: bytes flipped,
/// set, inserted, removed or cut, parts swapped for another ceremony's, in the decoded bytes or
/// in their base64url, the challenge and the stored credential changed. A changed sign-in the
/// crate accepts must be one the world signed, for the credential it is checked against and the
/// challenge it was signed for: other authenticator data, other client data, another
/// credential or another challenge is an accepted forgery. A changed registration accepted as
/// self-attested must carry authenticator data and client data the world signed.
pub fn never_accepts(data: &[u8]) {
    never_accepts_accepts(data);
}

/// [`never_accepts`], saying whether the crate accepted the changed ceremony.
pub fn never_accepts_accepts(data: &[u8]) -> bool {
    let world = the_world();
    let mut input = Input::new(data);
    let pick = input.byte() as usize % (world.sign_ins.len() + world.registrations.len());
    let flags = input.byte();
    let counter = input.u32();
    let changes = changes(&mut input);
    if pick < world.sign_ins.len() {
        never_accepts_sign_in(world, pick, flags, counter, &changes)
    } else {
        never_accepts_registration(world, pick - world.sign_ins.len(), flags, &changes)
    }
}

// The parts of a sign-in. The first six have a text form.
const S_CLIENT: usize = 0;
const S_AUTH: usize = 1;
const S_SIGNATURE: usize = 2;
const S_USER_HANDLE: usize = 3;
const S_ID: usize = 4;
const S_RAW_ID: usize = 5;
const S_CHALLENGE: usize = 6;
const S_KIND: usize = 7;

fn sign_in_parts(world: &World, s: &world::SignIn) -> Vec<Option<Vec<u8>>> {
    let id = world.stored[s.stored].credential.id.clone();
    vec![
        Some(s.client_data.clone()),
        Some(s.auth_data.clone()),
        Some(s.signature.clone()),
        s.user_handle.clone(),
        Some(id.clone()),
        Some(id),
        Some(s.challenge.clone()),
        Some(b"public-key".to_vec()),
    ]
}

fn never_accepts_sign_in(
    world: &World,
    pick: usize,
    flags: u8,
    counter: u32,
    changes: &[Change],
) -> bool {
    let original = &world.sign_ins[pick];
    let checked = (original.stored + (flags as usize >> 1 & 7)) % world.stored.len();
    let stored = &world.stored[checked];
    let (mut rp, mut credential) = (stored.rp.clone(), stored.credential.clone());
    if flags & 16 != 0 {
        credential.sign_count = counter;
    }
    if flags & 32 != 0 {
        rp.user_verification = UserVerification::Preferred;
    }
    let flow = match (original.flow, flags & 1 != 0) {
        (Flow::Discoverable, false) | (Flow::UserKnown, true) => Flow::Discoverable,
        _ => Flow::UserKnown,
    };

    let mut parts = Parts::new(sign_in_parts(world, original), 6);
    for &change in changes {
        parts.apply(change, |index, n| {
            let other = &world.sign_ins[n as usize % world.sign_ins.len()];
            sign_in_parts(world, other)[index].clone()
        });
    }
    let response = AuthenticationResponse {
        id: parts.field(S_ID).unwrap_or_default(),
        raw_id: parts.field(S_RAW_ID),
        kind: String::from_utf8_lossy(&parts.bytes(S_KIND).unwrap_or_default()).into_owned(),
        response: AssertionResponse {
            client_data_json: parts.field(S_CLIENT).unwrap_or_default(),
            authenticator_data: parts.field(S_AUTH).unwrap_or_default(),
            signature: parts.field(S_SIGNATURE).unwrap_or_default(),
            user_handle: parts.field(S_USER_HANDLE),
        },
    };
    let challenge = parts.bytes(S_CHALLENGE).unwrap_or_default();
    let Ok(assertion) = rp.authenticate(&response, &challenge, &credential, flow) else {
        return false;
    };
    oracle::sign_in_accepted(
        world,
        &rp,
        &credential,
        &response,
        &challenge,
        flow,
        &assertion,
    );

    // The world's sign-in this is must be for this credential and this challenge.
    let client = World::field(&response.response.client_data_json);
    let auth = World::field(&response.response.authenticator_data);
    let signed = world
        .sign_ins
        .iter()
        .find(|s| s.client_data == client && s.auth_data == auth)
        .expect("accepted authenticator data and client data of no sign-in of the world's");
    assert_eq!(
        world.stored[signed.stored].credential.id, credential.id,
        "accepted {}'s sign-in for the credential {}",
        world.stored[signed.stored].name, stored.name
    );
    assert_eq!(
        signed.challenge, challenge,
        "accepted a sign-in for another challenge"
    );
    true
}

// The parts of a registration. The first four have a text form.
const R_CLIENT: usize = 0;
const R_OBJECT: usize = 1;
const R_ID: usize = 2;
const R_RAW_ID: usize = 3;
const R_CHALLENGE: usize = 4;
const R_USER_HANDLE: usize = 5;
const R_KIND: usize = 6;
const R_FMT: usize = 7;
const R_STATEMENT: usize = 8;
const R_AUTH: usize = 9;

fn registration_parts(r: &world::Registration) -> Vec<Option<Vec<u8>>> {
    vec![
        Some(r.client_data.clone()),
        Some(r.attestation_object()),
        Some(r.id.clone()),
        Some(r.id.clone()),
        Some(r.challenge.clone()),
        Some(r.user_handle.clone()),
        Some(b"public-key".to_vec()),
        Some(r.fmt.clone().into_bytes()),
        Some(r.statement.clone()),
        Some(r.auth_data.clone()),
    ]
}

fn never_accepts_registration(world: &World, pick: usize, flags: u8, changes: &[Change]) -> bool {
    let original = &world.registrations[pick];
    let mut rp = world.rps[(original.rp + (flags as usize >> 2 & 3)) % world.rps.len()].clone();
    if flags & 1 != 0 {
        rp.accept_unverified_attestation = false;
    }
    if flags & 2 != 0 {
        rp.user_verification = UserVerification::Preferred;
    }
    let mut parts = Parts::new(registration_parts(original), 4);
    for &change in changes {
        parts.apply(change, |index, n| {
            let other = &world.registrations[n as usize % world.registrations.len()];
            registration_parts(other)[index].clone()
        });
        // A change to the format, statement or authenticator data makes the object again.
        let index = change.part as usize % parts.count();
        if (R_FMT..=R_AUTH).contains(&index) {
            parts.parts[R_OBJECT] = Some(attestation_object(
                &parts.bytes(R_FMT).unwrap_or_default(),
                &parts.bytes(R_STATEMENT).unwrap_or_default(),
                &parts.bytes(R_AUTH).unwrap_or_default(),
            ));
            parts.texts[R_OBJECT] = None;
        }
    }
    let response = RegistrationResponse {
        id: parts.field(R_ID).unwrap_or_default(),
        raw_id: parts.field(R_RAW_ID),
        kind: String::from_utf8_lossy(&parts.bytes(R_KIND).unwrap_or_default()).into_owned(),
        response: AttestationResponse {
            client_data_json: parts.field(R_CLIENT).unwrap_or_default(),
            attestation_object: parts.field(R_OBJECT).unwrap_or_default(),
            transports: Vec::new(),
        },
        client_extension_results: None,
    };
    let challenge = parts.bytes(R_CHALLENGE).unwrap_or_default();
    let user_handle = parts.bytes(R_USER_HANDLE).unwrap_or_default();
    let Ok(credential) = rp.register(&response, &challenge, &user_handle) else {
        return false;
    };
    oracle::registration_accepted(world, &rp, &response, &challenge, &user_handle, &credential);
    true
}
