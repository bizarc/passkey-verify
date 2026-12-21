//! The corpus: valid registrations and sign-ins, and thousands of altered ones, made
//! deterministically from a fixed seed. One JSON line per case.
//!
//! A case carries the ceremony's parameters (RP ID, origin, allowed top-level origins, challenge,
//! user handle, user verification and attestation policy) and the response as the browser's JSON
//! (`PublicKeyCredential.toJSON()`), every binary field in base64url. A sign-in also carries the
//! registration its credential comes from and the counter stored for it: each library registers
//! that credential itself first, then checks the sign-in.

use crate::common::{self, cbor, client_data, int, t, Authenticator, Key, Rng, C};
use base64::Engine;
use passkey_verify::base64url;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// The seed of every random change.
const SEED: u64 = 0x5eed_1e57_d1ff_0016;
/// Random byte flips per part of each response.
const FLIPS: usize = 120;
/// Random flips per part of the W3C vectors' responses.
const VECTOR_FLIPS: usize = 40;
/// Random truncations and extensions per part.
const CUTS: usize = 8;

/// The challenge. Its base64url form starts `-_-_`, so the standard alphabet spells it otherwise.
fn challenge() -> Vec<u8> {
    let mut c = vec![0xfb, 0xff, 0xbf];
    c.extend(b"a-differential-challenge-29b!");
    c
}

fn other_challenge() -> Vec<u8> {
    b"another-challenge-of-32-bytes!!!".to_vec()
}

const RP_ID: &str = common::RP_ID;
const ORIGIN: &str = common::ORIGIN;
const TOP: &str = "https://top.example";
const W3C_RP_ID: &str = "example.org";
const W3C_ORIGIN: &str = "https://example.org";

#[derive(Clone)]
struct Policy {
    rp_id: &'static str,
    origin: &'static str,
    top_origins: Vec<&'static str>,
    uv_required: bool,
    accept_unverified: bool,
}

impl Policy {
    fn soft() -> Self {
        Policy {
            rp_id: RP_ID,
            origin: ORIGIN,
            top_origins: vec![],
            uv_required: true,
            accept_unverified: false,
        }
    }

    fn w3c() -> Self {
        Policy {
            rp_id: W3C_RP_ID,
            origin: W3C_ORIGIN,
            top_origins: vec![],
            // None of the vectors sets the user-verified flag.
            uv_required: false,
            accept_unverified: false,
        }
    }

    fn with_top(&self, top: &'static str) -> Self {
        let mut p = self.clone();
        p.top_origins = vec![top];
        p
    }
}

struct Corpus {
    out: String,
    count: usize,
    rng: Rng,
}

impl Corpus {
    fn emit(&mut self, mut case: Value, id: String, group: &str, p: &Policy, challenge: &[u8]) {
        let c = case.as_object_mut().unwrap();
        c.insert("id".into(), json!(id));
        c.insert("group".into(), json!(group));
        c.insert("rp_id".into(), json!(p.rp_id));
        c.insert("origin".into(), json!(p.origin));
        c.insert("top_origins".into(), json!(p.top_origins));
        c.insert(
            "user_verification".into(),
            json!(if p.uv_required {
                "required"
            } else {
                "preferred"
            }),
        );
        c.insert(
            "accept_unverified_attestation".into(),
            json!(p.accept_unverified),
        );
        c.insert("challenge".into(), json!(base64url(challenge)));
        writeln!(self.out, "{case}").unwrap();
        self.count += 1;
    }

    /// A registration case.
    fn reg(&mut self, id: String, group: &str, p: &Policy, ch: &[u8], uh: &[u8], resp: Value) {
        let case = json!({
            "ceremony": "registration",
            "user_handle": base64url(uh),
            "response": resp,
        });
        self.emit(case, id, group, p, ch);
    }

    /// A sign-in case, against the credential that `registration` registers.
    #[allow(clippy::too_many_arguments)]
    fn auth(
        &mut self,
        id: String,
        group: &str,
        p: &Policy,
        ch: &[u8],
        base: &AuthBase,
        stored: u32,
        flow: &str,
        resp: Value,
    ) {
        let case = json!({
            "ceremony": "authentication",
            "user_handle": base64url(&base.user_handle),
            "flow": flow,
            "stored_sign_count": stored,
            "registration": { "challenge": base64url(&base.reg_challenge), "response": base.reg },
            "response": resp,
        });
        self.emit(case, id, group, p, ch);
    }
}

// ---- Building responses --------------------------------------------------------------------

fn b64std(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

fn reg_json(client: &[u8], object: &[u8], id: &[u8]) -> Value {
    json!({
        "id": base64url(id),
        "rawId": base64url(id),
        "type": "public-key",
        "response": {
            "clientDataJSON": base64url(client),
            "attestationObject": base64url(object),
            "transports": ["internal", "hybrid"],
        },
        "clientExtensionResults": { "credProps": { "rk": true } },
    })
}

fn auth_json(id: &[u8], client: &[u8], data: &[u8], sig: &[u8], uh: Option<&[u8]>) -> Value {
    let mut v = json!({
        "id": base64url(id),
        "rawId": base64url(id),
        "type": "public-key",
        "response": {
            "clientDataJSON": base64url(client),
            "authenticatorData": base64url(data),
            "signature": base64url(sig),
        },
        "clientExtensionResults": {},
    });
    if let Some(uh) = uh {
        v["response"]["userHandle"] = json!(base64url(uh));
    }
    v
}

fn object(fmt: C, stmt: C, auth: &[u8]) -> Vec<u8> {
    cbor(&C::M(vec![
        (t("fmt"), fmt),
        (t("attStmt"), stmt),
        (t("authData"), C::B(auth.to_vec())),
    ]))
}

fn signed_base(auth: &[u8], client: &[u8]) -> Vec<u8> {
    [auth, &Sha256::digest(client)[..]].concat()
}

/// Authenticator data from its parts.
fn auth_data(rp_hash: &[u8], flags: u8, count: u32, attested: Option<&[u8]>) -> Vec<u8> {
    let mut out = rp_hash.to_vec();
    out.push(flags);
    out.extend(count.to_be_bytes());
    if let Some(a) = attested {
        out.extend(a);
    }
    out
}

/// Attested credential data: AAGUID, credential ID length and ID, the COSE key.
fn acd(aaguid: &[u8], id_len: u16, id: &[u8], cose: &[u8]) -> Vec<u8> {
    let mut out = aaguid.to_vec();
    out.extend(id_len.to_be_bytes());
    out.extend(id);
    out.extend(cose);
    out
}

fn rp_hash(rp: &str) -> Vec<u8> {
    Sha256::digest(rp.as_bytes()).to_vec()
}

/// A CBOR map from encoded keys and values, in the order given.
fn raw_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor(&C::M(vec![]));
    out[0] = 0xa0 | entries.len() as u8;
    for (k, v) in entries {
        out.extend(k);
        out.extend(v);
    }
    out
}

fn is_label(c: &C, label: i64) -> bool {
    match c {
        C::U(n) => label >= 0 && *n == label as u64,
        C::N(n) => *n == label,
        _ => false,
    }
}

fn cose_entries(key: &Key) -> Vec<(C, C)> {
    match key.cose() {
        C::M(e) => e,
        _ => unreachable!(),
    }
}

fn set(entries: &mut Vec<(C, C)>, label: i64, value: C) {
    match entries.iter_mut().find(|(k, _)| is_label(k, label)) {
        Some(e) => e.1 = value,
        None => entries.push((int(label), value)),
    }
}

fn remove(entries: &mut Vec<(C, C)>, label: i64) {
    entries.retain(|(k, _)| !is_label(k, label));
}

fn get_bytes(entries: &[(C, C)], label: i64) -> Vec<u8> {
    match entries.iter().find(|(k, _)| is_label(k, label)) {
        Some((_, C::B(b))) => b.clone(),
        _ => unreachable!(),
    }
}

/// The P-256 group order, big-endian.
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];
/// The Ed25519 group order L, little-endian.
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The same ECDSA signature with s replaced by n - s: still valid, in its "high-S" form.
fn high_s(der: &[u8]) -> Vec<u8> {
    let sig = p256::ecdsa::Signature::from_der(der).unwrap();
    let bytes = sig.to_bytes();
    let (r, s) = bytes.split_at(32);
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = P256_N[i] as i16 - s[i] as i16 - borrow;
        borrow = (d < 0) as i16;
        out[i] = (d + 256 * borrow) as u8;
    }
    let raw = [r, &out[..]].concat();
    p256::ecdsa::Signature::from_slice(&raw)
        .unwrap()
        .to_der()
        .as_bytes()
        .to_vec()
}

/// The DER signature with an extra leading zero on r: the same numbers, not minimally encoded.
fn der_padded(der: &[u8]) -> Vec<u8> {
    let rlen = der[3] as usize;
    let mut out = vec![0x30, der[1] + 1, 0x02, der[3] + 1, 0x00];
    out.extend(&der[4..4 + rlen]);
    out.extend(&der[4 + rlen..]);
    out
}

/// The Ed25519 signature with S replaced by S + L: the same equation, a non-canonical S.
fn s_plus_l(sig: &[u8]) -> Vec<u8> {
    let mut out = sig.to_vec();
    let mut carry = 0u16;
    for i in 0..32 {
        let v = out[32 + i] as u16 + ED25519_L[i] as u16 + carry;
        out[32 + i] = v as u8;
        carry = v >> 8;
    }
    out
}

/// Signature variants that change only its encoding, or sign other data, for one key.
fn signature_variants(
    a: &Authenticator,
    other_client: &[u8],
    auth: &[u8],
    client: &[u8],
) -> Vec<(&'static str, Vec<u8>)> {
    let good = a.key.sign(&signed_base(auth, client));
    let mut v = vec![
        (
            "sig/other-key",
            Key::es256_other().sign(&signed_base(auth, client)),
        ),
        (
            "sig/other-client-data",
            a.key.sign(&signed_base(auth, other_client)),
        ),
        ("sig/authenticator-data-only", a.key.sign(auth)),
        ("sig/raw-client-data", a.key.sign(&[auth, client].concat())),
        (
            "sig/client-hash-first",
            a.key.sign(&[&Sha256::digest(client)[..], auth].concat()),
        ),
        ("sig/truncated", good[..good.len() - 1].to_vec()),
        ("sig/extended", [&good[..], &[0]].concat()),
        ("sig/empty", vec![]),
    ];
    match a.key {
        Key::Es256(_) => {
            v.push(("sig/es256-high-s", high_s(&good)));
            v.push(("sig/es256-der-not-minimal", der_padded(&good)));
            let raw = p256::ecdsa::Signature::from_der(&good)
                .unwrap()
                .to_bytes()
                .to_vec();
            v.push(("sig/es256-raw-not-der", raw));
        }
        Key::EdDsa(_) => v.push(("sig/eddsa-s-plus-l", s_plus_l(&good))),
        Key::Rs256(_) => {
            v.push(("sig/rs256-leading-zero", [&[0u8][..], &good].concat()));
        }
    }
    v
}

// ---- Client data variants -------------------------------------------------------------------

/// Client data, with its members given as raw JSON.
fn cd(members: &[(&str, String)]) -> Vec<u8> {
    let body: Vec<String> = members
        .iter()
        .map(|(k, v)| format!("\"{k}\":{v}"))
        .collect();
    format!("{{{}}}", body.join(",")).into_bytes()
}

fn s(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

/// Client data variants for a ceremony of `kind`, each with the policy it runs under.
fn client_variants(kind: &str, ch: &[u8], p: &Policy) -> Vec<(String, Vec<u8>, Policy)> {
    let chs = base64url(ch);
    let other = if kind == "webauthn.create" {
        "webauthn.get"
    } else {
        "webauthn.create"
    };
    let ty = s(kind);
    let cs = s(&chs);
    let or = s(ORIGIN);
    let base = |ty: String, ch: String, origin: String| -> Vec<(&'static str, String)> {
        vec![
            ("type", ty),
            ("challenge", ch),
            ("origin", origin),
            ("crossOrigin", "false".into()),
        ]
    };
    let mut v: Vec<(String, Vec<u8>, Policy)> = Vec::new();
    let mut add = |name: &str, members: Vec<(&str, String)>, policy: &Policy| {
        v.push((name.to_string(), cd(&members), policy.clone()));
    };
    let p = p.clone();
    // type
    add(
        "type/other-ceremony",
        base(s(other), cs.clone(), or.clone()),
        &p,
    );
    add("type/empty", base(s(""), cs.clone(), or.clone()), &p);
    add(
        "type/upper-case",
        base(s(&kind.to_uppercase()), cs.clone(), or.clone()),
        &p,
    );
    add(
        "type/suffix",
        base(s(&format!("{kind}.")), cs.clone(), or.clone()),
        &p,
    );
    add("type/number", base("1".into(), cs.clone(), or.clone()), &p);
    add(
        "type/escaped",
        base(s(kind).replace('.', "\\u002e"), cs.clone(), or.clone()),
        &p,
    );
    let mut m = base(ty.clone(), cs.clone(), or.clone());
    m.remove(0);
    add("type/missing", m, &p);
    // challenge
    add(
        "challenge/other",
        base(ty.clone(), s(&base64url(&other_challenge())), or.clone()),
        &p,
    );
    add(
        "challenge/padded",
        base(ty.clone(), s(&format!("{chs}=")), or.clone()),
        &p,
    );
    add(
        "challenge/standard-alphabet",
        base(ty.clone(), s(&b64std(ch)), or.clone()),
        &p,
    );
    add("challenge/empty", base(ty.clone(), s(""), or.clone()), &p);
    add(
        "challenge/number",
        base(ty.clone(), "7".into(), or.clone()),
        &p,
    );
    add(
        "challenge/one-char-short",
        base(ty.clone(), s(&chs[..chs.len() - 1]), or.clone()),
        &p,
    );
    add(
        "challenge/leading-space",
        base(ty.clone(), s(&format!(" {chs}")), or.clone()),
        &p,
    );
    add(
        "challenge/escaped",
        base(ty.clone(), s(&chs).replacen('-', "\\u002d", 1), or.clone()),
        &p,
    );
    let mut m = base(ty.clone(), cs.clone(), or.clone());
    m.remove(1);
    add("challenge/missing", m, &p);
    // origin
    for (name, origin) in [
        ("origin/trailing-slash", "https://example.com/"),
        ("origin/http", "http://example.com"),
        ("origin/port-443", "https://example.com:443"),
        ("origin/port-8443", "https://example.com:8443"),
        ("origin/subdomain", "https://www.example.com"),
        ("origin/upper-case", "https://EXAMPLE.com"),
        ("origin/other-site", "https://example.net"),
        ("origin/suffix", "https://example.com.evil.net"),
        ("origin/rp-id-only", "example.com"),
        ("origin/empty", ""),
    ] {
        add(name, base(ty.clone(), cs.clone(), s(origin)), &p);
    }
    add(
        "origin/null",
        base(ty.clone(), cs.clone(), "null".into()),
        &p,
    );
    let mut m = base(ty.clone(), cs.clone(), or.clone());
    m.remove(2);
    add("origin/missing", m, &p);
    // crossOrigin
    let with_cross = |cross: &str| {
        let mut m = base(ty.clone(), cs.clone(), or.clone());
        m[3].1 = cross.into();
        m
    };
    add("crossOrigin/true", with_cross("true"), &p);
    add("crossOrigin/string", with_cross("\"true\""), &p);
    add("crossOrigin/string-false", with_cross("\"false\""), &p);
    add("crossOrigin/number", with_cross("1"), &p);
    add("crossOrigin/null", with_cross("null"), &p);
    let mut m = base(ty.clone(), cs.clone(), or.clone());
    m.remove(3);
    add("crossOrigin/missing", m, &p);
    // topOrigin
    let framed = |cross: &str, top: &str| {
        let mut m = with_cross(cross);
        m.push(("topOrigin", top.to_string()));
        m
    };
    let allowing = p.with_top(TOP);
    add("topOrigin/allowed", framed("true", &s(TOP)), &allowing);
    add(
        "topOrigin/not-allowed",
        framed("true", &s("https://evil.example")),
        &allowing,
    );
    add("topOrigin/none-allowed", framed("true", &s(TOP)), &p);
    add(
        "topOrigin/without-crossOrigin",
        framed("false", &s(TOP)),
        &allowing,
    );
    add("topOrigin/cross-without-top", with_cross("true"), &allowing);
    add("topOrigin/number", framed("true", "1"), &allowing);
    add("topOrigin/null", framed("true", "null"), &allowing);
    // other members
    let extra = |k: &'static str, val: &str| {
        let mut m = base(ty.clone(), cs.clone(), or.clone());
        m.push((k, val.to_string()));
        m
    };
    add(
        "member/unknown",
        extra("other_keys_can_be_added_here", "\"x\""),
        &p,
    );
    add(
        "member/tokenBinding-present",
        extra("tokenBinding", r#"{"status":"present","id":"AAAA"}"#),
        &p,
    );
    add(
        "member/tokenBinding-supported",
        extra("tokenBinding", r#"{"status":"supported"}"#),
        &p,
    );
    add(
        "member/tokenBinding-bogus",
        extra("tokenBinding", r#"{"status":"bogus"}"#),
        &p,
    );
    add(
        "member/tokenBinding-string",
        extra("tokenBinding", "\"x\""),
        &p,
    );
    // duplicate members: the first or the last is the right one
    let dup = |k: usize, wrong: String, last_good: bool| {
        let mut m = base(ty.clone(), cs.clone(), or.clone());
        let entry = (m[k].0, wrong);
        if last_good {
            m.insert(k, entry);
        } else {
            m.insert(k + 1, entry);
        }
        m
    };
    add("duplicate/type-last-good", dup(0, s(other), true), &p);
    add("duplicate/type-first-good", dup(0, s(other), false), &p);
    let oc = s(&base64url(&other_challenge()));
    add(
        "duplicate/challenge-last-good",
        dup(1, oc.clone(), true),
        &p,
    );
    add("duplicate/challenge-first-good", dup(1, oc, false), &p);
    add(
        "duplicate/origin-last-good",
        dup(2, s("https://evil.example"), true),
        &p,
    );
    add(
        "duplicate/origin-first-good",
        dup(2, s("https://evil.example"), false),
        &p,
    );
    // the JSON itself
    let good = cd(&base(ty.clone(), cs.clone(), or.clone()));
    v.push((
        "json/array".into(),
        format!("[{}]", String::from_utf8_lossy(&good)).into_bytes(),
        p.clone(),
    ));
    v.push((
        "json/string".into(),
        s(&String::from_utf8_lossy(&good)).into_bytes(),
        p.clone(),
    ));
    v.push((
        "json/trailing-garbage".into(),
        [&good[..], b"x"].concat(),
        p.clone(),
    ));
    v.push((
        "json/trailing-space".into(),
        [&good[..], b" \n"].concat(),
        p.clone(),
    ));
    v.push((
        "json/byte-order-mark".into(),
        [&[0xef, 0xbb, 0xbf][..], &good].concat(),
        p.clone(),
    ));
    let mut bad_utf8 = cd(&extra("x", "\"ab\""));
    let at = bad_utf8.len() - 3;
    bad_utf8[at] = 0xff;
    v.push(("json/invalid-utf-8".into(), bad_utf8, p.clone()));
    v.push((
        "json/reordered".into(),
        cd(&[
            ("origin", or.clone()),
            ("crossOrigin", "false".into()),
            ("challenge", cs.clone()),
            ("type", ty.clone()),
        ]),
        p.clone(),
    ));
    v.push((
        "json/whitespace".into(),
        format!("{{ \"type\" : {ty} ,\n \"challenge\" : {cs} , \"origin\" : {or} }}").into_bytes(),
        p.clone(),
    ));
    v
}

// ---- Registration ---------------------------------------------------------------------------

struct RegBase<'a> {
    name: String,
    a: &'a Authenticator,
    fmt: &'static str,
}

impl RegBase<'_> {
    fn client(&self) -> Vec<u8> {
        client_data("webauthn.create", &challenge(), ORIGIN)
    }

    fn cose(&self) -> Vec<u8> {
        cbor(&self.a.key.cose())
    }

    fn flags(&self) -> u8 {
        self.a.flags | common::AT
    }

    fn auth_with_cose(&self, cose: &[u8]) -> Vec<u8> {
        let a = acd(&common::AAGUID, self.a.id.len() as u16, &self.a.id, cose);
        auth_data(&rp_hash(RP_ID), self.flags(), 0, Some(&a))
    }

    fn auth(&self) -> Vec<u8> {
        self.auth_with_cose(&self.cose())
    }

    /// The statement this base's format gives, signed over `auth` and `client`.
    fn statement(&self, auth: &[u8], client: &[u8]) -> C {
        if self.fmt == "packed" {
            C::M(vec![
                (t("alg"), int(self.a.key.alg())),
                (t("sig"), C::B(self.a.key.sign(&signed_base(auth, client)))),
            ])
        } else {
            C::M(vec![])
        }
    }

    /// The response, signed properly when the format signs.
    fn build(&self, client: &[u8], auth: &[u8]) -> Value {
        let object = object(t(self.fmt), self.statement(auth, client), auth);
        reg_json(client, &object, &self.a.id)
    }
}

fn registrations(c: &mut Corpus, b: &RegBase) {
    let p = Policy::soft();
    let ch = challenge();
    let uh = common::USER;
    let id = |g: &str| format!("{}/reg/{g}", b.name);
    let client = b.client();
    let auth = b.auth();
    let good_object = object(t(b.fmt), b.statement(&auth, &client), &auth);
    c.reg(id("valid"), "valid", &p, &ch, uh, b.build(&client, &auth));
    let mut preferred = p.clone();
    preferred.uv_required = false;
    c.reg(
        id("valid/uv-preferred"),
        "valid",
        &preferred,
        &ch,
        uh,
        b.build(&client, &auth),
    );

    // Client data, re-signed where the format signs.
    for (name, cdata, policy) in client_variants("webauthn.create", &ch, &p) {
        c.reg(id(&name), &name, &policy, &ch, uh, b.build(&cdata, &auth));
    }

    // Authenticator data fields.
    let mut auths: Vec<(String, Vec<u8>)> = Vec::new();
    let cose = b.cose();
    let acd_good = acd(&common::AAGUID, b.a.id.len() as u16, &b.a.id, &cose);
    let flags = b.flags();
    auths.push((
        "rpIdHash/other-rp".into(),
        auth_data(&rp_hash("example.org"), flags, 0, Some(&acd_good)),
    ));
    let mut h = rp_hash(RP_ID);
    h[31] ^= 1;
    auths.push((
        "rpIdHash/one-bit".into(),
        auth_data(&h, flags, 0, Some(&acd_good)),
    ));
    auths.push((
        "rpIdHash/origin-not-rp-id".into(),
        auth_data(&rp_hash(ORIGIN), flags, 0, Some(&acd_good)),
    ));
    for (bit, name) in [
        (0x01, "UP"),
        (0x02, "RFU1"),
        (0x04, "UV"),
        (0x08, "BE"),
        (0x10, "BS"),
        (0x20, "RFU2"),
        (0x40, "AT"),
        (0x80, "ED"),
    ] {
        auths.push((
            format!("flags/toggle-{name}"),
            auth_data(&rp_hash(RP_ID), flags ^ bit, 0, Some(&acd_good)),
        ));
    }
    auths.push((
        "flags/not-backup-eligible".into(),
        auth_data(
            &rp_hash(RP_ID),
            common::UP | common::UV | common::AT,
            0,
            Some(&acd_good),
        ),
    ));
    auths.push((
        "flags/eligible-not-backed-up".into(),
        auth_data(
            &rp_hash(RP_ID),
            common::UP | common::UV | common::BE | common::AT,
            0,
            Some(&acd_good),
        ),
    ));
    auths.push((
        "flags/all".into(),
        auth_data(&rp_hash(RP_ID), 0xff, 0, Some(&acd_good)),
    ));
    auths.push((
        "signCount/one".into(),
        auth_data(&rp_hash(RP_ID), flags, 1, Some(&acd_good)),
    ));
    auths.push((
        "signCount/max".into(),
        auth_data(&rp_hash(RP_ID), flags, u32::MAX, Some(&acd_good)),
    ));
    auths.push((
        "aaguid/zero".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&[0; 16], 32, &b.a.id, &cose)),
        ),
    ));
    auths.push((
        "aaguid/other".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&[0x42; 16], 32, &b.a.id, &cose)),
        ),
    ));
    let idl = b.a.id.len() as u16;
    auths.push((
        "credentialId/length-plus-one".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, idl + 1, &b.a.id, &cose)),
        ),
    ));
    auths.push((
        "credentialId/length-minus-one".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, idl - 1, &b.a.id, &cose)),
        ),
    ));
    auths.push((
        "credentialId/length-max".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, u16::MAX, &b.a.id, &cose)),
        ),
    ));
    auths.push((
        "credentialId/cut-short".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, idl, &b.a.id[..10], &[])),
        ),
    ));
    // Extensions.
    let ext_ok = cbor(&C::M(vec![(t("credProtect"), int(1))]));
    for (name, fl, tail) in [
        ("extensions/credProtect", flags | common::ED, ext_ok.clone()),
        (
            "extensions/unknown",
            flags | common::ED,
            cbor(&C::M(vec![(t("made-up"), t("x"))])),
        ),
        (
            "extensions/empty-map",
            flags | common::ED,
            cbor(&C::M(vec![])),
        ),
        (
            "extensions/credProtect-text",
            flags | common::ED,
            cbor(&C::M(vec![(t("credProtect"), t("x"))])),
        ),
        ("extensions/not-a-map", flags | common::ED, cbor(&int(1))),
        ("extensions/missing", flags | common::ED, vec![]),
        ("extensions/without-ED", flags, ext_ok.clone()),
        (
            "extensions/trailing-byte",
            flags | common::ED,
            [&ext_ok[..], &[0]].concat(),
        ),
        ("trailing/one-byte", flags, vec![0]),
        ("trailing/cbor-int", flags, cbor(&int(1))),
    ] {
        let mut a = auth_data(&rp_hash(RP_ID), fl, 0, Some(&acd_good));
        a.extend(tail);
        auths.push((name.into(), a));
    }
    auths.push((
        "credentialId/empty".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, 0, &[], &cose)),
        ),
    ));
    auths.push((
        "authenticatorData/fixed-part-only".into(),
        auth_data(&rp_hash(RP_ID), flags, 0, None),
    ));
    auths.push(("authenticatorData/36-bytes".into(), auth[..36].to_vec()));
    // COSE key fields.
    for (name, key) in cose_variants(&b.a.key) {
        auths.push((name, b.auth_with_cose(&key)));
    }
    for (name, a) in auths {
        c.reg(id(&name), &name, &p, &ch, uh, b.build(&client, &a));
    }

    // Credential IDs: long ones, and the response's id against the attested one.
    for (name, len) in [
        ("credentialId/1023-bytes", 1023usize),
        ("credentialId/1024-bytes", 1024),
    ] {
        let cid = vec![0xc2; len];
        let a = auth_data(
            &rp_hash(RP_ID),
            flags,
            0,
            Some(&acd(&common::AAGUID, len as u16, &cid, &cose)),
        );
        let object = object(t(b.fmt), b.statement(&a, &client), &a);
        c.reg(
            id(name),
            name,
            &p,
            &ch,
            uh,
            reg_json(&client, &object, &cid),
        );
    }
    let good = reg_json(&client, &good_object, &b.a.id);
    for (name, f) in id_variants(&b.a.id) {
        let mut r = good.clone();
        f(&mut r);
        c.reg(id(name), name, &p, &ch, uh, r);
    }
    for (name, handle) in [
        ("userHandle/empty", vec![]),
        ("userHandle/65-bytes", vec![7u8; 65]),
        ("userHandle/64-bytes", vec![7u8; 64]),
    ] {
        c.reg(id(name), name, &p, &ch, &handle, good.clone());
    }

    // Formats and statements.
    let st = b.statement(&auth, &client);
    let st_entries = match &st {
        C::M(e) => e.clone(),
        _ => unreachable!(),
    };
    let self_sig = C::M(vec![
        (t("alg"), int(b.a.key.alg())),
        (t("sig"), C::B(b.a.key.sign(&signed_base(&auth, &client)))),
    ]);
    let mut objs: Vec<(String, Vec<u8>)> = Vec::new();
    let o = |fmt: C, stmt: C| object(fmt, stmt, &auth);
    if b.fmt == "none" {
        objs.push(("none/with-sig".into(), o(t("none"), self_sig.clone())));
        objs.push((
            "none/with-empty-x5c".into(),
            o(t("none"), C::M(vec![(t("x5c"), C::A(vec![]))])),
        ));
        objs.push(("none/statement-array".into(), o(t("none"), C::A(vec![]))));
        objs.push((
            "none/as-packed-self".into(),
            o(t("packed"), self_sig.clone()),
        ));
    } else {
        let mut no_sig = st_entries.clone();
        no_sig.retain(|(k, _)| !matches!(k, C::T(x) if x == "sig"));
        objs.push(("packed/no-sig".into(), o(t("packed"), C::M(no_sig))));
        let mut no_alg = st_entries.clone();
        no_alg.retain(|(k, _)| !matches!(k, C::T(x) if x == "alg"));
        objs.push(("packed/no-alg".into(), o(t("packed"), C::M(no_alg))));
        for alg in [-7i64, -8, -257, -35, -37] {
            if alg != b.a.key.alg() {
                let mut e = st_entries.clone();
                e[0].1 = int(alg);
                objs.push((format!("packed/alg{alg}"), o(t("packed"), C::M(e))));
            }
        }
        let mut e = st_entries.clone();
        e[0].1 = t("ES256");
        objs.push(("packed/alg-text".into(), o(t("packed"), C::M(e))));
        let mut e = st_entries.clone();
        e[1].1 = t("sig");
        objs.push(("packed/sig-text".into(), o(t("packed"), C::M(e))));
        let mut e = st_entries.clone();
        e.push((
            t("x5c"),
            C::A(vec![C::B(vec![0x30, 0x03, 0x02, 0x01, 0x00])]),
        ));
        objs.push(("packed/x5c-garbage".into(), o(t("packed"), C::M(e))));
        let mut e = st_entries.clone();
        e.push((t("ecdaaKeyId"), C::B(vec![1; 32])));
        objs.push(("packed/ecdaaKeyId".into(), o(t("packed"), C::M(e))));
        let mut e = st_entries.clone();
        e.push((t("made-up"), int(1)));
        objs.push(("packed/unknown-member".into(), o(t("packed"), C::M(e))));
        objs.push(("packed/as-none".into(), o(t("none"), st.clone())));
        // Signatures over other data, and other encodings of the right one.
        let oc = client_data("webauthn.create", &other_challenge(), ORIGIN);
        for (name, sig) in signature_variants(b.a, &oc, &auth, &client) {
            let mut e = st_entries.clone();
            e[1].1 = C::B(sig);
            objs.push((name.into(), o(t("packed"), C::M(e))));
        }
    }
    for fmt in [
        "made-up",
        "",
        "NONE",
        "Packed",
        "fido-u2f",
        "tpm",
        "android-key",
        "android-safetynet",
        "apple",
        "compound",
    ] {
        objs.push((
            format!("fmt/{}", if fmt.is_empty() { "empty" } else { fmt }),
            o(t(fmt), st.clone()),
        ));
    }
    objs.push(("fmt/number".into(), o(int(1), st.clone())));
    let fmt_e = (cbor(&t("fmt")), cbor(&t(b.fmt)));
    let st_e = (cbor(&t("attStmt")), cbor(&st));
    let ad_e = (cbor(&t("authData")), cbor(&C::B(auth.clone())));
    objs.push((
        "object/missing-fmt".into(),
        raw_map(&[st_e.clone(), ad_e.clone()]),
    ));
    objs.push((
        "object/missing-attStmt".into(),
        raw_map(&[fmt_e.clone(), ad_e.clone()]),
    ));
    objs.push((
        "object/missing-authData".into(),
        raw_map(&[fmt_e.clone(), st_e.clone()]),
    ));
    objs.push((
        "object/reordered".into(),
        raw_map(&[ad_e.clone(), st_e.clone(), fmt_e.clone()]),
    ));
    objs.push((
        "object/epAtt".into(),
        raw_map(&[
            fmt_e.clone(),
            st_e.clone(),
            ad_e.clone(),
            (cbor(&t("epAtt")), cbor(&C::Bool(true))),
        ]),
    ));
    objs.push((
        "object/unknown-member".into(),
        raw_map(&[
            fmt_e.clone(),
            st_e.clone(),
            ad_e.clone(),
            (cbor(&t("made-up")), cbor(&int(1))),
        ]),
    ));
    objs.push((
        "object/duplicate-fmt".into(),
        raw_map(&[fmt_e.clone(), st_e.clone(), ad_e.clone(), fmt_e.clone()]),
    ));
    objs.push((
        "object/authData-text".into(),
        raw_map(&[
            fmt_e.clone(),
            st_e.clone(),
            (cbor(&t("authData")), cbor(&t("x"))),
        ]),
    ));
    objs.push((
        "object/array".into(),
        cbor(&C::A(vec![t(b.fmt), st.clone(), C::B(auth.clone())])),
    ));
    objs.push((
        "object/trailing-byte".into(),
        [&good_object[..], &[0]].concat(),
    ));
    let mut indefinite = good_object.clone();
    indefinite[0] = 0xbf;
    indefinite.push(0xff);
    objs.push(("object/indefinite-map".into(), indefinite));
    let mut tagged = vec![0xd8, 24];
    tagged.extend(cbor(&C::B(auth.clone())));
    objs.push((
        "object/authData-tagged".into(),
        raw_map(&[fmt_e.clone(), st_e.clone(), (cbor(&t("authData")), tagged)]),
    ));
    let mut long_len = vec![0x5a];
    long_len.extend((auth.len() as u32).to_be_bytes());
    long_len.extend(&auth);
    objs.push((
        "object/authData-long-length".into(),
        raw_map(&[
            fmt_e.clone(),
            st_e.clone(),
            (cbor(&t("authData")), long_len),
        ]),
    ));
    for (name, obj) in objs {
        c.reg(
            id(&name),
            &name,
            &p,
            &ch,
            uh,
            reg_json(&client, &obj, &b.a.id),
        );
    }

    // Random changes. Byte flips leave the statement as it was signed.
    let flip = |rng: &mut Rng, bytes: &[u8]| {
        let mut out = bytes.to_vec();
        let at = rng.below(out.len());
        out[at] ^= 1 << rng.below(8);
        out
    };
    for i in 0..FLIPS {
        let changed = flip(&mut c.rng, &client);
        let object = object(t(b.fmt), st.clone(), &auth);
        c.reg(
            id(&format!("flip/clientDataJSON/{i}")),
            "flip/clientDataJSON",
            &p,
            &ch,
            uh,
            reg_json(&changed, &object, &b.a.id),
        );
    }
    for i in 0..FLIPS {
        let changed = flip(&mut c.rng, &good_object);
        c.reg(
            id(&format!("flip/attestationObject/{i}")),
            "flip/attestationObject",
            &p,
            &ch,
            uh,
            reg_json(&client, &changed, &b.a.id),
        );
    }
    for i in 0..FLIPS {
        let changed = flip(&mut c.rng, &auth);
        let object = object(t(b.fmt), st.clone(), &changed);
        c.reg(
            id(&format!("flip/authenticatorData/{i}")),
            "flip/authenticatorData",
            &p,
            &ch,
            uh,
            reg_json(&client, &object, &b.a.id),
        );
    }
    if b.fmt == "packed" {
        for i in 0..FLIPS {
            let changed = flip(&mut c.rng, &auth);
            c.reg(
                id(&format!("flip/authenticatorData-resigned/{i}")),
                "flip/authenticatorData-resigned",
                &p,
                &ch,
                uh,
                b.build(&client, &changed),
            );
        }
        for i in 0..FLIPS {
            let changed = flip(&mut c.rng, &client);
            c.reg(
                id(&format!("flip/clientDataJSON-resigned/{i}")),
                "flip/clientDataJSON-resigned",
                &p,
                &ch,
                uh,
                b.build(&changed, &auth),
            );
        }
    }
    // Truncation and extension.
    for i in 0..CUTS {
        let cut = |rng: &mut Rng, b: &[u8]| b[..rng.below(b.len())].to_vec();
        let grow = |rng: &mut Rng, b: &[u8]| {
            let n = 1 + rng.below(8);
            let mut out = b.to_vec();
            out.extend((0..n).map(|_| rng.next() as u8));
            out
        };
        let x = cut(&mut c.rng, &client);
        c.reg(
            id(&format!("truncate/clientDataJSON/{i}")),
            "truncate/clientDataJSON",
            &p,
            &ch,
            uh,
            b.build(&x, &auth),
        );
        let x = grow(&mut c.rng, &client);
        c.reg(
            id(&format!("extend/clientDataJSON/{i}")),
            "extend/clientDataJSON",
            &p,
            &ch,
            uh,
            b.build(&x, &auth),
        );
        let x = cut(&mut c.rng, &good_object);
        c.reg(
            id(&format!("truncate/attestationObject/{i}")),
            "truncate/attestationObject",
            &p,
            &ch,
            uh,
            reg_json(&client, &x, &b.a.id),
        );
        let x = grow(&mut c.rng, &good_object);
        c.reg(
            id(&format!("extend/attestationObject/{i}")),
            "extend/attestationObject",
            &p,
            &ch,
            uh,
            reg_json(&client, &x, &b.a.id),
        );
        let x = cut(&mut c.rng, &auth);
        c.reg(
            id(&format!("truncate/authenticatorData/{i}")),
            "truncate/authenticatorData",
            &p,
            &ch,
            uh,
            b.build(&client, &x),
        );
        let x = grow(&mut c.rng, &auth);
        c.reg(
            id(&format!("extend/authenticatorData/{i}")),
            "extend/authenticatorData",
            &p,
            &ch,
            uh,
            b.build(&client, &x),
        );
    }
}

/// Changes to the response's `id`, `rawId` and `type`.
#[allow(clippy::type_complexity)]
fn id_variants(cid: &[u8]) -> Vec<(&'static str, Box<dyn Fn(&mut Value)>)> {
    let other = base64url(&[0xc3; 32]);
    let padded = format!("{}=", base64url(cid));
    let std = b64std(cid);
    let o1 = other.clone();
    let o2 = other.clone();
    vec![
        (
            "id/other",
            Box::new(move |r: &mut Value| r["id"] = json!(o1)),
        ),
        (
            "rawId/other",
            Box::new(move |r: &mut Value| r["rawId"] = json!(o2)),
        ),
        (
            "id/both-other",
            Box::new(move |r: &mut Value| {
                r["id"] = json!(other);
                r["rawId"] = json!(other);
            }),
        ),
        (
            "rawId/missing",
            Box::new(|r: &mut Value| {
                r.as_object_mut().unwrap().remove("rawId");
            }),
        ),
        (
            "id/padded",
            Box::new(move |r: &mut Value| {
                r["id"] = json!(padded);
                r["rawId"] = json!(padded);
            }),
        ),
        (
            "id/standard-alphabet",
            Box::new(move |r: &mut Value| {
                r["id"] = json!(std);
                r["rawId"] = json!(std);
            }),
        ),
        (
            "id/empty",
            Box::new(|r: &mut Value| {
                r["id"] = json!("");
                r["rawId"] = json!("");
            }),
        ),
        (
            "type/other",
            Box::new(|r: &mut Value| r["type"] = json!("password")),
        ),
        (
            "type/trailing-space",
            Box::new(|r: &mut Value| r["type"] = json!("public-key ")),
        ),
    ]
}

/// A change to a COSE key's entries.
type KeyEdit<'a> = &'a dyn Fn(&mut Vec<(C, C)>);

/// Changes to a credential public key.
fn cose_variants(key: &Key) -> Vec<(String, Vec<u8>)> {
    let good = cose_entries(key);
    let mut v: Vec<(String, Vec<u8>)> = Vec::new();
    let mut edit = |name: &str, f: KeyEdit| {
        let mut e = good.clone();
        f(&mut e);
        v.push((name.to_string(), cbor(&C::M(e))));
    };
    let alg = key.alg();
    edit("key/kty-missing", &|e| remove(e, 1));
    edit("key/alg-missing", &|e| remove(e, 3));
    for other in [-7i64, -8, -257, -35, -36, -37, -47, -65535] {
        if other != alg {
            edit(&format!("key/alg{other}"), &|e| set(e, 3, int(other)));
        }
    }
    edit("key/alg-text", &|e| set(e, 3, t("ES256")));
    edit("key/unknown-label", &|e| {
        e.push((int(99), C::B(vec![1, 2, 3])))
    });
    edit("key/text-label", &|e| e.push((t("made-up"), int(1))));
    edit("key/reordered", &|e| e.reverse());
    match key {
        Key::Es256(_) => {
            edit("key/kty-okp", &|e| set(e, 1, int(1)));
            edit("key/kty-rsa", &|e| set(e, 1, int(3)));
            edit("key/kty-text", &|e| set(e, 1, t("EC2")));
            edit("key/crv-p384", &|e| set(e, -1, int(2)));
            edit("key/crv-missing", &|e| remove(e, -1));
            edit("key/private-d", &|e| e.push((int(-4), C::B(vec![7; 32]))));
            let x = get_bytes(&good, -2);
            let y = get_bytes(&good, -3);
            let mut xf = x.clone();
            xf[31] ^= 1;
            edit("key/x-off-curve", &|e| set(e, -2, C::B(xf.clone())));
            edit("key/x-31-bytes", &|e| set(e, -2, C::B(x[1..].to_vec())));
            edit("key/y-33-bytes", &|e| {
                set(e, -3, C::B([&[0u8][..], &y].concat()))
            });
            edit("key/y-missing", &|e| remove(e, -3));
            edit("key/y-bool", &|e| set(e, -3, C::Bool(true)));
            edit("key/zero-point", &|e| {
                set(e, -2, C::B(vec![0; 32]));
                set(e, -3, C::B(vec![0; 32]));
            });
        }
        Key::EdDsa(_) => {
            edit("key/kty-ec2", &|e| set(e, 1, int(2)));
            edit("key/crv-ed448", &|e| set(e, -1, int(7)));
            edit("key/crv-x25519", &|e| set(e, -1, int(4)));
            edit("key/crv-missing", &|e| remove(e, -1));
            edit("key/private-d", &|e| e.push((int(-4), C::B(vec![7; 32]))));
            let x = get_bytes(&good, -2);
            let mut identity = vec![0u8; 32];
            identity[0] = 1;
            edit("key/x-small-order", &|e| set(e, -2, C::B(identity.clone())));
            edit("key/x-31-bytes", &|e| set(e, -2, C::B(x[1..].to_vec())));
            edit("key/x-missing", &|e| remove(e, -2));
            let mut xf = x.clone();
            xf[0] ^= 1;
            edit("key/x-other-point", &|e| set(e, -2, C::B(xf.clone())));
        }
        Key::Rs256(_) => {
            edit("key/kty-ec2", &|e| set(e, 1, int(2)));
            edit("key/private-d", &|e| e.push((int(-3), C::B(vec![7; 256]))));
            edit("key/private-p", &|e| e.push((int(-4), C::B(vec![7; 128]))));
            let n = get_bytes(&good, -1);
            edit("key/e-four-bytes", &|e| set(e, -2, C::B(vec![0, 1, 0, 1])));
            edit("key/e-three", &|e| set(e, -2, C::B(vec![3])));
            edit("key/e-missing", &|e| remove(e, -2));
            edit("key/n-leading-zero", &|e| {
                set(e, -1, C::B([&[0u8][..], &n].concat()))
            });
            edit("key/n-2040-bits", &|e| set(e, -1, C::B(n[1..].to_vec())));
            let mut nf = n.clone();
            nf[255] ^= 2;
            edit("key/n-other", &|e| set(e, -1, C::B(nf.clone())));
        }
    }
    // Encodings: a non-shortest integer, and a label given twice.
    let mut raw: Vec<(Vec<u8>, Vec<u8>)> = good.iter().map(|(k, v)| (cbor(k), cbor(v))).collect();
    let kty = raw[0].1[0];
    raw[0].1 = vec![0x18, kty];
    v.push(("key/kty-not-shortest".into(), raw_map(&raw)));
    let mut raw: Vec<(Vec<u8>, Vec<u8>)> = good.iter().map(|(k, v)| (cbor(k), cbor(v))).collect();
    raw.push(raw[0].clone());
    v.push(("key/kty-twice".into(), raw_map(&raw)));
    v.push(("key/not-a-map".into(), cbor(&C::A(vec![int(1)]))));
    v
}

// ---- Sign-ins -------------------------------------------------------------------------------

struct AuthBase {
    name: String,
    a: Authenticator,
    /// The registration the credential comes from.
    reg: Value,
    reg_challenge: Vec<u8>,
    user_handle: Vec<u8>,
}

impl AuthBase {
    fn data(&self, flags: u8, count: u32) -> Vec<u8> {
        auth_data(&rp_hash(RP_ID), flags, count, None)
    }

    fn sign(&self, client: &[u8], data: &[u8]) -> Vec<u8> {
        self.a.key.sign(&signed_base(data, client))
    }

    fn build(&self, client: &[u8], data: &[u8], uh: Option<&[u8]>) -> Value {
        auth_json(&self.a.id, client, data, &self.sign(client, data), uh)
    }
}

fn sign_ins(c: &mut Corpus, b: &AuthBase) {
    let p = Policy::soft();
    let ch = challenge();
    let id = |g: &str| format!("{}/auth/{g}", b.name);
    let uh = Some(&b.user_handle[..]);
    let client = client_data("webauthn.get", &ch, ORIGIN);
    let flags = b.a.flags;
    let data = b.data(flags, 1);
    let sig = b.sign(&client, &data);
    let good = b.build(&client, &data, uh);
    let disc = "discoverable";
    let known = "user_known";
    c.auth(id("valid"), "valid", &p, &ch, b, 0, disc, good.clone());
    c.auth(
        id("valid/user-known"),
        "valid",
        &p,
        &ch,
        b,
        0,
        known,
        good.clone(),
    );
    c.auth(
        id("valid/user-known-no-handle"),
        "valid",
        &p,
        &ch,
        b,
        0,
        known,
        b.build(&client, &data, None),
    );
    c.auth(
        id("valid/no-counter"),
        "valid",
        &p,
        &ch,
        b,
        0,
        disc,
        b.build(&client, &b.data(flags, 0), uh),
    );
    c.auth(
        id("valid/counter-up"),
        "valid",
        &p,
        &ch,
        b,
        41,
        disc,
        b.build(&client, &b.data(flags, 42), uh),
    );
    c.auth(
        id("valid/not-backed-up"),
        "valid",
        &p,
        &ch,
        b,
        0,
        disc,
        b.build(&client, &b.data(flags & !common::BS, 1), uh),
    );

    for (name, cdata, policy) in client_variants("webauthn.get", &ch, &p) {
        c.auth(
            id(&name),
            &name,
            &policy,
            &ch,
            b,
            0,
            disc,
            b.build(&cdata, &data, uh),
        );
    }

    // Authenticator data fields, signed.
    let mut datas: Vec<(String, Vec<u8>, u32)> = Vec::new();
    datas.push((
        "rpIdHash/other-rp".into(),
        auth_data(&rp_hash("example.org"), flags, 1, None),
        0,
    ));
    let mut h = rp_hash(RP_ID);
    h[0] ^= 0x80;
    datas.push(("rpIdHash/one-bit".into(), auth_data(&h, flags, 1, None), 0));
    datas.push((
        "rpIdHash/origin-not-rp-id".into(),
        auth_data(&rp_hash(ORIGIN), flags, 1, None),
        0,
    ));
    for (bit, name) in [
        (0x01, "UP"),
        (0x02, "RFU1"),
        (0x04, "UV"),
        (0x08, "BE"),
        (0x10, "BS"),
        (0x20, "RFU2"),
        (0x40, "AT"),
        (0x80, "ED"),
    ] {
        datas.push((format!("flags/toggle-{name}"), b.data(flags ^ bit, 1), 0));
    }
    datas.push((
        "flags/not-backup-eligible".into(),
        b.data(common::UP | common::UV, 1),
        0,
    ));
    datas.push(("signCount/equal".into(), b.data(flags, 5), 5));
    datas.push(("signCount/lower".into(), b.data(flags, 4), 5));
    datas.push(("signCount/zero-after-stored".into(), b.data(flags, 0), 5));
    datas.push(("signCount/max".into(), b.data(flags, u32::MAX), 5));
    datas.push(("signCount/wrapped".into(), b.data(flags, 0), u32::MAX));
    let cose = cbor(&b.a.key.cose());
    datas.push((
        "attested/credential-data".into(),
        auth_data(
            &rp_hash(RP_ID),
            flags | common::AT,
            1,
            Some(&acd(&common::AAGUID, 32, &b.a.id, &cose)),
        ),
        0,
    ));
    let ext_ok = cbor(&C::M(vec![(t("credProtect"), int(1))]));
    for (name, fl, tail) in [
        ("extensions/credProtect", flags | common::ED, ext_ok.clone()),
        (
            "extensions/unknown",
            flags | common::ED,
            cbor(&C::M(vec![(t("made-up"), t("x"))])),
        ),
        (
            "extensions/empty-map",
            flags | common::ED,
            cbor(&C::M(vec![])),
        ),
        ("extensions/not-a-map", flags | common::ED, cbor(&int(1))),
        ("extensions/missing", flags | common::ED, vec![]),
        ("extensions/without-ED", flags, ext_ok.clone()),
        (
            "extensions/trailing-byte",
            flags | common::ED,
            [&ext_ok[..], &[0]].concat(),
        ),
        ("trailing/one-byte", flags, vec![0]),
        ("trailing/cbor-int", flags, cbor(&int(1))),
    ] {
        let mut d = b.data(fl, 1);
        d.extend(tail);
        datas.push((name.into(), d, 0));
    }
    datas.push(("authenticatorData/36-bytes".into(), data[..36].to_vec(), 0));
    for (name, d, stored) in datas {
        c.auth(
            id(&name),
            &name,
            &p,
            &ch,
            b,
            stored,
            disc,
            b.build(&client, &d, uh),
        );
    }

    // Signatures over other data, and other encodings of the right one.
    let oc = client_data("webauthn.get", &other_challenge(), ORIGIN);
    for (name, s) in signature_variants(&b.a, &oc, &data, &client) {
        c.auth(
            id(name),
            name,
            &p,
            &ch,
            b,
            0,
            disc,
            auth_json(&b.a.id, &client, &data, &s, uh),
        );
    }
    let reg_sig = {
        let object = passkey_verify::from_base64url(
            b.reg["response"]["attestationObject"].as_str().unwrap(),
        )
        .unwrap();
        passkey_verify::cbor::decode(&object)
            .unwrap()
            .get_text("attStmt")
            .and_then(|s| s.get_text("sig"))
            .and_then(|s| s.as_bytes())
            .map(<[u8]>::to_vec)
    };
    if let Some(s) = reg_sig {
        c.auth(
            id("sig/from-registration"),
            "sig/from-registration",
            &p,
            &ch,
            b,
            0,
            disc,
            auth_json(&b.a.id, &client, &data, &s, uh),
        );
    }

    // IDs, user handles and type.
    for (name, f) in id_variants(&b.a.id) {
        let mut r = good.clone();
        f(&mut r);
        c.auth(id(name), name, &p, &ch, b, 0, disc, r);
    }
    let with_uh = |v: Option<Value>| {
        let mut r = good.clone();
        match v {
            Some(v) => r["response"]["userHandle"] = v,
            None => {
                r["response"].as_object_mut().unwrap().remove("userHandle");
            }
        }
        r
    };
    c.auth(
        id("userHandle/other"),
        "userHandle/other",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(Some(json!(base64url(b"user-9999")))),
    );
    c.auth(
        id("userHandle/other-user-known"),
        "userHandle/other",
        &p,
        &ch,
        b,
        0,
        known,
        with_uh(Some(json!(base64url(b"user-9999")))),
    );
    c.auth(
        id("userHandle/missing"),
        "userHandle/missing",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(None),
    );
    c.auth(
        id("userHandle/null"),
        "userHandle/null",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(Some(Value::Null)),
    );
    c.auth(
        id("userHandle/empty"),
        "userHandle/empty",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(Some(json!(""))),
    );
    c.auth(
        id("userHandle/padded"),
        "userHandle/padded",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(Some(json!(format!("{}=", base64url(&b.user_handle))))),
    );
    c.auth(
        id("userHandle/prefix"),
        "userHandle/other",
        &p,
        &ch,
        b,
        0,
        disc,
        with_uh(Some(json!(base64url(&b.user_handle[..4])))),
    );

    // Random changes, not re-signed.
    let flip = |rng: &mut Rng, bytes: &[u8]| {
        let mut out = bytes.to_vec();
        let at = rng.below(out.len());
        out[at] ^= 1 << rng.below(8);
        out
    };
    for (part, bytes) in [
        ("clientDataJSON", &client),
        ("authenticatorData", &data),
        ("signature", &sig),
    ] {
        for i in 0..FLIPS {
            let x = flip(&mut c.rng, bytes);
            let r = match part {
                "clientDataJSON" => auth_json(&b.a.id, &x, &data, &sig, uh),
                "authenticatorData" => auth_json(&b.a.id, &client, &x, &sig, uh),
                _ => auth_json(&b.a.id, &client, &data, &x, uh),
            };
            let g = format!("flip/{part}");
            c.auth(id(&format!("{g}/{i}")), &g, &p, &ch, b, 0, disc, r);
        }
        for i in 0..CUTS {
            let cut = bytes[..c.rng.below(bytes.len())].to_vec();
            let n = 1 + c.rng.below(8);
            let mut grow = bytes.to_vec();
            grow.extend((0..n).map(|_| c.rng.next() as u8));
            for (kind, x) in [("truncate", cut), ("extend", grow)] {
                let r = match part {
                    "clientDataJSON" => auth_json(&b.a.id, &x, &data, &sig, uh),
                    "authenticatorData" => auth_json(&b.a.id, &client, &x, &sig, uh),
                    _ => auth_json(&b.a.id, &client, &data, &x, uh),
                };
                let g = format!("{kind}/{part}");
                c.auth(id(&format!("{g}/{i}")), &g, &p, &ch, b, 0, disc, r);
            }
        }
    }
    // Signed changes to the authenticator data: every flipped bit, signed again.
    for i in 0..FLIPS {
        let x = flip(&mut c.rng, &data);
        let g = "flip/authenticatorData-resigned";
        c.auth(
            id(&format!("{g}/{i}")),
            g,
            &p,
            &ch,
            b,
            0,
            disc,
            b.build(&client, &x, uh),
        );
    }
    for i in 0..FLIPS {
        let x = flip(&mut c.rng, &client);
        let g = "flip/clientDataJSON-resigned";
        c.auth(
            id(&format!("{g}/{i}")),
            g,
            &p,
            &ch,
            b,
            0,
            disc,
            b.build(&x, &data, uh),
        );
    }
}

// ---- The W3C vectors ------------------------------------------------------------------------

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors(c: &mut Corpus) {
    let file: Value =
        serde_json::from_str(include_str!("../../tests/data/w3c-test-vectors.json")).unwrap();
    for v in file["vectors"].as_array().unwrap() {
        let name = v["name"].as_str().unwrap();
        let r = &v["registration"];
        let object = hex(r["attestationObject"].as_str().unwrap());
        let decoded = passkey_verify::cbor::decode(&object).unwrap();
        let auth = decoded.get_text("authData").unwrap().as_bytes().unwrap();
        let cid = passkey_verify::AuthenticatorData::parse(auth)
            .unwrap()
            .attested
            .unwrap()
            .credential_id;
        let client = hex(r["clientDataJSON"].as_str().unwrap());
        let reg_ch = hex(r["challenge"].as_str().unwrap());
        let reg = reg_json(&client, &object, &cid);
        let a = &v["authentication"];
        let auth_ch = hex(a["challenge"].as_str().unwrap());
        let a_client = hex(a["clientDataJSON"].as_str().unwrap());
        let a_data = hex(a["authenticatorData"].as_str().unwrap());
        let a_sig = hex(a["signature"].as_str().unwrap());
        let sign_in = auth_json(&cid, &a_client, &a_data, &a_sig, None);
        let base = AuthBase {
            name: format!("w3c/{name}"),
            a: Authenticator::new(Key::es256()),
            reg: reg.clone(),
            reg_challenge: reg_ch.clone(),
            user_handle: b"user".to_vec(),
        };
        let mut policies = vec![("", Policy::w3c())];
        if name.contains("crossOrigin") || name.contains("topOrigin") {
            policies.push((
                "/top-origin-allowed",
                Policy::w3c().with_top("https://example.com"),
            ));
        }
        let certificate = [
            "packed-es256",
            "packed-rs256",
            "packed-eddsa",
            "packed-es384",
            "packed-es512",
            "packed-ed448",
            "tpm-es256",
            "android-key-es256",
            "apple-es256",
            "fido-u2f-es256",
        ]
        .contains(&name);
        if certificate {
            let mut p = Policy::w3c();
            p.accept_unverified = true;
            policies.push(("/unverified-accepted", p));
        }
        for (suffix, p) in &policies {
            c.reg(
                format!("w3c/{name}/reg/valid{suffix}"),
                "w3c/valid",
                p,
                &reg_ch,
                b"user",
                reg.clone(),
            );
            c.auth(
                format!("w3c/{name}/auth/valid{suffix}"),
                "w3c/valid",
                p,
                &auth_ch,
                &base,
                0,
                "user_known",
                sign_in.clone(),
            );
        }
        if name == "none-es256" || name == "packed-self-es256" {
            let p = Policy::w3c();
            let flip = |rng: &mut Rng, bytes: &[u8]| {
                let mut out = bytes.to_vec();
                let at = rng.below(out.len());
                out[at] ^= 1 << rng.below(8);
                out
            };
            for i in 0..VECTOR_FLIPS {
                let x = flip(&mut c.rng, &client);
                c.reg(
                    format!("w3c/{name}/reg/flip/clientDataJSON/{i}"),
                    "w3c/flip/clientDataJSON",
                    &p,
                    &reg_ch,
                    b"user",
                    reg_json(&x, &object, &cid),
                );
                let x = flip(&mut c.rng, &object);
                c.reg(
                    format!("w3c/{name}/reg/flip/attestationObject/{i}"),
                    "w3c/flip/attestationObject",
                    &p,
                    &reg_ch,
                    b"user",
                    reg_json(&client, &x, &cid),
                );
                let x = flip(&mut c.rng, &a_client);
                c.auth(
                    format!("w3c/{name}/auth/flip/clientDataJSON/{i}"),
                    "w3c/flip/clientDataJSON",
                    &p,
                    &auth_ch,
                    &base,
                    0,
                    "user_known",
                    auth_json(&cid, &x, &a_data, &a_sig, None),
                );
                let x = flip(&mut c.rng, &a_data);
                c.auth(
                    format!("w3c/{name}/auth/flip/authenticatorData/{i}"),
                    "w3c/flip/authenticatorData",
                    &p,
                    &auth_ch,
                    &base,
                    0,
                    "user_known",
                    auth_json(&cid, &a_client, &x, &a_sig, None),
                );
                let x = flip(&mut c.rng, &a_sig);
                c.auth(
                    format!("w3c/{name}/auth/flip/signature/{i}"),
                    "w3c/flip/signature",
                    &p,
                    &auth_ch,
                    &base,
                    0,
                    "user_known",
                    auth_json(&cid, &a_client, &a_data, &x, None),
                );
            }
        }
    }
}

/// Writes the corpus to `path`.
pub fn write(path: &str) -> Result<(), String> {
    let mut c = Corpus {
        out: String::new(),
        count: 0,
        rng: Rng(SEED),
    };
    vectors(&mut c);
    for (alg, key) in [
        ("es256", Key::es256 as fn() -> Key),
        ("eddsa", Key::eddsa),
        ("rs256", Key::rs256),
    ] {
        for fmt in ["none", "packed"] {
            let a = Authenticator::new(key());
            registrations(
                &mut c,
                &RegBase {
                    name: format!("{alg}-{fmt}"),
                    a: &a,
                    fmt,
                },
            );
        }
        let a = Authenticator::new(key());
        let reg = RegBase {
            name: String::new(),
            a: &a,
            fmt: "none",
        }
        .build(
            &client_data("webauthn.create", &challenge(), ORIGIN),
            &RegBase {
                name: String::new(),
                a: &a,
                fmt: "none",
            }
            .auth(),
        );
        let base = AuthBase {
            name: alg.to_string(),
            a,
            reg,
            reg_challenge: challenge(),
            user_handle: common::USER.to_vec(),
        };
        sign_ins(&mut c, &base);
    }
    std::fs::write(path, &c.out).map_err(|e| format!("{path}: {e}"))?;
    eprintln!("{} cases written to {path}", c.count);
    Ok(())
}
