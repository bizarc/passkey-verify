# Differential test

Test plan 1.6. passkey-verify, webauthn-rs and SimpleWebAuthn check the same registrations and
sign-ins: valid ones, and thousands of altered ones. The test fails if passkey-verify accepts a
case that another library refuses, unless that difference is explained below.

This directory is its own Cargo workspace with its own `Cargo.lock`, like `../fuzz`. The other
libraries never enter passkey-verify's build, its dependencies or its package.

## The libraries

| Library | Version | Language |
|---|---|---|
| passkey-verify | this repository (`path = ".."`) | Rust |
| [webauthn-rs-core](https://crates.io/crates/webauthn-rs-core) | 0.6.3, pinned with `=` | Rust |
| [@simplewebauthn/server](https://www.npmjs.com/package/@simplewebauthn/server) | 14.2.1, pinned in `package.json` and `package-lock.json` | TypeScript, run on Node 22 |

webauthn-rs-core is the crate under `webauthn-rs` that verifies from raw inputs. Its own docs
call it "experts only"; the harness uses it because the safe wrapper makes its own challenges.

## How to run it

```sh
cd differential
cargo build --release
(cd simplewebauthn && npm ci --ignore-scripts)
mkdir -p out
./target/release/passkey-verify-differential corpus out/corpus.jsonl
./target/release/passkey-verify-differential run out/corpus.jsonl out/rust.jsonl
node simplewebauthn/run.mjs out/corpus.jsonl out/js.jsonl
./target/release/passkey-verify-differential compare out/corpus.jsonl out/rust.jsonl out/js.jsonl
```

It takes a few seconds once built. CI runs it on each pull request and weekly
(`.github/workflows/differential.yml`).

`compare` prints the outcome table and checks the pass bar. Every case that passkey-verify accepts
and another library refuses must match a rule in `src/explained.rs`, and the list of them must
equal `expected-differences.txt` line for line. A new difference fails, and so does an expected
one that goes away. After a change you have checked, `compare ... --write-expected` rewrites the
file.

## The corpus

`corpus` writes one JSON line per case: the response as the browser's JSON (base64url fields),
and the ceremony's parameters (RP ID, origin, allowed top-level origins, challenge, user handle,
user verification, attestation policy). A sign-in also carries the registration of its
credential and the stored counter. Each library registers that credential itself, then checks the
sign-in. Everything is made from a fixed seed, so the corpus is the same on every run.

6,968 cases: 4,398 registrations and 2,570 sign-ins.

- **Valid:** the 15 W3C vectors, and responses from the tests' software authenticator
  (`../tests/common`) with ES256, EdDSA and RS256 keys, attestation `none` and `packed` self
  attestation, and sign-ins with and without a user handle and a counter.
- **Byte flips:** one random bit in the client data, the attestation object, the authenticator
  data, or the signature. For packed registrations and for sign-ins, also flips that are signed
  again, so the change reaches the checks behind the signature.
- **Changed fields:** the client data's `type`, `challenge`, `origin`, `crossOrigin` and
  `topOrigin`, duplicate members, `tokenBinding` and malformed JSON; the RP ID hash, each flag
  bit, the counter, the credential ID and its length, the AAGUID, extensions; the COSE key's
  `kty`, `alg`, `crv`, coordinates, `n` and `e`, private parts and encodings; `fmt`, the statement
  and the attestation object's members; `id`, `rawId`, `type` and the user handle.
- **Truncation and extension** of each part.
- **Signatures over other data:** another key, other client data, the authenticator data alone,
  and other encodings of the right signature (high S, DER that is not minimal, Ed25519 S + L,
  RSA with a leading zero).

## Policies

Each library is set as close to passkey-verify as it allows: one RP ID, one exact origin, the
case's challenge, ES256, EdDSA and RS256 allowed, and no trust anchors. passkey-verify runs with
`accept_unverified_attestation` false, so it accepts only `none` and self attestation, except for
the W3C certificate vectors run a second time with it true.

What could not be aligned:

- **webauthn-rs, user verification.** passkey-verify's `Preferred` checks nothing. webauthn-rs's
  `preferred` still requires UV at sign-in from a credential registered with UV, so the harness
  uses its `discouraged` for these cases.
- **webauthn-rs, top-level origins.** It has no setting for them and refuses every cross-origin
  registration (`allow_cross_origin` is private and false).
- **webauthn-rs, attestation.** With no CA list it still verifies certificate statements, but
  not their chains. passkey-verify does not verify them at all.
- **SimpleWebAuthn, attestation.** It has no setting to refuse certificate attestation. It checks
  chains against its own built-in roots.
- **SimpleWebAuthn, sign-in.** Its credential is the COSE key it re-encodes at registration, not
  the bytes the authenticator sent.
- **Neither checks the user handle**, which they leave to the caller. passkey-verify checks it.

## Outcomes

| passkey-verify | webauthn-rs | SimpleWebAuthn | cases |
|---|---|---|---:|
| accept | accept | accept | 511 |
| accept | accept | refuse | 12 |
| accept | refuse | accept | 316 |
| accept | refuse | refuse | 23 |
| refuse | accept | accept | 161 |
| refuse | accept | refuse | 162 |
| refuse | refuse | accept | 399 |
| refuse | refuse | refuse | 5,384 |

## Defects it found in passkey-verify

Three, fixed in `../src`, each with a test in `../tests/rules.rs` that needs no other library:

1. **A padded challenge was accepted.** passkey-verify decoded the client data's challenge and
   compared bytes, so `...=` passed. §7.1 step 8 and §7.2 step 12 say C.challenge equals the
   base64url encoding of the challenge, which has no padding (§3). It now compares the strings.
   SimpleWebAuthn refused these. Test: `client_data_challenge_must_be_the_exact_base64url_string`.
2. **CBOR numbers not in their shortest form were accepted.** §2.4: decoders SHOULD reject CBOR
   that is not in the CTAP2 canonical form. The decoder now refuses an integer or length written
   in more bytes than it needs. SimpleWebAuthn refused these. Test:
   `cbor_numbers_must_be_in_their_shortest_form`.
3. **RSA `n` or `e` with a leading zero byte was accepted.** RFC 8230 §4: each MUST use the
   minimum number of octets. They are now refused. webauthn-rs refused these. Test:
   `rs256_n_and_e_must_have_no_leading_zero`.

## Explained differences

passkey-verify accepts and the other library refuses, for a reason outside the specification or
stricter than it. Counts are cases in `expected-differences.txt`.

| Library | Rule | Cases | Why | Their source |
|---|---|---:|---|---|
| webauthn-rs | no Ed25519 keys | 247 | It doesn't support EdDSA keys at all, so every EdDSA case is refused. A library limit. | `webauthn-rs-core-0.6.3/src/crypto.rs:511` |
| webauthn-rs | client data not read with UTF-8 decode | 24 | It parses the client data's bytes as JSON, so a leading byte order mark or an invalid UTF-8 byte refuses it. §7.1 step 5 and §7.2 step 9 run UTF-8 decode first, which drops the mark and turns invalid bytes into U+FFFD; passkey-verify and SimpleWebAuthn do. | `webauthn-rs-core-0.6.3` (`serde_json::from_slice` on `clientDataJSON`) |
| webauthn-rs | duplicate client data members | 24 | Its typed JSON parser refuses a member given twice. §7.1 step 6 and §7.2 step 10 leave the JSON parser to the implementation; passkey-verify, like SimpleWebAuthn, takes the last. | `webauthn-rs-proto-0.6.3/src/options.rs:375` (serde derive) |
| webauthn-rs | no allowed top-level origins | 8 | It refuses every cross-origin registration. §7.1 step 10 lets the relying party allow a frame, as passkey-verify does when asked. | `webauthn-rs-core-0.6.3/src/core.rs:499` |
| webauthn-rs | rawId required | 8 | Its JSON type requires `rawId`. passkey-verify checks `id` against the credential, and `rawId` when present. | `webauthn-rs-proto-0.6.3/src/attest.rs:172`, `auth.rs:163` |
| webauthn-rs | tokenBinding must be an object | 8 | A string `tokenBinding` fails its typed parser. Level 3 reserves the member and gives the relying party no step for it (§5.8.1). | `webauthn-rs-proto-0.6.3/src/options.rs:390` |
| webauthn-rs | typed extension outputs | 6 | It parses `credProtect` into a fixed type and refuses a text value. The extension wasn't requested. §7.1 says the relying party "MAY ignore any or all extension outputs", and passkey-verify reads only `credProps` and `prf`. | `webauthn-rs-core-0.6.3/src/internals.rs:187` |
| webauthn-rs | ECDAA packed attestation | 3 | It refuses a packed statement with `ecdaaKeyId`. Level 3 removed ECDAA: the statement has `alg`, `sig` and no `x5c`, which is self attestation (§8.2). | `webauthn-rs-core-0.6.3/src/attestation.rs:453` |
| webauthn-rs | RSA exponent must be 3 bytes | 1 | It accepts only `e` of exactly 3 bytes and `n` of 256. `e` = 3 is a valid exponent. A library limit. | `webauthn-rs-core-0.6.3/src/crypto.rs:263` |
| SimpleWebAuthn | tokenBinding status checked | 18 | It refuses a `tokenBinding` that is not an object, or whose status is unknown. Level 3 reserves the member, says unknown values are ignored, and has no relying-party step for it (§5.8.1). | `esm/registration/verifyRegistrationResponse.js:85`, `esm/authentication/verifyAuthenticationResponse.js:90` |
| SimpleWebAuthn | rawId required | 9 | It requires `id` and `rawId` to be the same string. passkey-verify checks `id` against the credential, and `rawId` when present. | `esm/registration/verifyRegistrationResponse.js:48`, `esm/authentication/verifyAuthenticationResponse.js:37` |
| both | certificate attestation, accepted unverified by request | 14 | The W3C certificate vectors, run with `accept_unverified_attestation` true. passkey-verify doesn't verify certificate attestation and says so: it reports `Attestation::Unverified`. The others verify the statement or the chain and refuse these vectors' test certificates. | (passkey-verify's documented gap; see "Not yet done" in `../README.md`) |

Confidence: high for all but `rawId required`. That one is medium: the specification's JSON form
(`RegistrationResponseJSON`, `AuthenticationResponseJSON`) marks `rawId` as required, but its
verification procedures work on the credential, whose `rawId` is the decoded `id`, and
passkey-verify checks `id`.

Note on the last row: passkey-verify's default is `accept_unverified_attestation` true. Under that
default, a `packed` statement with an `x5c` is not verified at all, so a bad signature in it is
accepted as unverified. That is documented, and it is why the aligned policy here sets it false.

## Where passkey-verify refuses and another accepts

Not failures of the pass bar. By theme (case counts are from the last run):

- **webauthn-rs accepts what passkey-verify refuses:**
  - authenticator data with bytes after what the flags announce (trailing bytes, extensions
    without ED, an extended part: about 56 cases), and an assertion with attested credential data;
  - CBOR passkey-verify refuses: tags, indefinite lengths, duplicate COSE labels, non-shortest
    numbers, a credential ID length one short that leaves a tag before the key;
  - a response `id` or `rawId` that is not the credential's, and `type` other than `public-key`
    at registration;
  - a `none` statement that is not empty, or a packed statement under `fmt: "none"`;
  - origins that are not the exact string: a trailing slash, `:443`, upper case (it compares
    parsed URLs);
  - a cross-origin sign-in (it checks `crossOrigin` only at registration), and `topOrigin`
    without `crossOrigin`;
  - COSE keys with private parts;
  - a user handle that is missing or not the owner's (left to the caller);
  - a credential ID of 1024 bytes in the attested data (it checks only that it fits).
- **SimpleWebAuthn accepts what passkey-verify refuses:**
  - invalid public keys at registration: off-curve points, wrong lengths, wrong `kty` or `crv`,
    small-order Ed25519 keys, private parts, an `alg` that doesn't fit the key type;
  - an attested credential ID that is not the response's `id` (about 180 of the flip cases);
  - bytes after the attestation object, an `attStmt` that is an array, a credential ID of 1024
    bytes, attested data in an assertion;
  - `crossOrigin: true` without `topOrigin`, which it allows for Safari, and non-boolean
    `crossOrigin`;
  - a changed backup-eligible flag at sign-in, and any user handle;
  - signatures with trailing bytes after the DER.
- **Both accept** the W3C certificate vectors that passkey-verify refuses under the aligned
  policy, and the W3C `crossOrigin` vector, which names no `topOrigin`.

The first run found two cases of passkey-verify refusing input the specification calls valid. Both are fixed:

- **A byte order mark before the client data.** §7.1 step 5 and §7.2 step 9 run "UTF-8 decode",
  which drops a leading byte order mark. passkey-verify now does too.
- **Invalid UTF-8 in the client data.** "UTF-8 decode" replaces invalid bytes with U+FFFD rather
  than failing, and passkey-verify now does the same. An invalid byte in the challenge or the
  origin still fails those checks.

webauthn-rs refuses both, as "client data not read with UTF-8 decode" above.
