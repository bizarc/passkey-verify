# passkey-verify

Verifies WebAuthn passkey registrations and sign-ins for a relying party, in pure Rust.

**Status: 0.1.3, not yet reviewed by anyone outside the project.** It passes the W3C
specification's test vectors and its own tests, but no outside security review has been
done. Read the code before you rely on it.

It is the server half of a passkey ceremony and only that. It checks what a browser returns
from `navigator.credentials.create()` and `navigator.credentials.get()`. It makes no
challenges, stores nothing and makes no network calls. It is built on the RustCrypto crates
with no OpenSSL, needs no random number source, and builds for `wasm32-unknown-unknown`.

```rust
use passkey_verify::{AuthenticationResponse, Flow, RegistrationResponse, RelyingParty};

let rp = RelyingParty::new("example.com", "https://example.com");

// Registration: your challenge, the browser's response as JSON, and the user handle you put
// in the creation options.
let response: RegistrationResponse = serde_json::from_str(json)?;
let mut credential = rp.register(&response, &challenge, &user_handle)?;
// Store `credential` (it serializes with serde), keyed by `credential.id`.

// Sign-in: look the stored credential up by `response.credential_id()`, then check it.
let response: AuthenticationResponse = serde_json::from_str(json)?;
let assertion = rp.authenticate(&response, &challenge, &credential, Flow::Discoverable)?;
credential.update(&assertion); // and store it again
```

## What it checks

Each check follows a numbered step of the W3C Web Authentication Level 3 Recommendation of
25 August 2026 (§7.1 registration, §7.2 authentication), and each `Error` variant names its
step.

- **Client data:** read with UTF-8 decode, as the specification says (a leading byte order
  mark is dropped); the ceremony type, the challenge (the exact base64url string), an exact
  origin from your list, and cross-origin frames (refused unless their top-level origin is one
  you allow).
- **Authenticator data:** the RP ID hash, user presence, user verification (required by
  default), the backup flags, the credential ID length (at most 1023 bytes), and that
  nothing follows what the flags announce.
- **Keys:** ES256 (P-256), EdDSA (Ed25519, verified strictly, small-order keys refused) and
  RS256 (2048 to 4096 bits, `n` and `e` with no leading zero). Keys that carry private parts
  are refused.
- **Attestation:** `none`, and `packed` self-attestation, are verified. Certificate-based
  attestation (`packed` with `x5c`, `tpm`, `android-key`, `android-safetynet`, `fido-u2f`,
  `apple`, `compound`) is reported as unverified, or refused if you set
  `accept_unverified_attestation` to false. Unknown formats are refused.
- **Sign-ins:** the credential ID, the user handle against the credential's owner, the
  signature, the signature counter (it must go up when either side keeps one), and that
  backup eligibility hasn't changed since registration.
- **Extensions:** `credProps.rk` and `prf.enabled` are recorded. PRF outputs are never read:
  they are secrets for the browser, not the server.

It parses CBOR with its own small decoder, which accepts only what WebAuthn sends: no tags,
floats or indefinite lengths, no duplicate map keys, integers and lengths only in their
shortest form, at most 16 levels of nesting, and every length checked against the input before
anything is allocated.

## Where it is stricter than the specification

- A cross-origin ceremony that doesn't name its `topOrigin` is refused. The specification
  leaves this to the relying party; without the top-level origin you can't tell who framed
  the ceremony.
- A signature counter that doesn't increase is an error, not a warning.
- User verification is required unless you choose `UserVerification::Preferred`.

## What it leaves to you

- A fresh random challenge for each ceremony, used once, and only for the ceremony
  (registration or sign-in) and the session it was issued to. The crate compares the
  challenge you pass; it can't tell whose it was or whether it was used before.
- Refusing a credential ID that is already registered (§7.1 step 26).
- Finding the stored credential by the response's ID, and refusing one you didn't offer in
  `allowCredentials` (§7.2 step 5).
- Where you identified the user before the sign-in (`Flow::UserKnown`), refusing a credential
  that isn't theirs: its `user_handle` must be that user's (§7.2 step 6). The crate isn't
  told who you identified, so it accepts another user's credential used validly.
- Storing the updated counter and backup state after each sign-in (§7.2 step 24).

## Tests

- The 15 test vectors of the WebAuthn Level 3 specification (§16), in
  `tests/data/w3c-test-vectors.json`, taken from the editor's draft on 11 December 2026.
- A software authenticator that makes real ES256, EdDSA and RS256 responses, with a test
  that each check refuses a response that breaks it. [tests/RULES.md](tests/RULES.md) maps
  each rule under "What it checks" to the test that breaks only that rule.
- Mutation tests on stable Rust: thousands of random one-byte changes to valid responses.
  Nothing may panic, and no change to a signed sign-in may still verify.
- Coverage-guided fuzz targets with `cargo fuzz`, in `fuzz/`: the CBOR decoder, authenticator
  data, COSE keys, both ceremonies, and a target that changes valid signed sign-ins and fails
  if a changed one is accepted. They run a minute each on every pull request and 24 hours each
  a week; see [fuzz/README.md](fuzz/README.md).
- A differential test against webauthn-rs and SimpleWebAuthn, in `differential/`: about 7,000
  valid and altered responses through all three. It fails if passkey-verify accepts one that
  another refuses, unless that difference is explained; see
  [differential/README.md](differential/README.md).
- Real browsers, each with a virtual authenticator, in `browser/`: Chrome and Firefox register and sign
  in, and Safari is tested in part. They run on every pull request and weekly; see
  [browser/README.md](browser/README.md) and [RESULTS.md](RESULTS.md).

```sh
cargo test
cargo build --target wasm32-unknown-unknown
```

## Not yet done

- Verifying attestation certificate chains, and the FIDO Metadata Service.
- ES384, ES512 and Ed448 keys (the specification's vectors for them are refused today).
- An outside security review.
- A test with real devices: phones, laptops and security keys.

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. The test vectors in `tests/data/w3c-test-vectors.json` are from the W3C Web
Authentication specification, copyright © W3C, used under the W3C Software and Document
License.
