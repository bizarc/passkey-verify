# Results: browsers, ML-DSA keys, dependencies and timing

What was checked in passkey-verify, with the command for each result, the machine, and what the check
does not show. The browsers were run on 25 December 2026, with the code of release 0.1.3. The rest is of
24 December 2026, with rustc 1.101.0, at commit
[`102633b`](https://github.com/bizarc/passkey-verify/commit/102633b). The ML-DSA section is of 25
December 2026, on the change that added the feature, which is in no release yet.

**The timing fix below is in release 0.1.3.** A user of 0.1.2 or earlier does not have it.

These are the checks of the project itself. They are not an independent audit, and there was none.

## Real browsers, with virtual authenticators

**Result: no defect found in passkey-verify.** Chrome and Firefox register and sign in, and each refusal
that they can be made to cause is the right one. Safari was tested in part: its virtual authenticator
completes no ceremony.

A browser runs `navigator.credentials.create()` and `.get()` against a local server that checks the
responses with passkey-verify. The browser or its authenticator is put in the wrong state, and no byte of
a response is changed on the way.

| What was tested | Chrome 159 (Linux) | Firefox 162 (Linux) | Safari 27.2 (macOS) |
|---|---|---|---|
| Registration and sign-in with ES256 | accepted | accepted | cannot run |
| The same with EdDSA and with RS256 | accepted | cannot run | cannot run |
| An algorithm that is not allowed | refused | refused | cannot run |
| Another origin with the same RP ID; another challenge | refused | refused | refused |
| Another RP ID | refused | refused | cannot run |
| A sign-in in a cross-origin frame | refused, accepted if allowed | refused, accepted if allowed | refused |
| A registration in a cross-origin frame | refused, accepted if allowed | refused, accepted if allowed | the browser refuses |
| Another user's credential; a signature by another key | refused | refused | cannot run |
| A sign-in with no user handle, where the credential has to say who it is | refused | cannot run | cannot run |
| No user verification | refused, accepted if only preferred | refused, accepted if only preferred | cannot run |
| No user presence, or a broken signature, by a flaw of the authenticator | refused | cannot run | cannot run |
| A counter that stays or goes back (a cloned authenticator) | refused | refused | cannot run |
| Backup flags: recorded, eligibility that changed, backed up but not eligible | as expected | cannot run | cannot run |
| Attestation | certificate: reported, or refused by the policy | self-attestation: verified | cannot run |
| A U2F security key | accepted if verification is only preferred | cannot run | cannot run |
| PRF: support is recorded, and the page gets a stable output | yes | yes | cannot run |
| PRF: a sign-in that asks for the output | accepted | cannot run | cannot run |

- "Cannot run" is a limit of the browser's virtual authenticator, and says nothing about real devices.
  Each one that a scenario covers is run all the same, and has to fail for the reason on record. When a
  browser learns it, CI fails until the entry is taken out.
- Firefox's virtual authenticator makes ES256 keys only. It adds the PRF data to a sign-in after it signed,
  and without the flag that announces it. passkey-verify refuses that, and the signature does not cover it.
- Safari's virtual authenticator never answers for a passkey. As a security key it sends the hash of an
  empty RP ID, and puts a new credential's data in a sign-in. passkey-verify refuses both. What Safari
  itself writes, the client data, was tested.
- With 15 checks taken out of a copy of passkey-verify, each of the 18 scenarios that expect a refusal by
  it failed in Chrome.
- The run: [Chrome, Firefox and Safari](https://github.com/bizarc/passkey-verify/actions/runs/51728492266).
  To repeat it: [browser/README.md](browser/README.md). CI runs it on each change and weekly.

### Limits

- **A virtual authenticator is not a real device.** No iPhone, Android phone, Touch ID, Windows Hello or
  security key was tested. That needs a person with the devices, and has not been done.
- Safari has no accepted sign-in here, and so no evidence that a real one is accepted.
- Edge, and Chrome and Firefox on phones, were not run. Neither was a browser in a window: Chrome and
  Firefox ran headless.
- The pages were on `localhost`, over HTTP. A real site is on HTTPS.
- What an attacker changes in a response is tested elsewhere: in `tests/`, `fuzz/` and `differential/`.

## ML-DSA keys, with the feature `ml-dsa`

**Result: no defect found.** Every known answer from outside gives the answer it should, and each
rule of an ML-DSA key and signature has a test that breaks only that rule. The feature is off unless
asked for, and a build without it refuses such a key.

What the texts fix, read on 25 December 2026:

- RFC 9964 (May 2026, Standards Track; no errata) defines the key type AKP (`kty` 7) with `pub`
  under label -1 and `priv` under -2, and `alg` -48, -49 and -50 for ML-DSA-44, ML-DSA-65 and
  ML-DSA-87. The signature is FIPS 204's pure ML-DSA with an empty context; HashML-DSA is not
  specified. The IANA COSE registry (updated 13 November 2026) lists all six entries with RFC 9964
  as their reference and none as temporary.
- WebAuthn Level 3 (Recommendation, 25 August 2026), the Level 4 working draft (15 September 2026)
  and CTAP 2.2 and 2.3 have no text on ML-DSA or AKP, and no test vector. Only WebAuthn's general
  rules for a credential key apply. Test vectors are proposed in an open issue of the WebAuthn
  repository (2393), and are not in a specification.

| What was checked | Result | Command |
|---|---|---|
| Project Wycheproof's verification vectors, whole: 180 for ML-DSA-44, 210 for ML-DSA-65, 241 for ML-DSA-87 | The 75, 77 and 69 valid signatures with no context verify. The 101, 129 and 168 others are refused: changed or malformed signatures, and those under a context, valid or not. The 4 keys of a wrong size in each file are refused as keys | `cargo test --features ml-dsa --test ml_dsa_vectors wycheproofs` |
| NIST's ACVP vectors for the external interface, 96 | The 6 signatures that NIST's generators made with pure ML-DSA and an empty context verify, 3 deterministic and 3 hedged. All 90 verification cases are refused: 72 that NIST calls invalid, 9 valid only under a context of their own, 9 valid only as HashML-DSA | `cargo test --features ml-dsa --test ml_dsa_vectors nists_vectors` |
| RFC 9964's six examples (appendix A) | Each signature verifies under its key as an AKP key. The three COSE keys, as the RFC encodes them, have the labels this crate reads, and are refused as they stand, since they are private keys | `cargo test --features ml-dsa --test ml_dsa_vectors rfc_9964s_examples` |
| A software authenticator with ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys: registration with no attestation and with self-attestation, two sign-ins, the credential stored and read back | accepted | `cargo test --features ml-dsa --test ml_dsa each_parameter_set` |
| Chrome 159 (Linux, headless) with its virtual authenticator, against the relying party of `browser/` built with the feature: a registration and two sign-ins with each of ML-DSA-44, ML-DSA-65 and ML-DSA-87; the same keys under a relying party with the defaults, and under one that allows the other parameter sets; one credential's sign-in against another's | accepted; refused as `AlgorithmNotAllowed`; refused as `CredentialId`. [The run](https://github.com/bizarc/passkey-verify/actions/runs/51898991452) | `cargo build --features ml-dsa` and `BROWSER=chrome node --test tests/ml-dsa.test.mjs`, in `browser/` |
| Firefox 162 (Linux), the same | cannot run: its virtual authenticator makes ES256 keys only. CI fails when that changes | the same with `BROWSER=firefox` |
| A refusal for each rule, rows 51 to 65 of [tests/RULES.md](tests/RULES.md): the relying party's list, the key type, the algorithm, a private part, `pub` and its size, another key's signature, a context, the signature's size, 68 single bits of each signature, 300 random changes to each sign-in, another algorithm's signature, self-attestation | each is refused, with the error of its rule | `cargo test --features ml-dsa --test ml_dsa` |
| A build without the feature, rows 66 and 67: an AKP key under -48, -49 and -50 in a registration, alone and under a stored credential; the algorithms; a signature past 1024 bytes | each is refused, the key with a reason that names the feature; the algorithms are the three | `cargo test --test ml_dsa_off` |
| The whole suite without the feature | 126 tests pass, none fail, 1 is ignored (the timing measurement) | `cargo test` |
| The whole suite with the feature | 145 tests pass, none fail, 1 is ignored | `cargo test --features ml-dsa` |
| Lint and the WebAssembly build, each with and without the feature | clean; builds | `cargo clippy --all-targets --features ml-dsa -- -D warnings`, `cargo build --release --target wasm32-unknown-unknown --features ml-dsa` |

The local runs were on an Intel Mac (macOS 15.7) with rustc 1.98.0. The vectors are in
`tests/data/ml-dsa/`, and its README names the commit of each source.

### Limits

- **The crate `ml-dsa` (RustCrypto, 0.1.3) was never independently audited**, by its own README, and
  its first stable release is from 2026. Its source was not read here beyond the functions this crate
  calls. Its timing was not measured: a verification holds no secret.
- **No real device was tested**, and no credential manager. Chrome's virtual authenticator is the one
  thing outside this project that made a whole ML-DSA registration and sign-in here. It is test code
  of Chrome, not a product a person signs in with. Safari was not tried: its virtual authenticator
  completes no ceremony. No wrong ML-DSA signature came from a browser: the refusals of a signature are
  from the vectors and the software authenticator.
- The vectors test the signature and the key's size. WebAuthn has no ML-DSA test vector of its own, so
  the only whole ceremonies from outside this project are Chrome's above.
- The software authenticator signs with the same crate that verifies. What holds the verification to
  FIPS 204 is the vectors, not those ceremonies.
- The fuzz targets and the differential test are built without the feature. webauthn-rs, one of the two
  libraries compared with, has no ML-DSA.
- ML-DSA attestation certificates are not verified, as no certificate chain is. The composite
  identifiers (ML-DSA with a classical algorithm) are not registered and are refused like any unknown
  algorithm.
- The feature needs Rust 1.89, one release past the crate's minimum of 1.88: `keccak` 0.2.4, which `ml-dsa`
  brings in, asks for it. Both minimums are built in CI only.

## The time of a refusal

**Result: no difference seen, after one fix.** The challenge, the user handle and the credential ID that
a response carries are compared before the signature is checked, so anyone can try values. Up to 0.1.2
the comparison was a plain `==`, which stops at the first byte that differs. It is now made in constant
time, with `subtle`.

`tests/timing.rs` sends values that are wrong in the first byte or in the last, in a random order, and
compares the times with Welch's t-test. Each cell is the largest abs(t) of 7 runs of 2 seconds. A run
differs above 4.5, and the brackets say how many did.

| What is wrong in the response | Intel Xeon 8573C | Arm Neoverse-N2 | Apple M1 | Intel i7-8700B |
|---|---|---|---|---|
| control: `==`, 1023 bytes | 2147.98 (7/7) | 3729.17 (7/7) | 1242.75 (7/7) | 37.97 (7/7) |
| control: `==`, 64 bytes | 3355.99 (7/7) | 697.44 (7/7) | 419.73 (7/7) | 34.70 (7/7) |
| null: credential ID, wrong first in both | 2.49 | 3.80 | 2.33 | 2.53 |
| challenge, 32 bytes | 1.60 | 2.23 | 2.27 | 1.98 |
| user handle, 64 bytes | 2.05 | 3.09 | 2.63 | 2.41 |
| credential ID, 1023 bytes | 3.80 | 2.88 | 2.86 | 1.92 |

- The two controls make the old comparison alone, and it is found on each machine. This is the "before".
- In the null row both classes send the same text.
- The machines are hosted by GitHub and shared:
  [the run](https://github.com/bizarc/passkey-verify/actions/runs/51651299263).
- To repeat it: `TIMING_SECONDS=2 cargo test --locked --release --test timing -- --ignored --nocapture`.

A second test holds the rule on every change: a value wrong in any one byte is refused, for each byte of
the challenge, the user handle and the credential ID.

### Limits

- "No difference seen" is not a proof. It says that this many measurements on this machine saw nothing.
- AMD processors and the WebAssembly build were not measured.
- A time over a network was not measured.
- The length of a value still shows.
- The rest is compared plainly, since it is public: the RP ID, the origin, the flags and the public keys.

## Dependencies beyond advisories

**Result: each dependency has the decision of the maintainer, but for `ml-dsa`.**  Flagged, and looked at one by one: `p256`, `rsa`, `crypto-primes` and `subtle`, and `webauthn-rs-core` in the test harness (each kept). `ml-dsa`, which only the feature of that name builds, was added on 25 December 2026 with the recommendation to keep it; its decision is not yet made.

| Fact | Command |
|---|---|
| 60 crates of other people in a build with every feature, on every platform: 55 without the feature `ml-dsa`, and 5 that it adds | `cargo tree -p passkey-verify -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
