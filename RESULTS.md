# Results: browsers, dependencies and timing

What was checked in passkey-verify, with the command for each result, the machine, and what the check
does not show. The browsers were run on 25 December 2026, with the code of release 0.1.3. The rest is of
24 December 2026, with rustc 1.101.0, at commit
[`102633b`](https://github.com/bizarc/passkey-verify/commit/102633b).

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

**Result: each dependency has the decision of the maintainer.**  Flagged, and looked at one by one: `p256`, `rsa`, `crypto-primes` and `subtle`, and `webauthn-rs-core` in the test harness (each kept).

| Fact | Command |
|---|---|
| 55 crates of other people in a build with every feature, on every platform | `cargo tree -p passkey-verify -e normal,build --target all --all-features --prefix none \| sed 's/ (.*//' \| sort -u` |
| Each crate in a lock file has a row in [DEPENDENCIES.md](DEPENDENCIES.md) | `python3 tools/check-dependencies.py` |
| Owners, last release, downloads, `unsafe` and build scripts, gathered again | `python3 tools/dependency-facts.py` |
| No known vulnerability, no other registry, no license outside the list | `cargo deny --locked check` |

CI runs the second and the last on each change. The source of the flagged crates was read where they
handle a secret. The source of the others was not read.
