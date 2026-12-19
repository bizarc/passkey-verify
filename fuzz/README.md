# Fuzzing passkey-verify

This folder holds libFuzzer targets for passkey-verify, built with
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (test plan items 2.2 and 2.3). It is a
crate of its own, with its own workspace and lock file. It is excluded from the published
package (`exclude` in `../Cargo.toml`) and from the main build: `cargo build` and `cargo test`
at the top of the repository never compile it.

The mutation tests on stable Rust stay in `../tests/mutations.rs`; the targets here go further,
guided by coverage.

## Set up

The targets need a nightly toolchain. The one in CI is pinned by date; use the same one:

```sh
rustup toolchain install nightly-2026-12-18
cargo +nightly-2026-12-18 install cargo-fuzz --version 0.13.2 --locked
```

On macOS, set this for every `cargo fuzz` command; Linux needs nothing:

```sh
export RUSTFLAGS="-Clink-arg=-Wl,-undefined,dynamic_lookup"
```

## Seed the corpora

Each target starts from the W3C test vectors (`../tests/data/w3c-test-vectors.json`) and from
the world's own ceremonies (`src/world.rs`): registrations (`none` and packed self-attestation)
and sign-ins in both flows, made by a software authenticator with real ES256, EdDSA and RS256
keys, as the crate's tests make them. From this folder:

```sh
cargo +nightly-2026-12-18 run --release --example seed
```

It writes `corpus/<target>/seed-*`. The corpora are not committed; libFuzzer adds to them as it
runs.

## Run a target

```sh
cargo +nightly-2026-12-18 fuzz list
cargo +nightly-2026-12-18 fuzz run -O never_accepts -- -max_total_time=600 -rss_limit_mb=2048 -timeout=10
```

Always pass `-O`: overflow checks and debug assertions are on in the fuzz build's release
profile (`Cargo.toml`). Without `--sanitizer`, cargo-fuzz builds with AddressSanitizer, as CI
does; `-s none` builds faster.

| Target | What it is given | What fails it |
| --- | --- | --- |
| `cbor` | any bytes, to `cbor::decode` and `cbor::decode_prefix` | a panic; a prefix that uses more bytes than it was given, or decodes alone to another value; `decode` and `decode_prefix` disagreeing; a value that does not read back from its shortest form, or whose shortest form is longer than the input |
| `authdata` | any bytes, to `AuthenticatorData::parse` | a panic; parsed fields that are not what the bytes say; flags that do not match what follows; bytes not accounted for |
| `cose` | a COSE key, a signature and a message, to `PublicKey::from_cose` and `verify` | a panic; a key parsed as another algorithm than its `alg`; a signature verified that the world did not make over that message with that key |
| `register` | a registration response (its fields, or JSON), a challenge, a user handle and a relying party policy, to `RelyingParty::register` | a panic; an accepted registration that fails any check redone in `src/oracle.rs`; a self-attestation the world did not sign; a stored credential that does not read back as itself |
| `authenticate` | a sign-in response (its fields, or JSON) and a challenge, to `RelyingParty::authenticate` against one of the world's stored credentials | a panic; an accepted sign-in that fails any check redone in `src/oracle.rs`, or that the world did not sign with that credential's key |
| `never_accepts` | one of the world's valid, signed sign-ins or registrations, and a list of changes to it | an accepted sign-in that is not one the world signed for the credential it is checked against and the challenge it was signed for: other authenticator data, other client data, another credential or another challenge; an accepted self-attestation the world did not sign |

The structured targets read their input as a few flag bytes and two-byte-length chunks
(`src/input.rs`, and `FuzzRegistration`, `FuzzSignIn` and `FuzzChanges` in `src/targets.rs`).
Each field can be given as bytes, which the target encodes in base64url, or as text, as it is,
so the fuzzer reaches the CBOR, the authenticator data and the signature checks and also the
base64url decoding. A flag gives the whole response as JSON instead, through serde, as a relying
party reads it.

`never_accepts` (test plan 2.3) changes a valid ceremony in five-byte steps: a part (the client
data, authenticator data, signature, user handle, `id`, `rawId`, challenge or type of a sign-in,
or the client data, attestation object, format, statement or authenticator data of a
registration, as bytes or as their base64url), a kind (flip a bit, set, insert or remove a byte,
cut, append, take the part from another of the world's ceremonies, or take an optional part
away), a position and a byte. Flags check the sign-in against another stored credential,
change the stored counter or the relying party's user-verification policy, or switch the flow.
A forgery is told from a genuine sign-in by the list of everything the world's keys (and the
vectors' keys) signed (`World::signed`), not by the crate's own checks. The world's credentials
have distinct IDs and keys (`tests/targets.rs` checks this), so a sign-in can verify against
one credential only.

`max_len` is 65,536 bytes in CI, below the crate's 128 KiB limit on an attestation object, so
the fuzzer never reaches that limit; the limit is checked before any decoding, on the length of
the text.

## Reproduce and minimise a finding

When a target fails, libFuzzer writes the input to `artifacts/<target>/crash-<sha1>` (or
`timeout-`, `oom-`, `leak-`). Run it again:

```sh
cargo +nightly-2026-12-18 fuzz run -O never_accepts artifacts/never_accepts/crash-<sha1>
```

Shrink it:

```sh
cargo +nightly-2026-12-18 fuzz tmin -O never_accepts artifacts/never_accepts/crash-<sha1>
```

Every target is also an ordinary function in `src/targets.rs`, so an input can be replayed on
stable, under a debugger:

```sh
cargo test --release --test targets
```

## Commit a finding

Every crash, hang, excess allocation or forgery is committed as a test that runs on stable.

1. Put the minimised input in `regressions/<target>/<what-it-is>`, named for what it shows.
   `tests/targets.rs` replays every file there through its target on every `cargo test` of this
   crate.
2. Where the fix is in passkey-verify, also add a test to the crate's own tests, so that
   `cargo test` at the top of the repository holds it, and check that it fails before the fix.
3. Fix the code, unless the specification leaves the right behaviour open. In that case, list
   the finding below as open and say why.

The corpora are not committed. The findings are.

## Runs

| Date | Where | Targets | Time each | Runs | Result |
| --- | --- | --- | --- | --- | --- |
| 19 December 2026 | macOS (x86_64, 8 cores, shared with other work: load about 70), the local `nightly` (rustc 1.102.0-nightly, 2026-12-17 build), cargo-fuzz 0.13.2, AddressSanitizer, `-O` | all six, at once, from the seeds | 600 s | `cbor` 595,539; `authdata` 1,737,522; `cose` 412,931; `register` 968,795; `authenticate` 1,001,717; `never_accepts` 212,655 | No crash, hang, out-of-memory or accepted forgery. Peak RSS 60–270 MB. |

The 24-hour runs the test plan asks for are the weekly long run in CI (below); none has run
yet.

## Findings

None yet. Each will be listed here with its number, target, what it was and its status.

## CI

- `.github/workflows/fuzz.yml` runs on every push to `main` and every pull request. It checks
  this crate's format and lints and runs its tests on stable (which replay `regressions/`),
  builds every target with AddressSanitizer on the pinned nightly, and runs each for 60
  seconds from the seeds. A failing target uploads its artifacts.
- `.github/workflows/fuzz-long.yml` runs every target for 24 hours each week, on GitHub's hosted
  runners (Wednesdays at 02:00 UTC, away from openkeri's long run on Sundays), and also when
  started by hand with a number of hours. It never runs on a pull request. A hosted job stops
  at 6 hours, so each target runs in five stages of 4.8 hours, one after another
  (`fuzz-stage.yml`), each handing its corpus to the next as an artifact. The last stage keeps
  the corpus in the Actions cache for the next week's run. A target that finds something
  uploads it as `finding-<target>-stage-<n>`; the stages after go on. The run uses 6 hosted
  jobs at once for about a day. The Actions cache drops an entry not used for 7 days, and the
  corpus is read again about 6 days after it is saved; if a week is skipped, the next run
  starts from the seeds.
