# Results: dependencies and timing

What was checked in passkey-verify, with the command for each result, the machine, and what the check
does not show. 24 December 2026, with rustc 1.101.0, at commit
[`102633b`](https://github.com/bizarc/passkey-verify/commit/102633b).

**The fix below came after release 0.1.2.** A user of 0.1.2 or earlier does not have it.

These are the checks of the project itself. They are not an independent audit, and there was none.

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
