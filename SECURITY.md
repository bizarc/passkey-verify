# Security policy

passkey-verify checks passkey sign-ins, so a flaw in it can let someone sign in as someone
else. Please report a suspected vulnerability privately, through GitHub's
[private vulnerability reporting](https://github.com/bizarc/passkey-verify/security/advisories/new),
not in a public issue.

Include the version, what you sent, what the crate accepted or refused, and what you
expected. We aim to acknowledge a report within three working days.

Only the latest release is supported.

## Timing

The challenge, the user handle and the credential ID that a response carries are compared with the
expected values in constant time, through `subtle`. Up to 0.1.2 the comparison stopped at the first
byte that differed. The length of a value still shows. The RP ID, the origin, the flags and the
public keys are public, and a signature is checked over public values, so those comparisons are
plain. `tests/timing.rs` holds the rule.
[RESULTS.md](RESULTS.md) has the measurement, on four kinds of machine, and its limits.

## Dependencies

[DEPENDENCIES.md](DEPENDENCIES.md) lists each dependency with its owners and the recommendation on
it, and CI refuses one that is not there.
