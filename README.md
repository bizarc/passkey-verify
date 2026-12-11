# passkey-verify

Verifies WebAuthn passkey registrations and sign-ins for a relying party, in pure Rust.

**Status: not started.** Nothing here is ready to use yet.

## Planned scope

- Every verification step of the W3C WebAuthn Level 3 procedures for registration and
  authentication, each cited in the code.
- ES256, RS256 and EdDSA keys.
- Backup flags, user handles and credential ID rules.
- The PRF and credProps extensions.
- "none" attestation, and "packed" self-attestation.
- Fuzzed parsers, and test data from real authenticators.

Only verification: no browser or authenticator side, and no network access. Built on the
RustCrypto crates, with no OpenSSL, so it builds statically and for WebAssembly.

Full attestation formats (TPM, Android, Apple) and the FIDO Metadata Service are out of scope
for now.

## License

Apache-2.0.
