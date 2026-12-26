# Changelog

What changed in each release of passkey-verify. The releases before this file was begun have one
line each, from their tags.

## 0.1.4, 26 December 2026

- **New: ML-DSA credential keys, with the feature `ml-dsa`, which is off unless asked for.** A
  registration and a sign-in whose key is ML-DSA-44, ML-DSA-65 or ML-DSA-87 are verified, as RFC
  9964 encodes the key (AKP, `kty` 7, `alg` -48, -49, -50) and as FIPS 204 verifies the signature,
  with an empty context. The feature brings in the RustCrypto crate `ml-dsa`, which was never
  independently audited.
  - A relying party allows none of the three until it adds them to `RelyingParty::algorithms`
    (`Algorithm::ML_DSA`). `Algorithm::ALL` stays the three it was.
  - New with the feature: `Algorithm::MlDsa44`, `MlDsa65`, `MlDsa87`, `Algorithm::ML_DSA` and
    `MAX_ML_DSA_SIGNATURE`. A stored ML-DSA credential is not read by a build without the feature.
  - The feature needs Rust 1.89. Without it the minimum stays 1.88.
- **Without the feature, one message changed.** A key whose `alg` is -48, -49 or -50 was refused
  as `PublicKey("an algorithm this crate doesn't verify")`. It is still refused, now as
  `PublicKey("an ML-DSA key, which this crate verifies only when built with its feature ml-dsa")`.
  Nothing else of a build without the feature changed.

## 0.1.3, 24 December 2026

- The challenge, the user handle and the credential ID are compared in constant time.

## 0.1.2, 21 December 2026

- Stricter refusals, found by the rule tests and by the comparison with other libraries.

## 0.1.1, 15 December 2026

- The fixed RustCrypto and dalek releases; minimum Rust 1.88.

## 0.1.0, 11 December 2026

- Registrations and sign-ins are verified.
