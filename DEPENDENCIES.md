# Dependencies

Each crate that a lock file of this repository names: passkey-verify, its fuzz targets, its `differential` harness and the server of its `browser` tests. There are 230, counted by crate and version line: 60 that a published crate can build, 118 that only tests and tools build, and 52 that a lock file names and nothing builds. A row carries the recommendation, and the maintainer decides.

**Decided by the maintainer on 24 December 2026:** every recommendation here is accepted. The flagged crates have one decision each, and the rest are kept. The five crates of the feature `ml-dsa` were added on 25 December 2026, after that decision: their rows carry a recommendation, and `ml-dsa`'s decision is still the maintainer's to make.

## Flagged crates

| Crate | Why it is flagged | Recommended | Reason, and when to look again | Decision |
|---|---|---|---|---|
| `p256` | Verifies ES256. Its README says it was never independently audited. | keep | The RustCrypto team owns it. This crate only verifies with it, so it handles no private key. | keep |
| `rsa` | Verifies RS256. RUSTSEC-2023-0071 (a timing leak) was reported against its private key operations. | keep | This crate only verifies with it, and a verification holds no secret. The RustCrypto team owns it, and version 0.10 was released in November 2026. | keep |
| `crypto-primes` | Comes in with `rsa` to generate keys, which this crate does not do. Two owners and no team. | keep | `rsa` 0.10 depends on it in every configuration, so it cannot be dropped alone. The verification path does not call it. | keep |
| `subtle` | Compares the challenge, the user handle and the credential ID in constant time. No release since June 2024. | keep | It is small and finished, and a team owns it. `ed25519-dalek` brings it in without this crate. | keep |
| `ml-dsa`, with `module-lattice` | Verifies ML-DSA signatures (FIPS 204), only in a build with the feature `ml-dsa`, which is off unless asked for. Its README says it was never independently audited. Its first stable release is from 2026. | keep | The RustCrypto team owns both, and neither has `unsafe` or a build script. This crate only verifies with it, so it handles no private key and needs no random numbers. The tests here hold it to Wycheproof's verification vectors for all three parameter sets, NIST's ACVP vectors and RFC 9964's examples. No default build compiles it. The other pure Rust choice, `fips204`, has one owner; the others bind C code, which this crate has none of. Look again at each new release, and before the feature is on by default. | not yet decided |
| `webauthn-rs-core` | Used only by the `differential` harness, and brings in most of its crates. Some are licensed MPL-2.0. | keep | It is the other implementation that the harness compares with, pinned to one version. No release of passkey-verify contains it. | keep |

## How the check holds

- `tools/check-dependencies.py` compares each lock file with the tables below. A new crate, or a new
  version line of a known crate, fails until its row is here. So does a row that no lock file needs.
- `deny.toml` refuses a crate from a registry other than crates.io or from a git repository, a yanked
  crate, a crate with a known vulnerability, and a license outside its list.
- `deny.toml` also names each crate that can run a build script. A crate that is not on that list and
  has one fails, as does a crate that ships a compiled program.

To add a dependency, add its row with the facts and a decision in the same pull request. A release
that changes a version of a crate here also updates each side lock file (`cargo update --workspace` in
its folder), since CI reads them with `--locked`.

## `cargo vet`

Recommended: do not adopt it. `cargo vet` records who read the source of each version. One maintainer
would certify most of the crates as exempt on the first day, and an exemption says no more than a row
here does. The check above already stops a crate that no one decided on. The cost of this choice: an
update inside a version line passes with no one reading it, apart from the advisory check.

## Where each fact comes from

`python3 tools/dependency-facts.py` gathers the owners, the last release, the downloads, `unsafe` and what
runs when building again, and prints each row that is no longer right. "Brought in by" and "fork" are not
in the script.

- **Brought in by**: `cargo metadata` for the features, and `cargo tree --target all --all-features`
  for what is built on any platform.
- **Owners, last release, downloads**: the crates.io API, read on 24 December 2026. "Last release"
  is the newest release of any version of the crate. The locked version can be older.
- **Fork**: the GitHub API, read on the same day for each repository that is on GitHub
  (all of them). A crate that is a copy of another without GitHub's fork link does not show here.
- **`unsafe`**: a count of `unsafe` blocks, functions, implementations and traits in the `src` folder
  of the locked version, by a text search with comments and strings removed. It includes code for
  other platforms. "forbidden" is a crate that sets `forbid(unsafe_code)`.
- **Runs when building**: a build script or a procedural macro, from `cargo metadata`. Both run on
  the machine that compiles the crate.
- **One person**: one owner on crates.io and no team. Other people can still have access to the
  repository.

The source of the flagged crates was read where they handle a secret. The source of the other
crates was not read.

## Dependencies of the published crates

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `autocfg` | 1 | always | cuviper, matklad | 2026-12-14 | 484 M | none |  | keep |
| `base16ct` | 1 | always | team RustCrypto/formats | 2026-01-03 | 134 M | 4 |  | keep |
| `base64` | 0.22 | always | alicemaz, marshallpierce | 2026-08-04 | 736 M | forbidden |  | keep |
| `block-buffer` | 0.12 | always | team RustCrypto/utils | 2026-12-18 | 574 M | 25 |  | keep |
| `cfg-if` | 1 | always | the Rust project | 2026-09-16 | 597 M | none |  | keep |
| `cmov` | 0.5 | always | team RustCrypto/utils | 2026-05-28 | 152 M | 25 |  | keep |
| `const-oid` | 0.10 | always | team RustCrypto/formats | 2026-11-10 | 353 M | 1 |  | keep |
| `cpubits` | 0.1 | always | team RustCrypto/utils | 2026-04-28 | 76.1 M | none |  | keep |
| `cpufeatures` | 0.3 | always | team RustCrypto/utils | 2026-12-09 | 637 M | 6 | build script | keep |
| `crypto-bigint` | 0.7 | always | team RustCrypto/crypto-bigint | 2026-12-07 | 131 M | 14 |  | keep |
| `crypto-common` | 0.2 | always | team RustCrypto/traits | 2026-05-19 | 567 M | forbidden |  | keep |
| `crypto-primes` | 0.7 | always | dvdplm, fjarri | 2026-06-10 | 16.0 M | none |  | see flagged |
| `ctutils` | 0.4 | always | team RustCrypto/utils | 2026-12-06 | 157 M | forbidden |  | keep |
| `curve25519-dalek` | 5 | always | team dalek-cryptography/curve-maintainers | 2026-11-29 | 149 M | 33 | build script | keep |
| `curve25519-dalek-derive` | 0.1 | always | one person: rozbb | 2023-10-31 | 115 M | 5 | macro | keep |
| `der` | 0.8 | always | team RustCrypto/formats | 2026-10-25 | 231 M | 4 |  | keep |
| `digest` | 0.11 | always | team RustCrypto/traits | 2026-05-03 | 581 M | forbidden |  | keep |
| `ecdsa` | 0.17 | always | team RustCrypto/signatures | 2026-12-09 | 120 M | none |  | keep |
| `ed25519` | 3 | always | team RustCrypto/signatures | 2026-05-03 | 120 M | forbidden |  | keep |
| `ed25519-dalek` | 3 | always | team dalek-cryptography/ed25519-maintainers | 2026-07-06 | 119 M | none |  | keep |
| `elliptic-curve` | 0.14 | always | team RustCrypto/elliptic-curves | 2026-10-25 | 124 M | 4 |  | keep |
| `ff` | 0.14 | always | ebfull, str4d | 2026-05-30 | 126 M | forbidden |  | keep |
| `fiat-crypto` | 0.3 | always | one person: JasonGross | 2025-06-04 | 70.8 M | none |  | keep |
| `group` | 0.14 | always | ebfull, str4d | 2026-06-01 | 125 M | none |  | keep |
| `hmac` | 0.13 | always | team RustCrypto/macs | 2026-03-29 | 321 M | none |  | keep |
| `hybrid-array` | 0.4 | always | team RustCrypto/utils | 2026-12-09 | 234 M | 37 |  | keep |
| `itoa` | 1 | always | one person: dtolnay | 2026-11-09 | 568 M | none |  | keep |
| `keccak` | 0.2 | feature `ml-dsa` | team RustCrypto/hashes | 2026-12-16 | 77.0 M | 38 |  | keep |
| `libc` | 0.2 | always | the Rust project | 2026-12-20 | 629 M | 727 | build script | keep |
| `memchr` | 2 | always | one person: BurntSushi | 2026-12-06 | 600 M | 316 |  | keep |
| `ml-dsa` | 0.1 | feature `ml-dsa` | team RustCrypto/signatures | 2026-12-09 | 8.8 M | none |  | see flagged |
| `module-lattice` | 0.2 | feature `ml-dsa` | team RustCrypto/signatures, RustCrypto/kems | 2026-12-12 | 17.5 M | none |  | keep |
| `num-traits` | 0.2 | always | one person: cuviper | 2024-05-03 | 418 M | 1 | build script | keep |
| `p256` | 0.14 | always | team RustCrypto/elliptic-curves | 2026-07-03 | 106 M | none |  | see flagged |
| `primefield` | 0.14 | always | one person: tarcieri | 2026-06-24 | 37.5 M | forbidden |  | keep |
| `primeorder` | 0.14 | always | team RustCrypto/elliptic-curves | 2026-07-03 | 103 M | none |  | keep |
| `proc-macro2` | 1 | always | one person: dtolnay | 2026-07-19 | 621 M | 4 | build script | keep |
| `quote` | 1 | always | one person: dtolnay | 2026-07-19 | 629 M | none | build script | keep |
| `rand_core` | 0.10 | always | team rust-random/maintainers | 2026-09-02 | 842 M | none |  | keep |
| `rfc6979` | 0.6 | always | team RustCrypto/signatures | 2026-06-30 | 118 M | none |  | keep |
| `rsa` | 0.10 | always | team RustCrypto/rsa | 2026-11-08 | 94.2 M | none |  | see flagged |
| `rustc_version` | 0.4 | always | Kimundi, djc | 2024-08-28 | 308 M | none |  | keep |
| `sec1` | 0.8 | always | team RustCrypto/formats | 2026-03-31 | 124 M | forbidden |  | keep |
| `semver` | 1 | always | one person: dtolnay | 2026-04-04 | 380 M | 47 |  | keep |
| `serde` | 1 | always | team serde-rs/publish | 2026-12-08 | 567 M | 1 | build script | keep |
| `serde_core` | 1 | always | team serde-rs/publish | 2026-12-08 | 526 M | 1 | build script | keep |
| `serde_derive` | 1 | always | team serde-rs/publish | 2026-12-08 | 552 M | none | macro | keep |
| `serde_json` | 1 | always | team serde-rs/publish | 2026-12-07 | 571 M | 9 | build script | keep |
| `sha2` | 0.11 | always | team RustCrypto/hashes | 2026-11-30 | 533 M | 40 |  | keep |
| `shake` | 0.1 | feature `ml-dsa` | team RustCrypto/hashes | 2026-05-15 | 16.2 M | forbidden |  | keep |
| `signature` | 3 | always | team RustCrypto/traits | 2026-05-02 | 217 M | forbidden |  | keep |
| `sponge-cursor` | 0.1 | feature `ml-dsa` | team RustCrypto/utils | 2026-05-08 | 23.0 M | 5 |  | keep |
| `subtle` | 2 | always | team dalek-cryptography/subtle-maintainers | 2024-06-24 | 330 M | 2 |  | see flagged |
| `syn` | 2 | always | one person: dtolnay | 2026-11-09 | 1195 M | 36 |  | keep |
| `syn` | 3 | always | one person: dtolnay | 2026-11-09 | 1195 M | 37 |  | keep |
| `typenum` | 1 | always | one person: paholg | 2026-05-29 | 419 M | forbidden |  | keep |
| `unicode-ident` | 1 | always | one person: dtolnay | 2026-10-12 | 615 M | 2 |  | keep |
| `wnaf` | 0.14 | always | one person: tarcieri | 2026-09-03 | 35.9 M | forbidden |  | keep |
| `zeroize` | 1 | always | team RustCrypto/utils | 2026-11-17 | 361 M | 18 |  | keep |
| `zmij` | 1 | always | one person: dtolnay | 2026-07-13 | 477 M | 4 | build script | keep |

## Dependencies of tests and tools only

No published crate contains these.

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `aead` | 0.6 | differential | team RustCrypto/traits | 2026-06-17 | 138 M | forbidden |  | keep |
| `aes` | 0.9 | differential | team RustCrypto/block-ciphers | 2026-11-02 | 179 M | 60 |  | keep |
| `aes-gcm` | 0.11 | differential | team RustCrypto/aeads | 2026-08-21 | 109 M | none |  | keep |
| `aes-kw` | 0.3 | differential | team RustCrypto/key-wraps | 2026-05-27 | 7.9 M | forbidden |  | keep |
| `arbitrary` | 1 | fuzz | team rust-fuzz/publishers | 2026-10-06 | 67.7 M | 5 |  | keep |
| `argon2` | 0.6 | differential | team RustCrypto/kdfs | 2026-08-27 | 44.2 M | 13 |  | keep |
| `asn1-rs` | 0.7 | differential | one person: chifflier | 2026-05-18 | 95.6 M | forbidden |  | keep |
| `asn1-rs-derive` | 0.6 | differential | one person: chifflier | 2025-04-14 | 94.8 M | none | macro | keep |
| `asn1-rs-impl` | 0.2 | differential | one person: chifflier | 2025-04-14 | 83.0 M | none | macro | keep |
| `base64` | 0.21 | differential | alicemaz, marshallpierce | 2026-08-04 | 736 M | forbidden |  | keep |
| `base64` | 0.23 | differential | alicemaz, marshallpierce | 2026-08-04 | 736 M | forbidden |  | keep |
| `base64ct` | 1 | differential, fuzz, tests | team RustCrypto/formats | 2026-01-12 | 195 M | 4 |  | keep |
| `blake2` | 0.11 | differential | team RustCrypto/hashes | 2026-08-26 | 80.2 M | 1 |  | keep |
| `block-padding` | 0.4 | differential | team RustCrypto/utils | 2025-11-26 | 101 M | none |  | keep |
| `bumpalo` | 3 | differential | alexcrichton, fitzgen | 2026-11-13 | 272 M | 135 |  | keep |
| `cbc` | 0.2 | differential | team RustCrypto/block-ciphers | 2026-05-20 | 88.3 M | none |  | keep |
| `cc` | 1 | fuzz | the Rust project | 2026-12-18 | 516 M | 34 |  | keep |
| `chacha20` | 0.10 | differential | team RustCrypto/stream-ciphers | 2026-08-27 | 309 M | 59 |  | keep |
| `cipher` | 0.5 | differential | team RustCrypto/traits | 2026-12-21 | 207 M | forbidden |  | keep |
| `crunchy` | 0.2 | differential | one person: eira-fransham | 2025-06-25 | 157 M | none | build script | keep |
| `crypto-glue` | 0.2 | differential | Firstyear, yaleman | 2026-11-26 | 1.5 M | none |  | keep |
| `ctr` | 0.10 | differential | team RustCrypto/stream-ciphers | 2026-05-20 | 120 M | forbidden |  | keep |
| `cts` | 0.7 | differential | team RustCrypto/block-ciphers | 2026-04-10 | 1.4 M | none |  | keep |
| `darling` | 0.24 | differential | one person: TedDriggs | 2026-08-20 | 337 M | none |  | keep |
| `darling_core` | 0.24 | differential | one person: TedDriggs | 2026-08-20 | 337 M | none |  | keep |
| `darling_macro` | 0.24 | differential | one person: TedDriggs | 2026-08-20 | 337 M | none | macro | keep |
| `der-parser` | 10 | differential | one person: chifflier | 2025-01-21 | 94.3 M | forbidden |  | keep |
| `der_derive` | 0.8 | differential | team RustCrypto/formats | 2026-02-11 | 48.2 M | forbidden | macro | keep |
| `displaydoc` | 0.2 | differential | Manishearth, yaahc | 2026-07-28 | 363 M | none | macro | keep |
| `find-msvc-tools` | 0.1 | fuzz | the Rust project | 2026-12-11 | 444 M | 60 |  | keep |
| `flagset` | 0.4 | differential | team enarx/owners | 2025-04-04 | 46.6 M | 2 |  | keep |
| `form_urlencoded` | 1 | differential | team servo/cargo-publish, servo/rust-url | 2026-11-20 | 354 M | 2 |  | keep |
| `getrandom` | 0.4 | differential, fuzz, tests | team rust-random/maintainers | 2026-12-07 | 1091 M | 109 | build script | keep |
| `ghash` | 0.6 | differential | team RustCrypto/macs | 2026-02-28 | 109 M | none |  | keep |
| `half` | 2 | differential | one person: VoidStarKat | 2025-10-14 | 203 M | 84 |  | keep |
| `hex` | 0.4 | differential | one person: KokaKiwi | 2021-03-03 | 280 M | none |  | keep |
| `hkdf` | 0.13 | differential | team RustCrypto/kdfs | 2026-03-30 | 167 M | none |  | keep |
| `icu_collections` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 369 M | 15 |  | keep |
| `icu_locale_core` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 343 M | 6 |  | keep |
| `icu_normalizer` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 361 M | 35 |  | keep |
| `icu_normalizer_data` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 361 M | none | build script | keep |
| `icu_properties` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 364 M | none |  | keep |
| `icu_properties_data` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 364 M | none | build script | keep |
| `icu_provider` | 2 | differential | team unicode-org/icu4x-release | 2026-10-22 | 370 M | 19 |  | keep |
| `ident_case` | 1 | differential | one person: TedDriggs | 2019-03-18 | 206 M | none |  | keep |
| `idna` | 1 | differential | team servo/cargo-publish, servo/rust-url | 2025-08-21 | 358 M | 16 |  | keep |
| `idna_adapter` | 1 | differential | Manishearth, hsivonen, valenting | 2026-04-27 | 339 M | none |  | keep |
| `inout` | 0.2 | differential | team RustCrypto/utils | 2026-11-07 | 199 M | 30 |  | keep |
| `jobserver` | 0.1 | fuzz | the Rust project | 2026-12-16 | 268 M | 30 |  | keep |
| `kbkdf` | 0.1 | differential | team RustCrypto/kdfs | 2026-02-02 | 1.7 M | forbidden |  | keep |
| `libfuzzer-sys` | 0.4 | fuzz | frewsxcv, fitzgen, nagisa and 2 more | 2026-06-04 | 28.7 M | 4 | build script | keep |
| `litemap` | 0.8 | differential | team unicode-org/icu4x-release | 2026-08-13 | 364 M | none |  | keep |
| `md5` | 0.8 | differential | one person: IvanUkhov | 2026-07-09 | 57.3 M | none |  | keep |
| `minimal-lexical` | 0.2 | differential | one person: Alexhuszagh | 2021-10-04 | 202 M | 42 |  | keep |
| `nom` | 7 | differential | one person: Geal | 2025-01-26 | 312 M | 6 |  | keep |
| `p384` | 0.14 | differential | team RustCrypto/elliptic-curves | 2026-07-06 | 61.2 M | forbidden |  | keep |
| `p521` | 0.14 | differential | team RustCrypto/elliptic-curves | 2026-12-10 | 23.8 M | none |  | keep |
| `password-hash` | 0.6 | differential | team RustCrypto/traits | 2026-04-08 | 62.0 M | forbidden |  | keep |
| `pbkdf2` | 0.13 | differential | team RustCrypto/kdfs | 2026-04-21 | 96.4 M | none |  | keep |
| `pem-rfc7468` | 1 | differential, fuzz, tests | team RustCrypto/formats | 2025-11-08 | 166 M | 1 |  | keep |
| `percent-encoding` | 2 | differential | team servo/cargo-publish, servo/rust-url | 2025-08-21 | 382 M | none |  | keep |
| `phc` | 0.6 | differential | team RustCrypto/formats | 2026-03-09 | 17.7 M | forbidden |  | keep |
| `pin-project-lite` | 0.2 | differential | one person: taiki-e | 2026-12-02 | 437 M | 12 |  | keep |
| `pkcs1` | 0.8 | differential, fuzz, tests | team RustCrypto/formats | 2026-11-02 | 93.1 M | forbidden |  | keep |
| `pkcs5` | 0.8 | differential | team RustCrypto/formats | 2026-06-29 | 23.7 M | forbidden |  | keep |
| `pkcs8` | 0.11 | differential, fuzz, tests | team RustCrypto/formats | 2026-04-27 | 184 M | forbidden |  | keep |
| `polyval` | 0.7 | differential | team RustCrypto/macs | 2026-07-17 | 114 M | 24 |  | keep |
| `potential_utf` | 0.1 | differential | team unicode-org/icu4x-release | 2026-08-13 | 337 M | 10 |  | keep |
| `ppv-lite86` | 0.2 | differential | one person: kazcw | 2025-03-09 | 319 M | 168 |  | keep |
| `r-efi` | 7 | differential, fuzz, tests | one person: dvdhrm | 2026-11-13 | 307 M | 341 |  | keep |
| `rand` | 0.10 | differential | team rust-random/maintainers | 2026-12-09 | 835 M | 14 |  | keep |
| `rand_chacha` | 0.10 | differential | team rust-random/maintainers | 2026-12-20 | 509 M | forbidden |  | keep |
| `rusticata-macros` | 4 | differential | one person: chifflier | 2025-03-17 | 81.8 M | none |  | keep |
| `rustversion` | 1 | differential | one person: dtolnay | 2026-07-07 | 378 M | none | build script and macro | keep |
| `salsa20` | 0.11 | differential | team RustCrypto/stream-ciphers | 2026-03-30 | 45.3 M | none |  | keep |
| `scrypt` | 0.12 | differential | team RustCrypto/kdfs | 2026-04-22 | 38.3 M | 10 |  | keep |
| `serde_cbor_2` | 0.13 | differential | Firstyear, robjtede, yaleman | 2025-06-14 | 7.1 M | none |  | keep |
| `serde_with` | 3 | differential | one person: jonasbb | 2026-11-19 | 139 M | 4 |  | keep |
| `serde_with_macros` | 3 | differential | one person: jonasbb | 2026-11-19 | 136 M | forbidden | macro | keep |
| `sha1` | 0.11 | differential | team RustCrypto/hashes | 2026-07-10 | 310 M | 7 |  | keep |
| `shlex` | 2 | fuzz | comex, fenhl | 2026-05-17 | 495 M | 6 |  | keep |
| `smallvec` | 1 | differential | team servo/cargo-publish | 2026-12-19 | 504 M | 83 |  | keep |
| `spki` | 0.8 | differential, fuzz, tests | team RustCrypto/formats | 2026-10-05 | 206 M | forbidden |  | keep |
| `stable_deref_trait` | 1 | differential | Kimundi, jpernst, Storyyeller | 2025-10-09 | 357 M | 25 |  | keep |
| `strsim` | 0.11 | differential | dguo, maxbachmann | 2024-04-02 | 352 M | forbidden |  | keep |
| `synstructure` | 0.13 | differential | one person: mystor | 2026-07-30 | 415 M | none |  | keep |
| `synstructure` | 0.14 | differential | one person: mystor | 2026-07-30 | 415 M | none |  | keep |
| `thiserror` | 1 | differential | one person: dtolnay | 2026-12-23 | 701 M | none | build script | keep |
| `thiserror` | 2 | differential | one person: dtolnay | 2026-12-23 | 701 M | none | build script | keep |
| `thiserror-impl` | 1 | differential | one person: dtolnay | 2026-12-23 | 701 M | none | macro | keep |
| `thiserror-impl` | 2 | differential | one person: dtolnay | 2026-12-23 | 701 M | none | macro | keep |
| `tinystr` | 0.8 | differential | team unicode-org/icu4x-release | 2026-10-22 | 372 M | 22 |  | keep |
| `tracing` | 0.1 | differential | team tokio-rs/publish-tracing | 2026-12-14 | 369 M | 6 |  | keep |
| `tracing-attributes` | 0.1 | differential | team tokio-rs/publish-tracing | 2026-12-11 | 320 M | none | macro | keep |
| `tracing-core` | 0.1 | differential | team tokio-rs/publish-tracing | 2026-12-11 | 369 M | 26 |  | keep |
| `universal-hash` | 0.6 | differential | team RustCrypto/traits | 2026-02-27 | 137 M | forbidden |  | keep |
| `url` | 2 | differential | team servo/cargo-publish, servo/rust-url | 2026-11-20 | 356 M | 1 |  | keep |
| `utf8_iter` | 1 | differential | one person: hsivonen | 2026-10-29 | 334 M | 16 |  | keep |
| `utf_types` | 1 | differential | one person: hsivonen | 2026-10-29 | 81.5 M | 31 |  | keep |
| `uuid` | 1 | differential | one person: KodrAus | 2026-12-22 | 340 M | 25 |  | keep |
| `wasm-bindgen` | 0.2 | differential | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 234 M | 126 | build script | keep |
| `wasm-bindgen-macro` | 0.2 | differential | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 233 M | none | macro | keep |
| `wasm-bindgen-macro-support` | 0.2 | differential | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 234 M | 22 |  | keep |
| `wasm-bindgen-shared` | 0.2 | differential | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 233 M | none | build script | keep |
| `webauthn-attestation-ca` | 0.6 | differential | one person: Firstyear | 2026-12-10 | 6.2 M | none |  | keep |
| `webauthn-rs-core` | 0.6 | differential | Firstyear, micolous | 2026-12-10 | 6.2 M | none |  | see flagged |
| `webauthn-rs-proto` | 0.6 | differential | Firstyear, micolous | 2026-12-10 | 6.3 M | none |  | keep |
| `writeable` | 0.6 | differential | team unicode-org/icu4x-release | 2026-08-13 | 363 M | 3 |  | keep |
| `x509-cert` | 0.3 | differential | team RustCrypto/formats | 2026-12-16 | 45.6 M | forbidden |  | keep |
| `yoke` | 0.8 | differential | team unicode-org/icu4x-release | 2026-10-22 | 369 M | 90 |  | keep |
| `yoke-derive` | 0.8 | differential | team unicode-org/icu4x-release | 2026-09-30 | 369 M | 11 | macro | keep |
| `zerocopy` | 0.8 | differential | jswrenn, joshlf | 2026-11-25 | 428 M | 495 | build script | keep |
| `zerocopy-derive` | 0.8 | differential | one person: joshlf | 2026-11-25 | 299 M | 819 | macro | keep |
| `zerofrom` | 0.1 | differential | team unicode-org/icu4x-release | 2026-05-12 | 351 M | none |  | keep |
| `zerofrom-derive` | 0.1 | differential | team unicode-org/icu4x-release | 2026-09-15 | 357 M | none | macro | keep |
| `zerotrie` | 0.2 | differential | team unicode-org/icu4x-release | 2026-08-13 | 338 M | 7 |  | keep |
| `zerovec` | 0.11 | differential | team unicode-org/icu4x-release | 2026-10-22 | 370 M | 220 |  | keep |
| `zerovec-derive` | 0.11 | differential | team unicode-org/icu4x-release | 2026-10-22 | 368 M | 10 | macro | keep |

## In a lock file, and not built

Cargo writes these to a lock file for a feature that is off. `cargo tree` finds no build that uses them.

| Crate | Version line | Brought in by | Owners on crates.io | Last release | Downloads, 90 days | `unsafe` | Runs when building | Recommended |
|---|---|---|---|---|---|---|---|---|
| `android_system_properties` | 0.1 | nothing builds it | one person: nical | 2026-12-02 | 137 M | 18 |  | keep |
| `bs58` | 0.5 | nothing builds it | one person: Nemo157 | 2024-03-19 | 108 M | 1 |  | keep |
| `chrono` | 0.4 | nothing builds it | team chronotope/release-manager | 2026-12-10 | 308 M | 11 |  | keep |
| `core-foundation-sys` | 0.8 | nothing builds it | team servo/cargo-publish | 2024-08-11 | 171 M | 13 |  | keep |
| `deranged` | 0.5 | nothing builds it | one person: jhpratt | 2026-10-13 | 292 M | 57 |  | keep |
| `dyn-clone` | 1 | nothing builds it | one person: dtolnay | 2025-07-27 | 189 M | 2 |  | keep |
| `equivalent` | 1 | nothing builds it | one person: cuviper | 2026-10-13 | 449 M | none |  | keep |
| `futures-core` | 0.3 | nothing builds it | the Rust project | 2026-08-11 | 410 M | 5 |  | keep |
| `futures-task` | 0.3 | nothing builds it | the Rust project | 2026-08-11 | 405 M | 64 |  | keep |
| `futures-util` | 0.3 | nothing builds it | the Rust project | 2026-08-11 | 407 M | 136 |  | keep |
| `hashbrown` | 0.12 | nothing builds it | the Rust project | 2026-11-22 | 1178 M | 227 |  | keep |
| `hashbrown` | 0.17 | nothing builds it | the Rust project | 2026-11-22 | 1178 M | 442 |  | keep |
| `iana-time-zone` | 0.1 | nothing builds it | astraw, Kijewski | 2026-01-28 | 271 M | 212 |  | keep |
| `iana-time-zone-haiku` | 0.1 | nothing builds it | astraw, Kijewski | 2023-05-12 | 128 M | 1 | build script | keep |
| `indexmap` | 1 | nothing builds it | bluss, cuviper | 2026-12-12 | 624 M | 9 | build script | keep |
| `indexmap` | 2 | nothing builds it | bluss, cuviper | 2026-12-12 | 624 M | 12 |  | keep |
| `jiff` | 0.2 | nothing builds it | one person: BurntSushi | 2026-12-09 | 195 M | 9 |  | keep |
| `jiff` | 1 | nothing builds it | one person: BurntSushi | 2026-12-09 | 195 M | 10 |  | keep |
| `jiff-core` | 0.1 | nothing builds it | one person: BurntSushi | 2026-12-09 | 149 M | 2 |  | keep |
| `jiff-core` | 1 | nothing builds it | one person: BurntSushi | 2026-12-09 | 149 M | 2 |  | keep |
| `jiff-static` | 0.2 | nothing builds it | one person: BurntSushi | 2026-12-09 | 123 M | 1 | macro | keep |
| `jiff-static` | 1 | nothing builds it | one person: BurntSushi | 2026-12-09 | 123 M | 1 | macro | keep |
| `jiff-tzdb` | 0.1 | nothing builds it | one person: BurntSushi | 2026-11-15 | 73.2 M | none |  | keep |
| `jiff-tzdb` | 1 | nothing builds it | one person: BurntSushi | 2026-11-15 | 73.2 M | none |  | keep |
| `jiff-tzdb-platform` | 0.1 | nothing builds it | one person: BurntSushi | 2026-11-15 | 62.3 M | none |  | keep |
| `jiff-tzdb-platform` | 1 | nothing builds it | one person: BurntSushi | 2026-11-15 | 62.3 M | none |  | keep |
| `js-sys` | 0.3 | nothing builds it | team wasm-bindgen/wasm-bindgen-publish | 2026-10-30 | 217 M | 22 |  | keep |
| `log` | 0.4 | nothing builds it | the Rust project | 2026-10-30 | 515 M | 1 |  | keep |
| `num-conv` | 0.2 | nothing builds it | one person: jhpratt | 2026-05-18 | 291 M | none |  | keep |
| `once_cell` | 1 | nothing builds it | matklad, vorner | 2026-03-12 | 507 M | 47 |  | keep |
| `portable-atomic` | 1 | nothing builds it | one person: taiki-e | 2026-08-09 | 250 M | 628 | build script | keep |
| `portable-atomic-util` | 0.2 | nothing builds it | one person: taiki-e | 2026-09-04 | 103 M | 51 | build script | keep |
| `powerfmt` | 0.2 | nothing builds it | one person: jhpratt | 2026-10-05 | 285 M | 5 |  | keep |
| `ref-cast` | 1 | nothing builds it | one person: dtolnay | 2026-08-19 | 195 M | 4 | build script | keep |
| `ref-cast-impl` | 1 | nothing builds it | one person: dtolnay | 2026-08-19 | 195 M | 3 | macro | keep |
| `schemars` | 0.9 | nothing builds it | one person: GREsau | 2026-10-12 | 326 M | none |  | keep |
| `schemars` | 1 | nothing builds it | one person: GREsau | 2026-10-12 | 326 M | forbidden |  | keep |
| `serdect` | 0.4 | nothing builds it | team RustCrypto/formats | 2026-05-04 | 57.6 M | forbidden |  | keep |
| `slab` | 0.4 | nothing builds it | team tokio-rs/core | 2026-01-31 | 392 M | 6 |  | keep |
| `time` | 0.3 | nothing builds it | one person: jhpratt | 2026-08-01 | 319 M | 211 |  | keep |
| `time-core` | 0.1 | nothing builds it | one person: jhpratt | 2026-06-12 | 295 M | none |  | keep |
| `time-macros` | 0.2 | nothing builds it | one person: jhpratt | 2026-07-20 | 286 M | 7 | macro | keep |
| `tinyvec` | 1 | nothing builds it | team rust-bus/maintainers | 2026-09-13 | 329 M | forbidden |  | keep |
| `tls_codec` | 0.4 | nothing builds it | team RustCrypto/formats | 2026-07-13 | 38.7 M | none |  | keep |
| `tls_codec_derive` | 0.4 | nothing builds it | team RustCrypto/formats | 2026-07-13 | 38.7 M | none | macro | keep |
| `windows-core` | 0.62 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 216 M | 224 |  | keep |
| `windows-implement` | 0.60 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 181 M | 11 | macro | keep |
| `windows-interface` | 0.59 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 180 M | 11 | macro | keep |
| `windows-link` | 0.2 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 269 M | none |  | keep |
| `windows-result` | 0.4 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 215 M | 27 |  | keep |
| `windows-strings` | 0.5 | nothing builds it | kennykerr (Microsoft) | 2026-11-30 | 202 M | 73 |  | keep |
| `zeroize_derive` | 1 | nothing builds it | team RustCrypto/utils | 2026-06-12 | 165 M | forbidden | macro | keep |
