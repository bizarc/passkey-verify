# Rules and their tests

Test plan 3.3: each rule in README.md's "What it checks" (its bullets split into separate
checks, and the CBOR paragraph after them) and "Where it is stricter than the specification",
with the test that breaks only that rule. Each test starts from a valid ceremony, changes one
thing, and asserts the exact `Error` the check gives. Rules about what is recorded, or never
read, have a test that shows that behaviour.

| # | Rule | Test | What the test changes |
|---|---|---|---|
| | **Client data** | | |
| 1 | The ceremony type | `tests/rules.rs::client_data_must_name_the_ceremony_type` | `type` swapped to the other ceremony's, in a registration and a sign-in: `ClientDataType` |
| 2 | The challenge | `tests/rules.rs::client_data_must_carry_the_issued_challenge` | The challenge's last byte, in both ceremonies: `Challenge` |
| 3 | An exact origin from your list | `tests/rules.rs::client_data_origin_must_be_exactly_one_on_the_list` | The origin to five near misses (trailing slash, `http`, `:443`, a subdomain, upper case), in both ceremonies: `Origin` |
| 4 | Cross-origin frames refused unless their top-level origin is one you allow | `tests/rules.rs::a_cross_origin_frame_is_refused_unless_its_top_origin_is_allowed` | A frame under the allowed `topOrigin` passes; the same frame under another `topOrigin` is refused, in both ceremonies: `CrossOrigin` |
| | **Authenticator data** | | |
| 5 | The RP ID hash | `tests/rules.rs::authenticator_data_must_hash_this_rp_id` | The hash of `evil.example`, in both ceremonies: `RpIdHash` |
| 6 | User presence | `tests/rules.rs::the_user_must_be_present` | The UP flag cleared, in both ceremonies: `UserNotPresent` |
| 7 | User verification (required by default) | `tests/rules.rs::the_user_must_be_verified_by_default` | The UV flag cleared, in both ceremonies: `UserNotVerified` |
| 8 | The backup flags | `tests/rules.rs::backed_up_needs_backup_eligible` | The BE flag cleared with BS still set, in both ceremonies: `BackupFlags` |
| 9 | The credential ID length (at most 1023 bytes) | `tests/rules.rs::a_credential_id_is_at_most_1023_bytes` | A 1023-byte ID passes; 1024 bytes is refused: `CredentialIdTooLong` |
| 10 | Nothing follows what the flags announce | `tests/rules.rs::nothing_may_follow_what_the_flags_announce` | One byte after the extensions (registration) and after the fixed part (signed sign-in), and extensions without ED: `AuthenticatorData("bytes follow what the flags announce")` |
| | **Keys** | | |
| 11 | ES256 (P-256) | `tests/rules.rs::an_es256_key_must_be_on_p256` | The key's `crv` from 1 (P-256) to 2 (P-384): `PublicKey("ES256 needs an EC2 key on P-256")` |
| 12 | EdDSA (Ed25519) | `tests/limits.rs::an_eddsa_key_on_another_curve_is_refused` | The Ed25519 key's `crv` from 6 to 7 (Ed448): `PublicKey("EdDSA needs an OKP key on Ed25519")` |
| 13 | EdDSA verified strictly | `tests/rules.rs::eddsa_signatures_are_verified_strictly` | The sign-in's signature replaced by one with a small-order R, which a lax (cofactorless) check accepts, as the test shows: `Signature` |
| 14 | Small-order Ed25519 keys refused | `tests/refusals.rs::a_small_order_ed25519_key_is_refused` | The Ed25519 key's `x` replaced by the identity point: `PublicKey("a small-order Ed25519 key")` |
| 15 | RS256 (2048 to 4096 bits) | `tests/rules.rs::an_rs256_modulus_is_2048_to_4096_bits` | 2048 and 4096 bits pass; a 2047-bit and a 4097-bit modulus are refused: `PublicKey("an RSA modulus of 2048 to 4096 bits")` |
| 16 | No other algorithm | `tests/rules.rs::no_other_algorithm_is_accepted` | The ES256 key's `alg` to ES384, ES512, PS256, ES256K, RS384, RS512 and RS1: `PublicKey("an algorithm this crate doesn't verify")` |
| 17 | Keys that carry private parts refused: ES256 | `tests/rules.rs::an_es256_key_with_a_private_part_is_refused` | `d` (label -4) added to the key: `PublicKey("the key carries a private part")` |
| 18 | Keys that carry private parts refused: EdDSA | `tests/refusals.rs::an_eddsa_key_with_a_private_part_is_refused` | `d` (label -4) added to the key: `PublicKey("the key carries a private part")` |
| 19 | Keys that carry private parts refused: RS256 `d` | `tests/refusals.rs::an_rs256_key_with_a_private_part_is_refused` | `d` (label -3) added to the key: `PublicKey("the key carries a private part")` |
| 20 | Keys that carry private parts refused: RS256's other private parameters | `tests/rules.rs::an_rs256_key_with_any_private_parameter_is_refused` | Each of labels -4 to -12 (p, q, dP, dQ, qInv, other primes, r_i, d_i, t_i) added alone: `PublicKey("the key carries a private part")`. Failed before this change: only `d` was refused |
| | **Attestation** | | |
| 21 | `none` is verified | `tests/rules.rs::a_none_attestation_statement_must_be_empty` | A `sig` added to the empty statement: `AttestationStatement("a none statement must be empty")` |
| 22 | `packed` self-attestation is verified: its algorithm | `tests/rules.rs::packed_self_attestation_must_name_the_credentials_algorithm` | `alg` to another algorithm this crate verifies, for each key type: `AttestationStatement("alg is not the credential's")` |
| 23 | `packed` self-attestation is verified: its signature | `tests/rules.rs::packed_self_attestation_must_be_signed_over_this_registration` | `sig` made by the same key over other client data, for each key type: `AttestationStatement("the self-attestation signature doesn't verify")` |
| 24 | Certificate-based attestation is reported as unverified | `tests/rules.rs::certificate_attestation_is_reported_as_unverified` | The format to each certificate-based one, with an `x5c`: registers as `Attestation::Unverified { format }` |
| 25 | ... or refused if `accept_unverified_attestation` is false | `tests/rules.rs::certificate_attestation_is_refused_when_unverified_attestation_is_not_accepted` | The same, under a relying party that refuses them (which still accepts `none` and self-attestation): `AttestationNotVerified(format)` |
| 26 | Unknown formats are refused | `tests/rules.rs::an_unknown_attestation_format_is_refused` | `fmt` to `made-up`, `None` and the empty string: `UnknownAttestationFormat` |
| | **Sign-ins** | | |
| 27 | The credential ID | `tests/ceremonies.rs::the_credential_id_must_be_the_stored_credentials` | The response's `id` to another credential's: `CredentialId` |
| 28 | The user handle against the credential's owner | `tests/rules.rs::the_user_handle_must_be_the_credentials_owner` | The returned user handle to another user's, in both flows: `UserHandle` |
| 29 | The user handle, where the credential identified the user, must be there | `tests/rules.rs::a_discoverable_sign_in_must_carry_a_user_handle` | The user handle left out: refused in the discoverable flow, accepted where the user was known: `UserHandle` |
| 30 | The signature | `tests/rules.rs::the_signature_must_be_the_credentials` | The same signed bytes, signed by another key: `Signature` |
| 31 | The signature counter must go up when the authenticator keeps one | `tests/rules.rs::a_counter_that_does_not_go_up_is_refused` | Stored 5: a counter of 6 passes; 5 and 4 are refused: `CounterNotIncreased` |
| 32 | ... and when the relying party keeps one | `tests/refusals.rs::a_counter_of_zero_after_a_stored_count_is_refused` | Stored 3, the authenticator reports 0: `CounterNotIncreased { stored: 3, received: 0 }` |
| 33 | ... and is not checked when neither keeps one | `tests/rules.rs::a_counter_neither_side_keeps_is_not_checked` | Stored 0 and the authenticator reports 0, three times: each passes |
| 34 | Backup eligibility hasn't changed since registration | `tests/rules.rs::backup_eligibility_must_not_change_since_registration` | Backup state may change; BE dropped (registered eligible) or added (registered not): `BackupEligibilityChanged` |
| | **Extensions** | | |
| 35 | `credProps.rk` is recorded | `tests/rules.rs::cred_props_rk_is_recorded` | `rk` true, false, missing, not a boolean, no extensions: `discoverable` is `Some(true)`, `Some(false)`, then `None` |
| 36 | `prf.enabled` is recorded | `tests/rules.rs::prf_enabled_is_recorded` | `enabled` true, false, missing, not a boolean, no extensions: `prf_enabled` is `Some(true)`, `Some(false)`, then `None` |
| 37 | PRF outputs are never read | `tests/rules.rs::prf_outputs_are_never_read` | PRF results present, different, malformed or null: the same credential each time, and none of them in its stored JSON |
| | **The CBOR decoder** | | |
| 38 | No tags | `tests/rules.rs::cbor_tags_are_refused` | `authData` wrapped in tag 24: `Cbor("tags are not allowed")` |
| 39 | No floats | `tests/rules.rs::cbor_floats_are_refused` | A packed statement's `alg` as the half float -7.0 instead of the integer -7: `Cbor("only true, false and null are allowed as simple values")` |
| 40 | No indefinite lengths | `tests/rules.rs::cbor_indefinite_lengths_are_refused` | The empty `none` statement as an indefinite-length map: `Cbor("indefinite lengths are not allowed")` |
| 41 | No duplicate map keys | `tests/rules.rs::cbor_duplicate_map_keys_are_refused` | A second `fmt` in the attestation object: `Cbor("a map has a key twice")` |
| 42 | At most 16 levels of nesting | `tests/rules.rs::cbor_nesting_deeper_than_16_is_refused` | An extension output nested to level 16 passes; one level more is refused: `Cbor("nested too deeply")` |
| 43 | Every length checked against the input before anything is allocated | `tests/rules.rs::cbor_lengths_are_checked_before_allocating` | The `none` statement's map head claims 2^32 - 1 entries in five bytes: `Cbor("a length runs past the end of the input")`, with nothing allocated for the claim |
| | **Stricter than the specification** | | |
| 44 | A cross-origin ceremony that doesn't name its `topOrigin` is refused | `tests/rules.rs::a_cross_origin_ceremony_without_a_top_origin_is_refused` | `topOrigin` removed from an allowed cross-origin ceremony, in both ceremonies: `CrossOrigin` |
| 45 | A signature counter that doesn't increase is an error, not a warning | `tests/rules.rs::a_counter_that_does_not_go_up_is_refused` | As in row 31: the result is `Err(CounterNotIncreased)`, not an accepted sign-in |
| 46 | User verification is required unless you choose `UserVerification::Preferred` | `tests/rules.rs::user_verification_is_required_unless_preferred` | The same unverified registration and sign-in: refused by default, accepted under `Preferred` with `user_verified` false |
| | **Found by the differential test** (`differential/`) | | |
| 47 | The challenge is the exact base64url string | `tests/rules.rs::client_data_challenge_must_be_the_exact_base64url_string` | The same challenge with a trailing `=`, in both ceremonies: `Challenge`. Failed before this change: the challenge was decoded and compared as bytes |
| 48 | RS256: `n` and `e` with no leading zero | `tests/rules.rs::rs256_n_and_e_must_have_no_leading_zero` | A zero byte before `n`, then before `e`: `PublicKey("n or e is not in its fewest bytes")`. Failed before this change |
| 49 | CBOR integers and lengths only in their shortest form | `tests/rules.rs::cbor_numbers_must_be_in_their_shortest_form` | The key's `kty` 2 written in two bytes: `Cbor("a number is not in its shortest form")`. Failed before this change |
| 50 | Client data is read with UTF-8 decode | `tests/rules.rs::client_data_is_read_with_utf_8_decode` | Client data with a leading byte order mark, and with an invalid byte in a member not checked, are accepted in both ceremonies; the same with the wrong type gives `ClientDataType`, and an invalid byte in the challenge gives `Challenge`. Failed before this change: both were `ClientDataJson` |
| | **ML-DSA keys** (feature `ml-dsa`; RFC 9964, FIPS 204) | | |
| 51 | An ML-DSA key is accepted only if the relying party allows its algorithm | `tests/ml_dsa.rs::an_ml_dsa_key_is_refused_unless_the_relying_party_allows_its_algorithm` | Each parameter set under the defaults, and under a list with one of the other two: `AlgorithmNotAllowed` |
| 52 | The key type is AKP (`kty` 7) | `tests/ml_dsa.rs::an_ml_dsa_key_must_be_an_akp_key` | `kty` to 1, 2, 3, 6 and 8, and left out: `PublicKey("ML-DSA needs an AKP key")` |
| 53 | The key names its algorithm | `tests/ml_dsa.rs::an_akp_key_must_name_its_algorithm` | `alg` left out: `PublicKey("no alg")` |
| 54 | No other algorithm under AKP | `tests/ml_dsa.rs::an_akp_key_of_another_algorithm_is_refused` | `alg` to -47, -51, -7, -8 and -257: `PublicKey` |
| 55 | A key that carries a private part is refused | `tests/ml_dsa.rs::an_ml_dsa_key_with_a_private_part_is_refused`, and RFC 9964's own keys in `tests/ml_dsa_vectors.rs::rfc_9964s_examples` | `priv` (label -2) added: `PublicKey("the key carries a private part")` |
| 56 | The key carries `pub`, a byte string | `tests/ml_dsa.rs::an_ml_dsa_key_must_carry_its_public_key` | `pub` left out, and as text: `PublicKey("no pub")` |
| 57 | `pub` is exactly the size of its parameter set | `tests/ml_dsa.rs::an_ml_dsa_key_must_be_the_size_of_its_parameter_set` | One byte short, one long, empty, and the key of each other parameter set: `PublicKey("an ML-DSA key of another size than its parameter set's")` |
| 58 | The signature is the credential's | `tests/ml_dsa.rs::an_ml_dsa_signature_must_be_the_credentials` | The same bytes signed by another key, and another sign-in's signature: `Signature` |
| 59 | The context is empty | `tests/ml_dsa.rs::an_ml_dsa_signature_under_a_context_is_refused` | The same bytes signed under four other contexts: `Signature`. NIST's and Wycheproof's cases that are valid under a context are refused in `tests/ml_dsa_vectors.rs` |
| 60 | Not HashML-DSA | `tests/ml_dsa_vectors.rs::nists_vectors` | NIST's 9 valid HashML-DSA signatures: `Signature` |
| 61 | The signature is exactly the size of its parameter set, and a longer one is not read | `tests/ml_dsa.rs::an_ml_dsa_signature_must_be_the_size_of_its_parameter_set` | One byte short, empty, another parameter set's size: `Signature`; anything longer than the key's own size: `TooLarge("signature")` |
| 62 | Every bit of the signature counts | `tests/ml_dsa.rs::an_ml_dsa_signature_with_one_bit_changed_is_refused`, `no_changed_ml_dsa_sign_in_verifies` | 68 single bits of each signature, and 300 random changes to each sign-in: none verifies |
| 63 | A signature of another algorithm is refused | `tests/ml_dsa.rs::a_signature_of_another_algorithm_is_refused` | Each of six keys against the sign-in of each other: `Signature` or `TooLarge("signature")` |
| 64 | ES256, EdDSA and RS256 keep their limit of 1024 bytes | `tests/ml_dsa.rs::a_classical_key_keeps_its_signature_limit` | 1025 bytes and each ML-DSA size under a key of the three: `TooLarge("signature")` |
| 65 | Self-attestation names the credential's algorithm, and is signed over this registration | `tests/ml_dsa.rs::ml_dsa_self_attestation_must_name_the_credentials_algorithm`, `ml_dsa_self_attestation_must_be_signed_over_this_registration` | `alg` to each other algorithm; the statement of another challenge and of another key: `AttestationStatement` |
| | **Without the feature `ml-dsa`** | | |
| 66 | An ML-DSA key is refused, and the reason names the feature | `tests/ml_dsa_off.rs::an_ml_dsa_key_is_refused_and_the_reason_names_the_feature`, `a_stored_ml_dsa_credential_is_refused` | An AKP key under -48, -49 and -50, in a registration, alone, and under a stored credential: `PublicKey("an ML-DSA key, which this crate verifies only when built with its feature ml-dsa")` |
| 67 | The algorithms are the three, and a signature is read up to 1024 bytes | `tests/ml_dsa_off.rs::the_algorithms_are_the_three`, `a_signature_past_1024_bytes_is_not_read` | 1025 bytes and each ML-DSA size: `TooLarge("signature")` |
