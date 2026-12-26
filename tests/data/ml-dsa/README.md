# ML-DSA known answers

Read by `tests/ml_dsa_vectors.rs`, which is built only with the feature `ml-dsa`. The values are in
hexadecimal, as in the sources. Nothing here was written by hand. These files and that test are
left out of the published crate (7 MB).

A credential key verifies FIPS 204's `ML-DSA.Verify` with an empty context and nothing else (RFC
9964 §5). So the test accepts a case exactly when its source calls it valid, its context is empty
and it is not HashML-DSA, and it requires every other case to be refused.

## `mldsa_44_verify_test.json`, `mldsa_65_verify_test.json`, `mldsa_87_verify_test.json`

Project Wycheproof, <https://github.com/C2SP/wycheproof> at commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`, the files of the same names in `testvectors_v1/`
(Apache-2.0). They are whole and unchanged; SHA-256:

```
f70759c95146ff3057ae9708438f6e8d25ba822e3af11d2e87bb20d9a9c39d0e  mldsa_44_verify_test.json
1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034  mldsa_65_verify_test.json
54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14  mldsa_87_verify_test.json
```

Every case is run: 180, 210 and 241. Cases with a context that is not empty are refused here even
where Wycheproof calls them valid (2 in each file), and a key of the wrong size is refused as a key
(4 cases in each file).

## `nist.json`

NIST's ACVP server, <https://github.com/usnistgov/ACVP-Server> at commit
`3adf0837732eab0f801b387692b2db2166687208`, the files
`gen-val/json-files/ML-DSA-{sigGen,sigVer}-FIPS204/internalProjection.json`. Made by
`python3 tools/ml-dsa-vectors.py SIGGEN SIGVER`; the field names are NIST's and the private keys
are left out. 96 cases, for the three parameter sets:

- From `sigGen`, the 6 signatures made through the external interface with pure ML-DSA and an
  empty context, one by the deterministic and one by the hedged generator for each parameter set.
  Each verifies.
- From `sigVer`, all 90 cases of the external interface: pure ML-DSA and HashML-DSA. None is valid
  as a credential's signature. The 18 that NIST calls valid are valid under a context of their own
  (9) or as HashML-DSA (9), and are refused here with the 72 that NIST calls invalid.

Left out: the cases of the internal interface (`ML-DSA.Sign_internal` and a precomputed `mu`),
which a credential key has no way to ask for, and the other cases of `sigGen`, which sign under a
context or as HashML-DSA.

## `rfc9964.json`

RFC 9964, <https://www.rfc-editor.org/rfc/rfc9964.txt> (May 2026; SHA-256 of the text
`8c42035b948301b197d431de8b3f40019bdaa3bb40150dc523306923948f34cf`), appendix A, figures 3 to 8:
a JOSE and a COSE example for each parameter set. Made by `python3 tools/rfc9964-examples.py`. From
each example the bytes signed, the signature and the public key, and from the COSE ones the key as
the RFC encodes it, which is a private key and is refused as it stands.
