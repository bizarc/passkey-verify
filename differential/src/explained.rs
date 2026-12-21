//! The explained differences: cases passkey-verify accepts and another library refuses, each for
//! a reason outside the specification or stricter than it. README.md gives each rule's
//! specification section and the library's source line.
//!
//! A rule names both the cases it covers and the refusal it expects, so a refusal for any other
//! reason stays unexplained and fails the comparison.

use serde_json::Value;

/// The rule that explains why `lib` refused `case` with `outcome`, if one does.
pub fn explain(lib: &str, case: &Value, outcome: &str) -> Option<&'static str> {
    let group = case["group"].as_str().unwrap_or_default();
    let id = case["id"].as_str().unwrap_or_default();
    let has = |s: &str| outcome.contains(s);
    let unverified = case["accept_unverified_attestation"] == true;

    // Both: certificate attestation, which passkey-verify does not verify. It accepts it, as
    // unverified, only where the relying party asks it to (`accept_unverified_attestation`).
    if unverified && group == "w3c/valid" {
        return Some("certificate attestation, accepted unverified by request");
    }
    match lib {
        "webauthn-rs" => {
            if has("SshPublicKeyEDUnsupported")
                && (id.starts_with("eddsa") || id.starts_with("w3c/packed-eddsa"))
            {
                return Some("no Ed25519 keys");
            }
            if has("COSEKeyRSANEInvalid") && group == "key/e-three" {
                return Some("RSA exponent must be 3 bytes");
            }
            if has("CredentialCrossOrigin")
                && (group == "topOrigin/allowed" || id.ends_with("/top-origin-allowed"))
            {
                return Some("no allowed top-level origins");
            }
            // It parses the client data's bytes as JSON, where §7.1 step 5 and §7.2 step 9 run
            // UTF-8 decode first: a leading byte order mark is dropped and invalid bytes become
            // U+FFFD. A flipped byte that only makes invalid UTF-8 lands here too.
            if (has("ParseJSONFailure") && group == "json/byte-order-mark" && has("expected value"))
                || (has("invalid unicode code point")
                    && matches!(
                        group,
                        "json/invalid-utf-8"
                            | "flip/clientDataJSON"
                            | "flip/clientDataJSON-resigned"
                            | "w3c/flip/clientDataJSON"
                    ))
            {
                return Some("client data not read with UTF-8 decode");
            }
            if has("ParseJSONFailure") && group.starts_with("duplicate/") {
                return Some("duplicate client data members");
            }
            if has("ParseJSONFailure") && group == "member/tokenBinding-string" {
                return Some("tokenBinding must be an object");
            }
            if has("ParseNOMFailure") && group == "extensions/credProtect-text" {
                return Some("typed extension outputs");
            }
            if has("missing field `rawId`") && group == "rawId/missing" {
                return Some("rawId required");
            }
            if has("AttestationNotSupported") && group == "packed/ecdaaKeyId" {
                return Some("ECDAA packed attestation");
            }
            None
        }
        "SimpleWebAuthn" => {
            if (has("tokenBinding") || has("TokenBinding"))
                && group.starts_with("member/tokenBinding")
            {
                return Some("tokenBinding status checked");
            }
            if has("Credential ID was not base64url-encoded") && group == "rawId/missing" {
                return Some("rawId required");
            }
            None
        }
        _ => None,
    }
}
