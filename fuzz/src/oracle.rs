//! What must be true of a registration or sign-in the crate accepted, checked again here from the
//! raw response, apart from the code under test. A sign-in or self-attestation is accepted only
//! if the world signed exactly its authenticator data and client data with the credential's key.

use passkey_verify::{
    cbor, from_base64url, Assertion, Attestation, AuthenticationResponse, AuthenticatorData,
    Credential, Flow, PublicKey, RegistrationResponse, RelyingParty, UserVerification,
};
use sha2::{Digest, Sha256};

use crate::world::{key_identity_of, World, AT, BE, BS, UP, UV};

fn field(text: &str, name: &str) -> Vec<u8> {
    from_base64url(text).unwrap_or_else(|_| panic!("accepted a {name} that is not base64url"))
}

/// Checks the client data as §7.1 steps 7–11 and §7.2 steps 11–14 ask, and gives its challenge.
fn client_data(rp: &RelyingParty, raw: &[u8], kind: &str, challenge: &[u8]) {
    // UTF-8 decode (§7.1 step 5, §7.2 step 9): a leading byte order mark is dropped and invalid
    // bytes become U+FFFD.
    let text = String::from_utf8_lossy(raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw));
    let data: serde_json::Value =
        serde_json::from_str(&text).expect("accepted client data that is not JSON");
    assert_eq!(data["type"], kind, "accepted client data of another type");
    let sent = data["challenge"]
        .as_str()
        .expect("accepted client data without a challenge");
    assert_eq!(
        sent,
        passkey_verify::base64url(challenge),
        "accepted client data for another challenge, or one not written as base64url"
    );
    let origin = data["origin"]
        .as_str()
        .expect("accepted client data without an origin");
    assert!(
        rp.origins.iter().any(|o| o == origin),
        "accepted the origin {origin}"
    );
    let cross = data.get("crossOrigin").and_then(|c| c.as_bool()) == Some(true);
    match data.get("topOrigin").and_then(|t| t.as_str()) {
        Some(top) => assert!(
            cross && rp.top_origins.iter().any(|o| o == top),
            "accepted the top origin {top}"
        ),
        None => assert!(
            !cross,
            "accepted a cross-origin ceremony with no top origin"
        ),
    }
}

/// The fixed part of the authenticator data, checked against the relying party.
fn auth_data_head(rp: &RelyingParty, data: &[u8]) -> (u8, u32) {
    assert!(
        data.len() >= 37,
        "accepted authenticator data of {} bytes",
        data.len()
    );
    assert_eq!(
        data[..32],
        Sha256::digest(rp.id.as_bytes())[..],
        "accepted authenticator data for another relying party"
    );
    let flags = data[32];
    assert!(
        flags & UP != 0,
        "accepted a ceremony without the user present"
    );
    if rp.user_verification == UserVerification::Required {
        assert!(
            flags & UV != 0,
            "accepted a ceremony without user verification"
        );
    }
    assert!(
        flags & BS == 0 || flags & BE != 0,
        "accepted backup state without backup eligibility"
    );
    (flags, u32::from_be_bytes(data[33..37].try_into().unwrap()))
}

/// A sign-in the crate accepted for `credential`.
pub fn sign_in_accepted(
    world: &World,
    rp: &RelyingParty,
    credential: &Credential,
    response: &AuthenticationResponse,
    challenge: &[u8],
    flow: Flow,
    assertion: &Assertion,
) {
    assert_eq!(
        response.kind, "public-key",
        "accepted another credential type"
    );
    assert_eq!(
        field(&response.id, "id"),
        credential.id,
        "accepted a response for another credential ID"
    );
    if let Some(raw) = &response.raw_id {
        assert_eq!(field(raw, "rawId"), credential.id, "accepted another rawId");
    }
    match &response.response.user_handle {
        Some(handle) => assert_eq!(
            field(handle, "userHandle"),
            credential.user_handle,
            "accepted another user's handle"
        ),
        None => assert_eq!(
            flow,
            Flow::UserKnown,
            "accepted a discoverable sign-in with no user handle"
        ),
    }
    let client = field(&response.response.client_data_json, "clientDataJSON");
    let auth = field(&response.response.authenticator_data, "authenticatorData");
    client_data(rp, &client, "webauthn.get", challenge);
    let (flags, counter) = auth_data_head(rp, &auth);
    assert!(
        flags & AT == 0,
        "accepted a sign-in with attested credential data"
    );
    assert_eq!(
        flags & BE != 0,
        credential.backup_eligible,
        "accepted a change of backup eligibility"
    );
    if counter != 0 || credential.sign_count != 0 {
        assert!(
            counter > credential.sign_count,
            "accepted the counter {counter} after {}",
            credential.sign_count
        );
    }
    assert_eq!(
        *assertion,
        Assertion {
            sign_count: counter,
            backup_state: flags & BS != 0,
            user_verified: flags & UV != 0,
        },
        "the assertion reports other values than the authenticator data"
    );

    // The forgery check: the world signed exactly these bytes with this credential's key.
    let key = key_identity_of(&credential.public_key).expect("a stored key the world knows");
    assert!(
        world.signed_by(&key, &auth, &client),
        "accepted a sign-in the world never signed: authenticator data {auth:02x?}, client data {:?}",
        String::from_utf8_lossy(&client)
    );
}

/// A registration the crate accepted.
pub fn registration_accepted(
    world: &World,
    rp: &RelyingParty,
    response: &RegistrationResponse,
    challenge: &[u8],
    user_handle: &[u8],
    credential: &Credential,
) {
    assert_eq!(
        response.kind, "public-key",
        "accepted another credential type"
    );
    assert!(
        (1..=passkey_verify::MAX_USER_HANDLE).contains(&user_handle.len()),
        "accepted a user handle of {} bytes",
        user_handle.len()
    );
    assert_eq!(credential.user_handle, user_handle);
    let client = field(&response.response.client_data_json, "clientDataJSON");
    client_data(rp, &client, "webauthn.create", challenge);

    let object = cbor::decode(&field(
        &response.response.attestation_object,
        "attestationObject",
    ))
    .expect("accepted an attestation object that does not decode");
    let fmt = object
        .get_text("fmt")
        .and_then(cbor::Value::as_text)
        .expect("accepted an attestation object without fmt");
    let statement = object
        .get_text("attStmt")
        .expect("accepted an attestation object without attStmt");
    let auth = object
        .get_text("authData")
        .and_then(cbor::Value::as_bytes)
        .expect("accepted an attestation object without authData");
    let (flags, counter) = auth_data_head(rp, auth);
    let parsed = AuthenticatorData::parse(auth).expect("accepted authenticator data that fails");
    let attested = parsed
        .attested
        .as_ref()
        .expect("accepted a registration without attested credential data");
    assert!(flags & AT != 0);

    assert_eq!(credential.id, attested.credential_id);
    assert_eq!(
        field(&response.id, "id"),
        credential.id,
        "accepted a response whose id is not the attested credential's"
    );
    if let Some(raw) = &response.raw_id {
        assert_eq!(field(raw, "rawId"), credential.id, "accepted another rawId");
    }
    assert_eq!(credential.public_key, attested.public_key_cose);
    let key = PublicKey::from_cose(&credential.public_key)
        .expect("accepted a credential whose key does not parse");
    assert_eq!(key.algorithm(), credential.algorithm);
    assert!(rp.algorithms.contains(&credential.algorithm));
    assert_eq!(credential.sign_count, counter);
    assert_eq!(credential.backup_eligible, flags & BE != 0);
    assert_eq!(credential.backup_state, flags & BS != 0);
    assert_eq!(credential.user_verified, flags & UV != 0);
    assert_eq!(credential.aaguid, attested.aaguid);

    match fmt {
        "none" => {
            assert_eq!(credential.attestation, Attestation::None);
            assert_eq!(statement.as_map().map(<[_]>::len), Some(0));
        }
        "packed" if statement.get_text("x5c").is_none() => {
            assert_eq!(credential.attestation, Attestation::SelfAttested);
            let identity =
                key_identity_of(&credential.public_key).expect("a key the oracle can name");
            assert!(
                world.signed_by(&identity, auth, &client),
                "accepted a self-attestation the world never signed: authenticator data \
                 {auth:02x?}, client data {:?}",
                String::from_utf8_lossy(&client)
            );
        }
        other => {
            assert!(
                rp.accept_unverified_attestation,
                "accepted the unverified format {other} from a relying party that refuses them"
            );
            assert_eq!(
                credential.attestation,
                Attestation::Unverified {
                    format: other.to_string()
                }
            );
        }
    }

    // The stored form reads back as itself.
    let json = serde_json::to_string(credential).expect("a credential serializes");
    let back: Credential = serde_json::from_str(&json).expect("a stored credential reads back");
    assert_eq!(
        back, *credential,
        "a stored credential reads back as another"
    );
}
