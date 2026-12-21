//! Runs passkey-verify and webauthn-rs on every case of the corpus, with policies as close to
//! each other as webauthn-rs allows (see README.md, "Policies").

use passkey_verify::{
    from_base64url, AuthenticationResponse, Flow, RegistrationResponse, RelyingParty,
    UserVerification,
};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::Duration;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticationState, COSEAlgorithm, Credential,
    PublicKeyCredential, RegisterPublicKeyCredential, RegistrationState, UserVerificationPolicy,
};
use webauthn_rs_core::WebauthnCore;

/// An outcome: `accept`, or `refuse: <reason>`.
type Outcome = String;

fn refuse(why: impl std::fmt::Display) -> Outcome {
    format!("refuse: {why}")
}

fn text<'a>(case: &'a Value, key: &str) -> &'a str {
    case[key].as_str().unwrap_or_default()
}

fn bytes(case: &Value, key: &str) -> Vec<u8> {
    from_base64url(text(case, key)).unwrap()
}

// ---- passkey-verify -------------------------------------------------------------------------

fn pv_rp(case: &Value) -> RelyingParty {
    let mut rp = RelyingParty::new(text(case, "rp_id"), text(case, "origin"));
    rp.top_origins = case["top_origins"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap().to_string())
        .collect();
    if text(case, "user_verification") == "preferred" {
        rp.user_verification = UserVerification::Preferred;
    }
    rp.accept_unverified_attestation = case["accept_unverified_attestation"] == true;
    rp
}

fn pv_register(
    rp: &RelyingParty,
    response: &Value,
    challenge: &[u8],
    user: &[u8],
) -> Result<passkey_verify::Credential, String> {
    let response: RegistrationResponse =
        serde_json::from_value(response.clone()).map_err(|e| format!("JSON: {e}"))?;
    rp.register(&response, challenge, user)
        .map_err(|e| format!("{e:?}"))
}

fn pv(case: &Value) -> Outcome {
    let rp = pv_rp(case);
    let challenge = bytes(case, "challenge");
    let user = bytes(case, "user_handle");
    if case["ceremony"] == "registration" {
        return match pv_register(&rp, &case["response"], &challenge, &user) {
            Ok(_) => "accept".into(),
            Err(why) => refuse(why),
        };
    }
    let reg = &case["registration"];
    let mut credential = match pv_register(&rp, &reg["response"], &bytes(reg, "challenge"), &user) {
        Ok(c) => c,
        Err(why) => return refuse(format!("the registration: {why}")),
    };
    credential.sign_count = case["stored_sign_count"].as_u64().unwrap() as u32;
    let response: AuthenticationResponse = match serde_json::from_value(case["response"].clone()) {
        Ok(r) => r,
        Err(e) => return refuse(format!("JSON: {e}")),
    };
    let flow = if case["flow"] == "discoverable" {
        Flow::Discoverable
    } else {
        Flow::UserKnown
    };
    match rp.authenticate(&response, &challenge, &credential, flow) {
        Ok(_) => "accept".into(),
        Err(e) => refuse(format!("{e:?}")),
    }
}

// ---- webauthn-rs ----------------------------------------------------------------------------

/// The algorithms passkey-verify allows. webauthn-rs's default leaves EdDSA out.
fn wr_algorithms() -> Vec<COSEAlgorithm> {
    vec![
        COSEAlgorithm::ES256,
        COSEAlgorithm::EDDSA,
        COSEAlgorithm::RS256,
    ]
}

/// passkey-verify's `Preferred` checks nothing; webauthn-rs's `preferred` still requires UV
/// at sign-in from a credential registered with it, and only `discouraged` checks nothing.
fn wr_policy(case: &Value) -> UserVerificationPolicy {
    if text(case, "user_verification") == "preferred" {
        UserVerificationPolicy::Discouraged_DO_NOT_USE
    } else {
        UserVerificationPolicy::Required
    }
}

fn wr_core(case: &Value) -> Result<WebauthnCore, String> {
    let origin = url::Url::parse(text(case, "origin")).map_err(|e| e.to_string())?;
    // No subdomains and no other ports: an exact origin, as passkey-verify. webauthn-rs has no
    // setting for top-level origins, and refuses every cross-origin ceremony.
    Ok(WebauthnCore::new_unsafe_experts_only(
        "differential",
        text(case, "rp_id"),
        vec![origin],
        Duration::from_secs(300),
        Some(false),
        Some(false),
    ))
}

/// Puts the case's challenge in a state webauthn-rs made (it makes its own random one).
fn with_challenge<T: serde::Serialize + serde::de::DeserializeOwned>(
    state: &T,
    challenge: &str,
) -> T {
    let mut v = serde_json::to_value(state).unwrap();
    v["challenge"] = json!(challenge);
    serde_json::from_value(v).unwrap()
}

fn wr_register(
    core: &WebauthnCore,
    case: &Value,
    response: &Value,
    challenge: &str,
) -> Result<Credential, String> {
    let response: RegisterPublicKeyCredential =
        serde_json::from_value(response.clone()).map_err(|e| format!("JSON: {e}"))?;
    let user = bytes(case, "user_handle");
    let builder = core
        .new_challenge_register_builder(if user.is_empty() { b"-" } else { &user }, "user", "user")
        .map_err(|e| format!("{e:?}"))?
        .attestation(AttestationConveyancePreference::None)
        .user_verification_policy(wr_policy(case))
        .credential_algorithms(wr_algorithms());
    let (_, state) = core
        .generate_challenge_register(builder)
        .map_err(|e| format!("{e:?}"))?;
    let state: RegistrationState = with_challenge(&state, challenge);
    // No attestation CA list: attestation statements are verified, chains are not.
    core.register_credential(&response, &state, None)
        .map_err(|e| format!("{e:?}"))
}

fn wr(case: &Value) -> Outcome {
    let core = match wr_core(case) {
        Ok(c) => c,
        Err(e) => return refuse(e),
    };
    if case["ceremony"] == "registration" {
        return match wr_register(&core, case, &case["response"], text(case, "challenge")) {
            Ok(_) => "accept".into(),
            Err(why) => refuse(why),
        };
    }
    let reg = &case["registration"];
    let mut credential = match wr_register(&core, case, &reg["response"], text(reg, "challenge")) {
        Ok(c) => c,
        Err(why) => return refuse(format!("the registration: {why}")),
    };
    credential.counter = case["stored_sign_count"].as_u64().unwrap() as u32;
    let response: PublicKeyCredential = match serde_json::from_value(case["response"].clone()) {
        Ok(r) => r,
        Err(e) => return refuse(format!("JSON: {e}")),
    };
    let builder =
        match core.new_challenge_authenticate_builder(vec![credential], Some(wr_policy(case))) {
            Ok(b) => b,
            Err(e) => return refuse(format!("{e:?}")),
        };
    let state = match core.generate_challenge_authenticate(builder) {
        Ok((_, s)) => s,
        Err(e) => return refuse(format!("{e:?}")),
    };
    let state: AuthenticationState = with_challenge(&state, text(case, "challenge"));
    match core.authenticate_credential(&response, &state) {
        Ok(_) => "accept".into(),
        Err(e) => refuse(format!("{e:?}")),
    }
}

fn guarded(f: impl FnOnce() -> Outcome) -> Outcome {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| "panic".into())
}

/// Runs both Rust libraries on every case of `corpus`, writing one JSON line per case to `out`.
pub fn run(corpus: &str, out: &str) -> Result<(), String> {
    let cases = crate::read_lines(corpus)?;
    // A panic is an outcome; keep the default hook from printing each one.
    std::panic::set_hook(Box::new(|_| {}));
    let mut text = String::new();
    for case in &cases {
        let pv = guarded(|| pv(case));
        let wr = guarded(|| wr(case));
        writeln!(text, "{}", json!({ "id": case["id"], "pv": pv, "wr": wr })).unwrap();
    }
    std::fs::write(out, text).map_err(|e| format!("{out}: {e}"))?;
    eprintln!(
        "{} cases run by passkey-verify and webauthn-rs",
        cases.len()
    );
    Ok(())
}
