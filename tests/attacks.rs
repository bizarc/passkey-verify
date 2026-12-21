//! Test plan 4.9: adversarial protocol scenarios for passkeys (claim C6: no forged, replayed,
//! cross-site or altered passkey registration or sign-in is ever accepted).
//!
//! Each test plays an attack through real ceremonies: a relying party issues a challenge, the
//! tests' software authenticator answers it, the attacker changes or reuses what it can, and
//! the response goes to the relying party. Every attack ends refused.
//!
//! The relying party is [`Server`]: passkey-verify plus the duties the crate leaves to its
//! caller (README.md, "What it leaves to you"), done the way the README says. So an attack can
//! be refused by the crate itself ([`Refusal::Crate`], with the exact [`Error`]), or by one of
//! those duties (the other [`Refusal`] variants). Where a duty does the refusing, the test also
//! shows what the crate alone answers, so that it is plain which side holds the line.
//!
//! Section numbers are those of the WebAuthn Level 3 Recommendation of 25 August 2026.

mod common;

use common::*;
use passkey_verify::{
    base64url, Assertion, AuthenticationResponse, Credential, Error, Flow, RegistrationResponse,
    RelyingParty,
};

const ATTACKER: &[u8] = b"user-attacker";
/// Another user of the same relying party.
const USER_B: &[u8] = b"user-5678";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ceremony {
    Register,
    SignIn,
}

/// Why the relying party refused a response.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// passkey-verify refused it.
    Crate(Error),
    /// The session has no unused challenge for this ceremony: each challenge is used once, for
    /// the ceremony and session it was issued to.
    NoChallenge,
    /// The response names a credential the relying party doesn't hold (§7.2 step 6).
    UnknownCredential,
    /// The credential is already registered (§7.1 step 26).
    AlreadyRegistered,
    /// The user was identified first, and the credential is not theirs (§7.2 step 6).
    NotTheUsersCredential,
}

/// A relying party: passkey-verify and the caller's duties.
struct Server {
    rp: RelyingParty,
    /// Outstanding challenges: the session, the ceremony, the challenge.
    issued: Vec<(&'static str, Ceremony, Vec<u8>)>,
    credentials: Vec<Credential>,
    count: u64,
}

impl Server {
    fn new() -> Self {
        Server::with(RelyingParty::new(RP_ID, ORIGIN))
    }

    fn with(rp: RelyingParty) -> Self {
        Server {
            rp,
            issued: Vec::new(),
            credentials: Vec::new(),
            count: 0,
        }
    }

    /// A fresh challenge for `session` (32 bytes, never issued before). It replaces any
    /// challenge the session still holds.
    fn challenge(&mut self, session: &'static str, ceremony: Ceremony) -> Vec<u8> {
        self.count += 1;
        let mut challenge = vec![0x5a; 32];
        challenge[..8].copy_from_slice(&self.count.to_be_bytes());
        self.issued.retain(|(s, _, _)| *s != session);
        self.issued.push((session, ceremony, challenge.clone()));
        challenge
    }

    /// The session's challenge for `ceremony`, taken so that it can't be used again.
    fn take(&mut self, session: &str, ceremony: Ceremony) -> Result<Vec<u8>, Refusal> {
        let at = self
            .issued
            .iter()
            .position(|(s, c, _)| *s == session && *c == ceremony)
            .ok_or(Refusal::NoChallenge)?;
        Ok(self.issued.remove(at).2)
    }

    fn register(
        &mut self,
        session: &str,
        response: &RegistrationResponse,
        user: &[u8],
    ) -> Result<(), Refusal> {
        let challenge = self.take(session, Ceremony::Register)?;
        let credential = self
            .rp
            .register(response, &challenge, user)
            .map_err(Refusal::Crate)?;
        if self.credentials.iter().any(|c| c.id == credential.id) {
            return Err(Refusal::AlreadyRegistered);
        }
        self.credentials.push(credential);
        Ok(())
    }

    /// A sign-in. `identified` is the user the relying party identified first (by a username,
    /// say), or `None` if the credential is to identify them.
    fn sign_in(
        &mut self,
        session: &str,
        response: &AuthenticationResponse,
        identified: Option<&[u8]>,
    ) -> Result<Assertion, Refusal> {
        let challenge = self.take(session, Ceremony::SignIn)?;
        let id = response.credential_id().map_err(Refusal::Crate)?;
        let at = self
            .credentials
            .iter()
            .position(|c| c.id == id)
            .ok_or(Refusal::UnknownCredential)?;
        let flow = match identified {
            Some(user) if self.credentials[at].user_handle != user => {
                return Err(Refusal::NotTheUsersCredential)
            }
            Some(_) => Flow::UserKnown,
            None => Flow::Discoverable,
        };
        let assertion = self
            .rp
            .authenticate(response, &challenge, &self.credentials[at], flow)
            .map_err(Refusal::Crate)?;
        self.credentials[at].update(&assertion);
        Ok(assertion)
    }

    fn stored(&self, id: &[u8]) -> &Credential {
        self.credentials.iter().find(|c| c.id == id).unwrap()
    }
}

/// `authenticator`'s registration for `challenge`, as made at `origin` for `rp_id`.
fn registration_at(
    authenticator: &Authenticator,
    challenge: &[u8],
    origin: &str,
    rp_id: &str,
) -> RegistrationResponse {
    let mut made = authenticator.register(challenge);
    made.client_data = client_data("webauthn.create", challenge, origin);
    made.auth_data = authenticator.auth_data(
        rp_id,
        authenticator.flags | AT,
        Some(&cbor(&authenticator.key.cose())),
    );
    made.response()
}

/// `authenticator`'s sign-in for `challenge`, as made at `origin` for `rp_id`. The counter goes
/// up first.
fn sign_in_at(
    authenticator: &mut Authenticator,
    challenge: &[u8],
    origin: &str,
    rp_id: &str,
    user: Option<&[u8]>,
) -> AuthenticationResponse {
    authenticator.counter += 1;
    let client = client_data("webauthn.get", challenge, origin);
    let data = authenticator.auth_data(rp_id, authenticator.flags, None);
    authenticator.assertion(&client, &data, user)
}

/// Client data for a ceremony at ORIGIN with `extra` members after the origin.
fn framed(kind: &str, challenge: &[u8], extra: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{ORIGIN}"{extra}}}"#,
        base64url(challenge)
    )
    .into_bytes()
}

/// A second authenticator, with its own key and credential ID.
fn another_authenticator() -> Authenticator {
    Authenticator {
        id: vec![0xb2; 32],
        ..Authenticator::new(Key::eddsa())
    }
}

/// A server where `authenticator` has registered a credential for USER.
fn enrolled(authenticator: &Authenticator) -> Server {
    let mut server = Server::new();
    let challenge = server.challenge("victim", Ceremony::Register);
    server
        .register(
            "victim",
            &authenticator.register(&challenge).response(),
            USER,
        )
        .unwrap();
    server
}

// Scenario 1: a response for another site (§7.1 steps 9 and 14, §7.2 steps 12 and 15).

#[test]
fn attack_1_a_response_made_for_another_site_is_refused() {
    let mut victim = Authenticator::new(Key::es256());
    let mut server = enrolled(&victim);
    for (origin, rp_id, error) in [
        // A phishing site relays the ceremony the victim ran on its page.
        (
            "https://evil.example",
            "evil.example",
            Error::Origin("https://evil.example".into()),
        ),
        // A forged client claims example.com's origin; the authenticator signed for another
        // RP ID.
        (ORIGIN, "evil.example", Error::RpIdHash),
        // A forged client sends another site's origin with example.com's RP ID.
        (
            "https://evil.example",
            RP_ID,
            Error::Origin("https://evil.example".into()),
        ),
        // A subdomain the relying party didn't list (one an attacker might control).
        (
            "https://login.example.com",
            RP_ID,
            Error::Origin("https://login.example.com".into()),
        ),
        // A related origin (§5.11) the relying party didn't list.
        (
            "https://example-shop.com",
            RP_ID,
            Error::Origin("https://example-shop.com".into()),
        ),
        // The relying party's own host over plain http.
        (
            "http://example.com",
            RP_ID,
            Error::Origin("http://example.com".into()),
        ),
    ] {
        // Registration: the attacker enrols its own authenticator from the other site.
        let attacker = another_authenticator();
        let challenge = server.challenge("attacker", Ceremony::Register);
        let response = registration_at(&attacker, &challenge, origin, rp_id);
        assert_eq!(
            server.register("attacker", &response, ATTACKER),
            Err(Refusal::Crate(error.clone())),
            "registration from {origin} for {rp_id}"
        );

        // Sign-in: the victim's own authenticator, at the other site.
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = sign_in_at(&mut victim, &challenge, origin, rp_id, Some(USER));
        assert_eq!(
            server.sign_in("victim", &response, None),
            Err(Refusal::Crate(error)),
            "sign-in from {origin} for {rp_id}"
        );
    }
    assert_eq!(server.credentials.len(), 1, "no attacker credential stored");
    assert_eq!(
        server.stored(&victim.id).sign_count,
        0,
        "no sign-in counted"
    );

    // The same subdomain and related origin are accepted once the relying party lists them:
    // the list decides, not a pattern.
    let mut rp = RelyingParty::new(RP_ID, ORIGIN);
    rp.origins.push("https://login.example.com".into());
    rp.origins.push("https://example-shop.com".into());
    let mut server = Server::with(rp);
    let challenge = server.challenge("victim", Ceremony::Register);
    let response = registration_at(&victim, &challenge, "https://login.example.com", RP_ID);
    server.register("victim", &response, USER).unwrap();
    let challenge = server.challenge("victim", Ceremony::SignIn);
    let response = sign_in_at(
        &mut victim,
        &challenge,
        "https://example-shop.com",
        RP_ID,
        Some(USER),
    );
    server.sign_in("victim", &response, None).unwrap();
}

// Scenario 2: another challenge (§7.1 step 8, §7.2 step 11).

#[test]
fn attack_2_a_replayed_sign_in_is_refused() {
    let mut victim = Authenticator::new(Key::es256());
    let mut server = enrolled(&victim);
    let first = server.challenge("victim", Ceremony::SignIn);
    let captured = victim.sign_in(&first, Some(USER));
    server.sign_in("victim", &captured, None).unwrap();

    // Replayed into a later ceremony: its challenge is not the new one.
    server.challenge("victim", Ceremony::SignIn);
    assert_eq!(
        server.sign_in("victim", &captured, None),
        Err(Refusal::Crate(Error::Challenge))
    );

    // Replayed against the challenge it was made for: the server used that challenge once.
    assert_eq!(
        server.sign_in("victim", &captured, None),
        Err(Refusal::NoChallenge)
    );
    // Had the server passed the old challenge again, the crate would still refuse this one,
    // because this authenticator keeps a counter.
    assert_eq!(
        server.rp.authenticate(
            &captured,
            &first,
            server.stored(&victim.id),
            Flow::Discoverable
        ),
        Err(Error::CounterNotIncreased {
            stored: 1,
            received: 1
        })
    );
}

#[test]
fn attack_2_a_replayed_sign_in_without_a_counter_is_refused_by_the_used_challenge() {
    // A synced passkey keeps no counter (always zero), so only the challenge stops a replay.
    let synced = Authenticator::new(Key::eddsa());
    let mut server = enrolled(&synced);
    let first = server.challenge("victim", Ceremony::SignIn);
    let get = client_data("webauthn.get", &first, ORIGIN);
    let data = synced.auth_data(RP_ID, synced.flags, None);
    let captured = synced.assertion(&get, &data, Some(USER));
    assert_eq!(
        server
            .sign_in("victim", &captured, None)
            .unwrap()
            .sign_count,
        0
    );

    server.challenge("victim", Ceremony::SignIn);
    assert_eq!(
        server.sign_in("victim", &captured, None),
        Err(Refusal::Crate(Error::Challenge))
    );
    assert_eq!(
        server.sign_in("victim", &captured, None),
        Err(Refusal::NoChallenge)
    );
    // The crate alone, given the used challenge again, accepts it: using each challenge once
    // is the caller's duty (README, "What it leaves to you").
    assert!(server
        .rp
        .authenticate(
            &captured,
            &first,
            server.stored(&synced.id),
            Flow::Discoverable
        )
        .is_ok());
}

#[test]
fn attack_2_a_response_for_another_sessions_challenge_is_refused() {
    // The attacker starts a sign-in of its own and gets the victim to answer the victim's
    // challenge; the attacker submits that answer in its own session, and the reverse.
    let mut victim = Authenticator::new(Key::es256());
    let mut server = enrolled(&victim);
    let theirs = server.challenge("victim", Ceremony::SignIn);
    server.challenge("attacker", Ceremony::SignIn);
    let response = victim.sign_in(&theirs, Some(USER));
    assert_eq!(
        server.sign_in("attacker", &response, None),
        Err(Refusal::Crate(Error::Challenge))
    );

    // The same with registration: a victim's registration for the victim's challenge,
    // submitted in the attacker's session.
    let theirs = server.challenge("victim", Ceremony::Register);
    server.challenge("attacker", Ceremony::Register);
    let response = another_authenticator().register(&theirs).response();
    assert_eq!(
        server.register("attacker", &response, ATTACKER),
        Err(Refusal::Crate(Error::Challenge))
    );
    assert_eq!(server.credentials.len(), 1);
}

#[test]
fn attack_2_a_registration_challenge_used_for_a_sign_in_is_refused() {
    let mut victim = Authenticator::new(Key::es256());
    let mut server = enrolled(&victim);

    // The victim is adding a second passkey: the session holds a registration challenge. A
    // sign-in signed over it is refused, whichever challenge the session holds.
    let registration = server.challenge("victim", Ceremony::Register);
    let response = victim.sign_in(&registration, Some(USER));
    assert_eq!(
        server.sign_in("victim", &response, None),
        Err(Refusal::NoChallenge)
    );
    server.challenge("victim", Ceremony::SignIn);
    assert_eq!(
        server.sign_in("victim", &response, None),
        Err(Refusal::Crate(Error::Challenge))
    );
    // The crate alone takes a challenge as opaque bytes: it can't tell a registration's from
    // a sign-in's. Issuing one per ceremony is the caller's duty.
    assert!(server
        .rp
        .authenticate(
            &response,
            &registration,
            server.stored(&victim.id),
            Flow::Discoverable
        )
        .is_ok());

    // Client data made by a registration (type webauthn.create), signed by the credential and
    // over the sign-in's own challenge: refused for its type.
    let challenge = server.challenge("victim", Ceremony::SignIn);
    victim.counter += 10;
    let create = client_data("webauthn.create", &challenge, ORIGIN);
    let data = victim.auth_data(RP_ID, victim.flags, None);
    let response = victim.assertion(&create, &data, Some(USER));
    assert_eq!(
        server.sign_in("victim", &response, None),
        Err(Refusal::Crate(Error::ClientDataType))
    );

    // A sign-in's challenge used for a registration: refused the same ways.
    let sign_in = server.challenge("attacker", Ceremony::SignIn);
    let response = another_authenticator().register(&sign_in).response();
    assert_eq!(
        server.register("attacker", &response, ATTACKER),
        Err(Refusal::NoChallenge)
    );
    server.challenge("attacker", Ceremony::Register);
    assert_eq!(
        server.register("attacker", &response, ATTACKER),
        Err(Refusal::Crate(Error::Challenge))
    );
    // And a registration response can't stand in for a sign-in at all: it has no signature.
    let json = serde_json::to_string(&response).unwrap();
    assert!(serde_json::from_str::<AuthenticationResponse>(&json).is_err());
}

// Scenario 3: another user (§7.2 step 6, §7.1 step 26).

/// A server where USER has registered `a` and USER_B has registered `b`.
fn two_users(a: &Authenticator, b: &Authenticator) -> Server {
    let mut server = enrolled(a);
    let challenge = server.challenge("b", Ceremony::Register);
    server
        .register("b", &b.register(&challenge).response(), USER_B)
        .unwrap();
    server
}

#[test]
fn attack_3_a_credential_presented_for_another_user_is_refused() {
    let mut a = Authenticator::new(Key::es256());
    let b = another_authenticator();
    let mut server = two_users(&a, &b);

    // B is identified first (by username), and A's credential answers. With no user handle
    // and with A's own, the crate alone accepts: it is A's credential, validly used, and the
    // crate is never told who the relying party identified. The caller's §7.2 step 6 check,
    // that the identified user owns the credential, refuses both.
    for handle in [None, Some(USER)] {
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = a.sign_in(&challenge, handle);
        assert!(server
            .rp
            .authenticate(&response, &challenge, server.stored(&a.id), Flow::UserKnown)
            .is_ok());
        assert_eq!(
            server.sign_in("victim", &response, Some(USER_B)),
            Err(Refusal::NotTheUsersCredential),
            "user handle {handle:?}"
        );
    }

    // A's credential relabelled with the ID of B's: the server finds B's credential, and A's
    // signature doesn't verify under B's key.
    let challenge = server.challenge("victim", Ceremony::SignIn);
    let mut response = a.sign_in(&challenge, Some(USER_B));
    response.id = base64url(&b.id);
    response.raw_id = Some(base64url(&b.id));
    assert_eq!(
        server.sign_in("victim", &response, None),
        Err(Refusal::Crate(Error::Signature))
    );
    assert_eq!(
        server.stored(&a.id).sign_count,
        0,
        "nothing counted on A's credential"
    );
}

#[test]
fn attack_3_a_user_handle_that_is_not_the_owners_is_refused() {
    let mut a = Authenticator::new(Key::es256());
    let b = another_authenticator();
    let mut server = two_users(&a, &b);

    // Discoverable: the credential names the user. A's credential claiming to be B's is
    // refused by the crate, as is one that names no user at all.
    for handle in [Some(USER_B), None] {
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = a.sign_in(&challenge, handle);
        assert_eq!(
            server.sign_in("victim", &response, None),
            Err(Refusal::Crate(Error::UserHandle)),
            "user handle {handle:?}"
        );
    }

    // A identified first, and A's credential returns B's user handle: refused by the crate.
    let challenge = server.challenge("victim", Ceremony::SignIn);
    let response = a.sign_in(&challenge, Some(USER_B));
    assert_eq!(
        server.sign_in("victim", &response, Some(USER)),
        Err(Refusal::Crate(Error::UserHandle))
    );

    // An empty user handle is not a missing one, and is refused.
    let challenge = server.challenge("victim", Ceremony::SignIn);
    let response = a.sign_in(&challenge, Some(b""));
    assert_eq!(
        server.sign_in("victim", &response, Some(USER)),
        Err(Refusal::Crate(Error::UserHandle))
    );
}

#[test]
fn attack_3_a_credential_registered_again_for_another_user_is_refused() {
    // A's authenticator registers its existing credential ID again, for B. Each response is
    // valid on its own, so the crate alone accepts it; the caller's §7.1 step 26 check refuses.
    let a = Authenticator::new(Key::es256());
    let mut server = enrolled(&a);
    let challenge = server.challenge("attacker", Ceremony::Register);
    let response = a.register(&challenge).response();
    assert!(server.rp.register(&response, &challenge, USER_B).is_ok());
    assert_eq!(
        server.register("attacker", &response, USER_B),
        Err(Refusal::AlreadyRegistered)
    );
    assert_eq!(server.stored(&a.id).user_handle, USER);
}

// Scenario 4: a cloned authenticator's counter (§7.2 step 22).

#[test]
fn attack_4_a_cloned_authenticators_counter_is_refused() {
    // The relying party refuses (the specification leaves refusing or reporting to it; this
    // crate refuses, README "Where it is stricter"), and the error carries both counts.
    let mut original = Authenticator::new(Key::es256());
    let mut server = enrolled(&original);
    for _ in 0..3 {
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = original.sign_in(&challenge, Some(USER));
        server.sign_in("victim", &response, None).unwrap();
    }
    assert_eq!(server.stored(&original.id).sign_count, 3);

    // A clone made when the counter stood at 1 (it signs with 2), one made at 2 (signs with 3,
    // equal), and one that reports zero.
    for (clone_counter, error) in [
        (
            1,
            Error::CounterNotIncreased {
                stored: 3,
                received: 2,
            },
        ),
        (
            2,
            Error::CounterNotIncreased {
                stored: 3,
                received: 3,
            },
        ),
    ] {
        let mut clone = Authenticator::new(Key::es256());
        clone.counter = clone_counter;
        let challenge = server.challenge("attacker", Ceremony::SignIn);
        let response = clone.sign_in(&challenge, Some(USER));
        assert_eq!(
            server.sign_in("attacker", &response, None),
            Err(Refusal::Crate(error))
        );
    }
    let clone = Authenticator::new(Key::es256());
    let challenge = server.challenge("attacker", Ceremony::SignIn);
    let get = client_data("webauthn.get", &challenge, ORIGIN);
    let response = clone.assertion(&get, &clone.auth_data(RP_ID, clone.flags, None), Some(USER));
    assert_eq!(
        server.sign_in("attacker", &response, None),
        Err(Refusal::Crate(Error::CounterNotIncreased {
            stored: 3,
            received: 0
        }))
    );

    // The refusals stored nothing; the original goes on from 3.
    assert_eq!(server.stored(&original.id).sign_count, 3);
    let challenge = server.challenge("victim", Ceremony::SignIn);
    let response = original.sign_in(&challenge, Some(USER));
    assert_eq!(
        server
            .sign_in("victim", &response, None)
            .unwrap()
            .sign_count,
        4
    );
}

#[test]
fn attack_4_counters_that_are_both_zero_are_not_checked() {
    // §7.2 step 22 applies only when either count is nonzero. A synced passkey reports zero
    // every time; each sign-in passes. Once it reports a count, a later zero is refused.
    let mut synced = Authenticator::new(Key::eddsa());
    let mut server = enrolled(&synced);
    let at = |synced: &Authenticator, challenge: &[u8]| {
        let get = client_data("webauthn.get", challenge, ORIGIN);
        synced.assertion(
            &get,
            &synced.auth_data(RP_ID, synced.flags, None),
            Some(USER),
        )
    };
    for _ in 0..3 {
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = at(&synced, &challenge);
        assert_eq!(
            server
                .sign_in("victim", &response, None)
                .unwrap()
                .sign_count,
            0
        );
    }
    synced.counter = 5;
    let challenge = server.challenge("victim", Ceremony::SignIn);
    server
        .sign_in("victim", &at(&synced, &challenge), None)
        .unwrap();
    synced.counter = 0;
    let challenge = server.challenge("victim", Ceremony::SignIn);
    assert_eq!(
        server.sign_in("victim", &at(&synced, &challenge), None),
        Err(Refusal::Crate(Error::CounterNotIncreased {
            stored: 5,
            received: 0
        }))
    );
}

// Scenario 5: a cross-origin frame (§7.1 steps 10–11, §7.2 steps 13–14).

#[test]
fn attack_5_a_cross_origin_frame_is_refused() {
    let shop = r#","crossOrigin":true,"topOrigin":"https://shop.example""#;
    let evil = r#","crossOrigin":true,"topOrigin":"https://evil.example""#;
    let own = r#","crossOrigin":true,"topOrigin":"https://example.com""#;
    let bare = r#","crossOrigin":true"#;
    let top_only = r#","topOrigin":"https://shop.example""#;
    let not_cross = r#","crossOrigin":false,"topOrigin":"https://shop.example""#;

    let mut allowing = RelyingParty::new(RP_ID, ORIGIN);
    allowing.top_origins.push("https://shop.example".into());
    for (rp, extra, accepted) in [
        // The relying party allows no cross-origin use.
        (RelyingParty::new(RP_ID, ORIGIN), shop, false),
        (RelyingParty::new(RP_ID, ORIGIN), own, false),
        (RelyingParty::new(RP_ID, ORIGIN), bare, false),
        (RelyingParty::new(RP_ID, ORIGIN), top_only, false),
        (RelyingParty::new(RP_ID, ORIGIN), not_cross, false),
        // It allows https://shop.example to frame it, and no other page.
        (allowing.clone(), evil, false),
        (allowing.clone(), own, false),
        (allowing.clone(), bare, false),
        (allowing.clone(), top_only, false),
        (allowing.clone(), not_cross, false),
        (allowing.clone(), shop, true),
    ] {
        let mut authenticator = Authenticator::new(Key::es256());
        let mut server = Server::with(rp);

        let challenge = server.challenge("victim", Ceremony::Register);
        let mut made = authenticator.register(&challenge);
        made.client_data = framed("webauthn.create", &challenge, extra);
        let result = server.register("victim", &made.response(), USER);
        if accepted {
            result.unwrap();
        } else {
            assert_eq!(
                result,
                Err(Refusal::Crate(Error::CrossOrigin)),
                "registration {extra}"
            );
            // Register in the open so that the sign-in has a credential to aim at.
            let challenge = server.challenge("victim", Ceremony::Register);
            server
                .register(
                    "victim",
                    &authenticator.register(&challenge).response(),
                    USER,
                )
                .unwrap();
        }

        let challenge = server.challenge("victim", Ceremony::SignIn);
        authenticator.counter += 1;
        let data = authenticator.auth_data(RP_ID, authenticator.flags, None);
        let get = framed("webauthn.get", &challenge, extra);
        let response = authenticator.assertion(&get, &data, Some(USER));
        let result = server.sign_in("victim", &response, None);
        if accepted {
            result.unwrap();
        } else {
            assert_eq!(
                result,
                Err(Refusal::Crate(Error::CrossOrigin)),
                "sign-in {extra}"
            );
        }
    }
}

// Scenario 6: changed backup flags (§7.1 step 17, §7.2 steps 18–19).

#[test]
fn attack_6_backup_eligibility_that_changes_is_refused() {
    // Registered backup eligible, then signing in as not eligible; and the reverse.
    for (registered, changed) in [
        (UP | UV | BE | BS, UP | UV),
        (UP | UV | BE, UP | UV),
        (UP | UV, UP | UV | BE),
        (UP | UV, UP | UV | BE | BS),
    ] {
        let mut authenticator = Authenticator::new(Key::es256());
        authenticator.flags = registered;
        let mut server = enrolled(&authenticator);
        authenticator.flags = changed;
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = authenticator.sign_in(&challenge, Some(USER));
        assert_eq!(
            server.sign_in("victim", &response, None),
            Err(Refusal::Crate(Error::BackupEligibilityChanged)),
            "registered {registered:#04x}, signed in {changed:#04x}"
        );
        assert_eq!(server.stored(&authenticator.id).sign_count, 0);
    }
}

#[test]
fn attack_6_backed_up_without_backup_eligibility_is_refused() {
    // BS set with BE clear, at registration and at sign-in (whichever BE was registered).
    let mut authenticator = Authenticator::new(Key::es256());
    let mut server = Server::new();
    authenticator.flags = UP | UV | BS;
    let challenge = server.challenge("victim", Ceremony::Register);
    assert_eq!(
        server.register(
            "victim",
            &authenticator.register(&challenge).response(),
            USER
        ),
        Err(Refusal::Crate(Error::BackupFlags))
    );

    for registered in [UP | UV | BE | BS, UP | UV] {
        let mut authenticator = Authenticator::new(Key::es256());
        authenticator.flags = registered;
        let mut server = enrolled(&authenticator);
        authenticator.flags = UP | UV | BS;
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = authenticator.sign_in(&challenge, Some(USER));
        assert_eq!(
            server.sign_in("victim", &response, None),
            Err(Refusal::Crate(Error::BackupFlags)),
            "registered {registered:#04x}"
        );
    }
}

#[test]
fn attack_6_a_backup_state_that_changes_is_accepted_and_reported() {
    // BS may change while BE stays set: each sign-in passes, reports the new state, and the
    // caller stores it (§7.2 step 24).
    let mut authenticator = Authenticator::new(Key::es256());
    let mut server = enrolled(&authenticator);
    assert!(server.stored(&authenticator.id).backup_state);
    for backed_up in [false, true, false] {
        authenticator.flags = if backed_up {
            UP | UV | BE | BS
        } else {
            UP | UV | BE
        };
        let before = server.stored(&authenticator.id).backup_state;
        let challenge = server.challenge("victim", Ceremony::SignIn);
        let response = authenticator.sign_in(&challenge, Some(USER));
        let assertion = server.sign_in("victim", &response, None).unwrap();
        assert_eq!(assertion.backup_state, backed_up);
        assert_ne!(assertion.backup_state, before, "the change is visible");
        assert_eq!(server.stored(&authenticator.id).backup_state, backed_up);
        assert!(server.stored(&authenticator.id).backup_eligible);
    }
}
