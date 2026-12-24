//! What a browser sends is compared with what the relying party holds before any signature is
//! checked, so anyone can try values. These tests hold those comparisons to two things: a wrong
//! value is refused wherever it differs, and the time does not tell where that is.
//!
//! The second is a measurement, after `dudect` (Reparaz, Balasch and Verbauwhede, "Dude, is my
//! code constant time?", 2017), and needs a quiet machine, so it runs only when asked for:
//!
//!     cargo test --release --test timing -- --ignored --nocapture

mod common;

use common::*;
use passkey_verify::{base64url, AuthenticationResponse, Credential, Error, Flow, RelyingParty};
use std::hint::black_box;
use std::time::{Duration, Instant};

const CHALLENGE: &[u8] = b"a-challenge-of-thirty-two-bytes!";
/// The longest user handle and the longest credential ID WebAuthn allows.
const HANDLE: [u8; 64] = [0x5a; 64];
const ID: [u8; 1023] = [0xa5; 1023];

fn sign_in() -> (RelyingParty, Credential, AuthenticationResponse) {
    let mut authenticator = Authenticator::new(Key::es256());
    let rp = RelyingParty::new(RP_ID, ORIGIN);
    let mut credential = rp
        .register(
            &authenticator.register(CHALLENGE).response(),
            CHALLENGE,
            USER,
        )
        .unwrap();
    credential.id = ID.to_vec();
    credential.user_handle = HANDLE.to_vec();
    let mut response = authenticator.sign_in(CHALLENGE, Some(&HANDLE));
    response.id = base64url(&ID);
    response.raw_id = None;
    (rp, credential, response)
}

fn wrong_at(held: &[u8], at: usize) -> Vec<u8> {
    let mut sent = held.to_vec();
    sent[at] ^= 1;
    sent
}

#[test]
fn a_wrong_value_is_refused_wherever_it_differs() {
    let (rp, credential, right) = sign_in();
    let refusal = |response: &AuthenticationResponse, challenge: &[u8]| {
        rp.authenticate(response, challenge, &credential, Flow::Discoverable)
            .unwrap_err()
    };
    assert!(rp
        .authenticate(&right, CHALLENGE, &credential, Flow::Discoverable)
        .is_ok());
    for at in 0..HANDLE.len() {
        let mut response = right.clone();
        response.response.user_handle = Some(base64url(&wrong_at(&HANDLE, at)));
        assert_eq!(refusal(&response, CHALLENGE), Error::UserHandle, "{at}");
    }
    for at in 0..ID.len() {
        let mut response = right.clone();
        response.id = base64url(&wrong_at(&ID, at));
        assert_eq!(refusal(&response, CHALLENGE), Error::CredentialId, "{at}");
        let mut response = right.clone();
        response.raw_id = Some(base64url(&wrong_at(&ID, at)));
        assert_eq!(refusal(&response, CHALLENGE), Error::CredentialId, "{at}");
    }
    for at in 0..CHALLENGE.len() {
        assert_eq!(
            refusal(&right, &wrong_at(CHALLENGE, at)),
            Error::Challenge,
            "{at}"
        );
    }
    // A part of the right value, or more than it, is as wrong.
    for sent in [&HANDLE[..63], &HANDLE[..1], &[]] {
        let mut response = right.clone();
        response.response.user_handle = Some(base64url(sent));
        assert_eq!(refusal(&response, CHALLENGE), Error::UserHandle);
    }
}

/// Welch's t between the times of two classes, the largest over several cuts of the slow tail,
/// and the mean time of each class.
fn compare(times: &[(usize, f64)]) -> (f64, [f64; 2]) {
    let mut sorted: Vec<f64> = times.iter().map(|(_, t)| *t).collect();
    sorted.sort_by(f64::total_cmp);
    let (mut largest, mut shown) = (0f64, [0.0; 2]);
    for cut in [1.0, 0.99, 0.95, 0.9, 0.75, 0.5] {
        let most = sorted[((sorted.len() - 1) as f64 * cut) as usize];
        let class = |wanted: usize| {
            let kept = || times.iter().filter(|(c, t)| *c == wanted && *t <= most);
            let n = kept().count() as f64;
            let mean = kept().map(|(_, t)| t).sum::<f64>() / n;
            let spread = kept().map(|(_, t)| (t - mean).powi(2)).sum::<f64>() / (n - 1.0);
            (mean, spread / n)
        };
        let ((a, va), (b, vb)) = (class(0), class(1));
        if va + vb > 0.0 {
            largest = largest.max(((a - b) / (va + vb).sqrt()).abs());
        }
        if cut == 0.9 {
            shown = [a, b];
        }
    }
    (largest, shown)
}

/// Times a sign-in that is refused for a value wrong in its first byte, or in its last. Both are
/// written to the same place in memory before each measurement.
fn measure(
    name: &str,
    held: &[u8],
    place: impl Fn(&mut AuthenticationResponse) -> &mut String,
) -> f64 {
    let (rp, credential, mut response) = sign_in();
    let wrong = [0, held.len() - 1].map(|at| base64url(&wrong_at(held, at)));
    let mut random = Rng(0x9e37_79b9_7f4a_7c15);
    let mut times = Vec::new();
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        for _ in 0..64 {
            let class = (random.next() >> 63) as usize;
            let sent = place(&mut response);
            sent.clear();
            sent.push_str(&wrong[class]);
            let from = Instant::now();
            for _ in 0..8 {
                let refused = rp.authenticate(
                    black_box(&response),
                    CHALLENGE,
                    &credential,
                    Flow::Discoverable,
                );
                assert!(black_box(refused).is_err());
            }
            times.push((class, from.elapsed().as_nanos() as f64 / 8.0));
        }
    }
    times.drain(..times.len() / 50);
    let (t, [first, last]) = compare(&times);
    println!(
        "{name}: {} measurements, wrong first {first:.2} ns, wrong last {last:.2} ns, |t| {t:.2}",
        times.len()
    );
    t
}

#[test]
#[ignore = "a measurement of about 20 seconds, for a release build on a quiet machine"]
fn the_time_does_not_tell_where_a_wrong_value_differs() {
    let handle = measure("user handle, 64 bytes", &HANDLE, |r| {
        r.response.user_handle.as_mut().unwrap()
    });
    let id = measure("credential ID, 1023 bytes", &ID, |r| &mut r.id);
    // Above 4.5 the two times differ. Below it, this many measurements saw nothing.
    assert!(handle < 4.5 && id < 4.5);
}
