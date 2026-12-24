//! What a browser sends is compared with what the relying party holds before any signature is
//! checked, so anyone can try values. These tests hold those comparisons to two things: a wrong
//! value is refused wherever it differs, and the time does not tell where that is.
//!
//! The second is a measurement, after `dudect` (Reparaz, Balasch and Verbauwhede, "Dude, is my
//! code constant time?", 2017), and needs a quiet machine, so it runs only when asked for:
//!
//!     cargo test --release --test timing -- --ignored --nocapture
//!
//! `TIMING_RUNS` and `TIMING_SECONDS` change the 7 runs of 1 second for each row.

mod common;

use common::*;
use passkey_verify::{
    base64url, from_base64url, AuthenticationResponse, Credential, Error, Flow, RelyingParty,
};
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

/// Above this the two times differ. Below it, this many measurements saw nothing.
const LIMIT: f64 = 4.5;

/// Welch's t between the times of two classes, with its sign: the one furthest from zero over
/// several cuts of the slow tail. And the mean time of each class.
fn compare(times: &[(usize, f64)]) -> (f64, [f64; 2]) {
    let mut sorted: Vec<f64> = times.iter().map(|(_, t)| *t).collect();
    sorted.sort_by(f64::total_cmp);
    let (mut furthest, mut shown) = (0f64, [0.0; 2]);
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
            let t = (a - b) / (va + vb).sqrt();
            if t.abs() > furthest.abs() {
                furthest = t;
            }
        }
        if cut == 0.9 {
            shown = [a, b];
        }
    }
    (furthest, shown)
}

/// Times `refused` over a text of one class or the other, picked at random. Both are written to
/// the same place in memory before each measurement. Prints the runs as a row of a table, and
/// gives the median of t: a leak has one sign and shows in each run, and noise does not.
fn measure<T>(
    name: &str,
    sent: [String; 2],
    mut to: T,
    place: impl Fn(&mut T) -> &mut String,
    refused: impl Fn(&T) -> bool,
) -> f64 {
    let number = |name, or| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let (runs, seconds) = (
        number("TIMING_RUNS", 7.0) as u64,
        number("TIMING_SECONDS", 1.0),
    );
    let (mut all, mut means, mut measured) = (Vec::new(), [0.0; 2], 0);
    for run in 0..runs {
        let mut random = Rng(0x9e37_79b9_7f4a_7c15 ^ (run << 7));
        let mut times = Vec::new();
        let end = Instant::now() + Duration::from_secs_f64(seconds);
        while Instant::now() < end {
            for _ in 0..64 {
                let class = (random.next() >> 63) as usize;
                let text = place(&mut to);
                text.clear();
                text.push_str(&sent[class]);
                let from = Instant::now();
                for _ in 0..8 {
                    assert!(black_box(refused(black_box(&to))));
                }
                times.push((class, from.elapsed().as_nanos() as f64 / 8.0));
            }
        }
        times.drain(..times.len() / 50);
        let (t, shown) = compare(&times);
        all.push(t);
        measured += times.len();
        means = [0, 1].map(|c| means[c] + shown[c] / runs as f64);
    }
    all.sort_by(f64::total_cmp);
    let median = (all[(all.len() - 1) / 2] + all[all.len() / 2]) / 2.0;
    println!(
        "| {name} | {} | {:.2} ns | {:.2} ns | {median:.2} | {:.2} | {} of {runs} |",
        measured / all.len(),
        means[0],
        means[1],
        all[0].abs().max(all[all.len() - 1].abs()),
        all.iter().filter(|t| t.abs() > LIMIT).count(),
    );
    median
}

#[test]
#[ignore = "a measurement of about a minute, for a release build on a quiet machine"]
fn the_time_does_not_tell_where_a_wrong_value_differs() {
    println!("| what is wrong | measurements in a run | wrong first | wrong last | median t | largest abs(t) | runs above {LIMIT} |");
    println!("|---|---|---|---|---|---|---|");
    // A value wrong in its first byte, and in its last.
    let ends = |held: &[u8]| [0, held.len() - 1].map(|at| base64url(&wrong_at(held, at)));
    // The comparison up to 0.1.2, alone, which stops at the first byte that differs. This is
    // what the method must see.
    let plain = |name: &str, held: &[u8]| {
        measure(
            name,
            ends(held),
            String::new(),
            |sent| sent,
            |sent| from_base64url(sent).unwrap() != black_box(held),
        )
    };
    let control = plain("control: `==`, 1023 bytes", &ID);
    plain("control: `==`, 64 bytes", &HANDLE);

    let (rp, credential, right) = sign_in();
    let refused = |response: &AuthenticationResponse| {
        rp.authenticate(response, CHALLENGE, &credential, Flow::Discoverable)
            .is_err()
    };
    // The same text in both classes: what the machine gives where there is nothing to see.
    let [first, _] = ends(&ID);
    let null = measure(
        "null: credential ID, wrong first in both",
        [first.clone(), first],
        right.clone(),
        |r| &mut r.id,
        refused,
    );
    let challenge = measure(
        "challenge, 32 bytes",
        [0, CHALLENGE.len() - 1].map(|at| {
            base64url(&client_data(
                "webauthn.get",
                &wrong_at(CHALLENGE, at),
                ORIGIN,
            ))
        }),
        right.clone(),
        |r| &mut r.response.client_data_json,
        refused,
    );
    let handle = measure(
        "user handle, 64 bytes",
        ends(&HANDLE),
        right.clone(),
        |r| r.response.user_handle.as_mut().unwrap(),
        refused,
    );
    let id = measure(
        "credential ID, 1023 bytes",
        ends(&ID),
        right.clone(),
        |r| &mut r.id,
        refused,
    );
    assert!(control.abs() > LIMIT, "the method sees nothing here");
    for t in [null, challenge, handle, id] {
        assert!(t.abs() < LIMIT);
    }
}
