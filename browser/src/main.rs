//! A relying party on this machine, for the browser tests: it issues a challenge, and checks what
//! a real browser answers with `passkey-verify`. See README.md.
//!
//! It is a test server and not an example to deploy: whoever asks chooses the policy that a
//! response is checked with, so that a test can break one rule at a time.
//!
//! It listens on two ports, which give one page two origins with the same RP ID.

mod http;
mod relying_party;

use relying_party::Server;
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAGE: &str = include_str!("page.html");
const FRAME: &str = include_str!("frame.html");

fn main() -> std::io::Result<()> {
    let first = TcpListener::bind("127.0.0.1:0")?;
    let second = TcpListener::bind("127.0.0.1:0")?;
    // The tests read this line to learn the ports.
    println!(
        "{} {}",
        first.local_addr()?.port(),
        second.local_addr()?.port()
    );
    let server = Arc::new(Mutex::new(Server::default()));
    let other = server.clone();
    std::thread::spawn(move || listen(second, other));
    listen(first, server);
    Ok(())
}

fn listen(listener: TcpListener, server: Arc<Mutex<Server>>) {
    for stream in listener.incoming().flatten() {
        let server = server.clone();
        std::thread::spawn(move || {
            // An error is a browser that opened a connection and sent nothing, or went away.
            let _ = answer(&stream, &server);
        });
    }
}

fn answer(stream: &TcpStream, server: &Mutex<Server>) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let request = http::read(stream)?;
    let html = "text/html; charset=utf-8";
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/") => http::write(stream, "200 OK", html, PAGE.as_bytes()),
        ("GET", "/frame") => http::write(stream, "200 OK", html, FRAME.as_bytes()),
        ("POST", path @ ("/begin" | "/finish" | "/edit")) => {
            let answer = serde_json::from_slice(&request.body)
                .map_err(|e| e.to_string())
                .and_then(|body| {
                    let mut server = server.lock().unwrap_or_else(|e| e.into_inner());
                    match path {
                        "/begin" => server.begin(&body),
                        "/finish" => server.finish(&body),
                        _ => server.edit(&body),
                    }
                });
            let (status, body) = match answer {
                Ok(body) => ("200 OK", body),
                Err(why) => ("400 Bad Request", serde_json::json!({ "harness": why })),
            };
            http::write(
                stream,
                status,
                "application/json",
                body.to_string().as_bytes(),
            )
        }
        _ => http::write(stream, "404 Not Found", "text/plain", b"not found"),
    }
}
