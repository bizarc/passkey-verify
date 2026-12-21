//! Differential test of passkey-verify against webauthn-rs and SimpleWebAuthn (test plan 1.6).
//!
//! - `corpus <file>` writes the corpus: one JSON line per case.
//! - `run <corpus> <results>` runs passkey-verify and webauthn-rs on every case.
//! - `compare <corpus> <rust results> <simplewebauthn results>` counts the outcomes and checks
//!   the pass bar: every case that passkey-verify accepts and another library refuses must be one
//!   of the differences listed in `expected-differences.txt`, and every listed one must still
//!   happen. `--write-expected` rewrites that file instead of checking it.
//!
//! See README.md.

#[path = "../../tests/common/mod.rs"]
mod common;
mod compare;
mod corpus;
mod explained;
mod run;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["corpus", out] => corpus::write(out),
        ["run", corpus, out] => run::run(corpus, out),
        ["compare", corpus, rust, js] => compare::compare(corpus, rust, js, false),
        ["compare", corpus, rust, js, "--write-expected"] => {
            compare::compare(corpus, rust, js, true)
        }
        _ => Err("usage: corpus <out> | run <corpus> <out> | \
                  compare <corpus> <rust> <js> [--write-expected]"
            .into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Reads a file of JSON lines.
pub fn read_lines(path: &str) -> Result<Vec<serde_json::Value>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("{path}: {e}")))
        .collect()
}
