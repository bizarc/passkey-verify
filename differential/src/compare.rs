//! Compares the three libraries' outcomes and checks the pass bar.

use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;

const EXPECTED: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/expected-differences.txt");

fn accepts(outcome: &str) -> bool {
    outcome == "accept"
}

/// A refusal's reason, without the details that differ from case to case.
pub fn reason(outcome: &str) -> String {
    let r = outcome.strip_prefix("refuse: ").unwrap_or(outcome);
    let r = r.split(['(', '"', '{']).next().unwrap_or(r);
    r.trim().chars().take(90).collect()
}

pub fn compare(corpus: &str, rust: &str, js: &str, write: bool) -> Result<(), String> {
    let cases = crate::read_lines(corpus)?;
    let rust: HashMap<String, Value> = crate::read_lines(rust)?
        .into_iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v))
        .collect();
    let js: HashMap<String, Value> = crate::read_lines(js)?
        .into_iter()
        .map(|v| (v["id"].as_str().unwrap().to_string(), v))
        .collect();

    let mut table: BTreeMap<(bool, bool, bool), usize> = BTreeMap::new();
    let mut differences: Vec<String> = Vec::new();
    let mut unexplained: Vec<String> = Vec::new();
    let mut stricter: BTreeMap<(String, String, String), usize> = BTreeMap::new();
    let mut panics = Vec::new();
    for case in &cases {
        let id = case["id"].as_str().unwrap();
        let group = case["group"].as_str().unwrap();
        let r = rust.get(id).ok_or(format!("no Rust result for {id}"))?;
        let j = js
            .get(id)
            .ok_or(format!("no SimpleWebAuthn result for {id}"))?;
        let pv = r["pv"].as_str().unwrap();
        let wr = r["wr"].as_str().unwrap();
        let swa = j["swa"].as_str().unwrap();
        for (lib, o) in [
            ("passkey-verify", pv),
            ("webauthn-rs", wr),
            ("SimpleWebAuthn", swa),
        ] {
            if o == "panic" {
                panics.push(format!("{lib} panicked on {id}"));
            }
        }
        *table
            .entry((accepts(pv), accepts(wr), accepts(swa)))
            .or_default() += 1;
        if accepts(pv) {
            for (lib, o) in [("webauthn-rs", wr), ("SimpleWebAuthn", swa)] {
                if !accepts(o) {
                    match crate::explained::explain(lib, case, o) {
                        Some(rule) => differences.push(format!("{lib}\t{rule}\t{id}")),
                        None => unexplained.push(format!("{lib} refuses {id} ({group}): {o}")),
                    }
                }
            }
        } else {
            for (lib, o) in [("webauthn-rs", wr), ("SimpleWebAuthn", swa)] {
                if accepts(o) {
                    *stricter
                        .entry((lib.to_string(), group.to_string(), reason(pv)))
                        .or_default() += 1;
                }
            }
        }
    }

    let mut report = String::new();
    writeln!(report, "{} cases\n", cases.len()).unwrap();
    writeln!(
        report,
        "| passkey-verify | webauthn-rs | SimpleWebAuthn | cases |"
    )
    .unwrap();
    writeln!(report, "|---|---|---|---:|").unwrap();
    let word = |b: bool| if b { "accept" } else { "refuse" };
    for ((a, b, c), n) in table.iter().rev() {
        writeln!(
            report,
            "| {} | {} | {} | {n} |",
            word(*a),
            word(*b),
            word(*c)
        )
        .unwrap();
    }
    let mut rules: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for d in &differences {
        let mut f = d.split('\t');
        *rules
            .entry((f.next().unwrap(), f.next().unwrap()))
            .or_default() += 1;
    }
    writeln!(
        report,
        "\nExplained differences (passkey-verify accepts, the other refuses):\n"
    )
    .unwrap();
    for ((lib, rule), n) in &rules {
        writeln!(report, "- {lib}, {rule}: {n}").unwrap();
    }
    writeln!(
        report,
        "\npasskey-verify refuses, the other accepts (library, group, passkey-verify's reason):\n"
    )
    .unwrap();
    for ((lib, group, why), n) in &stricter {
        writeln!(report, "- {lib} | {group} | {why} | {n}").unwrap();
    }
    print!("{report}");

    let mut failed = false;
    for p in &panics {
        eprintln!("PANIC: {p}");
        failed = true;
    }
    for u in &unexplained {
        eprintln!("UNEXPLAINED: {u}");
        failed = true;
    }
    differences.sort();
    let listed = differences.join("\n") + "\n";
    if write {
        std::fs::write(EXPECTED, &listed).map_err(|e| e.to_string())?;
        eprintln!(
            "wrote {} explained differences to {EXPECTED}",
            differences.len()
        );
    } else {
        let expected = std::fs::read_to_string(EXPECTED).map_err(|e| format!("{EXPECTED}: {e}"))?;
        if expected != listed {
            let want: Vec<&str> = expected.lines().collect();
            let got: Vec<&str> = listed.lines().collect();
            for line in want.iter().filter(|l| !got.contains(l)) {
                eprintln!("EXPECTED DIFFERENCE GONE: {line}");
            }
            for line in got.iter().filter(|l| !want.contains(l)) {
                eprintln!("NEW DIFFERENCE: {line}");
            }
            failed = true;
        }
    }
    if failed {
        Err("the pass bar is broken: see above".into())
    } else {
        eprintln!("pass: every case passkey-verify accepts and another refuses is explained");
        Ok(())
    }
}
