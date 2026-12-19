#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| passkey_verify_fuzz::targets::never_accepts(data));
