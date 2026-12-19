//! Fuzz targets for passkey-verify, with the world of valid signed ceremonies they start from.
//! See `fuzz/README.md` for how to run a target and how to reproduce a finding.

pub mod input;
pub mod oracle;
pub mod targets;
pub mod world;
