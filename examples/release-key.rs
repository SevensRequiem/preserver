//! One-time setup of preserver's release signing key, run by hand (real credentials):
//! `cargo run --example release-key`. Writes `keys/release/`, sets the GitHub Actions secret
//! through `gh` on its stdin and backs the secret up, age-encrypted for the personal
//! recipient, to `~/.config/preserver/release-key.age`. Nothing secret touches disk in clear.

use anyhow::{Result, anyhow};
use std::path::Path;
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| anyhow!("OS random source: {e}"))?;
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("keys/release");
    preserver::setup_release_key(&keys, &seed)?;
    println!(
        "Release key ready. Commit {}/preserver-release.mldsa65.pub and its .sha256.",
        keys.display()
    );
    Ok(())
}
