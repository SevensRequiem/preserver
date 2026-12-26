//! One-time setup for signed releases, run by hand (real credentials):
//! `cargo run --example release-key`. It shows what it will change and asks. Then, through `gh`,
//! it makes the GitHub environment `release` (only `v*` tags, with your approval, which
//! administrators cannot bypass) and checks it, backs the new key up, age-encrypted for the
//! personal recipient, to `~/.config/preserver/release-key.age`, stores the public key's SHA-256
//! as a variable of that environment and the key as its secret, on `gh`'s stdin, and writes the
//! public key into `keys/release/`. Nothing secret touches disk in clear. After a failure run
//! it again: it goes on from what is there.

use anyhow::{Result, anyhow};
use std::path::Path;
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| anyhow!("OS random source: {e}"))?;
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("keys/release");
    let repo = preserver::setup_release_key(&keys, &seed)?;
    let version = env!("CARGO_PKG_VERSION");
    println!(
        "\nThe release key is ready. What is left:
1. Commit keys/release/preserver-release.mldsa65.pub and keys/release/preserver-release.mldsa65.pub.sha256, and push them to main.
2. Run ./install.sh: a preserver built before that commit trusts no release.
3. Tag that commit and push the tag: git tag v{version} && git push origin v{version}
4. When the release run waits at its sign job, approve it: https://github.com/{repo}/actions
5. Once the release is out: preserver kit"
    );
    Ok(())
}
