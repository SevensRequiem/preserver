//! Signs `SHA256SUMS` in the current directory with preserver's release key, read from
//! `PRESERVER_RELEASE_KEY`, and writes `SHA256SUMS.mldsa65`. release.yml runs it; it fails
//! unless the signature verifies under the key compiled in from `keys/release/`.

use anyhow::{Context, Result};
use zeroize::Zeroizing;

fn main() -> Result<()> {
    let secret = Zeroizing::new(
        std::env::var("PRESERVER_RELEASE_KEY").context("PRESERVER_RELEASE_KEY is not set")?,
    );
    let sums = std::fs::read("SHA256SUMS").context("SHA256SUMS")?;
    let sig = preserver::sign_sums(&secret, &sums)?;
    std::fs::write("SHA256SUMS.mldsa65", sig).context("SHA256SUMS.mldsa65")
}
