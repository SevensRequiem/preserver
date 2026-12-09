//! Signs `SHA256SUMS` in the current directory with preserver's release key, read from stdin
//! (the base64 seed), and writes `SHA256SUMS.mldsa65`. Fails unless the signature verifies under
//! the key compiled in from `keys/release/`. release.yml builds it in a job of its own and runs
//! it in another, so the seed never shares a runner with the library's dependency tree.

use std::io::Read;
use std::process::ExitCode;
use zeroize::Zeroizing;

#[path = "../../../src/verify/mldsa.rs"]
mod mldsa;

const KEY: &[u8] = include_bytes!("../../../keys/release/preserver-release.mldsa65.pub");

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sign-sums: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    // Sized up front so reading never reallocates and leaves a copy of the seed behind.
    let mut secret = Zeroizing::new(String::with_capacity(1024));
    std::io::stdin()
        .take(1000)
        .read_to_string(&mut secret)
        .map_err(|e| format!("reading the seed from stdin: {e}"))?;
    let sums = std::fs::read("SHA256SUMS").map_err(|e| format!("SHA256SUMS: {e}"))?;
    let sig = mldsa::sign(KEY, &secret, &sums)?;
    std::fs::write("SHA256SUMS.mldsa65", sig).map_err(|e| format!("SHA256SUMS.mldsa65: {e}"))
}
