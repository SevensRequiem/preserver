//! ML-DSA-65 over a release's `SHA256SUMS`. `tools/sign-sums` compiles this file on its own, so
//! it uses std, ml-dsa, base64ct and zeroize only: the release seed must never share a process
//! with the library's dependency tree.

use base64ct::{Base64, Encoding};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature, VerifyingKey};
use zeroize::Zeroizing;

/// FIPS 204 context string: no signature made for another purpose verifies as a release's.
const CONTEXT: &[u8] = b"preserver-release-v1";

/// Checks `sig` over the exact bytes of `sums` under `key`, an encoded public key. An empty
/// key is a build without one, and fails closed.
pub(crate) fn verify(key: &[u8], sums: &[u8], sig: &[u8]) -> Result<(), &'static str> {
    if key.is_empty() {
        return Err("no release key compiled in");
    }
    let key = EncodedVerifyingKey::<MlDsa65>::try_from(key)
        .map_err(|_| "the compiled-in release key is not an ML-DSA-65 public key")?;
    let sig = Signature::<MlDsa65>::try_from(sig)
        .map_err(|_| "bad signature: not an ML-DSA-65 signature")?;
    if !VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(sums, CONTEXT, &sig) {
        return Err("bad signature: not made by the release key");
    }
    Ok(())
}

/// The key from the secret: the 32-byte FIPS 204 seed, base64 (padded).
pub(crate) fn signing_key(secret: &str) -> Result<ExpandedSigningKey<MlDsa65>, &'static str> {
    const BAD: &str = "the release secret is not a base64 32-byte seed";
    let mut seed = Zeroizing::new(Seed::default());
    let n = Base64::decode(secret.trim(), seed.as_mut_slice())
        .map_err(|_| BAD)?
        .len();
    if n != seed.len() {
        return Err(BAD);
    }
    Ok(ExpandedSigningKey::from_seed(&seed))
}

/// The signature over `sums`, refused unless it verifies under `key`, since a release no
/// kit trusts is a failed release.
pub(crate) fn sign(key: &[u8], secret: &str, sums: &[u8]) -> Result<Vec<u8>, String> {
    let sig = signing_key(secret)?
        .sign_deterministic(sums, CONTEXT)
        .map_err(|_| "ML-DSA-65 signing failed")?
        .encode()
        .to_vec();
    verify(key, sums, &sig)
        .map_err(|e| format!("the signature does not verify under keys/release: {e}"))?;
    Ok(sig)
}
