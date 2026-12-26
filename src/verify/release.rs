//! preserver's own releases: CI signs each release's `SHA256SUMS` with ML-DSA-65
//! (`tools/sign-sums`) and a source with `sums_sig = "mldsa65"` trusts those sums only under the
//! compiled-in key (`keys::RELEASE`). The secret is the 32-byte FIPS 204 seed, base64 (padded);
//! `release_key` makes it.

use super::mldsa;
use anyhow::{Result, anyhow};

/// Checks `sig` over the exact bytes of `sums` under `key`, an encoded public key. An empty
/// key is a build without one, and fails closed.
pub(crate) fn verify(key: &[u8], sums: &[u8], sig: &[u8]) -> Result<()> {
    mldsa::verify(key, sums, sig).map_err(|e| anyhow!(e))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys;
    use crate::resolve::hex;
    use base64ct::{Base64, Encoding};
    use ml_dsa::{EncodedVerifyingKey, MlDsa65};
    use mldsa::{sign, signing_key};
    use sha2::{Digest, Sha256};

    pub(crate) const SEED: [u8; 32] = [7; 32];

    pub(crate) fn secret() -> String {
        Base64::encode_string(&SEED)
    }

    pub(crate) fn public() -> Vec<u8> {
        signing_key(&secret())
            .unwrap()
            .verifying_key()
            .encode()
            .to_vec()
    }

    /// A signature by the test key, made the way `tools/sign-sums` makes release.yml's.
    pub(crate) fn signed(sums: &[u8]) -> Vec<u8> {
        sign(&public(), &secret(), sums).unwrap()
    }

    pub(crate) const SUMS: &[u8] = b"0123  preserver-x86_64-unknown-linux-musl\n";

    #[test]
    fn round_trip_and_tampering() {
        let key = public();
        let sig = signed(SUMS);
        assert_eq!(key.len(), 1952);
        assert_eq!(sig.len(), 3309);
        verify(&key, SUMS, &sig).unwrap();

        for i in [0, SUMS.len() / 2, SUMS.len() - 1] {
            let mut sums = SUMS.to_vec();
            sums[i] ^= 1;
            let e = verify(&key, &sums, &sig).unwrap_err().to_string();
            assert_eq!(
                e, "bad signature: not made by the release key",
                "sums byte {i}"
            );
        }
        for i in [0, 1000, sig.len() - 1] {
            let mut bad = sig.clone();
            bad[i] ^= 0x10;
            assert!(verify(&key, SUMS, &bad).is_err(), "signature byte {i}");
        }
        assert!(verify(&key, SUMS, &sig[1..]).is_err(), "short signature");
        assert!(verify(&key[1..], SUMS, &sig).is_err(), "short key");
        let other = signing_key(&Base64::encode_string(&[8; 32])).unwrap();
        let other = other.verifying_key().encode();
        assert!(verify(&other, SUMS, &sig).is_err(), "another key");
        let e = sign(&other, &secret(), SUMS).unwrap_err();
        assert_eq!(
            e,
            "the signature does not verify under keys/release: bad signature: not made by the release key",
            "a CI secret that does not match keys/release fails the release"
        );
    }

    #[test]
    fn the_context_string_is_bound() {
        let sk = signing_key(&secret()).unwrap();
        for ctx in [&b""[..], b"preserver-release-v2", b"preserver-release-v1\0"] {
            let sig = sk.sign_deterministic(SUMS, ctx).unwrap().encode().to_vec();
            assert!(verify(&public(), SUMS, &sig).is_err(), "{ctx:?}");
        }
    }

    #[test]
    fn no_compiled_key_fails_closed() {
        let e = verify(&[], SUMS, &signed(SUMS)).unwrap_err();
        assert_eq!(e.to_string(), "no release key compiled in");
        if keys::RELEASE.is_empty() {
            let e = sign(keys::RELEASE, &secret(), SUMS).unwrap_err();
            assert_eq!(
                e,
                "the signature does not verify under keys/release: no release key compiled in"
            );
        }
    }

    #[test]
    fn the_compiled_key_matches_its_pin() {
        let pin = include_str!("../../keys/release/preserver-release.mldsa65.pub.sha256");
        if keys::RELEASE.is_empty() {
            assert_eq!(pin, "", "a pin without a key");
        } else {
            assert_eq!(pin.trim(), hex(&Sha256::digest(keys::RELEASE)));
            EncodedVerifyingKey::<MlDsa65>::try_from(keys::RELEASE).unwrap();
        }
    }

    #[test]
    fn malformed_secrets_are_refused() {
        for s in [
            "",
            "not base64!",
            &Base64::encode_string(&[1; 31]),
            &Base64::encode_string(&[1; 33]),
        ] {
            assert!(signing_key(s).is_err(), "{s:?}");
        }
        let padded = format!("{}\n", secret());
        assert_eq!(
            sign(&public(), &padded, SUMS).unwrap(),
            signed(SUMS),
            "a trailing newline is trimmed"
        );
    }
}
