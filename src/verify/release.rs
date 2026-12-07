//! preserver's own releases: CI signs each release's `SHA256SUMS` with ML-DSA-65 and a source
//! with `sums_sig = "mldsa65"` trusts those sums only under the compiled-in key
//! (`keys::RELEASE`). The secret is the 32-byte FIPS 204 seed, base64 (padded).

use crate::catalog::Catalog;
use crate::paths::Paths;
use crate::resolve::hex;
use crate::{crypt, keys, platform};
use anyhow::{Context, Result, anyhow, bail};
use base64ct::{Base64, Encoding};
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// FIPS 204 context string: no signature made for another purpose verifies as a release's.
const CONTEXT: &[u8] = b"preserver-release-v1";
/// The GitHub Actions secret release.yml signs with.
const SECRET: &str = "PRESERVER_RELEASE_KEY";
const PUB_FILE: &str = "preserver-release.mldsa65.pub";

/// Checks `sig` over the exact bytes of `sums` under `key`, an encoded public key. An empty
/// key is a build without one, and fails closed.
pub(crate) fn verify(key: &[u8], sums: &[u8], sig: &[u8]) -> Result<()> {
    if key.is_empty() {
        bail!("no release key compiled in");
    }
    let key = EncodedVerifyingKey::<MlDsa65>::try_from(key)
        .map_err(|_| anyhow!("the compiled-in release key is not an ML-DSA-65 public key"))?;
    let sig = Signature::<MlDsa65>::try_from(sig)
        .map_err(|_| anyhow!("bad signature: not an ML-DSA-65 signature"))?;
    if !VerifyingKey::<MlDsa65>::decode(&key).verify_with_context(sums, CONTEXT, &sig) {
        bail!("bad signature: not made by the release key");
    }
    Ok(())
}

fn signing_key(secret: &str) -> Result<ExpandedSigningKey<MlDsa65>> {
    let mut seed = Zeroizing::new(Seed::default());
    let n = Base64::decode(secret.trim(), seed.as_mut_slice())
        .map_err(|_| anyhow!("{SECRET} is not a base64 32-byte seed"))?
        .len();
    if n != seed.len() {
        bail!("{SECRET} is not a base64 32-byte seed");
    }
    Ok(ExpandedSigningKey::from_seed(&seed))
}

/// The signature over `sums`, refused unless it verifies under `key`, since a release no
/// kit trusts is a failed release.
fn sign(key: &[u8], secret: &str, sums: &[u8]) -> Result<Vec<u8>> {
    let sig = signing_key(secret)?
        .sign_deterministic(sums, CONTEXT)
        .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?
        .encode()
        .to_vec();
    verify(key, sums, &sig).context("the signature does not verify under keys/release")?;
    Ok(sig)
}

/// For `examples/sign-sums.rs`: the signature over `sums` under the compiled-in key.
///
/// # Errors
/// A malformed secret, or one that does not belong to `keys/release/`.
pub fn sign_sums(secret: &str, sums: &[u8]) -> Result<Vec<u8>> {
    sign(keys::RELEASE, secret, sums)
}

/// For `examples/release-key.rs`: makes the release key from `seed`, backs the secret up to
/// `~/.config/preserver/release-key.age` for the personal recipient, hands it to
/// `gh secret set` on stdin and writes the public key and its SHA-256 pin into `keys_dir`.
///
/// # Errors
/// A key already in `keys_dir`, an existing backup, no recipient, or a failed gh call (which
/// removes the backup again: the key went nowhere).
pub fn setup_release_key(keys_dir: &Path, seed: &[u8; 32]) -> Result<()> {
    let paths = Paths::from_env()?;
    let cat = Catalog::embedded()?;
    let repo = cat
        .kit
        .iter()
        .flat_map(|k| &k.sources)
        .find(|s| s.name == "preserver")
        .map(|s| s.repo.clone())
        .context("the catalog has no [kit] preserver source")?;
    setup(keys_dir, &paths.cfg, Path::new("gh"), &repo, seed)
}

fn setup(keys_dir: &Path, cfg: &Path, gh: &Path, repo: &str, seed: &[u8; 32]) -> Result<()> {
    let pub_file = keys_dir.join(PUB_FILE);
    if std::fs::metadata(&pub_file).is_ok_and(|m| m.len() > 0) {
        bail!(
            "{} already holds a key; replacing it is a key rotation, done by hand",
            pub_file.display()
        );
    }
    let backup = cfg.join("release-key.age");
    if std::fs::symlink_metadata(&backup).is_ok() {
        bail!("{} exists: it may back up the key in use", backup.display());
    }
    let recipients = crypt::read_recipients(&cfg.join("personal/recipient.txt"))?;
    let secret = Zeroizing::new(Base64::encode_string(seed));
    let public = signing_key(&secret)?.verifying_key().encode();

    let mut w = crypt::encrypt(&recipients, Vec::new())?;
    w.write_all(secret.as_bytes())?;
    w.write_all(b"\n")?;
    platform::write_private(&backup, &w.finish()?).with_context(|| backup.display().to_string())?;
    File::open(&backup)?.sync_all()?;
    platform::sync_dir(cfg)?;

    if let Err(e) = gh_secret_set(gh, repo, secret.as_bytes()) {
        return Err(match std::fs::remove_file(&backup) {
            Ok(()) => e,
            Err(rm) => e.context(format!("and {} is left behind: {rm}", backup.display())),
        });
    }
    let pinned = || -> Result<()> {
        std::fs::write(&pub_file, public.as_slice())?;
        std::fs::write(
            keys_dir.join(format!("{PUB_FILE}.sha256")),
            format!("{}\n", hex(&Sha256::digest(public.as_slice()))),
        )?;
        Ok(())
    };
    pinned().with_context(|| {
        format!(
            "the secret is on GitHub and in {}, but writing {} failed",
            backup.display(),
            pub_file.display()
        )
    })
}

/// The secret goes to gh on stdin only: never in its argv, its environment or a file.
fn gh_secret_set(gh: &Path, repo: &str, secret: &[u8]) -> Result<()> {
    let mut child = Command::new(gh)
        .args(["secret", "set", SECRET, "--repo", repo])
        .stdin(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", gh.display()))?;
    let mut stdin = child.stdin.take().context("gh has no stdin")?;
    let wrote = stdin.write_all(secret);
    drop(stdin);
    let status = child.wait()?;
    if !status.success() {
        bail!("gh secret set {SECRET} failed ({status})");
    }
    wrote.context("writing the secret to gh")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::testutil::TempDir;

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

    /// A signature by the test key, made the way `sign_sums` makes release.yml's.
    pub(crate) fn signed(sums: &[u8]) -> Vec<u8> {
        sign(&public(), &secret(), sums).unwrap()
    }

    const SUMS: &[u8] = b"0123  preserver-x86_64-unknown-linux-musl\n";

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
            format!("{e:#}"),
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
            let e = sign_sums(&secret(), SUMS).unwrap_err();
            assert_eq!(
                format!("{e:#}"),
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

    /// A stand-in for gh that records its argv, environment and stdin next to itself.
    #[cfg(unix)]
    fn fake_gh(dir: &Path, exit: u8) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let gh = dir.join("gh");
        std::fs::write(
            &gh,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$0.args\"\nenv > \"$0.env\"\ncat > \"$0.stdin\"\nexit {exit}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
        gh
    }

    #[cfg(unix)]
    fn recorded(gh: &Path, what: &str) -> String {
        std::fs::read_to_string(format!("{}.{what}", gh.display())).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn gh_gets_the_secret_on_stdin_only() {
        let tmp = TempDir::new();
        let gh = fake_gh(tmp.path(), 0);
        let s = secret();
        gh_secret_set(&gh, "o/r", s.as_bytes()).unwrap();
        assert_eq!(recorded(&gh, "stdin"), s);
        assert_eq!(
            recorded(&gh, "args"),
            "secret\nset\nPRESERVER_RELEASE_KEY\n--repo\no/r\n"
        );
        assert!(!recorded(&gh, "env").contains(&s));
    }

    /// A recipient file in `cfg` and the identity that opens what is sealed to it.
    #[cfg(unix)]
    fn personal(cfg: &Path) -> age::x25519::Identity {
        let id = age::x25519::Identity::generate();
        std::fs::create_dir_all(cfg.join("personal")).unwrap();
        std::fs::write(
            cfg.join("personal/recipient.txt"),
            id.to_public().to_string(),
        )
        .unwrap();
        id
    }

    #[cfg(unix)]
    #[test]
    fn setup_backs_up_then_hands_over_then_pins() {
        use std::io::Read;
        let tmp = TempDir::new();
        let (keys_dir, cfg) = (tmp.path().join("keys"), tmp.path().join("cfg"));
        std::fs::create_dir_all(&keys_dir).unwrap();
        std::fs::write(keys_dir.join(PUB_FILE), b"").unwrap();
        let id = personal(&cfg);
        let gh = fake_gh(tmp.path(), 0);
        setup(&keys_dir, &cfg, &gh, "o/r", &SEED).unwrap();

        assert_eq!(recorded(&gh, "stdin"), secret());
        assert!(!recorded(&gh, "args").contains(&secret()));
        let key = std::fs::read(keys_dir.join(PUB_FILE)).unwrap();
        assert_eq!(key, public());
        verify(&key, SUMS, &signed(SUMS)).unwrap();
        let pin = std::fs::read_to_string(keys_dir.join(format!("{PUB_FILE}.sha256"))).unwrap();
        assert_eq!(pin, format!("{}\n", hex(&Sha256::digest(&key))));

        let sealed = std::fs::read(cfg.join("release-key.age")).unwrap();
        assert!(
            !sealed
                .windows(secret().len())
                .any(|w| w == secret().as_bytes())
        );
        let ids: crypt::Identities = vec![Box::new(id)];
        let mut text = String::new();
        crypt::decrypt(&ids, &sealed[..])
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, format!("{}\n", secret()));

        let e = setup(&keys_dir, &cfg, &gh, "o/r", &[9; 32]).unwrap_err();
        assert!(e.to_string().contains("already holds a key"), "{e}");
        assert_eq!(std::fs::read(keys_dir.join(PUB_FILE)).unwrap(), key);
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_handover_leaves_no_backup_and_no_key() {
        let tmp = TempDir::new();
        let (keys_dir, cfg) = (tmp.path().join("keys"), tmp.path().join("cfg"));
        std::fs::create_dir_all(&keys_dir).unwrap();
        personal(&cfg);
        let gh = fake_gh(tmp.path(), 1);
        let e = setup(&keys_dir, &cfg, &gh, "o/r", &SEED).unwrap_err();
        assert!(e.to_string().contains("gh secret set"), "{e}");
        assert!(!cfg.join("release-key.age").exists());
        assert!(!keys_dir.join(PUB_FILE).exists());

        // An existing backup is never overwritten.
        std::fs::write(cfg.join("release-key.age"), b"old").unwrap();
        let e = setup(&keys_dir, &cfg, &fake_gh(tmp.path(), 0), "o/r", &SEED).unwrap_err();
        assert!(e.to_string().contains("may back up the key in use"), "{e}");
        assert_eq!(std::fs::read(cfg.join("release-key.age")).unwrap(), b"old");
    }

    #[test]
    fn setup_needs_a_recipient() {
        let tmp = TempDir::new();
        let e = setup(
            tmp.path(),
            tmp.path(),
            Path::new("/nonexistent/gh"),
            "o/r",
            &SEED,
        );
        assert!(format!("{:#}", e.unwrap_err()).contains("preserver init"));
        assert!(!tmp.path().join("release-key.age").exists());
    }
}
