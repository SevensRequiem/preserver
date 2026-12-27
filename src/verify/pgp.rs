//! `OpenPGP` signature checks on rpgp.
//!
//! The verdict follows what `gpgv` reports as VALIDSIG with a zero exit: every signature in the
//! file must verify under a key of the keyring, an expired key still counts (upstreams keep
//! signing past expiry and old releases stay valid), an expired signature or one older than
//! its key does not, a post-dated one is accepted, and a subkey signs when its newest valid
//! binding says so and holds the subkey's own signature. Two rules are stricter than gpgv: a key
//! or subkey its owner revoked is refused, whichever entry of the keyring says so, and a binding
//! without key flags does not make a signing subkey. A key file with more revocations than any
//! real one is refused whole, since each costs a public-key operation to try.

use anyhow::{Context, Result, bail};
use pgp::armor::Dearmor;
use pgp::composed::{
    ArmorOptions, CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey,
    SignedPublicSubKey,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{PacketHeader, PublicKey, PublicSubkey, Signature, SignatureType};
use pgp::ser::Serialize;
use pgp::types::{KeyDetails, PacketLength, Tag, Timestamp, VerifyingKey};
use std::io::Read;

const ARMOR_BEGIN: &str = "-----BEGIN PGP PUBLIC KEY BLOCK-----";
const ARMOR_END: &str = "-----END PGP PUBLIC KEY BLOCK-----";
const SIGNATURE_END: &str = "-----END PGP SIGNATURE-----";
/// The largest key of an algorithm rpgp verifies takes under 3 KiB.
const KEY_LIMIT: usize = 8 << 10;
/// Revocations tried on one copy of a key, and in a whole key file. The stored keyrings hold at
/// most one on a copy and 23 in a file.
const COPY_REVOCATIONS: usize = 64;
const FILE_REVOCATIONS: usize = 1024;
/// Signatures in one signature file or clearsigned document. Each one tried hashes everything it
/// covers again, a whole tarball for a detached one. Debian signs with the most keys, about three.
const FILE_SIGNATURES: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signer {
    /// Fingerprint of the key that made the signature, upper-case hex.
    pub key: String,
    /// Fingerprint of its primary key: the same for a signature by the primary.
    pub primary: String,
}

impl Signer {
    /// With pins, the signing key or its primary must be one of them.
    pub(crate) fn pinned(&self, signers: &[String]) -> Result<()> {
        if signers.is_empty() || signers.iter().any(|p| *p == self.key || *p == self.primary) {
            return Ok(());
        }
        bail!("signed by {}, which is not a pinned signer", self.primary)
    }
}

fn fpr(k: &impl KeyDetails) -> String {
    format!("{:X}", k.fingerprint())
}

/// The packets of each primary key in `ring`, without the trust packets, the notes `GnuPG` keeps
/// in a keyring file of its own (gnu-keyring.gpg is one). rpgp ends a key at the first of them, so
/// it would see neither the subkeys nor the revocations behind it. And it drops a key along with
/// the next one when it cannot read that, so each is parsed alone.
fn entries(ring: &[u8]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut rest = ring;
    loop {
        let mut body = rest;
        let Ok(header) = PacketHeader::try_from_reader(&mut body) else {
            break;
        };
        // Keys and signatures have a fixed length. Whatever else is here, rpgp judges.
        let PacketLength::Fixed(len) = header.packet_length() else {
            break;
        };
        let Some(next) = usize::try_from(len).ok().and_then(|n| body.get(n..)) else {
            break;
        };
        let packet = &rest[..rest.len() - next.len()];
        match (header.tag(), out.last_mut()) {
            (Tag::Trust, _) => {}
            (Tag::PublicKey, _) | (_, None) => out.push(packet.to_vec()),
            (_, Some(key)) => key.extend_from_slice(packet),
        }
        rest = next;
    }
    match out.last_mut() {
        Some(key) => key.extend_from_slice(rest),
        None => out.push(rest.to_vec()),
    }
    out
}

/// The keys that parse, from one binary block. A key that doesn't parse is skipped: one
/// ancient key must not take the whole keyring down.
fn binary(bytes: &[u8], out: &mut Vec<SignedPublicKey>) {
    for entry in entries(bytes) {
        for k in SignedPublicKey::from_bytes_many(&entry[..])
            .into_iter()
            .flatten()
        {
            match k {
                Ok(k) => out.push(k),
                Err(e) => tracing::debug!("keyring: skipping a key: {e}"),
            }
        }
    }
}

/// Every public key in a keyring file: binary, or any number of armored blocks.
pub(crate) fn keyring(bytes: &[u8]) -> Vec<SignedPublicKey> {
    let mut out = Vec::new();
    // A binary packet stream starts with a tag byte, which has its top bit set.
    if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        binary(bytes, &mut out);
        return out;
    }
    let text = String::from_utf8_lossy(bytes);
    let mut rest = &*text;
    while let Some(start) = rest.find(ARMOR_BEGIN) {
        let block = &rest[start..];
        let end = block
            .find(ARMOR_END)
            .map_or(block.len(), |e| e + ARMOR_END.len());
        let mut packets = Vec::new();
        match Dearmor::new(&block.as_bytes()[..end]).read_to_end(&mut packets) {
            Ok(_) => binary(&packets, &mut out),
            Err(e) => tracing::debug!("keyring: skipping an armor block: {e}"),
        }
        rest = &block[end..];
    }
    out
}

/// The keys of a keyring file, one ASCII-armored block each. dnf imports a `gpgkey` through
/// rpm, which refuses binary keys; one block per key is the form rpm, gpgme and librepo all read.
pub(crate) fn armored(ring: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for k in keyring(ring) {
        out.extend(k.to_armored_bytes(ArmorOptions::default())?);
    }
    if out.is_empty() {
        bail!("no key in the keyring parses");
    }
    Ok(out)
}

/// The primary key fingerprints of a keyring file, sorted.
pub(crate) fn primary_fingerprints(bytes: &[u8]) -> Vec<String> {
    let mut f: Vec<String> = keyring(bytes).iter().map(fpr).collect();
    f.sort();
    f.dedup();
    f
}

/// rpgp hashes a key again for every signature over it. A key too large to be of any use would
/// make a file of many such signatures cost its size squared.
fn plausible(key: &impl Serialize) -> bool {
    key.write_len() <= KEY_LIMIT
}

/// The revocations of `typ` among one key copy's `sigs`, each of which may cost a public-key
/// operation: none where a key they are over is not `plausible`, and an error over the bound,
/// since leaving some untried could read a revoked key as a good one.
fn claimed(sigs: &[Signature], typ: SignatureType, plausible: bool) -> Result<Vec<&Signature>> {
    let out: Vec<_> = sigs
        .iter()
        .filter(|s| plausible && s.typ() == Some(typ))
        .collect();
    if out.len() > COPY_REVOCATIONS {
        bail!(
            "implausible key file: a key carries {} revocations, more than {COPY_REVOCATIONS}",
            out.len()
        );
    }
    Ok(out)
}

/// Whether any entry of the ring for `key` as a primary carries its revocation. A keyring can hold
/// a key twice, with the revocation in one entry only: gpg merges the two, rpgp keeps both. Each
/// signature is checked with `key` itself, so nobody else can revoke it.
fn revoked(ring: &[SignedPublicKey], key: &(impl VerifyingKey + Serialize)) -> Result<bool> {
    let copies = ring
        .iter()
        .filter(|k| k.primary_key.fingerprint() == key.fingerprint());
    for copy in copies {
        let sigs = &copy.details.revocation_signatures;
        let claims = claimed(sigs, SignatureType::KeyRevocation, plausible(key))?;
        if claims.iter().any(|s| s.verify_key(key).is_ok()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The subkey revocations one copy claims. Each is over both keys, so both have to be plausible.
fn claimed_over<'a>(
    primary: &PublicKey,
    sub: &'a SignedPublicSubKey,
) -> Result<Vec<&'a Signature>> {
    let small = plausible(primary) && plausible(&sub.key);
    claimed(&sub.signatures, SignatureType::SubkeyRevocation, small)
}

/// Whether this copy of a subkey carries a revocation by `primary`, which alone can revoke it:
/// another primary key that lists the subkey has no say.
fn revoked_by(primary: &PublicKey, sub: &SignedPublicSubKey) -> Result<bool> {
    let claims = claimed_over(primary, sub)?;
    Ok(claims
        .iter()
        .any(|s| s.verify_subkey_binding(primary, &sub.key).is_ok()))
}

/// The keys and subkeys of a keyring file that carry a revocation made by their own primary key,
/// each after that primary key: what an upstream publishes when a signing key is stolen. The file
/// may be anyone's, so each copy is asked for its own signatures only.
pub(crate) fn revocations(bytes: &[u8]) -> Result<Vec<(String, String)>> {
    let ring = keyring(bytes);
    // Many copies of a key cost as much as many revocations on one: all are counted before any is
    // tried.
    let mut claims = 0;
    for key in &ring {
        let primary = &key.primary_key;
        let sigs = &key.details.revocation_signatures;
        claims += claimed(sigs, SignatureType::KeyRevocation, plausible(primary))?.len();
        for sub in &key.public_subkeys {
            claims += claimed_over(primary, sub)?.len();
        }
    }
    if claims > FILE_REVOCATIONS {
        bail!("implausible key file: {claims} revocations, more than {FILE_REVOCATIONS}");
    }
    let mut out = Vec::new();
    for key in &ring {
        let primary = &key.primary_key;
        if revoked(std::slice::from_ref(key), primary)? {
            out.push((fpr(primary), fpr(primary)));
        }
        for sub in &key.public_subkeys {
            if revoked_by(primary, sub)? {
                out.push((fpr(primary), fpr(&sub.key)));
            }
        }
    }
    Ok(out)
}

/// What gpg asks of a signature in a key besides that it verifies: made with a hash that still
/// counts, and not before the key that made it.
fn sound(sig: &Signature, signer: &impl KeyDetails) -> bool {
    sig.hash_alg() != Some(HashAlgorithm::Md5)
        && sig.created().is_some_and(|c| c >= signer.created_at())
}

/// A subkey may sign when the newest of its valid, unexpired bindings carries the signing flag
/// and holds the subkey's own signature back over the primary. Only the newest counts, from any
/// entry of the primary key: that is how an owner takes signing away. A valid revocation ends it
/// for good, also the subkey's own where the ring lists it as a primary key.
fn subkey_usable(ring: &[SignedPublicKey], primary: &PublicKey, sub: &PublicSubkey) -> Result<()> {
    let copies: Vec<&SignedPublicSubKey> = ring
        .iter()
        .filter(|k| k.primary_key.fingerprint() == primary.fingerprint())
        .flat_map(|k| &k.public_subkeys)
        .filter(|s| s.key.fingerprint() == sub.fingerprint())
        .collect();
    let mut gone = revoked(ring, sub)?;
    for copy in &copies {
        gone |= revoked_by(primary, copy)?;
    }
    if gone {
        bail!("subkey {} is revoked", fpr(sub));
    }
    // Of two made in the same second max_by_key takes the later in the ring, as gpg does.
    let newest = copies
        .iter()
        .flat_map(|s| &s.signatures)
        .filter(|s| {
            s.typ() == Some(SignatureType::SubkeyBinding)
                && sound(s, primary)
                && !expired(s)
                && s.verify_subkey_binding(primary, sub).is_ok()
        })
        .max_by_key(|s| s.created());
    let signs = newest.is_some_and(|s| {
        s.key_flags().sign()
            && s.embedded_signature().is_some_and(|back| {
                sound(back, sub) && back.verify_primary_key_binding(sub, primary).is_ok()
            })
    });
    if !signs {
        bail!(
            "the newest binding of subkey {} is not a valid cross-certified signing binding",
            fpr(sub)
        );
    }
    Ok(())
}

/// Whether the signature's own life is over, whatever that of its key.
fn expired(sig: &Signature) -> bool {
    let life = sig
        .signature_expiration_time()
        .map_or(0, |d| std::time::Duration::from(d).as_secs());
    let created = sig.created().map_or(0, Timestamp::as_secs);
    life > 0 && u64::from(created) + life < u64::from(Timestamp::now().as_secs())
}

fn times(sig: &Signature, key_created: Timestamp) -> Result<()> {
    let created = sig.created().context("signature has no creation time")?;
    if created < key_created {
        bail!("signature is older than its key");
    }
    if expired(sig) {
        bail!("signature has expired");
    }
    Ok(())
}

/// Verifies one signature over the bytes `open` yields and names its signer.
fn check(
    ring: &[SignedPublicKey],
    sig: &Signature,
    open: &mut dyn FnMut() -> Result<Box<dyn Read>>,
) -> Result<Signer> {
    if sig.hash_alg() == Some(HashAlgorithm::Md5) {
        bail!("MD5 signature");
    }
    if sig.issuer_fingerprint().is_empty() && sig.issuer_key_id().is_empty() {
        bail!("signature does not name its issuer");
    }
    let issued = |fp, id| names(sig, &fp, id);
    let mut last = None;
    for key in ring {
        let primary = &key.primary_key;
        if issued(primary.fingerprint(), primary.legacy_key_id()) {
            let r = (|| {
                if revoked(ring, primary)? {
                    bail!("key {} is revoked", fpr(primary));
                }
                times(sig, primary.created_at())?;
                sig.verify(primary, open()?)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            })();
            match r {
                Ok(()) => {
                    return Ok(Signer {
                        key: fpr(primary),
                        primary: fpr(primary),
                    });
                }
                Err(e) => last = Some(e),
            }
        }
        for sub in &key.public_subkeys {
            if !issued(sub.key.fingerprint(), sub.key.legacy_key_id()) {
                continue;
            }
            let r = (|| {
                if revoked(ring, primary)? {
                    bail!("key {} is revoked", fpr(primary));
                }
                subkey_usable(ring, primary, &sub.key)?;
                times(sig, sub.key.created_at())?;
                sig.verify(&sub.key, open()?)
                    .map_err(|e| anyhow::anyhow!("{e}"))
            })();
            match r {
                Ok(()) => {
                    return Ok(Signer {
                        key: fpr(&sub.key),
                        primary: fpr(primary),
                    });
                }
                Err(e) => last = Some(e),
            }
        }
    }
    Err(last.unwrap_or_else(|| {
        anyhow::anyhow!(
            "the signing key {} is not in the keyring, as a primary key or a subkey, so its \
             primary key is unknown",
            issuer(sig)
        )
    }))
}

/// Who a signature says made it, as `names` reads it. The text is the file's own claim, so it
/// is hex digits only.
fn issuer(sig: &Signature) -> String {
    let hex = |f: &&pgp::types::Fingerprint| format!("{f:X}");
    hashed_issuers(sig)
        .first()
        .map(hex)
        .or_else(|| {
            let ids = sig.issuer_key_id();
            ids.first().map(|id| id.to_string().to_uppercase())
        })
        .or_else(|| sig.issuer_fingerprint().first().map(hex))
        .unwrap_or_default()
}

fn few(signatures: usize) -> Result<()> {
    if signatures > FILE_SIGNATURES {
        bail!("bad signature: the file holds more than {FILE_SIGNATURES} signatures");
    }
    Ok(())
}

/// Checks a detached signature file (binary or armored) over the bytes `open` yields. Every
/// signature in it must verify; the last one names the signer, as with gpgv.
pub(crate) fn detached(
    ring: &[SignedPublicKey],
    sig: &[u8],
    open: &mut dyn FnMut() -> Result<Box<dyn Read>>,
) -> Result<Signer> {
    let (sigs, _) = DetachedSignature::from_reader_many(sig)
        .map_err(|e| anyhow::anyhow!("unreadable signature: {e}"))?;
    let sigs = sigs
        .take(FILE_SIGNATURES + 1)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| anyhow::anyhow!("unreadable signature: {e}"))?;
    few(sigs.len())?;
    let mut signer = None;
    for s in sigs {
        signer = Some(check(ring, &s.signature, open).context("bad signature")?);
    }
    signer.context("bad signature: the file holds no signature")
}

/// The signed block of a clearsigned file and the text its signatures cover. Whatever
/// surrounds the block is dropped.
fn cleartext(doc: &[u8]) -> Result<(CleartextSignedMessage, String)> {
    let text = std::str::from_utf8(doc).context("clearsigned file is not text")?;
    let start = text
        .find("-----BEGIN PGP SIGNED MESSAGE-----")
        .context("not a clearsigned file")?;
    let end = text[start..]
        .find(SIGNATURE_END)
        .map_or(text.len(), |e| start + e + SIGNATURE_END.len());
    let (msg, _) = CleartextSignedMessage::from_string(&text[start..end])
        .map_err(|e| anyhow::anyhow!("unreadable clearsigned file: {e}"))?;
    few(msg.signatures().len())?;
    let covered = msg.signed_text();
    Ok((msg, covered))
}

fn cursor(covered: &str) -> impl FnMut() -> Result<Box<dyn Read>> {
    let covered = covered.to_owned();
    move || Ok(Box::new(std::io::Cursor::new(covered.clone())) as Box<dyn Read>)
}

/// Checks a clearsigned document and returns the signer with the text the signature covers.
/// Only that text may be trusted: whatever surrounds the signed block is not returned.
pub(crate) fn clearsigned(ring: &[SignedPublicKey], doc: &[u8]) -> Result<(Signer, String)> {
    let (msg, covered) = cleartext(doc)?;
    let mut signer = None;
    for s in msg.signatures() {
        signer = Some(check(ring, s, &mut cursor(&covered)).context("bad signature")?);
    }
    Ok((
        signer.context("bad signature: the file holds no signature")?,
        covered,
    ))
}

fn hashed_issuers(sig: &Signature) -> Vec<&pgp::types::Fingerprint> {
    sig.config()
        .into_iter()
        .flat_map(pgp::packet::SignatureConfig::hashed_subpackets)
        .filter_map(|p| match &p.data {
            pgp::packet::SubpacketData::IssuerFingerprint(f) => Some(f),
            _ => None,
        })
        .collect()
}

/// Whether the signature names this key: by the hashed issuer fingerprint when it has one (the
/// unhashed area is not covered by the signature, so a fingerprint there proves nothing), by
/// the 64-bit key id only as a fallback.
fn names(sig: &Signature, fp: &pgp::types::Fingerprint, id: pgp::types::KeyId) -> bool {
    let hashed = hashed_issuers(sig);
    if hashed.is_empty() {
        sig.issuer_key_id().iter().any(|i| **i == id)
    } else {
        hashed.iter().any(|f| **f == *fp)
    }
}

fn claims(ring: &[SignedPublicKey], sig: &Signature) -> bool {
    ring.iter().any(|k| {
        names(
            sig,
            &k.primary_key.fingerprint(),
            k.primary_key.legacy_key_id(),
        ) || k
            .public_subkeys
            .iter()
            .any(|s| names(sig, &s.key.fingerprint(), s.key.legacy_key_id()))
    })
}

/// Checks a clearsigned `Release` and returns every signer with the signed text. Unlike
/// `clearsigned`, a signature by a key outside the ring is ignored (apt and a distribution
/// sign with several keys and a mirror holds some of them), but every signature that names a
/// ring key must verify, and at least one must. Callers pin the returned signers.
pub(crate) fn release(ring: &[SignedPublicKey], doc: &[u8]) -> Result<(Vec<Signer>, String)> {
    let (msg, covered) = cleartext(doc)?;
    let mut signers = Vec::new();
    for s in msg.signatures() {
        if !claims(ring, s) {
            continue;
        }
        signers.push(check(ring, s, &mut cursor(&covered)).context("bad signature")?);
    }
    if signers.is_empty() {
        bail!("bad signature: no signature by a key of the keyring");
    }
    Ok((signers, covered))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::testutil::TempDir;
    use crate::verify::testkey::TestKey;
    use ::pgp::composed::KeyType;
    use base64ct::{Base64, Encoding};
    use std::io::Cursor;
    use std::path::Path;
    use std::process::Command;

    const DATA: &[u8] = b"the release tarball\n";

    /// In gnu-keyring but not usable: RSA keys of 9888 and 15424 bits, above rpgp's limit
    /// without its `large-rsa` feature. Signatures by them fail closed.
    const OVERSIZED: [&str; 2] = [
        "904AD2F81FB16978E7536F726DEA2BA30BC39EB6",
        "CDA01A4208C4F74506107E7BD1AB451688888888",
    ];

    fn verify(ring: &[u8], sig: &[u8], data: &[u8]) -> Result<Signer> {
        let data = data.to_vec();
        let mut open = move || Ok(Box::new(Cursor::new(data.clone())) as Box<dyn Read>);
        detached(&keyring(ring), sig, &mut open)
    }

    fn now() -> u32 {
        Timestamp::now().as_secs()
    }

    #[test]
    fn embedded_keyrings_match_the_fingerprints_file() {
        let listed = include_str!("../../keys/FINGERPRINTS");
        for (name, bytes) in keys::EMBEDDED {
            let want: Vec<&str> = listed
                .lines()
                .filter_map(|l| l.split_once(' '))
                .filter(|(file, _)| file.strip_suffix(".gpg") == Some(name))
                .map(|(_, f)| f)
                .collect();
            assert!(!want.is_empty(), "{name} is not in keys/FINGERPRINTS");
            let usable: Vec<&str> = want
                .iter()
                .copied()
                .filter(|f| !OVERSIZED.contains(f))
                .collect();
            assert_eq!(primary_fingerprints(bytes), usable, "{name}");
        }
        let files: std::collections::BTreeSet<&str> = listed
            .lines()
            .filter_map(|l| l.split_once(' '))
            .map(|(f, _)| f)
            .collect();
        assert_eq!(
            files.len(),
            keys::EMBEDDED.len(),
            "a listed keyring is not embedded"
        );
    }

    /// Subkey 652006D4... of gnu-keyring's C015E1AE00989199 is there twice, as upstream has it.
    /// `known` in keys/fetch.sh lists it too. gpg shows such a pair as one, so a keyring that
    /// holds one hides what differs between them.
    #[test]
    fn no_other_embedded_key_is_listed_twice() {
        for (name, bytes) in keys::EMBEDDED {
            let mut seen = std::collections::BTreeSet::new();
            let mut twice = Vec::new();
            for key in keyring(bytes) {
                let subs = key.public_subkeys.iter().map(|s| fpr(&s.key));
                for f in std::iter::once(fpr(&key.primary_key)).chain(subs) {
                    if !seen.insert(f.clone()) {
                        twice.push(f);
                    }
                }
            }
            let known: &[&str] = match *name {
                "gnu-keyring" => &["652006D4169BED1E5E16DAB6AB915D93EF9E0F9A"],
                _ => &[],
            };
            assert_eq!(twice, known, "{name}");
        }
    }

    #[test]
    fn every_stored_keyring_is_under_the_revocation_bounds() {
        for (name, bytes) in keys::EMBEDDED {
            revocations(bytes).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        }
    }

    /// Past the bound a key file is refused: with some revocations untried, "not revoked" would
    /// be a guess.
    #[test]
    fn too_many_revocations_fail_the_key_file() {
        let mut key = TestKey::make(3600, true);
        let (sig, sub_sig) = (key.sign(DATA), key.sign_with_subkey(DATA));
        let sub_gone = key.public_with_subkey_revoked_by(&key);
        let over = |ring: &[u8], sig: &[u8]| {
            let e = format!("{:#}", revocations(ring).unwrap_err());
            assert!(e.contains("implausible key file"), "{e}");
            let e = format!("{:#}", verify(ring, sig, DATA).unwrap_err());
            assert!(e.contains("implausible key file"), "{e}");
        };

        let subkey = |n| {
            let mut k = keyring(&sub_gone).remove(0);
            let sigs = &mut k.public_subkeys[0].signatures;
            let is_gone = |s: &&Signature| s.typ() == Some(SignatureType::SubkeyRevocation);
            let gone = sigs.iter().find(is_gone).unwrap().clone();
            sigs.resize(sigs.len() + n - 1, gone);
            k.to_bytes().unwrap()
        };
        assert_eq!(revocations(&subkey(64)).unwrap().len(), 1);
        over(&subkey(65), &sub_sig);

        key.revoke();
        let primary = |n| {
            let mut k = keyring(&key.public()).remove(0);
            let gone = k.details.revocation_signatures[0].clone();
            k.details.revocation_signatures.resize(n, gone);
            k.to_bytes().unwrap()
        };
        assert_eq!(revocations(&primary(64)).unwrap().len(), 1);
        over(&primary(65), &sig);

        // No copy over its own bound, and the file over its.
        let copies = primary(64);
        assert_eq!(revocations(&copies.repeat(16)).unwrap().len(), 16);
        let e = format!("{:#}", revocations(&copies.repeat(17)).unwrap_err());
        assert!(e.contains("1088 revocations"), "{e}");
    }

    /// `GnuPG`'s trust packets stand between a key and its revocation in a keyring file.
    #[test]
    fn trust_packets_hide_nothing() {
        // The two revoked primary keys gpg shows in gnu-keyring, which is such a file.
        let gone = revocations(keys::embedded("gnu-keyring").unwrap()).unwrap();
        for f in [
            "90A79E2FC6F4AAB5B604974FE15DD857B15C37D1",
            "58A9F369146C4EC55B15B5AA00A8BAE9F1AA0623",
        ] {
            assert!(gone.contains(&(f.into(), f.into())), "{f}: {gone:?}");
        }
        // And one of its revoked subkeys.
        let sub = "BEFABCDFC996D20A62C0DBFDAE808815352116BD";
        assert!(gone.iter().any(|(_, f)| f == sub), "{gone:?}");

        let mut key = TestKey::make(3600, true);
        let (sig, sub_sig) = (key.sign(DATA), key.sign_with_subkey(DATA));
        // One after every packet, as gpg writes them: old format, two bytes.
        let noted = |ring: &[u8]| {
            let mut out = Vec::new();
            let mut rest = ring;
            while !rest.is_empty() {
                let mut body = rest;
                let header = PacketHeader::try_from_reader(&mut body).unwrap();
                let PacketLength::Fixed(len) = header.packet_length() else {
                    panic!("{header:?}");
                };
                let end = rest.len() - body.len() + len as usize;
                out.extend_from_slice(&rest[..end]);
                out.extend([0xb0, 2, 0, 3]);
                rest = &rest[end..];
            }
            out
        };
        let ring = noted(&key.public());
        assert_eq!(entries(&ring), [key.public()]);
        assert_eq!(entries(&[&ring[..], &ring].concat()).len(), 2);
        verify(&ring, &sig, DATA).unwrap();
        verify(&ring, &sub_sig, DATA).unwrap();
        let ring = noted(&key.public_with_subkey_revoked_by(&key));
        verify(&ring, &sig, DATA).unwrap();
        assert!(verify(&ring, &sub_sig, DATA).is_err());
        key.revoke();
        assert!(verify(&noted(&key.public()), &sig, DATA).is_err());
        // A stream cut off anywhere is passed on as it is.
        let ring = key.public();
        for n in 0..ring.len() {
            assert_eq!(entries(&ring[..n]).concat(), &ring[..n]);
        }
    }

    /// gpg merges two entries of one key and rpgp keeps both: a revocation in either counts.
    #[test]
    fn a_revocation_in_any_entry_of_the_key_counts() {
        let mut key = TestKey::make(3600, true);
        let (sig, sub_sig) = (key.sign(DATA), key.sign_with_subkey(DATA));
        let doc = key.clearsign("Codename: trixie\n");
        let sub_doc = key.clearsign_subkey("Codename: trixie\n");
        let clean = key.public();
        let refused = |other: &[u8], sigs: &[&[u8]], docs: &[&str]| {
            for ring in [[&clean, other].concat(), [other, &clean].concat()] {
                for sig in sigs {
                    let err = format!("{:#}", verify(&ring, sig, DATA).unwrap_err());
                    assert!(err.contains("revoked"), "{err}");
                }
                for doc in docs {
                    let err = release(&keyring(&ring), doc.as_bytes()).unwrap_err();
                    assert!(format!("{err:#}").contains("revoked"), "{err:#}");
                }
            }
        };

        let sub_gone = key.public_with_subkey_revoked_by(&key);
        refused(&sub_gone, &[&sub_sig], &[&sub_doc]);
        // The primary key signs on.
        verify(&[&clean[..], &sub_gone].concat(), &sig, DATA).unwrap();
        // The same subkey twice under one entry, as gnu-keyring has one.
        let mut one = key.secret.to_public_key();
        one.public_subkeys
            .extend(keyring(&sub_gone).remove(0).public_subkeys);
        let err = verify(&one.to_bytes().unwrap(), &sub_sig, DATA).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");

        // The subkey, listed as a primary key too, revoked itself there.
        refused(&key.subkey_as_revoked_primary(), &[&sub_sig], &[&sub_doc]);

        key.revoke();
        refused(&key.public(), &[&sig, &sub_sig], &[&doc, &sub_doc]);
    }

    /// Bindings of a subkey and whether it may sign with them: name, keyring, signature, verdict.
    fn binding_cases() -> Vec<(&'static str, Vec<u8>, Vec<u8>, bool)> {
        const SHA256: HashAlgorithm = HashAlgorithm::Sha256;
        let (made, old, mid, new) = (3600, now() - 1800, now() - 1500, now() - 900);
        let early = now() - 7200;
        let key = TestKey::make(made, true);
        let thief = TestKey::make(made, true);
        let signs = |at| key.bind(SHA256, at, true, None, Some(at));
        let encrypts = |at| key.bind(SHA256, at, false, None, None);
        // Its ten minutes were over a quarter of an hour ago.
        let lapsed = |sign| key.bind(SHA256, mid, sign, Some(600), Some(mid));
        let sig = key.sign_with_subkey(DATA);
        let mut cases: Vec<_> = [
            ("signs", vec![signs(old)], true),
            ("taken away", vec![signs(old), encrypts(new)], false),
            (
                "taken away, listed first",
                vec![encrypts(new), signs(old)],
                false,
            ),
            ("added", vec![encrypts(old), signs(new)], true),
            ("added, listed first", vec![signs(new), encrypts(old)], true),
            (
                "same second, signs last",
                vec![encrypts(old), signs(old)],
                true,
            ),
            (
                "same second, signs first",
                vec![signs(old), encrypts(old)],
                false,
            ),
            ("expired binding", vec![lapsed(true)], false),
            (
                "expired over a live one",
                vec![signs(old), lapsed(false)],
                true,
            ),
            (
                "newest without a signature back",
                vec![signs(old), key.bind(SHA256, new, true, None, None)],
                false,
            ),
            (
                "signature back older than the subkey",
                vec![key.bind(SHA256, old, true, None, Some(early))],
                false,
            ),
            (
                "binding older than the key",
                vec![key.bind(SHA256, early, true, None, Some(old))],
                false,
            ),
            (
                "newest made by someone else",
                vec![signs(old), thief.bind(SHA256, new, false, None, None)],
                true,
            ),
        ]
        .into_iter()
        .map(|(name, bindings, want)| (name, key.public_bound_by(bindings), sig.clone(), want))
        .collect();
        // Ed25519 takes no MD5 hash, RSA does.
        let rsa = TestKey::of(KeyType::Rsa(2048), made, true);
        for (name, hash, want) in [
            ("RSA binding", SHA256, true),
            ("MD5 binding", HashAlgorithm::Md5, false),
        ] {
            let ring = rsa.public_bound_by(vec![rsa.bind(hash, old, true, None, Some(old))]);
            cases.push((name, ring, rsa.sign_with_subkey(DATA), want));
        }
        cases
    }

    #[test]
    fn only_the_newest_binding_of_a_subkey_counts() {
        for (name, ring, sig, want) in binding_cases() {
            let got = verify(&ring, &sig, DATA);
            assert_eq!(got.is_ok(), want, "{name}: {got:?}");
        }
        // Also when the newest stands in another entry of the same key.
        let key = TestKey::make(3600, true);
        let sig = key.sign_with_subkey(DATA);
        let bound = |at, sign| {
            key.public_bound_by(vec![key.bind(
                HashAlgorithm::Sha256,
                at,
                sign,
                None,
                Some(at),
            )])
        };
        let (a, b) = (bound(now() - 1800, true), bound(now() - 900, false));
        verify(&a, &sig, DATA).unwrap();
        for ring in [[&a[..], &b].concat(), [&b[..], &a].concat()] {
            let err = verify(&ring, &sig, DATA).unwrap_err();
            assert!(format!("{err:#}").contains("newest binding"), "{err:#}");
        }
    }

    /// The subkeys that sign GCC, glibc, Emacs and others stand behind trust packets.
    #[test]
    fn signing_subkeys_of_the_gnu_keyring() {
        let ring = keyring(keys::embedded("gnu-keyring").unwrap());
        let usable = |fp: &str| {
            let (key, sub) = ring
                .iter()
                .flat_map(|k| k.public_subkeys.iter().map(move |s| (k, s)))
                .find(|(_, s)| fpr(&s.key) == fp)
                .unwrap_or_else(|| panic!("{fp} is not in the ring"));
            assert!(!revoked(&ring, &key.primary_key).unwrap(), "{fp}");
            subkey_usable(&ring, &key.primary_key, &sub.key)
        };
        for fp in [
            "7F74F97C103468EE5D750B583AB00996FC26A641",
            // Expired in 2026: what it signed still verifies.
            "FD19E6D31B192EE4DC63EAD3DC2B16215ED5412A",
            "9B917007AE030E36E4FC248B695B7AE4BF066240",
            "D5D527E7E338A682CBADB1C1217FCF7314636C07",
        ] {
            usable(fp).unwrap();
        }
        // Its owner made an encryption key of it.
        usable("12375A12BCB5DF97A19AF9C5E34D7BADA3DACC14").unwrap_err();
    }

    /// A fetched key file is anyone's bytes: the work on it grows with its size, not the square.
    /// Squared, each of these takes minutes; the bound leaves room for a slow machine.
    #[test]
    fn a_hostile_key_file_costs_no_more_than_its_size() {
        let start = std::time::Instant::now();
        // One subkey many times over, each with a revocation that fails only at the last step.
        let key = TestKey::make(3600, true);
        let mut bare = key.secret.to_public_key();
        bare.public_subkeys.clear();
        let mut ring = bare.to_bytes().unwrap();
        let mut copy = key.public_bound_by(vec![key.revoke_own_subkey()])[ring.len()..].to_vec();
        *copy.last_mut().unwrap() ^= 1;
        ring.extend(copy.repeat(4000));
        assert_eq!(keyring(&ring)[0].public_subkeys.len(), 4000);
        // Too many to try, and so not to be read as none revoked.
        let e = revocations(&ring).unwrap_err().to_string();
        assert!(e.contains("implausible key file: 4000"), "{e}");

        // A huge key of an unknown algorithm under many signatures: each would hash all of it.
        let packet = |tag: u8, body: &[u8]| {
            let len = u32::try_from(body.len()).unwrap().to_be_bytes();
            [&[0xc0 | tag, 0xff], &len[..], body].concat()
        };
        let params = vec![0; 4 << 20];
        let len = u32::try_from(params.len()).unwrap().to_be_bytes();
        let mut ring = packet(6, &[&[6, 0, 0, 0, 1, 99], &len[..], &params].concat());
        // Version, key revocation, algorithm, SHA-256; no subpackets, hash bytes; salt, signature.
        let sig = [&[6, 0x20, 99, 8][..], &[0; 10], &[16], &[0; 24]].concat();
        ring.extend(packet(2, &sig).repeat(50_000));
        let n = keyring(&ring)[0].details.revocation_signatures.len();
        assert_eq!(n, 50_000);
        assert_eq!(revocations(&ring).unwrap().len(), 0);

        // The same under a subkey revocation, which hashes the primary key and the subkey: either
        // one of them huge. Untried for its size, so no number of them is over the bound.
        let unknown = |tag: u8, len: usize| {
            let size = u32::try_from(len).unwrap().to_be_bytes();
            packet(
                tag,
                &[&[6, 0, 0, 0, 1, 99], &size[..], &vec![0; len]].concat(),
            )
        };
        let sig = [&[6, 0x28, 99, 8][..], &[0; 10], &[16], &[0; 24]].concat();
        let sigs = packet(2, &sig).repeat(50_000);
        for (primary, sub) in [(32, 4 << 20), (4 << 20, 32)] {
            let ring = [unknown(6, primary), unknown(14, sub), sigs.clone()].concat();
            let n = keyring(&ring)[0]
                .public_subkeys
                .first()
                .unwrap_or_else(|| panic!("no subkey for {primary}, {sub}"))
                .signatures
                .len();
            assert_eq!(n, 50_000);
            assert_eq!(revocations(&ring).unwrap().len(), 0);
        }
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }

    /// A key only goes out of use by its owner's word.
    #[test]
    fn nobody_else_can_revoke_a_key() {
        let key = TestKey::make(3600, true);
        let (sig, sub_sig) = (key.sign(DATA), key.sign_with_subkey(DATA));
        let mut thief = TestKey::new();
        thief.revoke();
        // The thief's revocation of its own key, put on an entry of this one.
        let mut whole = key.secret.to_public_key();
        whole.details.revocation_signatures = thief
            .secret
            .to_public_key()
            .details
            .revocation_signatures
            .clone();
        // The thief revokes the subkey, on an entry of this key and as a subkey of its own.
        let planted = key.public_with_subkey_revoked_by(&thief);
        let mut own = thief.secret.to_public_key();
        own.public_subkeys = keyring(&planted).remove(0).public_subkeys;
        // The thief lists the primary key as a subkey that it revokes.
        let mut below = thief.secret.to_public_key();
        below.public_subkeys = key.primary_as_subkey_revoked_by(&thief);
        for junk in [
            whole.to_bytes().unwrap(),
            planted,
            own.to_bytes().unwrap(),
            below.to_bytes().unwrap(),
        ] {
            for ring in [[key.public(), junk.clone()], [junk, key.public()]] {
                let ring = ring.concat();
                assert_eq!(keyring(&ring).len(), 2);
                verify(&ring, &sig, DATA).unwrap();
                verify(&ring, &sub_sig, DATA).unwrap();
            }
        }
    }

    #[test]
    fn detached_signatures() {
        let key = TestKey::new();
        let other = TestKey::new();
        let sig = key.sign(DATA);

        let s = verify(&key.public(), &sig, DATA).unwrap();
        assert_eq!(
            (s.key.as_str(), s.primary.as_str()),
            (&*key.fingerprint(), &*key.fingerprint())
        );
        let s = verify(&key.public(), key.sign_armored(DATA).as_bytes(), DATA).unwrap();
        assert_eq!(s.primary, key.fingerprint());

        assert!(
            verify(&key.public(), &sig, b"the release tarball!\n").is_err(),
            "tampered data"
        );
        let err = verify(&other.public(), &sig, DATA).unwrap_err();
        assert!(format!("{err:#}").contains("not in the keyring"), "{err:#}");
        assert!(format!("{err:#}").contains(&key.fingerprint()), "{err:#}");
        // Signed by a subkey: the subkey is all the signature names.
        let key2 = TestKey::make(3600, true);
        let err = verify(&other.public(), &key2.sign_with_subkey(DATA), DATA).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.contains(&key2.subkey_fingerprint()), "{err}");
        assert!(err.contains("primary key is unknown"), "{err}");
        assert!(verify(&key.public(), b"not a signature", DATA).is_err());
        assert!(
            verify(&key.public(), b"", DATA).is_err(),
            "no signature at all"
        );
        assert!(verify(b"", &sig, DATA).is_err(), "empty keyring");

        // Two signatures in one file: both must verify.
        let both = [sig.clone(), other.sign(DATA)].concat();
        assert!(verify(&key.public(), &both, DATA).is_err());
        let ring = [key.public(), other.public()].concat();
        assert_eq!(
            verify(&ring, &both, DATA).unwrap().primary,
            other.fingerprint()
        );
    }

    #[test]
    fn a_file_of_too_many_signatures_is_refused_before_any_is_tried() {
        let key = TestKey::new();
        let ring = keyring(&key.public());
        let sig = key.sign(DATA);
        verify(&key.public(), &sig.repeat(FILE_SIGNATURES), DATA).unwrap();
        let mut open = || panic!("the signed file was read");
        let err = detached(&ring, &sig.repeat(FILE_SIGNATURES + 1), &mut open).unwrap_err();
        assert!(err.to_string().contains("more than 16"), "{err}");

        let doc = |n| TestKey::clearsign_many("aaaa  one.iso\n", &vec![(&key, &key, true); n]);
        let most = doc(FILE_SIGNATURES);
        clearsigned(&ring, most.as_bytes()).unwrap();
        release(&ring, most.as_bytes()).unwrap();
        let over = doc(FILE_SIGNATURES + 1);
        for err in [
            clearsigned(&ring, over.as_bytes()).unwrap_err(),
            release(&ring, over.as_bytes()).unwrap_err(),
        ] {
            assert!(err.to_string().contains("more than 16"), "{err}");
        }
    }

    #[test]
    fn pins_match_the_primary_or_the_subkey() {
        let key = TestKey::make(3600, true);
        let sig = key.sign_with_subkey(DATA);
        let s = verify(&key.public(), &sig, DATA).unwrap();
        assert_eq!(s.key, key.subkey_fingerprint());
        assert_eq!(s.primary, key.fingerprint());
        s.pinned(&[]).unwrap();
        s.pinned(&[key.fingerprint()]).unwrap();
        s.pinned(&["0".repeat(40), key.subkey_fingerprint()])
            .unwrap();
        let err = s.pinned(&[TestKey::new().fingerprint()]).unwrap_err();
        assert!(err.to_string().contains("not a pinned signer"), "{err}");
    }

    #[test]
    fn a_subkey_without_its_binding_is_refused() {
        let key = TestKey::make(3600, true);
        let sig = key.sign_with_subkey(DATA);
        // A binding that claims the signing flag without the subkey's signature back.
        let primary = &key.secret.primary_key;
        let mut flags = ::pgp::packet::KeyFlags::default();
        flags.set_sign(true);
        let bare = key.secret.secret_subkeys[0]
            .key
            .sign(
                rsa::rand_core::OsRng,
                primary,
                primary.public_key(),
                &::pgp::types::Password::empty(),
                flags,
                None,
            )
            .unwrap();
        let mut public = key.secret.to_public_key();
        public.public_subkeys[0].signatures = vec![bare];
        let ring = public.to_bytes().unwrap();
        let err = verify(&ring, &sig, DATA).unwrap_err();
        assert!(format!("{err:#}").contains("cross-certified"), "{err:#}");
        // And a subkey from another key grafted on has no binding at all.
        let thief = TestKey::make(3600, true);
        let mut graft = thief.secret.to_public_key();
        graft.public_subkeys = key.secret.to_public_key().public_subkeys;
        assert!(verify(&graft.to_bytes().unwrap(), &sig, DATA).is_err());
    }

    #[test]
    fn key_and_signature_lifetimes() {
        // An expired key still verifies, as with gpgv.
        let mut old = TestKey::make(10 * 86400, false);
        old.expire_after(86400);
        verify(&old.public(), &old.sign(DATA), DATA).unwrap();

        let mut gone = TestKey::new();
        let sig = gone.sign(DATA);
        gone.revoke();
        let err = verify(&gone.public(), &sig, DATA).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");

        let key = TestKey::new();
        let cases = [
            ("valid for a day", now() - 60, Some(86400), true),
            ("expired", now() - 7200, Some(3600), false),
            ("from the future", now() + 86400, None, true),
            ("older than its key", now() - 86400, None, false),
        ];
        for (name, created, life, want) in cases {
            let sig = key.sign_at(DATA, created, life);
            let got = verify(&key.public(), &sig, DATA);
            assert_eq!(got.is_ok(), want, "{name}: {got:?}");
        }
    }

    #[test]
    fn clearsigned_documents() {
        let key = TestKey::new();
        let text = "aaaa  one.iso\nbbbb  two.iso\n";
        let doc = key.clearsign(text);
        let ring = keyring(&key.public());
        let (signer, covered) = clearsigned(&ring, doc.as_bytes()).unwrap();
        assert_eq!(signer.primary, key.fingerprint());
        assert!(covered.contains("aaaa  one.iso"));

        // Lines around the signed block are not part of what is returned.
        let wrapped = format!("cccc  evil.iso\n{doc}dddd  evil.iso\n");
        let (_, covered) = clearsigned(&ring, wrapped.as_bytes()).unwrap();
        assert!(!covered.contains("evil"), "{covered}");

        let tampered = doc.replace("aaaa", "aaab");
        assert!(clearsigned(&ring, tampered.as_bytes()).is_err());
        assert!(clearsigned(&keyring(&TestKey::new().public()), doc.as_bytes()).is_err());
        assert!(
            clearsigned(&ring, text.as_bytes()).is_err(),
            "unsigned text"
        );
    }

    #[test]
    fn release_signatures() {
        let text = "Codename: trixie\nSuite: stable\n";
        let (a, b, outside) = (TestKey::new(), TestKey::new(), TestKey::new());
        let ring = keyring(&[a.public(), b.public()].concat());
        let sign = |parts: &[(&TestKey, &TestKey, bool)]| TestKey::clearsign_many(text, parts);

        let doc = sign(&[(&a, &a, true), (&outside, &outside, true)]);
        let (signers, covered) = release(&ring, doc.as_bytes()).unwrap();
        assert_eq!(signers.len(), 1, "the outside signature is ignored");
        assert_eq!(signers[0].primary, a.fingerprint());
        assert!(covered.contains("Codename: trixie"), "{covered}");
        let doc = sign(&[(&a, &a, true), (&b, &b, true)]);
        assert_eq!(release(&ring, doc.as_bytes()).unwrap().0.len(), 2);

        let err = release(&ring, sign(&[(&outside, &outside, true)]).as_bytes()).unwrap_err();
        assert!(
            format!("{err:#}").contains("no signature by a key"),
            "{err:#}"
        );
        assert!(release(&ring, text.as_bytes()).is_err(), "unsigned text");

        let doc = sign(&[(&a, &a, true), (&b, &b, true)]);
        let tampered = doc.replace("trixie", "bookworm");
        assert!(
            release(&ring, tampered.as_bytes()).is_err(),
            "bad ring signature"
        );
        let wrapped = format!("Codename: evil\n{doc}Suite: evil\n");
        let (_, covered) = release(&ring, wrapped.as_bytes()).unwrap();
        assert!(!covered.contains("evil"), "{covered}");

        for (claimed, with_fp) in [(&a, true), (&a, false)] {
            let doc = sign(&[(&b, &b, true), (&outside, claimed, with_fp)]);
            let err = release(&ring, doc.as_bytes()).unwrap_err();
            assert!(format!("{err:#}").contains("bad signature"), "{err:#}");
        }

        let mut gone = TestKey::new();
        gone.revoke();
        let doc = sign(&[(&gone, &gone, true), (&outside, &outside, true)]);
        let err = release(&keyring(&gone.public()), doc.as_bytes()).unwrap_err();
        assert!(format!("{err:#}").contains("revoked"), "{err:#}");
    }

    #[test]
    fn release_refuses_a_subkey_without_the_signing_flag() {
        let key = TestKey::make(3600, true);
        let primary = &key.secret.primary_key;
        let subkey = &key.secret.secret_subkeys[0].key;
        let pw = ::pgp::types::Password::empty();
        let back = subkey
            .sign_primary_key_binding(rsa::rand_core::OsRng, &primary.public_key(), &pw)
            .unwrap();
        let bind = |flags| {
            subkey
                .sign(
                    rsa::rand_core::OsRng,
                    primary,
                    primary.public_key(),
                    &pw,
                    flags,
                    Some(back.clone()),
                )
                .unwrap()
        };
        let mut public = key.secret.to_public_key();
        public.public_subkeys[0].signatures = vec![bind(::pgp::packet::KeyFlags::default())];
        let ring = keyring(&public.to_bytes().unwrap());
        let doc = key.clearsign_subkey("Codename: trixie\n");
        let err = release(&ring, doc.as_bytes()).unwrap_err();
        assert!(format!("{err:#}").contains("cross-certified"), "{err:#}");

        let mut flags = ::pgp::packet::KeyFlags::default();
        flags.set_sign(true);
        public.public_subkeys[0].signatures = vec![bind(flags)];
        let ring = keyring(&public.to_bytes().unwrap());
        release(&ring, doc.as_bytes()).unwrap();

        let ok = keyring(&key.public());
        let (signers, _) = release(&ok, doc.as_bytes()).unwrap();
        assert_eq!(signers[0].key, key.subkey_fingerprint());
        assert_eq!(signers[0].primary, key.fingerprint());
    }

    #[test]
    fn keyring_formats() {
        let (a, b) = (TestKey::new(), TestKey::new());
        let mut want = vec![a.fingerprint(), b.fingerprint()];
        want.sort();
        let binary = [a.public(), b.public()].concat();
        assert_eq!(primary_fingerprints(&binary), want);
        // Several armored blocks, with text around them, as key servers and release pages serve.
        let armored = format!("<pre>\n{}\nsome text\n{}</pre>\n", a.armored(), b.armored());
        assert_eq!(primary_fingerprints(armored.as_bytes()), want);
        assert_eq!(primary_fingerprints(b"no keys here"), Vec::<String>::new());
    }

    /// An armored keyring is read as the binary one is.
    #[test]
    fn armor_hides_nothing_either() {
        let armor = |ring: &[u8]| {
            let mut text = format!("{ARMOR_BEGIN}\n\n");
            for line in ring.chunks(48) {
                text += &Base64::encode_string(line);
                text.push('\n');
            }
            format!("{text}{ARMOR_END}\n").into_bytes()
        };
        // Trust packets, and two keys rpgp cannot read.
        let ring = keys::embedded("gnu-keyring").unwrap();
        let text = armor(ring);
        assert!(keyring(ring) == keyring(&text), "the armored one differs");
        assert_eq!(revocations(&text).unwrap(), revocations(ring).unwrap());

        // The key before one that cannot be read, here an RSA key of 9888 bits, stays.
        let key = TestKey::new();
        let mut body = vec![4, 0, 0, 0, 1, 1, 0x26, 0xa0];
        body.extend([0xff; 1236]);
        body.extend([0, 17, 1, 0, 1]);
        let len = u16::try_from(body.len()).unwrap().to_be_bytes();
        let ring = [&key.public()[..], &[0x99], &len, &body].concat();
        for ring in [armor(&ring), ring] {
            assert_eq!(primary_fingerprints(&ring), [key.fingerprint()]);
        }
    }

    #[test]
    fn armored_keyring_holds_the_same_keys_byte_for_byte() {
        let ring = keys::embedded("fedora").unwrap();
        let text = String::from_utf8(armored(ring).unwrap()).unwrap();
        let keys = keyring(text.as_bytes());
        assert_eq!(text.matches(ARMOR_BEGIN).count(), keys.len());
        assert!(keys.len() > 1 && text.ends_with('\n') && !text.contains('\r'));
        assert_eq!(
            primary_fingerprints(text.as_bytes()),
            primary_fingerprints(ring)
        );
        let bytes: Vec<u8> = keys.iter().flat_map(|k| k.to_bytes().unwrap()).collect();
        assert_eq!(
            bytes, ring,
            "re-serialized keys differ from the compiled-in ones"
        );
        assert!(armored(b"not a key").is_err());
    }

    /// rpm refuses a binary key file; the armored one must import whole.
    #[test]
    fn rpm_imports_the_armored_keyring() {
        if !Path::new("/usr/bin/rpmkeys").exists() {
            // CI installs rpm so this runs there; a skip in CI would hide that it no longer does.
            assert!(
                !cfg!(target_os = "linux") || std::env::var_os("CI").is_none(),
                "no /usr/bin/rpmkeys in CI: install the rpm package"
            );
            eprintln!("skipped: no /usr/bin/rpmkeys");
            return;
        }
        let tmp = TempDir::new();
        let ring = keys::embedded("fedora").unwrap();
        let file = tmp.path().join("fedora.asc");
        std::fs::write(&file, armored(ring).unwrap()).unwrap();
        let (db, keystore) = (tmp.path().join("db"), tmp.path().join("ks"));
        std::fs::create_dir(&db).unwrap();
        std::fs::create_dir(&keystore).unwrap();
        let rpmkeys = |args: &[&std::ffi::OsStr]| {
            Command::new("/usr/bin/rpmkeys")
                .arg("--dbpath")
                .arg(&db)
                .arg("--define")
                .arg(format!("_keyringpath {}", keystore.display()))
                .args(args)
                .output()
                .unwrap()
        };
        let import = rpmkeys(&["--import".as_ref(), file.as_os_str()]);
        assert!(import.status.success(), "{import:?}");
        let mut list = rpmkeys(&["--list".as_ref()]);
        if !list.status.success() {
            // An older rpm (Ubuntu's, in CI) may lack rpmkeys --list; it keeps each key as a
            // gpg-pubkey header in the rpmdb, versioned by the key ID.
            list = Command::new("/usr/bin/rpm")
                .arg("--dbpath")
                .arg(&db)
                .args(["-q", "gpg-pubkey", "--qf", "%{VERSION}\\n"])
                .output()
                .unwrap();
            assert!(list.status.success(), "{list:?}");
        }
        let listed = String::from_utf8_lossy(&list.stdout).to_lowercase();
        for fp in primary_fingerprints(ring) {
            let id = &fp[fp.len() - 8..].to_lowercase();
            assert!(listed.contains(id.as_str()), "{fp} not imported: {listed}");
        }
    }

    /// Name, keyring, signature, data.
    type Case<'a> = (&'a str, Vec<u8>, Vec<u8>, &'a [u8]);

    /// gpgv's verdict: exit status zero and a VALIDSIG line.
    fn gpgv(dir: &Path, ring: &[u8], sig: &[u8], data: &[u8]) -> bool {
        let (r, s, d) = (dir.join("ring.gpg"), dir.join("f.sig"), dir.join("f"));
        std::fs::write(&r, ring).unwrap();
        std::fs::write(&s, sig).unwrap();
        std::fs::write(&d, data).unwrap();
        let out = Command::new("/usr/bin/gpgv")
            .env("GNUPGHOME", dir)
            .args(["--status-fd", "1", "--keyring"])
            .arg(&r)
            .arg("--")
            .args([&s, &d])
            .output()
            .unwrap();
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("VALIDSIG")
    }

    #[test]
    fn same_verdicts_as_gpgv() {
        if !Path::new("/usr/bin/gpgv").exists() {
            eprintln!("skipped: no /usr/bin/gpgv");
            return;
        }
        let tmp = TempDir::new();
        let key = TestKey::new();
        let other = TestKey::new();
        let sub = TestKey::make(3600, true);
        let mut expired = TestKey::make(10 * 86400, false);
        expired.expire_after(86400);
        let good = key.sign(DATA);
        let two_rings = [other.public(), key.public()].concat();
        let two_sigs = [good.clone(), other.sign(DATA)].concat();
        let cases: Vec<Case> = vec![
            ("good", key.public(), good.clone(), DATA),
            (
                "good, armored",
                key.public(),
                key.sign_armored(DATA).into_bytes(),
                DATA,
            ),
            (
                "tampered data",
                key.public(),
                good.clone(),
                b"something else\n",
            ),
            ("wrong signer", other.public(), good.clone(), DATA),
            (
                "second key of the ring",
                two_rings.clone(),
                good.clone(),
                DATA,
            ),
            (
                "signing subkey",
                sub.public(),
                sub.sign_with_subkey(DATA),
                DATA,
            ),
            ("expired key", expired.public(), expired.sign(DATA), DATA),
            (
                "expired signature",
                key.public(),
                key.sign_at(DATA, now() - 7200, Some(3600)),
                DATA,
            ),
            (
                "unexpired signature",
                key.public(),
                key.sign_at(DATA, now() - 60, Some(3600)),
                DATA,
            ),
            (
                "signature from the future",
                key.public(),
                key.sign_at(DATA, now() + 86400, None),
                DATA,
            ),
            (
                "signature older than its key",
                key.public(),
                key.sign_at(DATA, now() - 86400, None),
                DATA,
            ),
            (
                "two signatures, one unknown signer",
                key.public(),
                two_sigs.clone(),
                DATA,
            ),
            ("two signatures, both known", two_rings, two_sigs, DATA),
            (
                "truncated signature",
                key.public(),
                good[..good.len() - 3].to_vec(),
                DATA,
            ),
        ];
        let bindings = binding_cases()
            .into_iter()
            .map(|(name, ring, sig, _)| (name, ring, sig, DATA));
        let cases: Vec<Case> = cases.into_iter().chain(bindings).collect();
        let mut diffs = Vec::new();
        for (i, (name, ring, sig, data)) in cases.iter().enumerate() {
            let dir = tmp.path().join(i.to_string());
            std::fs::create_dir(&dir).unwrap();
            let theirs = gpgv(&dir, ring, sig, data);
            let ours = verify(ring, sig, data);
            if ours.is_ok() != theirs {
                diffs.push(format!("{name}: gpgv {theirs}, rpgp {ours:?}"));
            }
        }
        assert!(diffs.is_empty(), "{diffs:#?}");

        // The one deliberate difference: gpgv still reports VALIDSIG for a revoked key.
        let mut revoked = TestKey::new();
        let sig = revoked.sign(DATA);
        revoked.revoke();
        assert!(verify(&revoked.public(), &sig, DATA).is_err());
    }
}
