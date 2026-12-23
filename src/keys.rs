//! The trust anchors, compiled in. `keys/FINGERPRINTS` lists every primary key in them and a
//! test holds the two together. `keys/fetch.sh` fetches a missing one; it replaces one only as
//! `--update NAME`, after listing what changed and a "yes" on the terminal.

use crate::verify::sigsum::Policy;
use std::sync::LazyLock;

pub(crate) type Keyring<'a> = (&'a str, &'a [u8]);

/// Sigsum trust policies by name, as published (sigsum-rs `builtin-policies/`).
pub(crate) const SIGSUM_POLICIES: &[(&str, &str)] = &[(
    "sigsum-generic-2025-1",
    include_str!("../keys/sigsum/sigsum-generic-2025-1.policy"),
)];

#[expect(
    clippy::expect_used,
    reason = "compiled-in text; a test parses every policy"
)]
pub(crate) static SIGSUM: LazyLock<Vec<(&'static str, Policy)>> = LazyLock::new(|| {
    SIGSUM_POLICIES
        .iter()
        .map(|(name, text)| (*name, Policy::parse(text).expect("built-in sigsum policy")))
        .collect()
});

pub(crate) fn policy(name: &str) -> Option<&'static Policy> {
    SIGSUM.iter().find(|(n, _)| *n == name).map(|(_, p)| p)
}

pub(crate) const EMBEDDED: &[Keyring<'static>] = &[
    ("alpine-ncopa", include_bytes!("../keys/alpine-ncopa.gpg")),
    ("debian-cd", include_bytes!("../keys/debian-cd.gpg")),
    ("fedora", include_bytes!("../keys/fedora.gpg")),
    ("gnu-keyring", include_bytes!("../keys/gnu-keyring.gpg")),
    ("kernel", include_bytes!("../keys/kernel.gpg")),
    ("llvm", include_bytes!("../keys/llvm.gpg")),
    ("musl", include_bytes!("../keys/musl.gpg")),
    ("node-release", include_bytes!("../keys/node-release.gpg")),
    ("rust", include_bytes!("../keys/rust.gpg")),
];

/// preserver's release key: an encoded ML-DSA-65 public key (FIPS 204 pkEncode). Empty until
/// `cargo run --example release-key` writes it; then nothing it doesn't sign is trusted.
pub(crate) const RELEASE: &[u8] = include_bytes!("../keys/release/preserver-release.mldsa65.pub");
const _: () = assert!(RELEASE.is_empty() || RELEASE.len() == 1952);

pub(crate) fn find<'a>(rings: &[Keyring<'a>], name: &str) -> Option<&'a [u8]> {
    rings.iter().find(|(n, _)| *n == name).map(|(_, b)| *b)
}

pub(crate) fn embedded(name: &str) -> Option<&'static [u8]> {
    find(EMBEDDED, name)
}

/// An Alpine package signing key (an RSA public key, SPKI PEM) and the architectures whose
/// indexes and packages it signs. `name` is the file name apk puts in `.SIGN.RSA*.<name>`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RsaKey<'a> {
    pub name: &'a str,
    pub arches: &'a [&'a str],
    pub pem: &'a str,
}

/// Empty until the keys are pinned by hand (H3).
pub(crate) const ALPINE: &[RsaKey<'static>] = &[];

/// Whether `keys/FINGERPRINTS` lists `fingerprint` as a primary key of the keyring `ring`.
pub(crate) fn listed(ring: &str, fingerprint: &str) -> bool {
    include_str!("../keys/FINGERPRINTS")
        .lines()
        .filter_map(|l| l.split_once(' '))
        .any(|(file, fp)| file.strip_suffix(".gpg") == Some(ring) && fp == fingerprint)
}
