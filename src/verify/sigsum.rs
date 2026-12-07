//! Sigsum proofs, format version 2 as `sigsum-submit` writes them: the submitter's signature
//! over a file's SHA-256, a log tree head that includes it, and witness cosignatures on that
//! tree head. The verdicts are sigsum-go's `sigsum-verify`'s; a test compares the two when it
//! is on PATH. Cosignature times are not checked for freshness, as there.

use crate::resolve::{hex, unhex};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64ct::{Base64, Encoding};
use ring::signature::{ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

type Hash = [u8; 32];
type Sig = [u8; 64];

const LEAF_PREFIX: &[u8] = b"sigsum.org/v1/tree-leaf\0";
/// u32 length, key type, u32 length: what precedes the raw key in an OpenSSH key blob.
const SSH_ED25519: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

fn sha256(parts: &[&[u8]]) -> Hash {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn signed(key: &Hash, msg: &[u8], sig: &Sig) -> bool {
    UnparsedPublicKey::new(&ED25519, key)
        .verify(msg, sig)
        .is_ok()
}

/// The checkpoint the log signs; a witness signs it after a time line.
fn tree_head(log: &Hash, size: u64, root: &Hash) -> String {
    format!(
        "sigsum.org/v1/tree/{}\n{size}\n{}\n",
        hex(log),
        Base64::encode_string(root)
    )
}

fn cosigned(time: u64, tree_head: &str) -> String {
    format!("cosignature/v1\ntime {time}\n{tree_head}")
}

fn leaf_hash(checksum: &Hash, sig: &Sig, submitter: &Hash) -> Hash {
    sha256(&[&[0], checksum, sig, submitter])
}

fn node(left: &Hash, right: &Hash) -> Hash {
    sha256(&[&[1], left, right])
}

/// RFC 9162 2.1.3.2: whether `path` leads from `leaf` at `index` to the `root` of a tree of
/// `size` leaves. A tree of one leaf has an empty path and its leaf as root.
fn included(leaf: Hash, index: u64, size: u64, root: &Hash, path: &[Hash]) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, leaf);
    for p in path {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

/// The raw key of an OpenSSH `ssh-ed25519 <base64>` line, without a comment.
pub(crate) fn ssh_ed25519(line: &str) -> Result<Hash> {
    let b64 = line
        .strip_prefix("ssh-ed25519 ")
        .context("not an ssh-ed25519 key")?;
    let mut buf = [0u8; 51];
    let blob = Base64::decode(b64, &mut buf).map_err(|_| anyhow!("not an ssh-ed25519 key"))?;
    blob.strip_prefix(SSH_ED25519)
        .and_then(|k| Hash::try_from(k).ok())
        .context("not an ssh-ed25519 key")
}

/// Checks that `proof` logs `msg`, a file's SHA-256, under `policy`, signed by one of
/// `submitters` (raw Ed25519 keys).
pub(crate) fn verify(policy: &Policy, submitters: &[Hash], msg: &Hash, proof: &str) -> Result<()> {
    let p = Proof::parse(proof).context("malformed sigsum proof")?;
    let checksum = sha256(&[msg]);
    let key = submitters
        .iter()
        .find(|k| sha256(&[*k]) == p.submitter)
        .with_context(|| {
            format!(
                "sigsum proof is signed by key {}, which is not one of the source's",
                hex(&p.submitter)
            )
        })?;
    ensure!(
        signed(key, &[LEAF_PREFIX, &checksum].concat(), &p.leaf_sig),
        "bad signature: the sigsum leaf signature does not match the file"
    );
    let (_, log) = policy
        .logs
        .iter()
        .find(|(h, _)| *h == p.log)
        .with_context(|| {
            format!(
                "sigsum proof names log {}, which the policy does not list",
                hex(&p.log)
            )
        })?;
    let th = tree_head(&p.log, p.size, &p.root);
    ensure!(
        signed(log, th.as_bytes(), &p.log_sig),
        "bad signature: the sigsum log signature on the tree head"
    );
    // Per policy witness: no cosignature, or whether its cosignature verifies.
    let cosigs: Vec<Option<bool>> = policy
        .witnesses
        .iter()
        .map(|(h, key)| {
            p.cosigs
                .iter()
                .find(|c| c.0 == *h)
                .map(|(_, time, sig)| signed(key, cosigned(*time, &th).as_bytes(), sig))
        })
        .collect();
    let ok: Vec<bool> = cosigs.iter().map(|c| *c == Some(true)).collect();
    if !policy.met(&ok) {
        bail!(
            "sigsum witness quorum not met: {} of {} cosignatures by policy witnesses verify",
            ok.iter().filter(|o| **o).count(),
            cosigs.iter().flatten().count()
        );
    }
    let leaf = leaf_hash(&checksum, &p.leaf_sig, &p.submitter);
    ensure!(
        included(leaf, p.index, p.size, &p.root, &p.path),
        "sigsum inclusion proof for leaf {} of {} does not lead to the signed root",
        p.index,
        p.size
    );
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Member {
    Witness(usize),
    Group(usize),
}

#[derive(Debug, PartialEq, Eq)]
struct Group {
    k: usize,
    members: Vec<Member>,
}

/// A Sigsum trust policy: the logs to accept and the rule over witness cosignatures.
#[derive(Debug)]
pub(crate) struct Policy {
    /// Keyhash and key, in file order.
    logs: Vec<(Hash, Hash)>,
    witnesses: Vec<(Hash, Hash)>,
    /// Members are witnesses or earlier groups, so one pass in order evaluates them all.
    groups: Vec<Group>,
    quorum: Member,
}

impl Policy {
    /// sigsum-go's policy file: `log`, `witness`, `group` and `quorum` lines and `#` comments.
    /// A name is defined before it is used and is a group member at most once. `quorum none` is
    /// refused: a proof here always needs witnesses.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let mut b = Builder::default();
        for (i, line) in text.lines().enumerate() {
            b.line(line)
                .with_context(|| format!("sigsum policy line {}", i + 1))?;
        }
        Ok(Self {
            quorum: b.quorum.context("sigsum policy has no quorum line")?,
            logs: b.logs,
            witnesses: b.witnesses,
            groups: b.groups,
        })
    }

    /// Whether the witnesses marked in `ok`, by index, make a quorum.
    fn met(&self, ok: &[bool]) -> bool {
        let is = |m: Member, groups: &[bool]| match m {
            Member::Witness(i) => ok[i],
            Member::Group(i) => groups[i],
        };
        let mut groups = Vec::with_capacity(self.groups.len());
        for g in &self.groups {
            let n = g.members.iter().filter(|m| is(**m, &groups)).count();
            groups.push(n >= g.k);
        }
        is(self.quorum, &groups)
    }
}

#[derive(Default)]
struct Builder<'t> {
    logs: Vec<(Hash, Hash)>,
    witnesses: Vec<(Hash, Hash)>,
    groups: Vec<Group>,
    quorum: Option<Member>,
    names: HashMap<&'t str, Member>,
    /// Names already listed in a group.
    members: HashSet<&'t str>,
}

impl<'t> Builder<'t> {
    fn line(&mut self, line: &'t str) -> Result<()> {
        if let Some(b) = line
            .bytes()
            .find(|&b| b != b'\t' && (b < 0x20 || b == 0x7f))
        {
            bail!("control character 0x{b:02x}");
        }
        let fields: Vec<&'t str> = line.split([' ', '\t']).filter(|f| !f.is_empty()).collect();
        match fields.as_slice() {
            [] => {}
            [first, ..] if first.starts_with('#') => {}
            ["log", key] | ["log", key, _] => {
                let key: Hash = bytes(key).context("log key")?;
                let hash = sha256(&[&key]);
                ensure!(
                    !self.logs.iter().any(|(h, _)| *h == hash),
                    "log {} listed twice",
                    hex(&key)
                );
                self.logs.push((hash, key));
            }
            ["witness", name, key] | ["witness", name, key, _] => {
                self.fresh(name)?;
                let key: Hash = bytes(key).context("witness key")?;
                let hash = sha256(&[&key]);
                ensure!(
                    !self.witnesses.iter().any(|(h, _)| *h == hash),
                    "witness key {} listed twice",
                    hex(&key)
                );
                self.names
                    .insert(*name, Member::Witness(self.witnesses.len()));
                self.witnesses.push((hash, key));
            }
            ["group", name, k, members @ ..] if !members.is_empty() => {
                self.fresh(name)?;
                let n = members.len();
                let k = match *k {
                    "any" => 1,
                    "all" => n,
                    k => k
                        .parse()
                        .ok()
                        .filter(|k| (1..=n).contains(k))
                        .with_context(|| {
                            format!("group {name}: threshold {k:?} is not any, all or 1 to {n}")
                        })?,
                };
                let members = members
                    .iter()
                    .map(|m| {
                        let member = self.lookup(m)?;
                        ensure!(self.members.insert(*m), "{m:?} is a group member twice");
                        Ok(member)
                    })
                    .collect::<Result<_>>()?;
                self.names.insert(*name, Member::Group(self.groups.len()));
                self.groups.push(Group { k, members });
            }
            ["quorum", name] => {
                ensure!(self.quorum.is_none(), "a second quorum line");
                self.quorum = Some(self.lookup(name)?);
            }
            [kw @ ("log" | "witness" | "group" | "quorum"), ..] => {
                bail!("wrong number of fields for {kw}")
            }
            [kw, ..] => bail!("unknown keyword {kw:?}"),
        }
        Ok(())
    }

    fn fresh(&self, name: &str) -> Result<()> {
        ensure!(name != "none", "the name \"none\" is reserved");
        ensure!(!self.names.contains_key(name), "{name:?} is defined twice");
        Ok(())
    }

    fn lookup(&self, name: &str) -> Result<Member> {
        ensure!(name != "none", "\"none\" (no witnesses) is not accepted");
        self.names
            .get(name)
            .copied()
            .with_context(|| format!("{name:?} is not defined on an earlier line"))
    }
}

/// A proof's fields, in file order.
#[derive(Debug, Clone)]
struct Proof {
    log: Hash,
    submitter: Hash,
    leaf_sig: Sig,
    size: u64,
    root: Hash,
    log_sig: Sig,
    /// Witness keyhash, time, signature; no keyhash twice.
    cosigs: Vec<(Hash, u64, Sig)>,
    index: u64,
    path: Vec<Hash>,
}

impl Proof {
    /// Fields in a fixed order, parts split by one blank line, one newline at the end. A tree
    /// of one leaf has no inclusion part.
    fn parse(text: &str) -> Result<Self> {
        let body = text.strip_suffix('\n').context("no newline at the end")?;
        let mut lines = body.split('\n').peekable();
        ensure!(
            field(&mut lines, "version")? == "2",
            "only version 2 is supported"
        );
        let log = bytes(field(&mut lines, "log")?)?;
        let [submitter, leaf_sig] = values(field(&mut lines, "leaf")?)?;
        let (submitter, leaf_sig) = (bytes(submitter)?, bytes(leaf_sig)?);
        blank(&mut lines)?;
        let size = decimal(field(&mut lines, "size")?)?;
        ensure!(size > 0, "empty tree");
        let root = bytes(field(&mut lines, "root_hash")?)?;
        let log_sig = bytes(field(&mut lines, "signature")?)?;
        let mut cosigs: Vec<(Hash, u64, Sig)> = Vec::new();
        let mut seen = HashSet::new();
        while let Some(v) = lines
            .peek()
            .copied()
            .and_then(|l| l.strip_prefix("cosignature="))
        {
            lines.next();
            let [witness, time, sig] = values(v)?;
            let witness: Hash = bytes(witness)?;
            ensure!(
                seen.insert(witness),
                "two cosignatures by witness {}",
                hex(&witness)
            );
            cosigs.push((witness, decimal(time)?, bytes(sig)?));
        }
        let (index, path) = if size == 1 {
            (0, Vec::new())
        } else {
            blank(&mut lines)?;
            let index = decimal(field(&mut lines, "leaf_index")?)?;
            let path = lines
                .by_ref()
                .map(|l| {
                    bytes(
                        l.strip_prefix("node_hash=")
                            .context("expected node_hash=")?,
                    )
                })
                .collect::<Result<_>>()?;
            (index, path)
        };
        ensure!(lines.next().is_none(), "unexpected line after the proof");
        Ok(Self {
            log,
            submitter,
            leaf_sig,
            size,
            root,
            log_sig,
            cosigs,
            index,
            path,
        })
    }
}

fn field<'a>(lines: &mut impl Iterator<Item = &'a str>, name: &str) -> Result<&'a str> {
    lines
        .next()
        .and_then(|l| l.strip_prefix(name)?.strip_prefix('='))
        .with_context(|| format!("expected {name}="))
}

fn blank<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<()> {
    ensure!(
        lines.next() == Some(""),
        "expected one blank line between parts"
    );
    Ok(())
}

/// Exactly `N` values separated by single spaces.
fn values<const N: usize>(v: &str) -> Result<[&str; N]> {
    let v: Vec<&str> = v.split(' ').collect();
    let n = v.len();
    v.try_into()
        .map_err(|_| anyhow!("{n} values where {N} belong"))
}

/// Hex of exactly `N` bytes, in either case.
fn bytes<const N: usize>(v: &str) -> Result<[u8; N]> {
    ensure!(v.bytes().all(|b| b.is_ascii_hexdigit()), "not hex");
    unhex(v)
}

/// Digits without a leading zero, below 2^63 as in sigsum-go.
fn decimal(v: &str) -> Result<u64> {
    ensure!(
        !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (v == "0" || !v.starts_with('0')),
        "bad number"
    );
    v.parse::<u64>()
        .ok()
        .filter(|n| *n <= u64::MAX >> 1)
        .context("number out of range")
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::keys;
    use crate::testutil::TempDir;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::fmt::Write as _;
    use std::io::Write;
    use std::path::Path;
    use std::process::{Command, Stdio};

    const GENERIC: &str = "sigsum-generic-2025-1";
    /// age's submitter keys, from its SIGSUM.md.
    const AGE_KEYS: [&str; 2] = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIM1WpnEswJLPzvXJDiswowy48U+G+G1kmgwUE2eaRHZG",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAz2WM5CyPLqiNjk7CLl4roDXwKhQ0QExXLebukZEZFS",
    ];
    const GINKGO: &str = "c03f05182be9341e33b9edd5f3f8675b08332164640203e743f4285359cace47";
    const SEASALP: &str = "44ad38f8226ff9bd27629a41e55df727308d0a1cd8a2c31d3170048ac1dd22a1";
    /// age v1.4.0 release assets: name, SHA-256 (the logged message), leaf index, path length,
    /// proof. All in a tree of 7605 leaves, cosigned by all three witnesses.
    const FIXTURES: [(&str, &str, u64, usize, &str); 4] = [
        (
            "age-v1.4.0-linux-amd64.tar.gz",
            "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd",
            7599,
            11,
            include_str!("testdata/sigsum/age-v1.4.0-linux-amd64.tar.gz.proof"),
        ),
        (
            "age-v1.4.0-linux-arm64.tar.gz",
            "2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436",
            7601,
            10,
            include_str!("testdata/sigsum/age-v1.4.0-linux-arm64.tar.gz.proof"),
        ),
        (
            "age-v1.4.0-windows-amd64.zip",
            "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f",
            7603,
            10,
            include_str!("testdata/sigsum/age-v1.4.0-windows-amd64.zip.proof"),
        ),
        (
            "age-v1.4.0-source.tar.gz",
            "402c8a0881b9fa797334e4d3243ea3435885f64ef313c57fcbba962b7625ff3e",
            7602,
            10,
            include_str!("testdata/sigsum/age-v1.4.0-source.tar.gz.proof"),
        ),
    ];

    fn generic_text() -> String {
        keys::SIGSUM_POLICIES
            .iter()
            .find(|(n, _)| *n == GENERIC)
            .unwrap()
            .1
            .to_string()
    }

    fn age_keys() -> Vec<String> {
        AGE_KEYS.iter().map(|k| (*k).to_string()).collect()
    }

    fn flip<const N: usize>(mut b: [u8; N], i: usize) -> [u8; N] {
        b[i] ^= 1;
        b
    }

    fn ssh_line(key: &Hash) -> String {
        format!(
            "ssh-ed25519 {}",
            Base64::encode_string(&[SSH_ED25519, key].concat())
        )
    }

    impl Proof {
        fn text(&self) -> String {
            let mut s = format!(
                "version=2\nlog={}\nleaf={} {}\n\nsize={}\nroot_hash={}\nsignature={}\n",
                hex(&self.log),
                hex(&self.submitter),
                hex(&self.leaf_sig),
                self.size,
                hex(&self.root),
                hex(&self.log_sig)
            );
            for (w, time, sig) in &self.cosigs {
                writeln!(s, "cosignature={} {time} {}", hex(w), hex(sig)).unwrap();
            }
            if self.size > 1 {
                writeln!(s, "\nleaf_index={}", self.index).unwrap();
                for p in &self.path {
                    writeln!(s, "node_hash={}", hex(p)).unwrap();
                }
            }
            s
        }
    }

    /// RFC 9162 2.1.1: the largest power of two below `n`.
    fn split(n: usize) -> usize {
        let mut k = 1;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    /// RFC 9162 2.1.1 MTH over leaf hashes.
    fn mth(leaves: &[Hash]) -> Hash {
        if leaves.len() == 1 {
            return leaves[0];
        }
        let k = split(leaves.len());
        node(&mth(&leaves[..k]), &mth(&leaves[k..]))
    }

    /// RFC 9162 2.1.3.1 PATH.
    fn path(m: usize, leaves: &[Hash]) -> Vec<Hash> {
        if leaves.len() == 1 {
            return Vec::new();
        }
        let k = split(leaves.len());
        let (mut p, sibling) = if m < k {
            (path(m, &leaves[..k]), mth(&leaves[k..]))
        } else {
            (path(m - k, &leaves[k..]), mth(&leaves[..k]))
        };
        p.push(sibling);
        p
    }

    fn filler(i: usize) -> Hash {
        sha256(&[&i.to_le_bytes()])
    }

    struct Key(Ed25519KeyPair);

    impl Key {
        fn new(seed: u8) -> Self {
            Self(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
        }

        fn public(&self) -> Hash {
            self.0.public_key().as_ref().try_into().unwrap()
        }

        fn hash(&self) -> Hash {
            sha256(&[&self.public()])
        }

        fn sign(&self, msg: &[u8]) -> Sig {
            self.0.sign(msg).as_ref().try_into().unwrap()
        }

        fn cosign(&self, time: u64, th: &str) -> (Hash, u64, Sig) {
            (self.hash(), time, self.sign(cosigned(time, th).as_bytes()))
        }
    }

    /// A log, five witnesses `w0`..`w4` and a submitter, all test keys.
    pub(crate) struct TestLog {
        log: Key,
        witnesses: Vec<Key>,
        submitter: Key,
    }

    impl TestLog {
        pub(crate) fn new() -> Self {
            Self {
                log: Key::new(1),
                witnesses: (2..7).map(Key::new).collect(),
                submitter: Key::new(9),
            }
        }

        /// The log and every witness, then `rules` (groups and the quorum).
        pub(crate) fn policy_text(&self, rules: &str) -> String {
            let mut s = format!("log {} https://log.example\n", hex(&self.log.public()));
            for (i, w) in self.witnesses.iter().enumerate() {
                writeln!(s, "witness w{i} {}", hex(&w.public())).unwrap();
            }
            s + rules
        }

        pub(crate) fn submitter_ssh(&self) -> String {
            ssh_line(&self.submitter.public())
        }

        /// `msg` as leaf `index` of a tree of `size`, cosigned by the witnesses in `cosigners`.
        fn proof(&self, msg: &Hash, size: usize, index: usize, cosigners: &[usize]) -> Proof {
            let checksum = sha256(&[msg]);
            let leaf_sig = self.submitter.sign(&[LEAF_PREFIX, &checksum].concat());
            let leaf = leaf_hash(&checksum, &leaf_sig, &self.submitter.hash());
            let leaves: Vec<Hash> = (0..size)
                .map(|i| if i == index { leaf } else { filler(i) })
                .collect();
            let mut p = Proof {
                log: self.log.hash(),
                submitter: self.submitter.hash(),
                leaf_sig,
                size: size.try_into().unwrap(),
                root: mth(&leaves),
                log_sig: [0; 64],
                cosigs: Vec::new(),
                index: index.try_into().unwrap(),
                path: path(index, &leaves),
            };
            let th = tree_head(&p.log, p.size, &p.root);
            p.log_sig = self.log.sign(th.as_bytes());
            p.cosigs = cosigners
                .iter()
                .map(|&w| self.witnesses[w].cosign(1_700_000_000, &th))
                .collect();
            p
        }

        pub(crate) fn proof_text(
            &self,
            msg: &Hash,
            size: usize,
            index: usize,
            cosigners: &[usize],
        ) -> String {
            self.proof(msg, size, index, cosigners).text()
        }
    }

    /// One verification: policy text, submitter key lines, message, proof, and the verdict:
    /// `None` verifies, else a part of the error.
    struct Case {
        name: String,
        policy: String,
        keys: Vec<String>,
        msg: Hash,
        proof: String,
        want: Option<&'static str>,
    }

    impl Case {
        fn run(&self) -> Result<()> {
            let keys = self
                .keys
                .iter()
                .map(|k| ssh_ed25519(k))
                .collect::<Result<Vec<_>>>()
                .unwrap();
            verify(
                &Policy::parse(&self.policy).unwrap(),
                &keys,
                &self.msg,
                &self.proof,
            )
        }
    }

    /// The real proofs, each verifying, and the first one broken in every way the format allows.
    #[expect(clippy::too_many_lines, reason = "one table of cases")]
    fn real_cases() -> Vec<Case> {
        let mut cases: Vec<Case> = FIXTURES
            .iter()
            .map(|(name, msg, _, _, proof)| Case {
                name: (*name).to_string(),
                policy: generic_text(),
                keys: age_keys(),
                msg: unhex(msg).unwrap(),
                proof: (*proof).to_string(),
                want: None,
            })
            .collect();
        let (_, msg, _, _, text) = FIXTURES[0];
        let msg: Hash = unhex(msg).unwrap();
        let real = Proof::parse(text).unwrap();
        let mut case = |name: &str, edit: &dyn Fn(&mut Proof), want| {
            let mut p = real.clone();
            edit(&mut p);
            cases.push(Case {
                name: name.into(),
                policy: generic_text(),
                keys: age_keys(),
                msg,
                proof: p.text(),
                want,
            });
        };
        case(
            "leaf signature flipped",
            &|p| p.leaf_sig = flip(p.leaf_sig, 5),
            Some("leaf signature"),
        );
        case(
            "root flipped",
            &|p| p.root = flip(p.root, 31),
            Some("log signature"),
        );
        case(
            "log signature flipped",
            &|p| p.log_sig = flip(p.log_sig, 0),
            Some("log signature"),
        );
        case("size changed", &|p| p.size += 1, Some("log signature"));
        case(
            "seasalp named as the log",
            &|p| p.log = unhex(SEASALP).unwrap(),
            Some("log signature"),
        );
        for i in 0..3 {
            let other = (i + 1) % 3;
            case(
                &format!("cosignature {i} flipped, the other two hold"),
                &|p| p.cosigs[i].2 = flip(p.cosigs[i].2, 9),
                None,
            );
            case(
                &format!("cosignature {i} flipped, cosignature {other} dropped"),
                &|p| {
                    p.cosigs[i].2 = flip(p.cosigs[i].2, 9);
                    p.cosigs.remove(other);
                },
                Some("quorum not met: 1 of 2"),
            );
            case(
                &format!("cosignature {i} time changed, cosignature {other} dropped"),
                &|p| {
                    p.cosigs[i].1 += 1;
                    p.cosigs.remove(other);
                },
                Some("quorum not met: 1 of 2"),
            );
        }
        case(
            "one valid witness",
            &|p| p.cosigs.truncate(1),
            Some("quorum not met: 1 of 1"),
        );
        case(
            "no cosignatures",
            &|p| p.cosigs.clear(),
            Some("quorum not met: 0 of 0"),
        );
        case(
            "duplicate cosignature",
            &|p| p.cosigs.push(p.cosigs[0]),
            Some("two cosignatures"),
        );
        case(
            "path one short",
            &|p| {
                p.path.pop();
            },
            Some("inclusion proof"),
        );
        case(
            "path one long",
            &|p| p.path.push(p.root),
            Some("inclusion proof"),
        );
        case("path empty", &|p| p.path.clear(), Some("inclusion proof"));
        case(
            "node flipped",
            &|p| p.path[3] = flip(p.path[3], 0),
            Some("inclusion proof"),
        );
        case("other index", &|p| p.index -= 1, Some("inclusion proof"));
        case(
            "leaf_index = size",
            &|p| p.index = p.size,
            Some("inclusion proof"),
        );
        case(
            "leaf_index past size",
            &|p| p.index = u64::MAX >> 1,
            Some("inclusion proof"),
        );
        cases.push(Case {
            name: "message flipped".into(),
            policy: generic_text(),
            keys: age_keys(),
            msg: flip(msg, 0),
            proof: text.into(),
            want: Some("leaf signature"),
        });
        cases.push(Case {
            name: "only the key that did not sign".into(),
            policy: generic_text(),
            keys: vec![AGE_KEYS[0].into()],
            msg,
            proof: text.into(),
            want: Some("19d64e3c4a0d84a844111ee45b742bbdf991fe1ab745bd983f510183dc0cd449"),
        });
        cases.push(Case {
            name: "ginkgo not in the policy".into(),
            policy: generic_text()
                .lines()
                .filter(|l| !l.contains("ginkgo"))
                .flat_map(|l| [l, "\n"])
                .collect(),
            keys: age_keys(),
            msg,
            proof: text.into(),
            want: Some(GINKGO),
        });
        for (name, edit) in text_edits() {
            cases.push(Case {
                name: name.into(),
                policy: generic_text(),
                keys: age_keys(),
                msg,
                proof: edit(text),
                want: Some("malformed"),
            });
        }
        cases
    }

    type Edit = fn(&str) -> String;

    /// Changes to the text of a real proof that only its syntax rules out.
    fn text_edits() -> [(&'static str, Edit); 18] {
        [
            ("version 1", |t| t.replacen("version=2", "version=1", 1)),
            ("version 3", |t| t.replacen("version=2", "version=3", 1)),
            ("garbage", |_| "hello\n".into()),
            ("empty", |_| String::new()),
            ("missing root_hash", |t| {
                t.lines()
                    .filter(|l| !l.starts_with("root_hash="))
                    .flat_map(|l| [l, "\n"])
                    .collect()
            }),
            ("size after root_hash", |t| {
                let mut lines: Vec<&str> = t.lines().collect();
                lines.swap(4, 5);
                lines.iter().flat_map(|l| [*l, "\n"]).collect()
            }),
            ("two blank lines between parts", |t| {
                t.replacen("\n\n", "\n\n\n", 1)
            }),
            ("blank line at the end", |t| format!("{t}\n")),
            ("no newline at the end", |t| t.trim_end().into()),
            ("CRLF", |t| t.replace('\n', "\r\n")),
            ("size 0", |t| t.replacen("size=7605", "size=0", 1)),
            ("size 1 with an inclusion part", |t| {
                t.replacen("size=7605", "size=1", 1)
            }),
            ("size with a leading zero", |t| {
                t.replacen("size=7605", "size=07605", 1)
            }),
            ("size with a sign", |t| {
                t.replacen("size=7605", "size=+7605", 1)
            }),
            ("size of 2^63", |t| {
                t.replacen("size=7605", "size=9223372036854775808", 1)
            }),
            ("two spaces in leaf", |t| t.replacen(' ', "  ", 1)),
            ("space after the log keyhash", |t| {
                t.replacen("\nleaf=", " \nleaf=", 1)
            }),
            ("unknown field", |t| {
                t.replacen("size=", "extra=1\nsize=", 1)
            }),
        ]
    }

    /// Proofs signed with test keys, under test policies.
    #[expect(clippy::too_many_lines, reason = "one table of cases")]
    fn synthetic_cases() -> Vec<Case> {
        let log = TestLog::new();
        let msg = sha256(&[b"a release"]);
        let two_of_three = "group q 2 w0 w1 w2\nquorum q\n";
        let nested = "group a 2 w0 w1 w2\ngroup b any w3 w4\ngroup top all a b\nquorum top\n";
        let mut cases = Vec::new();
        let mut case = |name: String, rules: &str, proof: String, want| {
            cases.push(Case {
                name,
                policy: log.policy_text(rules),
                keys: vec![log.submitter_ssh()],
                msg,
                proof,
                want,
            });
        };
        for (size, index) in [
            (1, 0),
            (2, 0),
            (2, 1),
            (3, 2),
            (5, 4),
            (6, 5),
            (7, 3),
            (7, 6),
            (9, 8),
            (31, 30),
            (32, 31),
            (33, 32),
            (33, 0),
        ] {
            case(
                format!("size {size}, leaf {index}"),
                two_of_three,
                log.proof_text(&msg, size, index, &[0, 1]),
                None,
            );
        }
        let one = log.proof_text(&msg, 1, 0, &[0, 1]);
        case(
            "size 1 with an inclusion part".into(),
            two_of_three,
            format!("{one}\nleaf_index=0\n"),
            Some("malformed"),
        );
        for (cosigners, want) in [
            (&[0, 1, 3][..], None),
            (&[0, 1, 2, 4], None),
            (&[0, 3, 4], Some("quorum not met")),
            (&[0, 1], Some("quorum not met")),
            (&[3, 4], Some("quorum not met")),
        ] {
            case(
                format!("nested groups, cosigned by {cosigners:?}"),
                nested,
                log.proof_text(&msg, 5, 2, cosigners),
                want,
            );
        }
        for (rules, cosigners, want) in [
            ("group g all w0 w1\nquorum g\n", &[0, 1][..], None),
            (
                "group g all w0 w1\nquorum g\n",
                &[0, 2],
                Some("quorum not met"),
            ),
            ("group g any w3 w4\nquorum g\n", &[4], None),
            (
                "group g any w3 w4\nquorum g\n",
                &[0, 1, 2],
                Some("quorum not met"),
            ),
            ("quorum w2\n", &[2], None),
            ("quorum w2\n", &[0, 1, 3, 4], Some("quorum not met")),
        ] {
            case(
                format!("{rules:?} cosigned by {cosigners:?}"),
                rules,
                log.proof_text(&msg, 4, 1, cosigners),
                want,
            );
        }
        let stranger = Key::new(42);
        for (bad, extra, want) in [
            (Some(1), false, Some("quorum not met: 1 of 2")),
            (Some(1), true, Some("quorum not met: 1 of 2")),
            (None, true, Some("quorum not met: 1 of 1")),
        ] {
            let cosigners: &[usize] = if bad.is_some() { &[0, 1] } else { &[0] };
            let mut p = log.proof(&msg, 3, 1, cosigners);
            if let Some(w) = bad {
                p.cosigs[w].2 = flip(p.cosigs[w].2, 1);
            }
            if extra {
                let th = tree_head(&p.log, p.size, &p.root);
                p.cosigs.push(stranger.cosign(5, &th));
            }
            case(
                format!("bad witness {bad:?}, a stranger's cosignature {extra}"),
                two_of_three,
                p.text(),
                want,
            );
        }
        let mut p = log.proof(&msg, 3, 1, &[0, 1, 2]);
        p.cosigs[1].2 = flip(p.cosigs[1].2, 1);
        case(
            "a bad cosignature does not count, two good ones are enough".into(),
            two_of_three,
            p.text(),
            None,
        );
        case(
            "another submitter".into(),
            two_of_three,
            log.proof_text(&msg, 3, 1, &[0, 1])
                .replace(&hex(&log.submitter.hash()), &hex(&log.witnesses[0].hash())),
            Some("not one of the source's"),
        );
        cases
    }

    #[test]
    fn builtin_policy_pins() {
        let p = keys::policy(GENERIC).unwrap();
        let hashes = |v: &[(Hash, Hash)]| v.iter().map(|(h, _)| hex(h)).collect::<Vec<_>>();
        assert_eq!(hashes(&p.logs), [SEASALP, GINKGO]);
        assert_eq!(
            hashes(&p.witnesses),
            [
                "6bdf03b285fce48e00ff9b199cb2b77472dcc4a112f067fa5b274929cb9504e3",
                "5da2b3803c2f802eed9744b74e3e4a3d31e1e77ed994ef56730d57fa52f698a5",
                "774fafee07d3b0d9399d669676440a6301db9fa8fe2140d7d352418da25144c5",
            ]
        );
        let all = vec![Member::Witness(0), Member::Witness(1), Member::Witness(2)];
        assert_eq!(p.groups, [Group { k: 2, members: all }]);
        assert_eq!(p.quorum, Member::Group(0));
        for (ok, met) in [
            ([true, true, false], true),
            ([false, true, true], true),
            ([true, false, false], false),
            ([false, false, false], false),
        ] {
            assert_eq!(p.met(&ok), met, "{ok:?}");
        }
        assert!(keys::policy("sigsum-generic-2024-1").is_none());
    }

    #[test]
    fn age_keys_decode_to_their_keyhashes() {
        let kh = |line: &str| hex(&sha256(&[&ssh_ed25519(line).unwrap()]));
        assert_eq!(
            kh(AGE_KEYS[0]),
            "f7c2ada5b4c1d3ded02a11184242598ed8a3d831b2ee9b558072b99863e9b195"
        );
        assert_eq!(
            kh(AGE_KEYS[1]),
            "19d64e3c4a0d84a844111ee45b742bbdf991fe1ab745bd983f510183dc0cd449"
        );
        let key = ssh_ed25519(AGE_KEYS[0]).unwrap();
        assert_eq!(ssh_line(&key), AGE_KEYS[0]);
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQC7";
        let short = &AGE_KEYS[0][..AGE_KEYS[0].len() - 4];
        let blob_of = |b: &[u8]| format!("ssh-ed25519 {}", Base64::encode_string(b));
        for (name, line) in [
            ("rsa", rsa.to_string()),
            ("comment", format!("{} age", AGE_KEYS[0])),
            ("short", short.to_string()),
            ("no type", AGE_KEYS[0][12..].to_string()),
            ("31-byte key", blob_of(&[SSH_ED25519, &[7; 31]].concat())),
            ("33-byte key", blob_of(&[SSH_ED25519, &[7; 33]].concat())),
            (
                "other type in the blob",
                blob_of(&[b"\0\0\0\x0bssh-ed25518\0\0\0\x20".as_slice(), &[7; 32]].concat()),
            ),
            ("not base64", "ssh-ed25519 !!!!".into()),
        ] {
            assert!(ssh_ed25519(&line).is_err(), "{name}");
        }
    }

    #[test]
    fn real_proofs_round_trip_and_match_the_release_table() {
        for (name, _, index, len, text) in FIXTURES {
            let p = Proof::parse(text).unwrap();
            assert_eq!(p.text(), text, "{name}");
            assert_eq!(
                (p.size, p.index, p.path.len(), p.cosigs.len()),
                (7605, index, len, 3),
                "{name}"
            );
            assert_eq!(hex(&p.log), GINKGO, "{name}");
            assert!(p.cosigs.iter().all(|c| c.1 == 1_796_171_834), "{name}");
        }
    }

    fn check(cases: &[Case]) {
        let mut wrong = Vec::new();
        for c in cases {
            let got = c.run();
            let ok = match (&got, c.want) {
                (Ok(()), None) => true,
                (Err(e), Some(want)) => format!("{e:#}").contains(want),
                _ => false,
            };
            if !ok {
                wrong.push(format!("{}: want {:?}, got {got:?}", c.name, c.want));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn real_proofs_and_their_breakages() {
        check(&real_cases());
    }

    #[test]
    fn synthetic_proofs() {
        check(&synthetic_cases());
    }

    /// The first real proof with its first cosignature dropped: two of three is exactly the
    /// quorum, so every change anywhere must be caught.
    fn tight() -> (Hash, String) {
        let (_, msg, _, _, text) = FIXTURES[0];
        let mut p = Proof::parse(text).unwrap();
        p.cosigs.remove(0);
        (unhex(msg).unwrap(), p.text())
    }

    #[test]
    fn every_single_bit_flip_is_rejected() {
        let (msg, text) = tight();
        let policy = keys::policy(GENERIC).unwrap();
        let keys: Vec<Hash> = AGE_KEYS.iter().map(|k| ssh_ed25519(k).unwrap()).collect();
        verify(policy, &keys, &msg, &text).unwrap();
        let mut accepted = Vec::new();
        for i in 0..text.len() {
            let mut b = text.clone().into_bytes();
            b[i] ^= 1;
            let edited = String::from_utf8(b).unwrap();
            if verify(policy, &keys, &msg, &edited).is_ok() {
                accepted.push(i);
            }
        }
        assert!(accepted.is_empty(), "flips accepted at {accepted:?}");
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

        /// Replacing, deleting or inserting one byte breaks the proof, unless it only changed the
        /// case of a letter, which hex allows and which nothing else in a proof has.
        #[test]
        fn edited_proofs_never_verify(pos in 0usize..4096, byte in 0u8..128, op in 0u8..3) {
            let (msg, text) = tight();
            let mut b = text.clone().into_bytes();
            let pos = pos % b.len();
            match op {
                0 => {
                    proptest::prop_assume!(!b[pos].eq_ignore_ascii_case(&byte));
                    b[pos] = byte;
                }
                1 => {
                    b.remove(pos);
                }
                _ => b.insert(pos, byte),
            }
            let edited = String::from_utf8(b).unwrap();
            let keys: Vec<Hash> = AGE_KEYS.iter().map(|k| ssh_ed25519(k).unwrap()).collect();
            let policy = keys::policy(GENERIC).unwrap();
            proptest::prop_assert!(verify(policy, &keys, &msg, &edited).is_err());
        }

        #[test]
        fn arbitrary_text_is_refused_without_a_panic(text in "\\PC*") {
            let policy = keys::policy(GENERIC).unwrap();
            proptest::prop_assert!(verify(policy, &[], &[0; 32], &text).is_err());
            let _ = Policy::parse(&text);
        }
    }

    #[test]
    fn upper_case_hex_is_the_same_proof() {
        let (_, msg, _, _, text) = FIXTURES[2];
        let keys: Vec<Hash> = AGE_KEYS.iter().map(|k| ssh_ed25519(k).unwrap()).collect();
        let upper: String = text
            .lines()
            .map(|l| match l.split_once('=') {
                Some((k, v)) => format!("{k}={}\n", v.to_ascii_uppercase()),
                None => "\n".into(),
            })
            .collect();
        assert_ne!(upper, text);
        verify(
            keys::policy(GENERIC).unwrap(),
            &keys,
            &unhex(msg).unwrap(),
            &upper,
        )
        .unwrap();
    }

    #[test]
    fn inclusion_paths_for_every_shape() {
        for size in 1..=70 {
            let leaves: Vec<Hash> = (0..size).map(filler).collect();
            let root = mth(&leaves);
            let n = u64::try_from(size).unwrap();
            for (i, leaf) in leaves.iter().enumerate() {
                let index = u64::try_from(i).unwrap();
                let p = path(i, &leaves);
                let at = format!("size {size}, index {i}");
                assert!(included(*leaf, index, n, &root, &p), "{at}");
                assert!(!included(*leaf, index, n, &flip(root, 3), &p), "{at}: root");
                assert!(!included(*leaf, n, n, &root, &p), "{at}: index = size");
                let mut long = p.clone();
                long.push(root);
                assert!(!included(*leaf, index, n, &root, &long), "{at}: long");
                if let Some(last) = p.len().checked_sub(1) {
                    assert!(!included(*leaf, index, n, &root, &p[..last]), "{at}: short");
                    for j in 0..p.len() {
                        let mut bad = p.clone();
                        bad[j] = flip(bad[j], 0);
                        assert!(!included(*leaf, index, n, &root, &bad), "{at}: node {j}");
                    }
                }
                for other in [i.wrapping_sub(1), i + 1] {
                    if other < size {
                        let o = u64::try_from(other).unwrap();
                        assert!(!included(*leaf, o, n, &root, &p), "{at}: as {other}");
                    }
                }
            }
        }
        // The shape of the real log, near its end where paths are uneven. The last leaf has one
        // sibling per other set bit of 7605 (0b1_1101_1011_0101).
        let leaves: Vec<Hash> = (0..7605).map(filler).collect();
        let root = mth(&leaves);
        for (i, len) in [(0, 13), (7599, 11), (7601, 10), (7604, 8)] {
            let p = path(i, &leaves);
            assert_eq!(p.len(), len, "{i}");
            assert!(
                included(leaves[i], i.try_into().unwrap(), 7605, &root, &p),
                "{i}"
            );
        }
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "one table of cases")]
    fn policy_syntax() {
        let log = TestLog::new();
        let w = |i: usize| hex(&log.witnesses[i].public());
        let l = hex(&log.log.public());
        let cases = [
            (
                "unknown keyword",
                format!("logs {l}\nquorum none\n"),
                "unknown keyword",
            ),
            (
                "forward reference",
                format!("group g any w9\nwitness w9 {}\nquorum g\n", w(0)),
                "not defined",
            ),
            (
                "no quorum",
                format!("log {l}\nwitness a {}\n", w(0)),
                "no quorum",
            ),
            (
                "duplicate name",
                format!("witness a {}\nwitness a {}\nquorum a\n", w(0), w(1)),
                "defined twice",
            ),
            (
                "group named like a witness",
                format!("witness a {}\ngroup a any a\nquorum a\n", w(0)),
                "defined twice",
            ),
            (
                "duplicate log",
                format!(
                    "log {l}\nlog {}\nwitness a {}\nquorum a\n",
                    l.to_uppercase(),
                    w(0)
                ),
                "listed twice",
            ),
            (
                "duplicate witness key",
                format!("witness a {}\nwitness b {}\nquorum a\n", w(0), w(0)),
                "listed twice",
            ),
            (
                "member of two groups",
                format!(
                    "witness a {}\ngroup g any a\ngroup h any a\nquorum h\n",
                    w(0)
                ),
                "member twice",
            ),
            (
                "member twice in a group",
                format!(
                    "witness a {}\nwitness b {}\ngroup g 2 a a b\nquorum g\n",
                    w(0),
                    w(1)
                ),
                "member twice",
            ),
            (
                "threshold 0",
                format!("witness a {}\ngroup g 0 a\nquorum g\n", w(0)),
                "threshold",
            ),
            (
                "threshold above n",
                format!("witness a {}\ngroup g 2 a\nquorum g\n", w(0)),
                "threshold",
            ),
            (
                "threshold not a number",
                format!("witness a {}\ngroup g most a\nquorum g\n", w(0)),
                "threshold",
            ),
            (
                "group without members",
                "group g any\nquorum g\n".into(),
                "wrong number of fields",
            ),
            (
                "two quorums",
                format!("witness a {}\nquorum a\nquorum a\n", w(0)),
                "second quorum",
            ),
            ("quorum none", format!("log {l}\nquorum none\n"), "\"none\""),
            (
                "a witness named none",
                format!("witness none {}\nquorum none\n", w(0)),
                "reserved",
            ),
            (
                "short key",
                format!("log {}\nquorum none\n", &l[1..]),
                "log key",
            ),
            (
                "key with a sign",
                format!("log +{}\nquorum none\n", &l[1..]),
                "log key",
            ),
            (
                "control character",
                format!("log {l}\x01\nquorum none\n"),
                "control character",
            ),
            ("log without key", "log\n".into(), "wrong number of fields"),
            (
                "quorum of two",
                format!("witness a {}\nwitness b {}\nquorum a b\n", w(0), w(1)),
                "wrong number of fields",
            ),
            (
                "witness with too many fields",
                format!("witness a {} https://w x\n", w(0)),
                "wrong number of fields",
            ),
        ];
        for (name, text, want) in cases {
            let err = format!("{:#}", Policy::parse(&text).unwrap_err());
            assert!(err.contains(want), "{name}: {err}");
        }
        let ok = format!(
            "# comment\n  #indented comment\n\nlog\t{l}\n  witness a {} https://w\nwitness b\t{}\n\
             group g any a\ngroup h all g b\t\nquorum h\n",
            w(0).to_uppercase(),
            w(1)
        );
        let p = Policy::parse(&ok).unwrap();
        assert_eq!(
            (p.logs.len(), p.witnesses.len(), p.quorum),
            (1, 2, Member::Group(1))
        );
        assert_eq!(p.witnesses[0].1, log.witnesses[0].public());
        for (ok, met) in [
            ([true, true], true),
            ([true, false], false),
            ([false, true], false),
        ] {
            assert_eq!(p.met(&ok), met, "{ok:?}");
        }
    }

    /// sigsum-verify's verdict: exit status zero.
    fn sigsum_verify(dir: &Path, c: &Case) -> bool {
        let (policy, keys, proof) = (dir.join("policy"), dir.join("keys.pub"), dir.join("proof"));
        std::fs::write(&policy, &c.policy).unwrap();
        std::fs::write(
            &keys,
            c.keys.iter().flat_map(|k| [k, "\n"]).collect::<String>(),
        )
        .unwrap();
        std::fs::write(&proof, &c.proof).unwrap();
        let mut child = Command::new("sigsum-verify")
            .arg("--raw-hash")
            .arg("-k")
            .arg(&keys)
            .arg("-p")
            .arg(&policy)
            .arg(&proof)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&c.msg).unwrap();
        child.wait().unwrap().success()
    }

    #[test]
    fn same_verdicts_as_sigsum_verify() {
        if Command::new("sigsum-verify")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_err()
        {
            eprintln!("skipped: no sigsum-verify on PATH");
            return;
        }
        let tmp = TempDir::new();
        let mut diffs = Vec::new();
        for c in real_cases().into_iter().chain(synthetic_cases()) {
            let theirs = sigsum_verify(tmp.path(), &c);
            let ours = c.run();
            if ours.is_ok() != theirs {
                diffs.push(format!("{}: sigsum-verify {theirs}, ours {ours:?}", c.name));
            }
        }
        assert!(diffs.is_empty(), "{diffs:#?}");
    }
}
