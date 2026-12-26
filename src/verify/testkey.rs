//! Throwaway `OpenPGP` keys made by rpgp for the tests: no gpg, no agent, no fixtures to rot.

use pgp::composed::{
    CleartextSignedMessage, DetachedSignature, KeyType, SecretKeyParamsBuilder, SignedKeyDetails,
    SignedPublicKey, SignedPublicSubKey, SignedSecretKey, SubkeyParamsBuilder,
};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    KeyFlags, PubKeyInner, PublicKey, PublicSubkey, Signature, SignatureConfig, SignatureType,
    Subpacket, SubpacketData,
};
use pgp::ser::Serialize;
use pgp::types::{Duration, KeyDetails, Password, Tag, Timestamp};
use rsa::rand_core::OsRng;

pub(crate) struct TestKey {
    pub secret: SignedSecretKey,
}

fn now() -> u32 {
    Timestamp::now().as_secs()
}

/// The hashed and unhashed subpackets of a signature by `key`.
fn subpackets(key: &impl KeyDetails, created: Timestamp) -> (Vec<Subpacket>, Vec<Subpacket>) {
    (
        vec![
            Subpacket::regular(SubpacketData::SignatureCreationTime(created)).unwrap(),
            Subpacket::regular(SubpacketData::IssuerFingerprint(key.fingerprint())).unwrap(),
        ],
        vec![Subpacket::regular(SubpacketData::IssuerKeyId(key.legacy_key_id())).unwrap()],
    )
}

/// The packet body of `key`, for a primary key or a subkey.
fn inner(key: &impl KeyDetails) -> PubKeyInner {
    let params = key.public_params().clone();
    PubKeyInner::new(
        key.version(),
        key.algorithm(),
        key.created_at(),
        None,
        params,
    )
    .unwrap()
}

impl TestKey {
    /// A primary key that signs, created `age` seconds ago; `subkey` adds a signing subkey.
    pub(crate) fn make(age: u32, subkey: bool) -> Self {
        Self::of(KeyType::Ed25519Legacy, age, subkey)
    }

    pub(crate) fn of(typ: KeyType, age: u32, subkey: bool) -> Self {
        let created = Timestamp::from_secs(now() - age);
        let mut b = SecretKeyParamsBuilder::default();
        b.key_type(typ.clone())
            .can_sign(true)
            .can_certify(true)
            .created_at(created)
            .primary_user_id("Test Key <test@example.invalid>".into());
        if subkey {
            b.subkey(
                SubkeyParamsBuilder::default()
                    .key_type(typ)
                    .can_sign(true)
                    .created_at(created)
                    .build()
                    .unwrap(),
            );
        }
        Self {
            secret: b.build().unwrap().generate(OsRng).unwrap(),
        }
    }

    pub(crate) fn new() -> Self {
        Self::make(3600, false)
    }

    /// The public key as a binary keyring.
    pub(crate) fn public(&self) -> Vec<u8> {
        self.secret.to_public_key().to_bytes().unwrap()
    }

    pub(crate) fn armored(&self) -> String {
        self.secret
            .to_public_key()
            .to_armored_string(pgp::composed::ArmorOptions::default())
            .unwrap()
    }

    pub(crate) fn fingerprint(&self) -> String {
        format!("{:X}", self.secret.primary_key.fingerprint())
    }

    pub(crate) fn subkey_fingerprint(&self) -> String {
        format!("{:X}", self.secret.secret_subkeys[0].key.fingerprint())
    }

    /// A binary detached signature by the primary key, dated like the key: a signature carries
    /// its second, and the same bytes signed again a second later would be another file.
    pub(crate) fn sign(&self, data: &[u8]) -> Vec<u8> {
        let created = self.secret.primary_key.created_at();
        self.sign_at(data, created.as_secs(), None)
    }

    pub(crate) fn sign_armored(&self, data: &[u8]) -> String {
        DetachedSignature::sign_binary_data(
            OsRng,
            &self.secret.primary_key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            data,
        )
        .unwrap()
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .unwrap()
    }

    pub(crate) fn sign_with_subkey(&self, data: &[u8]) -> Vec<u8> {
        DetachedSignature::sign_binary_data(
            OsRng,
            &self.secret.secret_subkeys[0].key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            data,
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }

    pub(crate) fn clearsign(&self, text: &str) -> String {
        CleartextSignedMessage::sign(OsRng, text, &self.secret.primary_key, &Password::empty())
            .unwrap()
            .to_armored_string(pgp::composed::ArmorOptions::default())
            .unwrap()
    }

    pub(crate) fn clearsign_subkey(&self, text: &str) -> String {
        CleartextSignedMessage::sign(
            OsRng,
            text,
            &self.secret.secret_subkeys[0].key,
            &Password::empty(),
        )
        .unwrap()
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .unwrap()
    }

    /// One clearsigned text with a signature per entry: made by `.0`'s primary key, claiming to
    /// be from `.1` (by fingerprint and key id, or by key id alone when `.2` is false).
    pub(crate) fn clearsign_many(text: &str, parts: &[(&TestKey, &TestKey, bool)]) -> String {
        CleartextSignedMessage::new_many(text, |normalized| {
            Ok(parts
                .iter()
                .map(|(signer, claimed, with_fp)| {
                    let key = &signer.secret.primary_key;
                    let mut cfg =
                        SignatureConfig::from_key(OsRng, key, SignatureType::Text).unwrap();
                    let (mut hashed, unhashed) = claimed.subpackets(Timestamp::from_secs(now()));
                    if !with_fp {
                        hashed.pop();
                    }
                    (cfg.hashed_subpackets, cfg.unhashed_subpackets) = (hashed, unhashed);
                    cfg.sign(key, &Password::empty(), normalized.as_bytes())
                        .unwrap()
                })
                .collect())
        })
        .unwrap()
        .to_armored_string(pgp::composed::ArmorOptions::default())
        .unwrap()
    }

    fn subpackets(&self, created: Timestamp) -> (Vec<Subpacket>, Vec<Subpacket>) {
        subpackets(&self.secret.primary_key, created)
    }

    /// Replaces the user id's self-signature with one that ends the key's life `life` seconds
    /// after its creation.
    pub(crate) fn expire_after(&mut self, life: u32) {
        let key = &self.secret.primary_key;
        let mut cfg = SignatureConfig::from_key(OsRng, key, SignatureType::CertPositive).unwrap();
        let (mut hashed, unhashed) = self.subpackets(key.created_at());
        let mut flags = KeyFlags::default();
        flags.set_sign(true);
        flags.set_certify(true);
        hashed.push(Subpacket::regular(SubpacketData::KeyFlags(flags)).unwrap());
        hashed.push(
            Subpacket::regular(SubpacketData::KeyExpirationTime(Duration::from_secs(life)))
                .unwrap(),
        );
        cfg.hashed_subpackets = hashed;
        cfg.unhashed_subpackets = unhashed;
        let sig = cfg
            .sign_certification(
                key,
                key.public_key(),
                &Password::empty(),
                Tag::UserId,
                &self.secret.details.users[0].id,
            )
            .unwrap();
        self.secret.details.users[0].signatures = vec![sig];
    }

    /// Adds the owner's revocation of the whole key.
    pub(crate) fn revoke(&mut self) {
        let key = &self.secret.primary_key;
        let mut cfg = SignatureConfig::from_key(OsRng, key, SignatureType::KeyRevocation).unwrap();
        (cfg.hashed_subpackets, cfg.unhashed_subpackets) = self.subpackets(Timestamp::now());
        let sig = cfg
            .sign_key(key, &Password::empty(), key.public_key())
            .unwrap();
        self.secret.details.revocation_signatures.push(sig);
    }

    /// The public key with, on its subkey, a revocation that `by` made.
    pub(crate) fn public_with_subkey_revoked_by(&self, by: &TestKey) -> Vec<u8> {
        let mut public = self.secret.to_public_key();
        let sub = &mut public.public_subkeys[0];
        sub.signatures.push(by.revoke_subkey(&sub.key));
        public.to_bytes().unwrap()
    }

    /// The primary key's packet as a subkey, with a revocation that `by` made.
    pub(crate) fn primary_as_subkey_revoked_by(&self, by: &TestKey) -> Vec<SignedPublicSubKey> {
        let key = PublicSubkey::from_inner(inner(&self.secret.primary_key)).unwrap();
        let sig = by.revoke_subkey(&key);
        vec![SignedPublicSubKey::new(key, vec![sig])]
    }

    /// The subkey as a primary key of its own, which revoked itself.
    pub(crate) fn subkey_as_revoked_primary(&self) -> Vec<u8> {
        let sub = &self.secret.secret_subkeys[0].key;
        let key = PublicKey::from_inner(inner(sub)).unwrap();
        let mut cfg = SignatureConfig::from_key(OsRng, sub, SignatureType::KeyRevocation).unwrap();
        (cfg.hashed_subpackets, cfg.unhashed_subpackets) = subpackets(sub, Timestamp::now());
        let sig = cfg.sign_key(sub, &Password::empty(), &key).unwrap();
        let details = SignedKeyDetails::new(vec![sig], vec![], vec![], vec![]);
        SignedPublicKey::new(key, details, vec![])
            .to_bytes()
            .unwrap()
    }

    /// The public key with these signatures, and no others, on its subkey.
    pub(crate) fn public_bound_by(&self, signatures: Vec<Signature>) -> Vec<u8> {
        let mut public = self.secret.to_public_key();
        public.public_subkeys[0].signatures = signatures;
        public.to_bytes().unwrap()
    }

    /// A binding of the subkey made at `created`, for signing or else for encryption. It expires
    /// after `life` seconds and holds the subkey's own signature made at `back`.
    pub(crate) fn bind(
        &self,
        hash: HashAlgorithm,
        created: u32,
        sign: bool,
        life: Option<u32>,
        back: Option<u32>,
    ) -> Signature {
        let key = &self.secret.primary_key;
        let sub = &self.secret.secret_subkeys[0].key;
        let pw = Password::empty();
        let mut flags = KeyFlags::default();
        flags.set_sign(sign);
        flags.set_encrypt_comms(!sign);
        let mut cfg = SignatureConfig::from_key(OsRng, key, SignatureType::SubkeyBinding).unwrap();
        cfg.hash_alg = hash;
        (cfg.hashed_subpackets, cfg.unhashed_subpackets) =
            self.subpackets(Timestamp::from_secs(created));
        let mut add = |data| {
            cfg.hashed_subpackets
                .push(Subpacket::regular(data).unwrap());
        };
        add(SubpacketData::KeyFlags(flags));
        if let Some(l) = life {
            let life = Duration::from_secs(l);
            add(SubpacketData::SignatureExpirationTime(life));
        }
        if let Some(at) = back {
            let mut cfg = SignatureConfig::from_key(OsRng, sub, SignatureType::KeyBinding).unwrap();
            (cfg.hashed_subpackets, cfg.unhashed_subpackets) =
                subpackets(sub, Timestamp::from_secs(at));
            let sig = cfg
                .sign_primary_key_binding(sub, sub.public_key(), &pw, key.public_key())
                .unwrap();
            add(SubpacketData::EmbeddedSignature(Box::new(sig)));
        }
        cfg.sign_subkey_binding(key, key.public_key(), &pw, sub.public_key())
            .unwrap()
    }

    /// The owner's revocation of the subkey.
    pub(crate) fn revoke_own_subkey(&self) -> Signature {
        self.revoke_subkey(self.secret.secret_subkeys[0].key.public_key())
    }

    fn revoke_subkey(&self, sub: &PublicSubkey) -> Signature {
        let key = &self.secret.primary_key;
        let typ = SignatureType::SubkeyRevocation;
        let mut cfg = SignatureConfig::from_key(OsRng, key, typ).unwrap();
        (cfg.hashed_subpackets, cfg.unhashed_subpackets) = self.subpackets(Timestamp::now());
        cfg.sign_subkey_binding(key, key.public_key(), &Password::empty(), sub)
            .unwrap()
    }

    /// A detached signature with the given creation time and, when `life` is set, an expiry
    /// that many seconds later.
    pub(crate) fn sign_at(&self, data: &[u8], created: u32, life: Option<u32>) -> Vec<u8> {
        let key = &self.secret.primary_key;
        let (mut hashed, unhashed) = self.subpackets(Timestamp::from_secs(created));
        if let Some(l) = life {
            hashed.push(
                Subpacket::regular(SubpacketData::SignatureExpirationTime(Duration::from_secs(
                    l,
                )))
                .unwrap(),
            );
        }
        DetachedSignature::sign_binary_data_with_subpackets(
            OsRng,
            key,
            &Password::empty(),
            HashAlgorithm::Sha256,
            data,
            pgp::composed::SubpacketConfig::UserDefined { hashed, unhashed },
        )
        .unwrap()
        .to_bytes()
        .unwrap()
    }
}
