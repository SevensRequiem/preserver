use age::armor::ArmoredReader;
use age::secrecy::{ExposeSecret, SecretString};
use age::stream::{StreamReader, StreamWriter};
use age::{Decryptor, Encryptor, Identity, IdentityFile, Recipient, scrypt, x25519};
use anyhow::{Context, Result, anyhow, bail};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::Path;

pub(crate) type Identities = Vec<Box<dyn Identity + Send + Sync>>;

/// 18 is age's own default for passphrase files; 22 is the most `unlock` accepts when reading.
const SCRYPT_WORK_FACTOR: u8 = 18;
const SCRYPT_MAX_WORK_FACTOR: u8 = 22;

/// Reads `recipient.txt`: one `age1…` key per line, `#` comments allowed.
pub(crate) fn read_recipients(file: &Path) -> Result<Vec<x25519::Recipient>> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("{}: run 'preserver init' first", file.display()))?;
    let recipients = parse_recipients(&text).map_err(|e| anyhow!("{}: {e}", file.display()))?;
    if recipients.is_empty() {
        bail!("{} is empty: run 'preserver init' first", file.display());
    }
    Ok(recipients)
}

fn parse_recipients(text: &str) -> Result<Vec<x25519::Recipient>, &'static str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::parse)
        .collect()
}

/// Wraps `out` so that what is written comes out encrypted. The caller must `finish()` the writer.
pub(crate) fn encrypt<W: Write>(
    recipients: &[x25519::Recipient],
    out: W,
) -> Result<StreamWriter<W>> {
    Ok(
        Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn Recipient))?
            .wrap_output(out)?,
    )
}

pub(crate) fn decrypt<R: Read>(identities: &Identities, input: R) -> Result<StreamReader<R>> {
    Ok(Decryptor::new(input)?.decrypt(identities.iter().map(|i| i.as_ref() as &dyn Identity))?)
}

/// What keeps the keys in an `identity.age` from whoever finds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lock {
    /// A passphrase, as it must be.
    Passphrase,
    /// A passphrase, but in ASCII armor (`age -p -a`), which `unlock` does not read.
    Armored,
    /// None: anything but an age file only a passphrase opens.
    Open,
}

pub(crate) fn lock_of(data: &[u8]) -> Lock {
    if Decryptor::new(data).is_ok_and(|d| d.is_scrypt()) {
        Lock::Passphrase
    } else if Decryptor::new(ArmoredReader::new(data)).is_ok_and(|d| d.is_scrypt()) {
        Lock::Armored
    } else {
        Lock::Open
    }
}

/// The keys a `recipient.txt` names, `None` when it is not one.
fn named_keys(recipient: &[u8]) -> Option<BTreeSet<String>> {
    let keys = parse_recipients(std::str::from_utf8(recipient).ok()?).ok()?;
    Some(keys.iter().map(ToString::to_string).collect())
}

/// Whether two `recipient.txt` name the same keys, and at least one.
pub(crate) fn same_recipients(a: &[u8], b: &[u8]) -> bool {
    named_keys(a).is_some_and(|k| !k.is_empty() && named_keys(b) == Some(k))
}

/// Whether `data` is an age file, whatever opens it.
pub(crate) fn is_age_file(data: &[u8]) -> bool {
    Decryptor::new(data).is_ok() || Decryptor::new(ArmoredReader::new(data)).is_ok()
}

/// Whether `recipient`, the text of a `recipient.txt`, names every key that stands in clear in
/// `data`: so also when there is none. Only X25519 keys count, since archives are encrypted to no
/// other kind.
pub(crate) fn names_clear_keys(recipient: &[u8], data: &[u8]) -> bool {
    let text = String::from_utf8_lossy(data);
    let mut clear = text
        .lines()
        .filter_map(|l| l.trim().parse::<x25519::Identity>().ok())
        .peekable();
    if clear.peek().is_none() {
        return true;
    }
    let named = named_keys(recipient).unwrap_or_default();
    clear.all(|k| named.contains(&k.to_public().to_string()))
}

/// Opens a passphrase-locked `identity.age` and returns the keys inside.
pub(crate) fn unlock(locked: &[u8], passphrase: SecretString) -> Result<Identities> {
    let mut key = scrypt::Identity::new(passphrase);
    key.set_max_work_factor(SCRYPT_MAX_WORK_FACTOR);
    let mut text = String::new();
    Decryptor::new_buffered(locked)?
        .decrypt(std::iter::once(&key as &dyn Identity))
        .context("wrong passphrase, or not a passphrase-locked age file")?
        .read_to_string(&mut text)?;
    let text = SecretString::from(text);
    Ok(IdentityFile::from_buffer(text.expose_secret().as_bytes())?.into_identities()?)
}

/// Opens a locked identity file to prove the passphrase fits, and returns the `recipient.txt`
/// text for the keys inside.
pub(crate) fn recipients_of(locked: &[u8], passphrase: SecretString) -> Result<String> {
    let mut key = scrypt::Identity::new(passphrase);
    key.set_max_work_factor(SCRYPT_MAX_WORK_FACTOR);
    let mut text = String::new();
    Decryptor::new_buffered(locked)?
        .decrypt(std::iter::once(&key as &dyn Identity))
        .context("wrong passphrase, or not a passphrase-locked age file")?
        .read_to_string(&mut text)?;
    let text = SecretString::from(text);
    let mut out = Vec::new();
    IdentityFile::from_buffer(text.expose_secret().as_bytes())?
        .write_recipients_file(&mut out)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(String::from_utf8(out)?)
}

/// Generates a key pair and returns the passphrase-locked identity file and the public recipient.
/// The secret key only ever leaves this function encrypted.
pub(crate) fn generate(passphrase: SecretString) -> Result<(Vec<u8>, String)> {
    let identity = x25519::Identity::generate();
    let public = identity.to_public().to_string();
    let mut lock = scrypt::Recipient::new(passphrase);
    lock.set_work_factor(SCRYPT_WORK_FACTOR);
    let mut out = Encryptor::with_recipients(std::iter::once(&lock as &dyn Recipient))?
        .wrap_output(Vec::new())?;
    // The layout age-keygen writes, so `age -d identity.age` yields a usable key file.
    write!(
        out,
        "# created: {}\n# public key: {public}\n",
        jiff::Timestamp::now()
    )?;
    out.write_all(identity.to_string().expose_secret().as_bytes())?;
    out.write_all(b"\n")?;
    Ok((out.finish()?, public))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;
    use std::process::{Command, Stdio};

    fn secret(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn generated_identity_round_trips() {
        let (locked, public) = generate(secret("correct horse")).unwrap();
        let header = String::from_utf8_lossy(&locked[..locked.len().min(120)]).into_owned();
        assert!(
            header.starts_with("age-encryption.org/v1\n-> scrypt "),
            "{header}"
        );
        assert!(
            header.lines().nth(1).unwrap().ends_with(" 18"),
            "work factor: {header}"
        );

        let tmp = TempDir::new();
        let file = tmp.path().join("recipient.txt");
        std::fs::write(&file, format!("# backup key\n{public}\n")).unwrap();
        let recipients = read_recipients(&file).unwrap();

        let mut w = encrypt(&recipients, Vec::new()).unwrap();
        w.write_all(b"payload").unwrap();
        let sealed = w.finish().unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"payload"));

        let ids = unlock(&locked, secret("correct horse")).unwrap();
        let mut plain = Vec::new();
        decrypt(&ids, &sealed[..])
            .unwrap()
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, b"payload");
    }

    #[test]
    fn only_a_passphrase_file_counts_as_locked() {
        let sealed = crate::testutil::locked("AGE-SECRET-KEY-1QQQQ");
        assert_eq!(lock_of(&sealed), Lock::Passphrase);
        assert_eq!(lock_of(&sealed[..sealed.len() / 4]), Lock::Open, "cut off");
        let to = x25519::Identity::generate().to_public();
        let for_a_key = encrypt(&[to], Vec::new()).unwrap().finish().unwrap();
        assert_eq!(lock_of(&for_a_key), Lock::Open);
        assert_eq!(lock_of(b"AGE-SECRET-KEY-1QQQQ"), Lock::Open);
        assert_eq!(lock_of(b""), Lock::Open);

        // Armor hides neither what is locked nor what is not.
        let armored = crate::testutil::armored(&sealed);
        assert!(armored.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----"));
        assert_eq!(lock_of(&armored), Lock::Armored);
        assert_eq!(lock_of(&armored[..60]), Lock::Open, "cut off");
        let for_a_key = crate::testutil::armored(&for_a_key);
        assert_eq!(lock_of(&for_a_key), Lock::Open);
    }

    #[test]
    fn recipients_are_the_same_by_the_keys_they_name() {
        let [a, b] = [0, 1].map(|_| x25519::Identity::generate().to_public().to_string());
        let same = |x: &str, y: &str| same_recipients(x.as_bytes(), y.as_bytes());
        assert!(same(&a, &format!("# public key\r\n{a}\r\n")));
        assert!(same(&format!("{a}\n{b}\n"), &format!("{b}\n{a}\n")));
        assert!(!same(&a, &b));
        assert!(!same(&a, &format!("{a}\n{b}\n")));
        for nothing in ["", "# none\n", "age1x"] {
            assert!(!same(nothing, nothing), "{nothing:?}");
            assert!(!same(&a, nothing) && !same(nothing, &a), "{nothing:?}");
        }
    }

    #[test]
    fn a_recipient_names_the_keys_in_clear_or_not() {
        let [a, b] = [0, 1].map(|_| x25519::Identity::generate());
        let public = |id: &x25519::Identity| id.to_public().to_string();
        let line = |id: &x25519::Identity| id.to_string().expose_secret().to_string();
        let one = format!("# created: now\r\n{}\r\n", line(&a));
        let two = format!("{one}AGE-PLUGIN-X-1QQQQ\n{}\n", line(&b));
        let both = format!("{}\n{}\n", public(&b), public(&a));
        for (recipient, data, want) in [
            (public(&a), &one, true),
            (both.clone(), &one, true),
            (both, &two, true),
            (public(&a), &two, false),
            (public(&b), &one, false),
            (String::new(), &one, false),
            ("age1x".into(), &one, false),
            (String::new(), &"AGE-SECRET-KEY-1QQQQ".into(), true),
            (String::new(), &String::new(), true),
        ] {
            let got = names_clear_keys(recipient.as_bytes(), data.as_bytes());
            assert_eq!(got, want, "{recipient:?}");
        }
    }

    #[test]
    fn an_age_file_is_one_whatever_opens_it() {
        let to = x25519::Identity::generate().to_public();
        let for_a_key = encrypt(&[to], Vec::new()).unwrap().finish().unwrap();
        for sealed in [for_a_key, crate::testutil::locked("key")] {
            assert!(is_age_file(&sealed));
            assert!(is_age_file(&crate::testutil::armored(&sealed)));
        }
        assert!(!is_age_file(b"AGE-SECRET-KEY-1QQQQ") && !is_age_file(b""));
    }

    #[test]
    fn recipients_come_from_the_locked_identity() {
        let (locked, public) = generate(secret("pw")).unwrap();
        assert_eq!(
            recipients_of(&locked, secret("pw")).unwrap(),
            format!("{public}\n")
        );
        assert!(recipients_of(&locked, secret("nope")).is_err());
    }

    #[test]
    fn wrong_passphrase_and_wrong_key_fail() {
        let (locked, public) = generate(secret("right")).unwrap();
        assert!(unlock(&locked, secret("wrong")).is_err());
        assert!(unlock(b"not an age file", secret("right")).is_err());

        let recipient: x25519::Recipient = public.parse().unwrap();
        let mut w = encrypt(&[recipient], Vec::new()).unwrap();
        w.write_all(b"payload").unwrap();
        let sealed = w.finish().unwrap();
        let other: Identities = vec![Box::new(x25519::Identity::generate())];
        assert!(decrypt(&other, &sealed[..]).is_err());
    }

    #[test]
    fn truncated_ciphertext_fails() {
        let id = x25519::Identity::generate();
        let mut w = encrypt(&[id.to_public()], Vec::new()).unwrap();
        w.write_all(&vec![7u8; 100_000]).unwrap();
        let sealed = w.finish().unwrap();
        let ids: Identities = vec![Box::new(id)];
        let mut plain = Vec::new();
        let cut = &sealed[..sealed.len() - 10];
        assert!(decrypt(&ids, cut).unwrap().read_to_end(&mut plain).is_err());
    }

    #[test]
    fn recipient_file_rejects_junk() {
        let tmp = TempDir::new();
        let file = tmp.path().join("recipient.txt");
        assert!(read_recipients(&file).is_err(), "absent");
        for (name, text) in [
            ("empty", ""),
            ("comment only", "# nothing\n"),
            ("not a key", "age1notakey\n"),
        ] {
            std::fs::write(&file, text).unwrap();
            assert!(read_recipients(&file).is_err(), "{name}");
        }
    }

    #[test]
    fn interoperates_with_the_age_cli() {
        const AGE: &str = "/usr/bin/age";
        if !Path::new(AGE).exists() {
            eprintln!("skipped: {AGE} is not installed");
            return;
        }
        let tmp = TempDir::new();
        let id = x25519::Identity::generate();
        let key = tmp.path().join("key.txt");
        std::fs::write(&key, format!("{}\n", id.to_string().expose_secret())).unwrap();

        let ours = tmp.path().join("ours.age");
        let mut w = encrypt(&[id.to_public()], std::fs::File::create(&ours).unwrap()).unwrap();
        w.write_all(b"from preserver").unwrap();
        w.finish().unwrap();
        let out = Command::new(AGE)
            .arg("-d")
            .arg("-i")
            .arg(&key)
            .arg("--")
            .arg(&ours)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.stdout, b"from preserver");

        let plain_file = tmp.path().join("plain");
        std::fs::write(&plain_file, "from the cli").unwrap();
        let theirs = tmp.path().join("theirs.age");
        let status = Command::new(AGE)
            .args(["-r", &id.to_public().to_string(), "-o"])
            .arg(&theirs)
            .arg("--")
            .arg(&plain_file)
            .status()
            .unwrap();
        assert!(status.success());
        let ids: Identities = vec![Box::new(id)];
        let mut plain = String::new();
        decrypt(&ids, std::fs::File::open(&theirs).unwrap())
            .unwrap()
            .read_to_string(&mut plain)
            .unwrap();
        assert_eq!(plain, "from the cli");
    }
}
