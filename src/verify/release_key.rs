//! One-time setup for signed releases (`examples/release-key.rs`): the GitHub environment
//! `release` with its protection, the release seed in it, the seed's encrypted backup and the
//! public key in `keys/release/`.
//!
//! The seed can never be read back from GitHub, so files beside the backup say how far it got:
//! - `release-key.pending.pub`: the public key of the seed in `release-key.age`, written before
//!   that seed is sent. It is sent only while the environment holds no secret, so none found means
//!   it went nowhere and may be dropped.
//! - `release-key.pub`: GitHub confirmed the secret. From here the seed is never replaced.
//!
//! A secret found beside either may still be another machine's, set since. So the SHA-256 of the
//! public key goes into a variable of the environment before its seed is sent, and only a secret
//! whose variable names the key here is taken for it.
//!
//! Only after that rename does the public key go into `keys/release/`.

use super::mldsa;
use crate::catalog::Catalog;
use crate::paths::Paths;
use crate::resolve::hex;
use crate::{crypt, platform, status};
use anyhow::{Context, Result, anyhow, bail};
use base64ct::{Base64, Encoding};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

/// The GitHub Actions secret release.yml signs with.
const SECRET: &str = "PRESERVER_RELEASE_KEY";
/// The variable beside it that says which key it is: the SHA-256 of the public key, in hex.
const PUB_SUM: &str = "PRESERVER_RELEASE_KEY_PUB_SHA256";
const ENVIRONMENT: &str = "release";
/// The tags release.yml runs on, as a deployment policy.
const TAGS: &str = "v*";
const PUB_FILE: &str = "preserver-release.mldsa65.pub";
const PUB_LEN: usize = 1952;

/// For `examples/release-key.rs`: protects the environment `release` of the repository the
/// catalog names, puts the key made from `seed` there and writes the public key and its SHA-256
/// pin into `keys_dir`. Asks on the terminal first. Returns the repository.
///
/// # Errors
/// Anything not as it must be, saying what state it left. Running it again goes on from there.
pub fn setup_release_key(keys_dir: &Path, seed: &[u8; 32]) -> Result<String> {
    let paths = Paths::from_env()?;
    let cat = Catalog::embedded()?;
    let repo = cat
        .kit
        .iter()
        .flat_map(|k| &k.sources)
        .find(|s| s.name == "preserver")
        .map(|s| s.repo.clone())
        .context("the catalog has no [kit] preserver source")?;
    let _lock = status::try_lock(&paths.lock_file("release-key"))?
        .context("another release-key run is at work")?;
    let gh = Gh {
        exe: Path::new("gh"),
        repo: &repo,
        say: &|text| println!("{text}"),
    };
    setup(keys_dir, &paths.cfg, &gh, seed, &mut ask)?;
    Ok(repo)
}

fn ask(plan: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        bail!("this asks before it changes anything: run it in a terminal");
    }
    print!("{plan}\nGo on? Type yes: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

/// The files beside the backup, see the module's text, and the identity that opens it.
struct Local {
    identity: PathBuf,
    backup: PathBuf,
    pending: PathBuf,
    sent: PathBuf,
}

enum Step {
    /// A new seed; `drop` says an earlier one that went nowhere is in the way.
    New { drop: bool },
    /// The secret is on GitHub: this is its public key.
    Finish(Vec<u8>),
    /// Only the person can tell which key counts, and may have to send one from its backup: this
    /// says how. It is told only once the environment is protected.
    PutBack(String),
}

fn setup(
    keys_dir: &Path,
    cfg: &Path,
    gh: &Gh,
    seed: &[u8; 32],
    ask: &mut dyn FnMut(&str) -> Result<bool>,
) -> Result<()> {
    let pub_file = keys_dir.join(PUB_FILE);
    if std::fs::metadata(&pub_file).is_ok_and(|m| m.len() > 0) {
        bail!(
            "{} already holds a key, so this setup is done: commit it if it is not yet; replacing it is a key rotation, done by hand",
            pub_file.display()
        );
    }
    let local = Local {
        identity: cfg.join("personal/identity.age"),
        backup: cfg.join("release-key.age"),
        pending: cfg.join("release-key.pending.pub"),
        sent: cfg.join("release-key.pub"),
    };
    if exists(&local.backup) && !exists(&local.pending) && !exists(&local.sent) {
        bail!(
            "{} exists: it may back up the key in use",
            local.backup.display()
        );
    }
    let recipients = crypt::read_recipients(&cfg.join("personal/recipient.txt"))?;

    let state = gh.look().context("nothing was changed")?;
    let others = open_to(&state.policies);
    if !others.is_empty() {
        bail!(
            "nothing was changed: the environment {ENVIRONMENT:?} of {} also lets in {}, and a job there could read the release key. If nothing needs that, remove it at https://github.com/{}/settings/environments and run this again",
            gh.repo,
            others.join(", "),
            gh.repo
        );
    }
    let step = next(&local, &state, gh.repo).context("nothing was changed")?;
    let mut missing = unprotected(state.env.as_ref(), &state.policies, &state.me);
    match state.env.as_ref().map(|e| e.can_admins_bypass) {
        Some(Some(true)) => missing.push("administrators can bypass the approval".into()),
        Some(None) => missing
            .push("GitHub does not say whether administrators can bypass the approval".into()),
        Some(Some(false)) | None => {}
    }
    if let (Step::PutBack(how), true) = (&step, missing.is_empty()) {
        bail!("nothing was changed: {how}");
    }
    if !ask(&plan(gh, &state, &missing, &step, &local, &pub_file))? {
        bail!("not confirmed: nothing was changed");
    }

    let bypass = if missing.is_empty() {
        Some(false)
    } else {
        protect(gh, &state).with_context(|| {
            format!(
                "the environment {ENVIRONMENT:?} of {} may be half set up; no key was made or sent in this run. Run it again",
                gh.repo
            )
        })?
    };
    heed_bypass(gh, bypass, &step, ask)?;
    let public = match step {
        Step::PutBack(how) => {
            gh.still_protected(&state.me, bypass)?;
            bail!("no key was made or sent. {how}");
        }
        Step::Finish(public) => {
            if gh.public_sum()?.as_deref() != Some(&*sum_of(&public)) {
                bail!(
                    "{PUB_SUM} in {} changed meanwhile: no public key was written. Run this again",
                    gh.repo
                );
            }
            public
        }
        Step::New { drop } => {
            // The answer may have taken a while.
            let held = gh.has_secret();
            if held.context("no key was made or sent; run this again")? {
                bail!(
                    "someone set {SECRET} in {} meanwhile: it was not touched, and no key was made. Run this again",
                    gh.repo
                );
            }
            if drop {
                local.discard()?;
            }
            hand_over(gh, &local, &recipients, seed, &state.me, bypass)?
        }
    };
    let done = || -> Result<()> {
        if exists(&local.pending) {
            std::fs::rename(&local.pending, &local.sent)?;
            platform::sync_dir(cfg)?;
        }
        // The pin first: a public key in place means both are.
        let pin = format!("{}\n", sum_of(&public));
        replace(&keys_dir.join(format!("{PUB_FILE}.sha256")), pin.as_bytes())?;
        replace(&pub_file, &public)
    };
    done().with_context(|| {
        format!(
            "the secret is on GitHub and in {}, but writing {} failed; run this again to finish",
            local.backup.display(),
            pub_file.display()
        )
    })
}

/// Asks before a key goes where GitHub does not say that administrators cannot bypass the
/// approval.
fn heed_bypass(
    gh: &Gh,
    bypass: Option<bool>,
    step: &Step,
    ask: &mut dyn FnMut(&str) -> Result<bool>,
) -> Result<()> {
    let what = match bypass {
        Some(false) => return Ok(()),
        Some(true) => format!(
            "GitHub says administrators can still bypass the approval of the environment {ENVIRONMENT:?}, though it was told no: an administrator's token could run a job there, and read the release key, without asking you."
        ),
        None => format!(
            "GitHub did not report whether administrators can bypass the approval of the environment {ENVIRONMENT:?}, though it was told they must not."
        ),
    };
    let note = format!(
        "{what} The switch is \"Allow administrators to bypass configured protection rules\", at https://github.com/{}/settings/environments, under {ENVIRONMENT:?}: it must be off.",
        gh.repo
    );
    // Finishing sends nothing.
    if matches!(step, Step::Finish(_)) {
        (gh.say)(&note);
        return Ok(());
    }
    if !ask(&format!(
        "{note}\nThis run has sent no key yet. Go on even so?"
    ))? {
        bail!(
            "not confirmed: no key was made or sent. The environment is set up but for that switch: see that it is off and run this again"
        );
    }
    Ok(())
}

fn exists(file: &Path) -> bool {
    std::fs::symlink_metadata(file).is_ok()
}

fn replace(file: &Path, data: &[u8]) -> Result<()> {
    let mut tmp = file.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut f = File::create(&tmp).with_context(|| tmp.display().to_string())?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, file).with_context(|| file.display().to_string())
}

fn sum_of(public: &[u8]) -> String {
    hex(&Sha256::digest(public))
}

/// What there is to do, given the files here, whether the environment holds the secret and what
/// the variable beside it says.
fn next(local: &Local, state: &State, repo: &str) -> Result<Step> {
    let (sent, pending) = (exists(&local.sent), exists(&local.pending));
    if !state.held && !sent {
        return Ok(Step::New { drop: pending });
    }
    let delete =
        format!("'gh secret delete {SECRET} --env {ENVIRONMENT} --repo github.com/{repo}'");
    if !sent && !pending {
        bail!(
            "the environment {ENVIRONMENT:?} of {repo} already holds {SECRET}, but there is no public key for it here, in {} or {}. It was not touched: another machine or checkout may have its public key. If that key is lost and nothing was released with it, delete it ({delete}) and run this again",
            PUB_FILE,
            local.sent.display()
        );
    }
    let file = if sent { &local.sent } else { &local.pending };
    let public = std::fs::read(file).with_context(|| file.display().to_string())?;
    if public.len() != PUB_LEN {
        bail!("{} is not an ML-DSA-65 public key", file.display());
    }
    let ours = sum_of(&public);
    let (file, backup) = (file.display(), local.backup.display());
    let backed_up = exists(&local.backup);
    // With `release-key.pub` in place no other seed is made, secret or not.
    let aside = if sent {
        format!("move {file} and {backup} away, ")
    } else {
        String::new()
    };

    if !state.held {
        let how = if backed_up {
            format!(
                "Put it back from its backup:\n{}\nThen run this again",
                local.put_back(repo, &ours, false)
            )
        } else {
            format!(
                "Its backup {backup} is gone too, and GitHub never shows a secret: find a copy of that file, or the key is lost"
            )
        };
        return Ok(Step::PutBack(format!(
            "{file} says a release key is in use, but the environment {ENVIRONMENT:?} of {repo} has no {SECRET}. Releases signed with it may be out, so no new one is made. {how}. If nothing was ever released with it, you can start over instead: {aside}then run this again"
        )));
    }
    if state.sum.as_ref() == Some(&ours) {
        if !backed_up {
            bail!(
                "the environment {ENVIRONMENT:?} of {repo} holds {SECRET}, but its backup {backup} is gone: put it back and run this again. GitHub never shows the secret, so without a backup it is lost when GitHub loses it"
            );
        }
        return Ok(Step::Finish(public));
    }
    let what = match &state.sum {
        Some(s) => format!(
            "and its variable {PUB_SUM} names a public key with the SHA-256 {s}. The key here, {file}, has {ours}: another machine or checkout set that variable since. Finish the setup there. If two ran at the same time, the secret may still not be the key the variable names, so send that key again from its backup there:\n{}\nOnce a release signed with it is out, the key here is of no use",
            local.send(repo, "")
        ),
        None => format!(
            "but not the variable {PUB_SUM}, which is set before the key is sent: nothing says the secret is the key here, {file} (SHA-256 {ours}), and not one another machine set"
        ),
    };
    let how = if backed_up {
        format!(
            "send the key here from its backup, in place of the secret that is there:\n{}\nThen run this again",
            local.put_back(repo, &ours, true)
        )
    } else {
        format!("the key here is no way on either: there is no {backup} to send it from")
    };
    Ok(Step::PutBack(format!(
        "The environment {ENVIRONMENT:?} of {repo} holds {SECRET}, {what}. If no other machine has the key in use, {how}. If no machine finished the setup and no release was signed, you can start over instead: {aside}delete the secret ({delete}) and run this again"
    )))
}

fn plan(
    gh: &Gh,
    state: &State,
    missing: &[String],
    step: &Step,
    local: &Local,
    pub_file: &Path,
) -> String {
    let me = &state.me.login;
    let mut out = vec![format!(
        "This changes https://github.com/{}, as {me}, and this checkout. It will:",
        gh.repo
    )];
    if state.private {
        out.push("(The repository is private: the recovery kit cannot download its releases, and required reviewers need a paid plan.)".into());
    }
    out.push(match state.env {
        None => format!(
            "- create the environment {ENVIRONMENT:?}: only tags matching {TAGS} can use it, {me} must approve each use, and administrators cannot bypass that"
        ),
        Some(_) if missing.is_empty() => {
            format!("- leave the environment {ENVIRONMENT:?} as it is: it is protected as it must be")
        }
        Some(_) => format!(
            "- change the environment {ENVIRONMENT:?} so that only tags matching {TAGS} can use it, {me}, nobody else, must approve each use, and administrators cannot bypass that. Now {}",
            missing.join("; ")
        ),
    });
    match step {
        Step::New { drop } => {
            if *drop {
                out.push(format!(
                    "- delete {}: an earlier run made that key and it never reached GitHub",
                    local.backup.display()
                ));
            }
            out.push(format!(
                "- make a release key, back it up in {}, encrypted for your personal key",
                local.backup.display()
            ));
            out.push(format!(
                "- store its public key's SHA-256 as the variable {PUB_SUM} in that environment, then the key as the secret {SECRET}"
            ));
        }
        Step::Finish(_) => out.push(format!(
            "- finish an earlier run: its key is in that environment already, as the variable {PUB_SUM} there says, and backed up in {}, so no new one is made",
            local.backup.display()
        )),
        Step::PutBack(_) => {
            out.push(format!(
                "- make and send no key: which key is in use is for you to say. Once the environment is protected, this says what to do about {SECRET}"
            ));
            return out.join("\n");
        }
    }
    out.push(format!("- write {} and its .sha256", pub_file.display()));
    out.join("\n")
}

/// Makes the environment what `unprotected` asks for, and proves it by reading it back. Returns
/// whether administrators can bypass it, as GitHub says in the end: not every answer has that, and
/// a plan or policy may not allow turning it off.
fn protect(gh: &Gh, state: &State) -> Result<Option<bool>> {
    let me = &state.me;
    // PUT replaces the settings as a whole, so a wait someone set goes along.
    let wait = state
        .env
        .iter()
        .flat_map(|e| &e.protection_rules)
        .find_map(|r| r.wait_timer)
        .unwrap_or(0);
    gh.api(
        "PUT",
        &format!("environments/{ENVIRONMENT}"),
        Some(&serde_json::json!({
            "wait_timer": wait,
            "prevent_self_review": false,
            "can_admins_bypass": false,
            "reviewers": [{ "type": "User", "id": me.id }],
            "deployment_branch_policy": {
                "protected_branches": false,
                "custom_branch_policies": true,
            },
        })),
    )?;
    let now = gh.environment()?;
    // One from before may only show now that the policies count.
    if gh.policies(now.as_ref())?.is_empty() {
        gh.api(
            "POST",
            &format!("environments/{ENVIRONMENT}/deployment-branch-policies"),
            Some(&serde_json::json!({ "name": TAGS, "type": "tag" })),
        )?;
    }
    let now = gh.environment()?;
    let missing = unprotected(now.as_ref(), &gh.policies(now.as_ref())?, me);
    if !missing.is_empty() {
        bail!(
            "GitHub took the settings, but reads back otherwise: {}",
            missing.join("; ")
        );
    }
    Ok(now.and_then(|e| e.can_admins_bypass))
}

/// The policies that let in anything but the release tags.
fn open_to(policies: &[Policy]) -> Vec<String> {
    policies
        .iter()
        .filter(|p| p.name != TAGS || p.kind.as_deref() != Some("tag"))
        .map(|p| format!("{} {:?}", p.kind.as_deref().unwrap_or("ref"), p.name))
        .collect()
}

/// What keeps the environment from being for release tags and `me`'s approval alone.
fn unprotected(env: Option<&Env>, policies: &[Policy], me: &User) -> Vec<String> {
    let Some(env) = env else {
        return vec!["there is no such environment".into()];
    };
    let mut out = Vec::new();
    if !env.custom_policies() {
        out.push("it is not limited to chosen tags".to_string());
    } else if policies.is_empty() {
        out.push(format!("no policy lets tags matching {TAGS} in"));
    }
    let others = open_to(policies);
    if !others.is_empty() {
        out.push(format!("it lets in {}", others.join(", ")));
    }
    let rules = || {
        let of = |r: &&Rule| r.kind == "required_reviewers";
        env.protection_rules.iter().filter(of)
    };
    let reviewers: Vec<&Reviewer> = rules().flat_map(|r| &r.reviewers).collect();
    let mine = |r: &&Reviewer| r.kind == "User" && r.reviewer.id == me.id;
    if reviewers.is_empty() {
        out.push("nobody has to approve".into());
    } else if !reviewers.iter().all(mine) {
        let names: Vec<_> = reviewers
            .iter()
            .map(|r| {
                let who = &r.reviewer;
                let name = who.login.as_deref().or(who.slug.as_deref());
                name.unwrap_or("someone")
            })
            .collect();
        out.push(format!("one of these can approve: {}", names.join(", ")));
    }
    if rules().any(|r| r.prevent_self_review == Some(true)) {
        out.push("whoever pushed the tag cannot approve it".into());
    }
    out
}

/// Backs the seed up and sends it, and returns its public key once GitHub has it.
fn hand_over(
    gh: &Gh,
    local: &Local,
    recipients: &[age::x25519::Recipient],
    seed: &[u8; 32],
    me: &User,
    bypass: Option<bool>,
) -> Result<Vec<u8>> {
    let secret = Zeroizing::new(Base64::encode_string(seed));
    let public = mldsa::signing_key(&secret)
        .map_err(|e| anyhow!(e))?
        .verifying_key()
        .encode()
        .to_vec();
    let write = || -> Result<()> {
        write_synced(&local.pending, &public)?;
        let mut w = crypt::encrypt(recipients, Vec::new())?;
        w.write_all(secret.as_bytes())?;
        w.write_all(b"\n")?;
        let sealed = w.finish()?;
        write_synced(&local.backup, &sealed)?;
        check_backup(&local.backup, &sealed)
    };
    if let Err(e) = write() {
        let e = e.context("no usable backup, so the key was not sent");
        return Err(match local.discard() {
            Ok(()) => e,
            Err(rm) => e.context(format!("{rm:#}; run this again")),
        });
    }

    // The variable first: a secret whose variable names another key, or none, is nobody's to
    // finish, and a variable without a secret says nothing.
    let sum = sum_of(&public);
    let name = || -> Result<()> {
        gh_variable_set(gh.exe, gh.repo, &sum)?;
        // Right before the key goes: the questions may have stood for hours, and another machine
        // may be at the same setup.
        gh.still_protected(me, bypass)?;
        if gh.has_secret()? {
            bail!(
                "someone set {SECRET} meanwhile: it was not touched, but {PUB_SUM} now names the key made here. If another machine ran this setup and did not finish, run it there again: it says how to set that right"
            );
        }
        if gh.public_sum()?.as_ref() != Some(&sum) {
            bail!("{PUB_SUM} does not read back as set");
        }
        Ok(())
    };
    if let Err(e) = name() {
        local.discard()?;
        return Err(e.context("the key was not sent and was thrown away: run this again"));
    }

    let sent = gh_secret_set(gh.exe, gh.repo, secret.as_bytes());
    let found = gh.has_secret().and_then(|held| {
        let ours = !held || gh.public_sum()?.as_ref() == Some(&sum);
        Ok((held, ours))
    });
    match (sent, found) {
        (_, Ok((true, false))) => bail!(
            "another machine set {PUB_SUM} in {} while this ran, so whose key the secret {SECRET} is now is not known. Nothing was written to keys/release, and {} keeps the key made here. See how far the other machine got, then run this again here: it says what to do",
            gh.repo,
            local.backup.display()
        ),
        (Ok(()), Ok((true, true))) => Ok(public),
        (Err(e), Ok((true, true))) => {
            (gh.say)(&format!(
                "{e:#}, but GitHub has the secret, so this goes on"
            ));
            Ok(public)
        }
        (Err(e), Ok((false, _))) => {
            local.discard()?;
            bail!("{e:#}. The key did not reach GitHub and was thrown away: run this again")
        }
        (Ok(()), Ok((false, _))) => bail!(
            "gh stored {SECRET}, but GitHub does not list it. {} keeps the key: run this again in a few minutes, it finds out whether the key arrived",
            local.backup.display()
        ),
        (sent, Err(e)) => {
            let sent = sent.map_or_else(|e| format!("{e:#}; "), |()| String::new());
            bail!(
                "{sent}{e:#}. Whether the key reached GitHub is not known; {} keeps it: run this again, it finds out",
                local.backup.display()
            )
        }
    }
}

fn write_synced(file: &Path, data: &[u8]) -> Result<()> {
    let name = || file.display().to_string();
    platform::write_private(file, data).with_context(name)?;
    // Windows flushes only a handle that may write.
    let f = File::options().write(true).open(file).with_context(name)?;
    f.sync_all().with_context(name)?;
    let dir = file.parent().context("no directory to flush")?;
    platform::sync_dir(dir).with_context(name)
}

/// What can be checked without the identity: the file holds the sealed bytes, and they are an
/// age file for a key, not a passphrase.
fn check_backup(file: &Path, sealed: &[u8]) -> Result<()> {
    let read = std::fs::read(file).with_context(|| file.display().to_string())?;
    if read != sealed {
        bail!("{} does not read back as written", file.display());
    }
    let age = age::Decryptor::new(&read[..]).with_context(|| file.display().to_string())?;
    if age.is_scrypt() {
        bail!("{} is locked with a passphrase", file.display());
    }
    Ok(())
}

impl Local {
    /// The shell command that sends the key in the backup to the environment, on gh's stdin. gh
    /// runs only if age opened the backup: it would store an empty secret. `first` is what has to
    /// happen between the two.
    fn send(&self, repo: &str, first: &str) -> String {
        let quoted = |p: &Path| format!("'{}'", p.display().to_string().replace('\'', r"'\''"));
        format!(
            "  (seed=$(age -d -i {} {}) && {first}printf %s \"$seed\" | gh secret set {SECRET} --env {ENVIRONMENT} --repo github.com/{repo})",
            quoted(&self.identity),
            quoted(&self.backup)
        )
    }

    /// `send`, after the variable that names the key: `sum`. A secret that is `held` may be
    /// another machine's, so it goes before the variable changes: a command that then fails leaves
    /// none, not one the variable gives to the key here.
    fn put_back(&self, repo: &str, sum: &str, held: bool) -> String {
        let delete = if held {
            format!("gh secret delete {SECRET} --env {ENVIRONMENT} --repo github.com/{repo} && ")
        } else {
            String::new()
        };
        let name = format!(
            "gh variable set {PUB_SUM} --env {ENVIRONMENT} --repo github.com/{repo} --body {sum} && "
        );
        self.send(repo, &(delete + &name))
    }

    /// Forgets a seed that never reached GitHub. The backup first: one without a public key
    /// beside it would look like a key in use.
    fn discard(&self) -> Result<()> {
        for f in [&self.backup, &self.pending] {
            match std::fs::remove_file(f) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(e).with_context(|| {
                        format!("{} holds a key nobody has and is left behind", f.display())
                    });
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct User {
    login: String,
    id: u64,
}

#[derive(Deserialize)]
struct Repo {
    full_name: String,
    private: bool,
    permissions: Option<Permissions>,
}

#[derive(Deserialize)]
struct Permissions {
    admin: bool,
}

#[derive(Deserialize)]
struct Environments {
    total_count: usize,
    environments: Vec<Env>,
}

#[derive(Deserialize)]
struct Env {
    name: String,
    #[serde(default)]
    protection_rules: Vec<Rule>,
    deployment_branch_policy: Option<BranchPolicy>,
    can_admins_bypass: Option<bool>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(rename = "type")]
    kind: String,
    wait_timer: Option<u64>,
    prevent_self_review: Option<bool>,
    #[serde(default)]
    reviewers: Vec<Reviewer>,
}

#[derive(Deserialize)]
struct Reviewer {
    #[serde(rename = "type")]
    kind: String,
    reviewer: Who,
}

#[derive(Deserialize)]
struct Who {
    id: u64,
    /// A user's name.
    login: Option<String>,
    /// A team's.
    slug: Option<String>,
}

#[derive(Deserialize)]
struct BranchPolicy {
    protected_branches: bool,
    custom_branch_policies: bool,
}

#[derive(Deserialize)]
struct Policies {
    total_count: usize,
    branch_policies: Vec<Policy>,
}

#[derive(Deserialize)]
struct Policy {
    name: String,
    #[serde(rename = "type")]
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Secrets {
    total_count: usize,
    secrets: Vec<Secret>,
}

#[derive(Deserialize)]
struct Secret {
    name: String,
}

#[derive(Deserialize)]
struct Variables {
    total_count: usize,
    variables: Vec<Variable>,
}

#[derive(Deserialize)]
struct Variable {
    name: String,
    value: String,
}

impl Env {
    fn custom_policies(&self) -> bool {
        self.deployment_branch_policy
            .as_ref()
            .is_some_and(|p| p.custom_branch_policies && !p.protected_branches)
    }
}

/// What GitHub said before anything was changed.
struct State {
    me: User,
    private: bool,
    env: Option<Env>,
    policies: Vec<Policy>,
    /// The environment holds the secret.
    held: bool,
    /// What the variable beside the secret says, read only if there is one.
    sum: Option<String>,
}

/// The signed-in gh, on github.com and the one repository.
struct Gh<'a> {
    exe: &'a Path,
    repo: &'a str,
    /// Tells the person something that asks for no answer.
    say: &'a dyn Fn(&str),
}

impl Gh<'_> {
    fn look(&self) -> Result<State> {
        let (me, private) = self.admin()?;
        let env = self.environment()?;
        let policies = self.policies(env.as_ref())?;
        let held = env.is_some() && self.has_secret()?;
        let sum = if held { self.public_sum()? } else { None };
        Ok(State {
            me,
            private,
            env,
            policies,
            held,
            sum,
        })
    }

    /// Fails unless the environment is still as `protect` left it, or better; `bypass` is what
    /// the person knows of the administrators' bypass.
    fn still_protected(&self, me: &User, bypass: Option<bool>) -> Result<()> {
        let env = self.environment()?;
        let mut missing = unprotected(env.as_ref(), &self.policies(env.as_ref())?, me);
        let now = env.and_then(|e| e.can_admins_bypass);
        if now != Some(false) && now != bypass {
            missing.push("administrators may bypass the approval".into());
        }
        if !missing.is_empty() {
            bail!(
                "the protection of the environment {ENVIRONMENT:?} of {} changed meanwhile, so no key was made or sent: {}",
                self.repo,
                missing.join("; ")
            );
        }
        Ok(())
    }

    /// The signed-in user, who must administer the repository, and whether it is private.
    fn admin(&self) -> Result<(User, bool)> {
        let me: User = self.get_at("user")?;
        let repo: Repo = self.get_at(&format!("repos/{}", self.repo))?;
        // GitHub answers for the old name of a renamed or moved repository too.
        if !repo.full_name.eq_ignore_ascii_case(self.repo) {
            bail!(
                "{} is now {}: change its name in catalog.toml first",
                self.repo,
                repo.full_name
            );
        }
        if !repo.permissions.is_some_and(|p| p.admin) {
            bail!(
                "gh is signed in as {}, who does not administer {}: 'gh auth switch' or 'gh auth login' as its owner",
                me.login,
                self.repo
            );
        }
        Ok((me, repo.private))
    }

    /// Looked up in the list: asked for by name, a missing one is only a failed gh.
    fn environment(&self) -> Result<Option<Env>> {
        let all: Environments = self.get("environments?per_page=100")?;
        let n = all.environments.len();
        let is = |e: &Env| e.name.eq_ignore_ascii_case(ENVIRONMENT);
        let found = all.environments.into_iter().find(is);
        if found.is_none() && all.total_count > n {
            bail!(
                "the repository has over 100 environments, and {ENVIRONMENT:?} may be one of the rest"
            );
        }
        Ok(found)
    }

    fn policies(&self, env: Option<&Env>) -> Result<Vec<Policy>> {
        if !env.is_some_and(Env::custom_policies) {
            return Ok(Vec::new());
        }
        let path = format!("environments/{ENVIRONMENT}/deployment-branch-policies?per_page=100");
        let all: Policies = self.get(&path)?;
        if all.total_count > all.branch_policies.len() {
            bail!("the environment {ENVIRONMENT:?} has more policies than GitHub listed");
        }
        Ok(all.branch_policies)
    }

    fn has_secret(&self) -> Result<bool> {
        let all: Secrets = self.get(&format!("environments/{ENVIRONMENT}/secrets?per_page=100"))?;
        let held = all.secrets.iter().any(|s| s.name == SECRET);
        if !held && all.total_count > all.secrets.len() {
            bail!("the environment {ENVIRONMENT:?} has more secrets than GitHub listed");
        }
        Ok(held)
    }

    /// What the variable says of the key in the secret. GitHub lists at most 30 a page.
    fn public_sum(&self) -> Result<Option<String>> {
        let all: Variables =
            self.get(&format!("environments/{ENVIRONMENT}/variables?per_page=30"))?;
        let n = all.variables.len();
        let found = all.variables.into_iter().find(|v| v.name == PUB_SUM);
        if found.is_none() && all.total_count > n {
            bail!("the environment {ENVIRONMENT:?} has more variables than GitHub listed");
        }
        Ok(found.map(|v| v.value))
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.get_at(&format!("repos/{}/{path}", self.repo))
    }

    fn get_at<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let body = self.call("GET", path, None)?;
        serde_json::from_slice(&body)
            .with_context(|| format!("GitHub's answer to GET {path} is not the documented one"))
    }

    fn api(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<()> {
        let path = format!("repos/{}/{path}", self.repo);
        self.call(method, &path, body).map(|_| ())
    }

    fn call(&self, method: &str, path: &str, body: Option<&serde_json::Value>) -> Result<Vec<u8>> {
        let mut args = vec!["api", "--hostname", "github.com", "--method", method];
        args.extend(["-H", "Accept: application/vnd.github+json"]);
        args.extend(["-H", "X-GitHub-Api-Version: 2022-11-28"]);
        if body.is_some() {
            args.extend(["--input", "-"]);
        }
        args.push(path);
        let body = body.map(ToString::to_string);
        run(
            self.exe,
            &format!("gh api {method} {path}"),
            &args,
            body.as_ref().map(String::as_bytes),
        )
    }
}

/// The secret goes to gh on stdin only: never in its argv, its environment or a file. It is an
/// environment secret of `release`, the environment only release.yml's sign job runs in; a
/// repository secret any job on any ref could read.
fn gh_secret_set(gh: &Path, repo: &str, secret: &[u8]) -> Result<()> {
    run(
        gh,
        &format!("gh secret set {SECRET}"),
        &[
            "secret",
            "set",
            SECRET,
            "--env",
            ENVIRONMENT,
            "--repo",
            // With the host, or gh may take its default one.
            &format!("github.com/{repo}"),
        ],
        Some(secret),
    )
    .map(|_| ())
}

/// `sum` is no secret. gh creates the variable or gives it a new value.
fn gh_variable_set(gh: &Path, repo: &str, sum: &str) -> Result<()> {
    run(
        gh,
        &format!("gh variable set {PUB_SUM}"),
        &[
            "variable",
            "set",
            PUB_SUM,
            "--env",
            ENVIRONMENT,
            "--repo",
            &format!("github.com/{repo}"),
            "--body",
            sum,
        ],
        None,
    )
    .map(|_| ())
}

/// gh without the variables that change what it does: `GH_HOST` and `GH_REPO` would point it
/// elsewhere, the others change or log its output.
fn command(gh: &Path) -> Command {
    let mut cmd = Command::new(gh);
    for v in [
        "GH_HOST",
        "GH_REPO",
        "GH_DEBUG",
        "GH_FORCE_TTY",
        "DEBUG",
        "CLICOLOR_FORCE",
    ] {
        cmd.env_remove(v);
    }
    cmd
}

/// `what` names the call in errors. What gh says of a failure goes to the terminal.
fn run(gh: &Path, what: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut child = command(gh)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .spawn()
        .with_context(|| format!("running {}", gh.display()))?;
    let wrote = match (child.stdin.take(), stdin) {
        (Some(mut to), Some(data)) => to.write_all(data),
        _ => Ok(()),
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        bail!("{what} failed ({})", out.status);
    }
    wrote.with_context(|| format!("writing to {what}"))?;
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn setup_needs_a_recipient() {
        let tmp = TempDir::new();
        let gh = Gh {
            exe: Path::new("/nonexistent/gh"),
            repo: "o/r",
            say: &|_| {},
        };
        let e = setup(tmp.path(), tmp.path(), &gh, &[7; 32], &mut |_| Ok(true));
        assert!(format!("{:#}", e.unwrap_err()).contains("preserver init"));
        assert!(!tmp.path().join("release-key.age").exists());
    }

    #[test]
    fn gh_runs_without_the_variables_that_redirect_it() {
        let cmd = command(Path::new("gh"));
        for v in ["GH_HOST", "GH_REPO", "GH_DEBUG"] {
            assert!(cmd.get_envs().any(|e| e == (v.as_ref(), None)), "{v}");
        }
    }

    #[test]
    fn a_backup_that_does_not_read_back_is_refused() {
        let tmp = TempDir::new();
        let file = tmp.path().join("release-key.age");
        let id = age::x25519::Identity::generate();
        let mut w = crypt::encrypt(&[id.to_public()], Vec::new()).unwrap();
        w.write_all(b"seed").unwrap();
        let sealed = w.finish().unwrap();
        write_synced(&file, &sealed).unwrap();
        check_backup(&file, &sealed).unwrap();
        for bad in [&sealed[..sealed.len() - 1], b""] {
            std::fs::write(&file, bad).unwrap();
            let e = check_backup(&file, &sealed).unwrap_err().to_string();
            assert!(e.contains("does not read back"), "{e}");
        }
        std::fs::write(&file, b"not age").unwrap();
        assert!(check_backup(&file, b"not age").is_err());
    }

    /// Runs against a fake gh, a shell script.
    #[cfg(unix)]
    mod fake {
        use super::*;
        use crate::verify::release::tests::{SEED, SUMS, public, secret, signed};
        use crate::verify::release::verify;
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;

        /// Plays GitHub's side of one repository, `o/r`, from files next to it: `env` is the
        /// environment, `made` what a PUT makes of it, `policies`, `variable`, and `secret`. `calls`
        /// lists what it was asked. It fails at call number `fail`, or with `late` after doing it.
        /// Another machine sets the variable to `rival` and the secret to `rival-secret`, those
        /// there are, right after `rival-at`. A call that does not name github.com, or a secret
        /// or variable that is not the one of `release` in `o/r`, is refused.
        const GH: &str = r#"#!/bin/sh
d=${0%/*}
for last; do :; done
case $1 in
api) all="$*"; m=${all#*--method }; call="${m%% *} $last" ;;
*) call="$1 $2" ;;
esac
echo "$call" >>"$d/calls"
printf '%s\n' "$@" >>"$d/args"
env >>"$d/environ"
case "$*" in
"api --hostname github.com --method "*) ;;
"secret set PRESERVER_RELEASE_KEY --env release --repo github.com/o/r") ;;
"variable set PRESERVER_RELEASE_KEY_PUB_SHA256 --env release --repo github.com/o/r --body $last") ;;
"secret delete PRESERVER_RELEASE_KEY --env release --repo github.com/o/r") ;;
*) echo "fake gh: not pinned: $*" >&2; exit 2 ;;
esac
fail=0
[ "$(grep -c '' "$d/calls")" != "$(cat "$d/fail" 2>/dev/null)" ] || fail=1
[ $fail = 0 ] || [ -f "$d/late" ] || exit 1
e=repos/o/r/environments
none() { printf '{"total_count":0,"%s":[]}' "$1"; }
case $call in
"GET user") cat "$d/user" ;;
"GET repos/o/r") cat "$d/repo" ;;
"GET $e?per_page=100")
	if [ -f "$d/env" ]; then printf '{"total_count":1,"environments":[%s]}' "$(cat "$d/env")"; else none environments; fi ;;
"PUT $e/release") cat >"$d/put" && cp "$d/made" "$d/env" ;;
"GET $e/release/deployment-branch-policies?per_page=100")
	if [ -f "$d/policies" ]; then cat "$d/policies"; else none branch_policies; fi ;;
"POST $e/release/deployment-branch-policies")
	cat >"$d/post"
	echo '{"total_count":1,"branch_policies":[{"id":1,"name":"v*","type":"tag"}]}' >"$d/policies" ;;
"GET $e/release/secrets?per_page=100")
	if [ -f "$d/secret" ]; then echo '{"total_count":1,"secrets":[{"name":"PRESERVER_RELEASE_KEY"}]}'; else none secrets; fi ;;
"GET $e/release/variables?per_page=30")
	if [ -f "$d/variable" ]; then printf '{"total_count":1,"variables":[{"name":"PRESERVER_RELEASE_KEY_PUB_SHA256","value":"%s"}]}' "$(cat "$d/variable")"; else none variables; fi ;;
"variable set") printf %s "$last" >"$d/variable" ;;
"secret set") cat >"$d/secret" ;;
"secret delete") rm "$d/secret" || exit 1 ;;
*) echo "fake gh: $call" >&2; exit 2 ;;
esac
if [ "$call" = "$(cat "$d/rival-at" 2>/dev/null)" ]; then
	[ ! -f "$d/rival" ] || cp "$d/rival" "$d/variable"
	[ ! -f "$d/rival-secret" ] || cp "$d/rival-secret" "$d/secret"
fi
exit $fail
"#;

        const ME: &str = r#"{"type":"User","reviewer":{"login":"me","id":42,"type":"User"}}"#;
        const CUSTOM: &str = r#"{"protected_branches":false,"custom_branch_policies":true}"#;
        const TAGS_ONLY: &str =
            r#"{"total_count":1,"branch_policies":[{"name":"v*","type":"tag"}]}"#;
        const DELETE: &str =
            "gh secret delete PRESERVER_RELEASE_KEY --env release --repo github.com/o/r";

        fn env_json(reviewers: &str, wait: u64, policy: &str) -> String {
            format!(
                r#"{{"id":1,"name":"release","can_admins_bypass":false,"protection_rules":[
                {{"id":2,"type":"wait_timer","wait_timer":{wait}}},
                {{"id":3,"type":"required_reviewers","prevent_self_review":false,"reviewers":[{reviewers}]}},
                {{"id":4,"type":"branch_policy"}}],"deployment_branch_policy":{policy}}}"#
            )
        }

        struct World {
            tmp: TempDir,
            id: age::x25519::Identity,
            said: std::cell::RefCell<String>,
        }

        impl World {
            fn new() -> Self {
                let tmp = TempDir::new();
                let id = age::x25519::Identity::generate();
                let said = std::cell::RefCell::default();
                let w = Self { tmp, id, said };
                std::fs::create_dir(w.at("gh")).unwrap();
                // Two machines of one person.
                for m in ["", "b/"] {
                    std::fs::create_dir_all(w.at(m).join("cfg/personal")).unwrap();
                    std::fs::create_dir_all(w.at(m).join("keys")).unwrap();
                    let recipient = w.at(m).join("cfg/personal/recipient.txt");
                    std::fs::write(recipient, w.id.to_public().to_string()).unwrap();
                    std::fs::write(w.at(m).join("keys").join(PUB_FILE), b"").unwrap();
                }
                w.put("user", r#"{"login":"me","id":42}"#);
                let repo = r#"{"full_name":"O/r","private":false,"permissions":{"admin":true}}"#;
                w.put("repo", repo);
                w.put("made", &env_json(ME, 0, CUSTOM));
                // Copied by another process: one this process still had open for writing in a
                // child of another test could not be run.
                w.put("gh.sh", GH);
                let gh = w.at("gh/gh");
                let copied = Command::new("cp").arg(w.at("gh/gh.sh")).arg(&gh).status();
                assert!(copied.unwrap().success());
                std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
                w
            }

            fn at(&self, p: &str) -> PathBuf {
                self.tmp.path().join(p)
            }

            fn put(&self, name: &str, text: &str) {
                std::fs::write(self.at("gh").join(name), text).unwrap();
            }

            fn got(&self, name: &str) -> String {
                std::fs::read_to_string(self.at("gh").join(name)).unwrap_or_default()
            }

            fn run_asked(&self, seed: u8, ask: &mut dyn FnMut(&str) -> Result<bool>) -> Result<()> {
                self.run_on("", seed, ask)
            }

            /// On the machine whose files are under `m`.
            fn run_on(
                &self,
                m: &str,
                seed: u8,
                ask: &mut dyn FnMut(&str) -> Result<bool>,
            ) -> Result<()> {
                let _ = std::fs::remove_file(self.at("gh/calls"));
                self.said.borrow_mut().clear();
                let gh = Gh {
                    exe: &self.at("gh/gh"),
                    repo: "o/r",
                    say: &|text| self.said.borrow_mut().push_str(text),
                };
                let (keys, cfg) = (self.at(m).join("keys"), self.at(m).join("cfg"));
                setup(&keys, &cfg, &gh, &[seed; 32], ask)
            }

            fn run(&self, seed: u8) -> Result<()> {
                self.run_asked(seed, &mut |_| Ok(true))
            }

            fn key(&self) -> Vec<u8> {
                std::fs::read(self.at("keys").join(PUB_FILE)).unwrap()
            }

            /// Whether nothing on the fake GitHub was changed by the last run.
            fn only_read(&self) -> bool {
                self.got("calls").lines().all(|c| c.starts_with("GET "))
            }

            /// GitHub, the backup, the public key and its pin are of one seed, the environment
            /// is protected, and no other seed is anywhere.
            fn assert_done(&self, ctx: &str) {
                let secret = self.got("secret");
                let public = mldsa::signing_key(&secret)
                    .unwrap()
                    .verifying_key()
                    .encode();
                assert_eq!(self.key(), public.as_slice(), "{ctx}");
                let pin =
                    std::fs::read_to_string(self.at("keys").join(format!("{PUB_FILE}.sha256")));
                let sum = hex(&Sha256::digest(public.as_slice()));
                assert_eq!(pin.unwrap(), format!("{sum}\n"), "{ctx}");
                assert_eq!(self.got("variable"), sum, "{ctx}");
                let sealed = std::fs::read(self.at("cfg/release-key.age")).unwrap();
                let ids: crypt::Identities = vec![Box::new(self.id.clone())];
                let mut text = String::new();
                crypt::decrypt(&ids, &sealed[..])
                    .unwrap()
                    .read_to_string(&mut text)
                    .unwrap();
                assert_eq!(text, format!("{secret}\n"), "{ctx}");
                assert!(!self.at("cfg/release-key.pending.pub").exists(), "{ctx}");
                assert!(self.at("cfg/release-key.pub").exists(), "{ctx}");
                assert!(self.got("env").contains("required_reviewers"), "{ctx}");
                assert!(self.got("policies").contains(r#""v*""#), "{ctx}");
            }
        }

        #[test]
        fn gh_gets_the_secret_on_stdin_only() {
            let w = World::new();
            let s = secret();
            gh_secret_set(&w.at("gh/gh"), "o/r", s.as_bytes()).unwrap();
            assert_eq!(w.got("secret"), s);
            assert_eq!(
                w.got("args"),
                "secret\nset\nPRESERVER_RELEASE_KEY\n--env\nrelease\n--repo\ngithub.com/o/r\n"
            );
            assert!(!w.got("environ").contains(&s));
        }

        #[test]
        fn gh_is_told_the_host_the_repository_and_the_environment() {
            let w = World::new();
            gh_variable_set(&w.at("gh/gh"), "o/r", "abc").unwrap();
            assert_eq!(
                w.got("args"),
                "variable\nset\nPRESERVER_RELEASE_KEY_PUB_SHA256\n--env\nrelease\n--repo\ngithub.com/o/r\n--body\nabc\n"
            );

            let gh = Gh {
                exe: &w.at("gh/gh"),
                repo: "o/r",
                say: &|_| {},
            };
            let headers =
                "-H\nAccept: application/vnd.github+json\n-H\nX-GitHub-Api-Version: 2022-11-28\n";
            w.put("args", "");
            gh.has_secret().unwrap();
            assert_eq!(
                w.got("args"),
                format!(
                    "api\n--hostname\ngithub.com\n--method\nGET\n{headers}repos/o/r/environments/release/secrets?per_page=100\n"
                )
            );
            w.put("args", "");
            gh.api("PUT", "environments/release", Some(&serde_json::json!({})))
                .unwrap();
            assert_eq!(
                w.got("args"),
                format!(
                    "api\n--hostname\ngithub.com\n--method\nPUT\n{headers}--input\n-\nrepos/o/r/environments/release\n"
                )
            );
        }

        /// The command a person is given, run by a shell, with an age that prints the backup.
        #[test]
        fn the_command_that_sends_the_backup_works() {
            let w = World::new();
            w.put(
                "age.sh",
                "#!/bin/sh\n[ \"$1 $2\" = '-d -i' ] && [ -f \"$3\" ] && cat -- \"$4\"\n",
            );
            let age = w.at("gh/age");
            let copied = Command::new("cp").arg(w.at("gh/age.sh")).arg(&age).status();
            assert!(copied.unwrap().success());
            std::fs::set_permissions(&age, std::fs::Permissions::from_mode(0o755)).unwrap();
            let dir = w.at("a person's files");
            std::fs::create_dir(&dir).unwrap();
            let local = Local {
                identity: dir.join("identity.age"),
                backup: dir.join("release-key.age"),
                pending: dir.join("release-key.pending.pub"),
                sent: dir.join("release-key.pub"),
            };
            std::fs::write(&local.identity, "").unwrap();
            let path = format!(
                "{}:{}",
                w.at("gh").display(),
                std::env::var("PATH").unwrap()
            );
            let send = |held| {
                let _ = std::fs::remove_file(w.at("gh/calls"));
                let mut sh = Command::new("sh"); // guard:allow a test of a line for the shell
                sh.arg("-c").arg(local.put_back("o/r", "abc", held));
                sh.env("PATH", &path).status().unwrap().success()
            };
            // No backup to open: an empty secret would look like the key, and nothing on GitHub
            // is to change for a key that cannot be sent.
            for held in [false, true] {
                assert!(!send(held));
                assert_eq!(w.got("calls"), "", "{held}");
            }
            std::fs::write(&local.backup, "the seed\n").unwrap();
            assert!(send(false));
            assert_eq!(w.got("calls"), "variable set\nsecret set\n");
            assert_eq!(w.got("secret"), "the seed");
            assert_eq!(w.got("variable"), "abc");

            // Over another machine's secret, with the last call failing: none is left for the
            // variable to give to the key here.
            w.put("secret", "another seed");
            w.put("variable", "another sum");
            w.put("fail", "3");
            assert!(!send(true));
            assert_eq!(w.got("calls"), "secret delete\nvariable set\nsecret set\n");
            assert!(!w.at("gh/secret").exists());
        }

        /// Whatever happened to the environment while a question stood, the seed does not go into
        /// one that is not protected.
        #[test]
        fn protection_lost_while_a_question_stood_stops_it() {
            let good = env_json(ME, 0, CUSTOM);
            let open = good.replace(
                r#""can_admins_bypass":false"#,
                r#""can_admins_bypass":true"#,
            );
            let unsaid = good.replace(r#""can_admins_bypass":false,"#, "");
            let main = r#"{"total_count":2,"branch_policies":[{"name":"v*","type":"tag"},{"name":"main","type":"branch"}]}"#;
            let nobody = env_json("", 0, CUSTOM);
            for (before, after, policies, says) in [
                (&good, &nobody, TAGS_ONLY, "nobody has to approve"),
                (&good, &good, main, "branch \"main\""),
                (&good, &open, TAGS_ONLY, "administrators may bypass"),
                (&good, &unsaid, TAGS_ONLY, "administrators may bypass"),
                // While the second question, on the bypass, stood.
                (&open, &nobody, TAGS_ONLY, "nobody has to approve"),
                (&unsaid, &open, TAGS_ONLY, "administrators may bypass"),
            ] {
                let w = World::new();
                w.put("env", before);
                w.put("made", before);
                w.put("policies", TAGS_ONLY);
                let questions = if before == &good { 1 } else { 2 };
                let mut asked = 0;
                let e = w.run_asked(1, &mut |_| {
                    asked += 1;
                    if asked == questions {
                        w.put("env", after);
                        w.put("policies", policies);
                    }
                    Ok(true)
                });
                let e = format!("{:#}", e.unwrap_err());
                assert!(e.contains("changed meanwhile") && e.contains(says), "{e}");
                assert_eq!(asked, questions, "{says}");
                assert!(w.got("secret").is_empty() && w.key().is_empty(), "{says}");
                assert!(!w.at("cfg/release-key.age").exists(), "{says}");
            }
        }

        /// The secret is gone from GitHub, and maybe the environment with it.
        #[test]
        fn a_key_is_put_back_only_into_a_protected_environment() {
            for protected in [true, false] {
                let w = World::new();
                w.run(1).unwrap();
                let (secret, sum) = (w.got("secret"), w.got("variable"));
                std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
                for gone in ["secret", "variable"] {
                    std::fs::remove_file(w.at("gh").join(gone)).unwrap();
                }
                if !protected {
                    w.put("env", r#"{"name":"release"}"#);
                    std::fs::remove_file(w.at("gh/policies")).unwrap();
                }
                let mut plans = Vec::new();
                let e = w.run_asked(2, &mut |p| {
                    assert!(w.only_read());
                    plans.push(p.to_string());
                    Ok(true)
                });
                let e = format!("{:#}", e.unwrap_err());
                assert_eq!(plans.len(), usize::from(!protected), "{plans:?}");
                if let [plan] = &plans[..] {
                    assert!(plan.contains("make and send no key"), "{plan}");
                    assert!(!plan.contains("gh secret set"), "{plan}");
                    assert!(!plan.contains("write "), "{plan}");
                }
                assert!(w.got("env").contains("required_reviewers"));
                assert!(w.got("policies").contains(r#""v*""#));
                let cfg = w.at("cfg");
                let send = format!(
                    "\n  (seed=$(age -d -i '{0}/personal/identity.age' '{0}/release-key.age') && gh variable set {PUB_SUM} --env release --repo github.com/o/r --body {sum} && printf %s \"$seed\" | gh secret set {SECRET} --env release --repo github.com/o/r)\n",
                    cfg.display()
                );
                assert!(e.contains(&send), "{e}");
                assert!(w.got("secret").is_empty() && w.key().is_empty());

                w.put("variable", &sum);
                w.put("secret", &secret);
                w.run(2).unwrap();
                w.assert_done("put back");
            }

            // Neither the secret nor its backup: there is nothing to send.
            let w = World::new();
            w.run(1).unwrap();
            std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
            std::fs::remove_file(w.at("gh/secret")).unwrap();
            std::fs::remove_file(w.at("cfg/release-key.age")).unwrap();
            let e = format!("{:#}", w.run(2).unwrap_err());
            assert!(
                e.contains("find a copy") && !e.contains("gh secret set"),
                "{e}"
            );
        }

        /// A run that ended before it wrote its backup, then another machine's whole setup.
        #[test]
        fn a_backup_that_never_was_is_not_asked_for() {
            let w = World::new();
            w.run_on("b/", 2, &mut |_| Ok(true)).unwrap();
            let theirs = w.got("variable");
            std::fs::write(w.at("cfg/release-key.pending.pub"), [7; PUB_LEN]).unwrap();
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("another machine or checkout set"), "{e}");
            assert!(e.contains(&theirs), "{e}");
            assert!(!e.contains("is gone") && !e.contains("put it back"), "{e}");
            assert!(!e.contains("gh variable set"), "nothing to send: {e}");
            assert!(w.only_read() && w.key().is_empty());

            // Nor does the plan, shown when the environment needs protecting, name that file.
            w.put("env", r#"{"name":"release"}"#);
            let mut plan = String::new();
            let no = w.run_asked(1, &mut |p| {
                plan = p.to_string();
                Ok(false)
            });
            assert!(no.is_err());
            assert!(plan.contains("make and send no key"), "{plan}");
            assert!(!plan.contains("release-key.age"), "{plan}");
        }

        /// The key is to be sent by hand, into an environment whose administrators may bypass the
        /// approval: only after that is accepted, and only while it is still as protected.
        #[test]
        fn a_put_back_asks_about_the_bypass_and_looks_again() {
            let unsaid = env_json(ME, 0, CUSTOM).replace(r#""can_admins_bypass":false,"#, "");
            let nobody = env_json("", 0, CUSTOM);
            for (accept, after, says) in [
                (false, &unsaid, "not confirmed"),
                (true, &nobody, "changed meanwhile"),
            ] {
                let w = World::new();
                w.run(1).unwrap();
                std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
                for gone in ["secret", "variable"] {
                    std::fs::remove_file(w.at("gh").join(gone)).unwrap();
                }
                w.put("env", &unsaid);
                w.put("made", &unsaid);
                let mut asked = 0;
                let e = w.run_asked(2, &mut |_| {
                    asked += 1;
                    if asked == 2 {
                        w.put("env", after);
                        return Ok(accept);
                    }
                    Ok(true)
                });
                let e = format!("{:#}", e.unwrap_err());
                assert_eq!(asked, 2, "{e}");
                assert!(e.contains(says), "{e}");
                assert!(!e.contains("gh secret set"), "{e}");
                assert!(w.got("secret").is_empty() && w.key().is_empty());
            }
        }

        #[test]
        fn setup_backs_up_then_hands_over_then_pins() {
            let w = World::new();
            let mut plan = String::new();
            w.run_asked(SEED[0], &mut |p| {
                assert!(w.only_read(), "asks before it changes anything");
                assert!(!w.at("cfg/release-key.age").exists());
                plan = p.to_string();
                Ok(true)
            })
            .unwrap();
            assert!(plan.contains("https://github.com/o/r, as me"), "{plan}");
            assert!(
                plan.contains("create the environment \"release\""),
                "{plan}"
            );
            assert!(plan.contains("administrators cannot bypass"), "{plan}");
            assert!(plan.contains(PUB_SUM), "{plan}");
            assert_eq!(*w.said.borrow(), "");

            let put: serde_json::Value = serde_json::from_str(&w.got("put")).unwrap();
            let want = serde_json::json!({
                "wait_timer": 0,
                "prevent_self_review": false,
                "can_admins_bypass": false,
                "reviewers": [{ "type": "User", "id": 42 }],
                "deployment_branch_policy": {
                    "protected_branches": false,
                    "custom_branch_policies": true,
                },
            });
            assert_eq!(put, want);
            let post: serde_json::Value = serde_json::from_str(&w.got("post")).unwrap();
            assert_eq!(post, serde_json::json!({ "name": "v*", "type": "tag" }));

            assert_eq!(w.got("secret"), secret());
            assert!(!w.got("args").contains(&secret()));
            assert!(!w.got("environ").contains(&secret()));
            assert_eq!(w.key(), public());
            verify(&w.key(), SUMS, &signed(SUMS)).unwrap();
            w.assert_done("fresh");
            let sealed = std::fs::read(w.at("cfg/release-key.age")).unwrap();
            let clear = secret();
            assert!(!sealed.windows(clear.len()).any(|s| s == clear.as_bytes()));

            let e = w.run(9).unwrap_err();
            assert!(e.to_string().contains("already holds a key"), "{e}");
            assert_eq!(w.key(), public());
            assert_eq!(w.got("secret"), secret());

            // A checkout that lost the key before it was committed gets the same one back.
            std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
            w.run(9).unwrap();
            assert!(w.only_read());
            assert_eq!(w.key(), public());
            w.assert_done("again");
        }

        #[test]
        fn a_failed_handover_leaves_no_backup_and_no_key() {
            let w = World::new();
            w.run(SEED[0]).unwrap();
            let calls = w.got("calls");
            let at = calls.lines().position(|c| c == "secret set").unwrap() + 1;

            let w = World::new();
            std::fs::remove_file(w.at("keys").join(PUB_FILE)).unwrap();
            w.put("fail", &at.to_string());
            let e = w.run(SEED[0]).unwrap_err();
            assert!(e.to_string().contains("gh secret set"), "{e}");
            assert!(!w.at("cfg/release-key.age").exists());
            assert!(!w.at("cfg/release-key.pending.pub").exists());
            assert!(!w.at("keys").join(PUB_FILE).exists());

            // An existing backup is never overwritten.
            w.put("fail", "0");
            std::fs::write(w.at("cfg/release-key.age"), b"old").unwrap();
            let e = w.run(SEED[0]).unwrap_err();
            assert!(e.to_string().contains("may back up the key in use"), "{e}");
            assert_eq!(std::fs::read(w.at("cfg/release-key.age")).unwrap(), b"old");
        }

        /// Whichever call fails, before or after GitHub did it: no public key is out before its
        /// secret is in, and a second run, with a seed of its own, ends with one seed in all places.
        #[test]
        fn a_run_after_any_failed_call_finishes() {
            let w = World::new();
            w.run(1).unwrap();
            let calls: Vec<String> = w.got("calls").lines().map(str::to_string).collect();
            assert!(calls.len() > 10, "{calls:?}");
            for late in [false, true] {
                for (i, call) in calls.iter().enumerate() {
                    let ctx = format!("call {} ({call}), late {late}", i + 1);
                    let w = World::new();
                    w.put("fail", &(i + 1).to_string());
                    if late {
                        w.put("late", "");
                    }
                    let first = w.run(1);
                    w.put("fail", "0");
                    if let Err(e) = first {
                        let e = format!("{e:#}");
                        assert!(e.contains("failed (exit status: 1)"), "{ctx}: {e}");
                        assert!(w.key().is_empty(), "{ctx}");
                        let had = w.got("secret");
                        w.run(2).unwrap_or_else(|e| panic!("{ctx}: {e:#}"));
                        if !had.is_empty() {
                            assert_eq!(w.got("secret"), had, "{ctx}: a second seed was sent");
                        }
                    } else {
                        assert_eq!((call.as_str(), late), ("secret set", true), "{ctx}");
                    }
                    w.assert_done(&ctx);
                }
            }
        }

        /// Whichever call fails on one machine, the setup is run on another next and then again on
        /// the first: only the machine whose seed is on GitHub ever has a public key.
        #[test]
        fn a_failed_run_and_another_machine_never_mix_their_keys() {
            let w = World::new();
            w.run(1).unwrap();
            let calls = w.got("calls").lines().count();
            let mut refused = 0;
            for late in [false, true] {
                for i in 1..=calls {
                    let ctx = format!("call {i}, late {late}");
                    let w = World::new();
                    w.put("fail", &i.to_string());
                    if late {
                        w.put("late", "");
                    }
                    let first = w.run(1);
                    w.put("fail", "0");
                    let second = w.run_on("b/", 2, &mut |_| Ok(true));
                    assert!(!(first.is_ok() && second.is_ok()), "{ctx}: two keys");
                    let third = w.run(3);
                    let public = mldsa::signing_key(&w.got("secret"))
                        .unwrap()
                        .verifying_key()
                        .encode();
                    let there = std::fs::read(w.at("b/keys").join(PUB_FILE)).unwrap();
                    assert_eq!(second.is_ok(), there == public.as_slice(), "{ctx}");
                    assert!(second.is_ok() || there.is_empty(), "{ctx}");
                    if second.is_ok() {
                        let e = format!("{:#}", third.unwrap_err());
                        assert!(e.contains("nothing was changed"), "{ctx}: {e}");
                        assert!(w.key().is_empty() && w.only_read(), "{ctx}");
                        refused += 1;
                    } else {
                        w.assert_done(&ctx);
                    }
                }
            }
            assert!(refused > calls, "{refused}");
        }

        /// The leftover of a run whose seed never arrived is no proof of a secret set since.
        #[test]
        fn only_a_secret_whose_variable_names_the_key_here_is_finished() {
            let w = World::new();
            w.run(1).unwrap();
            let (key, sum) = (w.key(), w.got("variable"));
            let back_to_pending = || {
                std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
                let _ = std::fs::remove_file(w.at("cfg/release-key.pub"));
                std::fs::write(w.at("cfg/release-key.pending.pub"), &key).unwrap();
            };
            let other = "ab".repeat(32);
            for (variable, says) in [(Some(&other), &*other), (None, "but not the variable")] {
                back_to_pending();
                match variable {
                    Some(v) => w.put("variable", v),
                    None => std::fs::remove_file(w.at("gh/variable")).unwrap(),
                }
                let e = format!("{:#}", w.run(2).unwrap_err());
                assert!(e.contains("nothing was changed") && e.contains(says), "{e}");
                assert!(e.contains(&sum), "{e}");
                assert!(w.only_read() && w.key().is_empty());
                assert!(w.at("cfg/release-key.pending.pub").exists());
                assert!(w.at("cfg/release-key.age").exists());
                assert!(e.contains(DELETE) && !e.contains("away"), "{e}");

                // The same for a key GitHub confirmed once; it also stands in a new one's way.
                let sent = w.at("cfg/release-key.pub");
                std::fs::rename(w.at("cfg/release-key.pending.pub"), &sent).unwrap();
                let e = format!("{:#}", w.run(2).unwrap_err());
                assert!(e.contains("nothing was changed") && e.contains(says), "{e}");
                assert!(e.contains(&format!("move {}", sent.display())), "{e}");
                assert!(w.only_read() && w.key().is_empty() && sent.exists());
            }
            back_to_pending();
            w.put("variable", &sum);
            w.run(2).unwrap();
            w.assert_done("the variable names it");

            // It changes while the question stands.
            back_to_pending();
            let e = w.run_asked(2, &mut |_| {
                w.put("variable", &other);
                Ok(true)
            });
            assert!(e.unwrap_err().to_string().contains("changed meanwhile"));
            assert_eq!(w.key(), b"");
        }

        #[test]
        fn another_machine_at_the_same_time_stops_it() {
            let other = "ab".repeat(32);
            // Before the key is sent.
            let w = World::new();
            w.put("rival", &other);
            w.put("rival-at", "variable set");
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("does not read back as set"), "{e}");
            assert!(w.got("secret").is_empty() && w.key().is_empty());
            assert!(!w.at("cfg/release-key.age").exists());
            // It got its secret in before this one: that one stays.
            let w = World::new();
            w.put("rival-secret", "theirs");
            w.put("rival-at", "variable set");
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("it was not touched"), "{e}");
            assert!(e.contains("now names the key made here"), "{e}");
            assert_eq!(w.got("secret"), "theirs");
            assert!(w.key().is_empty() && !w.at("cfg/release-key.age").exists());
            // After: whose secret it is now, nobody can say.
            let w = World::new();
            w.put("rival", &other);
            w.put("rival-at", "secret set");
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("another machine set"), "{e}");
            assert!(w.key().is_empty() && w.at("cfg/release-key.age").exists());
            assert!(w.run(2).is_err() && w.key().is_empty());
        }

        #[test]
        fn administrators_who_can_bypass_the_approval() {
            let with = |v: &str| {
                let env = env_json(ME, 0, CUSTOM);
                let field = r#""can_admins_bypass":false,"#;
                assert!(env.contains(field));
                env.replace(field, v)
            };
            let open = with(r#""can_admins_bypass":true,"#);

            // Protected but for that: it is tightened.
            let w = World::new();
            w.put("env", &open);
            w.put("policies", TAGS_ONLY);
            let mut plan = String::new();
            w.run_asked(1, &mut |p| {
                plan = p.to_string();
                Ok(true)
            })
            .unwrap();
            assert!(plan.contains("administrators can bypass"), "{plan}");
            assert!(w.got("put").contains(r#""can_admins_bypass":false"#));
            assert_eq!(*w.said.borrow(), "");
            w.assert_done("tightened");

            // GitHub keeps it on, or does not say: the key goes only after a second yes.
            let unsaid = with("");
            for (env, there, says, yes) in [
                (&open, false, "can still bypass", false),
                (&open, false, "can still bypass", true),
                (&unsaid, false, "did not report", false),
                (&unsaid, false, "did not report", true),
                (&unsaid, true, "did not report", false),
                (&unsaid, true, "did not report", true),
            ] {
                let w = World::new();
                w.put("made", env);
                if there {
                    w.put("env", env);
                    w.put("policies", TAGS_ONLY);
                }
                let mut asked = Vec::new();
                let r = w.run_asked(1, &mut |p| {
                    assert!(w.got("secret").is_empty() && w.got("variable").is_empty());
                    assert!(!w.at("cfg/release-key.age").exists());
                    asked.push(p.to_string());
                    Ok(asked.len() == 1 || yes)
                });
                assert_eq!(asked.len(), 2);
                let unsure = "does not say whether administrators";
                assert_eq!(asked[0].contains(unsure), there, "{}", asked[0]);
                assert!(asked[1].contains(says), "{}", asked[1]);
                assert!(asked[1].contains("o/r/settings/environments"));
                if yes {
                    r.unwrap();
                    w.assert_done("bypass accepted");
                    // Nothing is sent when a run is only finished, so it is told, not asked.
                    std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
                    w.run(2).unwrap();
                    let said = w.said.borrow();
                    assert!(said.contains(says), "{said}");
                    assert!(said.contains("o/r/settings/environments"), "{said}");
                } else {
                    let e = r.unwrap_err().to_string();
                    assert!(e.contains("no key was made or sent"), "{e}");
                    assert!(w.got("secret").is_empty() && w.key().is_empty());
                }
            }
        }

        #[test]
        fn a_public_key_that_cannot_be_written_is_written_later() {
            let w = World::new();
            std::fs::remove_dir_all(w.at("keys")).unwrap();
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("the secret is on GitHub"), "{e}");
            let sent = w.got("secret");
            std::fs::create_dir_all(w.at("keys")).unwrap();
            let mut plan = String::new();
            w.run_asked(2, &mut |p| {
                plan = p.to_string();
                Ok(true)
            })
            .unwrap();
            assert!(plan.contains("no new one is made"), "{plan}");
            assert_eq!(w.got("secret"), sent);
            w.assert_done("finished");
        }

        #[test]
        fn an_environment_open_to_another_ref_is_refused() {
            let tag = r#"{"id":1,"name":"v*","type":"tag"}"#;
            for (other, says) in [
                (
                    r#"{"id":2,"name":"main","type":"branch"}"#,
                    "branch \"main\"",
                ),
                (r#"{"id":2,"name":"*","type":"tag"}"#, "tag \"*\""),
                (r#"{"id":2,"name":"v*","type":"branch"}"#, "branch \"v*\""),
                (r#"{"id":2,"name":"v*"}"#, "ref \"v*\""),
            ] {
                let policies = format!(r#"{{"total_count":2,"branch_policies":[{tag},{other}]}}"#);
                let w = World::new();
                w.put("env", &env_json(ME, 0, CUSTOM));
                w.put("policies", &policies);
                let e = format!("{:#}", w.run(1).unwrap_err());
                assert!(e.contains("nothing was changed"), "{e}");
                assert!(e.contains(says), "{e}");
                assert!(w.only_read());

                // One that only shows once the policies count.
                let w = World::new();
                w.put("policies", &policies);
                let e = format!("{:#}", w.run(1).unwrap_err());
                assert!(
                    e.contains("reads back otherwise") && e.contains(says),
                    "{e}"
                );
                assert!(w.got("secret").is_empty() && w.key().is_empty());
                assert!(!w.at("cfg/release-key.age").exists());
            }
            // A list GitHub cut short proves nothing.
            let w = World::new();
            w.put("env", &env_json(ME, 0, CUSTOM));
            let short = format!(r#"{{"total_count":2,"branch_policies":[{tag}]}}"#);
            w.put("policies", &short);
            assert!(w.run(1).is_err() && w.only_read());
        }

        #[test]
        fn protection_github_did_not_take_stops_it() {
            let team = r#"{"type":"Team","reviewer":{"id":42,"slug":"ops"}}"#;
            let you = r#"{"type":"User","reviewer":{"login":"you","id":43}}"#;
            let any = r#"{"protected_branches":true,"custom_branch_policies":false}"#;
            let own = env_json(ME, 0, CUSTOM).replace(
                r#""prevent_self_review":false"#,
                r#""prevent_self_review":true"#,
            );
            for (made, says) in [
                (env_json("", 0, CUSTOM), "nobody has to approve"),
                (env_json(team, 0, CUSTOM), "ops"),
                (env_json(&format!("{ME},{you}"), 0, CUSTOM), "me, you"),
                (env_json(ME, 0, any), "not limited to chosen tags"),
                (env_json(ME, 0, "null"), "not limited to chosen tags"),
                (own, "cannot approve"),
                (r#"{"name":"release"}"#.into(), "nobody has to approve"),
            ] {
                let w = World::new();
                w.put("made", &made);
                let e = format!("{:#}", w.run(1).unwrap_err());
                assert!(e.contains(says) && e.contains("no key was made"), "{e}");
                assert!(w.got("secret").is_empty(), "{says}");
                assert!(!w.at("cfg/release-key.age").exists(), "{says}");
            }
        }

        #[test]
        fn an_existing_environment_is_changed_only_where_it_must() {
            let you = r#"{"type":"User","reviewer":{"login":"you","id":43}}"#;
            let any = r#"{"protected_branches":true,"custom_branch_policies":false}"#;
            let w = World::new();
            w.put("env", &env_json(you, 30, any));
            w.put("made", &env_json(ME, 30, CUSTOM));
            let mut plan = String::new();
            w.run_asked(1, &mut |p| {
                plan = p.to_string();
                Ok(true)
            })
            .unwrap();
            assert!(plan.contains("one of these can approve: you"), "{plan}");
            assert!(
                w.got("put").contains(r#""wait_timer":30"#),
                "{}",
                w.got("put")
            );
            w.assert_done("changed");

            // One that is right already is left alone.
            let w = World::new();
            w.put("env", &env_json(ME, 30, CUSTOM));
            w.put(
                "policies",
                r#"{"total_count":1,"branch_policies":[{"name":"v*","type":"tag"}]}"#,
            );
            w.run(1).unwrap();
            assert!(!w.got("calls").contains("PUT") && !w.got("calls").contains("POST"));
            w.assert_done("kept");
        }

        #[test]
        fn only_an_administrator_of_the_named_repository() {
            for (repo, says) in [
                (
                    r#"{"full_name":"o/r","private":false,"permissions":{"admin":false}}"#,
                    "does not administer o/r",
                ),
                (
                    r#"{"full_name":"o/r","private":false}"#,
                    "does not administer o/r",
                ),
                (
                    r#"{"full_name":"p/r","private":false,"permissions":{"admin":true}}"#,
                    "is now p/r",
                ),
            ] {
                let w = World::new();
                w.put("repo", repo);
                let e = format!("{:#}", w.run(1).unwrap_err());
                assert!(e.contains(says), "{e}");
                assert!(w.only_read() && w.key().is_empty());
                assert!(!w.at("cfg/release-key.age").exists());
            }
        }

        #[test]
        fn a_secret_without_its_public_key_is_not_overwritten() {
            let w = World::new();
            w.put("env", &env_json(ME, 0, CUSTOM));
            w.put("secret", "someone's");
            let e = format!("{:#}", w.run(1).unwrap_err());
            assert!(e.contains("already holds PRESERVER_RELEASE_KEY"), "{e}");
            assert!(w.only_read());
            assert_eq!(w.got("secret"), "someone's");
            assert!(w.key().is_empty() && !w.at("cfg/release-key.age").exists());

            // One set while the question stood.
            let w = World::new();
            let e = w.run_asked(1, &mut |_| {
                w.put("secret", "someone's");
                Ok(true)
            });
            assert!(e.unwrap_err().to_string().contains("meanwhile"));
            assert_eq!(w.got("secret"), "someone's");
            assert!(!w.at("cfg/release-key.age").exists());
        }

        #[test]
        fn a_key_in_use_is_never_replaced() {
            let w = World::new();
            w.run(1).unwrap();
            std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
            // Its secret is gone from GitHub: a new one would not fit what was released.
            let sent = w.got("secret");
            std::fs::remove_file(w.at("gh/secret")).unwrap();
            let e = format!("{:#}", w.run(2).unwrap_err());
            assert!(e.contains("says a release key is in use"), "{e}");
            assert!(w.only_read() && w.at("cfg/release-key.age").exists());
            // Its backup is gone.
            w.put("secret", &sent);
            std::fs::remove_file(w.at("cfg/release-key.age")).unwrap();
            let e = format!("{:#}", w.run(2).unwrap_err());
            assert!(e.contains("is gone"), "{e}");
            assert_eq!(w.key(), b"");
        }

        #[test]
        fn no_is_no() {
            let w = World::new();
            let e = w.run_asked(1, &mut |_| Ok(false)).unwrap_err();
            assert!(e.to_string().contains("nothing was changed"), "{e}");
            assert!(w.only_read() && !w.at("cfg/release-key.age").exists());
        }
    }
}
