//! One-time setup for signed releases (`examples/release-key.rs`): the GitHub environment
//! `release` with its protection, the release seed in it, the seed's encrypted backup and the
//! public key in `keys/release/`.
//!
//! The seed can never be read back from GitHub, so files beside the backup say how far it got:
//! - `release-key.pending.pub`: the public key of the seed in `release-key.age`, written before
//!   that seed is sent. It is sent only while the environment holds no secret, so a secret found
//!   there beside this file is that seed, and none found means it went nowhere and may be dropped.
//! - `release-key.pub`: GitHub confirmed the secret. From here the seed is never replaced.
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

/// The files beside the backup, see the module's text.
struct Local {
    backup: PathBuf,
    pending: PathBuf,
    sent: PathBuf,
}

enum Step {
    /// A new seed; `drop` says an earlier one that went nowhere is in the way.
    New { drop: bool },
    /// The secret is on GitHub: this is its public key.
    Finish(Vec<u8>),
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

    let look = || -> Result<_> {
        let me = gh.admin()?;
        let env = gh.environment()?;
        let policies = gh.policies(env.as_ref())?;
        let held = env.is_some() && gh.has_secret()?;
        Ok((me, env, policies, held))
    };
    let ((me, private), env, policies, held) = look().context("nothing was changed")?;
    let others = open_to(&policies);
    if !others.is_empty() {
        bail!(
            "nothing was changed: the environment {ENVIRONMENT:?} of {} also lets in {}, and a job there could read the release key. If nothing needs that, remove it at https://github.com/{}/settings/environments and run this again",
            gh.repo,
            others.join(", "),
            gh.repo
        );
    }
    let step = next(&local, held, gh.repo).context("nothing was changed")?;
    let missing = unprotected(env.as_ref(), &policies, &me);
    let plan = plan(gh, &me, private, env.as_ref(), &missing, &step, &local);
    let plan = format!("{plan}\n- write {} and its .sha256", pub_file.display());
    if !ask(&plan)? {
        bail!("not confirmed: nothing was changed");
    }

    protect(gh, &me, env.as_ref(), &policies).with_context(|| {
        format!(
            "the environment {ENVIRONMENT:?} of {} may be half set up; no key was made or sent in this run. Run it again",
            gh.repo
        )
    })?;
    let public = match step {
        Step::Finish(public) => public,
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
            hand_over(gh, &local, &recipients, seed)?
        }
    };
    let done = || -> Result<()> {
        if exists(&local.pending) {
            std::fs::rename(&local.pending, &local.sent)?;
            platform::sync_dir(cfg)?;
        }
        // The pin first: a public key in place means both are.
        let pin = format!("{}\n", hex(&Sha256::digest(&public)));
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

/// What there is to do, given whether the environment holds the secret.
fn next(local: &Local, held: bool, repo: &str) -> Result<Step> {
    let (sent, pending) = (exists(&local.sent), exists(&local.pending));
    if !held {
        if sent {
            bail!(
                "{} says a release key is in use, but the environment {ENVIRONMENT:?} of {repo} has no {SECRET}. Releases signed with it may be out, so no new one is made. {} holds the secret: put it back with 'gh secret set'. If nothing was ever released with it, move both files away and run this again",
                local.sent.display(),
                local.backup.display()
            );
        }
        return Ok(Step::New { drop: pending });
    }
    if !sent && !pending {
        bail!(
            "the environment {ENVIRONMENT:?} of {repo} already holds {SECRET}, but there is no public key for it here, in {} or {}. It was not touched: another machine or checkout may have its public key. If that key is lost and nothing was released with it, delete it ('gh secret delete {SECRET} --env {ENVIRONMENT} --repo {repo}') and run this again",
            PUB_FILE,
            local.sent.display()
        );
    }
    if !exists(&local.backup) {
        bail!(
            "the environment {ENVIRONMENT:?} of {repo} holds {SECRET}, but its backup {} is gone: put it back and run this again. GitHub never shows the secret, so without a backup it is lost when GitHub loses it",
            local.backup.display()
        );
    }
    let file = if sent { &local.sent } else { &local.pending };
    let public = std::fs::read(file).with_context(|| file.display().to_string())?;
    if public.len() != PUB_LEN {
        bail!("{} is not an ML-DSA-65 public key", file.display());
    }
    Ok(Step::Finish(public))
}

fn plan(
    gh: &Gh,
    me: &User,
    private: bool,
    env: Option<&Env>,
    missing: &[String],
    step: &Step,
    local: &Local,
) -> String {
    let me = &me.login;
    let mut out = vec![format!(
        "This changes https://github.com/{}, as {me}, and this checkout. It will:",
        gh.repo
    )];
    if private {
        out.push("(The repository is private: the recovery kit cannot download its releases, and required reviewers need a paid plan.)".into());
    }
    out.push(match env {
        None => format!(
            "- create the environment {ENVIRONMENT:?}: only tags matching {TAGS} can use it, and {me} must approve each use"
        ),
        Some(_) if missing.is_empty() => {
            format!("- leave the environment {ENVIRONMENT:?} as it is: it is protected as it must be")
        }
        Some(_) => format!(
            "- change the environment {ENVIRONMENT:?} so that only tags matching {TAGS} can use it and {me}, nobody else, must approve each use. Now {}",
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
                "- store it as the secret {SECRET} in that environment"
            ));
        }
        Step::Finish(_) => out.push(format!(
            "- finish an earlier run: its key is in that environment already and backed up in {}, so no new one is made",
            local.backup.display()
        )),
    }
    out.join("\n")
}

/// Makes the environment what `unprotected` asks for, and proves it by reading it back.
fn protect(gh: &Gh, me: &User, env: Option<&Env>, policies: &[Policy]) -> Result<()> {
    if unprotected(env, policies, me).is_empty() {
        return Ok(());
    }
    // PUT replaces the settings as a whole, so a wait someone set goes along.
    let wait = env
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
    Ok(())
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

    let sent = gh_secret_set(gh.exe, gh.repo, secret.as_bytes());
    match (sent, gh.has_secret()) {
        (Ok(()), Ok(true)) => Ok(public),
        (Err(e), Ok(true)) => {
            println!("{e:#}, but GitHub has the secret, so this goes on");
            Ok(public)
        }
        (Err(e), Ok(false)) => {
            local.discard()?;
            bail!("{e:#}. The key did not reach GitHub and was thrown away: run this again")
        }
        (Ok(()), Ok(false)) => bail!(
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

impl Env {
    fn custom_policies(&self) -> bool {
        self.deployment_branch_policy
            .as_ref()
            .is_some_and(|p| p.custom_branch_policies && !p.protected_branches)
    }
}

/// The signed-in gh, on github.com and the one repository.
struct Gh<'a> {
    exe: &'a Path,
    repo: &'a str,
}

impl Gh<'_> {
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
            repo,
        ],
        Some(secret),
    )
    .map(|_| ())
}

/// `what` names the call in errors. What gh says of a failure goes to the terminal.
fn run(gh: &Path, what: &str, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut cmd = Command::new(gh);
    // GH_HOST and GH_REPO would point it elsewhere, the others change or log its output.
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
    let mut child = cmd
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
        };
        let e = setup(tmp.path(), tmp.path(), &gh, &[7; 32], &mut |_| Ok(true));
        assert!(format!("{:#}", e.unwrap_err()).contains("preserver init"));
        assert!(!tmp.path().join("release-key.age").exists());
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
        /// environment, `made` what a PUT makes of it, `policies`, and `secret`. `calls` lists
        /// what it was asked. It fails at call number `fail`, or with `late` after doing it.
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
"secret set") cat >"$d/secret" ;;
*) echo "fake gh: $call" >&2; exit 2 ;;
esac
exit $fail
"#;

        const ME: &str = r#"{"type":"User","reviewer":{"login":"me","id":42,"type":"User"}}"#;
        const CUSTOM: &str = r#"{"protected_branches":false,"custom_branch_policies":true}"#;

        fn env_json(reviewers: &str, wait: u64, policy: &str) -> String {
            format!(
                r#"{{"id":1,"name":"release","protection_rules":[
                {{"id":2,"type":"wait_timer","wait_timer":{wait}}},
                {{"id":3,"type":"required_reviewers","prevent_self_review":false,"reviewers":[{reviewers}]}},
                {{"id":4,"type":"branch_policy"}}],"deployment_branch_policy":{policy}}}"#
            )
        }

        struct World {
            tmp: TempDir,
            id: age::x25519::Identity,
        }

        impl World {
            fn new() -> Self {
                let tmp = TempDir::new();
                let id = age::x25519::Identity::generate();
                let w = Self { tmp, id };
                for d in ["gh", "cfg/personal", "keys"] {
                    std::fs::create_dir_all(w.at(d)).unwrap();
                }
                std::fs::write(
                    w.at("cfg/personal/recipient.txt"),
                    w.id.to_public().to_string(),
                )
                .unwrap();
                std::fs::write(w.at("keys").join(PUB_FILE), b"").unwrap();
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
                let _ = std::fs::remove_file(self.at("gh/calls"));
                let gh = Gh {
                    exe: &self.at("gh/gh"),
                    repo: "o/r",
                };
                setup(&self.at("keys"), &self.at("cfg"), &gh, &[seed; 32], ask)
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
                "secret\nset\nPRESERVER_RELEASE_KEY\n--env\nrelease\n--repo\no/r\n"
            );
            assert!(!w.got("environ").contains(&s));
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

            let put: serde_json::Value = serde_json::from_str(&w.got("put")).unwrap();
            let want = serde_json::json!({
                "wait_timer": 0,
                "prevent_self_review": false,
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
