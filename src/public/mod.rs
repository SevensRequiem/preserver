//! `preserver public`: each selected set becomes a queue job. The worker resolves it, stages
//! it under `public/<set>/.staging/`, downloads what is missing, and only after every file
//! has verified renames the stage into place as a new version.

pub(crate) mod index;
pub(crate) mod versioned;

use crate::catalog::{Catalog, Kind, Set, Source};
use crate::config::{Config, DriveId, USER_MODELS};
use crate::gate::{Gate, Moving};
use crate::git::http::Remote;
use crate::git::mirror::{Trust, Via, refs_state, update};
use crate::keys;
use crate::mirror::generation::{Gen, Next, live_path, read_header};
use crate::mirror::{self, Ctx, WALKERS, Walkers};
use crate::net::client;
use crate::net::download::{CHECKPOINT, Downloader};
use crate::net::throttle::Throttle;
use crate::paths::Paths;
use crate::platform::DriveAt;
use crate::queue::bad::{self, Bad};
use crate::queue::{
    BlockReason, Halt, Job, JobKind, JobState, Lane, Pass, Planned, Stop, Stopped, Store, Work,
    Worker, halt_requested, runnable, trunc,
};
use crate::resolve::{GH_API, HF_BASE, Item, NoRelease, Resolver, never, url_base};
use crate::scrub::repair::{self, Repair};
use crate::verify::Verifier;
use crate::{actions, kit, platform, scrub, status};
use anyhow::{Context, Result, bail};
use gix::protocol::transport::client::blocking_io::http::Http;
use jiff::{Timestamp, Zoned};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use versioned::{Prepared, Staged};

type Free<'a> = &'a (dyn Fn(&Path) -> std::io::Result<(u64, u64)> + Sync);

pub(crate) struct Public<'a> {
    cat: &'a Catalog,
    paths: &'a Paths,
    resolver: Resolver<'a>,
    verifier: Verifier<'a>,
    reserve_percent: u8,
    /// Free and total bytes of the filesystem holding a path.
    free: Free<'a>,
    /// The stage each planned job is filling, until the worker settles the job.
    staged: Mutex<HashMap<String, Staged>>,
    /// What each planned set job resolved, per source name, so a re-plan after a pause,
    /// yield or retry does not list the upstream again.
    resolved: Mutex<HashMap<String, HashMap<String, Vec<Item>>>>,
    /// The generation each planned repo mirror job is filling, until the worker settles it.
    gens: Mutex<HashMap<String, Gen>>,
    walkers: Walkers,
    /// The Fedora metalink service: the constant in production, a loopback server in tests.
    metalink: &'a str,
    /// The host binaries the kit carries: the running ones in production.
    host: &'a (dyn Fn() -> std::io::Result<Vec<kit::Bin>> + Sync),
    /// Where a drive is mounted, `platform::locate` in production. Never mounts one.
    locate: &'a (dyn Fn(&DriveId) -> DriveAt + Sync),
    /// What each planned repair job set out to do, until the worker settles it.
    repairs: Mutex<HashMap<String, Repair>>,
}

#[expect(clippy::cast_precision_loss, reason = "a size shown to two decimals")]
pub(crate) fn gb(n: u64) -> String {
    format!("{:.2} GB", n as f64 / 1e9)
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "a catalog estimate in GB, far below u64::MAX bytes"
)]
fn gb_bytes(gb: f64) -> u64 {
    (gb.max(0.0) * 1e9) as u64
}

/// FAT32 cannot hold a file of 4 GiB or more, and a big mirror's pack can be one.
fn fat_refuses(fstype: &str, est: u64) -> bool {
    matches!(fstype, "vfat" | "msdos") && est >= 4_000_000_000
}

/// The short id HEAD points at, or empty.
fn short_head(repo: &Path) -> String {
    let head = String::from_utf8(versioned::read_meta(&repo.join("HEAD")).unwrap_or_default())
        .unwrap_or_default();
    let head = head.trim();
    let id = match head.strip_prefix("ref: ") {
        None => head.to_string(),
        Some(name) => refs_state(repo)
            .ok()
            .and_then(|r| String::from_utf8(r).ok())
            .and_then(|r| {
                r.lines()
                    .find_map(|l| l.strip_suffix(name)?.strip_suffix(' ').map(str::to_string))
            })
            .unwrap_or_default(),
    };
    if id.bytes().all(|b| b.is_ascii_hexdigit()) {
        id.chars().take(7).collect()
    } else {
        String::new()
    }
}

/// What a dry run says about the headers of the `info/refs` answer, or the error instead.
fn probe_text(head: std::io::Result<String>) -> String {
    let head = match head {
        Ok(h) => h,
        Err(e) => {
            let e = e.to_string();
            let rest = e.split_once(": ").map_or(e.as_str(), |(_, r)| r);
            return match rest
                .strip_prefix("HTTP 3")
                .and_then(|r| r.split_once(" to "))
            {
                Some((_, to)) => {
                    let host = to.split_once("://").map_or(to, |(_, h)| h);
                    format!("redirect to {}", host.split('/').next().unwrap_or_default())
                }
                None => rest.to_string(),
            };
        }
    };
    if head
        .to_ascii_lowercase()
        .contains("content-type:application/x-git-upload-pack-advertisement")
    {
        "ok".into()
    } else {
        "not smart http".into()
    }
}

impl Public<'_> {
    fn public_dir(root: &Path) -> std::path::PathBuf {
        root.join("preserver").join("public")
    }

    /// Where the kit's versions live, as `kit/` under it: copy and INDEX never read `.state/`.
    fn state_dir(root: &Path) -> std::path::PathBuf {
        root.join("preserver").join(".state")
    }

    /// A Set or Kit job's status name and the directory its version directory sits in.
    pub(crate) fn versioned_dir<'k>(kind: &'k JobKind, root: &Path) -> Option<(&'k str, PathBuf)> {
        match kind {
            JobKind::Set { set } => Some((set, Self::public_dir(root))),
            JobKind::Kit => Some(("kit", Self::state_dir(root))),
            _ => None,
        }
    }

    /// Bytes the drive can still take with the reserve kept free.
    fn room(&self, root: &Path) -> Result<u64> {
        let (free, total) = (self.free)(root)?;
        Ok(free.saturating_sub(total / 100 * u64::from(self.reserve_percent)))
    }

    /// Refuses a set whose estimate would eat into the reserve. Otherwise returns how many
    /// bytes the set may still take, the reserve kept free. In-place sources are budgeted by
    /// their own jobs, so their estimates are left out here.
    fn budget(&self, set: &Set, dir: &Path, root: &Path) -> Result<u64> {
        let left = self.room(root)?;
        let versioned: f64 = set
            .sources
            .iter()
            .filter(|s| s.on() && !s.kind().in_place())
            .map(|s| s.est)
            .sum();
        let estimate = gb_bytes(versioned);
        // A resumed job's stage holds part of the set already. In a stage of an older plan,
        // prepare() moves the partials whose expected hash the new plan still wants into the
        // new stage and deletes the rest, whose bytes come back as free space.
        let mut staged = Vec::new();
        let stage = dir.join(".staging");
        if stage.is_dir() {
            versioned::regular_files(&stage, "", &mut staged)?;
        }
        // A pruned version is no part of the set to come, and deleting it may free nothing:
        // the kept versions link its files.
        let held: u64 = staged
            .iter()
            .filter(|(rel, _)| !rel.starts_with(versioned::PRUNED))
            .map(|(_, len)| len)
            .sum();
        let need = estimate.saturating_sub(held);
        if need > left {
            bail!(
                "budget: needs about {}, {} free above the {}% reserve",
                gb(need),
                gb(left),
                self.reserve_percent
            );
        }
        Ok(left + held)
    }

    /// The set's line in `status/public.json`.
    fn record(&self, set: &str, state: &str, version: &str, detail: &str) {
        tracing::info!("set {set}: {state} {version} {detail}");
        let mut res = serde_json::json!({
            "name": set,
            "state": state,
            "time": Timestamp::now().to_string(),
        });
        if !version.is_empty() {
            res["version"] = version.into();
        }
        if !detail.is_empty() {
            res["detail"] = trunc(detail, 600).into();
        }
        let file = self.paths.status_file("public");
        let mut st = status::Status::read(&file);
        match st.sets.iter_mut().find(|x| x["name"] == set) {
            Some(x) => *x = res,
            None => st.sets.push(res),
        }
        if let Err(e) = st.write(&file) {
            tracing::warn!("status write failed: {e:#}");
        }
    }

    /// Adds `text` to the detail of the set's line in `status/public.json`.
    fn note(&self, set: &str, text: &str) {
        tracing::warn!("set {set}: {text}");
        let file = self.paths.status_file("public");
        let mut st = status::Status::read(&file);
        let Some(x) = st.sets.iter_mut().find(|x| x["name"] == set) else {
            return;
        };
        let detail = match x["detail"].as_str() {
            Some(d) if !d.is_empty() => format!("{d}; {text}"),
            _ => text.to_string(),
        };
        x["detail"] = trunc(&detail, 600).into();
        if let Err(e) = st.write(&file) {
            tracing::warn!("status write failed: {e:#}");
        }
    }

    /// Resolves the set's versioned sources into `by`, once per job. An `unreleased_ok` source
    /// whose repo answers `NoRelease` is left out (cached as no items, see `notes`) while the
    /// newest version in `dir` has nothing from it; once it has, the 404 is a failure, so a
    /// deleted or private repo never thins out the kit. `Stopped` from `stop` ends it at once,
    /// keeping what resolved so far for the next run.
    fn resolve_set<'s>(
        &self,
        job: &str,
        set: &'s Set,
        dir: &Path,
        stop: &Stop<'_>,
    ) -> Result<Vec<(&'s Source, Vec<Item>)>> {
        let resolver = Resolver {
            stop,
            ..self.resolver
        };
        let mut by = Vec::new();
        let mut errs = Vec::new();
        for src in set
            .sources
            .iter()
            .filter(|s| s.on() && !s.kind().in_place())
        {
            let cached = self
                .resolved()
                .get(job)
                .and_then(|m| m.get(&src.name))
                .cloned();
            if let Some(items) = cached {
                if !items.is_empty() {
                    by.push((src, items));
                }
                continue;
            }
            match resolver.resolve(src) {
                Err(e) if e.is::<Stopped>() => return Err(e),
                Ok(items) => {
                    self.resolved()
                        .entry(job.to_string())
                        .or_default()
                        .insert(src.name.clone(), items.clone());
                    by.push((src, items));
                }
                Err(e) if src.unreleased_ok && e.downcast_ref::<NoRelease>().is_some() => {
                    // Anything at that path counts as a prior release: the safe side is failing.
                    let prior = versioned::version_dirs(dir)
                        .into_iter()
                        .next()
                        .is_some_and(|v| {
                            std::fs::symlink_metadata(dir.join(v).join(&src.name)).is_ok()
                        });
                    if prior {
                        errs.push(format!(
                            "{}: release vanished, keeping the last one: {e:#}",
                            src.name
                        ));
                    } else {
                        self.resolved()
                            .entry(job.to_string())
                            .or_default()
                            .insert(src.name.clone(), Vec::new());
                    }
                }
                Err(e) => errs.push(format!("{}: resolve: {e:#}", src.name)),
            }
        }
        if !errs.is_empty() {
            bail!(errs.join("; "));
        }
        Ok(by)
    }

    /// The status note for the sources this job left out for having no release yet: the
    /// ones `resolve_set` cached with no items, which a real resolution never yields.
    fn notes(&self, job: &str) -> String {
        let resolved = self.resolved();
        let mut notes: Vec<String> = resolved
            .get(job)
            .into_iter()
            .flatten()
            .filter(|(_, items)| items.is_empty())
            .map(|(name, _)| format!("{name}: no release yet"))
            .collect();
        notes.sort();
        notes.join("; ")
    }

    fn resolved(&self) -> std::sync::MutexGuard<'_, HashMap<String, HashMap<String, Vec<Item>>>> {
        self.resolved.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn gens(&self) -> std::sync::MutexGuard<'_, HashMap<String, Gen>> {
        self.gens.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn staged(&self) -> std::sync::MutexGuard<'_, HashMap<String, Staged>> {
        self.staged.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The worker's planner: what a set job has to download. A set that needs nothing (no
    /// usable source, over budget, unchanged) is recorded here and plans no files.
    pub(crate) fn plan(
        &self,
        job: &Job,
        root: &Path,
        ok: &[usize],
        stop: &Stop<'_>,
    ) -> Result<Work<'_>> {
        let (name, base) = match &job.kind {
            JobKind::Mirror { set, source } => {
                return self.plan_mirror(job, set, source, root, ok, stop);
            }
            JobKind::Repair => return self.plan_repair(job, root, stop),
            kind => Self::versioned_dir(kind, root).context("not a public job")?,
        };
        // Models added on the Settings page are not a catalog set. The owned set has to
        // live for the rest of this plan.
        let added = (name == USER_MODELS)
            .then(|| Config::load(&self.paths.cfg).map(|c| c.models_set()))
            .transpose()?;
        let set = if let Some(set) = added.as_ref() {
            set
        } else if job.kind == JobKind::Kit {
            self.cat.kit.as_ref().context("the catalog has no [kit]")?
        } else {
            self.cat
                .sets
                .iter()
                .find(|s| s.name == name)
                .with_context(|| format!("no set {name:?} in the catalog"))?
        };
        if !set.sources.iter().any(Source::on) {
            self.record(name, "skipped", "", "no enabled sources");
            return Ok(Vec::new().into());
        }
        // The drive is writable by whoever holds it: a link in the way would send the
        // staging cleanup and the downloads out of the set.
        let dir = base.join(name);
        versioned::plain_dirs(&[&root.join("preserver"), &base, &dir, &dir.join(".staging")])?;
        // Before the budget: where files are copies, what a crash or a stop left of a prune takes
        // room that could refuse the set run after run.
        let newest = versioned::version_dirs(&dir).into_iter().next();
        let newest = newest.unwrap_or_default();
        versioned::prune(&dir, set.keep, &newest, &Gate::new(self.paths), stop)?;
        let allowed = match self.budget(set, &dir, root) {
            Ok(n) => n,
            Err(e) => {
                self.record(name, "skipped", "", &format!("{e:#}"));
                return Ok(Vec::new().into());
            }
        };
        let by = self.resolve_set(&job.id, set, &dir, stop)?;
        let notes = self.notes(&job.id);
        if by.is_empty() {
            let why = if notes.is_empty() {
                "git and repo mirrors arrive in phase 3"
            } else {
                &notes
            };
            self.record(name, "skipped", "", why);
            return Ok(Vec::new().into());
        }
        std::fs::create_dir_all(&dir).with_context(|| dir.display().to_string())?;
        match versioned::prepare(set, &dir, &by, allowed)? {
            Prepared::Unchanged(version) => {
                self.record(name, "unchanged", &version, &notes);
                Ok(Vec::new().into())
            }
            Prepared::Staged(staged, fetches) => {
                self.staged().insert(job.id.clone(), *staged);
                let known = by
                    .iter()
                    .flat_map(|(_, items)| items)
                    .flat_map(|it| {
                        [
                            Some(&it.url),
                            it.sig_url.as_ref(),
                            it.sums_url.as_ref(),
                            it.sums_sig_url.as_ref(),
                        ]
                        .into_iter()
                        .flatten()
                        .cloned()
                    })
                    .collect();
                Ok(Work::Fetch(Planned {
                    fetches,
                    bad: Some(Bad {
                        set_dir: dir,
                        known,
                    }),
                    ..Planned::default()
                }))
            }
        }
    }

    fn repairs(&self) -> std::sync::MutexGuard<'_, HashMap<String, Repair>> {
        self.repairs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The paths of a job whose drive is mounted at `root`.
    fn paths_at(&self, root: &Path) -> Paths {
        let mut paths = self.paths.clone();
        paths.mnt = root.to_path_buf();
        paths
    }

    /// The downloads that mend the findings of the public sets and of the kit's inputs. With
    /// none to mend it plans no files, and `settle` still sees to the kit.
    fn plan_repair(&self, job: &Job, root: &Path, stop: &Stop<'_>) -> Result<Work<'_>> {
        let env = repair::Env {
            paths: &self.paths_at(root),
            drive: &job.drive,
            locate: self.locate,
            stop,
        };
        let up = repair::Upstream {
            allowed: &|u| self.resolver.check_url(u).is_ok(),
            side: &|unit, rel| self.side_url(&job.id, unit, rel, stop),
        };
        let (free, _) = (self.free)(root)?;
        let (repair, fetches) = repair::plan(&env, free, &up)?;
        self.repairs().insert(job.id.clone(), repair);
        Ok(fetches.into())
    }

    /// Where a version's side file `<source>/<name>` can be had now: its source is resolved
    /// again, once per job. `None` when that fails or upstream has no file of that name any more.
    fn side_url(
        &self,
        job: &str,
        unit: &str,
        rel: &str,
        stop: &Stop<'_>,
    ) -> Result<Option<String>> {
        let source = rel.split('/').next().unwrap_or_default();
        let on = |s: &&Source| s.name == source && s.on() && !s.kind().in_place();
        let find = |set: &Set| set.sources.iter().find(on).cloned();
        let src = match unit.strip_prefix("public/") {
            None => self.cat.kit.as_ref().and_then(find),
            Some(USER_MODELS) => find(&Config::load(&self.paths.cfg)?.models_set()),
            Some(set) => self.cat.sets.iter().find(|s| s.name == set).and_then(find),
        };
        let Some(src) = src else {
            return Ok(None);
        };
        let key = format!("{unit}/{source}");
        let cached = self.resolved().get(job).and_then(|m| m.get(&key)).cloned();
        let items = if let Some(items) = cached {
            items
        } else {
            let resolver = Resolver {
                stop,
                ..self.resolver
            };
            let items = match resolver.resolve(&src) {
                Err(e) if e.is::<Stopped>() => return Err(e),
                Err(e) => {
                    tracing::warn!("repair: {key}: resolve: {e:#}");
                    Vec::new()
                }
                Ok(items) => items,
            };
            self.resolved()
                .entry(job.to_string())
                .or_default()
                .insert(key, items.clone());
            items
        };
        Ok(items.into_iter().find_map(|it| {
            let main = format!("{source}/{}", it.name);
            [it.sig_url, it.sums_url, it.sums_sig_url]
                .into_iter()
                .flatten()
                .find(|u| versioned::side_rel(&main, u) == rel)
        }))
    }

    /// The enabled in-place source a Mirror job names, if the catalog still has it.
    fn mirror_source(&self, set: &str, source: &str) -> Option<&Source> {
        self.cat
            .sets
            .iter()
            .find(|s| s.name == set)?
            .sources
            .iter()
            .find(|s| s.name == source && s.on() && s.kind().in_place())
    }

    /// A git mirror is one closure job: gix fetches into the bare repo under
    /// `<set>/git/<source>.git`. A repo mirror is a generation of the tree
    /// `<set>/<source>`, planned batch by batch. A source gone from the catalog ends the job
    /// in `settle`.
    fn plan_mirror(
        &self,
        job: &Job,
        set: &str,
        source: &str,
        root: &Path,
        ok: &[usize],
        stop: &Stop<'_>,
    ) -> Result<Work<'_>> {
        let id = format!("{set}/{source}");
        let skip = |detail: &str| {
            self.record(&id, "skipped", "", detail);
            Ok(Vec::new().into())
        };
        let Some(src) = self.mirror_source(set, source) else {
            return skip("source no longer in the catalog");
        };
        if src.kind() != Kind::Git {
            return self.plan_repo(job, set, src, root, ok, stop);
        }
        let set_dir = Self::public_dir(root).join(set);
        let repo = set_dir.join("git").join(format!("{source}.git"));
        versioned::plain_dirs(&[
            &root.join("preserver"),
            &Self::public_dir(root),
            &set_dir,
            &set_dir.join("git"),
            &repo,
            &repo.join("objects"),
            &repo.join("objects").join("pack"),
            &repo.join("refs"),
        ])?;
        let est = gb_bytes(src.est);
        if fat_refuses(&platform::fs_type(root).unwrap_or_default(), est) {
            bail!("needs a filesystem with files over 4 GiB");
        }
        // A mirror already on the drive holds part of the estimate.
        let mut have = Vec::new();
        if repo.is_dir() {
            versioned::regular_files(&repo, "", &mut have)?;
        }
        let held: u64 = have.iter().map(|(_, len)| len).sum();
        let left = self.room(root)?;
        let need = est.saturating_sub(held);
        if need > left {
            return skip(&format!(
                "budget: needs about {}, {} free above the {}% reserve",
                gb(need),
                gb(left),
                self.reserve_percent
            ));
        }
        let dl = self.resolver.dl;
        let (source, root) = (source.to_string(), root.to_path_buf());
        let names: Vec<&str> = self
            .cat
            .sets
            .iter()
            .filter(|s| s.name == set)
            .flat_map(|s| &s.sources)
            .map(|s| s.name.as_str())
            .collect();
        Ok(Work::Run(Box::new(move |stop, got| {
            // Remote's request threads outlive the call and need a shared flag, so the
            // job's flag is forwarded to it.
            let halt = Arc::new(AtomicBool::new(false));
            let done = AtomicBool::new(false);
            let ran = std::thread::scope(|s| {
                s.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        if stop.load(Ordering::Relaxed) {
                            halt.store(true, Ordering::Relaxed);
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                });
                let http = Remote::new(dl.agent(), dl.throttle(), got.clone(), left, halt.clone());
                let ran = update(
                    &repo,
                    &src.url,
                    Via::Https { http, token: None },
                    Trust::Drive,
                    stop,
                    &|_| (),
                );
                done.store(true, Ordering::Relaxed);
                ran
            });
            ran?;
            let mut files = Vec::new();
            versioned::regular_files(&repo, "", &mut files)?;
            let version = short_head(&repo);
            index::record_mirror(
                &set_dir,
                &names,
                index::Mirror {
                    name: source,
                    kind: "git".into(),
                    url: src.url.clone(),
                    updated: Timestamp::now().to_string(),
                    bytes: files.iter().map(|(_, len)| len).sum(),
                    license: src.license.clone(),
                    ..index::Mirror::default()
                },
            )?;
            self.record(&id, "ok", &version, "");
            if let Err(e) = index::write(self.cat, &root.join("preserver")) {
                tracing::warn!("index: {e:#}");
            }
            Ok(())
        })))
    }

    /// The next batch of a repo mirror. The first call of a job starts its generation: a
    /// swap a crash left is finished, the anchor is fetched and the stages of other
    /// generations are dropped. Later calls hand `ok` to the generation.
    fn plan_repo(
        &self,
        jb: &Job,
        set: &str,
        src: &Source,
        root: &Path,
        ok: &[usize],
        stop: &Stop<'_>,
    ) -> Result<Work<'_>> {
        let set_dir = Self::public_dir(root).join(set);
        let tree = set_dir.join(&src.name);
        let id = format!("{set}/{}", src.name);
        let job = jb.id.as_str();
        // An unknown filesystem gets the Windows name rules, the strictest that still hold
        // files over 4 GiB.
        let fstype = platform::list_filesystems()
            .ok()
            .and_then(|fs| fs.into_iter().find(|f| jb.drive.matches(&f.id)))
            .map(|f| f.fstype)
            .filter(|t| !t.is_empty())
            .or_else(|| platform::fs_type(root).ok())
            .unwrap_or_else(|| "exfat".into());
        let mut gens = self.gens();
        if !gens.contains_key(job) {
            versioned::plain_dirs(&[
                &root.join("preserver"),
                &Self::public_dir(root),
                &set_dir,
                &tree,
            ])?;
            std::fs::create_dir_all(&tree).with_context(|| tree.display().to_string())?;
            mirror::generation::recover(&tree, || self.moving(stop))?;
            let ctx = Ctx {
                dl: self.resolver.dl,
                keys: self.verifier.keys,
                rsa: self.verifier.rsa,
                metalink: self.metalink,
                plain_http: self.resolver.plain_http,
                tree: tree.is_dir().then_some(tree.as_path()),
            };
            let anchor = (self.walkers.anchor)(&ctx, src)?;
            let mut g = mirror::generation::begin(&tree, &src.url, anchor)?;
            // Damage the run would otherwise not see: it goes by size. A state file that cannot
            // be read is for verify to report, no reason to stop mirroring.
            let unit = format!("public/{id}");
            match scrub::suspects(&self.paths_at(root), &jb.drive, &unit) {
                Ok(s) => g.suspects = s,
                Err(e) => tracing::warn!("{id}: its findings are not looked at: {e:#}"),
            }
            let g16 = g.generation()[..16].to_string();
            versioned::clear_other_stages(&mirror::generation::staging_root(&tree), &g16);
            gens.insert(job.to_string(), g);
        }
        let g = gens.get_mut(job).context("the generation is gone")?;
        let walkers = self.walkers;
        let mut walk =
            |a: &mirror::Anchor, meta: &Path, emit: &mut dyn FnMut(mirror::generation::Walked)| {
                (walkers.walk)(src, a, meta, emit)
            };
        let next = self
            .room(root)
            .and_then(|room| g.next(ok, &mut walk, room, &fstype));
        let next = match next {
            Ok(n) => n,
            Err(e) => {
                gens.remove(job);
                return Err(e);
            }
        };
        match next {
            Next::Batch(mut p) => {
                p.bad = Some(Bad {
                    set_dir: Self::public_dir(root).join(set),
                    known: HashSet::new(),
                });
                Ok(Work::Fetch(p))
            }
            Next::Ready => Ok(Vec::new().into()),
            Next::OverBudget { need, room } => {
                gens.remove(job);
                self.record(
                    &id,
                    "skipped",
                    "",
                    &format!(
                        "budget: needs about {}, {} free above the {}% reserve",
                        gb(need),
                        gb(room),
                        self.reserve_percent
                    ),
                );
                Ok(Vec::new().into())
            }
        }
    }

    /// Keeps the readers out of what this renames; the error is a stop when it is `Stopped`.
    fn moving(&self, stop: &dyn Fn() -> bool) -> Result<Moving> {
        Ok(Gate::new(self.paths).moving(stop)?.ok_or(Stopped)?)
    }

    /// The state of a job whose last step gave up because Pause or Cancel asked it to.
    fn halted(&self, job: &Job) -> JobState {
        let store = Store::new(self.paths.queue.clone());
        match halt_requested(&store, &job.id) {
            Some(Halt::Cancel) => JobState::Canceled,
            // Queued again by the worker when it was taken back meanwhile.
            _ => JobState::Paused,
        }
    }

    /// Called by the worker when a job stops. A job whose downloads all arrived is verified
    /// and published here; a verification failure turns it into a failed job.
    pub(crate) fn settle(&self, job: &mut Job, root: &Path, ok: &[usize]) {
        if let JobKind::Mirror { set, source } = job.kind.clone() {
            let g = self.gens().remove(&job.id);
            self.settle_mirror(job, &set, &source, root, g, ok);
            return;
        }
        if job.kind == JobKind::Repair {
            return self.settle_repair(job, root, ok);
        }
        let kind = job.kind.clone();
        let Some((set, base)) = Self::versioned_dir(&kind, root) else {
            return;
        };
        let staged = self.staged().remove(&job.id);
        let notes = self.notes(&job.id);
        if matches!(
            job.state,
            JobState::Done | JobState::Failed | JobState::Canceled
        ) {
            self.resolved().remove(&job.id);
        }
        match job.state {
            // Unchanged, or nothing to fetch: the kit still assembles.
            JobState::Done if staged.is_none() => {}
            JobState::Done => {
                let Some(staged) = staged else { return };
                let mut refused = Vec::new();
                let mut pruned = Ok(());
                let keep = staged.set.keep;
                match staged.publish(&self.verifier, Timestamp::now(), &mut refused) {
                    Ok(version) => {
                        self.record(set, "ok", &version, &notes);
                        let store = Store::new(self.paths.queue.clone());
                        let stop = || halt_requested(&store, &job.id).is_some();
                        let gate = Gate::new(self.paths);
                        pruned = versioned::prune(&base.join(set), keep, &version, &gate, &stop);
                    }
                    Err(e) => {
                        let msg = format!("{e:#}");
                        self.record(set, "failed", "", &msg);
                        job.state = JobState::Failed;
                        job.error = Some(msg);
                    }
                }
                // An entry whose URLs cannot all be probed now has nothing to compare later.
                let refused: Vec<bad::Entry> = refused
                    .into_iter()
                    .filter_map(|mut e| {
                        e.seen = e
                            .urls
                            .iter()
                            .map(|u| self.resolver.dl.probe(u))
                            .collect::<Option<_>>()?;
                        Some(e)
                    })
                    .collect();
                for u in refused.iter().filter_map(|e| e.urls.first()) {
                    if !job.reported.contains(u) {
                        job.reported.push(u.clone());
                    }
                }
                bad::record(&base.join(set), refused);
                if kind != JobKind::Kit
                    && let Err(e) = index::write(self.cat, &root.join("preserver"))
                {
                    tracing::warn!("index: {e:#}");
                }
                // The version is out; the next run of the job does the rest.
                if pruned.is_err() {
                    job.state = self.halted(job);
                    return;
                }
            }
            JobState::Failed => {
                self.record(set, "failed", "", job.error.as_deref().unwrap_or_default());
            }
            _ => return,
        }
        let units = if kind == JobKind::Kit {
            self.assemble_kit(job, root);
            // It assembles after a failed fetch too, and that alone may have mended `kit/`.
            vec![".state/kit".to_string(), "kit".to_string()]
        } else if job.state == JobState::Done {
            vec![format!("public/{set}")]
        } else {
            return;
        };
        self.recheck(job, root, &units);
    }

    /// Looks at the findings of `units` again: what a job replaced or pruned should not stay on
    /// the list until the next verify run.
    fn recheck(&self, job: &Job, root: &Path, units: &[String]) {
        let store = Store::new(self.paths.queue.clone());
        let looked = scrub::recheck(
            &self.paths_at(root),
            &job.drive,
            units,
            &|| matches!((self.locate)(&job.drive), DriveAt::Mounted(p) if p == root),
            &|| halt_requested(&store, &job.id).is_some(),
        );
        if let Err(e) = looked {
            tracing::warn!("{units:?}: not all findings were looked at again: {e:#}");
        }
    }

    /// Puts what arrived in its places, also when other files failed, and fails the job while
    /// something it should have mended is still damaged. With the kit's inputs good, a damaged
    /// kit is built again by a job of its own.
    fn settle_repair(&self, job: &mut Job, root: &Path, ok: &[usize]) {
        let rep = self.repairs().remove(&job.id);
        let paths = self.paths_at(root);
        if matches!(
            job.state,
            JobState::Done | JobState::Failed | JobState::Canceled
        ) {
            self.resolved().remove(&job.id);
        }
        let store = Store::new(self.paths.queue.clone());
        let mut res = Err(Stopped.into());
        if let (Some(rep), JobState::Done | JobState::Failed) = (rep, job.state) {
            let env = repair::Env {
                paths: &paths,
                drive: &job.drive,
                locate: self.locate,
                stop: &|| halt_requested(&store, &job.id).is_some(),
            };
            res = repair::settle(&env, rep, ok, &job.id);
        } else if job.state != JobState::Canceled {
            // The planner failed, or the next run goes on with what is in `.state/repair`.
            return;
        }
        let error = match res {
            Ok(done) => {
                if done.kit
                    && let Err(e) = enqueue_kit(&store, &job.drive, true)
                {
                    tracing::warn!("queue the kit: {e:#}");
                }
                match done.left.len() {
                    0 => None,
                    1 => Some(format!("not repaired: {}", done.left[0])),
                    n => Some(format!("{n} files not repaired: {}", done.left.join("; "))),
                }
            }
            Err(e) if e.is::<Stopped>() => {
                let pause = job.state != JobState::Canceled
                    && halt_requested(&store, &job.id) != Some(Halt::Cancel);
                job.state = if pause {
                    JobState::Paused
                } else {
                    if let Err(e) = repair::discard(&paths.archive()) {
                        tracing::warn!("repair: {e:#}");
                    }
                    JobState::Canceled
                };
                return;
            }
            Err(_) if !matches!((self.locate)(&job.drive), DriveAt::Mounted(p) if p == root) => {
                job.state = JobState::Blocked(BlockReason::DriveAbsent);
                job.attempts = job.attempts.saturating_sub(1);
                return;
            }
            Err(e) => Some(format!("{e:#}")),
        };
        job.known_bad = false;
        job.state = if error.is_some() {
            JobState::Failed
        } else {
            JobState::Done
        };
        job.error = error;
    }

    /// Rebuilds `kit/` after the fetch half, from the newest verified inputs. A failed fetch
    /// (offline, rate limit, a refused file) still assembles, so new scripts and a new host
    /// binary land; the job keeps the fetch error.
    fn assemble_kit(&self, job: &mut Job, root: &Path) {
        let Some(set) = self.cat.kit.as_ref() else {
            return;
        };
        let (file, store) = (
            self.paths.lock_file("kit"),
            Store::new(self.paths.queue.clone()),
        );
        // A copy holds the kit lock while it writes the kit to its target, which may hang; Pause
        // and Cancel still reach this job, the only one the download lane is running.
        let halted = std::cell::Cell::new(None);
        let stop = || {
            halted.set(halt_requested(&store, &job.id));
            halted.get().is_some()
        };
        let lock = || {
            status::lock_or_stop(&file, &stop)?.ok_or_else(|| {
                anyhow::anyhow!("stopped while waiting for a copy to release the kit")
            })
        };
        let res = (self.host)()
            .context("find the running binary")
            .and_then(|bins| {
                kit::assemble(&root.join("preserver"), set, &bins, &lock, Timestamp::now())
            });
        if let Some(h) = halted.get() {
            job.state = if h == Halt::Cancel {
                JobState::Canceled
            } else {
                JobState::Paused
            };
            return tracing::info!("kit: assembly stopped while waiting for the kit lock");
        }
        let e = match res {
            Ok(done) => {
                if done.changed {
                    tracing::info!("kit: assembled");
                }
                if !done.kept.is_empty() {
                    let note = kit::kept_note(&done.kept);
                    self.note("kit", &note);
                    if let Some(e) = job.error.as_mut() {
                        *e = format!("{e}; {note}");
                    }
                }
                return;
            }
            Err(e) => e,
        };
        let msg = format!("kit assembly: {e:#}");
        tracing::warn!("{msg}");
        let msg = match job.error.take() {
            Some(fetch) if job.state == JobState::Failed => format!("{fetch}; {msg}"),
            _ => msg,
        };
        self.record("kit", "failed", "", &msg);
        // The fetch half may have failed only by known bad files; this failure is not one.
        job.known_bad = false;
        job.state = JobState::Failed;
        job.error = Some(msg);
    }

    /// Settles a Mirror job. A repo mirror whose files all landed is committed; in every
    /// other state the generation only keeps what verified. The generation is dropped either way.
    fn settle_mirror(
        &self,
        job: &mut Job,
        set: &str,
        source: &str,
        root: &Path,
        g: Option<Gen>,
        ok: &[usize],
    ) {
        let id = format!("{set}/{source}");
        let kind = self.mirror_source(set, source).map(Source::kind);
        if job.state == JobState::Done && kind.is_none() {
            job.state = JobState::Canceled;
            return;
        }
        if let Some(mut g) = g {
            if job.state == JobState::Done && g.ready() {
                match self.commit_repo(&job.id, set, source, root, &mut g) {
                    Ok(()) => {}
                    Err(e) if e.is::<Stopped>() => job.state = self.halted(job),
                    Err(e) => {
                        job.state = JobState::Failed;
                        job.error = Some(format!("{e:#}"));
                    }
                }
            } else if let Err(e) = g.land(ok) {
                let msg = format!("done ledger: {e:#}");
                tracing::warn!("{id}: {msg}");
                job.error = Some(match job.error.take() {
                    Some(was) => format!("{was}; {msg}"),
                    None => msg,
                });
            }
        }
        if job.state == JobState::Failed {
            self.record(&id, "failed", "", job.error.as_deref().unwrap_or_default());
        }
        if job.state == JobState::Done {
            let unit = if kind == Some(Kind::Git) {
                format!("public/{set}/git/{source}.git")
            } else {
                format!("public/{id}")
            };
            self.recheck(job, root, &[unit]);
        }
    }

    /// Swaps a finished generation in and records it: `MIRRORS.toml`, the status line and the
    /// archive index. The error is `Stopped` when `job` was stopped before the swap began.
    fn commit_repo(
        &self,
        job: &str,
        set: &str,
        source: &str,
        root: &Path,
        g: &mut Gen,
    ) -> Result<()> {
        let set_dir = Self::public_dir(root).join(set);
        let tree = set_dir.join(source);
        let store = Store::new(self.paths.queue.clone());
        g.commit(|| self.moving(&|| halt_requested(&store, job).is_some()))?;
        // The swap has landed: a failure below must not turn the job into a failed one.
        if let Err(e) = self.record_repo(set, source, root, &set_dir, &tree) {
            tracing::warn!("{set}/{source}: committed, bookkeeping failed: {e:#}");
        }
        Ok(())
    }

    fn record_repo(
        &self,
        set: &str,
        source: &str,
        root: &Path,
        set_dir: &Path,
        tree: &Path,
    ) -> Result<()> {
        let head = read_header(&live_path(tree))?.context("no live.tsv after the commit")?;
        let src = self
            .mirror_source(set, source)
            .context("the source left the catalog")?;
        let names: Vec<&str> = self
            .cat
            .sets
            .iter()
            .filter(|s| s.name == set)
            .flat_map(|s| &s.sources)
            .map(|s| s.name.as_str())
            .collect();
        let g16 = head.generation[..16].to_string();
        index::record_mirror(
            set_dir,
            &names,
            index::Mirror {
                name: source.to_string(),
                kind: "repo".into(),
                url: src.url.clone(),
                updated: head.at.to_string(),
                bytes: head.bytes,
                files: Some(head.files),
                generation: Some(g16.clone()),
                license: src.license.clone(),
            },
        )?;
        self.record(&format!("{set}/{source}"), "ok", &g16, "");
        if let Err(e) = index::write(self.cat, &root.join("preserver")) {
            tracing::warn!("index: {e:#}");
        }
        Ok(())
    }

    /// One `info/refs` request: whether the URL speaks smart http, and where it says to go.
    fn probe(&self, url: &str) -> String {
        let dl = self.resolver.dl;
        let mut remote = Remote::new(
            dl.agent(),
            dl.throttle(),
            Arc::default(),
            1 << 20,
            Arc::default(),
        );
        let url = format!(
            "{}/info/refs?service=git-upload-pack",
            url.trim_end_matches('/')
        );
        let head = remote
            .get(&url, &url, std::iter::empty::<&str>())
            .map_err(std::io::Error::other)
            .and_then(|mut r| {
                let mut head = String::new();
                r.headers.read_to_string(&mut head)?;
                Ok(head)
            });
        probe_text(head)
    }

    /// Resolves a set and prints what a real run would fetch.
    fn dry_run(&self, set: &Set, root: Option<&Path>, w: &mut dyn Write) -> Result<()> {
        writeln!(w, "== {} (estimate {:.1} GB)", set.name, set.estimate)?;
        let kit = self.cat.kit.as_ref().is_some_and(|k| std::ptr::eq(k, set));
        let dir = |r: &Path| {
            let base = if kit {
                Self::state_dir(r)
            } else {
                Self::public_dir(r)
            };
            base.join(&set.name)
        };
        if let Some(Err(e)) = root.map(|r| self.budget(set, &dir(r), r)) {
            writeln!(w, "   would skip: {e:#}")?;
        }
        let mut total = 0;
        let mut fetched = Vec::new();
        for src in &set.sources {
            if !src.on() {
                writeln!(w, "   {:<22} disabled: {}", src.name, src.todo)?;
                continue;
            }
            if src.kind() == Kind::Git {
                writeln!(
                    w,
                    "   {:<22} git mirror {} (estimate {:.2} GB): {}",
                    src.name,
                    src.url,
                    src.est,
                    self.probe(&src.url)
                )?;
                continue;
            }
            if src.kind().in_place() {
                writeln!(
                    w,
                    "   {:<22} repo mirror {} (estimate {:.2} GB)",
                    src.name, src.url, src.est
                )?;
                let tree = root.map(|r| Self::public_dir(r).join(&set.name).join(&src.name));
                let ctx = Ctx {
                    dl: self.resolver.dl,
                    keys: self.verifier.keys,
                    rsa: self.verifier.rsa,
                    metalink: self.metalink,
                    plain_http: self.resolver.plain_http,
                    tree: tree.as_deref().filter(|t| t.is_dir()),
                };
                let cache = self.paths.mirrors.with_file_name("repo-meta");
                let cache = cache.join(&set.name).join(&src.name);
                if let Err(e) = mirror::dry_run(&ctx, &self.walkers, src, &cache, w) {
                    writeln!(w, "   {:<22} FAILED: {e:#}", src.name)?;
                }
                continue;
            }
            let items = match self.resolver.resolve(src) {
                Ok(i) => i,
                Err(e) if src.unreleased_ok && e.downcast_ref::<NoRelease>().is_some() => {
                    writeln!(w, "   {:<22} no release yet, left out", src.name)?;
                    continue;
                }
                Err(e) => {
                    writeln!(w, "   {:<22} FAILED: {e:#}", src.name)?;
                    continue;
                }
            };
            for it in items {
                for u in [
                    Some(&it.url),
                    it.sig_url.as_ref(),
                    it.sums_url.as_ref(),
                    it.sums_sig_url.as_ref(),
                ]
                .into_iter()
                .flatten()
                {
                    fetched.push((src.name.clone(), url_base(u).to_string()));
                }
                let size = it.size.or_else(|| self.resolver.head_size(&it.url));
                total += size.unwrap_or(0);
                writeln!(
                    w,
                    "   {:<22} {:<10} {:>10}  {}",
                    src.name,
                    it.version,
                    gb(size.unwrap_or(0)),
                    it.url
                )?;
            }
        }
        writeln!(w, "   measured total {}", gb(total))?;
        if kit {
            self.dry_layout(set, root, &fetched, w)?;
        }
        Ok(())
    }

    /// The kit tree an assembly from the resolved files would build.
    fn dry_layout(
        &self,
        set: &Set,
        root: Option<&Path>,
        fetched: &[(String, String)],
        w: &mut dyn Write,
    ) -> Result<()> {
        let at = root.map_or_else(
            || "<archive>/kit/".to_string(),
            |r| format!("{}/", r.join("preserver/kit").display()),
        );
        writeln!(w, "   would assemble {at}")?;
        let bins = (self.host)().context("find the running binary")?;
        for line in kit::layout(set, fetched, &bins)? {
            writeln!(w, "     {line}")?;
        }
        Ok(())
    }
}

/// Queues a Set job per set that has a versioned source (or no enabled in-place one) and a Mirror job per
/// enabled in-place source, earlier sets first, except the jobs `skip` names. Returns each
/// job's name (`set` or `set/source`) and id.
pub(crate) fn enqueue_all(
    store: &Store,
    sets: &[&Set],
    drive: &DriveId,
    tidy: bool,
    skip: &dyn Fn(&JobKind) -> bool,
) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for (i, set) in sets.iter().enumerate() {
        let prio = u32::try_from(i).unwrap_or(u32::MAX);
        let in_place = |s: &&Source| s.on() && s.kind().in_place();
        let set_job = (!set.sources.iter().any(|s| in_place(&s))
            || set.sources.iter().any(|s| s.on() && !s.kind().in_place()))
        .then(|| {
            (
                set.name.clone(),
                JobKind::Set {
                    set: set.name.clone(),
                },
            )
        });
        let mirrors = set.sources.iter().filter(in_place).map(|s| {
            (
                format!("{}/{}", set.name, s.name),
                JobKind::Mirror {
                    set: set.name.clone(),
                    source: s.name.clone(),
                },
            )
        });
        for (name, kind) in set_job.into_iter().chain(mirrors) {
            if !skip(&kind) {
                out.push((name, store.enqueue(&kind, drive, prio, tidy)?));
            }
        }
    }
    Ok(out)
}

/// Queues the kit job: priority 0, one unfinished at a time, a stopped one retried.
pub(crate) fn enqueue_kit(store: &Store, drive: &DriveId, tidy: bool) -> Result<String> {
    store.enqueue(&JobKind::Kit, drive, 0, tidy)
}

/// A public job's name in reports and `status/public.json`.
fn job_name(kind: &JobKind) -> Option<String> {
    match kind {
        JobKind::Mirror { set, source } => Some(format!("{set}/{source}")),
        JobKind::Set { set } => Some(set.clone()),
        JobKind::Kit => Some("kit".into()),
        JobKind::Repair => Some("repair".into()),
        _ => None,
    }
}

/// Fails with every failed job's error, `(name, error, news)`, and notifies those that are
/// news, the kit and a repair apart from the sets.
fn report(failed: &[(String, String, bool)]) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    let text = |part: &[&(String, String, bool)]| {
        part.iter()
            .map(|(name, err, _)| format!("{name}: {err}"))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let (kit, rest): (Vec<_>, Vec<_>) = failed.iter().partition(|(name, ..)| name == "kit");
    let (repair, sets): (Vec<_>, Vec<_>) =
        rest.into_iter().partition(|(name, ..)| name == "repair");
    for (title, part) in [
        ("Recovery kit refresh failed", &kit),
        ("Damaged files could not be repaired", &repair),
        ("Public sync had failures", &sets),
    ] {
        if part.iter().any(|(.., news)| *news) {
            notify(true, title, &trunc(&text(part), 600));
        }
    }
    bail!(text(&failed.iter().collect::<Vec<_>>()))
}

fn downloader(cfg: &Config, paths: &Paths) -> Downloader {
    let token = crate::config::hf_token(&paths.cfg).unwrap_or_else(|e| {
        tracing::warn!("Hugging Face token: {e:#}");
        None
    });
    Downloader::new(
        client::agent(client::os_roots()),
        Arc::new(Throttle::from_mbit(cfg.bandwidth_mbit)),
        CHECKPOINT,
    )
    .with_hf_token(token)
    .with_gate(Gate::new(paths))
}

/// Queues the models added in Settings, after the catalog sets. A paused job stays paused.
/// Nothing is queued when no model is configured.
pub(crate) fn enqueue_user_models(
    store: &Store,
    cfg: &Config,
    tidy: bool,
) -> Result<Option<String>> {
    if cfg.models.is_empty() {
        return Ok(None);
    }
    let paused = store.jobs()?.iter().any(|j| {
        j.state == JobState::Paused && matches!(&j.kind, JobKind::Set { set } if set == USER_MODELS)
    });
    if paused {
        return Ok(None);
    }
    Ok(Some(store.enqueue(
        &JobKind::Set {
            set: USER_MODELS.to_string(),
        },
        &cfg.primary_uuid,
        u32::MAX,
        tidy,
    )?))
}

/// Keeps the shared bucket at the rate `config.toml` gives for the time of day. The file is
/// read again only when its mtime or length changes; a config that stops loading keeps the
/// last good one.
type Seen = (Option<(SystemTime, u64)>, Option<Config>);

struct Limit<'a> {
    dir: &'a Path,
    throttle: Arc<Throttle>,
    seen: Mutex<Seen>,
}

impl Limit<'_> {
    fn refresh(&self) {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let stamp = std::fs::metadata(self.dir.join("config.toml"))
            .and_then(|m| Ok((m.modified()?, m.len())))
            .ok();
        if seen.0 != stamp {
            seen.0 = stamp;
            match Config::load(self.dir) {
                Ok(c) => seen.1 = Some(c),
                Err(e) => tracing::warn!(
                    "bandwidth: config.toml does not load, keeping the last limit: {e:#}"
                ),
            }
        }
        let Some(cfg) = &seen.1 else {
            return;
        };
        let mbit = cfg.mbit_at(Zoned::now().datetime());
        if self.throttle.set_mbit(mbit) {
            if mbit == 0 {
                tracing::info!("download limit now off");
            } else {
                tracing::info!("download limit now {mbit} Mbit/s");
            }
        }
    }
}

fn notify(urgent: bool, title: &str, body: &str) {
    platform::notify(urgent, title, body);
}

fn public<'a>(cat: &'a Catalog, paths: &'a Paths, cfg: &Config, dl: &'a Downloader) -> Public<'a> {
    Public {
        cat,
        paths,
        resolver: Resolver {
            dl,
            gh_api: GH_API,
            hf_base: HF_BASE,
            plain_http: false,
            stop: &never,
        },
        verifier: Verifier {
            keys: keys::EMBEDDED,
            rsa: keys::ALPINE,
            sigsum: &keys::SIGSUM,
            release: keys::RELEASE,
            tofu: &paths.tofu,
            note: &notify,
        },
        reserve_percent: cfg.reserve_percent,
        free: &platform::disk_free,
        staged: Mutex::new(HashMap::new()),
        resolved: Mutex::new(HashMap::new()),
        gens: Mutex::new(HashMap::new()),
        walkers: WALKERS,
        metalink: mirror::FEDORA_METALINK,
        host: &kit::running,
        locate: &platform::locate,
        repairs: Mutex::new(HashMap::new()),
    }
}

/// Runs the queue worker until nothing is runnable. The caller holds the queue lock.
fn work(p: &Public, store: &Store, dl: &Downloader, pass: Pass, primary: &DriveId) -> Result<()> {
    let limit = Limit {
        dir: &p.paths.cfg,
        throttle: dl.throttle(),
        seen: Mutex::default(),
    };
    Worker {
        store,
        dl,
        plan: &|job, root, ok, stop| p.plan(job, root, ok, stop),
        settle: &|job, root, ok| p.settle(job, root, ok),
        drive: p.locate,
        limit: &|| limit.refresh(),
    }
    .run(pass)?;

    // A repair canceled while it stood still was never settled: what it had fetched goes here.
    let waits = |j: &Job| {
        j.kind == JobKind::Repair
            && j.drive.matches(primary.as_str())
            && !matches!(j.state, JobState::Done | JobState::Canceled)
    };
    if let DriveAt::Mounted(root) = (p.locate)(primary)
        && !store.jobs()?.iter().any(waits)
        && let Err(e) = repair::discard(&p.paths_at(&root).archive())
    {
        tracing::warn!("repair: {e:#}");
    }
    Ok(())
}

/// `preserver queue run`.
pub(crate) fn queue_run(paths: &Paths, cfg: &Config) -> Result<()> {
    let Some(_lock) = status::try_lock(&paths.lock_file("queue"))? else {
        println!("queued; worker running");
        return Ok(());
    };
    let cat = Catalog::embedded()?;
    let dl = downloader(cfg, paths);
    work(
        &public(&cat, paths, cfg, &dl),
        &Store::new(paths.queue.clone()),
        &dl,
        Pass::FRESH,
        &cfg.primary_uuid,
    )
}

/// One pass of the daemon's download lane. It skips without a word when a CLI run holds the
/// queue or nothing is runnable, so an idle tick writes nothing. The config and the
/// downloader are rebuilt per pass; the bandwidth limit also follows config edits while a job runs (`Limit`).
pub(crate) fn daemon_pass(paths: &Paths, pass: Pass) -> Result<()> {
    let Some(_lock) = status::try_lock(&paths.lock_file("queue"))? else {
        return Ok(());
    };
    let store = Store::new(paths.queue.clone());
    if !runnable(&store, Lane::Download, pass)? {
        return Ok(());
    }
    let cfg = Config::load(&paths.cfg)?;
    let cat = Catalog::embedded()?;
    let dl = downloader(&cfg, paths);
    let start = Timestamp::now();
    // Same lock order as run(): queue, then public.
    status::job(&mut paths.clone(), "public", |paths| {
        let p = public(&cat, paths, &cfg, &dl);
        work(&p, &store, &dl, pass, &cfg.primary_uuid)?;
        report(&reap(&store, start)?)
    })
}

/// Removes the jobs that ended well and returns those that failed since `start`, for `report`.
/// Nobody waits on the result of a daemon pass, unlike `run`, so it tidies up.
fn reap(store: &Store, start: Timestamp) -> Result<Vec<(String, String, bool)>> {
    let mut failed = Vec::new();
    for j in store.jobs()? {
        let Some(name) = job_name(&j.kind) else {
            continue;
        };
        match j.state {
            JobState::Done | JobState::Canceled => store.remove(&j.id)?,
            // A file skipped as known bad was reported when it first failed.
            JobState::Failed if j.updated >= start => {
                failed.push((name, j.error.unwrap_or_default(), !j.known_bad));
            }
            _ => {}
        }
    }
    Ok(failed)
}

/// `preserver public --list`: the sets in priority order with their variants, estimated and,
/// when the primary is connected, measured in its newest version.
pub(crate) fn list_report(paths: &mut Paths, cfg: &Config) -> Result<String> {
    let cat = Catalog::embedded()?;
    let (note, root) = match paths.mount(&cfg.primary_uuid) {
        Ok(()) => (String::new(), Some(paths.mnt.clone())),
        Err(e) => (format!("note: {e:#}, so sizes are estimates only\n"), None),
    };
    let st = status::Status::read(&paths.status_file("public"));
    let mut out = note + &list_text(&cat, root.as_deref(), &st)?;
    if let Some(set) = listed_models(cfg, root.as_deref()) {
        list_set(&mut out, &set, root.as_deref(), &st);
    }
    Ok(out)
}

/// The `user-models` set as `--list` shows it: what its newest version on the drive holds, else
/// the models in the config. `None` when there are neither.
fn listed_models(cfg: &Config, root: Option<&Path>) -> Option<Set> {
    let mut set = cfg.models_set();
    let dir = root.map(|r| Public::public_dir(r).join(USER_MODELS));
    if let Some(dir) = dir
        && let Some(v) = versioned::version_dirs(&dir).first()
    {
        set.sources = versioned::read_set_file(&dir.join(v).join("SET.toml"))
            .sources
            .into_iter()
            .map(|s| Source {
                name: s.name,
                kind: Some(Kind::Hf),
                ..Source::default()
            })
            .collect();
        return Some(set);
    }
    (!set.sources.is_empty()).then_some(set)
}

fn list_text(cat: &Catalog, root: Option<&Path>, st: &status::Status) -> Result<String> {
    let mut out = String::new();
    for set in cat.select(&[], false)? {
        list_set(&mut out, set, root, st);
    }
    Ok(out)
}

fn list_set(out: &mut String, set: &Set, root: Option<&Path>, st: &status::Status) {
    use std::fmt::Write as _;
    let dir = root.map(|r| Public::public_dir(r).join(&set.name));
    let newest = dir
        .as_deref()
        .and_then(|d| versioned::version_dirs(d).into_iter().next());
    let _ = writeln!(
        out,
        "{:<16} priority {:>3}  keep {}  estimate {:>7.1} GB  newest {}",
        set.name,
        set.priority,
        set.keep,
        set.estimate,
        newest.as_deref().unwrap_or("-")
    );
    // Bytes per source in the newest version: its files sit under `<version>/<source>/`.
    let mut measured = HashMap::new();
    if let (Some(dir), Some(v)) = (&dir, &newest) {
        for src in &set.sources {
            let mut files = Vec::new();
            if versioned::regular_files(&dir.join(v).join(&src.name), "", &mut files).is_ok() {
                measured.insert(src.name.as_str(), files.iter().map(|(_, n)| n).sum::<u64>());
            }
        }
    }
    for v in set.variants() {
        let bytes = newest.is_some().then(|| {
            v.sources
                .iter()
                .filter_map(|s| measured.get(s.as_str()))
                .sum::<u64>()
        });
        let _ = writeln!(
            out,
            "    {:<14} estimate {:>7.1} GB  measured {}",
            v.name,
            set.estimate_of(&v),
            bytes.map_or_else(|| "-".to_string(), gb)
        );
    }
    let mirrors = dir.as_deref().map(index::read_mirrors);
    for src in set.sources.iter().filter(|s| s.on() && s.kind().in_place()) {
        let line = st
            .sets
            .iter()
            .find(|x| x["name"] == format!("{}/{}", set.name, src.name));
        let field = |k: &str| line.and_then(|x| x[k].as_str()).unwrap_or("-");
        let size = match (src.kind(), &dir) {
            (Kind::Git, _) => mirrors
                .as_ref()
                .and_then(|m| m.mirror.iter().find(|m| m.name == src.name))
                .map(|m| m.bytes),
            (_, Some(d)) => read_header(&live_path(&d.join(&src.name)))
                .ok()
                .flatten()
                .map(|h| h.bytes),
            _ => None,
        };
        let _ = writeln!(
            out,
            "    {:<14} mirror {}  gen {}  {}",
            src.name,
            field("state"),
            field("version"),
            size.map_or_else(|| "-".to_string(), gb)
        );
    }
}

/// `preserver public [SET...] [--dry-run] [--first-pass] [--foreground] [--recheck]`.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the CLI's flags, passed straight through"
)]
pub(crate) fn run(
    paths: &mut Paths,
    cfg: &Config,
    names: &[String],
    dry: bool,
    first_pass: bool,
    foreground: bool,
    recheck: bool,
) -> Result<()> {
    let cat = Catalog::embedded()?;
    let sets = cat.select(names, first_pass)?;
    if dry {
        let mounted = paths.mount(&cfg.primary_uuid);
        if let Err(e) = &mounted {
            println!("note: {e:#}, so budgets are unchecked");
        }
        let dl = downloader(cfg, paths);
        let p = public(&cat, paths, cfg, &dl);
        let root = mounted.is_ok().then_some(paths.mnt.as_path());
        let mut out = std::io::stdout().lock();
        for set in sets {
            p.dry_run(set, root, &mut out)?;
        }
        if names.is_empty() {
            let added = cfg.models_set();
            if !added.sources.is_empty() {
                p.dry_run(&added, root, &mut out)?;
            }
        }
        return Ok(());
    }
    actions::mount(&cfg.primary_uuid);
    let store = Store::new(paths.queue.clone());
    let Some((_lock, ids)) = actions::handoff(paths, "queue", foreground, |tidy| {
        let mut ids: Vec<String> = enqueue_all(&store, &sets, &cfg.primary_uuid, tidy, &|_| false)?
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        if names.is_empty() {
            ids.push(enqueue_kit(&store, &cfg.primary_uuid, tidy)?);
            if let Some(id) = enqueue_user_models(&store, cfg, tidy)? {
                ids.push(id);
            }
        }
        if recheck {
            // A retry too, so a job running now runs again when it stops, rechecking.
            for id in &ids {
                store.edit_control(Some(id), |c| {
                    c.retry += 1;
                    c.recheck += 1;
                })?;
            }
        }
        Ok(ids)
    })?
    else {
        return Ok(());
    };
    foreground_work(paths, cfg, &cat, &store, &ids)
}

/// `foreground_work` for a job another command queued.
pub(crate) fn run_here(
    paths: &mut Paths,
    cfg: &Config,
    store: &Store,
    ids: &[String],
) -> Result<()> {
    foreground_work(paths, cfg, &Catalog::embedded()?, store, ids)
}

/// Works the queue here, the lane lock held, and reports the jobs in `ids`.
fn foreground_work(
    paths: &mut Paths,
    cfg: &Config,
    cat: &Catalog,
    store: &Store,
    ids: &[String],
) -> Result<()> {
    let dl = downloader(cfg, paths);
    status::job(paths, "public", |paths| {
        let p = public(cat, paths, cfg, &dl);
        work(&p, store, &dl, Pass::FRESH, &cfg.primary_uuid)?;
        let mut failed = Vec::new();
        for id in ids {
            let job = store.job(id)?;
            let Some(name) = job_name(&job.kind) else {
                continue;
            };
            match job.state {
                JobState::Done => {}
                JobState::Failed => {
                    failed.push((name, job.error.unwrap_or_default(), !job.known_bad));
                }
                s => println!("{name}: {s} (job {id})"),
            }
        }
        report(&failed)
    })
}

/// `preserver kit [--dry-run] [--foreground]`: fetches the recovery kit's inputs into
/// `<archive>/.state/kit/<version>/` and assembles `<archive>/kit/` from them.
pub(crate) fn run_kit(paths: &mut Paths, cfg: &Config, dry: bool, foreground: bool) -> Result<()> {
    let cat = Catalog::embedded()?;
    let kit = cat.kit.as_ref().context("the catalog has no [kit]")?;
    if dry {
        let mounted = paths.mount(&cfg.primary_uuid);
        if let Err(e) = &mounted {
            println!("note: {e:#}, so the budget is unchecked");
        }
        let dl = downloader(cfg, paths);
        let p = public(&cat, paths, cfg, &dl);
        let root = mounted.is_ok().then_some(paths.mnt.as_path());
        let mut out = std::io::stdout().lock();
        p.dry_run(kit, root, &mut out)?;
        writeln!(
            out,
            "   would publish into {}",
            root.map_or_else(
                || "<archive>/.state/kit/<date>/".to_string(),
                |r| format!("{}/<date>/", Public::state_dir(r).join("kit").display())
            )
        )?;
        return Ok(());
    }
    actions::mount(&cfg.primary_uuid);
    let store = Store::new(paths.queue.clone());
    let Some((_lock, ids)) = actions::handoff(paths, "queue", foreground, |tidy| {
        Ok(vec![enqueue_kit(&store, &cfg.primary_uuid, tidy)?])
    })?
    else {
        return Ok(());
    };
    foreground_work(paths, cfg, &cat, &store, &ids)
}

#[cfg(test)]
#[path = "../mirror/gate_tests.rs"]
mod gate_tests;
#[cfg(test)]
mod tests;
