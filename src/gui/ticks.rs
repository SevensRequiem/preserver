//! What the Drives page shows and saves, without the window: the list of what a drive can store,
//! ticks to `--sets` tokens and back, the total against the room, and a drive that is not there.

use crate::catalog::Catalog;
use crate::config::{Config, DriveId, USER_MODELS, valid_folder_name};
use crate::copy::{check_owned, parts, walk};
use crate::platform::DriveAt;
use crate::public::gb;
use crate::public::versioned::version_dirs;
use crate::queue::Target;
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};

const GITHUB_TREE: &str = "github-repos-personal";
const KIT: &str = "kit";
const KIT_EXTRA: &str = "kit-extra";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Group {
    Personal,
    Kit,
    Sets,
}

/// One tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Item {
    /// The name `--sets` takes.
    pub token: String,
    pub title: String,
    pub group: Group,
    /// On the primary; `None` when it is not mounted or cannot be read.
    pub bytes: Option<u64>,
    pub note: String,
    /// A set the rule names and the catalog no longer has.
    pub lost: bool,
    /// The files on the primary a copy only ever adds to a drive, by path below `preserver/`:
    /// the archives of a personal part, and `kit-extra/`.
    files: Vec<(String, u64)>,
    /// Folder tokens of the rule in another spelling that a run takes for this same folder.
    also: Vec<String>,
}

impl Item {
    fn new(token: &str, title: &str, group: Group) -> Self {
        Self {
            token: token.into(),
            title: title.into(),
            group,
            bytes: None,
            note: String::new(),
            lost: false,
            files: Vec::new(),
            also: Vec::new(),
        }
    }

    /// Lists what `tree` holds, with `busy` as the copy's scan reads it, and adds it to the size.
    fn add_files(&mut self, archive: &Path, tree: &str, busy: bool) {
        let mut files = Vec::new();
        if walk(&archive.join(tree), tree, busy, &mut files).is_err() {
            self.bytes = None;
            return;
        }
        let files = files.into_iter().map(|(rel, len, _)| (rel, len));
        self.files.extend(files);
        let sum: u64 = self.files.iter().map(|(_, len)| len).sum();
        self.bytes = self.bytes.map(|b| b + sum);
    }

    /// The size, as it stands beside the tick.
    pub(super) fn size(&self) -> String {
        self.bytes.map_or_else(|| "size unknown".into(), gb)
    }
}

/// What the files below a directory take; `None` when it cannot be read.
fn size(dir: &Path) -> Option<u64> {
    let mut files = Vec::new();
    walk(dir, "", false, &mut files).ok()?;
    Some(files.iter().map(|(_, len, _)| len).sum())
}

fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

fn personal_items(
    cfg: &Config,
    archive: Option<&Path>,
    spelling: &dyn Fn(&Path, &str) -> Option<String>,
) -> Vec<Item> {
    let mut github = Item::new(parts::GITHUB, "GitHub backups", Group::Personal);
    if let Some(a) = archive {
        github.bytes = Some(0);
        github.add_files(a, GITHUB_TREE, true);
        if !parts::has_github(a) {
            github.note = "not backed up yet".into();
        }
    }
    let mut out = vec![github];
    let mut seen = BTreeSet::new();
    let folder = |name: &str, dir: Option<&str>| {
        let mut i = Item::new(&parts::local(name), name, Group::Personal);
        let backed_up = |a: &Path| dir.is_some_and(|d| parts::has_folder(a, d));
        if archive.is_some_and(|a| !backed_up(a)) {
            i.note = "not backed up yet".into();
        }
        i.bytes = archive.map(|_| 0);
        if let (Some(a), Some(d)) = (archive, dir) {
            i.add_files(a, &format!("{}/{d}", parts::LOCAL_TREE), true);
        }
        i
    };
    for f in &cfg.local {
        let dir = archive.and_then(|a| spelling(a, &f.name));
        out.push(folder(&f.name, dir.as_deref()));
        seen.extend(dir);
    }
    let dirs = archive.map_or_else(Vec::new, |a| dir_names(&a.join(parts::LOCAL_TREE)));
    for d in dirs {
        if valid_folder_name(&d) && !seen.contains(&d) {
            let mut i = folder(&d, Some(&d));
            i.note = if i.note.is_empty() {
                "no longer in config.toml; its archives are still on the primary"
            } else {
                "not in config.toml, and the primary has nothing of it"
            }
            .into();
            out.push(i);
        }
    }
    out
}

fn set_items(cat: &Catalog, archive: Option<&Path>) -> Vec<Item> {
    let mut sets: Vec<_> = cat.sets.iter().collect();
    sets.sort_by_key(|s| s.priority);
    let newest = |name: &str| {
        let dir = archive?.join("public").join(name);
        Some(match version_dirs(&dir).first() {
            Some(v) => (size(&dir.join(v)), true),
            None => (Some(0), false),
        })
    };
    let mut out = Vec::new();
    for s in sets {
        let mut i = Item::new(&s.name, &s.title, Group::Sets);
        let (in_place, whole) = s.primary_only();
        let have = newest(&s.name);
        i.bytes = have.and_then(|(bytes, _)| bytes);
        if whole {
            i.note = "nothing of it is copied: git mirrors and repo trees stay on the primary only"
                .into();
        } else {
            let mut notes = Vec::new();
            if have.is_some_and(|(_, there)| !there) {
                notes.push("nothing on the primary yet".to_string());
            }
            if !in_place.is_empty() {
                notes.push(format!(
                    "not copied: {} (git mirrors and repo trees stay on the primary only)",
                    in_place.join(", ")
                ));
            }
            i.note = notes.join("; ");
        }
        out.push(i);
    }
    let mut models = Item::new(USER_MODELS, "Models added in Settings", Group::Sets);
    let have = newest(USER_MODELS);
    models.bytes = have.and_then(|(bytes, _)| bytes);
    if have.is_some_and(|(_, there)| !there) {
        models.note = "nothing on the primary yet".into();
    }
    out.push(models);
    out
}

/// Everything a drive can store, with sizes from the `preserver/` of a mounted primary, and what
/// the rule's `tokens` name besides. Reads whole trees: not for the UI thread.
pub(super) fn items(
    cat: &Catalog,
    cfg: &Config,
    archive: Option<&Path>,
    tokens: &[String],
) -> Vec<Item> {
    items_spelled(cat, cfg, archive, tokens, &parts::spelling)
}

fn items_spelled(
    cat: &Catalog,
    cfg: &Config,
    archive: Option<&Path>,
    tokens: &[String],
    spelling: &dyn Fn(&Path, &str) -> Option<String>,
) -> Vec<Item> {
    let mut out = personal_items(cfg, archive, spelling);
    let mut kit = Item::new(
        KIT,
        "Recovery kit, with your own files in kit-extra/",
        Group::Kit,
    );
    if let Some(a) = archive {
        kit.bytes = size(&a.join(KIT));
        kit.add_files(a, KIT_EXTRA, false);
    }
    out.push(kit);
    out.extend(set_items(cat, archive));
    for t in tokens {
        let not = parts::left_out(t);
        let name = not.unwrap_or(t);
        if name.is_empty() || name == parts::ALL || out.iter().any(|i| i.token == name) {
            continue;
        }
        if let Some(f) = parts::folder(name) {
            // As `parts::on_primary` maps it: a primary that ignores case has one directory for
            // `Docs` and `docs`.
            let dir = |f: &str| archive.and_then(|a| spelling(a, f));
            let there = dir(f);
            let same = |i: &&mut Item| {
                there.is_some() && parts::folder(&i.token).is_some_and(|g| dir(g) == there)
            };
            if let Some(i) = out.iter_mut().find(same) {
                i.also.push(name.to_string());
                continue;
            }
            let mut i = Item::new(name, f, Group::Personal);
            i.note = match archive {
                Some(_) => "not in config.toml, and the primary has nothing of it",
                None => "not in config.toml",
            }
            .into();
            out.insert(1, i);
        } else if not.is_none() {
            let mut i = Item::new(name, name, Group::Sets);
            i.note =
                "no longer in the catalog: the rule does not run until this is unticked".into();
            i.lost = true;
            out.push(i);
        }
    }
    out
}

/// What is ticked. `on` holds the single ticks as shown; an unticked one under `later` or
/// `personal` is an exception to it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Ticks {
    /// Everything, also what is added later.
    pub later: bool,
    /// All personal backups, also ones added later.
    pub personal: bool,
    on: BTreeSet<String>,
}

impl Ticks {
    /// The ticks that show a rule's tokens, read as `rules::resolve_sets` does.
    pub(super) fn of(tokens: &[String], items: &[Item]) -> Self {
        let plus = |n: &str| tokens.iter().any(|t| t == n);
        let minus = |n: &str| tokens.iter().any(|t| parts::left_out(t) == Some(n));
        let mut named = tokens
            .iter()
            .filter(|t| !t.is_empty() && parts::left_out(t).is_none())
            .peekable();
        let later = named.peek().is_none();
        let some_part = named.any(|t| parts::is_part(t));
        let personal = !minus(parts::ALL) && (plus(parts::ALL) || !some_part);
        let all = |i: &Item| {
            if i.group == Group::Personal {
                personal
            } else {
                later
            }
        };
        let on = items
            .iter()
            .filter(|i| {
                let named =
                    |by: &dyn Fn(&str) -> bool| by(&i.token) || i.also.iter().any(|t| by(t));
                !named(&minus) && (all(i) || named(&plus))
            })
            .map(|i| i.token.clone())
            .collect();
        Self {
            later,
            personal,
            on,
        }
    }

    pub(super) fn has(&self, token: &str) -> bool {
        self.on.contains(token)
    }

    pub(super) fn set(&mut self, token: &str, on: bool) {
        if on {
            self.on.insert(token.to_string());
        } else {
            self.on.remove(token);
        }
    }

    /// Ticking "everything" ticks all there is; unticking it leaves the single ticks.
    pub(super) fn set_later(&mut self, on: bool, items: &[Item]) {
        self.later = on;
        if on {
            self.personal = true;
            self.on = items.iter().map(|i| i.token.clone()).collect();
        }
    }

    /// Unticked beside "everything" it leaves out every personal backup: `--sets` has no words
    /// for everything with only some of them that would hold for a folder added later.
    pub(super) fn set_personal(&mut self, on: bool, items: &[Item]) {
        self.personal = on;
        if on || self.later {
            for i in items.iter().filter(|i| i.group == Group::Personal) {
                self.set(&i.token, on);
            }
        }
    }

    /// Whether a single personal backup can be ticked.
    pub(super) fn parts_open(&self) -> bool {
        self.personal || !self.later
    }

    /// The tokens a rule keeps for these ticks, or `None` when nothing is ticked.
    pub(super) fn tokens(&self, items: &[Item]) -> Option<Vec<String>> {
        if self.on.is_empty() {
            return None;
        }
        let list = |on: bool, personal: bool| {
            items
                .iter()
                .filter(move |i| self.has(&i.token) == on)
                .filter(move |i| (i.group == Group::Personal) == personal)
        };
        let mut out = Vec::new();
        if self.personal {
            if !self.later {
                out.push(parts::ALL.to_string());
            }
            out.extend(list(false, true).map(|i| format!("-{}", i.token)));
        } else {
            let named: Vec<String> = list(true, true).map(|i| i.token.clone()).collect();
            if self.later || named.is_empty() {
                out.push(format!("-{}", parts::ALL));
            } else {
                out.extend(named);
            }
        }
        if self.later {
            let not = list(false, false).filter(|i| !i.lost);
            out.extend(not.map(|i| format!("-{}", i.token)));
        } else {
            out.extend(list(true, false).map(|i| i.token.clone()));
        }
        Some(out)
    }
}

/// The room on a target: what is free, and what the copy there takes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Room {
    pub free: u64,
    /// The kit and the directories in `public/`, which a run may replace.
    held: BTreeMap<String, u64>,
    /// The personal files and `kit-extra/`, which no run deletes, by path below `preserver/`.
    personal: HashMap<String, u64>,
}

impl Room {
    /// Reads the target's `preserver/`: not for the UI thread. An archive no copy made is an
    /// error, as it is for a run.
    pub(super) fn read(free: u64, archive: &Path) -> Result<Self> {
        check_owned(archive)?;
        let public = archive.join("public");
        let sets = dir_names(&public);
        let mut held: BTreeMap<String, u64> = sets
            .into_iter()
            .map(|name| {
                let bytes = size(&public.join(&name)).unwrap_or_default();
                (name, bytes)
            })
            .collect();
        let tar = std::fs::symlink_metadata(archive.join("kit.tar")).map_or(0, |m| m.len());
        let kit = size(&archive.join(KIT)).unwrap_or_default() + tar;
        held.insert(KIT.into(), kit);
        let mut personal = Vec::new();
        for (tree, busy) in [
            (GITHUB_TREE, true),
            (parts::LOCAL_TREE, true),
            (KIT_EXTRA, false),
        ] {
            walk(&archive.join(tree), tree, busy, &mut personal)?;
        }
        Ok(Self {
            free,
            held,
            personal: personal
                .into_iter()
                .map(|(rel, len, _)| (rel, len))
                .collect(),
        })
    }

    /// What the ticked things may take, as `copy::plan` budgets it: the free space and what the
    /// ticked sets take now, less the reserve, and the ticked files that are there already.
    /// Everything else on the target stays and only counts against a size limit: a personal file
    /// the primary no longer has, an unticked set, and a directory that is no set here.
    fn for_ticks(&self, ticks: &Ticks, items: &[Item], cap: Option<u64>) -> u64 {
        let ticked = || items.iter().filter(|i| ticks.has(&i.token));
        let mut stays: u64 = self.personal.values().sum();
        let mut there = 0;
        for (rel, len) in ticked().flat_map(|i| &i.files) {
            match self.personal.get(rel) {
                Some(have) if have == len => there += len,
                // Copied anew over the old one.
                Some(have) => stays = stays.saturating_sub(*have),
                None => {}
            }
        }
        let mut goes = 0;
        for (name, bytes) in &self.held {
            // A set with nothing on the primary to copy leaves the target's as it is.
            if ticked().any(|i| i.token == *name && i.bytes != Some(0)) {
                goes += bytes;
            } else {
                stays += bytes;
            }
        }
        let avail = self.free + goes;
        let base = cap.map_or(avail, |c| avail.min(c.saturating_sub(stays)));
        base - base / 20 + there
    }
}

/// The line under the ticks: their sizes against the room. `room` is `None` for a drive that is
/// not there; a size limit then stands for an empty one of that size, as in `copy --dry-run`.
pub(super) fn total(
    ticks: &Ticks,
    items: &[Item],
    room: Option<&Room>,
    cap: Option<u64>,
) -> (String, bool) {
    let ticked = || items.iter().filter(|i| ticks.has(&i.token));
    let sum: u64 = ticked().filter_map(|i| i.bytes).sum();
    // What a run fails over when it does not fit; `kit-extra/` is part of it.
    let must: u64 = ticked().flat_map(|i| &i.files).map(|(_, len)| len).sum();
    let all = gb(sum);
    let unknown = ticked().any(|i| i.bytes.is_none());
    let more = if unknown {
        ", not counting what has no size here"
    } else {
        ""
    };
    let empty = cap.map(|free| Room {
        free,
        ..Room::default()
    });
    let Some(room) = room.or(empty.as_ref()) else {
        return (
            format!(
                "About {all} ticked{more}. The drive is not there, so its room is not known; a size limit gives a figure."
            ),
            true,
        );
    };
    let have = room.for_ticks(ticks, items, cap);
    let of = format!("About {all} ticked{more}, room for {}", gb(have));
    if must > have {
        (
            format!("{of}. The personal backups alone do not fit, so the copy would fail."),
            false,
        )
    } else if sum > have {
        (
            format!(
                "{of}. A run takes smaller variants of some sets and leaves out the last ones in the list."
            ),
            false,
        )
    } else {
        (format!("{of}."), true)
    }
}

/// Where a rule's target is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Place {
    /// The directory the copy's `preserver/` is in, with its free and total bytes.
    Here(PathBuf, u64, u64),
    Unmounted,
    Absent,
    Unreadable(String),
}

/// Asks udisks and the filesystem: not for the UI thread.
pub(super) fn place(
    target: &Target,
    locate: &dyn Fn(&DriveId) -> DriveAt,
    free: &dyn Fn(&Path) -> io::Result<(u64, u64)>,
) -> Place {
    let (root, asked) = match target {
        Target::Drive { id, subdir, .. } => match locate(id) {
            // A subdirectory is made by the first copy.
            DriveAt::Mounted(mnt) => (mnt.join(subdir), mnt),
            DriveAt::Unmounted => return Place::Unmounted,
            DriveAt::Absent => return Place::Absent,
        },
        Target::Dir { path } if path.is_dir() => (path.clone(), path.clone()),
        Target::Dir { .. } => return Place::Absent,
    };
    match free(&asked) {
        Ok((free, all)) => Place::Here(root, free, all),
        Err(e) => Place::Unreadable(format!("{e}")),
    }
}

impl Place {
    pub(super) fn text(&self, target: &Target) -> String {
        let dir = matches!(target, Target::Dir { .. });
        match self {
            Self::Here(_, free, all) => {
                let is = if dir { "there" } else { "plugged in" };
                format!("{is}, {} free of {}", gb(*free), gb(*all))
            }
            Self::Unmounted => "plugged in, not mounted; Run now mounts it".into(),
            Self::Absent if dir => "the directory is not there".into(),
            Self::Absent => "not plugged in; it is copied to once it is".into(),
            Self::Unreadable(e) => format!("cannot be read: {e}"),
        }
    }
}

/// The size limit as typed; empty is none.
pub(super) fn limit(text: &str) -> Result<Option<u64>> {
    Some(text.trim())
        .filter(|s| !s.is_empty())
        .map(crate::copy::rules::parse_size)
        .transpose()
}

/// A size limit as `limit` reads it back.
pub(super) fn limit_text(size: Option<u64>) -> String {
    let Some(n) = size else {
        return String::new();
    };
    [(1_000_000_000_000, "T"), (1_000_000_000, "G")]
        .into_iter()
        .find(|(unit, _)| n.is_multiple_of(*unit))
        .map_or_else(
            || n.to_string(),
            |(unit, name)| format!("{}{name}", n / unit),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::copy::plan::{Have, Inputs, Limits, SetIn, plan};
    use crate::copy::rules;
    use crate::testutil::TempDir;

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    fn cfg(folders: &[&str]) -> Config {
        use std::fmt::Write as _;
        let mut text = "owners = []\nprimary_uuid = \"0123-ABCD\"\n".to_string();
        for f in folders {
            write!(text, "[[local]]\nname = \"{f}\"\npath = \"//nas/{f}\"\n").unwrap();
        }
        Config::parse(&text).unwrap()
    }

    fn write(path: PathBuf, len: usize) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, vec![0; len]).unwrap();
    }

    /// What the tokens select, whatever their order.
    fn meaning(cat: &Catalog, tokens: &[String]) -> BTreeSet<String> {
        rules::resolve_sets(cat, tokens)
            .unwrap_or_else(|e| panic!("{tokens:?}: {e:#}"))
            .into_iter()
            .collect()
    }

    #[test]
    fn ticks_and_tokens_say_the_same() {
        let cat = Catalog::embedded().unwrap();
        let cfg = cfg(&["docs", "music"]);
        for given in [
            &[][..],
            &["-keys"],
            &["-personal"],
            &["-personal", "-kit"],
            &["-personal/local/docs", "-specs"],
            &["personal"],
            &["keys"],
            &["keys", "-personal"],
            &["kit", "keys", "-personal/github"],
            &["personal", "-personal/github", "!personal/local/docs"],
            &["personal/github"],
            &["personal/local/docs", "personal/local/music", USER_MODELS],
            &["personal/github", "personal", "specs"],
            // A folder that is gone, wanted and left out.
            &["personal/local/former", "kit"],
            &["keys", "-personal/local/former"],
            &["keys", "specs", "-specs"],
        ] {
            let given = strings(given);
            let items = items(&cat, &cfg, None, &given);
            let ticks = Ticks::of(&given, &items);
            let back = ticks.tokens(&items).unwrap();
            assert_eq!(
                meaning(&cat, &given),
                meaning(&cat, &back),
                "{given:?} {back:?}"
            );
            assert_eq!(Ticks::of(&back, &items), ticks, "{given:?} {back:?}");
            // The ticks shown are what a copy takes.
            let sets = rules::resolve_sets(&cat, &given).unwrap();
            for i in &items {
                let taken = match parts::folder(&i.token) {
                    Some(f) => parts::takes(&sets, &format!("local-personal/{f}/x")),
                    None if i.token == parts::GITHUB => {
                        parts::takes(&sets, "github-repos-personal/o/r")
                    }
                    None => sets.contains(&i.token),
                };
                assert_eq!(ticks.has(&i.token), taken, "{given:?}: {}", i.token);
            }
        }
    }

    #[test]
    fn ticking_goes_the_way_it_looks() {
        let cat = Catalog::embedded().unwrap();
        let items = items(&cat, &cfg(&["docs"]), None, &[]);
        let docs = parts::local("docs");
        let mut t = Ticks::of(&[], &items);
        assert!(t.later && t.personal && items.iter().all(|i| t.has(&i.token)));
        assert_eq!(t.tokens(&items).unwrap(), Vec::<String>::new());

        t.set("keys", false);
        t.set(&docs, false);
        assert_eq!(t.tokens(&items).unwrap(), ["-personal/local/docs", "-keys"]);
        t.set_personal(false, &items);
        assert!(!t.has(parts::GITHUB) && !t.parts_open());
        assert_eq!(t.tokens(&items).unwrap(), ["-personal", "-keys"]);

        // A list of its own: what is added later stays out of it.
        t.set_later(false, &items);
        assert!(t.parts_open() && t.has("specs") && !t.has("keys"));
        for i in &items {
            t.set(&i.token, false);
        }
        assert_eq!(t.tokens(&items), None, "nothing ticked is no rule");
        t.set("kit", true);
        assert_eq!(t.tokens(&items).unwrap(), ["-personal", "kit"]);
        t.set(&docs, true);
        assert_eq!(t.tokens(&items).unwrap(), ["personal/local/docs", "kit"]);
        t.set_personal(true, &items);
        assert!(t.has(parts::GITHUB));
        t.set(parts::GITHUB, false);
        assert_eq!(
            t.tokens(&items).unwrap(),
            ["personal", "-personal/github", "kit"]
        );
        t.set_later(true, &items);
        assert_eq!(t.tokens(&items).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_set_the_catalog_lost_can_be_unticked() {
        let cat = Catalog::embedded().unwrap();
        let rule = strings(&["oldset", "keys", "-olderset"]);
        let items = items(&cat, &cfg(&[]), None, &rule);
        let lost: Vec<&str> = items
            .iter()
            .filter(|i| i.lost)
            .map(|i| i.token.as_str())
            .collect();
        assert_eq!(lost, ["oldset"]);
        let mut t = Ticks::of(&rule, &items);
        assert!(t.has("oldset"));
        t.set("oldset", false);
        let tokens = t.tokens(&items).unwrap();
        assert_eq!(tokens, ["personal", "keys"]);
        assert!(rules::resolve_sets(&cat, &tokens).is_ok());
        t.set_later(true, &items);
        t.set("oldset", false);
        assert_eq!(t.tokens(&items).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn items_from_the_config_the_primary_and_the_catalog() {
        let tmp = TempDir::new();
        let a = tmp.path().join("preserver");
        write(a.join("github-repos-personal/o/r.bundle.age"), 10);
        write(a.join("local-personal/docs/2026-11/L0.tar.zst.age"), 20);
        write(a.join("local-personal/former/2026-10/L0.tar.zst.age"), 30);
        write(a.join("local-personal/not a name/x"), 1);
        write(a.join("kit/README"), 3);
        write(a.join("kit-extra/notes"), 4);
        write(a.join("public/keys/2026-10-01/s/f"), 1000);
        write(a.join("public/keys/2026-11-01/s/f"), 100);
        for v in ["2026-10-01", "2026-11-01"] {
            write(a.join("public/keys").join(v).join("SET.toml"), 0);
        }
        let cat = Catalog::embedded().unwrap();
        let cfg = cfg(&["docs", "new"]);
        let all = items(&cat, &cfg, Some(&a), &[]);
        let get = |t: &str| all.iter().find(|i| i.token == t).unwrap();
        for (token, bytes, note) in [
            ("personal/github", 10, ""),
            ("personal/local/docs", 20, ""),
            ("personal/local/new", 0, "not backed up yet"),
            ("personal/local/former", 30, "no longer in config.toml"),
            ("kit", 7, ""),
            ("keys", 100, ""),
            (USER_MODELS, 0, "nothing on the primary yet"),
        ] {
            let i = get(token);
            assert_eq!(i.bytes, Some(bytes), "{token}");
            assert!(i.note.starts_with(note), "{token}: {}", i.note);
        }
        assert_eq!(all.iter().filter(|i| i.group == Group::Personal).count(), 4);
        assert_ne!(get("keys").title, "keys");

        // Every set with a git mirror or a repo tree says what is not on a copy.
        for s in &cat.sets {
            let on = || s.sources.iter().filter(|s| s.on());
            let missing: Vec<_> = on().filter(|s| s.kind().in_place()).collect();
            let i = get(&s.name);
            assert_eq!(
                i.note.contains("stay on the primary only"),
                !missing.is_empty()
            );
            if missing.len() == on().count() && !missing.is_empty() {
                assert!(i.note.contains("nothing of it"), "{}", i.note);
            } else {
                assert!(
                    missing.iter().all(|m| i.note.contains(&m.name)),
                    "{}",
                    i.note
                );
            }
        }

        // 'init' makes the directory for the key: that is no backup.
        std::fs::remove_dir_all(a.join("github-repos-personal")).unwrap();
        write(a.join("github-repos-personal/identity.age"), 5);
        let fresh = items(&cat, &cfg, Some(&a), &[]);
        assert_eq!(fresh[0].token, parts::GITHUB);
        assert_eq!(fresh[0].note, "not backed up yet");

        // Without the primary the list is the same, but for what only it knows.
        let blind = items(&cat, &cfg, None, &[]);
        assert_eq!(blind.len(), all.len() - 1);
        assert!(blind.iter().all(|i| i.bytes.is_none()));
        assert_eq!(blind[0].size(), "size unknown");
    }

    /// A first backup that failed leaves its directory, or a half-written archive in it.
    #[test]
    fn a_folder_without_an_archive_is_not_backed_up() {
        let tmp = TempDir::new();
        let a = tmp.path().join("preserver");
        for d in ["empty", "gone"] {
            std::fs::create_dir_all(a.join("local-personal").join(d).join("2026-11")).unwrap();
        }
        write(a.join("local-personal/half/2026-11/L0.tar.zst.age.tmp"), 5);
        let items = personal_items(&cfg(&["empty", "half"]), Some(&a), &parts::spelling);
        let notes: Vec<(&str, &str)> = items[1..]
            .iter()
            .map(|i| (i.title.as_str(), i.note.as_str()))
            .collect();
        assert_eq!(
            notes,
            [
                ("empty", "not backed up yet"),
                ("half", "not backed up yet"),
                (
                    "gone",
                    "not in config.toml, and the primary has nothing of it"
                ),
            ]
        );
    }

    /// The room beside the total is the budget the plan of a run works with.
    #[test]
    fn the_room_is_the_plans() {
        let tmp = TempDir::new();
        let a = tmp.path().join("preserver");
        assert_eq!(Room::read(5, &a).unwrap().free, 5, "no copy there yet");
        write(a.join(".state/copy.json"), 2);
        write(a.join("github-repos-personal/o/r.bundle.age"), 300);
        write(a.join("local-personal/music/2026-11/L0.tar.zst.age"), 500);
        write(a.join("public/keys/2026-11-01/s/f"), 1000);
        write(a.join("public/specs/2026-11-01/s/f"), 700);
        let primary = tmp.path().join("primary");
        write(primary.join("github-repos-personal/o/r.bundle.age"), 300);
        write(primary.join("public/keys/2026-11-01/s/f"), 1000);
        write(primary.join("public/keys/2026-11-01/SET.toml"), 0);
        let cat = Catalog::embedded().unwrap();
        let rule = strings(&["personal/github", "keys"]);
        let listed = items(&cat, &cfg(&["music"]), Some(&primary), &rule);
        let ticks = Ticks::of(&rule, &listed);
        let budget = |personal_kept, other_kept, cap| {
            plan(&Inputs {
                personal: Vec::new(),
                personal_kept,
                kit: None,
                sets: vec![SetIn {
                    name: "keys".into(),
                    version: "2026-11-01".into(),
                    variants: Vec::new(),
                    have: Some(Have {
                        bytes: 1000,
                        ..Have::default()
                    }),
                    stale: 0,
                }],
                other_kept,
                free: 10_000,
                cap,
                limits: Limits::of("ext4", 1),
            })
            .unwrap()
            .budget
        };
        let caps = [None, Some(5_000), Some(1_000_000), Some(100)];
        let room = Room::read(10_000, &a).unwrap();
        for cap in caps {
            let got = room.for_ticks(&ticks, &listed, cap);
            assert_eq!(got, budget(800, 700, cap) + 300, "{cap:?}");
        }

        // Archives only the target has and a directory no set has here stay, whatever is ticked,
        // and are no room for what is still to copy.
        write(a.join("github-repos-personal/gone/r.bundle.age"), 4000);
        write(a.join("public/oldset/2026-01-01/s/f"), 2000);
        let room = Room::read(10_000, &a).unwrap();
        for cap in caps {
            let got = room.for_ticks(&ticks, &listed, cap);
            assert_eq!(got, budget(4800, 2700, cap) + 300, "{cap:?}");
        }
        // 'Everything' does not take them either, nor what the primary has nothing of.
        let all = items(&cat, &cfg(&["music"]), Some(&primary), &[]);
        let ticks = Ticks::of(&[], &all);
        for cap in caps {
            let got = room.for_ticks(&ticks, &all, cap);
            assert_eq!(got, budget(4800, 2700, cap) + 300, "{cap:?}");
        }
        write(primary.join("github-repos-personal/o/new.bundle.age"), 9500);
        let more = items(&cat, &cfg(&["music"]), Some(&primary), &rule);
        let ticks = Ticks::of(&rule, &more);
        // 9500 to copy into 9500 fits to the byte (the kept 300 count on both sides).
        let room = |free| Room {
            free,
            ..room.clone()
        };
        let text = |free| total(&ticks, &more, Some(&room(free)), None).0;
        assert!(
            !text(9000).contains("the copy would fail"),
            "{}",
            text(9000)
        );
        assert!(text(8998).contains("the copy would fail"), "{}", text(8998));

        std::fs::remove_file(a.join(".state/copy.json")).unwrap();
        assert!(Room::read(5, &a).is_err(), "someone's other archive");
    }

    /// On a primary that ignores case, a rule's `docs` is the archive directory `Docs`.
    #[test]
    fn a_folder_in_another_spelling_is_one_tick() {
        let tmp = TempDir::new();
        let a = tmp.path().join("preserver");
        write(a.join("local-personal/Docs/2026-11/L0.tar.zst.age"), 20);
        write(a.join("local-personal/Former/2026-11/L0.tar.zst.age"), 30);
        let blind = |_: &Path, f: &str| {
            let names = ["Docs", "Former"];
            let hit = names.iter().find(|n| n.eq_ignore_ascii_case(f));
            hit.map(ToString::to_string)
        };
        let cat = Catalog::embedded().unwrap();
        for (folder, rule, docs, former) in [
            ("Docs", &["-personal/local/docs"][..], false, true),
            ("docs", &["-personal/local/Docs"], false, true),
            ("Docs", &["personal/local/docs"], true, false),
            ("Docs", &["-personal/local/former"], true, false),
        ] {
            let rule = strings(rule);
            let items = items_spelled(&cat, &cfg(&[folder]), Some(&a), &rule, &blind);
            let folders: Vec<&str> = items
                .iter()
                .filter_map(|i| parts::folder(&i.token))
                .collect();
            assert_eq!(folders, [folder, "Former"], "{rule:?}");
            let ticks = Ticks::of(&rule, &items);
            assert_eq!(ticks.has(&parts::local(folder)), docs, "{rule:?}");
            assert_eq!(ticks.has("personal/local/Former"), former, "{rule:?}");
            let back = ticks.tokens(&items).unwrap();
            assert_eq!(Ticks::of(&back, &items), ticks, "{rule:?} {back:?}");
        }
    }

    #[test]
    fn the_total_says_what_a_run_would_do() {
        const G: u64 = 1_000_000_000;
        let item = |token: &str, group, bytes: Option<u64>| Item {
            files: bytes
                .filter(|_| group == Group::Personal)
                .map(|n| (token.to_string(), n))
                .into_iter()
                .collect(),
            bytes,
            ..Item::new(token, token, group)
        };
        let items = [
            item(parts::GITHUB, Group::Personal, Some(10 * G)),
            item("keys", Group::Sets, Some(20 * G)),
            item("specs", Group::Sets, None),
        ];
        let room = |free| Room {
            free,
            ..Room::default()
        };
        let mut t = Ticks::of(&strings(&["personal", "keys"]), &items);
        for (at, cap, want, ok) in [
            (Some(room(100 * G)), None, "room for 95.00 GB.", true),
            (Some(room(25 * G)), None, "leaves out the last ones", false),
            (
                Some(room(100 * G)),
                Some(25 * G),
                "leaves out the last",
                false,
            ),
            (Some(room(5 * G)), None, "personal backups alone", false),
            (None, None, "room is not known", true),
            (None, Some(100 * G), "room for 95.00 GB.", true),
        ] {
            let (text, fits) = total(&t, &items, at.as_ref(), cap);
            assert!(text.starts_with("About 30.00 GB ticked,") || at.is_none());
            assert!(text.contains(want), "{text}");
            assert_eq!(fits, ok, "{text}");
        }
        t.set("specs", true);
        let (text, _) = total(&t, &items, Some(&room(100 * G)), None);
        assert!(text.contains("not counting"), "{text}");
    }

    #[test]
    fn a_drive_that_is_not_there() {
        let tmp = TempDir::new();
        let drive = Target::Drive {
            id: "4567-EF01".parse().unwrap(),
            subdir: "sub".into(),
            label: "stick".into(),
        };
        let dir = |p: PathBuf| Target::Dir { path: p };
        let free = |p: &Path| {
            assert_eq!(p, tmp.path(), "the subdirectory may not exist yet");
            Ok((3_000_000_000, 8_000_000_000))
        };
        for (target, at, want) in [
            (
                &drive,
                DriveAt::Mounted(tmp.path().into()),
                "plugged in, 3.00 GB free of 8.00 GB",
            ),
            (&drive, DriveAt::Unmounted, "plugged in, not mounted"),
            (&drive, DriveAt::Absent, "not plugged in"),
            (
                &dir(tmp.path().into()),
                DriveAt::Absent,
                "there, 3.00 GB free of 8.00 GB",
            ),
            (
                &dir(tmp.path().join("gone")),
                DriveAt::Absent,
                "the directory is not there",
            ),
        ] {
            let text = place(target, &|_| at.clone(), &free).text(target);
            assert!(text.starts_with(want), "{text}");
        }
        let broken = |_: &Path| Err(io::Error::other("no"));
        let here = |_: &DriveId| DriveAt::Mounted(tmp.path().into());
        let text = place(&drive, &here, &broken).text(&drive);
        assert_eq!(text, "cannot be read: no");
    }

    #[test]
    fn limits_read_back() {
        for n in [Some(32_000_000_000), Some(2_000_000_000_000), Some(1), None] {
            assert_eq!(limit(&limit_text(n)).unwrap(), n);
        }
        assert_eq!(limit_text(Some(32_000_000_000)), "32G");
        assert!(limit("x").is_err());
    }
}
