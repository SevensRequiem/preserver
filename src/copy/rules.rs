//! `copy.toml`: the copies that repeat. One rule per target, keyed by its place, so running
//! `preserver copy -t` again for the same target replaces the rule instead of adding one.

use super::parts;
use crate::catalog::{Catalog, RESERVED};
use crate::config::USER_MODELS;
use crate::platform;
use crate::queue::{Job, JobKind, JobState, Target};
use crate::resolve::hex;
use crate::schedule::{self, Schedule};
pub(crate) use crate::schedule::{parse_interval, show_interval};
use anyhow::{Context, Result, bail};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, Zoned};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

const HEADER: &str = "# Managed by 'preserver copy'. Change rules with 'preserver copy -t', 'copy --edit' and 'copy --remove'.\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub id: String,
    /// Seconds between runs.
    pub interval: u64,
    /// The `--sets` tokens as given (`parts::stored`), resolved per job, so a set added to the
    /// catalog later comes along.
    #[serde(default)]
    pub sets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    pub target: Target,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    rule: Vec<Rule>,
}

/// The rule id of a target: stable, short, and never a job id (those have dashes).
pub(crate) fn rule_id(target: &Target) -> String {
    hex(&Sha256::digest(target.key().as_bytes()))[..12].to_string()
}

pub(crate) fn is_rule_id(s: &str) -> bool {
    s.len() == 12
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The file is hand-editable, so every rule is checked as it would be on the command line,
/// except for its sets: a catalog that lost a set after an upgrade must not stop `--list` and
/// `--remove` or the other rules. `rule_sets` judges those where they are used.
pub(crate) fn load(file: &Path) -> Result<Vec<Rule>> {
    let text = match std::fs::read_to_string(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r.with_context(|| file.display().to_string())?,
    };
    let f: File = toml::from_str(&text).with_context(|| file.display().to_string())?;
    for r in &f.rule {
        let ok = is_rule_id(&r.id) && r.id == rule_id(&r.target) && r.interval > 0;
        if !ok {
            bail!("{}: bad rule {:?}", file.display(), r.id);
        }
        r.target
            .validate()
            .with_context(|| format!("{}: rule {}", file.display(), r.id))?;
    }
    Ok(f.rule)
}

pub(super) fn save(file: &Path, rules: Vec<Rule>) -> Result<()> {
    let body = toml::to_string(&File { rule: rules })?;
    platform::write_private(file, format!("{HEADER}{body}").as_bytes())
        .with_context(|| file.display().to_string())
}

/// Adds the rule, replacing the one for the same target. Returns whether one was replaced.
pub(crate) fn upsert(file: &Path, rule: Rule) -> Result<bool> {
    let mut rules = load(file)?;
    let before = rules.len();
    rules.retain(|r| r.id != rule.id);
    let replaced = rules.len() != before;
    rules.push(rule);
    save(file, rules)?;
    Ok(replaced)
}

/// Removes a rule; false when there is none with this id.
pub(crate) fn remove(file: &Path, id: &str) -> Result<bool> {
    let mut rules = load(file)?;
    let before = rules.len();
    rules.retain(|r| r.id != id);
    if rules.len() == before {
        return Ok(false);
    }
    save(file, rules)?;
    Ok(true)
}

/// `32G` is decimal (SD cards and sticks are sold that way), `32Gi` binary; a plain number is
/// bytes. A trailing `B` is allowed.
pub(crate) fn parse_size(s: &str) -> Result<u64> {
    let t = s.strip_suffix(['B', 'b']).unwrap_or(s);
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (digits, unit) = t.split_at(split);
    let mul: Option<u64> = match unit.to_ascii_lowercase().as_str() {
        "" => Some(1),
        "k" => Some(1_000),
        "m" => Some(1_000_000),
        "g" => Some(1_000_000_000),
        "t" => Some(1_000_000_000_000),
        "ki" => Some(1 << 10),
        "mi" => Some(1 << 20),
        "gi" => Some(1 << 30),
        "ti" => Some(1 << 40),
        _ => None,
    };
    digits
        .parse::<u64>()
        .ok()
        .zip(mul)
        .and_then(|(n, m)| n.checked_mul(m))
        .filter(|n| *n > 0)
        .with_context(|| {
            format!("bad size {s:?}: give a number with K, M, G or T (Ki, Gi... for binary)")
        })
}

/// The versioned sets a copy can hold: the catalog's, and the models added in Settings.
fn set_names(cat: &Catalog) -> impl Iterator<Item = &str> {
    cat.sets
        .iter()
        .map(|s| s.name.as_str())
        .chain([USER_MODELS])
}

fn known(cat: &Catalog, name: &str) -> bool {
    RESERVED.contains(&name) || parts::is_part(name) || set_names(cat).any(|n| n == name)
}

fn check_sets(cat: &Catalog, sets: &[String]) -> Result<()> {
    if let Some(s) = sets.iter().find(|s| !known(cat, s)) {
        bail!(
            "no set {s:?}; 'preserver public --list' shows them, besides personal (or its parts personal/github and personal/local/<folder>) and kit"
        );
    }
    Ok(())
}

/// What tokens name and what they leave out.
fn split(tokens: &[String]) -> (Vec<String>, Vec<String>) {
    let mut out = (Vec::new(), Vec::new());
    for t in tokens.iter().filter(|t| !t.is_empty()) {
        match parts::left_out(t) {
            Some(n) => out.1.push(n.to_string()),
            None => out.0.push(t.clone()),
        }
    }
    out
}

/// Whether tokens that name `plus` mean all of the personal backups, unless `-personal` says
/// otherwise: `personal` comes along unasked, but not beside a part of it.
fn all_personal(plus: &[String]) -> bool {
    plus.iter().any(|t| t == parts::ALL) || !plus.iter().any(|t| parts::is_part(t))
}

/// `--sets`: catalog sets, `user-models`, `personal` or parts of it, and `kit`; `-name` leaves one
/// out. Without a positive name everything is wanted. What comes out names each set, and
/// `personal` with a `!part` for each part left out, so that a part added later comes along.
pub(crate) fn resolve_sets(cat: &Catalog, tokens: &[String]) -> Result<Vec<String>> {
    let (plus, minus) = split(tokens);
    let named = plus.iter().any(|t| parts::is_part(t));
    let mut out: Vec<String> = if plus.is_empty() {
        RESERVED
            .into_iter()
            .chain(set_names(cat))
            .map(str::to_string)
            .collect()
    } else {
        let all = all_personal(&plus).then(|| parts::ALL.to_string());
        all.into_iter().chain(plus).collect()
    };
    check_sets(cat, &out)?;
    check_sets(cat, &minus)?;
    if named && minus.iter().any(|t| t == parts::ALL) {
        bail!(
            "-personal leaves out every personal backup, also the one --sets names; a named one comes alone without it"
        );
    }
    out.retain(|s| !minus.contains(s));
    if out.iter().any(|t| t == parts::ALL) {
        out.retain(|t| !parts::is_part(t));
        let not = minus.iter().filter(|t| parts::is_part(t));
        out.extend(not.map(|t| format!("!{t}")));
    }
    let mut seen = std::collections::HashSet::new();
    out.retain(|s| seen.insert(s.clone()));
    if out.is_empty() {
        bail!("--sets leaves nothing to copy");
    }
    Ok(out)
}

/// A saved rule's tokens less each `-name` the catalog no longer has: there is nothing for it to
/// leave out. An edit that keeps the list keeps it like this, since what is saved is checked as
/// typed names are.
pub(crate) fn without_lost(cat: &Catalog, tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|t| parts::left_out(t).is_none_or(|n| known(cat, n)))
        .cloned()
        .collect()
}

/// The sets of a saved rule. A `-name` the catalog no longer has is ignored, a wanted one
/// that is gone fails the rule.
pub(crate) fn rule_sets(cat: &Catalog, r: &Rule) -> Result<Vec<String>> {
    resolve_sets(cat, &without_lost(cat, &r.sets))
}

/// What of the sets a rule's tokens name no copy carries, or `None` when they are copied whole.
pub(crate) fn never_copied(cat: &Catalog, tokens: &[String]) -> Option<String> {
    let (plus, minus) = split(tokens);
    let of: Vec<String> = cat
        .sets
        .iter()
        .filter(|s| (plus.is_empty() || plus.contains(&s.name)) && !minus.contains(&s.name))
        .filter_map(|s| {
            let (names, whole) = s.primary_only();
            if whole {
                Some(format!("{} (all of it)", s.name))
            } else if names.is_empty() {
                None
            } else {
                Some(format!("{} ({})", s.name, names.join(", ")))
            }
        })
        .collect();
    (!of.is_empty()).then(|| {
        format!(
            "git mirrors and repo trees, which stay on the primary only: {}",
            of.join("; ")
        )
    })
}

/// What a rule's tokens store, in the names `--sets` takes.
pub(crate) fn describe(tokens: &[String]) -> String {
    let (plus, minus) = split(tokens);
    let names = |v: &[String]| v.join(", ");
    if plus.is_empty() {
        let all = "everything, also what is added later";
        return if minus.is_empty() {
            all.to_string()
        } else {
            format!("{all}, but not {}", names(&minus))
        };
    }
    let mut out: Vec<String> = Vec::new();
    let all = all_personal(&plus) && !minus.iter().any(|t| t == parts::ALL);
    if all {
        let not: Vec<String> = minus
            .iter()
            .filter(|t| parts::is_part(t))
            .cloned()
            .collect();
        out.push(if not.is_empty() {
            parts::ALL.to_string()
        } else {
            format!("{} (but not {})", parts::ALL, names(&not))
        });
    }
    for t in plus {
        let covered = t == parts::ALL || (all && parts::is_part(&t));
        if !covered && !minus.contains(&t) && !out.contains(&t) {
            out.push(t);
        }
    }
    names(&out)
}

/// The unfinished job of a rule.
fn pending<'a>(jobs: &'a [Job], id: &str) -> Option<&'a Job> {
    jobs.iter().find(|j| {
        matches!(&j.kind, JobKind::Copy { rule: Some(r), .. } if r == id)
            && !matches!(j.state, JobState::Done | JobState::Canceled)
    })
}

/// `next_text`, or why there is no next run: `copy::schedule` skips a rule whose sets the catalog
/// no longer has. A job from before that goes on as it was queued.
pub(super) fn next_or_why_not(
    cat: &Catalog,
    r: &Rule,
    jobs: &[Job],
    last: Option<Timestamp>,
    now: &Zoned,
) -> String {
    let goes_on = pending(jobs, &r.id).is_some_and(|j| {
        matches!(
            j.state,
            JobState::Queued | JobState::Running { .. } | JobState::Blocked(_)
        )
    });
    match rule_sets(cat, r) {
        Err(e) if !goes_on => format!("does not run: {e:#}; edit the rule or remove it"),
        _ => next_text(r, jobs, last, now),
    }
}

/// When a rule runs next, for people: `last` is its last run as `due` counts it.
fn next_text(r: &Rule, jobs: &[Job], last: Option<Timestamp>, now: &Zoned) -> String {
    let job = pending(jobs, &r.id);
    let since = match job.map(|j| (&j.state, j.updated)) {
        Some((JobState::Queued, _)) => return "queued".into(),
        Some((JobState::Running { .. }, _)) => return "running now".into(),
        Some((JobState::Blocked(_), _)) => return "once the drive is there".into(),
        Some((JobState::Paused, _)) => return "paused; Run now goes on with it".into(),
        Some((JobState::Failed, at)) => Some(at),
        Some((JobState::Done | JobState::Canceled, _)) | None => last,
    };
    let at = since.and_then(|t| {
        let every = i64::try_from(r.interval).ok()?;
        t.checked_add(SignedDuration::from_secs(every)).ok()
    });
    match at.filter(|t| *t > now.timestamp()) {
        Some(t) => local_time(t, now),
        None => "now due".into(),
    }
}

/// A time as the person's clock shows it.
pub(crate) fn local_time(t: Timestamp, now: &Zoned) -> String {
    t.to_zoned(now.time_zone().clone())
        .strftime("%F %H:%M")
        .to_string()
}

pub(crate) enum Act {
    Create(Rule),
    Retry(String),
}

/// What the daemon owes the rules at `now`: a job for a rule whose last run is an interval
/// old (or that never ran), a retry for a rule's failed job once an interval has passed since.
/// A rule with a waiting or blocked job gets nothing: drive events retry blocked jobs.
pub(crate) fn due(
    rules: &[Rule],
    jobs: &[Job],
    last: &HashMap<String, Timestamp>,
    now: Timestamp,
) -> Vec<Act> {
    let now = now.to_zoned(TimeZone::UTC);
    rules
        .iter()
        .filter_map(|r| {
            let every = Schedule::Every(r.interval);
            let last = last.get(&r.id).copied();
            match schedule::due(&every, pending(jobs, &r.id), last, &now)? {
                schedule::Act::Create => Some(Act::Create(r.clone())),
                schedule::Act::Retry(id) => Some(Act::Retry(id)),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn drive_rule(id: &str, subdir: &str) -> Rule {
        let target = Target::Drive {
            id: id.parse().unwrap(),
            subdir: subdir.into(),
            label: "STICK".into(),
        };
        Rule {
            id: rule_id(&target),
            interval: 86_400,
            sets: vec!["personal".into(), "keys".into()],
            size: Some(32_000_000_000),
            target,
        }
    }

    #[test]
    fn rule_add_list_replace_and_remove() {
        let tmp = TempDir::new();
        let file = tmp.path().join("cfg/copy.toml");
        assert_eq!(load(&file).unwrap(), Vec::<Rule>::new());

        let a = drive_rule("0123-ABCD", "");
        let b = drive_rule("0123-ABCD", "backup/one");
        // UNC-shaped: absolute on Windows too, where `/srv/copy` is not.
        let dir_target = Target::Dir {
            path: "//nas/srv/copy".into(),
        };
        let c = Rule {
            id: rule_id(&dir_target),
            interval: 3600,
            sets: Vec::new(),
            size: None,
            target: dir_target,
        };
        assert_ne!(a.id, b.id, "the subdir is part of the place");
        assert!(!upsert(&file, a.clone()).unwrap());
        assert!(!upsert(&file, b.clone()).unwrap());
        assert!(!upsert(&file, c.clone()).unwrap());
        assert_eq!(load(&file).unwrap(), [a.clone(), b.clone(), c.clone()]);
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .starts_with("# Managed by")
        );

        // The same place again, spelled another way, replaces its rule.
        let mut a2 = drive_rule("0123abcd", "");
        a2.interval = 60;
        assert_eq!(a2.id, a.id);
        assert!(upsert(&file, a2.clone()).unwrap());
        assert_eq!(load(&file).unwrap(), [b.clone(), c.clone(), a2]);

        assert!(remove(&file, &b.id).unwrap());
        assert!(!remove(&file, &b.id).unwrap());
        assert_eq!(load(&file).unwrap().len(), 2);
    }

    #[test]
    fn hand_edits_are_checked() {
        let tmp = TempDir::new();
        let file = tmp.path().join("copy.toml");
        let good = drive_rule("0123-ABCD", "");
        upsert(&file, good.clone()).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        for (name, bad) in [
            (
                "id not of the target",
                text.replace(&good.id, "000000000000"),
            ),
            (
                "escaping subdir",
                text.replace("subdir = \"\"", "subdir = \"../x\""),
            ),
            ("zero interval", text.replace("86400", "0")),
            ("unknown field", format!("{text}\nextra = 1\n")),
        ] {
            assert_ne!(bad, text, "{name}");
            std::fs::write(&file, bad).unwrap();
            assert!(load(&file).is_err(), "{name}");
        }
    }

    #[test]
    fn intervals_and_sizes() {
        for (s, want) in [
            ("24:00:00", Some(86_400)),
            ("0:00:01", Some(1)),
            ("168:30:05", Some(168 * 3600 + 30 * 60 + 5)),
            ("0:00:00", None),
            ("1:60:00", None),
            ("1:00:60", None),
            ("1:0:00", None),
            ("24h", None),
            ("-1:00:00", None),
            ("", None),
        ] {
            assert_eq!(parse_interval(s).ok(), want, "{s}");
        }
        assert_eq!(show_interval(86_400 + 61), "24:01:01");
        for (s, want) in [
            ("32G", Some(32_000_000_000)),
            ("32GB", Some(32_000_000_000)),
            ("16Gi", Some(16 << 30)),
            ("2T", Some(2_000_000_000_000)),
            ("512", Some(512)),
            ("0G", None),
            ("G", None),
            ("1.5G", None),
            ("3X", None),
            ("99999999999T", None),
        ] {
            assert_eq!(parse_size(s).ok(), want, "{s}");
        }
    }

    #[test]
    fn sets_tokens() {
        let cat = Catalog::embedded().unwrap();
        let t =
            |v: &[&str]| resolve_sets(&cat, &v.iter().map(ToString::to_string).collect::<Vec<_>>());
        let all = t(&[]).unwrap();
        assert_eq!(all.len(), cat.sets.len() + 3);
        assert!(all.contains(&USER_MODELS.to_string()));
        assert_eq!(t(&[USER_MODELS]).unwrap(), ["personal", USER_MODELS]);
        assert_eq!(all[..2], ["personal", "kit"]);
        assert_eq!(
            t(&["keys", "specs"]).unwrap(),
            ["personal", "keys", "specs"]
        );
        assert_eq!(t(&["keys", "-personal"]).unwrap(), ["keys"]);
        assert_eq!(t(&["keys", "keys"]).unwrap(), ["personal", "keys"]);
        let no_personal = t(&["-personal"]).unwrap();
        assert!(!no_personal.contains(&"personal".to_string()));
        assert!(no_personal.contains(&"kit".to_string()));
        assert!(t(&["nope"]).is_err());
        assert!(t(&["-nope"]).is_err());
        assert!(t(&["personal", "-personal"]).is_err());
    }

    fn tokens(v: &[&str]) -> Vec<String> {
        v.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parts_of_personal() {
        let cat = Catalog::embedded().unwrap();
        let t = |v: &[&str]| resolve_sets(&cat, &tokens(v));
        for (given, want, said) in [
            (
                &["personal/github", "keys"][..],
                &["personal/github", "keys"][..],
                "personal/github, keys",
            ),
            (
                &["keys", "-personal/local/docs"],
                &["personal", "keys", "!personal/local/docs"],
                "personal (but not personal/local/docs), keys",
            ),
            (
                &["personal/local/docs", "personal"],
                &["personal"],
                "personal",
            ),
            (&["kit", "-personal"], &["kit"], "kit"),
            (
                &["personal/github", "kit", "-personal/github"],
                &["kit"],
                "kit",
            ),
            (
                &["keys", "kit", "-kit"],
                &["personal", "keys"],
                "personal, keys",
            ),
        ] {
            let got = t(given).unwrap();
            assert_eq!(got, want, "{given:?}");
            assert_eq!(describe(&tokens(given)), said);
            // As copy.toml keeps them.
            let kept = parts::stored(&tokens(given));
            assert_eq!(resolve_sets(&cat, &kept).unwrap(), got);
            assert_eq!(describe(&kept), said);
        }
        let all = t(&["-personal/github", "-keys"]).unwrap();
        assert_eq!(all[..2], ["personal", "kit"]);
        assert_eq!(all.last().unwrap(), "!personal/github");
        assert_eq!(all.len(), cat.sets.len() + 3);
        assert_eq!(
            describe(&tokens(&["-personal/github", "-keys"])),
            "everything, also what is added later, but not personal/github, keys"
        );
        assert_eq!(
            describe(&tokens(&[""])),
            "everything, also what is added later"
        );

        for bad in [
            &["personal/local"][..],
            &["personal/local/../x"],
            &["personal/x"],
            &["-personal/x"],
            &["personal/github", "-personal"],
            &["personal/github", "-personal/github"],
        ] {
            assert!(t(bad).is_err(), "{bad:?}");
        }
    }

    /// `resolve_sets` and `rule_sets` of the version before the parts, by what they did with a
    /// token: an unknown `-name` was dropped, any other unknown one failed the rule.
    #[test]
    fn a_binary_from_before_the_parts_skips_only_their_rule() {
        let cat = Catalog::embedded().unwrap();
        let old_runs = |r: &Rule| {
            let known = |n: &str| RESERVED.contains(&n) || set_names(&cat).any(|c| c == n);
            r.sets.iter().all(|t| t.starts_with('-') || known(t))
        };
        let tmp = TempDir::new();
        let file = tmp.path().join("copy.toml");
        let with = |sets: &[&str], subdir: &str| Rule {
            sets: parts::stored(&tokens(sets)),
            ..drive_rule("0123-ABCD", subdir)
        };
        let rules = vec![
            with(&["personal", "keys", "-specs"], ""),
            with(&["personal/github"], "a"),
            with(&["-personal/local/docs"], "b"),
        ];
        save(&file, rules.clone()).unwrap();
        // The file itself has no new field, so it still loads there.
        let back = load(&file).unwrap();
        assert_eq!(back, rules);
        let runs: Vec<bool> = back.iter().map(old_runs).collect();
        assert_eq!(runs, [true, false, false]);
        assert!(back.iter().all(|r| rule_sets(&cat, r).is_ok()));
    }

    #[test]
    fn next_runs_in_words() {
        let r = drive_rule("0123-ABCD", "");
        let now: Zoned = "2026-11-14T12:00:00[UTC]".parse().unwrap();
        let t = |s: &str| Some(s.parse().unwrap());
        assert_eq!(next_text(&r, &[], None, &now), "now due");
        assert_eq!(
            next_text(&r, &[], t("2026-11-13T12:00:01Z"), &now),
            "2026-11-14 12:00"
        );
        assert_eq!(
            next_text(&r, &[], t("2026-11-13T12:00:00Z"), &now),
            "now due"
        );
        for (state, want) in [
            (JobState::Queued, "queued"),
            (JobState::Running { pid: 1 }, "running now"),
            (
                JobState::Blocked(crate::queue::BlockReason::DriveAbsent),
                "once the drive is there",
            ),
            (JobState::Paused, "paused; Run now goes on with it"),
            (JobState::Failed, "2026-11-15 11:00"),
            (JobState::Canceled, "2026-11-15 10:00"),
        ] {
            let jobs = [job(&r.id, state, "2026-11-14T11:00:00Z")];
            let got = next_text(&r, &jobs, t("2026-11-14T10:00:00Z"), &now);
            assert_eq!(got, want);
        }
    }

    #[test]
    fn a_set_the_catalog_lost_only_skips_its_rule() {
        let tmp = TempDir::new();
        let file = tmp.path().join("copy.toml");
        let mut stale = drive_rule("0123-ABCD", "");
        stale.sets = vec!["oldset".into()];
        let mut minus = drive_rule("0123-ABCD", "x");
        minus.sets = vec!["keys".into(), "-oldset".into()];
        save(&file, vec![stale.clone(), minus.clone()]).unwrap();
        assert_eq!(load(&file).unwrap().len(), 2);
        let cat = Catalog::embedded().unwrap();
        assert!(rule_sets(&cat, &stale).is_err());
        assert_eq!(
            rule_sets(&cat, &minus).unwrap(),
            ["personal".to_string(), "keys".to_string()]
        );
        assert!(remove(&file, &stale.id).unwrap());
        assert_eq!(load(&file).unwrap().len(), 1);
    }

    #[test]
    fn what_no_copy_carries_is_named_for_the_sets_of_the_rule() {
        let cat = Catalog::embedded().unwrap();
        let mut some = 0;
        for s in &cat.sets {
            let said = never_copied(&cat, &tokens(&[&s.name]));
            let (names, _) = s.primary_only();
            assert_eq!(said.is_some(), !names.is_empty(), "{}", s.name);
            let Some(said) = said else { continue };
            some += 1;
            assert!(said.contains(&format!("{} (", s.name)), "{said}");
            let all = never_copied(&cat, &[]).unwrap();
            assert!(all.contains(&format!("{} (", s.name)), "{all}");
            let but = never_copied(&cat, &[format!("-{}", s.name)]).unwrap_or_default();
            assert!(!but.contains(&format!(": {} (", s.name)), "{but}");
            assert!(!but.contains(&format!("; {} (", s.name)), "{but}");
        }
        assert!(some > 0);
    }

    fn job(rule: &str, state: JobState, updated: &str) -> Job {
        let mut j: Job = serde_json::from_str(
            r#"{"id":"1-2-3","kind":{"set":{"set":"s"}},"priority":0,"state":"queued","attempts":0,"drive":"0123-ABCD","created":"2026-11-13T00:00:00Z","updated":"2026-11-13T00:00:00Z"}"#,
        )
        .unwrap();
        let r = drive_rule("0123-ABCD", "");
        j.kind = JobKind::Copy {
            target: r.target,
            sets: r.sets,
            size: None,
            rule: Some(rule.into()),
        };
        j.state = state;
        j.updated = updated.parse().unwrap();
        j
    }

    #[test]
    fn rules_come_due() {
        let r = drive_rule("0123-ABCD", "");
        let now: Timestamp = "2026-11-14T12:00:00Z".parse().unwrap();
        let summary = |acts: Vec<Act>| -> Vec<String> {
            acts.into_iter()
                .map(|a| match a {
                    Act::Create(r) => format!("create {}", r.id),
                    Act::Retry(id) => format!("retry {id}"),
                })
                .collect()
        };
        let create = vec![format!("create {}", r.id)];
        let last = |t: &str| HashMap::from([(r.id.clone(), t.parse().unwrap())]);
        let rules = std::slice::from_ref(&r);

        assert_eq!(
            summary(due(rules, &[], &HashMap::new(), now)),
            create,
            "never ran"
        );
        assert_eq!(
            summary(due(rules, &[], &last("2026-11-13T12:00:00Z"), now)),
            create,
            "a day ago"
        );
        assert!(
            due(rules, &[], &last("2026-11-13T12:00:01Z"), now).is_empty(),
            "not yet"
        );
        assert!(
            due(rules, &[], &last("2026-11-15T00:00:00Z"), now).is_empty(),
            "clock went back"
        );

        let blocked = job(
            &r.id,
            JobState::Blocked(crate::queue::BlockReason::DriveAbsent),
            "2026-11-01T00:00:00Z",
        );
        assert!(
            due(rules, &[blocked], &HashMap::new(), now).is_empty(),
            "blocked waits for the drive"
        );
        let failed_old = job(&r.id, JobState::Failed, "2026-11-13T11:00:00Z");
        assert_eq!(
            summary(due(rules, &[failed_old], &HashMap::new(), now)),
            ["retry 1-2-3"]
        );
        let failed_new = job(&r.id, JobState::Failed, "2026-11-14T11:00:00Z");
        assert!(due(rules, &[failed_new], &HashMap::new(), now).is_empty());
        let done = job(&r.id, JobState::Done, "2026-11-14T11:00:00Z");
        assert_eq!(
            summary(due(rules, &[done], &HashMap::new(), now)),
            create,
            "finished jobs do not count"
        );
        let other = job("ffffffffffff", JobState::Queued, "2026-11-14T11:00:00Z");
        assert_eq!(summary(due(rules, &[other], &HashMap::new(), now)), create);
    }
}
