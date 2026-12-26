//! The personal backups by part, as `--sets`, copy.toml, a copy job and the Drives page name
//! them: `personal/github` and `personal/local/<folder>`. `personal` alone is all of them, those
//! added later too. No set can have such a name (`catalog::valid_name` has no slash), nor can a
//! flag, and everything before the slash was reserved already.

use crate::config::valid_folder_name;
use std::path::Path;

pub(crate) const ALL: &str = "personal";
pub(crate) const GITHUB: &str = "personal/github";
const LOCAL: &str = "personal/local/";

const GITHUB_TREE: &str = "github-repos-personal";
/// The locked key, as `init` puts it on the primary, and its recipient.
pub(super) const KEY: &str = "github-repos-personal/identity.age";
pub(super) const RECIPIENT: &str = "github-repos-personal/recipient.txt";
pub(super) const KEY_NAME: &str = "identity.age";
pub(super) const RECIPIENT_NAME: &str = "recipient.txt";
pub(crate) const LOCAL_TREE: &str = "local-personal";

pub(crate) fn local(folder: &str) -> String {
    format!("{LOCAL}{folder}")
}

/// The folder a `personal/local/<folder>` names.
pub(crate) fn folder(token: &str) -> Option<&str> {
    token.strip_prefix(LOCAL).filter(|f| valid_folder_name(f))
}

pub(crate) fn is_part(token: &str) -> bool {
    token == GITHUB || folder(token).is_some()
}

/// The name a token leaves out: `-name`, or `!name` as `stored` writes it.
pub(crate) fn left_out(token: &str) -> Option<&str> {
    token.strip_prefix(['-', '!'])
}

/// The tokens as copy.toml keeps them. A binary from before the parts ignores a `-name` it does
/// not know and would copy the part after all; `!name` it takes for a set there is none of, so it
/// skips that rule and runs the others.
pub(crate) fn stored(tokens: &[String]) -> Vec<String> {
    tokens
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| match left_out(t).filter(|n| is_part(n)) {
            Some(n) => format!("!{n}"),
            None => t.clone(),
        })
        .collect()
}

/// Whether resolved `sets` take `rel`, a file or directory in one of the two personal trees.
/// The locked key and its recipient sit beside the bundles, and `restore` looks for the key there
/// for a local archive too, so they come along with any part.
pub(crate) fn takes(sets: &[String], rel: &str) -> bool {
    let has = |t: &str| sets.iter().any(|s| s == t);
    let mut names = rel.split('/');
    let (tree, name, more) = (names.next(), names.next(), names.next());
    let part = match (tree, name, more) {
        (Some(GITHUB_TREE), Some(_), None) if is_key(rel) || is_recipient(rel) => {
            return has(ALL) || sets.iter().any(|s| is_part(s));
        }
        (Some(GITHUB_TREE), ..) => GITHUB.to_string(),
        (Some(LOCAL_TREE), Some(f), _) => local(f),
        _ => return false,
    };
    !has(&format!("!{part}")) && (has(ALL) || has(&part))
}

/// `folder` as the archive on the primary spells it, `None` without one. A filesystem that
/// ignores case opens the archives of `Docs` for a folder now called `docs`, and so must a copy.
pub(crate) fn spelling(archive: &Path, folder: &str) -> Option<String> {
    let tree = archive.join(LOCAL_TREE);
    if !std::fs::symlink_metadata(tree.join(folder)).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let names: Vec<String> = std::fs::read_dir(tree)
        .ok()?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names
        .iter()
        .find(|n| *n == folder)
        .or_else(|| names.iter().find(|n| n.eq_ignore_ascii_case(folder)))
        .cloned()
}

/// Whether the primary has a GitHub backup.
pub(crate) fn has_github(archive: &Path) -> bool {
    has_archive(&archive.join(GITHUB_TREE))
}

/// Whether the primary has a backup of `folder`, spelled as there.
pub(crate) fn has_folder(archive: &Path, folder: &str) -> bool {
    has_archive(&archive.join(LOCAL_TREE).join(folder))
}

/// Whether a backup ever ended below `dir`. `init` makes the GitHub tree for the key alone, and a
/// backup makes its directory before it writes, so only an archive in a directory of its own
/// counts. A tree that cannot be read is left to the scan.
fn has_archive(dir: &Path) -> bool {
    let mut files = Vec::new();
    let read = super::walk(dir, "", true, &mut files);
    read.is_err()
        || files
            .iter()
            .any(|(rel, ..)| rel.contains('/') && is_archive(rel))
}

/// A bundle or a local archive, not a key.
pub(super) fn is_archive(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    !name.eq_ignore_ascii_case(KEY_NAME) && Path::new(name).extension().is_some_and(|x| x == "age")
}

/// Whether a restore may take the file `rel` for a key: it looks in every directory above an
/// archive, and a filesystem that ignores case opens the name in any.
pub(super) fn is_key(rel: &str) -> bool {
    named(rel, KEY_NAME)
}

pub(super) fn is_recipient(rel: &str) -> bool {
    named(rel, RECIPIENT_NAME)
}

fn named(rel: &str, name: &str) -> bool {
    let tree = rel.split('/').next();
    matches!(tree, Some(GITHUB_TREE | LOCAL_TREE))
        && rel
            .rsplit_once('/')
            .is_some_and(|(_, n)| n.eq_ignore_ascii_case(name))
}

/// `sets` with each folder spelled as on the primary, and the parts named there is nothing of.
pub(crate) fn on_primary(archive: &Path, sets: &[String]) -> (Vec<String>, Vec<String>) {
    let mut missing = Vec::new();
    let sets = sets
        .iter()
        .map(|t| {
            let (not, name) = match left_out(t) {
                Some(n) => ("!", n),
                None => ("", t.as_str()),
            };
            let spelled = folder(name).map(|f| spelling(archive, f).unwrap_or_else(|| f.into()));
            let there = match &spelled {
                Some(f) => has_folder(archive, f),
                None => name != GITHUB || has_github(archive),
            };
            if !there && not.is_empty() {
                missing.push(t.clone());
            }
            spelled.map_or_else(|| t.clone(), |f| format!("{not}{}", local(&f)))
        })
        .collect();
    (sets, missing)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_part_takes_its_tree_and_the_key() {
        const KEY: &str = "github-repos-personal/identity.age";
        const BUNDLE: &str = "github-repos-personal/o/r/2026-11-01.bundle.age";
        const DOCS: &str = "local-personal/docs/2026-11/L0.tar.zst.age";
        const MUSIC: &str = "local-personal/music/2026-11/D05.tar.zst.age";
        for (sets, want) in [
            (vec!["personal"], vec![KEY, BUNDLE, DOCS, MUSIC]),
            (vec!["personal/github"], vec![KEY, BUNDLE]),
            (vec!["personal/local/docs", "keys"], vec![KEY, DOCS]),
            (
                vec!["personal", "!personal/local/docs"],
                vec![KEY, BUNDLE, MUSIC],
            ),
            (vec!["personal", "!personal/github"], vec![KEY, DOCS, MUSIC]),
            (vec!["keys", "kit"], vec![]),
        ] {
            let tokens: Vec<String> = sets.iter().map(ToString::to_string).collect();
            let got: Vec<&str> = [KEY, BUNDLE, DOCS, MUSIC]
                .into_iter()
                .filter(|r| takes(&tokens, r))
                .collect();
            assert_eq!(got, want, "{sets:?}");
        }
        // A folder may be called anything `[[local]]` allows, and one name does not take another.
        let sets = [local("github"), local("identity.age")];
        assert!(takes(&sets, "local-personal/github/2026-11/L0.tar.zst.age"));
        assert!(!takes(&sets, BUNDLE));
        assert!(!takes(&sets, "local-personal/github2"));
        // An owner's directory may have the key's name.
        assert!(!takes(&sets, "github-repos-personal/identity.age/r"));
        // On a filesystem that ignores case this is the key.
        assert!(takes(&sets, "github-repos-personal/Identity.AGE"));
    }

    #[test]
    fn a_key_is_one_at_any_depth_and_in_any_case() {
        for rel in [
            KEY,
            "github-repos-personal/Identity.age",
            "local-personal/identity.age",
            "local-personal/docs/2026-11/IDENTITY.AGE",
        ] {
            assert!(is_key(rel) && !is_archive(rel), "{rel}");
        }
        for rel in [
            "github-repos-personal/identity.age/r.bundle.age",
            "local-personal/my-identity.age",
            "kit-extra/identity.age",
            "identity.age",
        ] {
            assert!(!is_key(rel), "{rel}");
        }
        assert!(is_recipient(RECIPIENT) && is_recipient("local-personal/docs/Recipient.txt"));
    }

    #[test]
    fn no_set_name_or_flag_is_a_part() {
        for t in [GITHUB, &local("docs")] {
            assert!(is_part(t));
            assert!(!crate::catalog::valid_name(t), "{t}");
            assert!(!t.starts_with(['-', '!']));
        }
        for t in [
            "personal",
            "personal/",
            "personal/local",
            "personal/local/",
            "personal/local/..",
            "personal/local/a/b",
            "personal/local/a b",
            "personal/x",
        ] {
            assert!(!is_part(t), "{t}");
        }
    }

    #[test]
    fn a_missing_part_is_named() {
        let tmp = crate::testutil::TempDir::new();
        // A first backup that failed leaves the month's directory, or a half-written archive in it.
        let month = tmp.path().join("local-personal/Docs/2026-11");
        std::fs::create_dir_all(&month).unwrap();
        let docs = [local("Docs")];
        assert_eq!(on_primary(tmp.path(), &docs).1, docs);
        std::fs::write(month.join("L0.tar.zst.age.tmp"), "half").unwrap();
        assert_eq!(on_primary(tmp.path(), &docs).1, docs);
        std::fs::write(month.join("L0.tar.zst.age"), "whole").unwrap();
        let sets = [
            local("Docs"),
            local("gone"),
            GITHUB.to_string(),
            "keys".to_string(),
            "!personal/local/gone".to_string(),
        ];
        let (same, missing) = on_primary(tmp.path(), &sets);
        assert_eq!(same, sets);
        assert_eq!(missing, [local("gone"), GITHUB.to_string()]);
        // Nor is there a backup when the tree holds the key 'init' put there, or an owner's
        // directory a first backup did not get to fill.
        let github = tmp.path().join(GITHUB_TREE);
        std::fs::create_dir_all(github.join("owner/repo")).unwrap();
        for key in ["identity.age", "recipient.txt"] {
            std::fs::write(github.join(key), "key").unwrap();
        }
        assert_eq!(on_primary(tmp.path(), &sets).1, missing);
        std::fs::write(github.join("owner/repo/2026-11-01.bundle.age"), "b").unwrap();
        assert_eq!(on_primary(tmp.path(), &sets).1, [local("gone")]);
        // On a filesystem that ignores case the archive's own spelling counts.
        let blind = tmp.path().join("local-personal/docs").is_dir();
        let want = blind.then(|| "Docs".to_string());
        assert_eq!(spelling(tmp.path(), "docs"), want);
    }
}
