use crate::catalog::{Kind, Set, Source};
use crate::paths::Paths;
use crate::platform;
use crate::schedule::{Schedule, parse_clock};
use anyhow::{Context, Result, bail};
use jiff::civil::{DateTime, Time, Weekday};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Ssh,
    Https,
}

impl Transport {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Ssh => "ssh",
            Self::Https => "https",
        }
    }
}

/// A filesystem id as udisks reports it: hex digits and dashes (ext4 UUID, FAT `XXXX-XXXX`, NTFS serial).
/// The spelling from the config is kept, because it names the mount point and the drives.d file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub(crate) struct DriveId(String);

impl DriveId {
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }

    /// Upper case without dashes: the same for every spelling of one id.
    pub(crate) fn key(&self) -> String {
        norm(&self.0)
    }

    /// Compares without dashes and case, so one id matches however the OS spells it.
    pub(crate) fn matches(&self, other: &str) -> bool {
        norm(&self.0) == norm(other)
    }
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl std::str::FromStr for DriveId {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let hex = s.chars().filter(char::is_ascii_hexdigit).count();
        let dashes = s.chars().filter(|c| *c == '-').count();
        if !(4..=40).contains(&s.len()) || hex < 4 || hex + dashes != s.len() || s.starts_with('-')
        {
            bail!("bad drive id {s:?}");
        }
        Ok(Self(s.to_string()))
    }
}

impl TryFrom<String> for DriveId {
    type Error = anyhow::Error;

    fn try_from(s: String) -> Result<Self> {
        s.parse()
    }
}

impl std::fmt::Display for DriveId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct LocalFolder {
    pub name: String,
    pub path: PathBuf,
    /// Where the folder's data comes from (reserved for `pull`): offsite targets will skip
    /// folders whose origin is their own provider.
    #[serde(default)]
    pub origin: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Config {
    pub owners: Vec<String>,
    /// Extra `owner/name` repositories, backed up even when `gh repo list` does not return them.
    #[serde(default)]
    pub repos: Vec<String>,
    /// Hugging Face models (`org/name`) the public run downloads into `public/user-models/`.
    #[serde(default)]
    pub models: Vec<HfModel>,
    pub primary_uuid: DriveId,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default = "default_bandwidth")]
    pub bandwidth_mbit: u32,
    /// Overrides `bandwidth_mbit` while one covers the time; the first match wins.
    #[serde(default)]
    pub bandwidth_windows: Vec<Window>,
    #[serde(default = "default_reserve")]
    pub reserve_percent: u8,
    #[serde(default)]
    pub local: Vec<LocalFolder>,
    #[serde(default)]
    pub schedule: Schedules,
    #[serde(default)]
    pub verify: Verify,
}

/// `[verify]`: a table of its own because a binary from before it ignores a top-level table it
/// does not know, but refuses an unknown key in `[schedule]` and would then back up nothing.
#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Verify {
    /// When the daemon reads the next quarter of the archive back; `None` is `"off"`.
    #[serde(deserialize_with = "schedule_or_off")]
    pub every: Option<Schedule>,
}

impl Default for Verify {
    fn default() -> Self {
        Self {
            every: Some(Schedule::Every(168 * 3600)),
        }
    }
}

fn schedule_or_off<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Schedule>, D::Error> {
    let s = String::deserialize(d)?;
    if s == "off" {
        return Ok(None);
    }
    s.parse()
        .map(Some)
        .map_err(|e: anyhow::Error| serde::de::Error::custom(format!("{e:#}, or \"off\"")))
}

/// `[schedule]`: unset kinds are never queued by the daemon. A typo is an error, not a backup
/// that silently never runs.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Schedules {
    /// The GitHub bundles.
    pub personal: Option<Schedule>,
    pub local: Option<Schedule>,
    pub public: Option<Schedule>,
}

pub(crate) const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// A non-empty set of weekdays; bit i is `Weekday::to_monday_zero_offset() == i`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<String>")]
pub(crate) struct Days(u8);

impl TryFrom<Vec<String>> for Days {
    type Error = String;

    fn try_from(names: Vec<String>) -> Result<Self, String> {
        if names.is_empty() {
            return Err("days lists no day; leave it out for every day".into());
        }
        let mut bits = 0;
        for n in &names {
            let i = DAYS
                .iter()
                .position(|d| d == n)
                .ok_or_else(|| format!("bad day {n:?}: use mon tue wed thu fri sat sun"))?;
            bits |= 1 << i;
        }
        Ok(Self(bits))
    }
}

impl Days {
    fn has(self, d: Weekday) -> bool {
        self.0 >> d.to_monday_zero_offset() & 1 == 1
    }

    /// In week order.
    #[cfg_attr(
        not(feature = "gui"),
        expect(dead_code, reason = "only the GUI lists a window's days")
    )]
    pub(crate) fn names(self) -> Vec<&'static str> {
        (0..7)
            .filter(|i| self.0 >> i & 1 == 1)
            .map(|i| DAYS[i])
            .collect()
    }
}

fn clock<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Time, D::Error> {
    let s = String::deserialize(d)?;
    parse_clock(&s)
        .ok_or_else(|| serde::de::Error::custom(format!("bad time {s:?}: give HH:MM, like 08:00")))
}

/// `from` up to but not including `to`. A window that wraps midnight, or has `from == to`
/// (a whole day), belongs to the day it opens on for `days`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Window {
    #[serde(deserialize_with = "clock")]
    pub from: Time,
    #[serde(deserialize_with = "clock")]
    pub to: Time,
    /// 0 means unlimited.
    pub mbit: u32,
    #[serde(default)]
    pub days: Option<Days>,
}

impl Window {
    fn covers(&self, at: DateTime) -> bool {
        let t = at.time();
        let opened = if self.from < self.to {
            (self.from <= t && t < self.to).then(|| at.date())
        } else if t >= self.from {
            Some(at.date())
        } else if t < self.to {
            at.date().yesterday().ok()
        } else {
            None
        };
        opened.is_some_and(|d| self.days.is_none_or(|days| days.has(d.weekday())))
    }
}

fn default_bandwidth() -> u32 {
    80
}

fn default_reserve() -> u8 {
    10
}

/// GitHub's rule for user and org names; the leading alphanumeric also keeps a name from reading as an option.
fn valid_owner(s: &str) -> bool {
    s.len() <= 39
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// The public set the models in `config.toml` become. Not a catalog set.
pub(crate) const USER_MODELS: &str = "user-models";

/// The `user-models` set of these sources.
pub(crate) fn user_models(sources: Vec<Source>) -> Set {
    Set {
        name: USER_MODELS.into(),
        title: "Models you added".into(),
        usage: String::new(),
        priority: u32::MAX,
        estimate: 0.0,
        keep: 2,
        sources,
        variants: Vec::new(),
    }
}

/// The owner-only file next to `config.toml`. Never the config file itself.
pub(crate) const HF_TOKEN_FILE: &str = "hf-token";

/// One model the Settings page adds. `assets` empty means `*.gguf`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HfModel {
    pub repo: String,
    #[serde(default)]
    pub assets: Vec<String>,
}

impl HfModel {
    /// The catalog source name: `org/name` has one slash, so this is one-to-one.
    pub(crate) fn source_name(&self) -> String {
        self.repo.replace('/', "__")
    }

    pub(crate) fn source(&self) -> Source {
        Source {
            name: self.source_name(),
            kind: Some(Kind::Hf),
            repo: self.repo.clone(),
            assets: self.assets.clone(),
            enabled: Some(true),
            ..Source::default()
        }
    }
}

/// `owner/name`, one path segment each. The name is what `backup_repo` will accept.
pub(crate) fn valid_repo(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    valid_owner(owner) && valid_folder_name(name) && !name.contains('/')
}

fn valid_origin(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A glob matched against a Hugging Face path. No traversal and no controls, and nothing the
/// Settings page's comma-separated list would change: no comma, no space at either end.
pub(crate) fn valid_asset(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.contains("..")
        && !s.contains(['\\', ','])
        && s.trim() == s
        && s.bytes().all(|b| (32..=126).contains(&b))
}

/// What Hugging Face shows as an access token: `hf_` plus the rest, nothing that could break a header.
pub(crate) fn valid_hf_token(s: &str) -> bool {
    let n = s.len();
    (20..=200).contains(&n)
        && s.starts_with("hf_")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn valid_model_repo(s: &str) -> bool {
    s.len() <= 200 && valid_repo(s)
}

pub(crate) fn valid_folder_name(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

impl Config {
    /// The versioned set the Settings models become. Its size is unknown until Hugging Face
    /// lists the files, so the estimate is 0 and a full drive fails the download itself.
    pub(crate) fn models_set(&self) -> Set {
        user_models(self.models.iter().map(HfModel::source).collect())
    }

    /// The limit in Mbit/s at a local time, 0 for none.
    pub(crate) fn mbit_at(&self, at: DateTime) -> u32 {
        self.bandwidth_windows
            .iter()
            .find(|w| w.covers(at))
            .map_or(self.bandwidth_mbit, |w| w.mbit)
    }

    pub(crate) fn load(dir: &Path) -> Result<Self> {
        let file = dir.join("config.toml");
        let text = std::fs::read_to_string(&file).with_context(|| {
            format!(
                "read {} (owners and primary_uuid are required, see docs/config.example.toml)",
                file.display()
            )
        })?;
        Self::parse(&text).with_context(|| file.display().to_string())
    }

    pub(crate) fn parse(text: &str) -> Result<Self> {
        let mut c: Self = toml::from_str(text)?;
        if c.reserve_percent > 90 {
            bail!("reserve_percent must be 0 to 90");
        }
        if let Some(o) = c.owners.iter().find(|o| !valid_owner(o)) {
            bail!("bad owner {o:?}");
        }
        let mut seen_repos = HashSet::new();
        for r in &c.repos {
            if !valid_repo(r) || !seen_repos.insert(r) {
                bail!("bad or duplicate repo {r:?}");
            }
        }
        let mut seen_models = HashSet::new();
        for m in &mut c.models {
            if !valid_model_repo(&m.repo) || !seen_models.insert(m.repo.clone()) {
                bail!("bad or duplicate model {:?}", m.repo);
            }
            if m.assets.is_empty() {
                m.assets.push("*.gguf".into());
            }
            if let Some(a) = m.assets.iter().find(|a| !valid_asset(a)) {
                bail!(
                    "bad file pattern {a:?} for model {} (one pattern per entry, * for a comma in a name)",
                    m.repo
                );
            }
        }
        let mut seen = HashSet::new();
        for f in &c.local {
            if !valid_folder_name(&f.name) || !seen.insert(&f.name) {
                bail!("bad or duplicate local folder name {:?}", f.name);
            }
            if !f.path.is_absolute() {
                bail!("local folder {:?} needs an absolute path", f.name);
            }
            if let Some(o) = f.origin.as_deref().filter(|o| !valid_origin(o)) {
                bail!(
                    "bad origin {o:?} for local folder {:?}: use a-z, 0-9 and -",
                    f.name
                );
            }
        }
        Ok(c)
    }
}

/// The token in `hf-token`, or nothing when the file is absent. A symlink or anything that is
/// not a short `hf_` token is an error, and the error never includes the file's bytes.
pub(crate) fn hf_token(dir: &Path) -> Result<Option<String>> {
    let path = dir.join(HF_TOKEN_FILE);
    let f = match platform::open_regular(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("Hugging Face token file"),
    };
    let mut buf = Vec::new();
    f.take(513).read_to_end(&mut buf)?;
    if buf.len() > 512 {
        bail!("Hugging Face token file is too long");
    }
    let text = std::str::from_utf8(&buf).context("Hugging Face token file is not text")?;
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if !valid_hf_token(text) {
        bail!("Hugging Face token file does not hold an hf_ token");
    }
    Ok(Some(text.to_string()))
}

/// Writes the token, or removes the file when `token` is `None`. The file is owner-only.
#[cfg_attr(
    not(feature = "gui"),
    allow(dead_code, reason = "the Settings page writes the token")
)]
pub(crate) fn save_hf_token(dir: &Path, token: Option<&str>) -> Result<()> {
    let path = dir.join(HF_TOKEN_FILE);
    let Some(token) = token else {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e).context("remove the Hugging Face token"),
        }
    };
    if !valid_hf_token(token) {
        bail!("a Hugging Face token starts with hf_ and is 20 to 200 letters, digits, _ or -");
    }
    // A new file renamed over the old one: an old file's mode never carries over.
    platform::write_private(&path, format!("{token}\n").as_bytes())
        .context("write the Hugging Face token")
}

/// Returns the config text with the top-level `transport` set and every other byte as it was.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn with_transport(text: &str, transport: Transport) -> Result<String> {
    use crate::config_edit::{Edit, Place, apply};
    apply(
        text,
        &Edit::Set(Place::Top("transport"), transport.as_str().into()),
    )
}

/// Rewrites `config.toml` to what `f` makes of its text, under `preserver-config.lock`: the
/// tray and the GUI read, edit and write it one at a time, so neither loses the other's change.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn rewrite(paths: &Paths, f: impl FnOnce(&str) -> Result<String>) -> Result<()> {
    let lock_file = paths.lock_file("config");
    platform::private_dir_all(&paths.runtime)?;
    let _lock = platform::private_file(&lock_file)
        .and_then(|l| l.lock().map(|()| l))
        .with_context(|| lock_file.display().to_string())?;
    // The file may be a symlink into a dotfiles checkout: the rename must replace its target.
    let file = std::fs::canonicalize(paths.cfg.join("config.toml"))?;
    let text = std::fs::read_to_string(&file)?;
    let new = f(&text)?;
    if new != text {
        platform::write_private(&file, new.as_bytes())?;
    }
    Ok(())
}

/// Writes the transport choice to `config.toml`.
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
pub(crate) fn save_transport(paths: &Paths, transport: Transport) -> Result<()> {
    rewrite(paths, |text| with_transport(text, transport))
}

#[derive(Debug, Deserialize)]
pub(crate) struct Drive {
    #[serde(skip)]
    pub id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub label: String,
}

/// Reads the registry of extra drives, one `drives.d/<id>.toml` each.
pub(crate) fn load_drives(dir: &Path) -> Result<Vec<Drive>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).context(dir.display().to_string()),
    };
    let mut out = Vec::new();
    for entry in entries {
        let path = entry?.path();
        let Some(id) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".toml"))
            .filter(|id| id.parse::<DriveId>().is_ok())
        else {
            continue;
        };
        let text = std::fs::read_to_string(&path)?;
        let mut d: Drive = toml::from_str(&text).with_context(|| path.display().to_string())?;
        d.id = id.to_string();
        out.push(d);
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    const UUID: &str = "primary_uuid = \"0123abcd-2d54\"\n";
    // Folder paths are UNC-shaped (`//nas/x`), absolute on unix and Windows alike: on Windows a
    // plain `/x` has no drive and so is relative.

    #[test]
    fn accepts_a_full_config() {
        let c = Config::parse(
            "owners = [\"a-b\", \"X9\"]\nprimary_uuid = \"0123ABCD-0000-4000-8000-0123456789ab\"\n\
             transport = \"https\"\nbandwidth_mbit = 0\nreserve_percent = 90\n\
             [[local]]\nname = \"docs.v2_x-1\"\npath = \"//nas/x\"\norigin = \"google\"\n",
        )
        .unwrap();
        assert_eq!(c.owners, ["a-b", "X9"]);
        assert_eq!(c.repos, Vec::<String>::new());
        assert_eq!(c.transport, Transport::Https);
        assert_eq!(c.reserve_percent, 90);
        assert_eq!(c.local[0].name, "docs.v2_x-1");
        assert_eq!(c.local[0].origin.as_deref(), Some("google"));
    }

    #[test]
    fn repos_are_owner_slash_name() {
        let ok = Config::parse(&format!(
            "owners = [\"a\"]\nrepos = [\"a/notes\", \"b-c/x.y\"]\n{UUID}"
        ))
        .unwrap();
        assert_eq!(ok.repos, ["a/notes", "b-c/x.y"]);
        for bad in ["notes", "a/b/c", "a/../x", "-a/b", "a/", "a/b a", "a/n"] {
            let text = format!("owners = [\"a\"]\nrepos = [{bad:?}, \"a/n\"]\n{UUID}");
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn models_are_org_slash_name_and_default_to_gguf() {
        let ok = Config::parse(&format!(
            "owners = [\"a\"]\nmodels = [{{repo=\"org/Model-1\"}}, {{repo=\"org/m\", assets=[\"*.bin\"]}}]\n{UUID}"
        ))
        .unwrap();
        assert_eq!(ok.models[0].assets, ["*.gguf"]);
        assert_eq!(ok.models[1].assets, ["*.bin"]);
        assert_eq!(ok.models[0].source_name(), "org__Model-1");
        assert_eq!(ok.models[0].source().kind, Some(Kind::Hf));
        assert_eq!(ok.models_set().name, USER_MODELS);
        let cat = crate::catalog::Catalog::embedded().unwrap();
        assert!(cat.sets.iter().all(|s| s.name != USER_MODELS));
        for bad in [
            "{repo=\"a/c\", assets=[\"a,b.gguf\"]}",
            "{repo=\"a/c\", assets=[\" a.gguf\"]}",
            "{repo=\"notes\"}",
            "{repo=\"a/b\", assets=[\"../x\"]}",
            "{repo=\"a/b\", assets=[\"*\n\"]}",
            "{repo=\"a/b\"}",
        ] {
            let text = format!("owners = [\"a\"]\nmodels = [{bad}, {{repo=\"a/b\"}}]\n{UUID}");
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn hf_token_round_trips_and_a_bad_one_is_refused() {
        let tmp = TempDir::new();
        let dir = tmp.path();
        assert_eq!(hf_token(dir).unwrap(), None);
        let token = "hf_abcdefghijklmnopqr";
        save_hf_token(dir, Some(token)).unwrap();
        assert_eq!(hf_token(dir).unwrap().as_deref(), Some(token));
        save_hf_token(dir, None).unwrap();
        assert_eq!(hf_token(dir).unwrap(), None);
        assert!(save_hf_token(dir, Some("not-a-token")).is_err());
        std::fs::write(dir.join(HF_TOKEN_FILE), "hello\n").unwrap();
        assert!(hf_token(dir).unwrap_err().to_string().contains("hf_"));
    }

    #[cfg(unix)]
    #[test]
    fn a_saved_token_never_keeps_an_old_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new();
        let file = tmp.path().join(HF_TOKEN_FILE);
        std::fs::write(&file, "hf_oldoldoldoldoldoldold\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        save_hf_token(tmp.path(), Some("hf_abcdefghijklmnopqr")).unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(
            hf_token(tmp.path()).unwrap().as_deref(),
            Some("hf_abcdefghijklmnopqr")
        );
    }

    #[test]
    fn bandwidth_windows_parse() {
        let w = |t: &str| {
            Config::parse(&format!(
                "owners = [\"a\"]\n{UUID}bandwidth_windows = [{t}]\n"
            ))
        };
        for (text, err) in [
            ("{from=\"22:00\",to=\"07:00\",mbit=5}", ""),
            ("{from=\"00:00\",to=\"00:00\",mbit=0}", ""),
            (
                "{from=\"8:00\",to=\"9:30\",mbit=5,days=[\"mon\",\"mon\",\"sun\"]}",
                "",
            ),
            ("{from=\"24:00\",to=\"07:00\",mbit=5}", "bad time"),
            ("{from=\"08:60\",to=\"07:00\",mbit=5}", "bad time"),
            ("{from=\"8\",to=\"07:00\",mbit=5}", "bad time"),
            (
                "{from=\"08:00\",to=\"09:00\",mbit=5,days=[]}",
                "lists no day",
            ),
            (
                "{from=\"08:00\",to=\"09:00\",mbit=5,days=[\"moon\"]}",
                "bad day",
            ),
            ("{from=\"08:00\",to=\"09:00\",mibt=5}", "unknown field"),
            ("{from=\"08:00\",to=\"09:00\",mbit=-1}", "invalid"),
        ] {
            match (w(text), err) {
                (Ok(_), "") => {}
                (Err(e), want) if !want.is_empty() => {
                    assert!(format!("{e:#}").contains(want), "{text}: {e:#}");
                }
                (r, _) => panic!("{text}: {:?}", r.map(|_| ())),
            }
        }
    }

    #[test]
    fn mbit_at_table() {
        let win = |t: &str| {
            Config::parse(&format!(
                "owners = [\"a\"]\n{UUID}bandwidth_mbit = 80\nbandwidth_windows = [{t}]\n"
            ))
            .unwrap()
        };
        let a =
            "{from=\"08:00\",to=\"23:00\",mbit=20,days=[\"mon\",\"tue\",\"wed\",\"thu\",\"fri\"]}";
        let b = "{from=\"23:00\",to=\"07:00\",mbit=5,days=[\"fri\"]}";
        let c = "{from=\"00:00\",to=\"00:00\",mbit=0,days=[\"sat\",\"sun\"]}";
        // 2026-11-18 is a Wednesday.
        let at = |d: i8, h: i8, m: i8| jiff::civil::datetime(2026, 11, 16 + d, h, m, 0, 0);
        let first = win(&format!("{a},{b},{c}"));
        let reordered = win(&format!("{a},{c},{b}"));
        for (name, cfg, when, want) in [
            ("wed 08:00", &first, at(2, 8, 0), 20),
            ("wed 23:00", &first, at(2, 23, 0), 80),
            ("fri 23:30", &first, at(4, 23, 30), 5),
            ("sat 03:00 fri window first", &first, at(5, 3, 0), 5),
            ("sat 03:00 weekend first", &reordered, at(5, 3, 0), 0),
            ("thu 03:00", &first, at(3, 3, 0), 80),
            ("sun 23:59", &first, at(6, 23, 59), 0),
            ("sat 07:00 closed", &first, at(5, 7, 0), 0),
        ] {
            assert_eq!(cfg.mbit_at(when), want, "{name}");
        }
    }

    #[test]
    fn defaults_cover_only_the_optional_keys() {
        let c = Config::parse(&format!("owners = [\"a\"]\n{UUID}")).unwrap();
        assert_eq!(c.transport, Transport::Ssh);
        assert_eq!(c.reserve_percent, 10);
        assert!(c.local.is_empty() && c.bandwidth_windows.is_empty());
        let s = &c.schedule;
        assert!(s.personal.is_none() && s.local.is_none() && s.public.is_none());
    }

    #[test]
    fn schedule_table() {
        let c = Config::parse(&format!(
            "owners = [\"a\"]\n{UUID}\n[schedule]\npersonal = \"24:00:00\"\nlocal = \"01:30\"\n"
        ))
        .unwrap();
        assert_eq!(c.schedule.personal, Some(Schedule::Every(86_400)));
        assert_eq!(c.schedule.local, Some("01:30".parse().unwrap()));
        assert_eq!(c.schedule.public, None);
        for bad in ["pubic = \"03:00\"", "local = \"25:00\"", "local = 130"] {
            let text = format!("owners = [\"a\"]\n{UUID}\n[schedule]\n{bad}\n");
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn verify_is_on_by_default_and_an_older_binary_ignores_its_table() {
        let every = |table: &str| {
            Config::parse(&format!("owners = [\"a\"]\n{UUID}\n{table}\n")).map(|c| c.verify.every)
        };
        let week = Some(Schedule::Every(168 * 3600));
        for (table, want) in [
            ("", week),
            ("[verify]", week),
            (
                "[verify]\nevery = \"24:00:00\"",
                Some(Schedule::Every(86_400)),
            ),
            (
                "[verify]\nevery = \"01:30\"",
                Some("01:30".parse().unwrap()),
            ),
            ("[verify]\nevery = \"off\"", None),
            // What a binary from before `[verify]` does with it.
            ("[from_the_future]\nevery = \"off\"", week),
        ] {
            assert_eq!(every(table).unwrap(), want, "{table}");
        }
        for bad in [
            "[verify]\nevry = \"off\"",
            "[verify]\nevery = \"never\"",
            "[verify]\nevery = false",
            // Why it has a table of its own.
            "[schedule]\nfrom_the_future = \"off\"",
        ] {
            assert!(every(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_bad_configs() {
        let long_owner = format!("owners = [\"{}\"]\n{UUID}", "a".repeat(40));
        let cases = [
            ("no owners key", UUID.to_string()),
            ("no uuid", "owners = [\"a\"]\n".to_string()),
            (
                "owner reads as a flag",
                format!("owners = [\"--flag\"]\n{UUID}"),
            ),
            ("owner with a slash", format!("owners = [\"a/b\"]\n{UUID}")),
            (
                "owner with a traversal",
                format!("owners = [\"../x\"]\n{UUID}"),
            ),
            ("empty owner", format!("owners = [\"\"]\n{UUID}")),
            ("owner over 39 chars", long_owner),
            (
                "uuid with a path",
                "owners = []\nprimary_uuid = \"../../etc\"\n".to_string(),
            ),
            (
                "uuid too short",
                "owners = []\nprimary_uuid = \"abc\"\n".to_string(),
            ),
            (
                "uuid not hex",
                "owners = []\nprimary_uuid = \"wxyz-wxyz\"\n".to_string(),
            ),
            (
                "uuid only dashes",
                "owners = []\nprimary_uuid = \"-----\"\n".to_string(),
            ),
            (
                "uuid over 40 chars",
                format!("owners = []\nprimary_uuid = \"{}\"\n", "a".repeat(41)),
            ),
            (
                "unknown transport",
                format!("owners = []\ntransport = \"ftp\"\n{UUID}"),
            ),
            (
                "negative bandwidth",
                format!("owners = []\nbandwidth_mbit = -1\n{UUID}"),
            ),
            (
                "reserve over 90",
                format!("owners = []\nreserve_percent = 91\n{UUID}"),
            ),
            (
                "folder traversal",
                format!("owners = []\n{UUID}[[local]]\nname = \"../x\"\npath = \"//nas/x\"\n"),
            ),
            (
                "folder dot-dot",
                format!("owners = []\n{UUID}[[local]]\nname = \"..\"\npath = \"//nas/x\"\n"),
            ),
            (
                "folder empty name",
                format!("owners = []\n{UUID}[[local]]\nname = \"\"\npath = \"//nas/x\"\n"),
            ),
            (
                "folder relative path",
                format!("owners = []\n{UUID}[[local]]\nname = \"x\"\npath = \"rel\"\n"),
            ),
            (
                "folder origin with a space",
                format!(
                    "owners = []\n{UUID}[[local]]\nname = \"x\"\npath = \"//nas/a\"\norigin = \"a b\"\n"
                ),
            ),
            (
                "folder duplicate",
                format!(
                    "owners = []\n{UUID}[[local]]\nname = \"x\"\npath = \"//nas/a\"\n[[local]]\nname = \"x\"\npath = \"//nas/b\"\n"
                ),
            ),
        ];
        for (name, text) in cases {
            assert!(Config::parse(&text).is_err(), "{name}");
        }
    }

    #[test]
    fn transport_edit_keeps_everything_else() {
        let full = format!(
            "# header comment\nowners = [\"a\"] # mine\n{UUID}\n# how to reach GitHub\n  transport = 'ssh'   # was ssh\nbandwidth_mbit = 5\n\n# folders\n[[local]]\nname = \"x\"\npath = \"//nas/x\"\n"
        );
        let cases = [
            (
                "replaces the value, keeps indent and comment",
                full.clone(),
                full.replace(
                    "transport = 'ssh'   # was ssh",
                    "transport = \"https\"   # was ssh",
                ),
            ),
            (
                "inserts after the last top-level key",
                format!(
                    "owners = [\"a\"]\n{UUID}\n# folders\n[[local]]\nname = \"x\"\npath = \"//nas/x\"\n"
                ),
                format!(
                    "owners = [\"a\"]\n{UUID}transport = \"https\"\n\n# folders\n[[local]]\nname = \"x\"\npath = \"//nas/x\"\n"
                ),
            ),
            (
                "inserts when the file has no final newline",
                "owners = []\nprimary_uuid = \"0123-abcd\"".to_string(),
                "owners = []\nprimary_uuid = \"0123-abcd\"\ntransport = \"https\"\n".to_string(),
            ),
            (
                "a transport key inside a table is not the setting",
                format!("owners = []\n{UUID}[extra]\ntransport = \"ssh\"\n"),
                format!("owners = []\n{UUID}transport = \"https\"\n[extra]\ntransport = \"ssh\"\n"),
            ),
            (
                "multi-line array before it",
                format!("owners = [\n  \"a\",\n  \"b\",\n]\n{UUID}transport=\"ssh\"\n"),
                format!("owners = [\n  \"a\",\n  \"b\",\n]\n{UUID}transport= \"https\"\n"),
            ),
        ];
        for (name, before, want) in cases {
            let got = with_transport(&before, Transport::Https).unwrap();
            assert_eq!(got, want, "{name}");
            assert_eq!(
                Config::parse(&got).unwrap().transport,
                Transport::Https,
                "{name}"
            );
            assert_eq!(
                with_transport(&got, Transport::Https).unwrap(),
                got,
                "{name}: setting it again changes nothing"
            );
        }
    }

    #[test]
    fn transport_edit_refuses_what_it_cannot_do_safely() {
        let cases = [
            ("invalid config", "owners = [\n".to_string()),
            ("missing required keys", "bandwidth_mbit = 1\n".to_string()),
            (
                "value is not a string",
                format!("owners = []\n{UUID}transport = 5\n"),
            ),
            (
                "the line sits inside a multi-line string",
                format!("owners = []\n{UUID}note = \"\"\"\ntransport = \"ssh\"\n\"\"\"\n"),
            ),
        ];
        for (name, text) in cases {
            assert!(with_transport(&text, Transport::Https).is_err(), "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_transport_rewrites_the_file_behind_a_symlink() {
        let tmp = TempDir::new();
        let real = tmp.path().join("dotfiles/config.toml");
        std::fs::create_dir_all(real.parent().unwrap()).unwrap();
        let text = format!("# mine\nowners = [\"a\"]\n{UUID}reserve_percent = 20\n");
        std::fs::write(&real, &text).unwrap();
        let paths = crate::testutil::paths(tmp.path());
        let cfg = paths.cfg.clone();
        std::fs::create_dir_all(&cfg).unwrap();
        std::os::unix::fs::symlink(&real, cfg.join("config.toml")).unwrap();

        save_transport(&paths, Transport::Https).unwrap();
        assert!(cfg.join("config.toml").is_symlink());
        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            format!("{text}transport = \"https\"\n")
        );
        let c = Config::load(&cfg).unwrap();
        assert_eq!((c.transport, c.reserve_percent), (Transport::Https, 20));

        save_transport(&paths, Transport::Ssh).unwrap();
        assert_eq!(
            std::fs::read_to_string(&real).unwrap(),
            format!("{text}transport = \"ssh\"\n")
        );
        std::fs::remove_file(cfg.join("config.toml")).unwrap();
        assert!(save_transport(&paths, Transport::Ssh).is_err());
    }

    #[test]
    fn owner_length_limit() {
        assert!(valid_owner(&"a".repeat(39)));
        assert!(!valid_owner(&"a".repeat(40)));
    }

    #[test]
    fn drive_id_matches_any_spelling() {
        let id: DriveId = "0123abcd-0000-4000-8000-0123456789ab".parse().unwrap();
        assert!(id.matches("0123ABCD0000400080000123456789AB"));
        assert!(id.matches("0123abcd-0000-4000-8000-0123456789ab"));
        assert!(!id.matches("0123abcd-0000-4000-8000-0123456789ac"));
        assert!(!id.matches(""));
        assert_eq!(id.as_str(), "0123abcd-0000-4000-8000-0123456789ab");
    }

    #[test]
    fn drives_registry() {
        let tmp = TempDir::new();
        assert!(load_drives(&tmp.path().join("absent")).unwrap().is_empty());
        std::fs::write(
            tmp.path().join("ABCD-1234.toml"),
            "role = \"replica\"\nlabel = \"stick\"\n",
        )
        .unwrap();
        std::fs::write(tmp.path().join("notes.txt"), "x").unwrap();
        std::fs::write(tmp.path().join("not a uuid.toml"), "role = \"x\"\n").unwrap();
        let drives = load_drives(tmp.path()).unwrap();
        assert_eq!(drives.len(), 1);
        assert_eq!(
            (
                drives[0].id.as_str(),
                drives[0].role.as_str(),
                drives[0].label.as_str()
            ),
            ("ABCD-1234", "replica", "stick")
        );
    }
}
