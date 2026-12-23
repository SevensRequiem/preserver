//! The Settings page: a form over every config.toml field. Save turns the difference between
//! the form and the file as loaded into `config_edit` edits, which keep comments and refuse
//! anything they cannot prove; the file is written once, or not at all.

use super::{App, Done};
use crate::config::{self, Config, Days, Transport};
use crate::config_edit::{self, Edit, Place};
use crate::schedule::{Schedule, day_name, day_plural, parse_clock, show_interval};
use eframe::egui;
use jiff::civil::Weekday;
use toml::{Table, Value};

const SCHEDULES: [(&str, &str); 3] = [
    ("personal", "GitHub"),
    ("local", "Local folders"),
    ("public", "Public sets"),
];
const VERIFY: &str = "Check a quarter of the archive";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum When {
    Off,
    Every,
    Daily,
    /// `text` is the time alone.
    Weekly(Weekday),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Sched {
    pub when: When,
    pub text: String,
}

impl Sched {
    fn of(s: Option<&Schedule>) -> Self {
        match s {
            None => Self {
                when: When::Off,
                text: String::new(),
            },
            Some(Schedule::Every(secs)) => Self {
                when: When::Every,
                text: show_interval(*secs),
            },
            Some(Schedule::Daily(t)) => Self {
                when: When::Daily,
                text: t.strftime("%H:%M").to_string(),
            },
            Some(Schedule::Weekly(day, t)) => Self {
                when: When::Weekly(*day),
                text: t.strftime("%H:%M").to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Folder {
    /// Its index in the file as loaded; `None` for a row added in the form.
    pub orig: Option<usize>,
    pub name: String,
    pub path: String,
    pub origin: String,
}

/// One `bandwidth_windows` entry as text; `days` is empty for every day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WinRow {
    pub from: String,
    pub to: String,
    pub mbit: u32,
    pub days: String,
}

/// One Hugging Face model as the form shows it. An empty `files` means `*.gguf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ModelRow {
    pub repo: String,
    pub files: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Draft {
    pub owners: Vec<String>,
    pub repos: Vec<String>,
    pub models: Vec<ModelRow>,
    /// Typed this visit. Never loaded back out of the token file.
    pub hf_token: String,
    pub clear_hf_token: bool,
    pub primary: String,
    pub transport: Transport,
    pub bandwidth: u32,
    pub windows: Vec<WinRow>,
    pub reserve: u8,
    pub local: Vec<Folder>,
    pub schedule: [Sched; 3],
    /// `[verify] every`. A file without it shows the default.
    pub verify: Sched,
}

impl Draft {
    pub(super) fn of(c: &Config) -> Self {
        Self {
            owners: c.owners.clone(),
            repos: c.repos.clone(),
            models: c
                .models
                .iter()
                .map(|m| ModelRow {
                    repo: m.repo.clone(),
                    files: m.assets.join(", "),
                })
                .collect(),
            hf_token: String::new(),
            clear_hf_token: false,
            primary: c.primary_uuid.to_string(),
            transport: c.transport,
            bandwidth: c.bandwidth_mbit,
            windows: c
                .bandwidth_windows
                .iter()
                .map(|w| WinRow {
                    from: w.from.strftime("%H:%M").to_string(),
                    to: w.to.strftime("%H:%M").to_string(),
                    mbit: w.mbit,
                    days: w.days.map_or_else(String::new, |d| d.names().join(" ")),
                })
                .collect(),
            reserve: c.reserve_percent,
            local: c
                .local
                .iter()
                .enumerate()
                .map(|(i, f)| Folder {
                    orig: Some(i),
                    name: f.name.clone(),
                    path: f.path.to_string_lossy().into_owned(),
                    origin: f.origin.clone().unwrap_or_default(),
                })
                .collect(),
            schedule: [
                Sched::of(c.schedule.personal.as_ref()),
                Sched::of(c.schedule.local.as_ref()),
                Sched::of(c.schedule.public.as_ref()),
            ],
            verify: Sched::of(c.verify.every.as_ref()),
        }
    }
}

fn s(v: &str) -> Value {
    Value::String(v.trim().to_string())
}

/// The edits that turn `old` into `new`. Removed folders go first, last index first, so the
/// indices of the remaining ones are known; then changed fields; then added folders. A schedule
/// whose text is not of the kind its radio button says is refused: config.toml tells the kinds
/// apart by the text alone, so "every 6:00" would save as daily at 06:00.
pub(super) fn edits(old: &Draft, new: &Draft) -> Result<Vec<Edit>, String> {
    let mut out = Vec::new();
    if old.owners != new.owners {
        let owners = new.owners.iter().map(|o| s(o)).collect();
        out.push(Edit::Set(Place::Top("owners"), Value::Array(owners)));
    }
    if old.repos != new.repos {
        let repos = new.repos.iter().map(|o| s(o)).collect();
        out.push(Edit::Set(Place::Top("repos"), Value::Array(repos)));
    }
    if let Some(edit) = models(&old.models, &new.models)? {
        out.push(edit);
    }
    if old.primary != new.primary {
        out.push(Edit::Set(Place::Top("primary_uuid"), s(&new.primary)));
    }
    if old.transport != new.transport {
        out.push(Edit::Set(
            Place::Top("transport"),
            s(new.transport.as_str()),
        ));
    }
    if old.bandwidth != new.bandwidth {
        out.push(Edit::Set(
            Place::Top("bandwidth_mbit"),
            Value::Integer(i64::from(new.bandwidth)),
        ));
    }
    if old.windows != new.windows {
        out.push(windows(&new.windows)?);
    }
    if old.reserve != new.reserve {
        out.push(Edit::Set(
            Place::Top("reserve_percent"),
            Value::Integer(i64::from(new.reserve)),
        ));
    }
    for (((key, name), o), n) in SCHEDULES.iter().zip(&old.schedule).zip(&new.schedule) {
        match n.when {
            When::Off if o.when != When::Off => out.push(Edit::Unset(Place::Schedule(key))),
            When::Off => {}
            _ if o != n => out.push(Edit::Set(Place::Schedule(key), when(name, n)?)),
            _ => {}
        }
    }
    if old.verify != new.verify {
        // Without the line it would run on the default, so off has to be said.
        let every = match new.verify.when {
            When::Off => s("off"),
            _ => when(VERIFY, &new.verify)?,
        };
        out.push(Edit::Set(Place::Verify("every"), every));
    }
    let kept: Vec<usize> = new.local.iter().filter_map(|f| f.orig).collect();
    let removed: Vec<usize> = (0..old.local.len())
        .rev()
        .filter(|i| !kept.contains(i))
        .collect();
    out.extend(removed.iter().map(|i| Edit::RemoveLocal(*i)));
    for f in &new.local {
        let Some(o) = f.orig else {
            continue;
        };
        let at = o - removed.iter().filter(|r| **r < o).count();
        let was = &old.local[o];
        for (key, before, after) in [
            ("name", &was.name, &f.name),
            ("path", &was.path, &f.path),
            ("origin", &was.origin, &f.origin),
        ] {
            if before == after {
                continue;
            }
            out.push(if after.trim().is_empty() && key == "origin" {
                Edit::Unset(Place::Local(at, key))
            } else {
                Edit::Set(Place::Local(at, key), s(after))
            });
        }
    }
    for f in new.local.iter().filter(|f| f.orig.is_none()) {
        let mut t = Table::new();
        t.insert("name".into(), s(&f.name));
        t.insert("path".into(), s(&f.path));
        if !f.origin.trim().is_empty() {
            t.insert("origin".into(), s(&f.origin));
        }
        out.push(Edit::AddLocal(t));
    }
    Ok(out)
}

/// The value of a schedule that is on, if its text is of its radio button's kind.
fn when(name: &str, n: &Sched) -> Result<Value, String> {
    let text = match n.when {
        When::Weekly(day) => format!("{} {}", day_name(day), n.text.trim()),
        When::Off | When::Every | When::Daily => n.text.trim().to_string(),
    };
    match (n.when, text.parse::<Schedule>()) {
        (When::Every, Ok(Schedule::Every(_)))
        | (When::Daily, Ok(Schedule::Daily(_)))
        | (When::Weekly(_), Ok(Schedule::Weekly(..))) => Ok(Value::String(text)),
        (When::Every, _) => Err(format!(
            "{name}: give the interval as H:MM:SS, like 24:00:00"
        )),
        _ => Err(format!("{name}: give the time of day as HH:MM, like 01:30")),
    }
}

/// The models list, or nothing when the form still says what the file says. A blank row is
/// not a model. Empty `files` is `*.gguf`.
fn models(old: &[ModelRow], new: &[ModelRow]) -> Result<Option<Edit>, String> {
    let norm = |rows: &[ModelRow]| -> Result<Vec<(String, Vec<String>)>, String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in rows {
            let repo = r.repo.trim();
            if repo.is_empty() {
                continue;
            }
            if !config::valid_repo(repo) || repo.len() > 200 || !seen.insert(repo.to_string()) {
                return Err(format!("bad or duplicate model {repo}"));
            }
            let files = asset_list(&r.files).map_err(|e| format!("{repo}: {e}"))?;
            out.push((repo.to_string(), files));
        }
        Ok(out)
    };
    let before = norm(old)?;
    let after = norm(new)?;
    if before == after {
        return Ok(None);
    }
    if after.is_empty() {
        return Ok(Some(Edit::Unset(Place::Top("models"))));
    }
    let mut list = Vec::new();
    for (repo, files) in after {
        let mut t = Table::new();
        t.insert("repo".into(), Value::String(repo));
        t.insert(
            "assets".into(),
            Value::Array(files.into_iter().map(Value::String).collect()),
        );
        list.push(Value::Table(t));
    }
    Ok(Some(Edit::Set(Place::Top("models"), Value::Array(list))))
}

fn asset_list(files: &str) -> Result<Vec<String>, String> {
    let mut parts: Vec<String> = files
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if parts.is_empty() {
        parts.push("*.gguf".into());
    }
    if let Some(a) = parts.iter().find(|a| !config::valid_asset(a)) {
        return Err(format!("bad file pattern {a}"));
    }
    Ok(parts)
}

fn windows(rows: &[WinRow]) -> Result<Edit, String> {
    if rows.is_empty() {
        return Ok(Edit::Unset(Place::Top("bandwidth_windows")));
    }
    let mut out = Vec::new();
    for (i, r) in rows.iter().enumerate() {
        let n = i + 1;
        let clock = |what: &str, text: &str| {
            parse_clock(text.trim())
                .map(|t| t.strftime("%H:%M").to_string())
                .ok_or_else(|| format!("window {n}: {what} must be HH:MM, like 08:00"))
        };
        let mut t = Table::new();
        t.insert("from".into(), Value::String(clock("from", &r.from)?));
        t.insert("to".into(), Value::String(clock("to", &r.to)?));
        t.insert("mbit".into(), Value::Integer(i64::from(r.mbit)));
        let names: Vec<String> = r
            .days
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|d| !d.is_empty())
            .map(str::to_string)
            .collect();
        if !names.is_empty() {
            let days = Days::try_from(names).map_err(|e| format!("window {n}: {e}"))?;
            let names = days.names().into_iter().map(|d| Value::String(d.into()));
            t.insert("days".into(), Value::Array(names.collect()));
        }
        out.push(Value::Table(t));
    }
    Ok(Edit::Set(
        Place::Top("bandwidth_windows"),
        Value::Array(out),
    ))
}

#[derive(Default)]
pub(super) struct Form {
    /// The file as last loaded, and the form over it.
    pub loaded: Option<Result<(Draft, Draft), String>>,
    /// The person saw that a new primary leaves the old archive where it is.
    confirm_primary: bool,
    /// `hf-token` next to config.toml holds a token. The form never shows it.
    token_saved: bool,
    token_error: Option<String>,
}

pub(super) fn page(app: &mut App, ui: &mut egui::Ui) {
    let Ok(paths) = &app.paths else {
        return;
    };
    if app.settings.loaded.is_none() {
        reload(&mut app.settings, &paths.cfg);
    }
    let token_saved = app.settings.token_saved;
    let token_error = app.settings.token_error.clone();
    let drives = app.drives.clone();
    let mut save = None;
    let form = &mut app.settings;
    let (old, d) = match &mut form.loaded {
        Some(Ok(pair)) => (&pair.0, &mut pair.1),
        Some(Err(e)) => {
            ui.colored_label(ui.visuals().error_fg_color, e.as_str());
            if ui.button("Reload").clicked() {
                form.loaded = None;
            }
            return;
        }
        None => return,
    };

    let find = fields(ui, d, old, &drives, token_saved, token_error.as_deref());
    bandwidth_windows(ui, d);
    folders(ui, d);

    ui.separator();
    if d.primary != old.primary {
        ui.checkbox(
            &mut form.confirm_primary,
            "Backups go to the new drive from now on; the old archive stays where it is",
        );
    }
    let mut edit_err = None;
    let changes = edits(old, d).unwrap_or_else(|e| {
        edit_err = Some(e);
        Vec::new()
    });
    if let Some(e) = &edit_err {
        ui.colored_label(ui.visuals().error_fg_color, e);
    }
    let typed = d.hf_token.trim().to_string();
    let token_bad = !typed.is_empty() && !config::valid_hf_token(&typed);
    if token_bad {
        ui.colored_label(
            ui.visuals().error_fg_color,
            "A Hugging Face token starts with hf_ and is 20 to 200 letters, digits, _ or -.",
        );
    }
    let token_change = !typed.is_empty() || (token_saved && d.clear_hf_token);
    let ready = edit_err.is_none()
        && !token_bad
        && (!changes.is_empty() || token_change)
        && (d.primary == old.primary || form.confirm_primary);
    let old = old.clone();
    let clear_token = typed.is_empty() && d.clear_hf_token;
    ui.horizontal(|ui| {
        if ui.add_enabled(ready, egui::Button::new("Save")).clicked() {
            save = Some((changes, old, typed, clear_token));
        }
        if ui.button("Revert").clicked() {
            form.loaded = None;
        }
    });
    if find {
        app.find_drives();
    }
    if let Some((changes, old, token, clear_token)) = save {
        app.spawn(move |paths| Done::Saved(persist(&paths, &changes, &old, &token, clear_token)));
    }
}

fn reload(form: &mut Form, dir: &std::path::Path) {
    match config::hf_token(dir) {
        Ok(t) => {
            form.token_saved = t.is_some();
            form.token_error = None;
        }
        Err(e) => {
            form.token_saved = false;
            form.token_error = Some(format!("{e:#}"));
        }
    }
    form.loaded = Some(
        Config::load(dir)
            .map(|c| (Draft::of(&c), Draft::of(&c)))
            .map_err(|e| format!("{e:#}")),
    );
    form.confirm_primary = false;
}

/// Writes the token first, then the edits, so a failed config write can be retried without
/// asking for the token again. A token-only save leaves config.toml alone. The check that
/// the file still matches the form runs only when config.toml is rewritten.
fn persist(
    paths: &crate::paths::Paths,
    changes: &[Edit],
    old: &Draft,
    token: &str,
    clear_token: bool,
) -> Result<String, String> {
    if !token.is_empty() {
        config::save_hf_token(&paths.cfg, Some(token)).map_err(|e| format!("{e:#}"))?;
    } else if clear_token {
        config::save_hf_token(&paths.cfg, None).map_err(|e| format!("{e:#}"))?;
    }
    if !changes.is_empty() {
        let old = old.clone();
        config_edit::save(paths, changes, |now| {
            anyhow::ensure!(
                Draft::of(now) == old,
                "config.toml changed since this page was loaded; press Revert"
            );
            Ok(())
        })
        .map_err(|e| format!("{e:#}"))?;
    }
    Ok(match (changes.is_empty(), token.is_empty(), clear_token) {
        (true, false, _) => "saved the Hugging Face token".to_string(),
        (true, true, true) => "removed the Hugging Face token".to_string(),
        (false, false, _) => "saved settings and the Hugging Face token".to_string(),
        (false, true, true) => "saved settings and removed the Hugging Face token".to_string(),
        _ => "saved config.toml".to_string(),
    })
}

/// The rows a person uses to add something: repos, models, and the optional token.
fn added(ui: &mut egui::Ui, d: &mut Draft, token_saved: bool, token_error: Option<&str>) {
    ui.label("GitHub repos");
    repo_rows(ui, d);
    ui.end_row();
    ui.label("Hugging Face models");
    model_rows(ui, d);
    ui.end_row();
    ui.label("Hugging Face token");
    token_row(ui, d, token_saved, token_error);
    ui.end_row();
}

fn repo_rows(ui: &mut egui::Ui, d: &mut Draft) {
    ui.vertical(|ui| {
        let mut drop = None;
        for (i, o) in d.repos.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.text_edit_singleline(o);
                if ui.small_button("Remove").clicked() {
                    drop = Some(i);
                }
            });
        }
        if let Some(i) = drop {
            d.repos.remove(i);
        }
        if ui.small_button("Add repo").clicked() {
            d.repos.push(String::new());
        }
        ui.label(
            egui::RichText::new("owner/name, backed up with the owners below.")
                .small()
                .weak(),
        );
    });
}

fn model_rows(ui: &mut egui::Ui, d: &mut Draft) {
    ui.vertical(|ui| {
        let mut drop = None;
        for (i, m) in d.models.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut m.repo)
                        .hint_text("org/name")
                        .desired_width(200.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut m.files)
                        .hint_text("*.gguf")
                        .desired_width(140.0),
                );
                if ui.small_button("Remove").clicked() {
                    drop = Some(i);
                }
            });
        }
        if let Some(i) = drop {
            d.models.remove(i);
        }
        if ui.small_button("Add model").clicked() {
            d.models.push(ModelRow {
                repo: String::new(),
                files: String::new(),
            });
        }
        ui.label(
            egui::RichText::new(
                "org/name. The files box defaults to *.gguf. The next public run downloads them.",
            )
            .small()
            .weak(),
        );
    });
}

fn token_row(ui: &mut egui::Ui, d: &mut Draft, token_saved: bool, token_error: Option<&str>) {
    ui.vertical(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut d.hf_token)
                .password(true)
                .hint_text(if token_saved {
                    "replace the saved token"
                } else {
                    "optional"
                }),
        );
        if token_saved {
            ui.checkbox(&mut d.clear_hf_token, "Remove the saved token");
        }
        if let Some(e) = token_error {
            ui.colored_label(ui.visuals().error_fg_color, e);
        }
        ui.label(
            egui::RichText::new(
                "Optional. A public model needs none. A gated model needs one. It is stored in a private file on this machine, not in config.toml, and sent only to Hugging Face.",
            )
            .small()
            .weak(),
        );
    });
}

fn fields(
    ui: &mut egui::Ui,
    d: &mut Draft,
    old: &Draft,
    drives: &[(String, String)],
    token_saved: bool,
    token_error: Option<&str>,
) -> bool {
    let mut find = false;
    egui::Grid::new("settings").num_columns(2).show(ui, |ui| {
        added(ui, d, token_saved, token_error);
        ui.label("GitHub owners");
        ui.vertical(|ui| {
            let mut drop = None;
            for (i, o) in d.owners.iter_mut().enumerate() {
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(o);
                    if ui.small_button("Remove").clicked() {
                        drop = Some(i);
                    }
                });
            }
            if let Some(i) = drop {
                d.owners.remove(i);
            }
            if ui.small_button("Add owner").clicked() {
                d.owners.push(String::new());
            }
        });
        ui.end_row();

        ui.label("GitHub transport");
        ui.horizontal(|ui| {
            for t in [Transport::Ssh, Transport::Https] {
                ui.radio_value(&mut d.transport, t, t.as_str());
            }
        });
        ui.end_row();

        ui.label("Bandwidth outside windows (Mbit/s, 0 = unlimited)");
        ui.add(
            egui::DragValue::new(&mut d.bandwidth)
                .range(0..=10_000)
                .clamp_existing_to_range(false),
        );
        ui.end_row();

        ui.label("Keep free on the drive (%)");
        ui.add(egui::DragValue::new(&mut d.reserve).range(0..=90));
        ui.end_row();

        ui.label("Primary drive");
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("primary")
                .selected_text(d.primary.as_str())
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut d.primary, old.primary.clone(), &old.primary);
                    for (id, label) in drives {
                        ui.selectable_value(&mut d.primary, id.clone(), label);
                    }
                });
            find = ui.small_button("Find drives").clicked();
        });
        ui.end_row();

        for (i, (_, name)) in SCHEDULES.iter().enumerate() {
            ui.label(format!("Schedule: {name}"));
            sched_row(ui, name, &mut d.schedule[i], "24:00:00");
            ui.end_row();
        }
        ui.label(format!("Schedule: {VERIFY}"));
        sched_row(ui, VERIFY, &mut d.verify, "168:00:00");
        ui.end_row();
    });

    find
}

fn sched_row(ui: &mut egui::Ui, name: &str, sc: &mut Sched, every: &str) {
    ui.horizontal(|ui| {
        let before = sc.when;
        ui.radio_value(&mut sc.when, When::Off, "off");
        ui.radio_value(&mut sc.when, When::Every, "every H:MM:SS");
        ui.radio_value(&mut sc.when, When::Daily, "daily HH:MM");
        let weekly = matches!(sc.when, When::Weekly(_));
        if ui.radio(weekly, "weekly, day and HH:MM").clicked() && !weekly {
            sc.when = When::Weekly(Weekday::Sunday);
        }
        if sc.when != before {
            sc.text = match sc.when {
                When::Off => String::new(),
                When::Every => every.into(),
                When::Daily => "01:30".into(),
                When::Weekly(_) => "12:30".into(),
            };
        }
        if let When::Weekly(day) = &mut sc.when {
            egui::ComboBox::from_id_salt(name)
                .selected_text(day_plural(*day))
                .show_ui(ui, |ui| {
                    for d in Weekday::Monday.cycle_forward().take(7) {
                        ui.selectable_value(day, d, day_plural(d));
                    }
                });
        }
        if sc.when != When::Off {
            ui.add(egui::TextEdit::singleline(&mut sc.text).desired_width(80.0));
        }
    });
}

fn bandwidth_windows(ui: &mut egui::Ui, d: &mut Draft) {
    ui.separator();
    ui.strong("Bandwidth windows (the first that covers the time wins)");
    egui::Grid::new("windows").num_columns(5).show(ui, |ui| {
        ui.weak("from");
        ui.weak("to");
        ui.weak("Mbit/s (0 = unlimited)");
        ui.weak("days (mon tue ..., empty = every day)");
        ui.end_row();
        let mut drop = None;
        for (i, w) in d.windows.iter_mut().enumerate() {
            ui.add(egui::TextEdit::singleline(&mut w.from).desired_width(50.0));
            ui.add(egui::TextEdit::singleline(&mut w.to).desired_width(50.0));
            ui.add(
                egui::DragValue::new(&mut w.mbit)
                    .range(0..=10_000)
                    .clamp_existing_to_range(false),
            );
            ui.add(egui::TextEdit::singleline(&mut w.days).desired_width(200.0));
            if ui.small_button("Remove").clicked() {
                drop = Some(i);
            }
            ui.end_row();
        }
        if let Some(i) = drop {
            d.windows.remove(i);
        }
    });
    if ui.small_button("Add window").clicked() {
        d.windows.push(WinRow {
            from: "08:00".into(),
            to: "23:00".into(),
            mbit: 20,
            days: String::new(),
        });
    }
}

fn folders(ui: &mut egui::Ui, d: &mut Draft) {
    ui.separator();
    ui.strong("Local folders");
    egui::Grid::new("local").num_columns(4).show(ui, |ui| {
        ui.weak("name");
        ui.weak("absolute path");
        ui.weak("origin (optional)");
        ui.end_row();
        let mut drop = None;
        for (i, f) in d.local.iter_mut().enumerate() {
            ui.add(egui::TextEdit::singleline(&mut f.name).desired_width(120.0));
            ui.add(egui::TextEdit::singleline(&mut f.path).desired_width(280.0));
            ui.add(egui::TextEdit::singleline(&mut f.origin).desired_width(90.0));
            if ui.small_button("Remove").clicked() {
                drop = Some(i);
            }
            ui.end_row();
        }
        if let Some(i) = drop {
            d.local.remove(i);
        }
    });
    if ui.small_button("Add folder").clicked() {
        d.local.push(Folder {
            orig: None,
            name: String::new(),
            path: String::new(),
            origin: String::new(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // UNC-shaped folder paths are absolute on Windows too, where `/d` is not.
    const TEXT: &str = "\
# mine
owners = [\"a\", \"b\"]
primary_uuid = \"0123abcd-2d54\"

[[local]]
name = \"docs\" # docs
path = \"//nas/d\"

[[local]]
name = \"pics\"
path = \"//nas/p\"

[[local]]
name = \"code\"
path = \"//nas/c\"

[schedule]
personal = \"24:00:00\"
";

    fn apply_all(text: &str, edits: &[Edit]) -> String {
        edits.iter().fold(text.to_string(), |t, e| {
            config_edit::apply(&t, e).unwrap_or_else(|err| panic!("{e:?}: {err:#}"))
        })
    }

    #[test]
    fn unchanged_form_saves_nothing() {
        let d = Draft::of(&Config::parse(TEXT).unwrap());
        assert_eq!(edits(&d, &d.clone()), Ok(Vec::new()));
    }

    #[test]
    fn every_field_round_trips_through_the_file() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        let mut new = old.clone();
        new.owners = vec!["a".into(), "c-d".into()];
        new.repos = vec!["a/notes".into()];
        new.models = vec![ModelRow {
            repo: "org/Model".into(),
            files: "*.gguf, *.bin".into(),
        }];
        new.primary = "ABCD-1234".into();
        new.transport = Transport::Https;
        new.bandwidth = 0;
        new.reserve = 25;
        new.windows = vec![
            WinRow {
                from: "8:00".into(),
                to: "23:00".into(),
                mbit: 20,
                days: "fri, mon".into(),
            },
            WinRow {
                from: "23:00".into(),
                to: "07:00".into(),
                mbit: 0,
                days: String::new(),
            },
        ];
        new.schedule[0] = Sched {
            when: When::Off,
            text: String::new(),
        };
        new.schedule[1] = Sched {
            when: When::Daily,
            text: "1:30".into(),
        };
        new.schedule[2] = Sched {
            when: When::Every,
            text: "6:00:00".into(),
        };
        // Drop "docs", rename "code" to the freed name, give "pics" an origin, add one.
        new.local.remove(0);
        new.local[1].name = "docs".into();
        new.local[0].origin = "google".into();
        new.local.push(Folder {
            orig: None,
            name: "music".into(),
            path: "//nas/m".into(),
            origin: String::new(),
        });
        let text = apply_all(TEXT, &edits(&old, &new).unwrap());
        assert!(text.starts_with("# mine\n"), "{text}");
        let got = Draft::of(&Config::parse(&text).unwrap());
        let mut want = new.clone();
        want.schedule[1].text = "01:30".into();
        want.windows[0].from = "08:00".into();
        want.windows[0].days = "mon fri".into();
        for (i, f) in want.local.iter_mut().enumerate() {
            f.orig = Some(i);
        }
        assert_eq!(got, want);
    }

    #[test]
    fn a_bad_window_is_refused_and_removing_all_unsets() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        for (from, days) in [("25:00", ""), ("08:00", "moon")] {
            let mut new = old.clone();
            new.windows.push(WinRow {
                from: from.into(),
                to: "09:00".into(),
                mbit: 1,
                days: days.into(),
            });
            assert!(edits(&old, &new).is_err(), "{from} {days}");
        }
        let mut with = old.clone();
        with.windows.push(WinRow {
            from: "08:00".into(),
            to: "09:00".into(),
            mbit: 1,
            days: String::new(),
        });
        assert_eq!(
            edits(&with, &old),
            Ok(vec![Edit::Unset(Place::Top("bandwidth_windows"))])
        );
    }

    #[test]
    fn a_schedule_of_the_other_kind_is_refused() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        for (when, text) in [
            (When::Every, "6:00"),
            (When::Daily, "1:00:00"),
            (When::Daily, "x"),
            (When::Daily, "sun 12:30"),
            (When::Weekly(Weekday::Sunday), "1:00:00"),
            (When::Weekly(Weekday::Sunday), "sun 12:30"),
            (When::Weekly(Weekday::Sunday), ""),
        ] {
            let mut new = old.clone();
            new.schedule[1] = Sched {
                when,
                text: text.into(),
            };
            assert!(edits(&old, &new).is_err(), "{when:?} {text}");
        }
    }

    #[test]
    fn a_day_and_a_time_replace_only_their_own_line() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        let mut new = old.clone();
        new.schedule[0] = Sched {
            when: When::Weekly(Weekday::Sunday),
            text: " 12:30 ".into(),
        };
        let text = apply_all(TEXT, &edits(&old, &new).unwrap());
        assert_eq!(text, TEXT.replace("24:00:00", "sun 12:30"));
        // Another day alone is a change too; what the file says in capitals is not.
        let by_hand = text.replace("sun", "Sun");
        let old = Draft::of(&Config::parse(&by_hand).unwrap());
        assert_eq!(edits(&old, &old.clone()), Ok(Vec::new()));
        let mut new = old.clone();
        new.schedule[0].when = When::Weekly(Weekday::Wednesday);
        let got = apply_all(&by_hand, &edits(&old, &new).unwrap());
        assert_eq!(got, TEXT.replace("24:00:00", "wed 12:30"));
    }

    #[test]
    fn the_check_has_a_default_and_off_is_written() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        let sched = |when, text: &str| Sched {
            when,
            text: text.into(),
        };
        assert_eq!(old.verify, sched(When::Every, "168:00:00"));
        for want in [
            sched(When::Off, ""),
            sched(When::Every, "24:00:00"),
            sched(When::Daily, "03:00"),
            sched(When::Weekly(Weekday::Saturday), "03:00"),
        ] {
            let mut new = old.clone();
            new.verify = want.clone();
            let text = apply_all(TEXT, &edits(&old, &new).unwrap());
            let got = Draft::of(&Config::parse(&text).unwrap());
            assert_eq!(got, new, "{text}");
            // And back from there.
            let back = apply_all(&text, &edits(&got, &old).unwrap());
            assert_eq!(Draft::of(&Config::parse(&back).unwrap()), old);
        }
        let mut new = old.clone();
        new.verify = sched(When::Every, "3:00");
        assert!(edits(&old, &new).unwrap_err().starts_with(VERIFY));
    }

    #[test]
    fn models_round_trip_and_a_blank_row_is_not_a_change() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        let mut blank = old.clone();
        blank.models.push(ModelRow {
            repo: String::new(),
            files: String::new(),
        });
        assert_eq!(edits(&old, &blank), Ok(Vec::new()));

        let mut added = old.clone();
        added.models.push(ModelRow {
            repo: "org/m".into(),
            files: String::new(),
        });
        let text = apply_all(TEXT, &edits(&old, &added).unwrap());
        let got = Draft::of(&Config::parse(&text).unwrap());
        assert_eq!(got.models[0].files, "*.gguf");
        assert_eq!(
            edits(&got, &old),
            Ok(vec![Edit::Unset(Place::Top("models"))])
        );
        let mut bad = old.clone();
        bad.models.push(ModelRow {
            repo: "not a repo".into(),
            files: String::new(),
        });
        assert!(edits(&old, &bad).is_err());
    }

    #[test]
    fn a_bad_field_is_refused_by_the_edit() {
        let old = Draft::of(&Config::parse(TEXT).unwrap());
        let mut new = old.clone();
        new.local[0].path = "relative".into();
        let e = edits(&old, &new).unwrap();
        assert!(config_edit::apply(TEXT, &e[0]).is_err());
    }
}
