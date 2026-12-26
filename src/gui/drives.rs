//! The Drives page: one section per drive with a copy rule, what it stores and when, and the list
//! of ticks that makes or changes a rule. It saves through what `preserver copy` uses; what the
//! ticks mean and what is shown of a drive is in `ticks`. Drives and sizes are looked up on
//! threads of their own, one per question, so a mount that hangs holds up only its own line.

use super::ticks::{self, Group, Item, Place, Room, Ticks};
use super::{App, Done};
use crate::catalog::Catalog;
use crate::config::{Config, DriveId};
use crate::copy::{self, Was, rules};
use crate::paths::Paths;
use crate::platform::{self, DriveAt};
use crate::queue::{Store, Target};
use crate::tray_model::Command;
use anyhow::{Context, Result};
use eframe::egui;
use jiff::Zoned;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// How old what is known of the drives may get while the page is open.
const LOOK_AGAIN: Duration = Duration::from_secs(20);

/// Compiled in, and wanted at every frame: parsed once.
static CATALOG: LazyLock<Result<Catalog, String>> = LazyLock::new(|| text(Catalog::embedded()));

#[derive(Default)]
pub(super) struct Form {
    /// By rule id.
    places: HashMap<String, Place>,
    looking: HashSet<String>,
    looked: Option<Instant>,
    /// The rule whose Remove waits for a second click.
    removing: Option<String>,
    edit: Option<Edit>,
    /// Counts the edits, so an answer to a closed one is dropped.
    edits: u64,
}

/// What is asked once per edit.
pub(super) struct Loaded {
    items: Vec<Item>,
    primary: DriveId,
}

/// What is known of the edit's target.
pub(super) struct Found {
    place: String,
    room: Option<Room>,
}

/// An answer for the open edit.
pub(super) enum Answer {
    Items(Result<Loaded, String>),
    /// For the target as it was typed.
    Target(String, Result<Found, String>),
    /// For what the edit said when its preview was asked for.
    Plan(Asked, Result<String, String>),
    Saved(Result<String, String>),
}

struct Edit {
    n: u64,
    /// The rule as it was when the edit began; `None` adds one.
    rule: Option<rules::Rule>,
    /// Directory, drive id or label of a new rule.
    target: String,
    every: String,
    size: String,
    loaded: Option<Result<Loaded, String>>,
    ticks: Ticks,
    /// The target last asked about, and the answer.
    asked: Option<String>,
    found: Option<Result<Found, String>>,
    /// What the last preview was asked for, and the answer.
    planned: Option<(Asked, Option<Result<String, String>>)>,
    saving: bool,
}

/// All a person can change in an edit: a preview of anything else is not shown.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Asked {
    target: String,
    every: String,
    size: String,
    ticks: Ticks,
}

impl Edit {
    fn says(&self) -> Asked {
        Asked {
            target: self.target.clone(),
            every: self.every.clone(),
            size: self.size.clone(),
            ticks: self.ticks.clone(),
        }
    }

    fn new(n: u64, rule: Option<rules::Rule>) -> Self {
        let every = rule.as_ref().map_or(86_400, |r| r.interval);
        Self {
            n,
            target: String::new(),
            every: rules::show_interval(every),
            size: ticks::limit_text(rule.as_ref().and_then(|r| r.size)),
            loaded: None,
            ticks: Ticks::default(),
            asked: None,
            found: None,
            planned: None,
            saving: false,
            rule,
        }
    }

    /// The rule's own tokens while the ticks still show them, so an edit of the interval alone
    /// does not spell the list anew.
    fn tokens(&self) -> Result<Vec<String>, String> {
        let Some(Ok(l)) = &self.loaded else {
            return Err("the list is not loaded yet".into());
        };
        if let Some(r) = &self.rule
            && Ticks::of(&r.sets, &l.items) == self.ticks
        {
            return Ok(r.sets.clone());
        }
        let tokens = self.ticks.tokens(&l.items);
        tokens.ok_or_else(|| "nothing is ticked; Remove deletes a rule".into())
    }

    fn request(&self, size: Option<u64>) -> Result<Request, String> {
        Ok(Request {
            rule: self.rule.clone(),
            target: self.target.clone(),
            every: self.every.clone(),
            sets: self.tokens()?,
            size,
        })
    }
}

/// What Save and Preview send off.
struct Request {
    rule: Option<rules::Rule>,
    target: String,
    every: String,
    sets: Vec<String>,
    size: Option<u64>,
}

impl Request {
    fn target(&self, paths: &Paths, cfg: &Config) -> Result<Target> {
        match &self.rule {
            Some(r) => Ok(r.target.clone()),
            None => copy::resolve(paths, cfg, self.target.trim()),
        }
    }

    fn save(&self, paths: &Paths) -> Result<String> {
        let cfg = Config::load(&paths.cfg)?;
        let target = self.target(paths, &cfg)?;
        let was = self.rule.as_ref().map_or(Was::New, Was::Rule);
        let primary = &cfg.primary_uuid;
        let every = self.every.trim();
        let sets = self.tokens()?;
        copy::save_rule(paths, primary, &target, every, &sets, self.size, &was).map(|(_, msg)| msg)
    }

    /// The tokens to save. They are the rule's own while its ticks are as they were, and may
    /// leave out a set the catalog lost since.
    fn tokens(&self) -> Result<Vec<String>> {
        Ok(rules::without_lost(&Catalog::embedded()?, &self.sets))
    }

    fn wanted(&self) -> Result<Vec<String>> {
        rules::resolve_sets(&Catalog::embedded()?, &self.tokens()?)
    }

    fn plan(&self, paths: &Paths) -> Result<String> {
        let cfg = Config::load(&paths.cfg)?;
        copy::plan_text(&cfg, &self.target(paths, &cfg)?, &self.wanted()?, self.size)
    }
}

fn text<T>(r: Result<T>) -> Result<T, String> {
    r.map_err(|e| format!("{e:#}"))
}

fn load(paths: &Paths, tokens: &[String]) -> Result<Loaded> {
    let cfg = Config::load(&paths.cfg)?;
    let archive = match platform::locate(&cfg.primary_uuid) {
        DriveAt::Mounted(mnt) => Some(mnt.join("preserver")),
        DriveAt::Unmounted | DriveAt::Absent => None,
    };
    Ok(Loaded {
        items: ticks::items(&Catalog::embedded()?, &cfg, archive.as_deref(), tokens),
        primary: cfg.primary_uuid,
    })
}

fn find(target: &Target) -> Result<Found> {
    let place = ticks::place(target, &platform::locate, &platform::disk_free);
    let room = match &place {
        Place::Here(root, free, _) => Some(Room::read(*free, &root.join("preserver"))?),
        Place::Unmounted | Place::Absent | Place::Unreadable(_) => None,
    };
    Ok(Found {
        place: format!("{}: {}", target.name(), place.text(target)),
        room,
    })
}

impl App {
    pub(super) fn drive_found(&mut self, rule: String, place: Place) {
        self.drives_page.looking.remove(&rule);
        self.drives_page.places.insert(rule, place);
    }

    pub(super) fn drive_answer(&mut self, n: u64, answer: Answer) {
        let edit = self.drives_page.edit.as_mut().filter(|e| e.n == n);
        // The rule is saved or not, whether or not its edit is still open.
        if let Answer::Saved(r) = &answer {
            self.toast = Some(r.clone());
        }
        let Some(edit) = edit else {
            return;
        };
        match answer {
            Answer::Items(r) => {
                if let Ok(l) = &r {
                    let tokens = edit.rule.as_ref().map_or(&[][..], |r| &r.sets);
                    edit.ticks = Ticks::of(tokens, &l.items);
                }
                edit.loaded = Some(r);
            }
            Answer::Target(asked, r) if edit.asked.as_ref() == Some(&asked) => {
                edit.found = Some(r);
            }
            Answer::Target(..) => {}
            Answer::Plan(asked, r) => {
                if let Some((a, answer)) = &mut edit.planned
                    && *a == asked
                {
                    *answer = Some(r);
                }
            }
            Answer::Saved(Ok(_)) => {
                self.drives_page.edit = None;
                self.drives_page.looked = None;
            }
            Answer::Saved(Err(_)) => edit.saving = false,
        }
    }

    fn open_edit(&mut self, rule: Option<rules::Rule>) {
        self.drives_page.edits += 1;
        let n = self.drives_page.edits;
        let tokens = rule.as_ref().map_or_else(Vec::new, |r| r.sets.clone());
        if rule.is_none() {
            self.find_drives();
        }
        self.drives_page.edit = Some(Edit::new(n, rule));
        self.spawn(move |paths| Done::Drive(n, Answer::Items(text(load(&paths, &tokens)))));
    }

    /// Asks where the rules' drives are; one still being asked about is not asked again.
    fn look(&mut self, rules: &[rules::Rule]) {
        let page = &mut self.drives_page;
        if page.looked.is_some_and(|t| t.elapsed() < LOOK_AGAIN) {
            return;
        }
        page.looked = Some(Instant::now());
        let ask: Vec<rules::Rule> = rules
            .iter()
            .filter(|r| page.looking.insert(r.id.clone()))
            .cloned()
            .collect();
        for r in ask {
            self.spawn(move |_| {
                let place = ticks::place(&r.target, &platform::locate, &platform::disk_free);
                Done::Place(r.id, place)
            });
        }
    }
}

pub(super) fn page(app: &mut App, ui: &mut egui::Ui) {
    ui.label(
        "What each drive besides the primary stores. The daemon copies whenever a run is due and the drive is there.",
    );
    ui.separator();
    if app.drives_page.edit.is_some() {
        edit(app, ui);
        return;
    }
    let Some(snap) = &app.snap else {
        return;
    };
    let rules = match snap.rules.clone() {
        Ok(r) => r,
        Err(why) => {
            ui.colored_label(ui.visuals().error_fg_color, why);
            return;
        }
    };
    let cat = match &*CATALOG {
        Ok(c) => c,
        Err(why) => {
            ui.colored_label(ui.visuals().error_fg_color, why);
            return;
        }
    };
    app.look(&rules);
    if rules.is_empty() {
        ui.label("No drive stores a copy yet.");
    }
    for r in &rules {
        section(app, ui, r, cat);
        ui.separator();
    }
    if ui.button("Add a drive").clicked() {
        app.open_edit(None);
    }
}

/// The lines of a rule's section: where the drive is, how often, and what `copy --list` says.
fn facts(ui: &mut egui::Ui, r: &rules::Rule, place: String, rows: Vec<(&'static str, String)>) {
    let mut every = format!("every {}", rules::show_interval(r.interval));
    if let Some(s) = r.size {
        every = format!("{every}, at most {}", crate::public::gb(s));
    }
    egui::Grid::new(("drive", &r.id))
        .num_columns(2)
        .show(ui, |ui| {
            for (name, value) in [("Now", place), ("Copied", every)].into_iter().chain(rows) {
                ui.weak(name);
                ui.add(egui::Label::new(value).wrap());
                ui.end_row();
            }
        });
}

fn section(app: &mut App, ui: &mut egui::Ui, r: &rules::Rule, cat: &Catalog) {
    let Some(snap) = &app.snap else {
        return;
    };
    let last = snap.last.get(&r.id);
    let rows = copy::rows(cat, r, &snap.inputs.jobs, last, &Zoned::now());
    let cmd = Command::CopyRule(r.id.clone());
    let can_run = snap
        .model
        .commands
        .iter()
        .any(|c| c.cmd == cmd && c.enabled);
    ui.heading(r.target.name());
    let place = app.drives_page.places.get(&r.id);
    let place = place.map_or_else(|| "looking for it...".into(), |p| p.text(&r.target));
    facts(ui, r, place, rows);
    if app.drives_page.removing.as_ref() == Some(&r.id) {
        ui.label(
            "Removing deletes this rule and stops its waiting copy. The files on the drive stay as they are.",
        );
        ui.horizontal(|ui| {
            if ui.button("Remove the rule").clicked() {
                app.drives_page.removing = None;
                let id = r.id.clone();
                app.spawn(move |p| {
                    Done::Said(text(copy::remove(&p, &Store::new(p.queue.clone()), &id)))
                });
            }
            if ui.button("Keep it").clicked() {
                app.drives_page.removing = None;
            }
        });
        return;
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(can_run, egui::Button::new("Run now"))
            .clicked()
        {
            app.run_command(cmd);
        }
        if ui.button("Edit").clicked() {
            app.open_edit(Some(r.clone()));
        }
        if ui.button("Remove").clicked() {
            app.drives_page.removing = Some(r.id.clone());
        }
    });
}

fn edit(app: &mut App, ui: &mut egui::Ui) {
    let Some(mut e) = app.drives_page.edit.take() else {
        return;
    };
    let mut close = false;
    match &e.rule {
        Some(r) => {
            ui.heading(r.target.name());
        }
        None => {
            ui.heading("Add a drive");
        }
    }
    let settled = target(app, ui, &mut e);
    ask_target(app, &mut e, settled);
    match &e.found {
        Some(Ok(f)) => {
            ui.weak(f.place.as_str());
        }
        Some(Err(why)) => {
            ui.colored_label(ui.visuals().error_fg_color, why.as_str());
        }
        None if e.asked.is_some() => {
            ui.weak("looking for it...");
        }
        None => {}
    }
    ui.separator();
    match &e.loaded {
        None => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("adding up the sizes on the primary...");
            });
        }
        Some(Err(why)) => {
            ui.colored_label(ui.visuals().error_fg_color, why.as_str());
        }
        Some(Ok(l)) => tick_list(ui, &mut e.ticks, &l.items),
    }
    ui.label("What you untick is no longer copied there, and what is on the drive of it stays.");
    let limit = settings(ui, &mut e);
    match (&e.loaded, &limit) {
        (Some(Ok(l)), Ok(cap)) => {
            let room = e.found.as_ref().and_then(|f| f.as_ref().ok());
            let room = room.and_then(|f| f.room.as_ref());
            let (line, fits) = ticks::total(&e.ticks, &l.items, room, *cap);
            if fits {
                ui.strong(line);
            } else {
                ui.colored_label(ui.visuals().warn_fg_color, line);
            }
        }
        (_, Err(why)) => {
            ui.colored_label(ui.visuals().error_fg_color, why.as_str());
        }
        _ => {}
    }
    let (mut save, mut plan) = (false, false);
    ui.horizontal(|ui| {
        let ready = matches!(e.loaded, Some(Ok(_)))
            && limit.is_ok()
            && !e.saving
            && (e.rule.is_some() || !e.target.trim().is_empty());
        ui.add_enabled_ui(ready, |ui| {
            save = ui.button("Save").clicked();
            plan = ui.button("Preview a run").clicked();
        });
        close = ui.button("Cancel").clicked();
    });
    if save || plan {
        send(app, &mut e, limit.unwrap_or_default(), save);
    }
    let says = e.says();
    match e.planned.as_ref().filter(|(asked, _)| *asked == says) {
        Some((_, Some(Ok(t)))) => {
            ui.monospace(t.as_str());
        }
        Some((_, Some(Err(why)))) => {
            ui.colored_label(ui.visuals().error_fg_color, why.as_str());
        }
        Some((_, None)) => {
            ui.weak("working out what a run would copy...");
        }
        None => {}
    }
    if !close {
        app.drives_page.edit = Some(e);
    }
}

/// The picker of a new rule's target. True once what it says is not being typed any more.
fn target(app: &App, ui: &mut egui::Ui, e: &mut Edit) -> bool {
    if e.rule.is_some() {
        return true;
    }
    let primary = match &e.loaded {
        Some(Ok(l)) => Some(&l.primary),
        _ => None,
    };
    let mut typing = false;
    ui.horizontal(|ui| {
        ui.label("Drive");
        egui::ComboBox::from_id_salt("copy-drive")
            .selected_text("choose one")
            .show_ui(ui, |ui| {
                for (id, label) in &app.drives {
                    if primary.is_none_or(|p| !platform::id_matches(p, id)) {
                        ui.selectable_value(&mut e.target, id.clone(), label);
                    }
                }
            });
        if ui.small_button("Look again").clicked() {
            app.find_drives();
            e.asked = None;
        }
    });
    ui.horizontal(|ui| {
        ui.label("or a directory, drive id or label");
        typing = ui.text_edit_singleline(&mut e.target).has_focus();
    });
    !typing
}

fn ask_target(app: &App, e: &mut Edit, settled: bool) {
    let key = match &e.rule {
        Some(r) => r.id.clone(),
        None => e.target.trim().to_string(),
    };
    if !settled || e.asked.as_ref() == Some(&key) {
        return;
    }
    e.found = None;
    e.asked = (!key.is_empty()).then(|| key.clone());
    if key.is_empty() {
        return;
    }
    let (n, known) = (e.n, e.rule.as_ref().map(|r| r.target.clone()));
    app.spawn(move |paths| {
        let found = match known {
            Some(t) => find(&t),
            None => Config::load(&paths.cfg)
                .and_then(|cfg| copy::resolve(&paths, &cfg, &key))
                .and_then(|t| find(&t)),
        };
        Done::Drive(n, Answer::Target(key, text(found)))
    });
}

/// The interval and the size limit; the limit as read, or why it cannot be.
fn settings(ui: &mut egui::Ui, e: &mut Edit) -> Result<Option<u64>, String> {
    egui::Grid::new("copy-settings")
        .num_columns(2)
        .show(ui, |ui| {
            ui.label("Copy every (H:MM:SS)");
            ui.add(egui::TextEdit::singleline(&mut e.every).hint_text("24:00:00"));
            ui.end_row();
            ui.label("Use at most (empty for the whole drive)");
            ui.add(egui::TextEdit::singleline(&mut e.size).hint_text("64G"));
            ui.end_row();
        });
    text(ticks::limit(&e.size))
}

fn send(app: &App, e: &mut Edit, size: Option<u64>, save: bool) {
    let asked = e.says();
    let ask = match e.request(size) {
        Ok(r) => r,
        Err(why) => {
            e.planned = Some((asked, Some(Err(why))));
            return;
        }
    };
    e.planned = (!save).then(|| (asked.clone(), None));
    e.saving = save;
    let n = e.n;
    app.spawn(move |paths| {
        let answer = if save {
            Answer::Saved(text(ask.save(&paths).context("save the rule")))
        } else {
            Answer::Plan(asked, text(ask.plan(&paths)))
        };
        Done::Drive(n, answer)
    });
}

fn tick_list(ui: &mut egui::Ui, ticks: &mut Ticks, items: &[Item]) {
    let mut later = ticks.later;
    if ui
        .checkbox(&mut later, "Everything, also what is added later")
        .changed()
    {
        ticks.set_later(later, items);
    }
    if ticks.later {
        ui.weak("Unticked below it is left out.");
    }
    for (group, name) in [
        (Group::Personal, "Personal"),
        (Group::Kit, "Kit"),
        (Group::Sets, "Public sets and models"),
    ] {
        ui.add_space(6.0);
        ui.strong(name);
        if group == Group::Personal {
            let mut all = ticks.personal;
            if ui
                .checkbox(&mut all, "All personal backups, also ones added later")
                .changed()
            {
                ticks.set_personal(all, items);
            }
            ui.weak("The key a restore needs goes with any of them.");
            if !ticks.parts_open() {
                ui.weak("Untick \"Everything\" to choose single ones.");
            }
        }
        let open = group != Group::Personal || ticks.parts_open();
        ui.add_enabled_ui(open, |ui| {
            for i in items.iter().filter(|i| i.group == group) {
                ui.horizontal_wrapped(|ui| {
                    let mut on = ticks.has(&i.token);
                    if ui.checkbox(&mut on, i.title.as_str()).changed() {
                        ticks.set(&i.token, on);
                    }
                    ui.monospace(i.token.as_str());
                    ui.label(i.size());
                    ui.weak(i.note.as_str());
                });
            }
        });
    }
    ui.add_space(6.0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn rule(dir: &TempDir, sets: &[&str]) -> rules::Rule {
        let target = Target::Dir {
            path: dir.path().into(),
        };
        rules::Rule {
            id: rules::rule_id(&target),
            interval: 86_400,
            sets: sets.iter().map(ToString::to_string).collect(),
            size: None,
            target,
        }
    }

    /// The catalog lost a set the rule leaves out: nothing on the page shows it, so nothing may
    /// trip over it.
    #[test]
    fn a_rule_with_a_lost_exception_can_be_edited() {
        let tmp = TempDir::new();
        let paths = crate::testutil::paths(tmp.path());
        let text = "owners = []\nprimary_uuid = \"0123-ABCD\"\n";
        std::fs::create_dir_all(&paths.cfg).unwrap();
        std::fs::write(paths.cfg.join("config.toml"), text).unwrap();
        let cfg = Config::load(&paths.cfg).unwrap();
        let cat = Catalog::embedded().unwrap();
        let mut r = rule(&tmp, &["keys", "-oldset", "-personal/github"]);
        r.sets = copy::parts::stored(&r.sets);
        rules::upsert(&paths.copy_rules, r.clone()).unwrap();

        let mut e = Edit::new(1, Some(r.clone()));
        let items = ticks::items(&cat, &cfg, None, &r.sets);
        e.ticks = Ticks::of(&r.sets, &items);
        e.loaded = Some(Ok(Loaded {
            items,
            primary: cfg.primary_uuid,
        }));
        e.every = "2:00:00".into();
        let ask = e.request(None).unwrap();
        // What Preview plans with, and Save.
        let wanted = ask.wanted().unwrap();
        assert_eq!(wanted, rules::rule_sets(&cat, &r).unwrap());
        ask.save(&paths).unwrap();
        let saved = rules::load(&paths.copy_rules).unwrap().remove(0);
        assert_eq!(saved.interval, 7200);
        assert_eq!(saved.sets, ["keys", "!personal/github"]);
    }

    fn texts(shape: &egui::Shape, out: &mut Vec<String>) {
        match shape {
            egui::Shape::Text(t) => out.push(t.galley.text().to_string()),
            egui::Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
            _ => {}
        }
    }

    #[test]
    fn a_section_says_what_the_last_run_left_out() {
        let tmp = TempDir::new();
        let cat = Catalog::embedded().unwrap();
        let r = rule(&tmp, &["keys", "specs"]);
        let last = copy::Last {
            time: "2026-11-14T12:00:00Z".parse().unwrap(),
            state: "ok".into(),
            error: String::new(),
            left_out: vec![("specs".into(), "needs 40.00 GB, 3.00 GB left".into())],
        };
        let ctx = egui::Context::default();
        let mut seen = Vec::new();
        // A grid only measures on its first pass.
        for _ in 0..2 {
            let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
                let rows = copy::rows(&cat, &r, &[], Some(&last), &Zoned::now());
                facts(ui, &r, "there".into(), rows);
            });
            // Nothing paints here, and egui panics when the font texture is dropped unseen.
            out.textures_delta.clear();
            seen.clear();
            out.shapes.iter().for_each(|s| texts(&s.shape, &mut seen));
        }
        let after = |name: &str| {
            let at = seen.iter().position(|t| t == name);
            at.and_then(|at| seen.get(at + 1))
                .unwrap_or_else(|| panic!("no {name}: {seen:?}"))
        };
        assert_eq!(after("Set to store"), "personal, keys, specs");
        assert!(after("Last run").ends_with("ok, but not with everything"));
        assert_eq!(
            after("Left out then"),
            "specs (needs 40.00 GB, 3.00 GB left)"
        );
    }
}
