//! The Write ISO page: `preserver write-iso` with pickers. The ISOs come from the primary's
//! public sets, the disks from udisks with what refuses each; the confirm tick stands for the
//! typed model and size, and the write goes through `write_iso::write` like the CLI's.

use super::{App, Done};
use crate::config::Config;
use crate::platform::Disk;
use crate::public::gb;
use crate::write_iso::{self, Choices, Progress, REAL};
use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

#[derive(Default)]
pub(super) struct Form {
    pub choices: Option<Result<Choices, String>>,
    loading: bool,
    iso: Option<usize>,
    disk: Option<usize>,
    ticked: bool,
    pub running: Option<Arc<Progress>>,
}

impl Form {
    pub(super) fn loaded(&mut self, r: Result<Choices, String>) {
        self.loading = false;
        self.choices = Some(r);
        (self.iso, self.disk, self.ticked) = (None, None, false);
    }
}

pub(super) fn page(app: &mut App, ui: &mut egui::Ui) {
    ui.label(
        "Writes a verified ISO from the primary's public sets over a whole USB stick or card. \
         Everything on the disk is erased.",
    );
    if let Some(prog) = &app.iso.running {
        ui.add(egui::ProgressBar::new(prog.fraction()).text(prog.line()));
        if ui.button("Stop").clicked() {
            prog.stop.store(true, Ordering::Relaxed);
        }
        return;
    }
    let refresh = ui.button("Refresh").clicked() || (app.iso.choices.is_none() && !app.iso.loading);
    if refresh && !app.iso.loading {
        app.iso.loading = true;
        app.spawn(|mut paths| {
            Done::IsoChoices(
                Config::load(&paths.cfg)
                    .and_then(|cfg| write_iso::choices(&mut paths, &cfg, &REAL))
                    .map_err(|e| format!("{e:#}")),
            )
        });
    }
    let Some((path, disk, phrase)) = pickers(&mut app.iso, ui) else {
        return;
    };
    let prog = Arc::new(Progress::default());
    let run = Arc::clone(&prog);
    app.iso.running = Some(prog);
    app.spawn(move |paths| {
        Done::Wrote(
            Config::load(&paths.cfg)
                .and_then(|cfg| write_iso::write(&paths, &cfg, &REAL, &path, &disk, &phrase, &run))
                .map_err(|e| format!("{e:#}")),
        )
    });
}

/// Draws the pickers and the tick; on "Write", the ISO's path, the disk as it was listed and
/// the phrase the tick confirmed.
fn pickers(form: &mut Form, ui: &mut egui::Ui) -> Option<(PathBuf, Disk, String)> {
    let c = match &form.choices {
        _ if form.loading => {
            ui.spinner();
            return None;
        }
        Some(Ok(c)) => c,
        Some(Err(e)) => {
            ui.colored_label(ui.visuals().error_fg_color, e.as_str());
            return None;
        }
        None => return None,
    };
    let (mut iso, mut disk) = (form.iso, form.disk);
    if c.isos.is_empty() {
        ui.label("No ISO on the primary: mirror a set that has one (Public sets).");
    }
    egui::ComboBox::from_label("ISO")
        .selected_text(iso.and_then(|i| c.isos.get(i)).map_or_else(
            || "choose an ISO".to_string(),
            |i| format!("{}  {}", i.name(), gb(i.len)),
        ))
        .show_ui(ui, |ui| {
            for (n, i) in c.isos.iter().enumerate() {
                ui.selectable_value(&mut iso, Some(n), format!("{}  {}", i.name(), gb(i.len)));
            }
        });
    let need = iso.and_then(|i| c.isos.get(i)).map_or(0, |i| i.len);
    ui.separator();
    ui.label("Disk:");
    for (n, d) in c.disks.iter().enumerate() {
        let why = c.guard.refusals(d, need);
        let text = format!("{}  {}", d.device, write_iso::phrase(d));
        ui.add_enabled_ui(why.is_empty(), |ui| {
            ui.radio_value(&mut disk, Some(n), text);
        });
        if !why.is_empty() {
            let why: Vec<String> = why.iter().map(ToString::to_string).collect();
            ui.weak(format!("    refused: {}", why.join("; ")));
        }
    }
    if (iso, disk) != (form.iso, form.disk) {
        (form.iso, form.disk, form.ticked) = (iso, disk, false);
    }
    let i = iso.and_then(|i| c.isos.get(i))?;
    let d = disk.and_then(|d| c.disks.get(d))?;
    if !c.guard.refusals(d, i.len).is_empty() {
        return None;
    }
    ui.separator();
    let phrase = write_iso::phrase(d);
    ui.checkbox(
        &mut form.ticked,
        format!("Erase everything on {} ({phrase})", d.device),
    );
    let write = ui
        .add_enabled(form.ticked, egui::Button::new("Write"))
        .clicked();
    if !write {
        return None;
    }
    let out = (i.path.clone(), d.clone(), phrase);
    form.ticked = false;
    Some(out)
}
