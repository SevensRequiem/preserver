mod actions;
mod catalog;
pub mod cli;
mod config;
mod config_edit;
mod copy;
mod crypt;
mod daemon;
mod gate;
mod git;
#[cfg(feature = "gui")]
pub mod gui;
mod keys;
mod kit;
#[expect(
    dead_code,
    reason = "the generation state machine and the walkers use it, later phase 3 steps"
)]
mod mirror;
mod net;
mod paths;
mod personal;
mod platform;
mod public;
mod queue;
mod resolve;
mod schedule;
mod scrub;
mod serve;
mod status;
#[cfg(test)]
mod testutil;
#[cfg_attr(
    windows,
    allow(dead_code, reason = "the Windows tray arrives in phase 5")
)]
mod tray_model;
mod verify;
mod write_iso;

pub use git::ssh::{SHIM, shim_main};
pub use verify::release_key::setup_release_key;
