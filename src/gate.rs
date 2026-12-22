//! Who gives way when one lane reads files another one's directory goes away under. A verify run
//! reads the archive for hours, a repair reads the copies, and a publish, a mirror commit or a copy
//! renames or deletes directories meanwhile. Windows does neither to a directory while anything
//! below it is open, and on FAT and exFAT it does not rename over an open file either, as a repair
//! does. So the job would fail because something was reading.
//!
//! Two locks, and one rule on every OS. A reader holds `reads` shared while it has anything on a
//! drive open. A mover takes `moves`, which announces it, then `reads`, which it gets once every
//! reader is out. A reader asks before each chunk whether a mover is announced; then it closes all
//! it has open, lets go of `reads` and comes back through `moves`, so behind the mover, and starts
//! its file again. So a mover waits for a chunk or a listing, never for a file or a run.
//!
//! A chunk can take minutes on a dying drive, and another mover may be deleting a large tree, so a
//! mover can be stopped while it waits. It takes the gate before it changes anything that a stop
//! would leave half done.
//!
//! Lock order: `kit`, `moves`, `reads`, then the leaf locks (`verify-state`, `verify-personal`). A
//! reader about to wait for the kit lock lets go first.

use crate::paths::Paths;
use crate::{platform, status};
use anyhow::{Context, Result};
use std::fs::{File, TryLockError};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Default)]
pub(crate) struct Gate {
    moves: PathBuf,
    reads: PathBuf,
}

/// Held by a reader while it has files open.
#[derive(Debug)]
pub(crate) struct Reading {
    _reads: File,
}

/// Held by a mover. The fields go in this order, so whoever gets through `moves` finds `reads`
/// free of movers.
#[derive(Debug)]
pub(crate) struct Moving {
    _reads: File,
    _moves: File,
}

impl Gate {
    pub(crate) fn new(paths: &Paths) -> Self {
        Self {
            moves: paths.lock_file("moves"),
            reads: paths.lock_file("reads"),
        }
    }

    /// Lets a reader in once no mover is announced. `None` once `stop`, asked each second while
    /// there is one, says to give up.
    pub(crate) fn enter(&self, stop: &dyn Fn() -> bool) -> Result<Option<Reading>> {
        if let Some(dir) = self.moves.parent() {
            platform::private_dir_all(dir).with_context(|| dir.display().to_string())?;
        }
        loop {
            let moves = platform::private_file(&self.moves)
                .with_context(|| self.moves.display().to_string())?;
            match moves.try_lock_shared() {
                Ok(()) => {
                    // No mover holds it past `moves`, which is still held here: no other gets in
                    // between.
                    let reads = platform::private_file(&self.reads)
                        .and_then(|f| f.lock_shared().map(|()| f))
                        .with_context(|| self.reads.display().to_string())?;
                    return Ok(Some(Reading { _reads: reads }));
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) => {
                    return Err(e).with_context(|| self.moves.display().to_string());
                }
            }
            if stop() {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Whether a mover waits for the readers to get out. Shared, so that readers asking at once
    /// do not take each other for one.
    pub(crate) fn wanted(&self) -> bool {
        platform::private_file(&self.moves)
            .is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
    }

    /// Keeps readers out while the caller renames or deletes. Never while this thread reads. `None`
    /// once `stop`, asked each second while there is anyone to wait for, says to give up.
    pub(crate) fn moving(&self, stop: &dyn Fn() -> bool) -> Result<Option<Moving>> {
        let Some(moves) = status::lock_or_stop(&self.moves, stop)? else {
            return Ok(None);
        };
        let reads = status::lock_or_stop(&self.reads, stop)?;
        Ok(reads.map(|reads| Moving {
            _reads: reads,
            _moves: moves,
        }))
    }
}

/// Does `job` while a reader is in that gets out only when it is asked. Says whether it was asked
/// and `there` still held then.
#[cfg(test)]
pub(crate) fn beside_a_reader<T>(
    paths: &Paths,
    there: impl Fn() -> bool + Send,
    job: impl FnOnce() -> T,
) -> (T, bool) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let gate = Gate::new(paths);
    let over = AtomicBool::new(false);
    let reading = gate.enter(&|| false).unwrap().unwrap();
    std::thread::scope(|s| {
        let (gate, over) = (&gate, &over);
        let reader = s.spawn(move || {
            let _reading = reading;
            while !gate.wanted() {
                // Relaxed: the flag carries no data.
                if over.load(Ordering::Relaxed) {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            there()
        });
        let out = job();
        over.store(true, Ordering::Relaxed);
        (out, reader.join().unwrap())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{TempDir, paths};
    use std::sync::mpsc;

    #[test]
    fn a_mover_gets_in_once_the_readers_are_out_and_before_they_are_back() {
        let tmp = TempDir::new();
        let gate = Gate::new(&paths(tmp.path()));
        let one = gate.enter(&|| true).unwrap().unwrap();
        let two = gate.enter(&|| true).unwrap().unwrap();
        assert!(!gate.wanted());
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let moving = gate.moving(&|| false).unwrap().unwrap();
                tx.send("moved").unwrap();
                // Readers come back only after this.
                std::thread::sleep(Duration::from_millis(50));
                tx.send("done").unwrap();
                drop(moving);
            });
            while !gate.wanted() {
                std::thread::yield_now();
            }
            drop(one);
            assert!(gate.enter(&|| true).unwrap().is_none(), "behind the mover");
            assert!(rx.try_recv().is_err(), "one reader is still in");
            drop(two);
            let _in = gate.enter(&|| false).unwrap().unwrap();
            assert_eq!(rx.try_iter().collect::<Vec<_>>(), ["moved", "done"]);
        });
    }

    #[test]
    fn a_stopped_mover_leaves_the_gate_as_it_was() {
        let tmp = TempDir::new();
        let gate = Gate::new(&paths(tmp.path()));
        let reading = gate.enter(&|| true).unwrap();
        assert!(gate.moving(&|| true).unwrap().is_none(), "a reader is in");
        // It is announced no more. Waits, as below: a child another test spawns has the lock too,
        // for a moment.
        assert!(gate.enter(&|| false).unwrap().is_some());
        drop(reading);
        let moving = gate.moving(&|| false).unwrap();
        assert!(gate.moving(&|| true).unwrap().is_none(), "a mover is in");
        drop(moving);
        assert!(gate.enter(&|| false).unwrap().is_some());
    }
}
