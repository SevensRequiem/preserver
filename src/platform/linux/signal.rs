//! Ctrl-C, SIGTERM and SIGHUP as an event a thread waits for, so a foreground command can undo
//! what it set up before it exits. async-signal's handler only writes to a pipe; the waiting
//! thread blocks on that pipe. Its handlers are process-wide, so threads spawned before or after
//! need nothing, and children start with the default dispositions after exec.

use async_signal::{Signal, Signals};
use futures_lite::StreamExt;
use futures_lite::future::block_on;
use std::io;

/// Runs `on_stop` on a thread of its own at the first stopping signal, with the status a shell
/// gives a process that signal ended (128 + its number). The handlers stay installed after it,
/// so a later signal would be swallowed: the second one ends the process at once with its
/// status, whatever `on_stop` is still waiting for.
pub(crate) fn on_stop(on_stop: impl FnOnce(i32) + Send + 'static) -> io::Result<()> {
    let mut signals = Signals::new([Signal::Int, Signal::Term, Signal::Hup])?;
    let status = |got: Option<io::Result<Signal>>| match got {
        Some(Ok(s)) => 128 + s as i32,
        Some(Err(_)) | None => 1,
    };
    std::thread::Builder::new()
        .name("stop-signals".into())
        .spawn(move || {
            let first = status(block_on(signals.next()));
            let spawned = std::thread::Builder::new()
                .name("stop".into())
                .spawn(move || on_stop(first));
            if spawned.is_err() {
                std::process::exit(first);
            }
            // A broken pipe here only costs the second signal, never the first one's cleanup.
            if let Some(Ok(s)) = block_on(signals.next()) {
                std::process::exit(status(Some(Ok(s))));
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_stopping_signal_runs_the_callback_with_its_status() {
        let (tx, rx) = mpsc::channel();
        super::on_stop(move |status| tx.send(status).unwrap()).unwrap();
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::HUP)
            .unwrap();
        assert_eq!(rx.recv_timeout(Duration::from_secs(20)).unwrap(), 129);
    }
}
