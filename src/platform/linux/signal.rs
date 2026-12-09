//! Ctrl-C, SIGTERM and SIGHUP as an event a thread waits for, so a foreground command can undo
//! what it set up before it exits. async-signal's handler only writes to a pipe; the waiting
//! thread blocks on that pipe. Its handlers are process-wide, so threads spawned before or after
//! need nothing, and children start with the default dispositions after exec.

use async_signal::{Signal, Signals};
use futures_lite::StreamExt;
use std::io;

/// Runs `on_stop` on its own thread at the first stopping signal.
pub(crate) fn on_stop(on_stop: impl FnOnce() + Send + 'static) -> io::Result<()> {
    let mut signals = Signals::new([Signal::Int, Signal::Term, Signal::Hup])?;
    std::thread::Builder::new()
        .name("stop-signals".into())
        .spawn(move || {
            futures_lite::future::block_on(signals.next());
            on_stop();
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn a_stopping_signal_runs_the_callback_instead_of_killing() {
        let (tx, rx) = mpsc::channel();
        super::on_stop(move || tx.send(()).unwrap()).unwrap();
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::HUP)
            .unwrap();
        rx.recv_timeout(Duration::from_secs(20)).unwrap();
    }
}
