use anyhow::Result;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use zbus::MatchRule;
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::Type;
use zbus::zvariant::Value;

const NOTIFICATIONS: &str = "org.freedesktop.Notifications";
const PATH: &str = "/org/freedesktop/Notifications";
const RUN: &str = "run";

/// `replaces` 0 is a new notification; `expire_ms` -1 is the server's default and 0 never.
fn send(
    bus: &Connection,
    replaces: u32,
    urgent: bool,
    title: &str,
    body: &str,
    actions: &[&str],
    expire_ms: i32,
) -> zbus::Result<u32> {
    let hints = HashMap::from([("urgency", Value::U8(if urgent { 2 } else { 1 }))]);
    // Bodies carry names and errors from drives and servers: a server that reads markup must
    // not turn them into links or images. One that does not shows the text as it is; a
    // server that will not say gets the escaped text, since `&amp;` on screen harms nothing.
    let markup = bus
        .call_method(
            Some(NOTIFICATIONS),
            PATH,
            Some(NOTIFICATIONS),
            "GetCapabilities",
            &(),
        )
        .and_then(|r| r.body().deserialize::<Vec<String>>())
        .map_or(true, |caps| caps.iter().any(|c| c == "body-markup"));
    let body = if markup {
        escape(body)
    } else {
        body.to_string()
    };
    bus.call_method(
        Some(NOTIFICATIONS),
        PATH,
        Some(NOTIFICATIONS),
        "Notify",
        &(
            "preserver",
            replaces,
            "folder-git",
            title,
            body,
            actions,
            hints,
            expire_ms,
        ),
    )?
    .body()
    .deserialize()
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub(crate) fn notify(urgent: bool, title: &str, body: &str) {
    let sent = Connection::session().and_then(|bus| send(&bus, 0, urgent, title, body, &[], -1));
    if let Err(e) = sent {
        tracing::debug!("notification: {e}");
    }
}

/// A reminder (overdue, or waiting for the key) with its "Back up now" button. One connection and one listener serve
/// every reminder, and a new one replaces the one still on screen.
#[derive(Clone)]
pub(crate) struct Reminder {
    bus: Connection,
    shown: Arc<AtomicU32>,
}

impl Reminder {
    /// `run` is called, on the listener thread, when the button of the current reminder is clicked.
    pub(crate) fn new(run: impl Fn() + Send + 'static) -> Result<Self> {
        let bus = Connection::session()?;
        let rule = MatchRule::builder()
            .msg_type(Type::Signal)
            .sender(NOTIFICATIONS)?
            .path(PATH)?
            .interface(NOTIFICATIONS)?
            .member("ActionInvoked")?
            .build();
        let signals = MessageIterator::for_match_rule(rule, &bus, None)?;
        let shown = Arc::new(AtomicU32::new(0));
        let current = Arc::clone(&shown);
        std::thread::spawn(move || {
            for signal in signals.map_while(Result::ok) {
                // Relaxed: the id is one independent value, written only by `show`.
                let id = current.load(Ordering::Relaxed);
                if id != 0
                    && signal
                        .body()
                        .deserialize::<(u32, &str)>()
                        .is_ok_and(|clicked| clicked == (id, RUN))
                {
                    run();
                }
            }
        });
        Ok(Self { bus, shown })
    }

    pub(crate) fn show(&self, title: &str, body: &str) {
        // Relaxed: see the listener.
        let previous = self.shown.load(Ordering::Relaxed);
        let actions = [RUN, "Back up now"];
        match send(&self.bus, previous, false, title, body, &actions, 0) {
            Ok(id) => self.shown.store(id, Ordering::Relaxed),
            Err(e) => tracing::warn!("reminder: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn markup_in_a_body_is_shown_as_text() {
        assert_eq!(
            super::escape(r#"removed <a href="x">a&b</a>.pdf"#),
            r#"removed &lt;a href="x"&gt;a&amp;b&lt;/a&gt;.pdf"#
        );
    }
}
