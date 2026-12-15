//! One log per job, replaced at the start of each run, so the file is that run and nothing
//! earlier. The job JSON keeps a short summary; this file keeps every line.

use super::job::valid_id;
use crate::platform;
use anyhow::{Context, Result, bail};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

const CAP: usize = 1024 * 1024;

pub(crate) struct RunLog {
    file: Option<File>,
    left: usize,
    closed: bool,
}

impl RunLog {
    /// Truncates `<dir>/<id>.log`. A bad id or a directory that cannot be created leaves a log
    /// that records nothing, and the run still proceeds.
    pub(crate) fn start(dir: &Path, id: &str) -> Self {
        let open = (|| -> Result<File> {
            if !valid_id(id) {
                bail!("bad job id {id:?}");
            }
            platform::private_dir_all(dir).with_context(|| dir.display().to_string())?;
            let path = dir.join(format!("{id}.log"));
            platform::private_file(&path).with_context(|| path.display().to_string())
        })();
        match open {
            Ok(file) => Self {
                file: Some(file),
                left: CAP,
                closed: false,
            },
            Err(e) => {
                tracing::warn!("job log: {e:#}");
                Self {
                    file: None,
                    left: 0,
                    closed: true,
                }
            }
        }
    }

    pub(crate) fn line(&mut self, text: &str) {
        let Some(file) = self.file.as_mut() else {
            return;
        };
        if self.closed {
            return;
        }
        let mut line: String = text
            .chars()
            .map(|c| {
                if c == '\n' || c == '\r' || c.is_control() {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        if line.is_empty() {
            return;
        }
        line.push('\n');
        if line.len() > self.left {
            let note = "further lines left out\n";
            if note.len() <= self.left {
                let _ = file.write_all(note.as_bytes());
            }
            self.closed = true;
            let _ = file.flush();
            return;
        }
        if file.write_all(line.as_bytes()).is_err() {
            self.closed = true;
            return;
        }
        self.left -= line.len();
        let _ = file.flush();
    }
}

/// The run log, or empty when there is none. A symlink is refused. At most `CAP` bytes.
pub(crate) fn read(dir: &Path, id: &str) -> Result<String> {
    if !valid_id(id) {
        bail!("bad job id {id:?}");
    }
    let path = dir.join(format!("{id}.log"));
    let meta = match std::fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e).with_context(|| path.display().to_string()),
        Ok(m) => m,
    };
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    let mut f = File::open(&path).with_context(|| path.display().to_string())?;
    let mut buf = vec![0; CAP.min(usize::try_from(meta.len()).unwrap_or(CAP))];
    let n = f
        .read(&mut buf)
        .with_context(|| path.display().to_string())?;
    buf.truncate(n);
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Several batch summaries as one job error. The log has the lines these came from.
pub(crate) fn join_brief(id: &str, parts: &[String]) -> String {
    if parts.len() <= 1 {
        return parts.first().cloned().unwrap_or_default();
    }
    let mut msg = parts
        .iter()
        .take(3)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join("; ");
    if parts.len() > 3 {
        msg = format!(
            "{msg} (and {} more batches; preserver queue log {id})",
            parts.len() - 3
        );
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn a_run_log_is_one_line_each_and_readable() {
        let tmp = TempDir::new();
        let mut log = RunLog::start(tmp.path(), "ab");
        log.line("one\ntwo");
        log.line("ok");
        drop(log);
        let text = read(tmp.path(), "ab").unwrap();
        assert_eq!(text, "one two\nok\n");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_not_read() {
        let tmp = TempDir::new();
        let real = tmp.path().join("real");
        std::fs::write(&real, "secret").unwrap();
        std::os::unix::fs::symlink(&real, tmp.path().join("ab.log")).unwrap();
        let err = read(tmp.path(), "ab").unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }
}
