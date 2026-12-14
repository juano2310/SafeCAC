//! Where the bridge's log lines go: the terminal, and a file while the
//! background bridge's log is on (`pqbridge logs on`). Writing a line never
//! fails the bridge: a line that cannot be written is dropped.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The log file starts again past this size; the one before it is kept
/// beside it as `bridge.log.1`.
const ROLL_AT: u64 = 8 << 20;

struct Sink {
    /// Leave the terminal out: a bridge in the background has none.
    quiet: bool,
    file: Option<LogFile>,
}

static SINK: Mutex<Sink> = Mutex::new(Sink {
    quiet: false,
    file: None,
});

fn sink() -> MutexGuard<'static, Sink> {
    SINK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Write `line` to the log file, and to the terminal too when `terminal`.
pub(crate) fn write(line: &str, terminal: bool) {
    let mut sink = sink();
    if terminal && !sink.quiet {
        let _ = writeln!(io::stderr(), "{line}");
    }
    if let Some(file) = sink.file.as_mut() {
        file.write(line);
    }
}

/// Whether lines go to a file.
pub(crate) fn to_file() -> bool {
    sink().file.is_some()
}

/// Write the log to `path` from now on, or to no file.
pub fn log_file(path: Option<&Path>) -> io::Result<()> {
    let file = path.map(|path| LogFile::open(path, ROLL_AT)).transpose()?;
    sink().file = file;
    Ok(())
}

/// Whether log lines leave out the terminal: true for a bridge that has none.
pub fn quiet_terminal(quiet: bool) {
    sink().quiet = quiet;
}

struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
    roll_at: u64,
}

impl LogFile {
    fn open(path: &Path, roll_at: u64) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            path: path.to_owned(),
            file,
            size,
            roll_at,
        })
    }

    fn write(&mut self, line: &str) {
        let length = line.len() as u64 + 1;
        if self.size > 0 && self.size + length > self.roll_at {
            self.roll();
        }
        if writeln!(self.file, "{line}").is_ok() {
            self.size += length;
        }
    }

    /// Keep the full file as `bridge.log.1` and start an empty one. Where the
    /// file cannot be renamed, because another program holds it open, it is
    /// emptied instead.
    fn roll(&mut self) {
        let mut kept = OsString::from(self.path.as_os_str());
        kept.push(".1");
        let _ = fs::remove_file(&kept);
        let fresh =
            fs::rename(&self.path, &kept).and_then(|()| OpenOptions::new().create(true).append(true).open(&self.path));
        match fresh {
            Ok(file) => self.file = file,
            Err(_) => {
                let _ = self.file.set_len(0);
            }
        }
        self.size = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_log_starts_again_and_keeps_the_last_one() {
        let dir = std::env::temp_dir().join(format!("pqbridge-log-{}", std::process::id()));
        let path = dir.join("logs").join("bridge.log");
        // Five 8-byte lines fill 40 bytes.
        let mut log = LogFile::open(&path, 40).unwrap();
        for n in 0..12 {
            log.write(&format!("line {n:02}"));
        }
        let kept = fs::read_to_string(dir.join("logs").join("bridge.log.1")).unwrap();
        let now = fs::read_to_string(&path).unwrap();
        assert_eq!(kept, "line 05\nline 06\nline 07\nline 08\nline 09\n");
        assert_eq!(now, "line 10\nline 11\n");
        // Reopened, it carries on at the size it had.
        drop(log);
        let mut log = LogFile::open(&path, 40).unwrap();
        assert_eq!(log.size, now.len() as u64);
        log.write("again 1");
        assert_eq!(fs::read_to_string(&path).unwrap(), "line 10\nline 11\nagain 1\n");
        fs::remove_dir_all(dir).unwrap();
    }
}
