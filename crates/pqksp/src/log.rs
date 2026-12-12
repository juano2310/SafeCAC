//! An optional trace for troubleshooting: when SAFECAC_KSP_LOG names a
//! file, every provider call appends a line to it. PINs are never written.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

fn target() -> &'static Option<Mutex<PathBuf>> {
    static TARGET: OnceLock<Option<Mutex<PathBuf>>> = OnceLock::new();
    TARGET.get_or_init(|| {
        std::env::var_os("SAFECAC_KSP_LOG")
            .filter(|path| !path.is_empty())
            .map(|path| Mutex::new(PathBuf::from(path)))
    })
}

pub fn enabled() -> bool {
    target().is_some()
}

/// Append one line. Failures to write are ignored: logging must never
/// change what the provider returns.
pub fn write(args: fmt::Arguments<'_>) {
    let Some(path) = target() else { return };
    let Ok(path) = path.lock() else { return };
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&*path) {
        let _ = writeln!(file, "{seconds:.3} pid {} {args}", std::process::id());
    }
}
