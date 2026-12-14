//! safecac-bridge: the SafeCAC bridge in the background, which the installers
//! start each time you sign in to the computer (see `pqbridge::background`).
//! On Windows it has no window; `pqbridge logs follow` shows what it does.

// No console window on Windows.
#![cfg_attr(windows, windows_subsystem = "windows")]

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    match pqbridge::background::run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            pqbridge::log(format_args!("safecac-bridge: {e:#}"));
            ExitCode::FAILURE
        }
    }
}
