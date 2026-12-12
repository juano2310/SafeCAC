//! pqksp-setup: register the SafeCAC key storage provider, link the card's
//! certificates in the user's store, and test the provider through CNG.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use pqksp::card::system_readers;
use pqksp::pin::NoPrompt;
use pqksp::Ksp;

#[derive(Parser)]
#[command(
    name = "pqksp-setup",
    about = "Set up the SafeCAC PIV key storage provider for Windows"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List the readers, the cards and the keys the provider sees.
    Status,
    /// Copy pqksp.dll into System32 and register it with CNG (administrator).
    /// A 32-bit pqksp.dll in an x86 folder beside this program goes into
    /// SysWOW64 for 32-bit programs.
    Register {
        /// The provider DLL; by default pqksp.dll beside this program.
        #[arg(long)]
        dll: Option<PathBuf>,
        /// The 32-bit provider DLL; by default x86\pqksp.dll beside this
        /// program, if it is there.
        #[arg(long)]
        wow64_dll: Option<PathBuf>,
    },
    /// Say what a DLL is built for and whether CNG can load it as a provider.
    CheckDll {
        /// The DLL to read.
        dll: PathBuf,
    },
    /// Remove the registration and the DLL (administrator).
    Unregister,
    /// Put the card's certificates in CurrentUser\MY, linked to the provider.
    Certs {
        /// Also take certificates that another provider already holds.
        #[arg(long)]
        force: bool,
        /// Also link ML-KEM certificates.
        #[arg(long)]
        include_kem: bool,
    },
    /// Remove the certificates linked to the provider from CurrentUser\MY.
    RemoveCerts,
    /// Sign with each signing key through CNG and verify with Windows.
    Selftest {
        /// Only the key with this name (or name prefix, such as BA).
        #[arg(long)]
        key: Option<String>,
        /// Give the PIN here instead of in the provider's dialog.
        #[arg(long)]
        pin: Option<String>,
    },
}

/// Read a DLL and print what it is. Fails when it cannot be a provider for
/// any Windows machine.
fn check_dll(dll: &std::path::Path) -> Result<()> {
    use pqksp::pe::{self, Machine};
    let data = std::fs::read(dll)?;
    let image = pe::parse(&data).ok_or_else(|| anyhow::anyhow!("{} is not a Windows DLL", dll.display()))?;
    println!(
        "{}: {}, exports {}",
        dll.display(),
        image.machine,
        image.exports.join(", ")
    );
    let machine = match image.machine {
        Machine::Other(_) => Machine::X64,
        m => m,
    };
    image
        .check_provider(machine)
        .map_err(|why| anyhow::anyhow!("not usable as a provider: {why}"))?;
    println!("CNG can load it as a key storage provider for {machine} programs.");
    Ok(())
}

fn keys() -> Result<Vec<(String, pqksp::key::KeyInfo)>> {
    let ksp = Ksp::new(system_readers(), Box::new(NoPrompt));
    Ok(ksp.enum_keys(None)?)
}

fn status() -> Result<()> {
    let readers = system_readers().list()?;
    if readers.is_empty() {
        println!("No readers. Is a reader connected, and was pqksp built with --features pcsc?");
        return Ok(());
    }
    let keys = keys()?;
    for reader in &readers {
        println!("{reader}");
        let mut any = false;
        for (_, info) in keys.iter().filter(|(r, _)| r == reader) {
            any = true;
            println!(
                "  {}  {:<10}  {}, {}",
                info.name(),
                info.cng_algorithm(),
                info.description(),
                info.holder
            );
        }
        if !any {
            println!("  no PIV card with certificates");
        }
    }
    Ok(())
}

#[cfg(any(windows, feature = "windows-check"))]
fn run(command: Command) -> Result<()> {
    use pqksp::windows::{setup, DLL_NAME};
    match command {
        Command::Status => status(),
        Command::CheckDll { dll } => check_dll(&dll),
        Command::Register { dll, wow64_dll } => {
            let here = std::env::current_exe()?;
            let dll = match dll {
                Some(dll) => dll,
                None => here.with_file_name(DLL_NAME),
            };
            let wow64_dll = match wow64_dll {
                Some(dll) => Some(dll),
                None => Some(here.with_file_name("x86").join(DLL_NAME)).filter(|p| p.exists()),
            };
            for installed in setup::register(&dll, wow64_dll.as_deref())? {
                println!("Registered \"{}\" ({}).", pqksp::PROVIDER_NAME, installed.display());
            }
            Ok(())
        }
        Command::Unregister => {
            match setup::unregister()? {
                Some(left) => println!(
                    "Unregistered; {} is still in use and stays until it is deleted.",
                    left.display()
                ),
                None => println!("Unregistered \"{}\".", pqksp::PROVIDER_NAME),
            }
            Ok(())
        }
        Command::Certs { force, include_kem } => {
            for line in setup::link_certificates(&keys()?, force, include_kem)? {
                println!("{line}");
            }
            Ok(())
        }
        Command::RemoveCerts => {
            let removed = setup::unlink_certificates()?;
            println!(
                "Removed {removed} certificate(s) linked to \"{}\".",
                pqksp::PROVIDER_NAME
            );
            Ok(())
        }
        Command::Selftest { key, pin } => {
            let lines = setup::self_test(key.as_deref(), pin.as_deref())?;
            if lines.is_empty() {
                println!("The provider found no keys.");
            }
            for line in &lines {
                println!("{line}");
            }
            if lines.iter().any(|l| l.contains("FAILED")) {
                anyhow::bail!("some keys failed");
            }
            Ok(())
        }
    }
}

#[cfg(not(any(windows, feature = "windows-check")))]
fn run(command: Command) -> Result<()> {
    match command {
        Command::Status => status(),
        Command::CheckDll { dll } => check_dll(&dll),
        _ => anyhow::bail!("only `status` and `check-dll` work outside Windows"),
    }
}

fn main() -> Result<()> {
    run(Cli::parse().command)
}
