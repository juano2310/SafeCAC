use std::net::TcpListener;
use std::path::PathBuf;

use anyhow::Context;
use clap::Parser;

/// PQ-PIV card simulator.
///
/// By default it listens for a reader (pqbridge, pqpki) on a TCP port. With
/// --vpcd it connects to a vsmartcard vpcd instead, which makes the card
/// appear in PC/SC.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address to listen on for a reader.
    #[arg(long, default_value = "127.0.0.1:35963", conflicts_with = "vpcd")]
    listen: String,
    /// Connect to a vsmartcard vpcd at HOST:PORT instead of listening.
    #[arg(long)]
    vpcd: Option<String>,
    /// File that holds the card's non-volatile memory. Without it the card
    /// forgets everything on exit.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Print one line per APDU (headers and lengths only, never data).
    #[arg(long)]
    trace: bool,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let card = pqpiv_sim::open_card(args.state.as_deref()).context("opening the card state")?;
    match args.vpcd {
        Some(addr) => {
            eprintln!("pqpiv-sim: connecting to vpcd at {addr}");
            pqpiv_sim::connect_vpcd(card, &addr, args.trace).context("vpcd connection")?;
        }
        None => {
            let listener = TcpListener::bind(&args.listen).with_context(|| format!("binding {}", args.listen))?;
            eprintln!("pqpiv-sim: card ready, waiting for a reader on {}", args.listen);
            pqpiv_sim::listen(card, listener, args.trace)?;
        }
    }
    Ok(())
}
