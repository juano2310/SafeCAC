//! PC/SC readers: any maker's card in any reader the operating system knows
//! (pcsc-lite on Linux, WinSCard on Windows, the PC/SC framework on macOS).
//! Enabled by the `pcsc` feature.
//!
//! The simulator reaches PC/SC too, through vsmartcard's vpcd (see
//! `scripts/legacy_check.sh`), and the SafeCAC chip will through its reader,
//! so one transport serves every card.

use std::ffi::CString;
use std::io;
use std::time::Duration;

use pcsc::{Context, Disposition, Protocol, Protocols, ReaderState, Scope, ShareMode, State};

use crate::{apdu, atr, Transport};

fn error(e: pcsc::Error, what: &str) -> io::Error {
    use pcsc::Error as E;
    let kind = match e {
        E::NoService | E::ServiceStopped => io::ErrorKind::NotConnected,
        E::NoReadersAvailable | E::UnknownReader | E::ReaderUnavailable | E::NoSmartcard => io::ErrorKind::NotFound,
        E::RemovedCard | E::ResetCard | E::UnpoweredCard | E::UnresponsiveCard => io::ErrorKind::ConnectionReset,
        E::SharingViolation => io::ErrorKind::WouldBlock,
        E::Timeout => io::ErrorKind::TimedOut,
        _ => io::ErrorKind::Other,
    };
    let hint = match e {
        E::NoService | E::ServiceStopped => " (is the PC/SC service, pcscd, running?)",
        E::ProtoMismatch | E::SharingViolation => {
            " (another program is holding the card: close it, or unplug the reader and plug it in again)"
        }
        _ => "",
    };
    io::Error::new(kind, format!("{what}: {e}{hint}"))
}

fn context() -> io::Result<Context> {
    Context::establish(Scope::User).map_err(|e| error(e, "PC/SC"))
}

/// The names of the readers PC/SC knows, in its order. No readers is an
/// empty list, not an error.
pub fn list_readers() -> io::Result<Vec<String>> {
    let names = context()?
        .list_readers_owned()
        .map_err(|e| error(e, "listing readers"))?;
    Ok(names.into_iter().map(|n| n.to_string_lossy().into_owned()).collect())
}

/// Every reader, with whether it holds a card that answered at power-up, as
/// PC/SC tracks it: nothing is sent to the card and no connection is made.
pub fn reader_states() -> io::Result<Vec<(String, bool)>> {
    let ctx = context()?;
    let names = ctx.list_readers_owned().map_err(|e| error(e, "listing readers"))?;
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let mut states: Vec<ReaderState> = names
        .iter()
        .map(|n| ReaderState::new(n.clone(), State::UNAWARE))
        .collect();
    ctx.get_status_change(Duration::ZERO, &mut states)
        .map_err(|e| error(e, "reading reader states"))?;
    Ok(states
        .iter()
        .map(|s| {
            let state = s.event_state();
            (
                s.name().to_string_lossy().into_owned(),
                state.contains(State::PRESENT) && !state.contains(State::MUTE),
            )
        })
        .collect())
}

/// The first reader, in PC/SC's order, with a card in it.
pub fn first_reader_with_card() -> io::Result<String> {
    let ctx = context()?;
    let names = ctx.list_readers_owned().map_err(|e| error(e, "listing readers"))?;
    if names.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no smart card reader is connected",
        ));
    }
    let mut states: Vec<ReaderState> = names
        .iter()
        .map(|n| ReaderState::new(n.clone(), State::UNAWARE))
        .collect();
    ctx.get_status_change(Duration::ZERO, &mut states)
        .map_err(|e| error(e, "reading reader states"))?;
    states
        .iter()
        .find(|s| s.event_state().contains(State::PRESENT) && !s.event_state().contains(State::MUTE))
        .map(|s| s.name().to_string_lossy().into_owned())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no card in any of the {} readers", names.len()),
            )
        })
}

/// A card in a PC/SC reader, connected in shared mode as middleware does.
///
/// Dropping it disconnects and resets the card, so the card forgets a
/// verified PIN; [`PcscTransport::disconnect`] can leave it as it is.
pub struct PcscTransport {
    card: pcsc::Card,
    reader: String,
    atr: Vec<u8>,
    protocol: Option<Protocol>,
    buffer: Vec<u8>,
}

impl PcscTransport {
    /// Connect to the card in `reader` (a name from [`list_readers`]), with
    /// T=1 or T=0, whichever the card and reader agree on.
    pub fn connect(reader: &str) -> io::Result<Self> {
        let name = CString::new(reader)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "a reader name has no NUL bytes"))?;
        let what = format!("reader {reader:?}");
        let card = context()?
            .connect(&name, ShareMode::Shared, Protocols::T0 | Protocols::T1)
            .map_err(|e| error(e, &what))?;
        let status = card.status2_owned().map_err(|e| error(e, &what))?;
        Ok(Self {
            atr: status.atr().to_vec(),
            protocol: status.protocol2(),
            card,
            reader: reader.to_owned(),
            buffer: vec![0; pcsc::MAX_BUFFER_SIZE_EXTENDED],
        })
    }

    /// Connect to the card in the first reader that has one.
    pub fn connect_first() -> io::Result<Self> {
        Self::connect(&first_reader_with_card()?)
    }

    pub fn reader(&self) -> &str {
        &self.reader
    }

    pub fn atr(&self) -> &[u8] {
        &self.atr
    }

    /// "T=1" or "T=0".
    pub fn protocol(&self) -> &'static str {
        match self.protocol {
            Some(Protocol::T0) => "T=0",
            Some(Protocol::T1) => "T=1",
            _ => "raw",
        }
    }

    /// Disconnect, resetting the card (it forgets the PIN) or leaving it as
    /// it is for other applications.
    pub fn disconnect(self, reset: bool) -> io::Result<()> {
        let disposition = if reset {
            Disposition::ResetCard
        } else {
            Disposition::LeaveCard
        };
        self.card
            .disconnect(disposition)
            .map_err(|(_, e)| error(e, "disconnecting"))
    }
}

impl Transport for PcscTransport {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        send(&self.card, self.protocol, &self.reader, &mut self.buffer, command)
    }

    /// T=0 has no extended length. Under T=1 the card's ATR may say; the
    /// client probes when it does not.
    fn extended_length(&self) -> Option<bool> {
        extended_length(self.protocol, &self.atr)
    }

    /// A PC/SC transaction: other programs sharing the card wait until it
    /// ends. It ends leaving the card as it is.
    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        let what = format!("reader {:?}", self.reader);
        let transaction = self.card.transaction().map_err(|e| error(e, &what))?;
        let mut held = Held {
            card: &transaction,
            protocol: self.protocol,
            reader: &self.reader,
            atr: &self.atr,
            buffer: &mut self.buffer,
        };
        let result = body(&mut held);
        let ended = transaction
            .end(Disposition::LeaveCard)
            .map_err(|(_, e)| error(e, &what));
        // The body's error says more than a failure to end after it.
        result.and(ended)
    }
}

/// The card during a transaction.
struct Held<'a> {
    card: &'a pcsc::Card,
    protocol: Option<Protocol>,
    reader: &'a str,
    atr: &'a [u8],
    buffer: &'a mut Vec<u8>,
}

impl Transport for Held<'_> {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        send(self.card, self.protocol, self.reader, self.buffer, command)
    }

    fn extended_length(&self) -> Option<bool> {
        extended_length(self.protocol, self.atr)
    }

    /// Already held.
    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        body(self)
    }
}

fn send(
    card: &pcsc::Card,
    protocol: Option<Protocol>,
    reader: &str,
    buffer: &mut [u8],
    command: &[u8],
) -> io::Result<Vec<u8>> {
    let command = match protocol {
        Some(Protocol::T0) => apdu::for_t0(command),
        _ => command,
    };
    let response = card
        .transmit(command, buffer)
        .map_err(|e| error(e, &format!("reader {reader:?}")))?;
    Ok(response.to_vec())
}

fn extended_length(protocol: Option<Protocol>, atr: &[u8]) -> Option<bool> {
    match protocol {
        Some(Protocol::T0) => Some(false),
        _ => atr::extended_length(atr),
    }
}
