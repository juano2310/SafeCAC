//! Host side of the card: how a reader talks to it, and a PIV client on top.
//!
//! The client speaks to any maker's PIV card. It frames commands as short
//! APDUs with command chaining, or as extended-length APDUs when the card and
//! the reader take them ([`ApduMode`]); it reads certificates the way every
//! maker stores them, compressed or not ([`container`]); and [`discover`]
//! reports which keys a card holds. With the `pcsc` feature, [`pcsc`] reaches
//! cards in the operating system's readers.
#![forbid(unsafe_code)]

pub mod apdu;
pub mod atr;
pub mod client;
pub mod container;
pub mod discover;
#[cfg(feature = "pcsc")]
pub mod pcsc;
pub mod vpcd;

use std::io;

pub use client::{ApduMode, Application, CardError, ManagementKey, PivClient};
pub use discover::{discover, sign_in_key, sign_in_keys, CardKey, Discovery};
use pqpiv_core::{Crypto, PivApp, Storage};

/// Pick a reader from the list by its whole name, a part of its name that
/// only it has (any case), or its index in the list.
pub fn choose_reader(choice: &str, readers: &[String]) -> Result<String, String> {
    let listed = || {
        if readers.is_empty() {
            "no reader is connected".to_owned()
        } else {
            let names: Vec<String> = readers.iter().enumerate().map(|(i, r)| format!("{i}: {r}")).collect();
            format!("readers: {}", names.join("; "))
        }
    };
    if let Ok(index) = choice.parse::<usize>() {
        return readers
            .get(index)
            .cloned()
            .ok_or_else(|| format!("no reader number {index} ({})", listed()));
    }
    if let Some(exact) = readers.iter().find(|r| *r == choice) {
        return Ok(exact.clone());
    }
    let wanted = choice.to_lowercase();
    let matching: Vec<&String> = readers.iter().filter(|r| r.to_lowercase().contains(&wanted)).collect();
    match matching.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(format!("no reader called {choice:?} ({})", listed())),
        _ => Err(format!("{choice:?} names more than one reader ({})", listed())),
    }
}

/// Something that carries a command APDU to a card and brings the response
/// back: a PC/SC reader, a virtual reader, or the card object itself.
pub trait Transport {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>>;

    /// Whether the card and the reader take extended-length APDUs, when the
    /// transport can tell: from the card's ATR, or because the protocol is
    /// T=0, which has no extended length. `None` means it cannot tell, and
    /// [`PivClient::select`] asks the card with one probe.
    fn extended_length(&self) -> Option<bool> {
        None
    }

    /// Run `body` with the card held for this connection alone, so that no
    /// other program's commands land between the ones `body` sends: a PC/SC
    /// transaction (SCardBeginTransaction and SCardEndTransaction) for a
    /// reader. A PIV operation is several commands (SELECT, VERIFY, GENERAL
    /// AUTHENTICATE, the PIN reset), and another program sharing the card
    /// could otherwise select another application or use the verified PIN
    /// in between. `body` sends its commands through the transport it is
    /// given. Transports that are not shared run `body` as they are.
    ///
    /// Use [`PivClient::exclusive`] rather than calling this directly.
    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        body(&mut &mut *self)
    }
}

impl<T: Transport + ?Sized> Transport for Box<T> {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        (**self).transmit(command)
    }

    fn extended_length(&self) -> Option<bool> {
        (**self).extended_length()
    }

    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        (**self).exclusive(body)
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        (**self).transmit(command)
    }

    fn extended_length(&self) -> Option<bool> {
        (**self).extended_length()
    }

    fn exclusive(&mut self, body: &mut dyn FnMut(&mut dyn Transport) -> io::Result<()>) -> io::Result<()> {
        (**self).exclusive(body)
    }
}

/// A card application in this process, for tests and tools.
impl<C: Crypto, S: Storage> Transport for PivApp<C, S> {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        Ok(self.process(command))
    }

    fn extended_length(&self) -> Option<bool> {
        Some(true)
    }
}
