//! Card readers. The module shows one PKCS #11 slot per reader, and the
//! slot has a token when the card in the reader answers a PIV SELECT.
//!
//! [`Readers`] is the seam between the module and the operating system:
//! PC/SC in an application, simulated cards in tests.

use std::io;
use std::net::SocketAddr;

use pqpiv_host::Transport;

/// An open connection to the card in one reader.
pub type Connection = Box<dyn Transport + Send>;

/// The reader layer.
pub trait Readers: Send {
    /// The names of the readers attached now.
    fn list(&mut self) -> io::Result<Vec<String>>;

    /// Connect to the card in `reader`. Fails when the reader is empty or
    /// gone.
    fn connect(&mut self, reader: &str) -> io::Result<Connection>;
}

/// The environment variable that points debug builds at simulated cards
/// instead of PC/SC. See [`TestReaders`].
pub const TEST_READERS_VAR: &str = "PQPKCS11_TEST_READERS";

/// The readers a module loaded by an application uses: PC/SC, or the test
/// readers when a debug build finds [`TEST_READERS_VAR`].
pub fn system() -> Box<dyn Readers> {
    #[cfg(any(debug_assertions, feature = "test-readers"))]
    if let Some(readers) = TestReaders::from_env() {
        return Box::new(readers);
    }
    pcsc_readers()
}

// ---------------------------------------------------------------------------
// PC/SC: pqpiv-host's `pcsc` module (`list_readers()` and
// `PcscTransport::connect(reader)`, a `Transport`), behind this crate's
// `pcsc` feature, which is on by default.
// ---------------------------------------------------------------------------

#[cfg(feature = "pcsc")]
mod pcsc {
    use std::io;

    use super::{Connection, Readers};

    /// Every reader PC/SC knows about.
    pub struct PcscReaders;

    impl Readers for PcscReaders {
        fn list(&mut self) -> io::Result<Vec<String>> {
            pqpiv_host::pcsc::list_readers()
        }

        fn connect(&mut self, reader: &str) -> io::Result<Connection> {
            let card = pqpiv_host::pcsc::PcscTransport::connect(reader)?;
            Ok(Box::new(card))
        }
    }
}

#[cfg(feature = "pcsc")]
fn pcsc_readers() -> Box<dyn Readers> {
    Box::new(pcsc::PcscReaders)
}

#[cfg(not(feature = "pcsc"))]
fn pcsc_readers() -> Box<dyn Readers> {
    Box::new(NoReaders)
}

/// No readers at all: a build without PC/SC.
pub struct NoReaders;

impl Readers for NoReaders {
    fn list(&mut self) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn connect(&mut self, _reader: &str) -> io::Result<Connection> {
        Err(io::ErrorKind::NotFound.into())
    }
}

/// Simulated cards reached over the vpcd protocol, for tests and for trying
/// the module with tools such as OpenSC's `pkcs11-tool` without pcscd.
///
/// `PQPKCS11_TEST_READERS` lists readers separated by `;`, each
/// `NAME=HOST:PORT` or just `HOST:PORT`, where a card simulator listens
/// (`pqpiv-sim --listen HOST:PORT`). Only loopback addresses are accepted.
/// Release builds ignore the variable unless built with the `test-readers`
/// feature, so an installed module cannot be pointed at a fake card.
pub struct TestReaders {
    readers: Vec<(String, SocketAddr)>,
}

impl TestReaders {
    pub fn from_env() -> Option<Self> {
        let spec = std::env::var(TEST_READERS_VAR).ok()?;
        Some(Self::parse(&spec))
    }

    /// Parse a reader list. Entries that are malformed or not on loopback
    /// are skipped.
    pub fn parse(spec: &str) -> Self {
        let readers = spec
            .split(';')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .filter_map(|entry| {
                let (name, addr) = match entry.split_once('=') {
                    Some((name, addr)) => (name.trim().to_owned(), addr.trim()),
                    None => (format!("pqpiv-sim {entry}"), entry),
                };
                let addr = match addr.strip_prefix("localhost:") {
                    Some(port) => format!("127.0.0.1:{port}"),
                    None => addr.to_owned(),
                };
                let addr: SocketAddr = addr.parse().ok()?;
                addr.ip().is_loopback().then_some((name, addr))
            })
            .collect();
        Self { readers }
    }

    pub fn names(&self) -> Vec<String> {
        self.readers.iter().map(|(name, _)| name.clone()).collect()
    }
}

impl Readers for TestReaders {
    fn list(&mut self) -> io::Result<Vec<String>> {
        Ok(self.names())
    }

    fn connect(&mut self, reader: &str) -> io::Result<Connection> {
        let (_, addr) = self
            .readers
            .iter()
            .find(|(name, _)| name == reader)
            .ok_or(io::ErrorKind::NotFound)?;
        Ok(Box::new(pqpiv_host::vpcd::VpcdReader::connect(addr)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_readers_take_loopback_addresses_only() {
        let readers = TestReaders::parse("SafeCAC=127.0.0.1:4001; 127.0.0.1:4002;far=10.0.0.1:4003;bad;[::1]:4004");
        assert_eq!(
            readers.names(),
            ["SafeCAC", "pqpiv-sim 127.0.0.1:4002", "pqpiv-sim [::1]:4004"]
        );
        let local = TestReaders::parse("Card=localhost:35963");
        assert_eq!(local.readers[0].1, "127.0.0.1:35963".parse().unwrap());
    }
}
