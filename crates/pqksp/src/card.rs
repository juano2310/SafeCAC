//! Readers, and finding keys on the cards in them.

use std::io;

use pqpiv_core::consts::OBJ_CHUID;
use pqpiv_core::Slot;
use pqpiv_host::{CardError, PivClient, Transport};
use sha2::{Digest, Sha256};

use crate::key::KeyInfo;
use crate::log;

/// A PIV client over whatever transport a reader gives.
pub type Client = PivClient<Box<dyn Transport + Send>>;

/// The same client while it holds the card ([`PivClient::exclusive`]).
pub type Held<'a> = PivClient<&'a mut dyn Transport>;

/// Where cards come from: PC/SC readers on Windows, a simulator during
/// development, in-process cards in tests.
pub trait Readers: Send + Sync {
    /// The reader names.
    fn list(&self) -> io::Result<Vec<String>>;
    /// A connection to the card in `reader`.
    fn connect(&self, reader: &str) -> io::Result<Box<dyn Transport + Send>>;
    /// Whether the provider may keep a connection open between operations.
    /// A PC/SC connection notices when its card is pulled or reset, so
    /// keeping it is safe and saves reading the certificate again.
    fn keep_open(&self) -> bool {
        true
    }
}

/// Identifies a card for the PIN cache: the CHUID when the card has one
/// (it carries the card's UUID), otherwise the key's certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CardId(pub [u8; 32]);

impl CardId {
    pub fn from_chuid(chuid: &[u8]) -> CardId {
        CardId(
            Sha256::new()
                .chain_update(b"chuid")
                .chain_update(chuid)
                .finalize()
                .into(),
        )
    }

    pub fn from_certificate(cert_hash: &[u8; 32]) -> CardId {
        CardId(
            Sha256::new()
                .chain_update(b"cert")
                .chain_update(cert_hash)
                .finalize()
                .into(),
        )
    }
}

/// Connect to a reader and select the PIV application.
pub fn open(readers: &dyn Readers, reader: &str) -> Result<Client, CardError> {
    let transport = readers.connect(reader)?;
    PivClient::select(transport)
}

/// The card's CHUID, if it has one.
pub fn read_chuid<T: Transport>(client: &mut PivClient<T>) -> Result<Option<Vec<u8>>, CardError> {
    match client.get_data(OBJ_CHUID) {
        Ok(chuid) => Ok(Some(chuid)),
        Err(CardError::Status(0x6A82 | 0x6A88 | 0x6A81)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The key in `slot`, if the slot has a certificate the provider can use.
pub fn read_key<T: Transport>(client: &mut PivClient<T>, slot: Slot) -> Result<Option<KeyInfo>, CardError> {
    let cert = match client.get_certificate(slot) {
        Ok(cert) => cert,
        // No certificate in the slot, or a container the card does not have
        // (another maker's card has no post-quantum slots).
        Err(CardError::Status(0x6A82 | 0x6A88 | 0x6A81 | 0x6A86 | 0x6D00)) => return Ok(None),
        Err(CardError::Malformed) => {
            log::write(format_args!(
                "slot {:02X}: certificate container is malformed",
                slot.id()
            ));
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    match KeyInfo::from_certificate(slot, &cert) {
        Ok(info) => Ok(Some(info)),
        Err(why) => {
            log::write(format_args!("slot {:02X} skipped: {why}", slot.id()));
            Ok(None)
        }
    }
}

/// Every usable key on the card, classical slots first.
pub fn scan<T: Transport>(client: &mut PivClient<T>) -> Result<Vec<KeyInfo>, CardError> {
    let mut keys = Vec::new();
    for slot in Slot::ALL {
        if let Some(info) = read_key(client, slot)? {
            keys.push(info);
        }
    }
    Ok(keys)
}

/// A pqpiv-sim instance listening on TCP, reached without PC/SC. Only one
/// reader connection is served at a time, so connections are not kept.
pub struct SimulatorReaders {
    addr: String,
}

impl SimulatorReaders {
    pub fn new(addr: impl Into<String>) -> Self {
        Self { addr: addr.into() }
    }

    pub fn reader_name(&self) -> String {
        format!("SafeCAC simulator {}", self.addr)
    }
}

impl Readers for SimulatorReaders {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(vec![self.reader_name()])
    }

    fn connect(&self, reader: &str) -> io::Result<Box<dyn Transport + Send>> {
        if reader != self.reader_name() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(Box::new(pqpiv_host::vpcd::VpcdReader::connect(self.addr.as_str())?))
    }

    fn keep_open(&self) -> bool {
        false
    }
}

/// PC/SC readers through pqpiv-host (winscard.dll on Windows).
#[cfg(feature = "pcsc")]
pub struct PcscReaders;

#[cfg(feature = "pcsc")]
impl Readers for PcscReaders {
    fn list(&self) -> io::Result<Vec<String>> {
        pqpiv_host::pcsc::list_readers()
    }

    fn connect(&self, reader: &str) -> io::Result<Box<dyn Transport + Send>> {
        Ok(Box::new(pqpiv_host::pcsc::PcscTransport::connect(reader)?))
    }
}

/// No reader source was built in.
pub struct NoReaders;

impl Readers for NoReaders {
    fn list(&self) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn connect(&self, _reader: &str) -> io::Result<Box<dyn Transport + Send>> {
        Err(io::ErrorKind::NotFound.into())
    }
}

/// The readers this build talks to: the simulator when built with the
/// `simulator` feature and SAFECAC_KSP_SIMULATOR is set, PC/SC with the
/// `pcsc` feature, otherwise none.
pub fn system_readers() -> Box<dyn Readers> {
    #[cfg(feature = "simulator")]
    if let Ok(addr) = std::env::var("SAFECAC_KSP_SIMULATOR") {
        if !addr.is_empty() {
            return Box::new(SimulatorReaders::new(addr));
        }
    }
    #[cfg(feature = "pcsc")]
    return Box::new(PcscReaders);
    #[cfg(not(feature = "pcsc"))]
    {
        log::write(format_args!("built without the pcsc feature: no readers"));
        Box::new(NoReaders)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_sources_without_cards() {
        assert!(NoReaders.list().unwrap().is_empty());
        assert!(NoReaders.connect("any").is_err());
        let sim = SimulatorReaders::new("127.0.0.1:1");
        assert_eq!(sim.list().unwrap(), ["SafeCAC simulator 127.0.0.1:1"]);
        assert_eq!(
            sim.connect("another reader").err().map(|e| e.kind()),
            Some(io::ErrorKind::NotFound)
        );
        assert!(!sim.keep_open());
        // Without the pcsc and simulator features there is nothing to talk to.
        #[cfg(not(any(feature = "pcsc", feature = "simulator")))]
        assert!(system_readers().list().unwrap().is_empty());
    }

    #[test]
    fn card_ids_differ_by_source() {
        let a = CardId::from_chuid(b"chuid");
        assert_eq!(a, CardId::from_chuid(b"chuid"));
        assert_ne!(a, CardId::from_chuid(b"other"));
        assert_ne!(CardId::from_certificate(&[1; 32]), CardId::from_certificate(&[2; 32]));
    }
}
