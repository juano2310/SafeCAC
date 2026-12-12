//! The simulated card: `pqpiv-core` with the software backend and a file
//! for non-volatile memory, served over the vpcd protocol.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use pqpiv_core::{PivApp, Storage, StorageError};
use pqpiv_host::vpcd::{self, read_frame, write_frame};
use pqpiv_soft::SoftCrypto;

pub type SimCard = PivApp<SoftCrypto, FileStorage>;

/// T=1 ATR with the historical bytes "PQPIV".
pub fn atr() -> Vec<u8> {
    let mut atr = vec![0x3B, 0x85, 0x80, 0x01];
    atr.extend_from_slice(b"PQPIV");
    let tck = atr[1..].iter().fold(0u8, |acc, b| acc ^ b);
    atr.push(tck);
    atr
}

/// Key-value store kept in memory and, when a path is given, rewritten to
/// that file on every change.
///
/// The file holds private key seeds in the clear. That is the point of a
/// simulator and the reason it is not a token.
#[derive(Default)]
pub struct FileStorage {
    path: Option<PathBuf>,
    map: BTreeMap<u32, Vec<u8>>,
}

const MAGIC: &[u8; 8] = b"PQPIVSIM";

impl FileStorage {
    pub fn in_memory() -> Self {
        Self::default()
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut map = BTreeMap::new();
        if path.exists() {
            let bytes = fs::read(path)?;
            let bad = || io::Error::new(io::ErrorKind::InvalidData, "not a pqpiv-sim state file");
            let mut rest = bytes.strip_prefix(MAGIC).ok_or_else(bad)?;
            while !rest.is_empty() {
                if rest.len() < 8 {
                    return Err(bad());
                }
                let key = u32::from_be_bytes(rest[..4].try_into().unwrap());
                let len = u32::from_be_bytes(rest[4..8].try_into().unwrap()) as usize;
                rest = &rest[8..];
                if rest.len() < len {
                    return Err(bad());
                }
                map.insert(key, rest[..len].to_vec());
                rest = &rest[len..];
            }
        }
        Ok(Self {
            path: Some(path.to_path_buf()),
            map,
        })
    }

    fn persist(&self) -> Result<(), StorageError> {
        let Some(path) = &self.path else { return Ok(()) };
        let mut bytes = MAGIC.to_vec();
        for (key, value) in &self.map {
            bytes.extend_from_slice(&key.to_be_bytes());
            bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
            bytes.extend_from_slice(value);
        }
        let tmp = path.with_extension("tmp");
        let write = || -> io::Result<()> {
            let mut file = fs::File::create(&tmp)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp, path)
        };
        write().map_err(|_| StorageError::Failed)
    }
}

impl Storage for FileStorage {
    fn get(&self, key: u32) -> Option<Vec<u8>> {
        self.map.get(&key).cloned()
    }

    fn put(&mut self, key: u32, value: &[u8]) -> Result<(), StorageError> {
        self.map.insert(key, value.to_vec());
        self.persist()
    }

    fn remove(&mut self, key: u32) -> Result<(), StorageError> {
        if self.map.remove(&key).is_some() {
            self.persist()?;
        }
        Ok(())
    }
}

/// A card with the given state file, or a volatile one.
pub fn open_card(state: Option<&Path>) -> io::Result<SimCard> {
    let storage = match state {
        Some(path) => FileStorage::open(path)?,
        None => FileStorage::in_memory(),
    };
    Ok(PivApp::new(SoftCrypto, storage))
}

/// One line per command for `--trace`. Never prints a data field: VERIFY
/// carries the PIN.
fn describe(command: &[u8], response: &[u8]) -> String {
    let name = match command.get(1) {
        Some(0x20) => "VERIFY",
        Some(0x47) => "GENERATE ASYMMETRIC KEY PAIR",
        Some(0x87) => "GENERAL AUTHENTICATE",
        Some(0xA4) => "SELECT",
        Some(0xC0) => "GET RESPONSE",
        Some(0xCB) => "GET DATA",
        Some(0xDB) => "PUT DATA",
        _ => "UNKNOWN",
    };
    let status = match response {
        [.., hi, lo] => format!("{hi:02X}{lo:02X}"),
        _ => "----".into(),
    };
    let header: String = command.iter().take(4).map(|b| format!("{b:02X}")).collect();
    format!(
        "{header} {name}: {} bytes in, {} bytes out, status {status}",
        command.len(),
        response.len()
    )
}

/// Serve one reader connection until it closes. The connection is a card
/// insertion: security status is cleared at both ends.
pub fn serve_stream(card: &mut SimCard, mut stream: TcpStream, trace: bool) -> io::Result<()> {
    stream.set_nodelay(true)?;
    card.reset();
    let result = (|| {
        while let Some(frame) = read_frame(&mut stream)? {
            match frame.as_slice() {
                [vpcd::CTRL_POWER_OFF] | [vpcd::CTRL_POWER_ON] | [vpcd::CTRL_RESET] => card.reset(),
                [vpcd::CTRL_ATR] => write_frame(&mut stream, &atr())?,
                [] | [_] => {}
                command => {
                    let response = card.process(command);
                    if trace {
                        eprintln!("apdu {}", describe(command, &response));
                    }
                    write_frame(&mut stream, &response)?;
                }
            }
        }
        Ok(())
    })();
    card.reset();
    result
}

/// Accept readers one at a time, forever. A card is in one reader at a time,
/// so a second connection waits until the first closes.
pub fn listen(mut card: SimCard, listener: TcpListener, trace: bool) -> io::Result<()> {
    for stream in listener.incoming() {
        let stream = stream?;
        if let Err(e) = serve_stream(&mut card, stream, trace) {
            eprintln!("reader connection ended: {e}");
        }
    }
    Ok(())
}

/// Connect out to a vsmartcard vpcd, which presents the card to PC/SC.
pub fn connect_vpcd(mut card: SimCard, addr: &str, trace: bool) -> io::Result<()> {
    serve_stream(&mut card, TcpStream::connect(addr)?, trace)
}
