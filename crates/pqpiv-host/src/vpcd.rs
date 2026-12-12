//! The vsmartcard `vpcd` wire protocol.
//!
//! Every message is a two-byte big-endian length followed by that many
//! bytes. A one-byte message from the reader is a control command; anything
//! longer is a command APDU. The card answers APDUs and the ATR request,
//! and nothing else.
//!
//! In a vsmartcard setup the reader driver (vpcd) listens and the virtual
//! card connects to it. [`VpcdReader`] is the reader side of the same
//! protocol for tools that talk to the simulator directly, without PC/SC.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};

use crate::Transport;

pub const DEFAULT_PORT: u16 = 35963;
pub const CTRL_POWER_OFF: u8 = 0x00;
pub const CTRL_POWER_ON: u8 = 0x01;
pub const CTRL_RESET: u8 = 0x02;
pub const CTRL_ATR: u8 = 0x04;

pub fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame over 65535 bytes"))?;
    let mut frame = Vec::with_capacity(payload.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame)?;
    w.flush()
}

/// Read one frame. `Ok(None)` is a clean end of stream between frames.
pub fn read_frame(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match r.read(&mut len[..1])? {
        0 => return Ok(None),
        _ => r.read_exact(&mut len[1..])?,
    }
    let mut payload = vec![0u8; u16::from_be_bytes(len) as usize];
    r.read_exact(&mut payload)?;
    Ok(Some(payload))
}

/// The reader side: connects to a simulator that listens, powers the card
/// on, and exchanges APDUs.
pub struct VpcdReader {
    stream: TcpStream,
}

impl VpcdReader {
    pub fn connect(addr: impl ToSocketAddrs) -> io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        stream.set_nodelay(true)?;
        let mut reader = Self { stream };
        reader.control(CTRL_POWER_ON)?;
        Ok(reader)
    }

    fn control(&mut self, command: u8) -> io::Result<()> {
        write_frame(&mut self.stream, &[command])
    }

    /// Warm reset: the card drops its security status.
    pub fn reset(&mut self) -> io::Result<()> {
        self.control(CTRL_RESET)
    }

    pub fn atr(&mut self) -> io::Result<Vec<u8>> {
        self.control(CTRL_ATR)?;
        read_frame(&mut self.stream)?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
}

impl Transport for VpcdReader {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        write_frame(&mut self.stream, command)?;
        read_frame(&mut self.stream)?.ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
    }
}

impl Drop for VpcdReader {
    fn drop(&mut self) {
        let _ = self.control(CTRL_POWER_OFF);
    }
}
