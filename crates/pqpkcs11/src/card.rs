//! The card in a reader: the PIV client the module drives, plus the few
//! raw commands the client does not offer.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use pqpiv_core::consts::{OBJ_CHUID, PIV_AID};
use pqpiv_core::{tlv, Slot};
use pqpiv_host::{CardError, PivClient, Transport};

use crate::readers::Connection;

/// The connection, shared between the PIV client and raw commands.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<Connection>>);

impl Transport for Shared {
    fn transmit(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).transmit(command)
    }
}

/// What a VERIFY without data says about the PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinStatus {
    Verified,
    Tries(u8),
    Blocked,
    Unknown,
}

pub struct Card {
    client: PivClient<Shared>,
    raw: Shared,
    /// The application label from the SELECT response (tag 50), if any.
    pub application_label: Option<String>,
}

impl Card {
    /// Select the PIV application. Fails when the card is not a PIV card.
    pub fn open(connection: Connection) -> Result<Self, CardError> {
        let mut raw = Shared(Arc::new(Mutex::new(connection)));
        // A short SELECT first, for the application property template.
        let mut select = vec![0x00, 0xA4, 0x04, 0x00, PIV_AID.len() as u8];
        select.extend_from_slice(&PIV_AID);
        select.push(0x00);
        let (apt, status) = exchange(&mut raw, &select)?;
        if status != 0x9000 {
            return Err(CardError::Status(status));
        }
        let application_label = tlv::read(&apt)
            .filter(|t| t.tag == 0x61)
            .and_then(|t| tlv::find(t.value, 0x50))
            .and_then(|label| std::str::from_utf8(label).ok())
            .map(str::to_owned);
        let client = PivClient::select(raw.clone())?;
        Ok(Self {
            client,
            raw,
            application_label,
        })
    }

    pub fn client(&mut self) -> &mut PivClient<Shared> {
        &mut self.client
    }

    /// The PIN's state, from VERIFY with no data (SP 800-73-4 part 2,
    /// 3.2.1), which changes nothing on the card. A transport error means
    /// the card is gone.
    pub fn pin_status(&mut self) -> io::Result<PinStatus> {
        let (_, status) = exchange(&mut self.raw, &[0x00, 0x20, 0x00, 0x80]).map_err(|e| match e {
            CardError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        })?;
        Ok(match status {
            0x9000 => PinStatus::Verified,
            0x6983 => PinStatus::Blocked,
            s if s & 0xFFF0 == 0x63C0 => PinStatus::Tries((s & 0x0F) as u8),
            _ => PinStatus::Unknown,
        })
    }

    /// A slot's certificate. `Ok(None)` when the card has none there (or
    /// does not know the container); `Err` only when the card is gone.
    pub fn certificate(&mut self, slot: Slot) -> io::Result<Option<Vec<u8>>> {
        match self.client.get_certificate(slot) {
            Ok(der) => Ok(Some(der)),
            Err(CardError::Io(e)) => Err(e),
            Err(_) => Ok(None),
        }
    }

    /// The GUID from the Card Holder Unique Identifier, when the card has a
    /// non-zero one.
    pub fn guid(&mut self) -> io::Result<Option<[u8; 16]>> {
        let chuid = match self.client.get_data(OBJ_CHUID) {
            Ok(chuid) => chuid,
            Err(CardError::Io(e)) => return Err(e),
            Err(_) => return Ok(None),
        };
        Ok(tlv::find(&chuid, 0x34)
            .and_then(|guid| <[u8; 16]>::try_from(guid).ok())
            .filter(|guid| guid.iter().any(|&b| b != 0)))
    }
}

/// One command with 61 xx response chaining, outside the PIV client.
fn exchange(transport: &mut Shared, command: &[u8]) -> Result<(Vec<u8>, u16), CardError> {
    let mut body = Vec::new();
    let mut response = transport.transmit(command)?;
    loop {
        let [rest @ .., hi, lo] = response.as_slice() else {
            return Err(CardError::Malformed);
        };
        body.extend_from_slice(rest);
        let status = u16::from_be_bytes([*hi, *lo]);
        if status >> 8 != 0x61 {
            return Ok((body, status));
        }
        response = transport.transmit(&[0x00, 0xC0, 0x00, 0x00, *lo])?;
    }
}
