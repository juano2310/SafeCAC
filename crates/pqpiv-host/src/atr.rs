//! What a card's ATR says about extended-length APDUs.
//!
//! ISO/IEC 7816-4 lets a card list its capabilities in the historical bytes
//! of its ATR (compact-TLV, tag 7): the third software function table byte
//! says whether it takes extended Lc and Le fields. Many PIV cards say so,
//! YubiKeys among them; many say nothing, the simulator and the SafeCAC chip
//! among them ("PQPIV" in proprietary format).

/// Whether the card says it takes extended Lc and Le fields. `None` when its
/// ATR carries no card capabilities.
pub fn extended_length(atr: &[u8]) -> Option<bool> {
    let historical = historical_bytes(atr)?;
    let (&category, rest) = historical.split_first()?;
    let mut objects = match category {
        // The last three bytes are a status indicator, outside the TLVs.
        0x00 => rest.get(..rest.len().checked_sub(3)?)?,
        0x80 => rest,
        _ => return None,
    };
    while let Some((&tag_length, rest)) = objects.split_first() {
        let (tag, length) = (tag_length >> 4, (tag_length & 0x0F) as usize);
        let value = rest.get(..length)?;
        if tag == 0x7 {
            // Card capabilities: b7 of the third byte is "extended Lc and Le".
            return Some(value.get(2).is_some_and(|b| b & 0x40 != 0));
        }
        objects = &rest[length..];
    }
    None
}

/// The historical bytes: after TS, T0 and the interface bytes that T0 and
/// each TDi announce.
pub fn historical_bytes(atr: &[u8]) -> Option<&[u8]> {
    let t0 = *atr.get(1)?;
    let count = (t0 & 0x0F) as usize;
    let mut present = t0 >> 4;
    let mut at = 2;
    loop {
        // TAi, TBi and TCi come before TDi.
        at += (present & 0x07).count_ones() as usize;
        if present & 0x08 == 0 {
            break;
        }
        present = *atr.get(at)? >> 4;
        at += 1;
    }
    atr.get(at..at + count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_card_capabilities_from_the_historical_bytes() {
        // YubiKey 5 NFC: 80, then 73 C0 21 C0 (chaining, extended length).
        let yubikey = [
            0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21, 0xC0, 0x57, 0x59, 0x75, 0x62,
            0x69, 0x4B, 0x65, 0x79, 0x40,
        ];
        assert_eq!(historical_bytes(&yubikey).map(<[u8]>::len), Some(13));
        assert_eq!(extended_length(&yubikey), Some(true));
        // The same card capabilities without extended length.
        let mut short = yubikey;
        short[13] = 0x80;
        assert_eq!(extended_length(&short), Some(false));
        // Category 00: compact-TLV, then a three-byte status indicator.
        let atr = [
            0x3B, 0x88, 0x80, 0x01, 0x00, 0x73, 0xC8, 0x40, 0x00, 0x00, 0x90, 0x00, 0x00,
        ];
        assert_eq!(extended_length(&atr), Some(false));
        let atr = [
            0x3B, 0x88, 0x80, 0x01, 0x00, 0x73, 0xC8, 0x40, 0x40, 0x00, 0x90, 0x00, 0x00,
        ];
        assert_eq!(extended_length(&atr), Some(true));
    }

    #[test]
    fn says_nothing_for_proprietary_or_broken_atrs() {
        // The simulator's and the chip's ATR: "PQPIV".
        let sim = [0x3B, 0x85, 0x80, 0x01, b'P', b'Q', b'P', b'I', b'V', 0x00];
        assert_eq!(historical_bytes(&sim), Some(&b"PQPIV"[..]));
        assert_eq!(extended_length(&sim), None);
        assert_eq!(extended_length(&[0x3B]), None);
        assert_eq!(extended_length(&[0x3B, 0x8F, 0x80]), None);
        // A TLV that runs past the end.
        assert_eq!(extended_length(&[0x3B, 0x02, 0x80, 0x73]), None);
    }
}
