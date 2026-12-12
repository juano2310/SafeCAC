//! ISO 7816-4 command APDU parsing, short and extended length.

use crate::consts::sw;

#[derive(Debug, PartialEq, Eq)]
pub struct Command<'a> {
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    pub data: &'a [u8],
    /// Expected response length, when the command carries Le.
    pub le: Option<usize>,
    /// The command used extended length fields, so the response may too.
    pub extended: bool,
}

impl Command<'_> {
    /// Command chaining bit (ISO 7816-4, 5.1.1.1): more command data follows.
    pub fn is_chained(&self) -> bool {
        self.cla & 0x10 != 0
    }
}

/// Parse a raw command APDU. Returns a status word on malformed input.
pub fn parse(raw: &[u8]) -> Result<Command<'_>, u16> {
    if raw.len() < 4 {
        return Err(sw::WRONG_LENGTH);
    }
    let (cla, ins, p1, p2) = (raw[0], raw[1], raw[2], raw[3]);
    let body = &raw[4..];
    let cmd = |data, le, extended| Command {
        cla,
        ins,
        p1,
        p2,
        data,
        le,
        extended,
    };
    let short_le = |b: u8| if b == 0 { 256 } else { b as usize };
    let ext_le = |hi: u8, lo: u8| match u16::from_be_bytes([hi, lo]) {
        0 => 65536,
        n => n as usize,
    };
    match body.len() {
        0 => Ok(cmd(&[][..], None, false)),
        1 => Ok(cmd(&[][..], Some(short_le(body[0])), false)),
        _ if body[0] != 0 => {
            let lc = body[0] as usize;
            let rest = &body[1..];
            match rest.len().checked_sub(lc) {
                Some(0) => Ok(cmd(&rest[..lc], None, false)),
                Some(1) => Ok(cmd(&rest[..lc], Some(short_le(rest[lc])), false)),
                _ => Err(sw::WRONG_LENGTH),
            }
        }
        2 => Err(sw::WRONG_LENGTH),
        3 => Ok(cmd(&[][..], Some(ext_le(body[1], body[2])), true)),
        _ => {
            let lc = u16::from_be_bytes([body[1], body[2]]) as usize;
            let rest = &body[3..];
            if lc == 0 {
                return Err(sw::WRONG_LENGTH);
            }
            match rest.len().checked_sub(lc) {
                Some(0) => Ok(cmd(&rest[..lc], None, true)),
                Some(2) => Ok(cmd(&rest[..lc], Some(ext_le(rest[lc], rest[lc + 1])), true)),
                _ => Err(sw::WRONG_LENGTH),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn parses_the_four_short_cases() {
        let c = parse(&[0x00, 0xA4, 0x04, 0x00]).unwrap();
        assert_eq!((c.data.len(), c.le, c.extended), (0, None, false));
        let c = parse(&[0x00, 0xC0, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!((c.data.len(), c.le), (0, Some(256)));
        let c = parse(&[0x00, 0x20, 0x00, 0x80, 0x02, 0x31, 0x32]).unwrap();
        assert_eq!((c.data, c.le), (&[0x31, 0x32][..], None));
        let c = parse(&[0x00, 0x20, 0x00, 0x80, 0x02, 0x31, 0x32, 0x10]).unwrap();
        assert_eq!((c.data, c.le), (&[0x31, 0x32][..], Some(16)));
    }

    #[test]
    fn parses_extended_length() {
        let c = parse(&[0x00, 0xCB, 0x3F, 0xFF, 0x00, 0x00, 0x00]).unwrap();
        assert_eq!((c.data.len(), c.le, c.extended), (0, Some(65536), true));
        let mut raw: Vec<u8> = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x01, 0x2C];
        raw.extend(vec![0xEE; 300]);
        let c = parse(&raw).unwrap();
        assert_eq!((c.data.len(), c.le, c.extended), (300, None, true));
        raw.extend([0x12, 0x34]);
        let c = parse(&raw).unwrap();
        assert_eq!((c.data.len(), c.le), (300, Some(0x1234)));
    }

    #[test]
    fn rejects_inconsistent_lengths() {
        assert_eq!(parse(&[0x00, 0xA4, 0x04]), Err(sw::WRONG_LENGTH));
        assert_eq!(parse(&[0x00, 0x20, 0x00, 0x80, 0x05, 0x31]), Err(sw::WRONG_LENGTH));
        assert_eq!(
            parse(&[0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x00, 0x05, 1, 2]),
            Err(sw::WRONG_LENGTH)
        );
    }

    #[test]
    fn reports_the_chaining_bit() {
        assert!(parse(&[0x10, 0xDB, 0x3F, 0xFF, 0x01, 0x00]).unwrap().is_chained());
        assert!(!parse(&[0x00, 0xDB, 0x3F, 0xFF, 0x01, 0x00]).unwrap().is_chained());
    }
}
