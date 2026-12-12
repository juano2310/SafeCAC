//! Command APDU framing (ISO/IEC 7816-4, 5.1): short and extended length,
//! command chaining, and the T=0 rules.

/// The command chaining bit in CLA: more blocks of this command follow.
pub const CLA_CHAIN: u8 = 0x10;

/// Most data in one short command APDU.
pub const SHORT_BLOCK: usize = 255;

/// Most data the client puts in one extended-length command APDU. Longer
/// data is chained in blocks of this size. Cards that take extended length
/// still have small buffers (the SafeCAC chip's serial link carries 4 KiB
/// frames), and nothing a sign-in sends comes near this.
pub const EXTENDED_BLOCK: usize = 2048;

/// One command APDU. `le` asks for response data: Le is "as much as you
/// have" (256 bytes short, 65536 extended), or the length given.
pub fn command(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<Le>, extended: bool) -> Vec<u8> {
    let mut apdu = Vec::with_capacity(data.len() + 9);
    apdu.extend_from_slice(&[cla, ins, p1, p2]);
    if extended {
        if !data.is_empty() {
            apdu.push(0x00);
            apdu.extend_from_slice(&(data.len() as u16).to_be_bytes());
            apdu.extend_from_slice(data);
        }
        if let Some(le) = le {
            if data.is_empty() {
                apdu.push(0x00);
            }
            let n = match le {
                Le::Max => 0,
                Le::Exactly(n) => n,
            };
            apdu.extend_from_slice(&n.to_be_bytes());
        }
    } else {
        if !data.is_empty() {
            apdu.push(data.len() as u8);
            apdu.extend_from_slice(data);
        }
        if let Some(le) = le {
            apdu.push(match le {
                Le::Max => 0,
                Le::Exactly(n) => n as u8,
            });
        }
    }
    apdu
}

/// The Le field of a command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Le {
    /// As many bytes as the card has: 256 short, 65536 extended.
    Max,
    /// Exactly this many, as a card asks for with 6C xx.
    Exactly(u16),
}

/// GET RESPONSE for the `available` bytes a 61 xx status announced (00 is
/// 256 or more).
pub fn get_response(available: u8) -> [u8; 5] {
    [0x00, 0xC0, 0x00, 0x00, available]
}

/// T=0 carries no Le in a command that also sends data (case 4): the card
/// answers 61 xx and the host fetches the data with GET RESPONSE. A short
/// case 4 APDU loses its Le byte; every other APDU is sent as it is.
pub fn for_t0(command: &[u8]) -> &[u8] {
    match command {
        [_, _, _, _, lc, rest @ ..] if *lc != 0 && rest.len() == *lc as usize + 1 => &command[..command.len() - 1],
        _ => command,
    }
}

/// Split a response APDU into its data and status word.
pub fn split_response(response: &[u8]) -> Option<(&[u8], u16)> {
    let at = response.len().checked_sub(2)?;
    Some((&response[..at], u16::from_be_bytes([response[at], response[at + 1]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_the_four_cases_in_both_lengths() {
        // Case 1, case 2, case 3, case 4, short.
        assert_eq!(command(0, 0x20, 0xFF, 0x80, &[], None, false), [0, 0x20, 0xFF, 0x80]);
        assert_eq!(
            command(0, 0xCB, 0x3F, 0xFF, &[], Some(Le::Max), false),
            [0, 0xCB, 0x3F, 0xFF, 0]
        );
        assert_eq!(
            command(0, 0x20, 0, 0x80, &[1, 2], None, false),
            [0, 0x20, 0, 0x80, 2, 1, 2]
        );
        assert_eq!(
            command(0, 0x87, 0x14, 0x9A, &[1, 2], Some(Le::Max), false),
            [0, 0x87, 0x14, 0x9A, 2, 1, 2, 0]
        );
        // The same, extended.
        assert_eq!(
            command(0, 0xCB, 0x3F, 0xFF, &[], Some(Le::Max), true),
            [0, 0xCB, 0x3F, 0xFF, 0, 0, 0]
        );
        assert_eq!(
            command(0, 0xDB, 0x3F, 0xFF, &[7; 300], None, true)[..7],
            [0, 0xDB, 0x3F, 0xFF, 0, 0x01, 0x2C]
        );
        let case4 = command(0x10, 0x87, 0x14, 0x9A, &[9], Some(Le::Max), true);
        assert_eq!(case4, [0x10, 0x87, 0x14, 0x9A, 0, 0, 1, 9, 0, 0]);
        assert_eq!(
            command(0, 0xCB, 0x3F, 0xFF, &[1], Some(Le::Exactly(0x10)), false),
            [0, 0xCB, 0x3F, 0xFF, 1, 1, 0x10]
        );
    }

    #[test]
    fn t0_drops_le_from_case_4_only() {
        let case4 = [0, 0x87, 0x14, 0x9A, 2, 1, 2, 0];
        assert_eq!(for_t0(&case4), &case4[..7]);
        let case3 = [0, 0x20, 0, 0x80, 2, 1, 2];
        assert_eq!(for_t0(&case3), case3);
        let case2 = [0, 0xCB, 0x3F, 0xFF, 0];
        assert_eq!(for_t0(&case2), case2);
        assert_eq!(for_t0(&[0, 0x20, 0xFF, 0x80]), [0, 0x20, 0xFF, 0x80]);
    }

    #[test]
    fn splits_status_words() {
        assert_eq!(split_response(&[1, 2, 0x90, 0x00]), Some((&[1u8, 2][..], 0x9000)));
        assert_eq!(split_response(&[0x6A, 0x82]), Some((&[][..], 0x6A82)));
        assert_eq!(split_response(&[0x90]), None);
    }
}
