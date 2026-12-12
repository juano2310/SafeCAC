//! Minimal BER-TLV, as much as PIV uses: one- to three-byte tags, definite
//! lengths in short form or with one or two length bytes.

use alloc::vec::Vec;

/// One parsed element and what follows it.
pub struct Tlv<'a> {
    pub tag: u32,
    pub value: &'a [u8],
    pub rest: &'a [u8],
}

/// Read one TLV from the front of `input`.
pub fn read(input: &[u8]) -> Option<Tlv<'_>> {
    let (&first, mut rest) = input.split_first()?;
    let mut tag = first as u32;
    if first & 0x1F == 0x1F {
        // Multi-byte tag: continue while bit 8 is set, at most two more bytes.
        for i in 0..2 {
            let (&b, r) = rest.split_first()?;
            rest = r;
            tag = (tag << 8) | b as u32;
            if b & 0x80 == 0 {
                break;
            }
            if i == 1 {
                return None;
            }
        }
    }
    let (&l0, mut rest) = rest.split_first()?;
    let len = match l0 {
        0..=0x7F => l0 as usize,
        0x81 => {
            let (&l, r) = rest.split_first()?;
            rest = r;
            l as usize
        }
        0x82 => {
            if rest.len() < 2 {
                return None;
            }
            let l = u16::from_be_bytes([rest[0], rest[1]]) as usize;
            rest = &rest[2..];
            l
        }
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some(Tlv { tag, value, rest })
}

/// Find the first element with `tag` in a sequence of TLVs.
pub fn find(mut input: &[u8], tag: u32) -> Option<&[u8]> {
    while !input.is_empty() {
        let tlv = read(input)?;
        if tlv.tag == tag {
            return Some(tlv.value);
        }
        input = tlv.rest;
    }
    None
}

/// Append one TLV to `out`.
pub fn write(out: &mut Vec<u8>, tag: u32, value: &[u8]) {
    if tag > 0xFFFF {
        out.push((tag >> 16) as u8);
    }
    if tag > 0xFF {
        out.push((tag >> 8) as u8);
    }
    out.push(tag as u8);
    match value.len() {
        0..=0x7F => out.push(value.len() as u8),
        0x80..=0xFF => out.extend_from_slice(&[0x81, value.len() as u8]),
        n => {
            out.push(0x82);
            out.extend_from_slice(&(n as u16).to_be_bytes());
        }
    }
    out.extend_from_slice(value);
}

/// Build one TLV as a new vector.
pub fn encode(tag: u32, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 6);
    write(&mut out, tag, value);
    out
}

/// Interpret up to three value bytes as a tag number (the `5C` tag list).
pub fn tag_from_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    Some(bytes.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_all_length_forms() {
        for len in [0usize, 1, 127, 128, 255, 256, 4627] {
            let value = alloc::vec![0xA5u8; len];
            for tag in [0x53u32, 0x7F49, 0x5FC105] {
                let enc = encode(tag, &value);
                let tlv = read(&enc).unwrap();
                assert_eq!((tlv.tag, tlv.value.len(), tlv.rest.len()), (tag, len, 0));
            }
        }
    }

    #[test]
    fn rejects_truncated_input() {
        let enc = encode(0x53, &[1, 2, 3]);
        assert!(read(&enc[..enc.len() - 1]).is_none());
        assert!(read(&[0x53, 0x82, 0x01]).is_none());
        assert!(read(&[0x5F]).is_none());
    }

    #[test]
    fn finds_nested_elements() {
        let mut inner = Vec::new();
        write(&mut inner, 0x82, &[]);
        write(&mut inner, 0x81, b"msg");
        assert_eq!(find(&inner, 0x81), Some(&b"msg"[..]));
        assert_eq!(find(&inner, 0x85), None);
    }
}
