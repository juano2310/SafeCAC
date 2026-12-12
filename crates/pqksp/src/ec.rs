//! ECDSA glue between the card and CNG.
//!
//! The card signs a digest exactly the size of the curve and returns the
//! signature DER-encoded (SP 800-73-4 part 2, 3.2.4). CNG hands the
//! provider a hash of any length and wants the signature back as the raw
//! concatenation r || s, each as wide as the curve.

use crate::status::Status;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

impl Curve {
    /// Bytes in a field element (and in r and s).
    pub fn field_len(self) -> usize {
        match self {
            Curve::P256 => 32,
            Curve::P384 => 48,
        }
    }

    pub fn bits(self) -> u32 {
        self.field_len() as u32 * 8
    }

    /// BCRYPT_ECC_CURVE_NISTP256 and BCRYPT_ECC_CURVE_NISTP384.
    pub fn cng_name(self) -> &'static str {
        match self {
            Curve::P256 => "nistP256",
            Curve::P384 => "nistP384",
        }
    }
}

/// Fit a hash to the curve the way ECDSA does (FIPS 186-5, 6.4.1): keep the
/// leftmost bits of a longer hash, and left-pad a shorter one with zeros,
/// which leaves its integer value unchanged.
pub fn fit_digest(digest: &[u8], curve: Curve) -> Vec<u8> {
    let n = curve.field_len();
    if digest.len() >= n {
        return digest[..n].to_vec();
    }
    let mut out = vec![0u8; n - digest.len()];
    out.extend_from_slice(digest);
    out
}

/// One DER element: (tag, contents, rest).
fn read_der(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = match first {
        0..=0x7F => first as usize,
        0x81 => {
            let (&l, r) = rest.split_first()?;
            rest = r;
            if l < 0x80 {
                return None;
            }
            l as usize
        }
        _ => return None,
    };
    if rest.len() < len {
        return None;
    }
    let (value, rest) = rest.split_at(len);
    Some((tag, value, rest))
}

/// A positive INTEGER's magnitude, left-padded to `n` bytes.
fn integer(value: &[u8], n: usize) -> Option<Vec<u8>> {
    if value.is_empty() || value[0] & 0x80 != 0 {
        return None;
    }
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len());
    let magnitude = &value[start..];
    if magnitude.len() > n {
        return None;
    }
    let mut out = vec![0u8; n - magnitude.len()];
    out.extend_from_slice(magnitude);
    Some(out)
}

/// `SEQUENCE { INTEGER r, INTEGER s }` to `r || s`.
pub fn der_to_raw(der: &[u8], curve: Curve) -> Result<Vec<u8>, Status> {
    let n = curve.field_len();
    let parse = || -> Option<Vec<u8>> {
        let (tag, body, rest) = read_der(der)?;
        if tag != 0x30 || !rest.is_empty() {
            return None;
        }
        let (tag_r, r, body) = read_der(body)?;
        let (tag_s, s, body) = read_der(body)?;
        if tag_r != 0x02 || tag_s != 0x02 || !body.is_empty() {
            return None;
        }
        let mut raw = integer(r, n)?;
        raw.extend(integer(s, n)?);
        Some(raw)
    };
    parse().ok_or(Status::NTE_BAD_SIGNATURE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_are_truncated_or_padded_to_the_curve() {
        let long = [0xAA; 64];
        assert_eq!(fit_digest(&long, Curve::P384), vec![0xAA; 48]);
        let short = [0x11; 32];
        let fitted = fit_digest(&short, Curve::P384);
        assert_eq!((&fitted[..16], &fitted[16..]), (&[0u8; 16][..], &short[..]));
        assert_eq!(fit_digest(&short, Curve::P256), short.to_vec());
    }

    #[test]
    fn der_signatures_become_fixed_width() {
        // r with a sign byte, s short: both come back 32 bytes wide.
        let mut r = vec![0x00, 0x80];
        r.extend_from_slice(&[0x01; 31]);
        let s = vec![0x05; 20];
        let mut body = vec![0x02, r.len() as u8];
        body.extend_from_slice(&r);
        body.extend_from_slice(&[0x02, s.len() as u8]);
        body.extend_from_slice(&s);
        let mut der = vec![0x30, body.len() as u8];
        der.extend_from_slice(&body);
        let raw = der_to_raw(&der, Curve::P256).unwrap();
        assert_eq!(raw.len(), 64);
        assert_eq!(&raw[..32], &r[1..]);
        assert_eq!(&raw[32..44], &[0u8; 12]);
        assert_eq!(&raw[44..], &s[..]);
    }

    #[test]
    fn long_form_lengths_and_bad_encodings() {
        // P-384 with both integers 49 bytes: 2 + 49 + 2 + 49 = 102 < 128,
        // so a valid encoder uses the short form, but 0x81 must be accepted
        // only for lengths of 128 and more.
        let int = |v: &[u8]| [vec![0x02, v.len() as u8], v.to_vec()].concat();
        let body = [int(&[0x00, 0xF0, 1]), int(&[0x01])].concat();
        let der = [vec![0x30, body.len() as u8], body.clone()].concat();
        assert!(der_to_raw(&der, Curve::P384).is_ok());
        let non_minimal = [vec![0x30, 0x81, body.len() as u8], body.clone()].concat();
        assert!(der_to_raw(&non_minimal, Curve::P384).is_err());
        let trailing = [der.clone(), vec![0]].concat();
        assert!(der_to_raw(&trailing, Curve::P384).is_err());
        let negative = [vec![0x30, 6], int(&[0x80]), int(&[0x01])].concat();
        assert!(der_to_raw(&negative, Curve::P384).is_err());
        let too_wide = [int(&[0x01; 33]), int(&[0x01])].concat();
        let too_wide = [vec![0x30, too_wide.len() as u8], too_wide].concat();
        assert_eq!(
            der_to_raw(&too_wide, Curve::P256).unwrap_err(),
            Status::NTE_BAD_SIGNATURE
        );
        assert!(der_to_raw(&[0x30], Curve::P256).is_err());
    }
}
