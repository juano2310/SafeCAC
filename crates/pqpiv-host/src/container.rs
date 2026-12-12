//! Certificates as PIV cards store them (SP 800-73-4 part 1, table 10).
//!
//! A certificate data object holds three TLVs: the certificate (70), CertInfo
//! (71) and an error detection code (FE, empty). When bit 0 of CertInfo is
//! set the certificate is gzip-compressed, which many makers do to fit their
//! cards' memory. Some cards are known to use a zlib wrapper instead; both
//! are accepted.

use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::{decompress_to_vec_zlib_with_limit, TINFLStatus};
use pqpiv_core::tlv;

use crate::CardError;

/// The largest certificate accepted after decompression. Card certificates
/// are a few kilobytes; ML-DSA-87 ones about eight.
pub const MAX_CERTIFICATE: usize = 64 * 1024;

/// CertInfo bit 0: the certificate is compressed.
pub const CERTINFO_COMPRESSED: u8 = 0x01;

/// The certificate in a container (the value of tag 53), decompressed.
/// `None` when the container is empty or holds an empty certificate, as some
/// cards answer for a slot that has none.
pub fn certificate(container: &[u8]) -> Result<Option<Vec<u8>>, CardError> {
    if container.is_empty() {
        return Ok(None);
    }
    let der = tlv::find(container, 0x70).ok_or(CardError::Malformed)?;
    if der.is_empty() {
        return Ok(None);
    }
    let compressed = tlv::find(container, 0x71)
        .and_then(|info| info.first())
        .is_some_and(|info| info & CERTINFO_COMPRESSED != 0);
    if !compressed {
        return Ok(Some(der.to_vec()));
    }
    decompress_certificate(der).map(Some)
}

/// A container for a DER certificate, as `PUT DATA` stores it.
pub fn container(der: &[u8], compressed: bool) -> Vec<u8> {
    let mut out = tlv::encode(0x70, der);
    tlv::write(&mut out, 0x71, &[if compressed { CERTINFO_COMPRESSED } else { 0x00 }]);
    tlv::write(&mut out, 0xFE, &[]);
    out
}

fn decompress_certificate(data: &[u8]) -> Result<Vec<u8>, CardError> {
    match data {
        [0x1F, 0x8B, ..] => gunzip(data),
        [cmf, flg, ..] if cmf & 0x0F == 8 && (u16::from(*cmf) << 8 | u16::from(*flg)) % 31 == 0 => {
            decompress_to_vec_zlib_with_limit(data, MAX_CERTIFICATE).map_err(|_| CardError::Malformed)
        }
        // Marked compressed but plainly a DER certificate: take it as it is.
        [0x30, ..] => Ok(data.to_vec()),
        _ => Err(CardError::Malformed),
    }
}

/// One gzip member (RFC 1952): header, deflate data, CRC-32 and length.
/// Bytes after the member are ignored, as some cards pad the object.
pub fn gunzip(data: &[u8]) -> Result<Vec<u8>, CardError> {
    const FHCRC: u8 = 0x02;
    const FEXTRA: u8 = 0x04;
    const FNAME: u8 = 0x08;
    const FCOMMENT: u8 = 0x10;
    let bad = || CardError::Malformed;
    let header = data.get(..10).ok_or_else(bad)?;
    if header[..3] != [0x1F, 0x8B, 0x08] {
        return Err(bad());
    }
    let flags = header[3];
    let mut at = 10;
    if flags & FEXTRA != 0 {
        let len = data.get(at..at + 2).ok_or_else(bad)?;
        at += 2 + u16::from_le_bytes([len[0], len[1]]) as usize;
    }
    for flag in [FNAME, FCOMMENT] {
        if flags & flag != 0 {
            let end = data
                .get(at..)
                .ok_or_else(bad)?
                .iter()
                .position(|&b| b == 0)
                .ok_or_else(bad)?;
            at += end + 1;
        }
    }
    if flags & FHCRC != 0 {
        at += 2;
    }
    let deflated = data.get(at..).ok_or_else(bad)?;

    let mut out = vec![0u8; MAX_CERTIFICATE];
    let mut state = Box::<DecompressorOxide>::default();
    let (status, consumed, written) = decompress(
        &mut state,
        deflated,
        &mut out,
        0,
        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if status != TINFLStatus::Done {
        return Err(bad());
    }
    out.truncate(written);
    let trailer = deflated.get(consumed..consumed + 8).ok_or_else(bad)?;
    let crc = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let size = u32::from_le_bytes([trailer[4], trailer[5], trailer[6], trailer[7]]);
    if crc != crc32(&out) || size != out.len() as u32 {
        return Err(bad());
    }
    Ok(out)
}

/// CRC-32 as gzip uses it (ISO 3309, reflected, polynomial EDB88320).
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    !crc
}

/// gzip `data` the way a card maker's issuance system does. For tests and
/// tools that write compressed containers.
pub fn gzip(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xFF];
    out.extend_from_slice(&miniz_oxide::deflate::compress_to_vec(data, 9));
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        // Something certificate-shaped, certificate-sized and compressible.
        let mut der = vec![0x30, 0x82, 0x23, 0x28];
        der.extend((0..3000u32).flat_map(|i| [(i % 251) as u8, 0x30, 0x82]));
        der
    }

    #[test]
    fn crc32_matches_the_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn reads_plain_gzip_and_zlib_certificates() {
        let cert = sample();
        assert_eq!(certificate(&container(&cert, false)).unwrap(), Some(cert.clone()));
        let gz = gzip(&cert);
        assert!(gz.len() < cert.len());
        assert_eq!(certificate(&container(&gz, true)).unwrap(), Some(cert.clone()));
        let zlib = miniz_oxide::deflate::compress_to_vec_zlib(&cert, 6);
        assert_eq!(certificate(&container(&zlib, true)).unwrap(), Some(cert.clone()));
        // Padding after the gzip member, as some cards store it.
        let mut padded = gz.clone();
        padded.extend_from_slice(&[0; 16]);
        assert_eq!(certificate(&container(&padded, true)).unwrap(), Some(cert));
    }

    #[test]
    fn reads_gzip_headers_with_optional_fields() {
        let cert = sample();
        let gz = gzip(&cert);
        // FEXTRA, FNAME and FCOMMENT set, as gzip(1) writes FNAME.
        let mut full = gz[..10].to_vec();
        full[3] = 0x04 | 0x08 | 0x10;
        full.extend_from_slice(&[3, 0, 1, 2, 3]);
        full.extend_from_slice(b"cert.der\0a comment\0");
        full.extend_from_slice(&gz[10..]);
        assert_eq!(gunzip(&full).unwrap(), cert);
    }

    #[test]
    fn empty_slots_have_no_certificate() {
        assert_eq!(certificate(&[]).unwrap(), None);
        assert_eq!(certificate(&container(&[], false)).unwrap(), None);
    }

    #[test]
    fn refuses_damaged_compressed_data() {
        let cert = sample();
        let mut gz = gzip(&cert);
        let last = gz.len() - 5;
        gz[last] ^= 1; // the length in the trailer
        assert!(certificate(&container(&gz, true)).is_err());
        let gz = gzip(&cert);
        assert!(certificate(&container(&gz[..gz.len() - 4], true)).is_err());
        assert!(certificate(&container(b"not compressed", true)).is_err());
        // Marked compressed but stored plain, as some issuers do.
        assert_eq!(certificate(&container(&cert, true)).unwrap(), Some(cert.clone()));
        assert!(certificate(&[0x71, 0x01, 0x00]).is_err(), "no 70 element");
        // A compression bomb stops at the limit.
        let bomb = gzip(&vec![0u8; MAX_CERTIFICATE + 1]);
        assert!(certificate(&container(&bomb, true)).is_err());
    }
}
