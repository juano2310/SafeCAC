//! What a DLL is, read from its file: the machine it is built for and the
//! names it exports. The setup tool checks a provider DLL with this before
//! it copies it into a system folder, so a 32-bit DLL never lands in
//! System32, a 64-bit one never in SysWOW64, and a build whose export came
//! out decorated (`_GetKeyStorageInterface@12`, as a 32-bit stdcall function
//! can) is refused, since CNG looks the export up by its plain name.
//!
//! Portable, so it is tested on any platform.

use std::fmt;

/// The export CNG calls in a key storage provider.
pub const KSP_EXPORT: &str = "GetKeyStorageInterface";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86,
    X64,
    Arm64,
    Other(u16),
}

impl Machine {
    fn from_coff(value: u16) -> Machine {
        match value {
            0x014C => Machine::X86,
            0x8664 => Machine::X64,
            0xAA64 => Machine::Arm64,
            other => Machine::Other(other),
        }
    }
}

impl fmt::Display for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Machine::X86 => f.write_str("x86 (32-bit)"),
            Machine::X64 => f.write_str("x64"),
            Machine::Arm64 => f.write_str("ARM64"),
            Machine::Other(m) => write!(f, "machine {m:#06X}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub machine: Machine,
    /// IMAGE_FILE_DLL is set.
    pub dll: bool,
    /// The exported names, in the order of the export name table.
    pub exports: Vec<String>,
}

impl Image {
    /// Whether CNG can use this file as a key storage provider for
    /// processes of `machine`. `Err` says why not.
    pub fn check_provider(&self, machine: Machine) -> Result<(), String> {
        if !self.dll {
            return Err("it is not a DLL".into());
        }
        if self.machine != machine {
            return Err(format!("it is built for {}, not {machine}", self.machine));
        }
        if self.exports.iter().any(|e| e == KSP_EXPORT) {
            return Ok(());
        }
        match self.exports.iter().find(|e| e.contains(KSP_EXPORT)) {
            Some(decorated) => Err(format!("it exports {decorated:?}; CNG looks for {KSP_EXPORT:?}")),
            None => Err(format!("it does not export {KSP_EXPORT}")),
        }
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

struct Section {
    rva: u32,
    size: u32,
    file_offset: u32,
    file_size: u32,
}

fn file_offset(sections: &[Section], rva: u32) -> Option<usize> {
    sections.iter().find_map(|s| {
        let span = s.size.max(s.file_size);
        let delta = rva.checked_sub(s.rva)?;
        (delta < span && delta < s.file_size).then(|| (s.file_offset + delta) as usize)
    })
}

fn c_string(data: &[u8], at: usize) -> Option<String> {
    let rest = data.get(at..)?;
    let end = rest.iter().take(4096).position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// Read a PE file (a DLL or an EXE). `None` when it is not one, or its
/// headers or export table run past the end of the file.
pub fn parse(data: &[u8]) -> Option<Image> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(data, 0x3C)? as usize;
    if data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let machine = Machine::from_coff(u16_at(data, coff)?);
    let sections_count = u16_at(data, coff + 2)? as usize;
    let optional_size = u16_at(data, coff + 16)? as usize;
    let characteristics = u16_at(data, coff + 18)?;
    let optional = coff + 20;
    // The data directories start at 96 in PE32 and at 112 in PE32+.
    let directories = match u16_at(data, optional)? {
        0x010B => optional + 96,
        0x020B => optional + 112,
        _ => return None,
    };
    let directory_count = u32_at(data, directories - 4)?;
    let section_table = optional + optional_size;
    let mut sections = Vec::with_capacity(sections_count);
    for i in 0..sections_count.min(96) {
        let s = section_table + i * 40;
        sections.push(Section {
            size: u32_at(data, s + 8)?,
            rva: u32_at(data, s + 12)?,
            file_size: u32_at(data, s + 16)?,
            file_offset: u32_at(data, s + 20)?,
        });
    }
    let mut exports = Vec::new();
    let export_rva = if directory_count > 0 {
        u32_at(data, directories)?
    } else {
        0
    };
    if export_rva != 0 {
        let dir = file_offset(&sections, export_rva)?;
        let names = u32_at(data, dir + 24)? as usize;
        let name_table = file_offset(&sections, u32_at(data, dir + 32)?)?;
        for i in 0..names.min(65_536) {
            let name_rva = u32_at(data, name_table + 4 * i)?;
            exports.push(c_string(data, file_offset(&sections, name_rva)?)?);
        }
    }
    Some(Image {
        machine,
        dll: characteristics & 0x2000 != 0,
        exports,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal PE file: headers, one section holding an export directory
    /// with `names`.
    pub fn build(machine: u16, pe32_plus: bool, dll: bool, names: &[&str]) -> Vec<u8> {
        let optional_size: u16 = if pe32_plus { 240 } else { 224 };
        let pe = 0x80usize;
        let section_table = pe + 24 + optional_size as usize;
        let raw = 0x200usize;
        let rva = 0x1000u32;
        // Section contents: export directory (40 bytes), name pointers, names.
        let mut body = vec![0u8; 40];
        let pointers_at = body.len();
        body.resize(pointers_at + 4 * names.len(), 0);
        let mut pointers = Vec::new();
        for name in names {
            pointers.push(rva + body.len() as u32);
            body.extend_from_slice(name.as_bytes());
            body.push(0);
        }
        for (i, p) in pointers.iter().enumerate() {
            body[pointers_at + 4 * i..pointers_at + 4 * i + 4].copy_from_slice(&p.to_le_bytes());
        }
        body[24..28].copy_from_slice(&(names.len() as u32).to_le_bytes());
        body[32..36].copy_from_slice(&(rva + pointers_at as u32).to_le_bytes());

        let mut f = vec![0u8; raw];
        f[..2].copy_from_slice(b"MZ");
        f[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        f[pe..pe + 4].copy_from_slice(b"PE\0\0");
        let coff = pe + 4;
        f[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
        f[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        f[coff + 16..coff + 18].copy_from_slice(&optional_size.to_le_bytes());
        let characteristics: u16 = 0x0002 | if dll { 0x2000 } else { 0 };
        f[coff + 18..coff + 20].copy_from_slice(&characteristics.to_le_bytes());
        let optional = coff + 20;
        let magic: u16 = if pe32_plus { 0x020B } else { 0x010B };
        f[optional..optional + 2].copy_from_slice(&magic.to_le_bytes());
        let directories = optional + if pe32_plus { 112 } else { 96 };
        f[directories - 4..directories].copy_from_slice(&16u32.to_le_bytes());
        if !names.is_empty() {
            f[directories..directories + 4].copy_from_slice(&rva.to_le_bytes());
            f[directories + 4..directories + 8].copy_from_slice(&(body.len() as u32).to_le_bytes());
        }
        let s = section_table;
        f[s..s + 6].copy_from_slice(b".edata");
        f[s + 8..s + 12].copy_from_slice(&(body.len() as u32).to_le_bytes());
        f[s + 12..s + 16].copy_from_slice(&rva.to_le_bytes());
        f[s + 16..s + 20].copy_from_slice(&(body.len() as u32).to_le_bytes());
        f[s + 20..s + 24].copy_from_slice(&(raw as u32).to_le_bytes());
        f.extend_from_slice(&body);
        f
    }

    #[test]
    fn reads_machine_and_exports_of_both_pe_formats() {
        let x64 = parse(&build(0x8664, true, true, &["DllMain", KSP_EXPORT])).unwrap();
        assert_eq!(x64.machine, Machine::X64);
        assert!(x64.dll);
        assert_eq!(x64.exports, ["DllMain", KSP_EXPORT]);
        assert_eq!(x64.check_provider(Machine::X64), Ok(()));

        let x86 = parse(&build(0x014C, false, true, &[KSP_EXPORT])).unwrap();
        assert_eq!(x86.machine, Machine::X86);
        assert_eq!(x86.check_provider(Machine::X86), Ok(()));
    }

    #[test]
    fn refuses_the_wrong_machine_a_decorated_export_and_an_exe() {
        let x86 = parse(&build(0x014C, false, true, &[KSP_EXPORT])).unwrap();
        assert!(x86.check_provider(Machine::X64).unwrap_err().contains("x86"));

        let decorated = parse(&build(0x014C, false, true, &["_GetKeyStorageInterface@12"])).unwrap();
        let why = decorated.check_provider(Machine::X86).unwrap_err();
        assert!(why.contains("_GetKeyStorageInterface@12"), "{why}");

        let none = parse(&build(0xAA64, true, true, &[])).unwrap();
        assert_eq!(none.machine, Machine::Arm64);
        assert!(none.exports.is_empty());
        assert!(none
            .check_provider(Machine::Arm64)
            .unwrap_err()
            .contains("does not export"));

        let exe = parse(&build(0x8664, true, false, &[KSP_EXPORT])).unwrap();
        assert_eq!(exe.check_provider(Machine::X64), Err("it is not a DLL".into()));
    }

    #[test]
    fn rejects_what_is_not_a_pe_file() {
        assert_eq!(parse(b""), None);
        assert_eq!(parse(b"MZ"), None);
        let mut cut = build(0x8664, true, true, &[KSP_EXPORT]);
        cut.truncate(0x210);
        assert_eq!(parse(&cut), None);
        let mut not_pe = build(0x8664, true, true, &[KSP_EXPORT]);
        not_pe[0x80] = b'X';
        assert_eq!(parse(&not_pe), None);
    }
}
