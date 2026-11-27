//! Minimal PE32+ reader for EFI applications and Unified Kernel Images.
//!
//! Only what the packer must prove is parsed: machine, subsystem, NX flag,
//! Authenticode directory presence (never treated as production Secure Boot
//! trust), `.sbat` CSV metadata, section table and the bytes of named
//! sections. A section appender exists solely to build clearly labelled
//! fixture UKIs for tests.

use sbm_types::CpuArch;
use serde::{Deserialize, Serialize};

use crate::error::{MediaError, Result};

pub const MACHINE_X86_64: u16 = 0x8664;
pub const MACHINE_AARCH64: u16 = 0xaa64;
pub const SUBSYSTEM_EFI_APPLICATION: u16 = 10;
pub const DLL_NX_COMPAT: u16 = 0x0100;
const SECTION_HEADER: usize = 40;

pub fn machine_for(arch: CpuArch) -> Option<u16> {
    match arch {
        CpuArch::X86_64 => Some(MACHINE_X86_64),
        CpuArch::Aarch64 => Some(MACHINE_AARCH64),
        _ => None,
    }
}

/// One CSV row from a PE `.sbat` section (`component,generation,...`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbatEntry {
    pub component: String,
    pub generation: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor_package_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub vendor_url: String,
}

/// Parsed `.sbat` section contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbatInfo {
    pub entries: Vec<SbatEntry>,
}

impl SbatInfo {
    /// Generation of a specific SBAT component (case-sensitive per SBAT spec).
    pub fn component_generation(&self, component: &str) -> Option<u32> {
        self.entries
            .iter()
            .find(|e| e.component == component)
            .map(|e| e.generation)
    }

    /// Select the primary generation for manifest recording, checking
    /// `preferred` component names in order, then falling back to the first
    /// non-`sbat` component, and finally `sbat` itself.
    pub fn effective_generation(&self, preferred: &[&str]) -> Option<u32> {
        for name in preferred {
            if let Some(generation) = self.component_generation(name) {
                return Some(generation);
            }
        }
        self.entries
            .iter()
            .find(|e| e.component != "sbat")
            .or_else(|| self.entries.first())
            .map(|e| e.generation)
    }
}

/// Parse a `.sbat` CSV section. Fails closed on non-UTF-8 text, empty
/// sections, malformed CSV lines, or non-numeric generations.
pub fn parse_sbat(raw: &[u8], what: &str) -> Result<SbatInfo> {
    let trimmed = raw.split(|b| *b == 0).next().unwrap_or(raw);
    let text = std::str::from_utf8(trimmed)
        .map_err(|_| pe_err(what, ".sbat section is not valid UTF-8"))?;
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split(',').collect();
        if cols.len() < 2 {
            return Err(pe_err(
                what,
                format!(".sbat line {} has fewer than 2 CSV columns", idx + 1),
            ));
        }
        let component = cols[0].trim();
        if component.is_empty() {
            return Err(pe_err(
                what,
                format!(".sbat line {} has an empty component name", idx + 1),
            ));
        }
        let generation: u32 = cols[1].trim().parse().map_err(|_| {
            pe_err(
                what,
                format!(
                    ".sbat line {} ({component}) has non-numeric generation {:?}",
                    idx + 1,
                    cols[1].trim()
                ),
            )
        })?;
        entries.push(SbatEntry {
            component: component.to_string(),
            generation,
            vendor_name: cols
                .get(2)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            vendor_package_name: cols
                .get(3)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            vendor_version: cols
                .get(4)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
            vendor_url: cols
                .get(5)
                .map(|s| s.trim().to_string())
                .unwrap_or_default(),
        });
    }
    if entries.is_empty() {
        return Err(pe_err(what, ".sbat section has no entries"));
    }
    Ok(SbatInfo { entries })
}

/// Conservative Secure Boot trust classification derived from static PE
/// inspection alone.
///
/// Static inspection of the PE Certificate Table can ONLY distinguish
/// "no Authenticode table" from "some unverified Authenticode bytes are
/// present"; it NEVER proves production Secure Boot trust.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SecureBootTrust {
    /// No PE Authenticode certificate table is present.
    Unsigned,
    /// A PE Authenticode directory is present, but its certificate chain is
    /// not validated for production Secure Boot trust by this tool.
    UnverifiedSignaturePresent,
}

impl SecureBootTrust {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsigned => "unsigned",
            Self::UnverifiedSignaturePresent => "unverified-signature-present",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Section {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeInfo {
    pub machine: u16,
    pub subsystem: u16,
    pub nx_compat: bool,
    /// True if the PE security data directory has a non-zero size. This does
    /// NOT prove production Secure Boot trust (see [`Self::secure_boot_trust`]).
    pub signed: bool,
    pub sections: Vec<Section>,
}

struct Layout {
    pe_offset: usize,
    optional_offset: usize,
    section_table: usize,
    section_count: usize,
    size_of_headers: usize,
    section_alignment: u32,
    file_alignment: u32,
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn pe_err(what: &str, reason: impl Into<String>) -> MediaError {
    MediaError::Pe {
        what: what.into(),
        reason: reason.into(),
    }
}

fn layout(data: &[u8], what: &str) -> Result<Layout> {
    if data.get(0..2) != Some(b"MZ") {
        return Err(pe_err(what, "missing MZ header"));
    }
    let pe_offset =
        u32_at(data, 0x3c).ok_or_else(|| pe_err(what, "truncated DOS header"))? as usize;
    if data.get(pe_offset..pe_offset + 4) != Some(b"PE\0\0") {
        return Err(pe_err(what, "missing PE signature"));
    }
    let coff = pe_offset + 4;
    let section_count =
        u16_at(data, coff + 2).ok_or_else(|| pe_err(what, "truncated COFF header"))? as usize;
    let optional_size =
        u16_at(data, coff + 16).ok_or_else(|| pe_err(what, "truncated COFF header"))? as usize;
    let optional_offset = coff + 20;
    if u16_at(data, optional_offset) != Some(0x20b) {
        return Err(pe_err(what, "not a PE32+ image"));
    }
    let section_alignment =
        u32_at(data, optional_offset + 32).ok_or_else(|| pe_err(what, "truncated header"))?;
    let file_alignment =
        u32_at(data, optional_offset + 36).ok_or_else(|| pe_err(what, "truncated header"))?;
    let size_of_headers = u32_at(data, optional_offset + 60)
        .ok_or_else(|| pe_err(what, "truncated header"))? as usize;
    let section_table = optional_offset + optional_size;
    if section_table + section_count * SECTION_HEADER > data.len() {
        return Err(pe_err(what, "section table beyond end of file"));
    }
    if section_alignment == 0 || file_alignment == 0 {
        return Err(pe_err(what, "zero alignment"));
    }
    Ok(Layout {
        pe_offset,
        optional_offset,
        section_table,
        section_count,
        size_of_headers,
        section_alignment,
        file_alignment,
    })
}

pub fn parse(data: &[u8], what: &str) -> Result<PeInfo> {
    let l = layout(data, what)?;
    let machine = u16_at(data, l.pe_offset + 4).ok_or_else(|| pe_err(what, "truncated"))?;
    let subsystem =
        u16_at(data, l.optional_offset + 68).ok_or_else(|| pe_err(what, "truncated"))?;
    let dll = u16_at(data, l.optional_offset + 70).ok_or_else(|| pe_err(what, "truncated"))?;
    let rva_count = u32_at(data, l.optional_offset + 108).unwrap_or(0);
    let signed = rva_count > 4
        && u32_at(data, l.optional_offset + 112 + 4 * 8 + 4).is_some_and(|size| size > 0);
    let mut sections = Vec::with_capacity(l.section_count);
    for i in 0..l.section_count {
        let at = l.section_table + i * SECTION_HEADER;
        let raw_name = &data[at..at + 8];
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();
        let section = Section {
            name,
            virtual_size: u32_at(data, at + 8).unwrap_or(0),
            virtual_address: u32_at(data, at + 12).unwrap_or(0),
            raw_size: u32_at(data, at + 16).unwrap_or(0),
            raw_offset: u32_at(data, at + 20).unwrap_or(0),
            characteristics: u32_at(data, at + 36).unwrap_or(0),
        };
        if section.raw_size > 0
            && (section.raw_offset as usize)
                .checked_add(section.raw_size as usize)
                .is_none_or(|end| end > data.len())
        {
            return Err(pe_err(
                what,
                format!("section {} extends beyond end of file", section.name),
            ));
        }
        sections.push(section);
    }
    Ok(PeInfo {
        machine,
        subsystem,
        nx_compat: dll & DLL_NX_COMPAT != 0,
        signed,
        sections,
    })
}

impl PeInfo {
    pub fn section(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|s| s.name == name)
    }

    pub fn has_section(&self, name: &str) -> bool {
        self.section(name).is_some()
    }

    /// Bytes of a section as the loader sees them: `VirtualSize` bytes,
    /// clipped to what is present in the file.
    pub fn section_bytes<'a>(&self, data: &'a [u8], name: &str) -> Option<&'a [u8]> {
        let s = self.section(name)?;
        let len = if s.virtual_size == 0 {
            s.raw_size
        } else {
            s.virtual_size.min(s.raw_size)
        } as usize;
        data.get(s.raw_offset as usize..s.raw_offset as usize + len)
    }

    /// Parse the `.sbat` section if present.
    pub fn parse_sbat(&self, data: &[u8], what: &str) -> Result<Option<SbatInfo>> {
        match self.section_bytes(data, ".sbat") {
            Some(bytes) => Ok(Some(parse_sbat(bytes, what)?)),
            None => Ok(None),
        }
    }

    /// Conservative Secure Boot trust status (never claims production trust
    /// from PE signature presence alone).
    pub fn secure_boot_trust(&self) -> SecureBootTrust {
        if self.signed {
            SecureBootTrust::UnverifiedSignaturePresent
        } else {
            SecureBootTrust::Unsigned
        }
    }
}

/// Require an EFI application for the given architecture.
pub fn require_efi_app(data: &[u8], arch: CpuArch, what: &str) -> Result<PeInfo> {
    let info = parse(data, what)?;
    let expected = machine_for(arch).ok_or_else(|| pe_err(what, "unsupported architecture"))?;
    if info.machine != expected {
        return Err(pe_err(
            what,
            format!("machine {:#06x}, expected {expected:#06x}", info.machine),
        ));
    }
    if info.subsystem != SUBSYSTEM_EFI_APPLICATION {
        return Err(pe_err(
            what,
            format!(
                "subsystem {}, expected EFI application (10)",
                info.subsystem
            ),
        ));
    }
    Ok(info)
}

/// What the packer needs to know about a Unified Kernel Image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UkiInfo {
    pub machine: u16,
    pub nx_compat: bool,
    pub signed: bool,
    pub cmdline: String,
    pub roothash: String,
    pub os_release: Vec<(String, String)>,
    pub has_sbat: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sbat: Option<SbatInfo>,
    pub linux_size: u64,
    pub initrd_size: u64,
    pub sections: Vec<String>,
}

impl UkiInfo {
    pub fn os_release_value(&self, key: &str) -> Option<&str> {
        self.os_release
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn secure_boot_trust(&self) -> SecureBootTrust {
        if self.signed {
            SecureBootTrust::UnverifiedSignaturePresent
        } else {
            SecureBootTrust::Unsigned
        }
    }
}

fn parse_os_release(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let (k, v) = line.split_once('=')?;
            let v = v.trim().trim_matches('"').trim_matches('\'');
            Some((k.trim().to_string(), v.to_string()))
        })
        .collect()
}

/// Validate a UKI for `arch` and extract its embedded root hash and `.sbat`.
pub fn inspect_uki(data: &[u8], arch: CpuArch, what: &str) -> Result<UkiInfo> {
    let info = require_efi_app(data, arch, what)?;
    for required in [".linux", ".cmdline", ".osrel"] {
        if !info.has_section(required) {
            return Err(pe_err(what, format!("UKI has no {required} section")));
        }
    }
    let raw_cmdline = info.section_bytes(data, ".cmdline").unwrap_or_default();
    let cmdline = std::str::from_utf8(raw_cmdline)
        .map_err(|_| pe_err(what, ".cmdline is not UTF-8"))?
        .trim_end_matches(['\0', '\n', ' '])
        .to_string();
    let roothashes: Vec<&str> = cmdline
        .split_ascii_whitespace()
        .filter_map(|arg| arg.strip_prefix("roothash="))
        .collect();
    let roothash = match roothashes.as_slice() {
        [one] => one.to_ascii_lowercase(),
        [] => return Err(pe_err(what, ".cmdline has no roothash= argument")),
        _ => {
            return Err(pe_err(
                what,
                ".cmdline has more than one roothash= argument",
            ));
        }
    };
    if roothash.len() != 64 || !roothash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(pe_err(what, "roothash is not a SHA-256 hex digest"));
    }
    if cmdline
        .split_ascii_whitespace()
        .any(|arg| arg.starts_with("usrhash="))
    {
        return Err(pe_err(what, "usrhash= images are not part of this layout"));
    }
    let osrel = info.section_bytes(data, ".osrel").unwrap_or_default();
    let os_release = parse_os_release(&String::from_utf8_lossy(osrel));
    let sbat = info.parse_sbat(data, what)?;
    let size_of = |name: &str| info.section(name).map_or(0, |s| u64::from(s.virtual_size));
    Ok(UkiInfo {
        machine: info.machine,
        nx_compat: info.nx_compat,
        signed: info.signed,
        cmdline,
        roothash,
        os_release,
        has_sbat: sbat.is_some(),
        sbat,
        linux_size: size_of(".linux"),
        initrd_size: size_of(".initrd"),
        sections: info.sections.iter().map(|s| s.name.clone()).collect(),
    })
}

fn align(value: u64, to: u64) -> u64 {
    value.div_ceil(to) * to
}

/// PE checksum as computed by `IMAGEHLP!CheckSumMappedFile`.
pub fn pe_checksum(data: &[u8], checksum_offset: usize) -> u32 {
    let mut sum: u64 = 0;
    let mut i = 0;
    while i < data.len() {
        if i == checksum_offset {
            i += 4;
            continue;
        }
        let lo = data[i] as u64;
        let hi = data.get(i + 1).copied().unwrap_or(0) as u64;
        sum += lo | (hi << 8);
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    (sum as u32).wrapping_add(data.len() as u32)
}

/// Append initialised read-only data sections. Used only to turn the
/// sbm-uefi fixture application into a fixture UKI for packer tests.
pub fn append_sections(data: &[u8], new: &[(&str, &[u8])], what: &str) -> Result<Vec<u8>> {
    let l = layout(data, what)?;
    let info = parse(data, what)?;
    if info.signed {
        return Err(pe_err(what, "refusing to modify a signed image"));
    }
    let table_end = l.section_table + (l.section_count + new.len()) * SECTION_HEADER;
    let first_raw = info
        .sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| s.raw_offset as usize)
        .min()
        .unwrap_or(l.size_of_headers);
    if table_end > l.size_of_headers || table_end > first_raw {
        return Err(pe_err(what, "no room in the headers for more sections"));
    }
    let mut out = data.to_vec();
    let mut next_va = info
        .sections
        .iter()
        .map(|s| u64::from(s.virtual_address) + u64::from(s.virtual_size.max(s.raw_size)))
        .max()
        .unwrap_or(0);
    let sa = u64::from(l.section_alignment);
    let fa = u64::from(l.file_alignment);
    for (i, (name, bytes)) in new.iter().enumerate() {
        if name.len() > 8 {
            return Err(pe_err(what, format!("section name {name} too long")));
        }
        let va = align(next_va, sa);
        let raw_offset = align(out.len() as u64, fa);
        let raw_size = align(bytes.len() as u64, fa);
        out.resize(raw_offset as usize, 0);
        out.extend_from_slice(bytes);
        out.resize((raw_offset + raw_size) as usize, 0);
        let at = l.section_table + (l.section_count + i) * SECTION_HEADER;
        let mut header = [0u8; SECTION_HEADER];
        header[..name.len()].copy_from_slice(name.as_bytes());
        header[8..12].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(va as u32).to_le_bytes());
        header[16..20].copy_from_slice(&(raw_size as u32).to_le_bytes());
        header[20..24].copy_from_slice(&(raw_offset as u32).to_le_bytes());
        header[36..40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
        out[at..at + SECTION_HEADER].copy_from_slice(&header);
        next_va = va + bytes.len() as u64;
    }
    let count = (l.section_count + new.len()) as u16;
    out[l.pe_offset + 6..l.pe_offset + 8].copy_from_slice(&count.to_le_bytes());
    let size_of_image = align(next_va, sa) as u32;
    out[l.optional_offset + 56..l.optional_offset + 60]
        .copy_from_slice(&size_of_image.to_le_bytes());
    let checksum_offset = l.optional_offset + 64;
    if u32_at(data, checksum_offset).unwrap_or(0) != 0 {
        let sum = pe_checksum(&out, checksum_offset);
        out[checksum_offset..checksum_offset + 4].copy_from_slice(&sum.to_le_bytes());
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn synthetic_efi(machine: u16) -> Vec<u8> {
        crate::fixture::synthetic_efi_app(machine)
    }

    #[test]
    fn machine_and_subsystem_are_checked() {
        let x86 = synthetic_efi(MACHINE_X86_64);
        assert!(require_efi_app(&x86, CpuArch::X86_64, "x").is_ok());
        assert!(require_efi_app(&x86, CpuArch::Aarch64, "x").is_err());
        let mut not_efi = x86.clone();
        not_efi[0x98 + 68] = 3;
        assert!(require_efi_app(&not_efi, CpuArch::X86_64, "x").is_err());
        assert!(parse(b"MZ", "x").is_err());
    }

    #[test]
    fn parses_real_format_sbat_and_rejects_malformed() {
        let menu_sbat = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nsbm,2,Smart Boot Menu,sbm,2,https://github.com/smart-boot-menu/sbm-uefi\n\0";
        let info = parse_sbat(menu_sbat, "menu").expect("parse menu sbat");
        assert_eq!(info.entries.len(), 2);
        assert_eq!(info.component_generation("sbm"), Some(2));
        assert_eq!(info.effective_generation(&["sbm"]), Some(2));

        let uki_sbat = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nsystemd-stub,1,The systemd Developers,systemd,262,https://systemd.io/\nuki,3,UKI,uki,3,https://uapi-group.org/\n";
        let uki = parse_sbat(uki_sbat, "uki").expect("parse uki sbat");
        assert_eq!(uki.effective_generation(&["uki", "systemd-stub"]), Some(3));

        assert!(parse_sbat(b"", "empty").is_err());
        assert!(parse_sbat(b"sbm,not-a-number,Vendor\n", "bad-gen").is_err());
        assert!(parse_sbat(b"singlecolumn\n", "bad-cols").is_err());
    }

    #[test]
    fn signature_presence_never_claims_production_trust() {
        let mut x86 = synthetic_efi(MACHINE_X86_64);
        let unsigned = parse(&x86, "unsigned").expect("parse");
        assert_eq!(unsigned.secure_boot_trust(), SecureBootTrust::Unsigned);

        // Set non-zero PE Certificate Table size in DataDirectory[4].
        let cert_size_off = 0x98 + 112 + 4 * 8 + 4;
        x86[cert_size_off..cert_size_off + 4].copy_from_slice(&64u32.to_le_bytes());
        let signed = parse(&x86, "signed").expect("parse");
        assert!(signed.signed);
        assert_eq!(
            signed.secure_boot_trust(),
            SecureBootTrust::UnverifiedSignaturePresent
        );
    }

    #[test]
    fn appended_sections_make_a_uki() {
        let base = synthetic_efi(MACHINE_AARCH64);
        let hash = "ab".repeat(32);
        let cmdline = format!("console=ttyAMA0 roothash={hash} quiet");
        let uki = append_sections(
            &base,
            &[
                (".osrel", b"ID=sbm\nIMAGE_VERSION=0.0.1\n"),
                (".cmdline", cmdline.as_bytes()),
                (".linux", b"FIXTURE"),
            ],
            "x",
        )
        .expect("append");
        let info = inspect_uki(&uki, CpuArch::Aarch64, "x").expect("uki");
        assert_eq!(info.roothash, hash);
        assert_eq!(info.cmdline, cmdline);
        assert_eq!(info.os_release_value("IMAGE_VERSION"), Some("0.0.1"));
        assert!(inspect_uki(&uki, CpuArch::X86_64, "x").is_err());
    }

    #[test]
    fn ambiguous_roothash_is_rejected() {
        let base = synthetic_efi(MACHINE_X86_64);
        let two = format!("roothash={} roothash={}", "a".repeat(64), "b".repeat(64));
        let uki = append_sections(
            &base,
            &[
                (".osrel", b"ID=x"),
                (".cmdline", two.as_bytes()),
                (".linux", b"k"),
            ],
            "x",
        )
        .expect("append");
        assert!(inspect_uki(&uki, CpuArch::X86_64, "x").is_err());
        let none = append_sections(
            &base,
            &[
                (".osrel", b"ID=x"),
                (".cmdline", b"quiet"),
                (".linux", b"k"),
            ],
            "x",
        )
        .expect("append");
        assert!(inspect_uki(&none, CpuArch::X86_64, "x").is_err());
    }
}
