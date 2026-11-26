//! GUID Partition Table reading and writing (UEFI 2.10 §5.3).
//!
//! The reader validates both headers, both entry arrays and every CRC, and
//! reports problems instead of guessing. The writer emits a protective MBR,
//! a primary and a backup table with 128 entries of 128 bytes, the layout
//! that `sfdisk`, `systemd-repart` and EDK2 all expect.

use std::fmt;
use std::fs::File;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{MediaError, Result};
use crate::io::{read_at, read_vec_at, write_at};

pub const SECTOR: u64 = 512;
pub const ENTRY_SIZE: u32 = 128;
pub const ENTRY_COUNT: u32 = 128;
/// Sectors used by the entry array (128 * 128 / 512).
pub const ENTRY_SECTORS: u64 = (ENTRY_COUNT as u64 * ENTRY_SIZE as u64) / SECTOR;
const SIGNATURE: &[u8; 8] = b"EFI PART";
const REVISION: u32 = 0x0001_0000;
const HEADER_SIZE: u32 = 92;

/// GPT attribute bit 0: required by the platform.
pub const ATTR_REQUIRED: u64 = 1;
/// GPT attribute bit 60: read-only (Discoverable Partitions Specification).
pub const ATTR_READ_ONLY: u64 = 1 << 60;
/// GPT attribute bit 62: hidden.
pub const ATTR_HIDDEN: u64 = 1 << 62;
/// GPT attribute bit 63: do not automount.
pub const ATTR_NO_AUTO: u64 = 1 << 63;

/// A GUID in on-disk (mixed-endian) byte order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub const ZERO: Guid = Guid([0; 16]);

    /// Build a GUID from its sixteen bytes in textual order, which is the
    /// order systemd uses for `sd_id128_t` and dm-verity root hash halves.
    pub fn from_text_order(bytes: [u8; 16]) -> Self {
        let mut disk = bytes;
        disk[0..4].reverse();
        disk[4..6].reverse();
        disk[6..8].reverse();
        Guid(disk)
    }

    pub fn text_order(&self) -> [u8; 16] {
        let mut text = self.0;
        text[0..4].reverse();
        text[4..6].reverse();
        text[6..8].reverse();
        text
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0; 16]
    }

    /// Deterministic random-format (v4 layout) GUID derived from a label and
    /// input digests, in the spirit of `systemd-repart --seed`.
    pub fn derive(label: &str, inputs: &[&[u8]]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"sbm-install.guid.v1\0");
        hasher.update(label.as_bytes());
        for input in inputs {
            hasher.update([0u8]);
            hasher.update((input.len() as u64).to_le_bytes());
            hasher.update(input);
        }
        let digest = hasher.finalize();
        let mut text = [0u8; 16];
        text.copy_from_slice(&digest[..16]);
        text[6] = (text[6] & 0x0f) | 0x40;
        text[8] = (text[8] & 0x3f) | 0x80;
        Guid::from_text_order(text)
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.text_order();
        write!(
            f,
            "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            t[0],
            t[1],
            t[2],
            t[3],
            t[4],
            t[5],
            t[6],
            t[7],
            t[8],
            t[9],
            t[10],
            t[11],
            t[12],
            t[13],
            t[14],
            t[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Guid {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let hex_text: String = s.chars().filter(|c| *c != '-').collect();
        let groups: Vec<usize> = s.split('-').map(str::len).collect();
        if groups != [8, 4, 4, 4, 12] || hex_text.len() != 32 {
            return Err(format!("malformed GUID {s:?}"));
        }
        let raw = hex::decode(&hex_text).map_err(|e| format!("malformed GUID {s:?}: {e}"))?;
        let mut text = [0u8; 16];
        text.copy_from_slice(&raw);
        Ok(Guid::from_text_order(text))
    }
}

impl Serialize for Guid {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

fn guid(text: &str) -> Guid {
    match text.parse() {
        Ok(g) => g,
        Err(_) => Guid::ZERO,
    }
}

/// Well-known partition type GUIDs (UEFI and the Discoverable Partitions
/// Specification).
pub mod types {
    use super::{Guid, guid};

    pub fn esp() -> Guid {
        guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")
    }
    pub fn xbootldr() -> Guid {
        guid("BC13C2FF-59E6-4262-A352-B275FD6F7172")
    }
    pub fn root_x86_64() -> Guid {
        guid("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709")
    }
    pub fn root_x86_64_verity() -> Guid {
        guid("2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5")
    }
    pub fn root_x86_64_verity_sig() -> Guid {
        guid("41092B05-9FC8-4523-994F-2DEF0408B176")
    }
    pub fn root_arm64() -> Guid {
        guid("B921B045-1DF0-41C3-AF44-4C6F280D3FAE")
    }
    pub fn root_arm64_verity() -> Guid {
        guid("DF3300CE-D69F-4C92-978C-9BFB0F38D820")
    }
    pub fn root_arm64_verity_sig() -> Guid {
        guid("6DB69DE6-29F4-4758-A7A5-962190F00CE3")
    }
    pub fn usr_x86_64() -> Guid {
        guid("8484680C-9521-48C6-9C11-B0720656F69E")
    }
    pub fn usr_arm64() -> Guid {
        guid("B0E01050-EE5F-4390-949A-9101B17104E9")
    }
    pub fn linux_generic() -> Guid {
        guid("0FC63DAF-8483-4772-8E79-3D69D8477DE4")
    }
    pub fn linux_swap() -> Guid {
        guid("0657FD6D-A4AB-43C4-84E5-0933C84B4F4F")
    }
    pub fn linux_luks() -> Guid {
        guid("CA7D7CCB-63ED-4C53-861C-1742536059CC")
    }
    pub fn microsoft_basic_data() -> Guid {
        guid("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
    }
    pub fn microsoft_reserved() -> Guid {
        guid("E3C9E316-0B5C-4DB8-817D-F92DF00215AE")
    }
    pub fn windows_recovery() -> Guid {
        guid("DE94BBA4-06D1-4D40-A16A-BFD50179D6AC")
    }
    pub fn apple_apfs() -> Guid {
        guid("7C3457EF-0000-11AA-AA11-00306543ECAC")
    }
    pub fn apple_hfs() -> Guid {
        guid("48465300-0000-11AA-AA11-00306543ECAC")
    }
    pub fn apple_boot() -> Guid {
        guid("426F6F74-0000-11AA-AA11-00306543ECAC")
    }
    pub fn bios_boot() -> Guid {
        guid("21686148-6449-6E6F-744E-656564454649")
    }

    /// Short human name for a type GUID, or `None` if unknown.
    pub fn name(g: &Guid) -> Option<&'static str> {
        let table: [(Guid, &'static str); 20] = [
            (esp(), "esp"),
            (xbootldr(), "xbootldr"),
            (root_x86_64(), "root-x86-64"),
            (root_x86_64_verity(), "root-x86-64-verity"),
            (root_x86_64_verity_sig(), "root-x86-64-verity-sig"),
            (root_arm64(), "root-arm64"),
            (root_arm64_verity(), "root-arm64-verity"),
            (root_arm64_verity_sig(), "root-arm64-verity-sig"),
            (usr_x86_64(), "usr-x86-64"),
            (usr_arm64(), "usr-arm64"),
            (linux_generic(), "linux-generic"),
            (linux_swap(), "linux-swap"),
            (linux_luks(), "linux-luks"),
            (microsoft_basic_data(), "microsoft-basic-data"),
            (microsoft_reserved(), "microsoft-reserved"),
            (windows_recovery(), "windows-recovery"),
            (apple_apfs(), "apple-apfs"),
            (apple_hfs(), "apple-hfs"),
            (apple_boot(), "apple-boot"),
            (bios_boot(), "bios-boot"),
        ];
        table.iter().find(|(t, _)| t == g).map(|(_, n)| *n)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GptPartition {
    /// One-based entry number, the `N` in `/dev/sdaN`.
    pub number: u32,
    pub type_guid: Guid,
    pub unique_guid: Guid,
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartition {
    pub fn sectors(&self) -> u64 {
        self.last_lba - self.first_lba + 1
    }
    pub fn offset(&self) -> u64 {
        self.first_lba * SECTOR
    }
    pub fn size(&self) -> u64 {
        self.sectors() * SECTOR
    }
    pub fn type_name(&self) -> &'static str {
        types::name(&self.type_guid).unwrap_or("unknown")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MbrKind {
    Protective,
    Hybrid,
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gpt {
    pub sector_size: u64,
    pub total_sectors: u64,
    pub disk_guid: Guid,
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub alternate_lba: u64,
    pub entry_count: u32,
    pub mbr: MbrKind,
    pub primary_valid: bool,
    pub backup_valid: bool,
    /// Every structural problem found; empty for a clean table.
    pub problems: Vec<String>,
    pub partitions: Vec<GptPartition>,
}

impl Gpt {
    pub fn by_type(&self, type_guid: Guid) -> Vec<&GptPartition> {
        self.partitions
            .iter()
            .filter(|p| p.type_guid == type_guid)
            .collect()
    }

    pub fn is_clean(&self) -> bool {
        self.problems.is_empty()
    }

    /// Unallocated extents inside the usable range, in LBA order.
    pub fn free_extents(&self) -> Vec<(u64, u64)> {
        let mut used: Vec<(u64, u64)> = self
            .partitions
            .iter()
            .map(|p| (p.first_lba, p.last_lba))
            .collect();
        used.sort_unstable();
        let mut free = Vec::new();
        let mut next = self.first_usable_lba;
        for (first, last) in used {
            if first > next {
                free.push((next, first - 1));
            }
            next = next.max(last.saturating_add(1));
        }
        if next <= self.last_usable_lba {
            free.push((next, self.last_usable_lba));
        }
        free
    }

    /// The lowest unused entry number.
    pub fn next_free_number(&self) -> Option<u32> {
        (1..=self.entry_count).find(|n| !self.partitions.iter().any(|p| p.number == *n))
    }

    /// Canonical digest of the table contents, used as the optimistic
    /// concurrency lock (`expected_partition_table_sha256`) in plans.
    pub fn table_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.disk_guid.0);
        hasher.update(self.sector_size.to_le_bytes());
        hasher.update(self.total_sectors.to_le_bytes());
        for p in &self.partitions {
            hasher.update(p.number.to_le_bytes());
            hasher.update(p.type_guid.0);
            hasher.update(p.unique_guid.0);
            hasher.update(p.first_lba.to_le_bytes());
            hasher.update(p.last_lba.to_le_bytes());
            hasher.update(p.attributes.to_le_bytes());
            hasher.update(p.name.as_bytes());
            hasher.update([0u8]);
        }
        hex::encode(hasher.finalize())
    }
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    let mut x = [0u8; 8];
    x.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(x)
}

fn guid_at(b: &[u8], at: usize) -> Guid {
    let mut g = [0u8; 16];
    g.copy_from_slice(&b[at..at + 16]);
    Guid(g)
}

struct Header {
    my_lba: u64,
    alternate_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: Guid,
    entries_lba: u64,
    entry_count: u32,
    entry_size: u32,
    entries_crc: u32,
}

fn parse_header(sector: &[u8]) -> std::result::Result<Header, String> {
    if &sector[0..8] != SIGNATURE {
        return Err("missing EFI PART signature".into());
    }
    if le32(sector, 8) != REVISION {
        return Err(format!("unsupported revision {:#x}", le32(sector, 8)));
    }
    let size = le32(sector, 12);
    if size < HEADER_SIZE || size as usize > sector.len() {
        return Err(format!("bad header size {size}"));
    }
    let mut copy = sector[..size as usize].to_vec();
    copy[16..20].fill(0);
    let crc = crc32fast::hash(&copy);
    if crc != le32(sector, 16) {
        return Err("header CRC mismatch".into());
    }
    let entry_size = le32(sector, 84);
    if entry_size != ENTRY_SIZE {
        return Err(format!("unsupported entry size {entry_size}"));
    }
    let entry_count = le32(sector, 80);
    if entry_count == 0 || entry_count > 1024 {
        return Err(format!("unsupported entry count {entry_count}"));
    }
    Ok(Header {
        my_lba: le64(sector, 24),
        alternate_lba: le64(sector, 32),
        first_usable: le64(sector, 40),
        last_usable: le64(sector, 48),
        disk_guid: guid_at(sector, 56),
        entries_lba: le64(sector, 72),
        entry_count,
        entry_size,
        entries_crc: le32(sector, 88),
    })
}

fn read_entries(file: &File, sector: u64, h: &Header) -> std::io::Result<Vec<u8>> {
    read_vec_at(
        file,
        h.entries_lba * sector,
        h.entry_count as usize * h.entry_size as usize,
    )
}

fn decode_name(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn parse_entries(raw: &[u8]) -> Vec<GptPartition> {
    raw.as_chunks::<{ ENTRY_SIZE as usize }>()
        .0
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let type_guid = guid_at(e, 0);
            if type_guid.is_zero() {
                return None;
            }
            Some(GptPartition {
                number: i as u32 + 1,
                type_guid,
                unique_guid: guid_at(e, 16),
                first_lba: le64(e, 32),
                last_lba: le64(e, 40),
                attributes: le64(e, 48),
                name: decode_name(&e[56..128]),
            })
        })
        .collect()
}

fn classify_mbr(mbr: &[u8]) -> MbrKind {
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return MbrKind::Missing;
    }
    let types: Vec<u8> = (0..4).map(|i| mbr[446 + i * 16 + 4]).collect();
    if !types.contains(&0xEE) {
        return MbrKind::Missing;
    }
    if types.iter().all(|t| *t == 0xEE || *t == 0)
        && types.iter().filter(|t| **t == 0xEE).count() == 1
    {
        MbrKind::Protective
    } else {
        MbrKind::Hybrid
    }
}

/// Detect the logical sector size by looking for the GPT signature at LBA 1.
pub fn detect_sector_size(file: &File, size: u64) -> Option<u64> {
    for sector in [512u64, 4096] {
        if size < sector * 2 {
            continue;
        }
        let mut sig = [0u8; 8];
        if read_at(file, sector, &mut sig).is_ok() && &sig == SIGNATURE {
            return Some(sector);
        }
    }
    None
}

/// Read and cross-check both tables. Returns an error only when neither
/// header can be used; every other irregularity is listed in `problems`.
pub fn read_gpt(file: &File, size: u64, what: &str) -> Result<Gpt> {
    let err = |reason: String| MediaError::Gpt {
        what: what.to_string(),
        reason,
    };
    let sector = detect_sector_size(file, size)
        .ok_or_else(|| err("no GPT header at LBA 1 (512 or 4096-byte sectors)".into()))?;
    let total_sectors = size / sector;
    let mut problems = Vec::new();
    if !size.is_multiple_of(sector) {
        problems.push(format!("image size {size} is not a multiple of {sector}"));
    }
    let mbr = read_vec_at(file, 0, 512).map_err(|e| MediaError::io(what, e))?;
    let mbr_kind = classify_mbr(&mbr);
    match mbr_kind {
        MbrKind::Protective => {}
        MbrKind::Hybrid => problems.push("hybrid MBR".into()),
        MbrKind::Missing => problems.push("protective MBR missing".into()),
    }

    let primary_sector =
        read_vec_at(file, sector, sector as usize).map_err(|e| MediaError::io(what, e))?;
    let primary = parse_header(&primary_sector);
    let mut primary_entries = None;
    let mut primary_valid = false;
    if let Ok(h) = &primary {
        if h.my_lba != 1 {
            problems.push(format!("primary header claims LBA {}", h.my_lba));
        }
        match read_entries(file, sector, h) {
            Ok(raw) if crc32fast::hash(&raw) == h.entries_crc => {
                primary_valid = h.my_lba == 1;
                primary_entries = Some(raw);
            }
            Ok(_) => problems.push("primary entry array CRC mismatch".into()),
            Err(e) => problems.push(format!("primary entry array unreadable: {e}")),
        }
    } else if let Err(reason) = &primary {
        problems.push(format!("primary header: {reason}"));
    }

    let backup_lba = match &primary {
        Ok(h) => h.alternate_lba,
        Err(_) => total_sectors.saturating_sub(1),
    };
    if backup_lba != total_sectors.saturating_sub(1) {
        problems.push(format!(
            "backup header at LBA {backup_lba}, expected last LBA {}",
            total_sectors.saturating_sub(1)
        ));
    }
    let mut backup_valid = false;
    let mut backup_header = None;
    let mut backup_entries = None;
    if backup_lba < total_sectors {
        let raw = read_vec_at(file, backup_lba * sector, sector as usize)
            .map_err(|e| MediaError::io(what, e))?;
        match parse_header(&raw) {
            Ok(h) => {
                if h.my_lba != backup_lba || h.alternate_lba != 1 {
                    problems.push("backup header LBAs are inconsistent".into());
                }
                match read_entries(file, sector, &h) {
                    Ok(raw) if crc32fast::hash(&raw) == h.entries_crc => {
                        backup_valid = h.my_lba == backup_lba;
                        backup_entries = Some(raw);
                    }
                    Ok(_) => problems.push("backup entry array CRC mismatch".into()),
                    Err(e) => problems.push(format!("backup entry array unreadable: {e}")),
                }
                backup_header = Some(h);
            }
            Err(reason) => problems.push(format!("backup header: {reason}")),
        }
    } else {
        problems.push("backup header lies beyond the end of the image".into());
    }

    let (header, entries) = match (&primary, primary_entries, backup_header, backup_entries) {
        (Ok(h), Some(e), bh, be) => {
            if let (Some(bh), Some(be)) = (bh, be)
                && (bh.disk_guid != h.disk_guid
                    || bh.first_usable != h.first_usable
                    || bh.last_usable != h.last_usable
                    || be != e)
            {
                problems.push("primary and backup tables differ".into());
            }
            (
                Header {
                    my_lba: h.my_lba,
                    alternate_lba: h.alternate_lba,
                    first_usable: h.first_usable,
                    last_usable: h.last_usable,
                    disk_guid: h.disk_guid,
                    entries_lba: h.entries_lba,
                    entry_count: h.entry_count,
                    entry_size: h.entry_size,
                    entries_crc: h.entries_crc,
                },
                e,
            )
        }
        (_, _, Some(bh), Some(be)) => (bh, be),
        _ => return Err(err(format!("no usable header: {}", problems.join("; ")))),
    };

    let partitions = parse_entries(&entries);
    let mut sorted: Vec<&GptPartition> = partitions.iter().collect();
    sorted.sort_by_key(|p| p.first_lba);
    for p in &sorted {
        if p.last_lba < p.first_lba {
            problems.push(format!("partition {} ends before it starts", p.number));
        }
        if p.first_lba < header.first_usable || p.last_lba > header.last_usable {
            problems.push(format!(
                "partition {} lies outside the usable area",
                p.number
            ));
        }
    }
    for pair in sorted.windows(2) {
        if pair[1].first_lba <= pair[0].last_lba {
            problems.push(format!(
                "partitions {} and {} overlap",
                pair[0].number, pair[1].number
            ));
        }
    }
    if header.last_usable >= total_sectors {
        problems.push("last usable LBA beyond the end of the image".into());
    }
    let _ = header.my_lba;
    Ok(Gpt {
        sector_size: sector,
        total_sectors,
        disk_guid: header.disk_guid,
        first_usable_lba: header.first_usable,
        last_usable_lba: header.last_usable,
        alternate_lba: header.alternate_lba,
        entry_count: header.entry_count,
        mbr: mbr_kind,
        primary_valid,
        backup_valid,
        problems,
        partitions,
    })
}

/// Like [`read_gpt`] but any problem is an error.
pub fn read_gpt_strict(file: &File, size: u64, what: &str) -> Result<Gpt> {
    let gpt = read_gpt(file, size, what)?;
    if gpt.sector_size != SECTOR {
        return Err(MediaError::Gpt {
            what: what.into(),
            reason: format!("{}-byte sectors are not supported", gpt.sector_size),
        });
    }
    if !gpt.is_clean() {
        return Err(MediaError::Gpt {
            what: what.into(),
            reason: gpt.problems.join("; "),
        });
    }
    Ok(gpt)
}

fn encode_name(name: &str) -> std::result::Result<[u8; 72], String> {
    let units: Vec<u16> = name.encode_utf16().collect();
    if units.len() > 36 {
        return Err(format!("partition name {name:?} exceeds 36 UTF-16 units"));
    }
    let mut out = [0u8; 72];
    for (i, u) in units.iter().enumerate() {
        out[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    Ok(out)
}

fn entry_bytes(partitions: &[GptPartition]) -> std::result::Result<Vec<u8>, String> {
    let mut raw = vec![0u8; (ENTRY_COUNT * ENTRY_SIZE) as usize];
    for p in partitions {
        if p.number == 0 || p.number > ENTRY_COUNT {
            return Err(format!("partition number {} out of range", p.number));
        }
        let at = (p.number as usize - 1) * ENTRY_SIZE as usize;
        let e = &mut raw[at..at + ENTRY_SIZE as usize];
        if e[0..16].iter().any(|b| *b != 0) {
            return Err(format!("duplicate partition number {}", p.number));
        }
        e[0..16].copy_from_slice(&p.type_guid.0);
        e[16..32].copy_from_slice(&p.unique_guid.0);
        e[32..40].copy_from_slice(&p.first_lba.to_le_bytes());
        e[40..48].copy_from_slice(&p.last_lba.to_le_bytes());
        e[48..56].copy_from_slice(&p.attributes.to_le_bytes());
        e[56..128].copy_from_slice(&encode_name(&p.name)?);
    }
    Ok(raw)
}

#[allow(clippy::too_many_arguments)]
fn header_bytes(
    my_lba: u64,
    alternate_lba: u64,
    first_usable: u64,
    last_usable: u64,
    disk_guid: Guid,
    entries_lba: u64,
    entries_crc: u32,
) -> Vec<u8> {
    let mut h = vec![0u8; SECTOR as usize];
    h[0..8].copy_from_slice(SIGNATURE);
    h[8..12].copy_from_slice(&REVISION.to_le_bytes());
    h[12..16].copy_from_slice(&HEADER_SIZE.to_le_bytes());
    h[24..32].copy_from_slice(&my_lba.to_le_bytes());
    h[32..40].copy_from_slice(&alternate_lba.to_le_bytes());
    h[40..48].copy_from_slice(&first_usable.to_le_bytes());
    h[48..56].copy_from_slice(&last_usable.to_le_bytes());
    h[56..72].copy_from_slice(&disk_guid.0);
    h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    h[80..84].copy_from_slice(&ENTRY_COUNT.to_le_bytes());
    h[84..88].copy_from_slice(&ENTRY_SIZE.to_le_bytes());
    h[88..92].copy_from_slice(&entries_crc.to_le_bytes());
    let crc = crc32fast::hash(&h[..HEADER_SIZE as usize]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    h
}

/// Replace the partition entries of an existing, clean 512-byte-sector GPT
/// in place. The MBR, both headers' geometry (usable range, entry array
/// location, disk GUID, reserved bytes) and every byte outside the two entry
/// arrays and two headers are preserved. The backup copy is written first,
/// then the primary, so an interruption leaves at least one consistent copy
/// describing either the old or the new table.
pub fn rewrite_entries(
    file: &File,
    size: u64,
    partitions: &[GptPartition],
    what: &str,
) -> Result<()> {
    let err = |reason: String| MediaError::Gpt {
        what: what.to_string(),
        reason,
    };
    let current = read_gpt_strict(file, size, what)?;
    let primary_raw =
        read_vec_at(file, SECTOR, SECTOR as usize).map_err(|e| MediaError::io(what, e))?;
    let primary = parse_header(&primary_raw).map_err(&err)?;
    let backup_raw = read_vec_at(file, primary.alternate_lba * SECTOR, SECTOR as usize)
        .map_err(|e| MediaError::io(what, e))?;
    let backup = parse_header(&backup_raw).map_err(&err)?;
    if primary.entry_count != ENTRY_COUNT || backup.entry_count != ENTRY_COUNT {
        return Err(err(format!(
            "entry arrays with {} slots are not supported for in-place edits",
            primary.entry_count
        )));
    }
    check_partitions(
        primary.first_usable,
        primary.last_usable,
        current.disk_guid,
        partitions,
    )
    .map_err(&err)?;
    let entries = entry_bytes(partitions).map_err(&err)?;
    let crc = crc32fast::hash(&entries);
    let patch = |mut header: Vec<u8>| {
        header[88..92].copy_from_slice(&crc.to_le_bytes());
        header[16..20].fill(0);
        let size = le32(&header, 12) as usize;
        let header_crc = crc32fast::hash(&header[..size]);
        header[16..20].copy_from_slice(&header_crc.to_le_bytes());
        header
    };
    let io = |e| MediaError::io(what, e);
    write_at(file, backup.entries_lba * SECTOR, &entries).map_err(io)?;
    write_at(file, primary.alternate_lba * SECTOR, &patch(backup_raw)).map_err(io)?;
    file.sync_data().map_err(io)?;
    write_at(file, primary.entries_lba * SECTOR, &entries).map_err(io)?;
    write_at(file, SECTOR, &patch(primary_raw)).map_err(io)?;
    file.sync_data().map_err(io)?;
    Ok(())
}

/// Range, overlap and GUID-uniqueness checks shared by every table writer.
fn check_partitions(
    first_usable: u64,
    last_usable: u64,
    disk_guid: Guid,
    partitions: &[GptPartition],
) -> std::result::Result<(), String> {
    let mut guids = std::collections::BTreeSet::new();
    guids.insert(disk_guid);
    for p in partitions {
        if p.first_lba < first_usable || p.last_lba > last_usable || p.last_lba < p.first_lba {
            return Err(format!("partition {} outside usable area", p.number));
        }
        if p.type_guid.is_zero() || p.unique_guid.is_zero() {
            return Err(format!("partition {} has a zero GUID", p.number));
        }
        if !guids.insert(p.unique_guid) {
            return Err(format!(
                "partition {} reuses GUID {}",
                p.number, p.unique_guid
            ));
        }
    }
    let mut sorted: Vec<&GptPartition> = partitions.iter().collect();
    sorted.sort_by_key(|p| p.first_lba);
    for pair in sorted.windows(2) {
        if pair[1].first_lba <= pair[0].last_lba {
            return Err(format!(
                "partitions {} and {} overlap",
                pair[0].number, pair[1].number
            ));
        }
    }
    Ok(())
}

/// The usable LBA range for a disk of `total_sectors` 512-byte sectors.
pub fn usable_range(total_sectors: u64) -> (u64, u64) {
    (2 + ENTRY_SECTORS, total_sectors - 2 - ENTRY_SECTORS)
}

/// Write a protective MBR and both GPT copies. Partition contents are not
/// touched. `file` must already be `total_sectors * 512` bytes long.
pub fn write_gpt(
    file: &File,
    total_sectors: u64,
    disk_guid: Guid,
    partitions: &[GptPartition],
) -> Result<()> {
    let layout = |reason: String| MediaError::Layout(reason);
    if total_sectors < 2 * (2 + ENTRY_SECTORS) + 1 {
        return Err(layout("disk too small for a GPT".into()));
    }
    let (first_usable, last_usable) = usable_range(total_sectors);
    check_partitions(first_usable, last_usable, disk_guid, partitions).map_err(layout)?;
    let entries = entry_bytes(partitions).map_err(layout)?;
    let entries_crc = crc32fast::hash(&entries);
    let last_lba = total_sectors - 1;
    let backup_entries_lba = last_lba - ENTRY_SECTORS;

    let mut mbr = vec![0u8; SECTOR as usize];
    let pe = &mut mbr[446..462];
    pe[0] = 0x00;
    pe[1..4].copy_from_slice(&[0x00, 0x02, 0x00]);
    pe[4] = 0xEE;
    pe[5..8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    pe[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_sectors = u32::try_from(total_sectors - 1).unwrap_or(u32::MAX);
    pe[12..16].copy_from_slice(&mbr_sectors.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    let io = |e| MediaError::io("GPT output", e);
    write_at(file, 0, &mbr).map_err(io)?;
    let primary = header_bytes(
        1,
        last_lba,
        first_usable,
        last_usable,
        disk_guid,
        2,
        entries_crc,
    );
    write_at(file, SECTOR, &primary).map_err(io)?;
    write_at(file, 2 * SECTOR, &entries).map_err(io)?;
    write_at(file, backup_entries_lba * SECTOR, &entries).map_err(io)?;
    let backup = header_bytes(
        last_lba,
        1,
        first_usable,
        last_usable,
        disk_guid,
        backup_entries_lba,
        entries_crc,
    );
    write_at(file, last_lba * SECTOR, &backup).map_err(io)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_text_round_trip_is_mixed_endian() {
        let g: Guid = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
            .parse()
            .expect("parse");
        assert_eq!(
            g.0,
            [
                0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
                0xC9, 0x3B
            ]
        );
        assert_eq!(g.to_string(), "C12A7328-F81F-11D2-BA4B-00A0C93EC93B");
        assert!("C12A7328F81F11D2BA4B00A0C93EC93B".parse::<Guid>().is_err());
    }

    #[test]
    fn derived_guids_are_stable_v4_layout() {
        let a = Guid::derive("esp", &[b"x"]);
        let b = Guid::derive("esp", &[b"x"]);
        let c = Guid::derive("esp", &[b"y"]);
        assert_eq!(a, b);
        assert_ne!(a, c);
        let t = a.text_order();
        assert_eq!(t[6] >> 4, 4);
        assert_eq!(t[8] >> 6, 2);
    }

    fn part(number: u32, first: u64, last: u64, label: &str) -> GptPartition {
        GptPartition {
            number,
            type_guid: types::linux_generic(),
            unique_guid: Guid::derive(label, &[]),
            first_lba: first,
            last_lba: last,
            attributes: ATTR_READ_ONLY,
            name: label.into(),
        }
    }

    #[test]
    fn write_then_read_round_trips() {
        let file = crate::scratch::file();
        let sectors = 8 * 2048;
        file.set_len(sectors * SECTOR).expect("len");
        let parts = vec![part(1, 2048, 4095, "one"), part(2, 4096, 8191, "two")];
        write_gpt(&file, sectors, Guid::derive("disk", &[]), &parts).expect("write");
        let gpt = read_gpt_strict(&file, sectors * SECTOR, "test").expect("read");
        assert_eq!(gpt.partitions, parts);
        assert!(gpt.primary_valid && gpt.backup_valid);
        assert_eq!(gpt.mbr, MbrKind::Protective);
    }

    #[test]
    fn in_place_rewrite_preserves_mbr_and_geometry() {
        let file = crate::scratch::file();
        let sectors = 8 * 2048;
        file.set_len(sectors * SECTOR).expect("len");
        let parts = vec![part(1, 2048, 4095, "one")];
        write_gpt(&file, sectors, Guid::derive("disk", &[]), &parts).expect("write");
        // Boot code and a disk signature that a generic writer would drop.
        write_at(&file, 0, b"BOOTCODE").expect("poke");
        write_at(&file, 440, &[1, 2, 3, 4]).expect("poke");
        let before = read_vec_at(&file, 0, 512).expect("mbr");
        let gpt = read_gpt_strict(&file, sectors * SECTOR, "t").expect("read");
        assert_eq!(gpt.free_extents(), vec![(34, 2047), (4096, sectors - 34)]);
        assert_eq!(gpt.next_free_number(), Some(2));

        let mut more = parts.clone();
        more.push(part(2, 4096, 6143, "two"));
        rewrite_entries(&file, sectors * SECTOR, &more, "t").expect("rewrite");
        assert_eq!(read_vec_at(&file, 0, 512).expect("mbr"), before);
        let after = read_gpt_strict(&file, sectors * SECTOR, "t").expect("read");
        assert_eq!(after.partitions, more);
        assert_eq!(after.disk_guid, gpt.disk_guid);
        assert_eq!(after.first_usable_lba, gpt.first_usable_lba);

        let mut overlapping = more.clone();
        overlapping.push(part(3, 6000, 7000, "bad"));
        assert!(rewrite_entries(&file, sectors * SECTOR, &overlapping, "t").is_err());
        assert_eq!(
            read_gpt_strict(&file, sectors * SECTOR, "t")
                .expect("read")
                .partitions,
            more
        );
    }

    #[test]
    fn corruption_is_reported() {
        let file = crate::scratch::file();
        let sectors = 8 * 2048;
        file.set_len(sectors * SECTOR).expect("len");
        write_gpt(
            &file,
            sectors,
            Guid::derive("disk", &[]),
            &[part(1, 2048, 4095, "a")],
        )
        .expect("write");
        // Flip one byte of the primary entry array.
        write_at(&file, 2 * SECTOR + 60, &[0x41]).expect("poke");
        let gpt = read_gpt(&file, sectors * SECTOR, "test").expect("backup still usable");
        assert!(!gpt.primary_valid);
        assert!(gpt.backup_valid);
        assert!(read_gpt_strict(&file, sectors * SECTOR, "test").is_err());
    }

    #[test]
    fn overlaps_and_duplicate_guids_are_refused() {
        let file = crate::scratch::file();
        let sectors = 8 * 2048;
        file.set_len(sectors * SECTOR).expect("len");
        let overlap = vec![part(1, 2048, 4096, "a"), part(2, 4096, 8191, "b")];
        assert!(write_gpt(&file, sectors, Guid::derive("d", &[]), &overlap).is_err());
        let dup = vec![part(1, 2048, 4095, "a"), part(2, 4096, 8191, "a")];
        assert!(write_gpt(&file, sectors, Guid::derive("d", &[]), &dup).is_err());
    }
}
