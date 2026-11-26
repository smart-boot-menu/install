//! Identify partition contents from on-disk signatures.
//!
//! Only the first 68 KiB of a partition are read. Signatures are checked in
//! an order that avoids known look-alikes: BitLocker and NTFS volumes carry
//! a FAT-style boot sector, so they are tested before FAT.

use std::fs::File;

use serde::{Deserialize, Serialize};

use sbm_media::io::read_vec_at;

const PROBE_BYTES: u64 = 0x11000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Content {
    Fat { variant: String },
    Bitlocker,
    Luks { version: u16 },
    Apfs,
    HfsPlus,
    Ntfs,
    Ext,
    Btrfs,
    Erofs,
    Verity,
    Swap,
    Zeroed,
    Unknown,
}

impl Content {
    pub fn is_encrypted(&self) -> bool {
        matches!(self, Content::Bitlocker | Content::Luks { .. })
    }

    pub fn is_apple(&self) -> bool {
        matches!(self, Content::Apfs | Content::HfsPlus)
    }
}

fn le16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Classify the bytes at the start of a partition.
pub fn classify(head: &[u8]) -> Content {
    let has =
        |at: usize, sig: &[u8]| head.len() >= at + sig.len() && &head[at..at + sig.len()] == sig;
    if has(3, b"-FVE-FS-") {
        return Content::Bitlocker;
    }
    if has(0, b"LUKS\xba\xbe") && head.len() >= 8 {
        return Content::Luks {
            version: u16::from_be_bytes([head[6], head[7]]),
        };
    }
    if has(3, b"NTFS    ") {
        return Content::Ntfs;
    }
    if has(32, b"NXSB") {
        return Content::Apfs;
    }
    if has(1024, b"H+") || has(1024, b"HX") {
        return Content::HfsPlus;
    }
    if has(0, b"verity\0\0") {
        return Content::Verity;
    }
    if head.len() >= 1028 && le32(head, 1024) == sbm_media::erofs::MAGIC {
        return Content::Erofs;
    }
    if head.len() >= 1024 + 58 && le16(head, 1024 + 56) == 0xEF53 {
        return Content::Ext;
    }
    if has(0x10040, b"_BHRfS_M") {
        return Content::Btrfs;
    }
    if has(4086, b"SWAPSPACE2") {
        return Content::Swap;
    }
    if has(510, &[0x55, 0xAA]) {
        if has(82, b"FAT32   ") {
            return Content::Fat {
                variant: "FAT32".into(),
            };
        }
        for v in [&b"FAT16   "[..], b"FAT12   ", b"FAT     "] {
            if has(54, v) {
                return Content::Fat {
                    variant: String::from_utf8_lossy(v).trim().to_string(),
                };
            }
        }
    }
    if head.iter().all(|b| *b == 0) {
        return Content::Zeroed;
    }
    Content::Unknown
}

/// Read the head of a partition and classify it.
pub fn detect(file: &File, offset: u64, len: u64) -> std::io::Result<Content> {
    let n = len.min(PROBE_BYTES) as usize;
    let head = read_vec_at(file, offset, n)?;
    Ok(classify(&head))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(at: usize, sig: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; PROBE_BYTES as usize];
        b[at..at + sig.len()].copy_from_slice(sig);
        b
    }

    #[test]
    fn signatures() {
        let mut bitlocker = with(3, b"-FVE-FS-");
        bitlocker[510] = 0x55;
        bitlocker[511] = 0xAA;
        assert_eq!(classify(&bitlocker), Content::Bitlocker);
        assert_eq!(
            classify(&with(0, b"LUKS\xba\xbe\x00\x02")),
            Content::Luks { version: 2 }
        );
        assert_eq!(classify(&with(3, b"NTFS    ")), Content::Ntfs);
        assert_eq!(classify(&with(32, b"NXSB")), Content::Apfs);
        assert_eq!(classify(&with(1024, b"H+")), Content::HfsPlus);
        assert_eq!(classify(&with(1024 + 56, &[0x53, 0xEF])), Content::Ext);
        assert_eq!(classify(&with(0x10040, b"_BHRfS_M")), Content::Btrfs);
        assert_eq!(classify(&with(0, b"verity\0\0")), Content::Verity);
        assert_eq!(classify(&with(4086, b"SWAPSPACE2")), Content::Swap);
        let mut fat = with(82, b"FAT32   ");
        fat[510] = 0x55;
        fat[511] = 0xAA;
        assert_eq!(
            classify(&fat),
            Content::Fat {
                variant: "FAT32".into()
            }
        );
        assert_eq!(classify(&vec![0u8; 4096]), Content::Zeroed);
        assert_eq!(classify(&with(7, b"x")), Content::Unknown);
        assert!(Content::Bitlocker.is_encrypted());
        assert!(Content::Apfs.is_apple());
    }
}
