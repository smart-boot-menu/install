//! Just enough of the EROFS on-disk superblock to prove that a root data
//! partition holds an EROFS filesystem that fits inside it.

use std::fs::File;

use serde::Serialize;

use crate::error::{MediaError, Result};
use crate::io::read_vec_at;

pub const SUPERBLOCK_OFFSET: u64 = 1024;
pub const MAGIC: u32 = 0xE0F5_E1E2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErofsInfo {
    pub block_size: u32,
    pub blocks: u32,
    pub filesystem_bytes: u64,
    pub uuid: String,
    pub volume_name: String,
}

pub fn parse_superblock(raw: &[u8], what: &str) -> Result<ErofsInfo> {
    let err = |reason: String| MediaError::input(what, reason);
    if raw.len() < 0x50 {
        return Err(err("truncated EROFS superblock".into()));
    }
    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != MAGIC {
        return Err(err(format!(
            "no EROFS magic at offset 1024 (found {magic:#010x})"
        )));
    }
    let bits = raw[0x0c];
    if !(9..=16).contains(&bits) {
        return Err(err(format!("EROFS block size 2^{bits} unsupported")));
    }
    let blocks = u32::from_le_bytes([raw[0x24], raw[0x25], raw[0x26], raw[0x27]]);
    let uuid = &raw[0x30..0x40];
    let volume_name = String::from_utf8_lossy(&raw[0x40..0x50])
        .trim_end_matches('\0')
        .to_string();
    Ok(ErofsInfo {
        block_size: 1 << bits,
        blocks,
        filesystem_bytes: u64::from(blocks) << bits,
        uuid: hex::encode(uuid),
        volume_name,
    })
}

pub fn inspect(file: &File, offset: u64, partition_len: u64, what: &str) -> Result<ErofsInfo> {
    let raw =
        read_vec_at(file, offset + SUPERBLOCK_OFFSET, 0x80).map_err(|e| MediaError::io(what, e))?;
    let info = parse_superblock(&raw, what)?;
    if info.filesystem_bytes > partition_len {
        return Err(MediaError::input(
            what,
            format!(
                "EROFS claims {} bytes in a {partition_len}-byte partition",
                info.filesystem_bytes
            ),
        ));
    }
    Ok(info)
}

/// A superblock-only EROFS image for fixtures. It carries the magic and a
/// volume name; it is not mountable and is never presented as a real root.
pub fn fixture_superblock(blocks: u32, volume_name: &str) -> Vec<u8> {
    let mut raw = vec![0u8; 0x80];
    raw[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    raw[0x0c] = 12;
    raw[0x24..0x28].copy_from_slice(&blocks.to_le_bytes());
    let name = volume_name.as_bytes();
    let n = name.len().min(16);
    raw[0x40..0x40 + n].copy_from_slice(&name[..n]);
    raw
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_and_bounds_are_checked() {
        let raw = fixture_superblock(4, "FIXTURE");
        let info = parse_superblock(&raw, "x").expect("parse");
        assert_eq!(info.filesystem_bytes, 4 * 4096);
        assert_eq!(info.volume_name, "FIXTURE");
        assert!(parse_superblock(&[0u8; 0x80], "x").is_err());
    }
}
