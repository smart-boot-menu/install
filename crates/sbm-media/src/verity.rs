//! dm-verity hash-device format 1, as written by `veritysetup format` and
//! `systemd-repart Verity=hash`.
//!
//! The packer never trusts a root hash it has not recomputed. [`verify`]
//! rebuilds the whole Merkle tree from the data partition, compares every
//! stored hash block and returns the root, so a swapped or bit-flipped data
//! partition, hash partition or superblock is caught before assembly.

use std::fs::File;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{MediaError, Result};
use crate::io::{read_at, read_vec_at};

pub const SUPERBLOCK_SIZE: usize = 512;
const SIGNATURE: &[u8; 8] = b"verity\0\0";
const MAX_LEVELS: usize = 63;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Superblock {
    pub version: u32,
    pub hash_type: u32,
    pub uuid: String,
    pub algorithm: String,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub data_blocks: u64,
    pub salt: String,
}

impl Superblock {
    pub fn salt_bytes(&self) -> Vec<u8> {
        hex::decode(&self.salt).unwrap_or_default()
    }

    pub fn data_bytes(&self) -> u64 {
        self.data_blocks * u64::from(self.data_block_size)
    }
}

fn verr(what: &str, reason: impl Into<String>) -> MediaError {
    MediaError::Verity {
        what: what.into(),
        reason: reason.into(),
    }
}

pub fn parse_superblock(raw: &[u8], what: &str) -> Result<Superblock> {
    if raw.len() < SUPERBLOCK_SIZE || &raw[0..8] != SIGNATURE {
        return Err(verr(what, "no verity superblock"));
    }
    let u32_at = |at: usize| u32::from_le_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let version = u32_at(8);
    let hash_type = u32_at(12);
    if version != 1 {
        return Err(verr(what, format!("superblock version {version}")));
    }
    if hash_type != 1 {
        return Err(verr(what, format!("hash type {hash_type} (only format 1)")));
    }
    let uuid = &raw[16..32];
    let algorithm = String::from_utf8_lossy(&raw[32..64])
        .trim_end_matches('\0')
        .to_string();
    if algorithm != "sha256" {
        return Err(verr(what, format!("algorithm {algorithm:?} (only sha256)")));
    }
    let data_block_size = u32_at(64);
    let hash_block_size = u32_at(68);
    for size in [data_block_size, hash_block_size] {
        if !(512..=65536).contains(&size) || !size.is_power_of_two() {
            return Err(verr(what, format!("unsupported block size {size}")));
        }
    }
    let mut blocks = [0u8; 8];
    blocks.copy_from_slice(&raw[72..80]);
    let data_blocks = u64::from_le_bytes(blocks);
    if data_blocks == 0 {
        return Err(verr(what, "zero data blocks"));
    }
    let salt_size = u16::from_le_bytes([raw[80], raw[81]]) as usize;
    if salt_size > 256 {
        return Err(verr(what, format!("salt size {salt_size}")));
    }
    let salt = hex::encode(&raw[88..88 + salt_size]);
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&uuid[0..4]),
        hex::encode(&uuid[4..6]),
        hex::encode(&uuid[6..8]),
        hex::encode(&uuid[8..10]),
        hex::encode(&uuid[10..16])
    );
    Ok(Superblock {
        version,
        hash_type,
        uuid,
        algorithm,
        data_block_size,
        hash_block_size,
        data_blocks,
        salt,
    })
}

pub fn superblock_bytes(sb: &Superblock) -> Vec<u8> {
    let mut raw = vec![0u8; SUPERBLOCK_SIZE];
    raw[0..8].copy_from_slice(SIGNATURE);
    raw[8..12].copy_from_slice(&sb.version.to_le_bytes());
    raw[12..16].copy_from_slice(&sb.hash_type.to_le_bytes());
    let uuid = hex::decode(sb.uuid.replace('-', "")).unwrap_or_else(|_| vec![0; 16]);
    raw[16..32].copy_from_slice(&uuid[..16]);
    raw[32..32 + sb.algorithm.len()].copy_from_slice(sb.algorithm.as_bytes());
    raw[64..68].copy_from_slice(&sb.data_block_size.to_le_bytes());
    raw[68..72].copy_from_slice(&sb.hash_block_size.to_le_bytes());
    raw[72..80].copy_from_slice(&sb.data_blocks.to_le_bytes());
    let salt = sb.salt_bytes();
    raw[80..82].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    raw[88..88 + salt.len()].copy_from_slice(&salt);
    raw
}

/// Position and size (in hash blocks) of every tree level, top level first
/// on disk, following cryptsetup's `hash_levels()`.
fn levels(sb: &Superblock) -> Result<Vec<(u64, u64)>> {
    let per_block = u64::from(sb.hash_block_size) / 32;
    let bits = per_block.trailing_zeros();
    let mut count = 0usize;
    while (bits as usize * count) < 64 && ((sb.data_blocks - 1) >> (bits as usize * count)) != 0 {
        count += 1;
    }
    if count > MAX_LEVELS {
        return Err(verr("tree", "too many levels"));
    }
    // Block 0 of the hash device holds the superblock.
    let mut position = SUPERBLOCK_SIZE.div_ceil(sb.hash_block_size as usize) as u64;
    let mut out = vec![(0u64, 0u64); count];
    for i in (0..count).rev() {
        let shift = (i as u32 + 1) * bits;
        let size = if shift >= 64 {
            1
        } else {
            (sb.data_blocks + (1u64 << shift) - 1) >> shift
        };
        out[i] = (position, size);
        position += size;
    }
    Ok(out)
}

/// Bytes of the hash device used by superblock and tree.
pub fn hash_device_len(sb: &Superblock) -> Result<u64> {
    let lv = levels(sb)?;
    let start = SUPERBLOCK_SIZE.div_ceil(sb.hash_block_size as usize) as u64;
    let blocks: u64 = lv.iter().map(|(_, size)| size).sum();
    Ok((start + blocks) * u64::from(sb.hash_block_size))
}

fn salted(salt: &[u8], block: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(salt);
    h.update(block);
    h.finalize().into()
}

/// Hash a sequence of blocks into packed hash blocks.
fn hash_level(
    salt: &[u8],
    hash_block_size: usize,
    count: u64,
    mut next_block: impl FnMut(u64, &mut [u8]) -> std::io::Result<()>,
    block_size: usize,
) -> std::io::Result<Vec<u8>> {
    let per_block = hash_block_size / 32;
    let out_blocks = count.div_ceil(per_block as u64) as usize;
    let mut out = vec![0u8; out_blocks * hash_block_size];
    let mut buf = vec![0u8; block_size];
    for i in 0..count {
        next_block(i, &mut buf)?;
        let digest = salted(salt, &buf);
        let block = i as usize / per_block;
        let slot = i as usize % per_block;
        let at = block * hash_block_size + slot * 32;
        out[at..at + 32].copy_from_slice(&digest);
    }
    Ok(out)
}

/// Compute the tree for `data_blocks` blocks of `data` starting at
/// `data_offset`. Returns the levels (bottom level first) and the root hash.
fn compute_tree(
    data: &File,
    data_offset: u64,
    sb: &Superblock,
) -> std::io::Result<(Vec<Vec<u8>>, [u8; 32])> {
    let salt = sb.salt_bytes();
    let dbs = sb.data_block_size as usize;
    let hbs = sb.hash_block_size as usize;
    let level_count = levels(sb).map(|l| l.len()).unwrap_or(0);
    if level_count == 0 {
        let mut block = vec![0u8; dbs];
        read_at(data, data_offset, &mut block)?;
        return Ok((Vec::new(), salted(&salt, &block)));
    }
    // Level 0 streams the data partition in 1 MiB reads.
    let per_read = (1024 * 1024 / dbs).max(1) as u64;
    let mut chunk = vec![0u8; per_read as usize * dbs];
    let mut chunk_start = u64::MAX;
    let total = sb.data_blocks;
    let level0 = hash_level(
        &salt,
        hbs,
        total,
        |i, buf| {
            let base = i - i % per_read;
            if base != chunk_start {
                let n = (total - base).min(per_read) as usize;
                read_at(data, data_offset + base * dbs as u64, &mut chunk[..n * dbs])?;
                chunk_start = base;
            }
            let at = (i - base) as usize * dbs;
            buf.copy_from_slice(&chunk[at..at + dbs]);
            Ok(())
        },
        dbs,
    )?;
    let mut built = vec![level0];
    while built.len() < level_count {
        let below = built.last().map(|v| v.as_slice()).unwrap_or_default();
        let count = (below.len() / hbs) as u64;
        let next = hash_level(
            &salt,
            hbs,
            count,
            |i, buf| {
                let at = i as usize * hbs;
                buf.copy_from_slice(&below[at..at + hbs]);
                Ok(())
            },
            hbs,
        )?;
        built.push(next);
    }
    let top = built.last().map(|v| v.as_slice()).unwrap_or_default();
    let root = salted(&salt, &top[..hbs]);
    Ok((built, root))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerityReport {
    pub superblock: Superblock,
    pub root_hash: String,
    pub data_bytes: u64,
    pub hash_bytes_used: u64,
}

/// Recompute the tree over the data range and compare it with the stored
/// hash device. `data_len` and `hash_len` bound the two partitions.
pub fn verify(
    data: &File,
    data_offset: u64,
    data_len: u64,
    hash: &File,
    hash_offset: u64,
    hash_len: u64,
    what: &str,
) -> Result<VerityReport> {
    let io = |e| MediaError::io(what, e);
    if hash_len < SUPERBLOCK_SIZE as u64 {
        return Err(verr(what, "hash partition smaller than a superblock"));
    }
    let raw = read_vec_at(hash, hash_offset, SUPERBLOCK_SIZE).map_err(io)?;
    let sb = parse_superblock(&raw, what)?;
    if sb.data_bytes() > data_len {
        return Err(verr(
            what,
            format!(
                "superblock covers {} bytes but the data partition holds {data_len}",
                sb.data_bytes()
            ),
        ));
    }
    let used = hash_device_len(&sb)?;
    if used > hash_len {
        return Err(verr(what, "hash tree larger than the hash partition"));
    }
    let lv = levels(&sb)?;
    let (built, root) = compute_tree(data, data_offset, &sb).map_err(io)?;
    let hbs = u64::from(sb.hash_block_size);
    for (index, (position, size)) in lv.iter().enumerate() {
        let stored =
            read_vec_at(hash, hash_offset + position * hbs, (size * hbs) as usize).map_err(io)?;
        if stored != built[index] {
            return Err(verr(
                what,
                format!("stored hash tree level {index} does not match the data partition"),
            ));
        }
    }
    Ok(VerityReport {
        root_hash: hex::encode(root),
        data_bytes: sb.data_bytes(),
        hash_bytes_used: used,
        superblock: sb,
    })
}

/// Build a complete hash device (superblock plus tree) for fixtures.
pub fn build_hash_device(
    data: &File,
    data_offset: u64,
    sb: &Superblock,
) -> Result<(Vec<u8>, String)> {
    let io = |e| MediaError::io("verity fixture", e);
    let lv = levels(sb)?;
    let (built, root) = compute_tree(data, data_offset, sb).map_err(io)?;
    let hbs = sb.hash_block_size as usize;
    let mut out = vec![0u8; hash_device_len(sb)? as usize];
    out[..SUPERBLOCK_SIZE].copy_from_slice(&superblock_bytes(sb));
    for (index, (position, _)) in lv.iter().enumerate() {
        let at = *position as usize * hbs;
        out[at..at + built[index].len()].copy_from_slice(&built[index]);
    }
    Ok((out, hex::encode(root)))
}

/// Partition UUIDs systemd-repart derives from a root hash: the first 128
/// bits name the data partition and the last 128 bits the hash partition.
pub fn partuuids_from_roothash(roothash: &str) -> Option<(crate::gpt::Guid, crate::gpt::Guid)> {
    let raw = hex::decode(roothash).ok()?;
    if raw.len() != 32 {
        return None;
    }
    let mut first = [0u8; 16];
    let mut last = [0u8; 16];
    first.copy_from_slice(&raw[..16]);
    last.copy_from_slice(&raw[16..]);
    Some((
        crate::gpt::Guid::from_text_order(first),
        crate::gpt::Guid::from_text_order(last),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::io::write_at;

    fn sb(blocks: u64) -> Superblock {
        Superblock {
            version: 1,
            hash_type: 1,
            uuid: "00112233-4455-6677-8899-aabbccddeeff".into(),
            algorithm: "sha256".into(),
            data_block_size: 4096,
            hash_block_size: 4096,
            data_blocks: blocks,
            salt: "5a".repeat(32),
        }
    }

    #[test]
    fn level_layout_matches_cryptsetup() {
        // 1 block: no tree, root is the hash of the single block.
        assert!(levels(&sb(1)).expect("levels").is_empty());
        // 128 blocks fit in one hash block: one level.
        assert_eq!(levels(&sb(128)).expect("levels"), vec![(1, 1)]);
        // 129 blocks: two level-0 blocks plus a top block stored first.
        assert_eq!(levels(&sb(129)).expect("levels"), vec![(2, 2), (1, 1)]);
        assert_eq!(hash_device_len(&sb(129)).expect("len"), 4 * 4096);
    }

    #[test]
    fn superblock_round_trips() {
        let s = sb(10);
        assert_eq!(
            parse_superblock(&superblock_bytes(&s), "x").expect("parse"),
            s
        );
    }

    #[test]
    fn tamper_is_detected() {
        let data = crate::scratch::file();
        let blocks = 300u64;
        let mut content = vec![0u8; blocks as usize * 4096];
        for (i, b) in content.iter_mut().enumerate() {
            *b = (i * 7 % 251) as u8;
        }
        write_at(&data, 0, &content).expect("write");
        let s = sb(blocks);
        let (device, root) = build_hash_device(&data, 0, &s).expect("build");
        let hash = crate::scratch::file();
        write_at(&hash, 0, &device).expect("write");
        let len = device.len() as u64;
        let report = verify(&data, 0, blocks * 4096, &hash, 0, len, "t").expect("verify");
        assert_eq!(report.root_hash, root);

        write_at(&data, 5 * 4096 + 17, &[0xff]).expect("poke");
        assert!(verify(&data, 0, blocks * 4096, &hash, 0, len, "t").is_err());
    }

    #[test]
    fn partuuids_split_the_roothash() {
        let root = "00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f";
        let (data, hash) = partuuids_from_roothash(root).expect("split");
        assert_eq!(data.to_string(), "00112233-4455-6677-8899-AABBCCDDEEFF");
        assert_eq!(hash.to_string(), "10213243-5465-7687-98A9-BACBDCEDFE0F");
    }
}
