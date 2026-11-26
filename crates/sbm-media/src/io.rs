//! Small positioned-I/O and hashing helpers over `std::fs::File`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use sha2::{Digest, Sha256};

pub const MIB: u64 = 1024 * 1024;
const CHUNK: usize = 1024 * 1024;

pub fn read_at(file: &File, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
    let mut handle = file;
    handle.seek(SeekFrom::Start(offset))?;
    handle.read_exact(buf)
}

pub fn read_vec_at(file: &File, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    read_at(file, offset, &mut buf)?;
    Ok(buf)
}

pub fn write_at(file: &File, offset: u64, buf: &[u8]) -> std::io::Result<()> {
    let mut handle = file;
    handle.seek(SeekFrom::Start(offset))?;
    handle.write_all(buf)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// SHA-256 of `len` bytes starting at `offset`.
pub fn sha256_range(file: &File, offset: u64, len: u64) -> std::io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < len {
        let take = (len - done).min(CHUNK as u64) as usize;
        read_at(file, offset + done, &mut buf[..take])?;
        hasher.update(&buf[..take]);
        done += take as u64;
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn sha256_file(file: &File) -> std::io::Result<String> {
    let len = file.metadata()?.len();
    sha256_range(file, 0, len)
}

/// Copy `len` bytes between files. All-zero chunks are skipped because the
/// destination is created with `set_len` and therefore already reads as
/// zeros; this keeps raw images sparse on filesystems that support it.
pub fn copy_range(
    src: &File,
    src_offset: u64,
    dst: &File,
    dst_offset: u64,
    len: u64,
) -> std::io::Result<()> {
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < len {
        let take = (len - done).min(CHUNK as u64) as usize;
        read_at(src, src_offset + done, &mut buf[..take])?;
        if buf[..take].iter().any(|b| *b != 0) {
            write_at(dst, dst_offset + done, &buf[..take])?;
        }
        done += take as u64;
    }
    Ok(())
}

pub fn is_zero_range(file: &File, offset: u64, len: u64) -> std::io::Result<bool> {
    let mut buf = vec![0u8; CHUNK];
    let mut done = 0u64;
    while done < len {
        let take = (len - done).min(CHUNK as u64) as usize;
        read_at(file, offset + done, &mut buf[..take])?;
        if buf[..take].iter().any(|b| *b != 0) {
            return Ok(false);
        }
        done += take as u64;
    }
    Ok(true)
}

pub fn align_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
}

/// A bounded window into a file, used to hand one partition to a filesystem
/// library without giving it access to the rest of the disk image.
#[derive(Debug)]
pub struct Slice<'a> {
    file: &'a File,
    start: u64,
    len: u64,
    pos: u64,
    writable: bool,
}

impl<'a> Slice<'a> {
    pub fn read_only(file: &'a File, start: u64, len: u64) -> Self {
        Slice {
            file,
            start,
            len,
            pos: 0,
            writable: false,
        }
    }

    pub fn writable(file: &'a File, start: u64, len: u64) -> Self {
        Slice {
            file,
            start,
            len,
            pos: 0,
            writable: true,
        }
    }
}

impl Read for Slice<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let take = (buf.len() as u64).min(self.len - self.pos) as usize;
        read_at(self.file, self.start + self.pos, &mut buf[..take])?;
        self.pos += take as u64;
        Ok(take)
    }
}

impl Write for Slice<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !self.writable {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "read-only partition view",
            ));
        }
        if self.pos >= self.len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write past the end of the partition",
            ));
        }
        let take = (buf.len() as u64).min(self.len - self.pos) as usize;
        write_at(self.file, self.start + self.pos, &buf[..take])?;
        self.pos += take as u64;
        Ok(take)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Seek for Slice<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
            SeekFrom::Current(n) => self.pos.checked_add_signed(n),
        };
        match next {
            Some(n) if n <= self.len => {
                self.pos = n;
                Ok(n)
            }
            _ => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "seek outside the partition",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_is_bounded() {
        let mut file = crate::scratch::file();
        file.write_all(&[1u8; 64]).expect("write");
        let mut slice = Slice::writable(&file, 16, 16);
        assert!(slice.seek(SeekFrom::Start(17)).is_err());
        slice.seek(SeekFrom::Start(8)).expect("seek");
        assert_eq!(slice.write(&[2u8; 32]).expect("write"), 8);
        assert!(slice.write(&[2u8; 1]).is_err());
        let mut all = vec![0u8; 64];
        read_at(&file, 0, &mut all).expect("read");
        assert!(all[..24].iter().all(|b| *b == 1));
        assert!(all[24..32].iter().all(|b| *b == 2));
        assert!(all[32..].iter().all(|b| *b == 1));
        let mut ro = Slice::read_only(&file, 0, 64);
        assert!(ro.write(&[0]).is_err());
    }
}
