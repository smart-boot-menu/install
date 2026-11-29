//! High-speed streaming image flasher with in-flight SHA-256, read-back verification,
//! and verified ESP bundle overlay (`EFI/SBM/bundle.json` + `EFI/SBM/logos/`).
//!
//! Writes `.raw.zst` (decompressed on the fly) or `.raw` directly to `/dev/rdiskN`
//! (or a regular target file in simulation/test mode) using 4 MiB sector-aligned
//! buffers, simultaneously computing compressed + raw SHA-256 hashes, then
//! verifying bit-exact storage via direct read-back before applying optional
//! ESP bundle assets and safely ejecting.

use crate::bundle::{self, BundleSelection};
use crate::disks;
use crate::images;
use crate::model::{
    FlashEvent, FlashReceipt, FlashStage, current_local_timestamp, format_bytes_binary,
    format_speed_mbps, short_sha256,
};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 4 MiB aligned buffer — exact multiple of both 512 B and 4096 B sectors for peak `/dev/rdiskN` speed.
const IO_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Minimum interval between progress events so UI/terminal stays responsive without spamming.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(120);

/// Options controlling a flash operation.
#[derive(Debug, Clone)]
pub struct FlashOptions {
    pub image_path: PathBuf,
    /// Physical removable whole disk identifier (e.g. `"disk4"`). Mutually exclusive with `target_file`.
    pub disk_id: Option<String>,
    /// Regular file destination for safe non-destructive simulation/testing.
    pub target_file: Option<PathBuf>,
    pub yes_erase_target: bool,
    pub expected_compressed_sha256: Option<String>,
    pub expected_raw_sha256: Option<String>,
    pub verify_readback: bool,
    pub eject_after: bool,
    /// Optional declarative bundle (profile, tools, hardware logos, preferences) written to ESP after verify.
    pub bundle: Option<BundleSelection>,
    pub dev_trust: Option<sbm_protocol::TrustKeySet>,
    /// Optional staging directory for applying the bundle during `--target-file` simulation tests.
    pub bundle_out_dir: Option<PathBuf>,
}

/// Sink that writes structured NDJSON events to a file and/or stdout, or renders human terminal output,
/// while recording a trace for automatic diagnostic error reports.
pub struct EventSink {
    json_stdout: bool,
    events_file: Option<File>,
    last_stage: Option<FlashStage>,
    recorded_logs: Vec<String>,
}

impl EventSink {
    pub fn new(json_stdout: bool, events_file_path: Option<&Path>) -> Result<Self> {
        let events_file = match events_file_path {
            Some(path) => {
                let file = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(path)
                    .with_context(|| format!("cannot open events file `{}`", path.display()))?;
                Some(file)
            }
            None => None,
        };
        Ok(Self {
            json_stdout,
            events_file,
            last_stage: None,
            recorded_logs: Vec::new(),
        })
    }

    pub fn last_stage(&self) -> Option<FlashStage> {
        self.last_stage
    }

    pub fn recorded_logs(&self) -> &[String] {
        &self.recorded_logs
    }

    pub fn emit(&mut self, event: &FlashEvent) {
        match event {
            FlashEvent::Stage { stage, message } => {
                self.last_stage = Some(*stage);
                self.recorded_logs
                    .push(format!("[{}] {message}", stage.label()));
            }
            FlashEvent::Log { message } => {
                self.recorded_logs.push(message.clone());
            }
            FlashEvent::Error { message, .. } => {
                self.recorded_logs.push(format!("ERROR: {message}"));
            }
            _ => {}
        }

        if let Some(file) = self.events_file.as_mut()
            && let Ok(line) = serde_json::to_string(event)
        {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }

        if self.json_stdout {
            if let Ok(line) = serde_json::to_string(event) {
                println!("{line}");
                let _ = io::stdout().flush();
            }
            return;
        }

        match event {
            FlashEvent::Stage { stage, message } => {
                eprintln!("\n[{}] {}", stage.label(), message);
            }
            FlashEvent::Progress {
                stage,
                bytes_done,
                total_bytes,
                speed_bps,
                eta_secs,
                percent,
                ..
            } => {
                let pct = percent.map_or_else(|| " -- ".to_string(), |p| format!("{p:5.1}%"));
                let total = total_bytes
                    .map(format_bytes_binary)
                    .unwrap_or_else(|| "?".to_string());
                let eta = eta_secs
                    .map(|s| format!("ETA {:.0}s", s.max(0.0)))
                    .unwrap_or_default();
                eprint!(
                    "\r  [{}] {pct}  {} / {total}  {}  {eta}        ",
                    stage.label(),
                    format_bytes_binary(*bytes_done),
                    format_speed_mbps(*speed_bps)
                );
                let _ = io::stderr().flush();
            }
            FlashEvent::Log { message } => {
                eprintln!("  -> {message}");
            }
            FlashEvent::Done { receipt } => {
                eprintln!();
                eprintln!("SUCCESS: SBM image flashed and verified.");
                eprintln!(
                    "  Target:         {} ({})",
                    receipt.target_label, receipt.raw_node
                );
                if let (Some(st), Some(en)) = (&receipt.started_at, &receipt.finished_at) {
                    eprintln!("  Time:           {st} -> {en}");
                }
                eprintln!(
                    "  Written:        {} in {:.1}s ({})",
                    format_bytes_binary(receipt.written_bytes),
                    receipt.elapsed_secs,
                    format_speed_mbps(receipt.avg_write_bps)
                );
                eprintln!("  Raw SHA-256:    {}", receipt.written_raw_sha256);
                if let Some(rb) = &receipt.readback_sha256 {
                    eprintln!(
                        "  Read-back:      {} ({})",
                        rb,
                        if receipt.readback_verified {
                            "MATCH"
                        } else {
                            "MISMATCH"
                        }
                    );
                }
                if let Some(bundle) = &receipt.bundle_applied {
                    eprintln!(
                        "  Bundle:         profile={} tools={} logos={} ({} B) -> {}",
                        bundle.profile,
                        bundle.tools_selected.len(),
                        bundle.logos_bundled.len(),
                        bundle.logo_bytes_written,
                        bundle.bundle_manifest_relpath
                    );
                }
                eprintln!(
                    "  Ejected:        {}",
                    if receipt.ejected {
                        "yes (safe to unplug)"
                    } else {
                        "no"
                    }
                );
            }
            FlashEvent::Error {
                message,
                report_path,
            } => {
                eprintln!("\nERROR: {message}");
                if let Some(p) = report_path {
                    eprintln!("Error report saved to: {}", p.display());
                }
            }
        }
    }
}

struct CountingHashReader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: Arc<AtomicU64>,
}

impl<R: Read> CountingHashReader<R> {
    fn new(inner: R, counter: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            bytes_read: counter,
        }
    }

    fn finish_hex(self) -> String {
        hex::encode(self.hasher.finalize())
    }
}

impl<R: Read> Read for CountingHashReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
}

fn read_chunk_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn align_up(len: usize, block_size: usize) -> usize {
    if block_size <= 1 {
        return len;
    }
    let rem = len % block_size;
    if rem == 0 {
        len
    } else {
        len + (block_size - rem)
    }
}

fn is_raw_device_fsync_not_applicable(err: &io::Error) -> bool {
    // On macOS, `File::sync_all()` issues `fcntl(F_FULLFSYNC)` / `fsync`, which returns
    // `ENOTTY` (25), `EINVAL` (22), or `ENOTSUP`/`EOPNOTSUPP` (45/102) on raw character
    // devices (`/dev/rdiskN`) because writes already bypass the OS buffer cache.
    err.kind() == io::ErrorKind::Unsupported
        || matches!(err.raw_os_error(), Some(22 | 25 | 45 | 102))
}

/// Execute the complete flash -> sync -> verify -> bundle -> eject workflow.
fn write_dev_trust(esp: &Path, trust: &sbm_protocol::TrustKeySet) -> Result<()> {
    let bytes = sbm_verify::encode_capped(trust, sbm_protocol::TRUST_KEYS_MAX_BYTES)?;
    let dir = esp.join("EFI/SBM/trust");
    fs::create_dir_all(&dir)?;
    let mut file = tempfile::NamedTempFile::new_in(&dir)?;
    file.write_all(&bytes)?;
    file.as_file().sync_all()?;
    file.persist(dir.join("dev-keys.json"))?;
    Ok(())
}

pub fn run_flash(opts: FlashOptions, sink: &mut EventSink) -> Result<FlashReceipt> {
    let start_total = Instant::now();
    let started_at = current_local_timestamp();
    sink.emit(&FlashEvent::Log {
        message: format!("Flash started at {started_at}"),
    });

    sink.emit(&FlashEvent::Stage {
        stage: FlashStage::Preparing,
        message: format!("Inspecting image `{}`", opts.image_path.display()),
    });

    let image = images::inspect_image(&opts.image_path)?;
    let expected_compressed_sha256 = opts
        .expected_compressed_sha256
        .as_deref()
        .map(str::to_ascii_lowercase)
        .or_else(|| image.expected_compressed_sha256.clone());
    let expected_raw_sha256 = opts
        .expected_raw_sha256
        .as_deref()
        .map(str::to_ascii_lowercase)
        .or_else(|| image.expected_raw_sha256.clone());

    let (target_label, target_path, block_size, physical_disk) = match (
        &opts.disk_id,
        &opts.target_file,
    ) {
        (Some(disk_id), None) => {
            if !opts.yes_erase_target {
                bail!(
                    "refusing to write to physical disk `{disk_id}` without explicit `--yes-erase-target` confirmation"
                );
            }
            let disk = disks::inspect_and_validate_target(disk_id)?;
            sink.emit(&FlashEvent::Log {
                message: format!("{} · {}", disk.device_node, disk.connection_summary()),
            });
            if let Some(needed) = image.uncompressed_size_bytes
                && disk.size_bytes < needed
            {
                bail!(
                    "target `{}` ({}) is smaller than extracted image ({})",
                    disk.device_id,
                    format_bytes_binary(disk.size_bytes),
                    format_bytes_binary(needed)
                );
            }
            let label = format!("{} ({})", disk.display_name, disk.device_id);
            let raw_path = PathBuf::from(&disk.raw_node);
            let bs = usize::try_from(disk.block_size).unwrap_or(512).max(512);
            (label, raw_path, bs, Some(disk))
        }
        (None, Some(file_path)) => {
            let label = format!("file:{}", file_path.display());
            (label, file_path.clone(), 512usize, None)
        }
        (Some(_), Some(_)) => {
            bail!("specify either `--disk` or `--target-file`, not both");
        }
        (None, None) => {
            bail!(
                "missing destination: specify `--disk <diskN>` (or `--target-file <path>` for simulation)"
            );
        }
    };

    if physical_disk.is_some()
        && let Some(remote) = opts
            .bundle
            .as_ref()
            .and_then(|bundle| bundle.remote.as_ref())
    {
        crate::remote::persistent_host_key(remote)?;
    }

    if let Some(disk) = &physical_disk {
        sink.emit(&FlashEvent::Stage {
            stage: FlashStage::Unmounting,
            message: format!("Unmounting volumes on `{}`...", disk.device_node),
        });
        disks::unmount_disk(disk)?;
        sink.emit(&FlashEvent::Log {
            message: format!("Unmounted `{}` cleanly.", disk.device_node),
        });
    }

    sink.emit(&FlashEvent::Stage {
        stage: FlashStage::Flashing,
        message: format!(
            "Streaming `{}` -> `{}`",
            image.file_name,
            target_path.display()
        ),
    });

    let src_file = File::open(&image.path)
        .with_context(|| format!("cannot open source image `{}`", image.path.display()))?;

    let mut dst_file = if physical_disk.is_some() {
        OpenOptions::new()
            .write(true)
            .open(&target_path)
            .with_context(|| {
                format!(
                    "cannot open raw device `{}` for writing (administrator/root privileges required)",
                    target_path.display()
                )
            })?
    } else {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&target_path)
            .with_context(|| format!("cannot open target file `{}`", target_path.display()))?
    };

    let write_start = Instant::now();
    let mut last_emit = Instant::now() - PROGRESS_INTERVAL;
    let mut buf = vec![0u8; IO_CHUNK_BYTES];
    let mut raw_hasher = Sha256::new();
    let mut written_bytes: u64 = 0;

    let (compressed_bytes_read, compressed_sha256) = if image.compressed {
        let compressed_counter = Arc::new(AtomicU64::new(0));
        let counting_reader = CountingHashReader::new(src_file, Arc::clone(&compressed_counter));
        let mut decoder = zstd::stream::read::Decoder::new(counting_reader)
            .context("failed to initialize zstd streaming decoder")?;

        loop {
            let n = read_chunk_exact_or_eof(&mut decoder, &mut buf)
                .context("zstd decompression failed while flashing")?;
            if n == 0 {
                break;
            }
            raw_hasher.update(&buf[..n]);

            let write_len = if physical_disk.is_some() {
                let aligned = align_up(n, block_size);
                if aligned > n {
                    buf[n..aligned].fill(0);
                }
                aligned
            } else {
                n
            };
            dst_file.write_all(&buf[..write_len]).with_context(|| {
                format!(
                    "write error on `{}` at byte {written_bytes}",
                    target_path.display()
                )
            })?;
            written_bytes += n as u64;

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_progress(
                    sink,
                    FlashStage::Flashing,
                    written_bytes,
                    image.uncompressed_size_bytes,
                    Some(compressed_counter.load(Ordering::Relaxed)),
                    write_start.elapsed(),
                );
                last_emit = Instant::now();
            }
        }

        let mut inner = decoder.finish();
        let mut drain = [0u8; 4096];
        while inner.read(&mut drain)? > 0 {}
        let comp_bytes = compressed_counter.load(Ordering::Relaxed);
        let comp_sha = inner.into_inner().finish_hex();
        (Some(comp_bytes), Some(comp_sha))
    } else {
        let mut reader = src_file;
        loop {
            let n = read_chunk_exact_or_eof(&mut reader, &mut buf)
                .context("failed reading source image")?;
            if n == 0 {
                break;
            }
            raw_hasher.update(&buf[..n]);

            let write_len = if physical_disk.is_some() {
                let aligned = align_up(n, block_size);
                if aligned > n {
                    buf[n..aligned].fill(0);
                }
                aligned
            } else {
                n
            };
            dst_file.write_all(&buf[..write_len]).with_context(|| {
                format!(
                    "write error on `{}` at byte {written_bytes}",
                    target_path.display()
                )
            })?;
            written_bytes += n as u64;

            if last_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_progress(
                    sink,
                    FlashStage::Flashing,
                    written_bytes,
                    image
                        .uncompressed_size_bytes
                        .or(Some(image.file_size_bytes)),
                    None,
                    write_start.elapsed(),
                );
                last_emit = Instant::now();
            }
        }
        (None, None)
    };

    let write_elapsed = write_start.elapsed().as_secs_f64().max(0.001);
    let avg_write_bps = written_bytes as f64 / write_elapsed;
    emit_progress(
        sink,
        FlashStage::Flashing,
        written_bytes,
        Some(written_bytes),
        compressed_bytes_read,
        write_start.elapsed(),
    );

    let written_raw_sha256 = hex::encode(raw_hasher.finalize());

    let mut source_digest_matched = None;
    if let (Some(expected), Some(actual)) = (&expected_compressed_sha256, &compressed_sha256) {
        if !expected.eq_ignore_ascii_case(actual) {
            bail!(
                "compressed source SHA-256 mismatch: expected `{expected}`, got `{actual}` (image may be corrupted)"
            );
        }
        source_digest_matched = Some(true);
        sink.emit(&FlashEvent::Log {
            message: format!(
                "Compressed .raw.zst SHA-256 verified ({}).",
                short_sha256(actual)
            ),
        });
    }
    if let Some(expected_raw) = &expected_raw_sha256 {
        if !expected_raw.eq_ignore_ascii_case(&written_raw_sha256) {
            bail!(
                "decompressed image SHA-256 mismatch: expected `{expected_raw}`, got `{written_raw_sha256}`"
            );
        }
        source_digest_matched = Some(true);
        sink.emit(&FlashEvent::Log {
            message: format!(
                "Streamed raw image SHA-256 verified ({}).",
                short_sha256(&written_raw_sha256)
            ),
        });
    }

    sink.emit(&FlashEvent::Stage {
        stage: FlashStage::Flushing,
        message: "Flushing device write buffers to flash memory...".to_string(),
    });
    dst_file
        .flush()
        .with_context(|| format!("flush failed on `{}`", target_path.display()))?;
    if let Err(err) = dst_file.sync_all() {
        if physical_disk.is_some() && is_raw_device_fsync_not_applicable(&err) {
            sink.emit(&FlashEvent::Log {
                message: format!(
                    "Raw device `{}` is unbuffered (F_FULLFSYNC not applicable on character device); continuing to read-back verify.",
                    target_path.display()
                ),
            });
        } else {
            return Err(err)
                .with_context(|| format!("fsync failed on `{}`", target_path.display()));
        }
    }
    drop(dst_file);

    let (readback_sha256, readback_verified, avg_verify_bps) = if opts.verify_readback {
        sink.emit(&FlashEvent::Stage {
            stage: FlashStage::Verifying,
            message: format!(
                "Reading back {} from `{}` for SHA-256 verification...",
                format_bytes_binary(written_bytes),
                target_path.display()
            ),
        });
        let verify_start = Instant::now();
        let mut last_verify_emit = Instant::now() - PROGRESS_INTERVAL;
        let mut verify_file = File::open(&target_path).with_context(|| {
            format!(
                "cannot re-open `{}` for read-back verify",
                target_path.display()
            )
        })?;
        let mut verify_hasher = Sha256::new();
        let mut remaining = written_bytes;
        let mut verified_done: u64 = 0;

        while remaining > 0 {
            let want = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let read_len = if physical_disk.is_some() {
                align_up(want, block_size)
            } else {
                want
            };
            let n = read_chunk_exact_or_eof(&mut verify_file, &mut buf[..read_len])
                .with_context(|| format!("read-back error at byte {verified_done}"))?;
            if n < want {
                bail!(
                    "unexpected EOF during read-back verification at byte {verified_done} (expected {written_bytes} bytes)"
                );
            }
            verify_hasher.update(&buf[..want]);
            remaining -= want as u64;
            verified_done += want as u64;

            if last_verify_emit.elapsed() >= PROGRESS_INTERVAL {
                emit_progress(
                    sink,
                    FlashStage::Verifying,
                    verified_done,
                    Some(written_bytes),
                    None,
                    verify_start.elapsed(),
                );
                last_verify_emit = Instant::now();
            }
        }

        let verify_elapsed = verify_start.elapsed().as_secs_f64().max(0.001);
        let verify_bps = written_bytes as f64 / verify_elapsed;
        emit_progress(
            sink,
            FlashStage::Verifying,
            written_bytes,
            Some(written_bytes),
            None,
            verify_start.elapsed(),
        );

        let rb_hex = hex::encode(verify_hasher.finalize());
        if !rb_hex.eq_ignore_ascii_case(&written_raw_sha256) {
            bail!(
                "READ-BACK VERIFICATION FAILED! Written SHA-256 `{written_raw_sha256}` != read-back `{rb_hex}`. The USB drive may be failing or counterfeit."
            );
        }
        sink.emit(&FlashEvent::Log {
            message: format!(
                "Read-back SHA-256 matched bit-for-bit ({}).",
                short_sha256(&rb_hex)
            ),
        });
        (Some(rb_hex), true, Some(verify_bps))
    } else {
        (None, false, None)
    };

    let bundle_applied = if let Some(selection) = &opts.bundle {
        if let Some(disk) = &physical_disk {
            sink.emit(&FlashEvent::Stage {
                stage: FlashStage::Bundling,
                message: format!(
                    "Writing bundle manifest & {} hardware logo(s) to ESP...",
                    selection.logos.len()
                ),
            });
            let esp_mount = disks::mount_esp_partition(disk)?;
            let summary = (|| {
                let summary = bundle::apply_bundle_to_esp_root(&esp_mount, selection)?;
                if let Some(trust) = &opts.dev_trust {
                    write_dev_trust(&esp_mount, trust)?;
                }
                Ok::<_, anyhow::Error>(summary)
            })();
            let unmount = disks::unmount_disk(disk);
            let summary = summary?;
            unmount?;
            sink.emit(&FlashEvent::Log {
                message: format!(
                    "Wrote {} and {} verified logo(s) ({} B) to `{}`.",
                    summary.bundle_manifest_relpath,
                    summary.logos_bundled.len(),
                    summary.logo_bytes_written,
                    esp_mount.display()
                ),
            });
            Some(summary)
        } else if let Some(out_dir) = &opts.bundle_out_dir {
            sink.emit(&FlashEvent::Stage {
                stage: FlashStage::Bundling,
                message: format!(
                    "Writing simulated bundle overlay to `{}`...",
                    out_dir.display()
                ),
            });
            let summary = bundle::apply_bundle_to_esp_root(out_dir, selection)?;
            if let Some(trust) = &opts.dev_trust {
                write_dev_trust(out_dir, trust)?;
            }
            Some(summary)
        } else {
            None
        }
    } else {
        None
    };

    let ejected = if let Some(disk) = &physical_disk
        && opts.eject_after
    {
        sink.emit(&FlashEvent::Stage {
            stage: FlashStage::Ejecting,
            message: format!("Safely ejecting `{}`...", disk.device_node),
        });
        disks::eject_disk(disk)?;
        sink.emit(&FlashEvent::Log {
            message: format!("Ejected `{}` — safe to unplug.", disk.device_node),
        });
        true
    } else {
        false
    };

    let finished_at = current_local_timestamp();
    sink.emit(&FlashEvent::Log {
        message: format!("Flash finished at {finished_at}"),
    });
    let receipt = FlashReceipt {
        image_path: image.path,
        target_label,
        raw_node: target_path.display().to_string(),
        written_bytes,
        compressed_bytes_read,
        compressed_sha256,
        written_raw_sha256,
        readback_sha256,
        source_digest_matched,
        readback_verified,
        bundle_applied,
        ejected,
        started_at: Some(started_at),
        finished_at: Some(finished_at),
        elapsed_secs: start_total.elapsed().as_secs_f64(),
        avg_write_bps,
        avg_verify_bps,
    };

    sink.emit(&FlashEvent::Done {
        receipt: Box::new(receipt.clone()),
    });
    Ok(receipt)
}

fn emit_progress(
    sink: &mut EventSink,
    stage: FlashStage,
    bytes_done: u64,
    total_bytes: Option<u64>,
    compressed_bytes_read: Option<u64>,
    elapsed: Duration,
) {
    let secs = elapsed.as_secs_f64().max(0.001);
    let speed_bps = bytes_done as f64 / secs;
    let (percent, eta_secs) = match total_bytes {
        Some(total) if total > 0 => {
            let p = ((bytes_done as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
            let eta = if speed_bps > 1.0 && bytes_done <= total {
                Some((total - bytes_done) as f64 / speed_bps)
            } else {
                Some(0.0)
            };
            (Some(p), eta)
        }
        _ => (None, None),
    };

    sink.emit(&FlashEvent::Progress {
        stage,
        bytes_done,
        total_bytes,
        compressed_bytes_read,
        speed_bps,
        eta_secs,
        percent,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn recognizes_macos_enotty_on_raw_char_device() {
        let enotty = io::Error::from_raw_os_error(25);
        assert!(is_raw_device_fsync_not_applicable(&enotty));
        let einval = io::Error::from_raw_os_error(22);
        assert!(is_raw_device_fsync_not_applicable(&einval));
        let eio = io::Error::from_raw_os_error(5);
        assert!(!is_raw_device_fsync_not_applicable(&eio));
    }

    #[test]
    fn streams_zst_image_verifies_readback_and_emits_ndjson_events() {
        let dir = TempDir::new().expect("tempdir");
        let raw_payload: Vec<u8> = (0..(1536 * 1024usize))
            .map(|i| ((i * 31 + 17) & 0xFF) as u8)
            .collect();
        let raw_sha = hex::encode(Sha256::digest(&raw_payload));

        let zst_path = dir.path().join("sbm-0.0.1-uefi-x86_64.raw.zst");
        let compressed = zstd::stream::encode_all(raw_payload.as_slice(), 3).expect("compress");
        let comp_sha = hex::encode(Sha256::digest(&compressed));
        fs::write(&zst_path, &compressed).expect("write zst");

        let manifest = serde_json::json!({
            "schema_version": "1.1",
            "release_version": "0.0.1",
            "channel": "beta",
            "media": [
                {
                    "filename": "sbm-0.0.1-uefi-x86_64.raw",
                    "size_bytes": raw_payload.len(),
                    "sha256": raw_sha,
                    "architectures": ["x86_64"]
                },
                {
                    "filename": "sbm-0.0.1-uefi-x86_64.raw.zst",
                    "size_bytes": compressed.len(),
                    "sha256": comp_sha,
                    "architectures": ["x86_64"]
                }
            ]
        });
        fs::write(
            dir.path().join("release-manifest.v1.json"),
            manifest.to_string(),
        )
        .expect("write manifest");

        let target_file = dir.path().join("simulated-usb.raw");
        let events_file = dir.path().join("events.jsonl");
        let bundle_stage = dir.path().join("esp-stage");

        let mut sink = EventSink::new(false, Some(&events_file)).expect("sink");
        let receipt = run_flash(
            FlashOptions {
                image_path: zst_path,
                disk_id: None,
                target_file: Some(target_file.clone()),
                yes_erase_target: false,
                expected_compressed_sha256: None,
                expected_raw_sha256: None,
                verify_readback: true,
                eject_after: false,
                bundle: Some(BundleSelection::default()),
                dev_trust: None,
                bundle_out_dir: Some(bundle_stage.clone()),
            },
            &mut sink,
        )
        .expect("flash succeeds");

        assert_eq!(receipt.written_bytes, raw_payload.len() as u64);
        assert_eq!(receipt.written_raw_sha256, raw_sha);
        assert_eq!(receipt.readback_sha256.as_deref(), Some(raw_sha.as_str()));
        assert!(receipt.readback_verified);
        assert!(receipt.bundle_applied.is_some());
        assert!(bundle_stage.join("EFI/SBM/bundle.json").is_file());
        assert_eq!(fs::read(&target_file).expect("read target"), raw_payload);

        let lines = fs::read_to_string(&events_file).expect("read events");
        let parsed: Vec<FlashEvent> = lines
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid event json"))
            .collect();
        assert!(parsed.iter().any(|e| matches!(e, FlashEvent::Done { .. })));
    }

    #[test]
    fn rejects_corrupted_zst_against_manifest_sha256() {
        let dir = TempDir::new().expect("tempdir");
        let raw_payload = vec![0x42u8; 64 * 1024];
        let zst_path = dir.path().join("sbm-0.0.1-uefi-x86_64.raw.zst");
        let compressed = zstd::stream::encode_all(raw_payload.as_slice(), 3).expect("compress");
        fs::write(&zst_path, &compressed).expect("write zst");

        let target_file = dir.path().join("target.raw");
        let mut sink = EventSink::new(false, None).expect("sink");
        let err = run_flash(
            FlashOptions {
                image_path: zst_path,
                disk_id: None,
                target_file: Some(target_file),
                yes_erase_target: false,
                expected_compressed_sha256: Some("0".repeat(64)),
                expected_raw_sha256: None,
                verify_readback: true,
                eject_after: false,
                bundle: None,
                dev_trust: None,
                bundle_out_dir: None,
            },
            &mut sink,
        );
        assert!(err.is_err());
    }
}
