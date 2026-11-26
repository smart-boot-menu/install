//! `sbm-install disk ...`: read-only disk image discovery and ESP inspection.

use std::path::PathBuf;

use anyhow::Result;
use clap::Subcommand;

use sbm_media::io::MIB;
use sbm_plan::discover;
use sbm_plan::esp_scan::SbmPresence;

#[derive(Debug, Subcommand)]
pub enum DiskCmd {
    /// Inspect a disk image file: stable identity, GPT, partitions and ESPs (read-only).
    Inspect {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

pub fn run(cmd: DiskCmd) -> Result<()> {
    match cmd {
        DiskCmd::Inspect { image, json } => {
            let disk = discover(&image)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&disk)?);
                return Ok(());
            }
            println!("source:     {} ({})", image.display(), disk.source);
            println!("stable_id:  {}", disk.identity.stable_id);
            println!(
                "size:       {:.1} MiB ({} sectors of {} bytes)",
                disk.identity.size_bytes as f64 / MIB as f64,
                disk.table.total_sectors,
                disk.table.sector_size
            );
            println!("gpt_guid:   {}", disk.table.disk_guid);
            println!("table_sha:  {}", disk.table.table_sha256);
            println!(
                "mbr/gpt:    {} (primary valid: {}, backup valid: {})",
                disk.table.mbr, disk.table.primary_valid, disk.table.backup_valid
            );
            if !disk.table.problems.is_empty() {
                println!("problems:");
                for p in &disk.table.problems {
                    println!("  - {p}");
                }
            }
            println!("partitions ({}):", disk.partitions.len());
            for p in &disk.partitions {
                println!(
                    "  #{:<2} {:<24} {:>7.1} MiB  LBA {}-{}  {:?}  {:?}",
                    p.number,
                    p.type_name,
                    p.size_bytes as f64 / MIB as f64,
                    p.first_lba,
                    p.last_lba,
                    p.content,
                    p.protection
                );
                println!("      partuuid: {}  name: {:?}", p.partuuid, p.name);
                for r in &p.reasons {
                    println!("      note:     {r}");
                }
                if let Some(err) = &p.esp_error {
                    println!("      esp_err:  {err}");
                }
                if let Some(esp) = &p.esp {
                    println!(
                        "      esp:      {} cluster={}B free={:.1}/{:.1} MiB files={} fp={}",
                        esp.fat_type,
                        esp.cluster_size,
                        esp.free_bytes as f64 / MIB as f64,
                        esp.total_bytes as f64 / MIB as f64,
                        esp.files.len(),
                        &esp.fingerprint[..16]
                    );
                    match &esp.sbm {
                        SbmPresence::Absent => println!("      sbm:      absent"),
                        SbmPresence::Installed { receipt } => println!(
                            "      sbm:      installed {} (plan {})",
                            receipt.release_version, receipt.plan_id
                        ),
                        SbmPresence::Medium { files } => {
                            println!("      sbm:      boot medium ({} files)", files.len())
                        }
                        SbmPresence::Foreign { reason, .. } => {
                            println!("      sbm:      foreign ({reason})")
                        }
                    }
                    for l in &esp.loaders {
                        println!(
                            "      loader:   {} ({:?}, arch={:?}, signed={:?}{})",
                            l.path,
                            l.kind,
                            l.arch,
                            l.signed,
                            l.copy_of
                                .as_ref()
                                .map(|c| format!(", copy_of={c}"))
                                .unwrap_or_default()
                        );
                    }
                    if !esp.bls_entries.is_empty() {
                        println!("      bls:      {} entry/entries", esp.bls_entries.len());
                    }
                }
            }
            println!("free extents ({}):", disk.free_extents.len());
            for e in &disk.free_extents {
                println!(
                    "  LBA {}-{} ({:.1} MiB)",
                    e.first_lba,
                    e.last_lba,
                    e.bytes as f64 / MIB as f64
                );
            }
            Ok(())
        }
    }
}
