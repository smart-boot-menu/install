//! `sbm-install media ...`: build, verify and inspect boot media files.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use sbm_media::assemble::{self, BuildOptions, DEFAULT_ZSTD_LEVEL};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::lock::{self, parse_arch};
use sbm_media::metadata;
use sbm_media::safety::open_regular_input;
use sbm_media::verify::{self, VerifyOptions};
use sbm_types::ReleaseManifest;

#[derive(Debug, Subcommand)]
pub enum MediaCmd {
    /// Assemble the dual-architecture GPT medium from a media lock.
    Build(BuildArgs),
    /// Verify an assembled raw medium end to end (read-only).
    Verify(VerifyArgs),
    /// Describe any disk image file: GPT, FAT, EFI binaries, verity, EROFS.
    Inspect {
        image: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Print one file from the first EFI System Partition (read-only).
    Cat {
        image: PathBuf,
        /// Path inside the ESP, e.g. EFI/sbm/recovery/manifest.json.
        path: String,
    },
    /// Validate one native SBM Core disk image without a lock.
    CheckCore {
        #[arg(long)]
        arch: String,
        image: PathBuf,
        /// Accept fixture UKIs that carry no .sbat section.
        #[arg(long)]
        fixture: bool,
    },
    /// Hash every input named by a lock and compare with the pinned digests.
    CheckLock {
        #[arg(long)]
        lock: PathBuf,
    },
    /// Write a labelled fixture Core disk image (NOT SBM Core).
    FixtureCore(FixtureArgs),
}

#[derive(Debug, Args)]
pub struct BuildArgs {
    #[arg(long)]
    pub lock: PathBuf,
    #[arg(long, default_value = "build/out")]
    pub out_dir: PathBuf,
    /// Full commit recorded as ReleaseManifest.git_commit.
    #[arg(long)]
    pub git_commit: String,
    #[arg(long, default_value_t = DEFAULT_ZSTD_LEVEL)]
    pub zstd_level: i32,
    #[arg(long)]
    pub no_compress: bool,
    /// LAB ONLY: write a one-shot policy for this target id. Produces a
    /// separately named `-lab` image that is never a release candidate.
    #[arg(long)]
    pub lab_one_shot: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    pub image: PathBuf,
    /// Skip recomputing the dm-verity trees.
    #[arg(long)]
    pub quick: bool,
    /// Also require the image digest to appear in this release manifest.
    #[arg(long)]
    pub release_manifest: Option<PathBuf>,
    /// Also require the image digest to match this sidecar.
    #[arg(long)]
    pub sidecar: Option<PathBuf>,
    /// `fixture` or `release`.
    #[arg(long)]
    pub expect: Option<String>,
    #[arg(long)]
    pub lab: bool,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct FixtureArgs {
    #[arg(long)]
    pub arch: String,
    /// sbm-uefi `sbm-fixture-<arch>.efi`.
    #[arg(long)]
    pub base_efi: PathBuf,
    #[arg(long)]
    pub out: PathBuf,
    #[arg(long, default_value = "0.0.1-fixture")]
    pub version: String,
    #[arg(long, default_value_t = 1_795_651_200)]
    pub source_date_epoch: i64,
    #[arg(long, default_value_t = 8)]
    pub data_mib: u64,
}

pub fn run(cmd: MediaCmd) -> Result<()> {
    match cmd {
        MediaCmd::Build(args) => build(args),
        MediaCmd::Verify(args) => verify_cmd(args),
        MediaCmd::Inspect { image, json } => inspect(&image, json),
        MediaCmd::Cat { image, path } => cat(&image, &path),
        MediaCmd::CheckCore {
            arch,
            image,
            fixture,
        } => check_core(&arch, &image, fixture),
        MediaCmd::CheckLock { lock } => check_lock(&lock),
        MediaCmd::FixtureCore(args) => fixture_core(args),
    }
}

fn build(args: BuildArgs) -> Result<()> {
    let result = assemble::build(&BuildOptions {
        lock_path: args.lock,
        out_dir: args.out_dir,
        git_commit: args.git_commit,
        zstd_level: args.zstd_level,
        compress: !args.no_compress,
        lab_one_shot: args.lab_one_shot,
    })?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&result.receipt)?);
        return Ok(());
    }
    if let Some(warning) = &result.receipt.warning {
        println!("WARNING: {warning}");
    }
    println!("candidate: {}", result.receipt.candidate);
    for output in &result.receipt.outputs {
        println!(
            "  {}  {} ({} bytes)",
            output.sha256, output.filename, output.size_bytes
        );
    }
    println!("release manifest: {}", result.release_manifest.display());
    println!("build receipt:    {}", result.receipt_path.display());
    for check in &result.receipt.verified {
        println!("  verified {check}");
    }
    Ok(())
}

fn file_sha256(path: &Path) -> Result<(String, u64)> {
    let input = open_regular_input(path)?;
    let sha = sbm_media::io::sha256_file(&input.file)
        .with_context(|| format!("hashing {}", path.display()))?;
    Ok((sha, input.size))
}

fn verify_cmd(args: VerifyArgs) -> Result<()> {
    let name = args
        .image
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut extra = Vec::new();
    if args.release_manifest.is_some() || args.sidecar.is_some() {
        let (sha, size) = file_sha256(&args.image)?;
        if let Some(path) = &args.sidecar {
            let text = std::fs::read_to_string(path)?;
            let (expected, listed) = metadata::parse_sidecar(&text).context("malformed sidecar")?;
            if expected != sha || listed != name {
                bail!("{name} does not match sidecar {}", path.display());
            }
            extra.push(format!("sidecar: {name} sha256 matches"));
        }
        if let Some(path) = &args.release_manifest {
            let manifest: ReleaseManifest = serde_json::from_slice(&std::fs::read(path)?)
                .context("release manifest does not parse as sbm-common ReleaseManifest")?;
            let media = manifest
                .media
                .iter()
                .find(|m| m.filename == name)
                .with_context(|| format!("{name} is not listed in {}", path.display()))?;
            if media.sha256 != sha || media.size_bytes != size {
                bail!("{name} differs from the release manifest entry");
            }
            extra.push(format!(
                "release manifest {}: {name} sha256 and size match",
                manifest.release_version
            ));
        }
    }
    if name.ends_with(".zst") {
        if extra.is_empty() {
            bail!(
                "compressed media can only be checked against a sidecar or manifest; decompress with `zstd -d` and verify the .raw"
            );
        }
        for line in extra {
            println!("ok  {line}");
        }
        return Ok(());
    }
    let expect_fixture = match args.expect.as_deref() {
        None => None,
        Some("fixture") => Some(true),
        Some("release") => Some(false),
        Some(other) => bail!("--expect must be fixture or release, not {other}"),
    };
    let report = verify::verify_image(
        &args.image,
        &VerifyOptions {
            expect_fixture,
            expect_lab: args.lab,
            skip_verity: args.quick,
        },
    )?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if report.fixture {
        println!("WARNING: {}", metadata::FIXTURE_WARNING);
    }
    println!(
        "candidate: {} ({} bytes)",
        report.candidate, report.image_bytes
    );
    for check in report.checks.iter().chain(extra.iter()) {
        println!("ok  {check}");
    }
    for arch in &report.arches {
        println!(
            "{}: roothash {} root {} verity {}",
            arch.arch, arch.roothash, arch.root_partuuid, arch.verity_partuuid
        );
    }
    Ok(())
}

fn inspect(image: &Path, json: bool) -> Result<()> {
    let summary = sbm_media::inspect::inspect_image(image)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
        return Ok(());
    }
    println!("{} ({} bytes)", summary.path, summary.bytes);
    if let Some(err) = &summary.gpt_error {
        println!("  no usable GPT: {err}");
        return Ok(());
    }
    if let Some(gpt) = &summary.gpt {
        println!(
            "  GPT disk {} sector {} mbr {:?} primary {} backup {}",
            gpt.disk_guid,
            gpt.sector_size,
            gpt.mbr,
            if gpt.primary_valid { "ok" } else { "BAD" },
            if gpt.backup_valid { "ok" } else { "BAD" }
        );
        for problem in &gpt.problems {
            println!("  problem: {problem}");
        }
    }
    for p in &summary.partitions {
        println!(
            "  {:>2} {:<22} {:<20} {:>12} bytes  {}  attrs {}",
            p.number, p.type_name, p.name, p.bytes, p.partuuid, p.attributes
        );
        if let Some(fat) = &p.fat {
            println!(
                "       {} label {:?} free {} of {} bytes",
                fat.fat_type, fat.volume_label, fat.free_bytes, fat.total_bytes
            );
            for f in &fat.files {
                println!("       {:>10}  {}  {}", f.size, &f.sha256[..16], f.path);
            }
            for b in &fat.efi_binaries {
                println!(
                    "       efi {} {}{}{}{}",
                    b.path,
                    b.machine,
                    if b.uki { " uki" } else { "" },
                    if b.sbat { " sbat" } else { "" },
                    b.roothash
                        .as_ref()
                        .map(|h| format!(" roothash={h}"))
                        .unwrap_or_default()
                );
            }
        }
        if let Some(v) = &p.verity {
            println!(
                "       verity {} data_blocks {} block {} salt {}",
                v.algorithm, v.data_blocks, v.data_block_size, v.salt
            );
        }
        if let Some(e) = &p.erofs {
            println!(
                "       erofs {} bytes, volume {:?}",
                e.filesystem_bytes, e.volume_name
            );
        }
        for note in &p.notes {
            println!("       note: {note}");
        }
    }
    Ok(())
}

fn cat(image: &Path, path: &str) -> Result<()> {
    use std::io::Write;
    let input = open_regular_input(image)?;
    let table = sbm_media::gpt::read_gpt(&input.file, input.size, "image")?;
    let esp = table
        .by_type(sbm_media::gpt::types::esp())
        .into_iter()
        .next()
        .context("image has no EFI System Partition")?
        .clone();
    let bytes = sbm_media::esp::read_file(
        &input.file,
        esp.offset(),
        esp.size(),
        path,
        16 * 1024 * 1024,
        "image ESP",
    )?
    .with_context(|| format!("{path} is not on the ESP"))?;
    std::io::stdout().write_all(&bytes)?;
    Ok(())
}

fn check_core(arch: &str, image: &Path, fixture: bool) -> Result<()> {
    let arch = parse_arch(arch).context("--arch must be x86_64 or aarch64")?;
    let (sha, _) = file_sha256(image)?;
    let locked = lock::LockedInput {
        path: image.display().to_string(),
        sha256: sha,
        source: "unpinned".into(),
        revision: "0".repeat(40),
        version: "unpinned".into(),
        fixture,
        note: None,
    };
    let core = sbm_media::core_input::load_core(image, &locked, arch)?;
    println!("{}", serde_json::to_string_pretty(&core.summary)?);
    Ok(())
}

fn check_lock(lock_path: &Path) -> Result<()> {
    let (lock, lock_sha) = lock::load(lock_path)?;
    println!("lock {} sha256 {lock_sha}", lock_path.display());
    if lock.is_fixture() {
        println!("WARNING: this lock pins fixture inputs");
    }
    let mut bad = 0;
    for (role, arch, input) in lock.inputs() {
        let path = lock::resolve(lock_path, input);
        match file_sha256(&path) {
            Ok((sha, size)) if sha == input.sha256 => println!(
                "ok   {role}.{} {} ({size} bytes){}",
                lock::arch_name(arch),
                path.display(),
                if input.fixture { " FIXTURE" } else { "" }
            ),
            Ok((sha, _)) => {
                bad += 1;
                println!(
                    "FAIL {role}.{} {} has {sha}, lock pins {}",
                    lock::arch_name(arch),
                    path.display(),
                    input.sha256
                );
            }
            Err(e) => {
                bad += 1;
                println!("FAIL {role}.{} {e}", lock::arch_name(arch));
            }
        }
    }
    if bad > 0 {
        bail!("{bad} input(s) do not match the lock");
    }
    Ok(())
}

fn fixture_core(args: FixtureArgs) -> Result<()> {
    let arch = parse_arch(&args.arch).context("--arch must be x86_64 or aarch64")?;
    let base = open_regular_input(&args.base_efi)?;
    let bytes = sbm_media::io::read_vec_at(&base.file, 0, base.size as usize)?;
    let summary = fixture::build_core_fixture(
        &CoreFixtureSpec {
            arch,
            base_efi: bytes,
            version: args.version,
            source_date_epoch: args.source_date_epoch,
            data_mib: args.data_mib,
        },
        &args.out,
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
