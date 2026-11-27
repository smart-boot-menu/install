//! `sbm-install media ...`: build, verify and inspect boot media files.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand};
use sbm_media::assemble::{self, BuildOptions, DEFAULT_ZSTD_LEVEL};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::lock::{self, parse_arch};
use sbm_media::metadata;
use sbm_media::profile::{DistributionProfile, MediaTarget};
use sbm_media::safety::open_regular_input;
use sbm_media::verify::{self, VerifyOptions};
use sbm_types::{ComponentKind, CpuArch, ReleaseManifest};

#[derive(Debug, Subcommand)]
pub enum MediaCmd {
    /// Assemble an architecture-specific (`x86_64`, `aarch64`) or optional
    /// experimental `dualarch` GPT medium from a media lock.
    Build(BuildArgs),
    /// Verify an assembled raw medium end to end (read-only).
    Verify(VerifyArgs),
    /// List ADR-012 distribution profiles and supported target presets.
    Profiles {
        #[arg(long)]
        json: bool,
    },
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
        /// Optional target architecture (`native`, `x86_64`, `aarch64`, `dualarch`).
        /// When omitted, verifies every architecture present in the lock.
        #[arg(long)]
        arch: Option<String>,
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
    /// Target architecture set: `x86_64`, `aarch64`, `native`, or optional
    /// experimental `dualarch`. Defaults to the lockfile's single/default
    /// target or the host's native architecture.
    #[arg(long)]
    pub arch: Option<String>,
    /// ADR-012 distribution profile preset (0.0.1 supports `offline-full`).
    /// Overrides the lockfile's `profile` when explicitly supplied.
    #[arg(long)]
    pub profile: Option<String>,
    /// Optional minimum ESP size override in MiB (cannot go below Spec 03 floor).
    #[arg(long)]
    pub esp_mib: Option<u64>,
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
    /// Require a specific target architecture set (`x86_64`, `aarch64`, `dualarch`, or `native`).
    #[arg(long)]
    pub arch: Option<String>,
    /// Skip recomputing the dm-verity trees.
    #[arg(long)]
    pub quick: bool,
    /// Also require the image digest and component artifacts to match this `release-manifest.v1.json`.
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
        MediaCmd::Profiles { json } => list_profiles(json),
        MediaCmd::Inspect { image, json } => inspect(&image, json),
        MediaCmd::Cat { image, path } => cat(&image, &path),
        MediaCmd::CheckCore {
            arch,
            image,
            fixture,
        } => check_core(&arch, &image, fixture),
        MediaCmd::CheckLock { lock, arch } => check_lock(&lock, arch.as_deref()),
        MediaCmd::FixtureCore(args) => fixture_core(args),
    }
}

fn parse_target_opt(arg: Option<&str>) -> Result<Option<MediaTarget>> {
    match arg {
        None => Ok(None),
        Some(s) => MediaTarget::parse(s).map(Some).with_context(|| {
            format!("--arch must be native, x86_64, aarch64, or dualarch (got {s:?})")
        }),
    }
}

fn list_profiles(json: bool) -> Result<()> {
    if json {
        let profiles: Vec<serde_json::Value> = DistributionProfile::ALL
            .iter()
            .map(|p| {
                serde_json::json!({
                    "profile": p.as_str(),
                    "supported_in_0_0_1": p.is_supported_in_0_0_1(),
                    "description": p.description(),
                })
            })
            .collect();
        let targets: Vec<serde_json::Value> = MediaTarget::ALL
            .iter()
            .map(|t| {
                serde_json::json!({
                    "target": t.slug(),
                    "experimental": t.is_experimental(),
                    "min_esp_mib": t.min_esp_bytes() / sbm_media::io::MIB,
                    "partitions": t.expected_partitions(),
                    "architectures": t.arches().iter().map(|a| lock::arch_name(*a)).collect::<Vec<_>>(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "profiles": profiles,
                "targets": targets,
            }))?
        );
        return Ok(());
    }
    println!("Distribution profiles (ADR-012):");
    for p in DistributionProfile::ALL {
        let status = if p.is_supported_in_0_0_1() {
            "0.0.1"
        } else {
            "deferred"
        };
        println!("  {:<16} [{:<8}] {}", p.as_str(), status, p.description());
    }
    println!("\nMedia targets (ADR-009):");
    for t in MediaTarget::ALL {
        let status = if t.is_experimental() {
            "experimental"
        } else {
            "recommended"
        };
        println!(
            "  {:<16} [{:<12}] {} partitions, >= {} MiB ESP",
            t.slug(),
            status,
            t.expected_partitions(),
            t.min_esp_bytes() / sbm_media::io::MIB
        );
    }
    Ok(())
}

fn build(args: BuildArgs) -> Result<()> {
    let target = parse_target_opt(args.arch.as_deref())?;
    let profile = args
        .profile
        .as_deref()
        .map(|raw| {
            DistributionProfile::parse(raw).with_context(|| {
                format!(
                    "unknown --profile {raw:?}; run `sbm-install media profiles` to list valid presets"
                )
            })
        })
        .transpose()?;
    let result = assemble::build(&BuildOptions {
        lock_path: args.lock,
        out_dir: args.out_dir,
        git_commit: args.git_commit,
        target,
        profile,
        esp_mib: args.esp_mib,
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
    if let Some(exp) = &result.receipt.experimental_warning {
        println!("NOTE: {exp}");
    }
    println!(
        "candidate: {} (profile={}, target={})",
        result.receipt.candidate, result.receipt.profile, result.receipt.target
    );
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
    let expect_target = parse_target_opt(args.arch.as_deref())?;
    let name = args
        .image
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut extra = Vec::new();
    let mut loaded_manifest: Option<ReleaseManifest> = None;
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
            metadata::validate_release_manifest(&manifest)
                .with_context(|| format!("invalid release manifest {}", path.display()))?;
            let media = manifest
                .media
                .iter()
                .find(|m| m.filename == name)
                .with_context(|| format!("{name} is not listed in {}", path.display()))?;
            if media.sha256 != sha || media.size_bytes != size {
                bail!("{name} differs from the release manifest entry");
            }
            if let Some(expected) = expect_target
                && media.architectures.as_slice() != expected.arches()
            {
                bail!(
                    "{name} in release manifest covers {:?}, expected {:?}",
                    media.architectures,
                    expected.arches()
                );
            }
            extra.push(format!(
                "release manifest {}: {name} sha256, size and schema verified ({} artifacts)",
                manifest.release_version,
                manifest.artifacts.len()
            ));
            loaded_manifest = Some(manifest);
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
            expect_target,
            expect_lab: args.lab,
            skip_verity: args.quick,
        },
    )?;

    // Cross-check the release manifest's `artifacts` against the actual EFI binaries inside the image.
    if let Some(manifest) = &loaded_manifest {
        let actual_arches: Vec<CpuArch> = report
            .arches
            .iter()
            .filter_map(|a| parse_arch(&a.arch))
            .collect();
        if let Some(entry) = manifest.media.iter().find(|m| m.filename == name)
            && entry.architectures != actual_arches
        {
            bail!(
                "release manifest declares architectures {:?} for {name}, but image contains {:?}",
                entry.architectures,
                actual_arches
            );
        }
        for a in &report.arches {
            let arch = parse_arch(&a.arch)
                .with_context(|| format!("unexpected architecture {}", a.arch))?;
            let uefi = manifest
                .artifacts
                .iter()
                .find(|art| art.component == ComponentKind::SbmUefi && art.arch == arch)
                .with_context(|| {
                    format!("release manifest missing sbm-uefi artifact for {}", a.arch)
                })?;
            if uefi.sha256 != a.menu_sha256 || uefi.size_bytes != a.menu_bytes {
                bail!(
                    "release manifest sbm-uefi digest or size ({} vs {}) for {} differs from image",
                    uefi.size_bytes,
                    a.menu_bytes,
                    a.arch
                );
            }
            let uki = manifest
                .artifacts
                .iter()
                .find(|art| art.component == ComponentKind::SbmCoreUki && art.arch == arch)
                .with_context(|| {
                    format!(
                        "release manifest missing sbm-core-uki artifact for {}",
                        a.arch
                    )
                })?;
            if uki.sha256 != a.uki_sha256 || uki.size_bytes != a.uki_bytes {
                bail!(
                    "release manifest sbm-core-uki digest or size ({} vs {}) for {} differs from image",
                    uki.size_bytes,
                    a.uki_bytes,
                    a.arch
                );
            }
        }
        extra.push(format!(
            "release manifest: all {} embedded EFI artifact digest(s) match image",
            report.arches.len() * 2
        ));
    }

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if report.fixture {
        println!("WARNING: {}", metadata::FIXTURE_WARNING);
    }
    if report.experimental {
        println!("NOTE: {}", metadata::EXPERIMENTAL_DUALARCH_WARNING);
    }
    println!(
        "candidate: {} (profile={}, target={}, {} bytes)",
        report.candidate, report.profile, report.target, report.image_bytes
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
        package_manifest: None,
        package_manifest_sha256: None,
        package_licenses: None,
        package_licenses_sha256: None,
        signature_bundle_url: None,
    };
    let core = sbm_media::core_input::load_core(image, &locked, arch)?;
    println!("{}", serde_json::to_string_pretty(&core.summary)?);
    Ok(())
}

fn check_lock(lock_path: &Path, arch_arg: Option<&str>) -> Result<()> {
    let (lock, lock_sha) = lock::load(lock_path)?;
    let target = parse_target_opt(arch_arg)?;
    let inputs = match target {
        Some(t) => lock.inputs_for(t)?,
        None => lock.inputs(),
    };
    println!("lock {} sha256 {lock_sha}", lock_path.display());
    if let Some(t) = target {
        println!("target: {}", t.slug());
    }
    let is_fixture = target.map_or_else(|| lock.is_fixture(), |t| lock.is_fixture_for(t));
    if is_fixture {
        println!("WARNING: this lock pins fixture inputs");
    }
    let mut bad = 0;
    for (role, arch, input) in inputs {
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
        for (kind, rel, expected) in [
            (
                "package_manifest",
                input.package_manifest.as_deref(),
                input.package_manifest_sha256.as_deref(),
            ),
            (
                "package_licenses",
                input.package_licenses.as_deref(),
                input.package_licenses_sha256.as_deref(),
            ),
        ] {
            if let (Some(rel), Some(expected)) = (rel, expected) {
                let p = lock::resolve_relative(lock_path, rel);
                match file_sha256(&p) {
                    Ok((sha, size)) if sha == expected => println!(
                        "ok   {role}.{}.{kind} {} ({size} bytes)",
                        lock::arch_name(arch),
                        p.display()
                    ),
                    Ok((sha, _)) => {
                        bad += 1;
                        println!(
                            "FAIL {role}.{}.{kind} {} has {sha}, lock pins {expected}",
                            lock::arch_name(arch),
                            p.display()
                        );
                    }
                    Err(e) => {
                        bad += 1;
                        println!("FAIL {role}.{}.{kind} {e}", lock::arch_name(arch));
                    }
                }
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
