//! Assemble one dual-architecture GPT medium from locked inputs.
//!
//! Order of operations: validate every input, plan the layout, write the
//! raw image to a staged `.partial` file, verify that file end to end, and
//! only then rename it into place and derive the compressed form, sidecars,
//! release manifest and receipt. Any failure removes the staged file.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sbm_protocol::{BootPolicy, OfflineBehavior, RecoveryManifest, RecoverySlotDescriptor};
use sbm_types::{CpuArch, ReleaseManifest, ReleaseMedia};
use sha2::{Digest, Sha256};

use crate::core_input::{self, CoreInput, MenuInput, efi_path, slot_uki_path};
use crate::error::{MediaError, Result};
use crate::esp::{self, EspContents};
use crate::gpt::{self, GptPartition, Guid, SECTOR, types};
use crate::io::{MIB, align_up, copy_range, sha256_file, sha256_hex};
use crate::lock::{self, ARCHES, MediaLock, arch_name};
use crate::metadata::{
    self, BuildReceipt, ComponentRecord, EspRecord, FIXTURE_WARNING, FileRecord, MEDIA_SCHEMA,
    MediaDescription, OutputRecord, PartitionRecord, RECEIPT_SCHEMA, ToolRecord, paths,
};
use crate::safety::{FileIdentity, create_staged_output, reject_device_path, write_small_output};
use crate::verify::{self, VerifyOptions};

pub const ALIGN_SECTORS: u64 = MIB / SECTOR;
pub const DEFAULT_ZSTD_LEVEL: i32 = 9;
pub const ACTIVE_SLOT: &str = "slot-a";

#[derive(Debug, Clone)]
pub struct BuildOptions {
    pub lock_path: PathBuf,
    pub out_dir: PathBuf,
    /// Commit of the release coordination, recorded in ReleaseManifest.
    pub git_commit: String,
    pub zstd_level: i32,
    pub compress: bool,
    /// Lab-only: preselect a target through a one-shot policy. The result
    /// is a different, explicitly named image that is never released.
    pub lab_one_shot: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BuildResult {
    pub raw: PathBuf,
    pub zst: Option<PathBuf>,
    pub release_manifest: PathBuf,
    pub receipt_path: PathBuf,
    pub receipt: BuildReceipt,
}

pub fn media_basename(lock: &MediaLock, lab: bool) -> String {
    let mut name = format!("sbm-{}-uefi-dualarch", lock.release_version);
    if lock.is_fixture() {
        name.push_str("-fixture");
    }
    if lab {
        name.push_str("-lab");
    }
    name
}

/// The policy shipped on the medium: sbm-uefi's own first-boot defaults
/// (`fresh_policy()` at the pinned revision), written out so the medium
/// carries an explicit, inspectable initial configuration.
pub fn initial_policy(lab_one_shot: Option<&str>) -> BootPolicy {
    BootPolicy {
        schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
        policy_revision: 0,
        default_target: None,
        fallback_target: None,
        timeout_seconds: 65535,
        one_shot: lab_one_shot.map(|target| sbm_protocol::OneShotBoot {
            target_id: sbm_types::BootTargetId(target.to_string()),
            command_id: Some("sbm-lab-one-shot".into()),
            expires_at_unix: None,
            consumed: false,
        }),
        max_failed_attempts: 3,
        network_policy_timeout_ms: 3000,
        allow_remote_boot_select: false,
        offline_behavior: OfflineBehavior::UseLocalPolicy,
    }
}

pub fn recovery_manifest(cores: &[CoreInput]) -> RecoveryManifest {
    RecoveryManifest {
        schema_version: sbm_types::SCHEMA_VERSION_V1.to_string(),
        active_slot: ACTIVE_SLOT.to_string(),
        slots: cores
            .iter()
            .map(|core| RecoverySlotDescriptor {
                slot_name: ACTIVE_SLOT.to_string(),
                uki_efi_path: efi_path(&slot_uki_path(ACTIVE_SLOT, core.arch)),
                sha256: sha256_hex(&core.uki),
                version: core.locked.version.clone(),
                healthy: true,
            })
            .collect(),
    }
}

fn attributes_text(bits: u64) -> String {
    format!("{bits:#018x}")
}

pub fn partition_record(p: &GptPartition, sha256: Option<String>) -> PartitionRecord {
    PartitionRecord {
        number: p.number,
        name: p.name.clone(),
        type_name: p.type_name().to_string(),
        type_guid: p.type_guid.to_string(),
        partuuid: p.unique_guid.to_string(),
        first_lba: p.first_lba,
        last_lba: p.last_lba,
        attributes: attributes_text(p.attributes),
        bytes: p.size(),
        sha256,
    }
}

fn component_records(menus: &[MenuInput], cores: &[CoreInput]) -> Vec<ComponentRecord> {
    let mut out = Vec::new();
    for m in menus {
        out.push(ComponentRecord {
            role: "menu".into(),
            arch: arch_name(m.arch).into(),
            source: m.locked.source.clone(),
            revision: m.locked.revision.clone(),
            version: m.locked.version.clone(),
            sha256: m.sha256.clone(),
            fixture: m.locked.fixture,
            uki_sha256: None,
            roothash: None,
        });
    }
    for c in cores {
        out.push(ComponentRecord {
            role: "core".into(),
            arch: arch_name(c.arch).into(),
            source: c.locked.source.clone(),
            revision: c.locked.revision.clone(),
            version: c.locked.version.clone(),
            sha256: c.summary.image_sha256.clone(),
            fixture: c.locked.fixture,
            uki_sha256: Some(c.summary.uki_sha256.clone()),
            roothash: Some(c.summary.roothash.clone()),
        });
    }
    out
}

/// Planned partition table for the five-partition layout.
pub fn plan_partitions(
    esp_bytes: u64,
    esp_guid: Guid,
    cores: &[CoreInput],
) -> Result<(Vec<GptPartition>, u64)> {
    let mut parts = Vec::new();
    let mut next = ALIGN_SECTORS;
    let esp_sectors = esp_bytes / SECTOR;
    parts.push(GptPartition {
        number: 1,
        type_guid: types::esp(),
        unique_guid: esp_guid,
        first_lba: next,
        last_lba: next + esp_sectors - 1,
        attributes: 0,
        name: "esp".into(),
    });
    next = align_up(next + esp_sectors, ALIGN_SECTORS);
    let mut number = 2;
    for core in cores {
        for source in [&core.root, &core.verity] {
            let sectors = source.sectors();
            parts.push(GptPartition {
                number,
                type_guid: source.type_guid,
                unique_guid: source.unique_guid,
                first_lba: next,
                last_lba: next + sectors - 1,
                attributes: source.attributes,
                name: source.name.clone(),
            });
            number += 1;
            next = align_up(next + sectors, ALIGN_SECTORS);
        }
    }
    let total = align_up(next + 1 + gpt::ENTRY_SECTORS, ALIGN_SECTORS);
    let (_, last_usable) = gpt::usable_range(total);
    if parts.iter().any(|p| p.last_lba > last_usable) {
        return Err(MediaError::Layout(
            "partitions overrun the backup GPT".into(),
        ));
    }
    Ok((parts, total))
}

struct Loaded {
    lock: MediaLock,
    lock_sha256: String,
    menus: Vec<MenuInput>,
    cores: Vec<CoreInput>,
}

fn load_inputs(lock_path: &Path) -> Result<Loaded> {
    let (lock, lock_sha256) = lock::load(lock_path)?;
    let mut menus = Vec::new();
    for arch in ARCHES {
        let locked = lock.menu.get(arch);
        menus.push(core_input::load_menu(
            &lock::resolve(lock_path, locked),
            locked,
            arch,
        )?);
    }
    let mut cores = Vec::new();
    for arch in ARCHES {
        let locked = lock.core.get(arch);
        cores.push(core_input::load_core(
            &lock::resolve(lock_path, locked),
            locked,
            arch,
        )?);
    }
    if cores[0].uki_info.roothash == cores[1].uki_info.roothash {
        return Err(MediaError::input(
            "core",
            "both architectures carry the same root hash",
        ));
    }
    Ok(Loaded {
        lock,
        lock_sha256,
        menus,
        cores,
    })
}

fn derive_seed(
    lock: &MediaLock,
    menus: &[MenuInput],
    cores: &[CoreInput],
    lab: Option<&str>,
) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(lock.release_version.as_bytes());
    h.update(lock.source_date_epoch.to_le_bytes());
    h.update([u8::from(lock.is_fixture())]);
    for m in menus {
        h.update(m.sha256.as_bytes());
    }
    for c in cores {
        h.update(c.summary.image_sha256.as_bytes());
    }
    if let Some(target) = lab {
        h.update(b"lab-one-shot");
        h.update(target.as_bytes());
    }
    h.finalize().to_vec()
}

fn esp_contents(
    menus: &[MenuInput],
    cores: &[CoreInput],
    lab_one_shot: Option<&str>,
) -> Result<EspContents> {
    let mut contents = EspContents::default();
    for m in menus {
        let path = match m.arch {
            CpuArch::Aarch64 => paths::BOOT_AA64,
            _ => paths::BOOT_X64,
        };
        contents.add_file(path, m.bytes.clone());
    }
    for c in cores {
        contents.add_file(&slot_uki_path(ACTIVE_SLOT, c.arch), c.uki.clone());
    }
    contents.add_file(
        paths::RECOVERY_MANIFEST,
        metadata::to_json(&recovery_manifest(cores))?,
    );
    contents.add_file(
        paths::POLICY,
        metadata::to_json(&initial_policy(lab_one_shot))?,
    );
    contents.add_dir(paths::STATE_DIR);
    contents.add_dir(paths::HANDOFF_DIR);
    Ok(contents)
}

fn write_raw(
    out: &File,
    total_sectors: u64,
    disk_guid: Guid,
    parts: &[GptPartition],
    cores: &[CoreInput],
) -> Result<()> {
    out.set_len(total_sectors * SECTOR)
        .map_err(|e| MediaError::io("raw output", e))?;
    for (i, core) in cores.iter().enumerate() {
        let root_dst = &parts[1 + 2 * i];
        let verity_dst = &parts[2 + 2 * i];
        for (src, dst) in [(&core.root, root_dst), (&core.verity, verity_dst)] {
            if src.sectors() != dst.sectors() || src.unique_guid != dst.unique_guid {
                return Err(MediaError::Layout(format!(
                    "partition plan for {} does not match its source",
                    src.name
                )));
            }
            copy_range(
                &core.image.file,
                src.offset(),
                out,
                dst.offset(),
                src.size(),
            )
            .map_err(|e| MediaError::io(&core.path, e))?;
        }
    }
    gpt::write_gpt(out, total_sectors, disk_guid, parts)
}

fn compress(raw: &Path, dst: &Path, level: i32, inputs: &[&FileIdentity]) -> Result<String> {
    let src = crate::safety::open_regular_input(raw)?;
    let mut staged = create_staged_output(dst, inputs)?;
    {
        let mut encoder = zstd::stream::Encoder::new(&mut staged.file, level)
            .map_err(|e| MediaError::io(dst, e))?;
        encoder
            .include_checksum(true)
            .map_err(|e| MediaError::io(dst, e))?;
        encoder
            .set_pledged_src_size(Some(src.size))
            .map_err(|e| MediaError::io(dst, e))?;
        let mut reader = &src.file;
        std::io::copy(&mut reader, &mut encoder).map_err(|e| MediaError::io(raw, e))?;
        encoder.finish().map_err(|e| MediaError::io(dst, e))?;
    }
    // Prove the compressed stream expands to the exact raw bytes.
    let raw_sha = sha256_file(&src.file).map_err(|e| MediaError::io(raw, e))?;
    std::io::Seek::seek(&mut staged.file, std::io::SeekFrom::Start(0))
        .map_err(|e| MediaError::io(dst, e))?;
    let mut decoder =
        zstd::stream::Decoder::new(&staged.file).map_err(|e| MediaError::io(dst, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; MIB as usize];
    loop {
        let n = decoder.read(&mut buf).map_err(|e| MediaError::io(dst, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    if hex::encode(hasher.finalize()) != raw_sha {
        return Err(MediaError::Verify(
            "zstd stream does not expand to the raw image".into(),
        ));
    }
    let path = staged.commit()?;
    let file = crate::safety::open_regular_input(&path)?;
    sha256_file(&file.file).map_err(|e| MediaError::io(&path, e))
}

fn output_record(path: &Path, sha256: &str) -> Result<OutputRecord> {
    let size = crate::safety::require_regular_file(path)?;
    Ok(OutputRecord {
        filename: path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default(),
        size_bytes: size,
        sha256: sha256.to_string(),
    })
}

/// Build the medium described by `opts.lock_path` into `opts.out_dir`.
pub fn build(opts: &BuildOptions) -> Result<BuildResult> {
    reject_device_path(&opts.out_dir)?;
    if opts.git_commit.len() != 40 || !opts.git_commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MediaError::input(
            "git_commit",
            "must be a full 40-digit commit",
        ));
    }
    // Validate every input before anything is created on disk.
    let Loaded {
        lock,
        lock_sha256,
        menus,
        cores,
    } = load_inputs(&opts.lock_path)?;
    std::fs::create_dir_all(&opts.out_dir).map_err(|e| MediaError::io(&opts.out_dir, e))?;
    let lab = opts.lab_one_shot.as_deref();
    let seed = derive_seed(&lock, &menus, &cores, lab);
    let disk_guid = Guid::derive("disk", &[&seed]);
    let esp_guid = Guid::derive("esp", &[&seed]);
    let volume_id = {
        let g = Guid::derive("fat-volume-id", &[&seed]).0;
        u32::from_le_bytes([g[0], g[1], g[2], g[3]])
    };
    let fixture = lock.is_fixture();
    let label = if fixture { "SBM-FIXTURE" } else { "SBM" };

    let mut contents = esp_contents(&menus, &cores, lab)?;
    // Reserve room for media.json (a few KiB) in the size calculation.
    let esp_bytes = esp::esp_size_for(
        contents.payload_bytes() + 64 * 1024,
        contents.files.len() + 1,
    );
    let (parts, total_sectors) = plan_partitions(esp_bytes, esp_guid, &cores)?;

    let components = component_records(&menus, &cores);
    let mut partition_records = vec![partition_record(&parts[0], None)];
    for (i, core) in cores.iter().enumerate() {
        partition_records.push(partition_record(
            &parts[1 + 2 * i],
            Some(core.summary.root_sha256.clone()),
        ));
        partition_records.push(partition_record(
            &parts[2 + 2 * i],
            Some(core.summary.verity_sha256.clone()),
        ));
    }
    let candidate = if fixture { "fixture" } else { "release" };
    let warning = fixture.then(|| FIXTURE_WARNING.to_string());
    let media = MediaDescription {
        schema: MEDIA_SCHEMA.into(),
        release_version: lock.release_version.clone(),
        channel: channel_name(lock.channel),
        candidate: if lab.is_some() {
            format!("{candidate}-lab")
        } else {
            candidate.into()
        },
        warning: warning.clone(),
        source_date_epoch: lock.source_date_epoch,
        sbm_common_revision: lock.sbm_common_revision.clone(),
        components: components.clone(),
        partitions: partition_records.clone(),
        files: contents
            .files
            .iter()
            .map(|(path, bytes)| FileRecord {
                path: path.clone(),
                size: bytes.len() as u64,
                sha256: sha256_hex(bytes),
            })
            .collect(),
    };
    contents.add_file(paths::MEDIA, metadata::to_json(&media)?);

    let base = media_basename(&lock, lab.is_some());
    let raw_path = opts.out_dir.join(format!("{base}.raw"));
    let identities: Vec<&FileIdentity> = menus
        .iter()
        .map(|m| &m.identity)
        .chain(cores.iter().map(|c| &c.image.identity))
        .collect();
    let staged = create_staged_output(&raw_path, &identities)?;
    write_raw(&staged.file, total_sectors, disk_guid, &parts, &cores)?;
    let esp_report = esp::build(
        &staged.file,
        parts[0].offset(),
        parts[0].size(),
        volume_id,
        label,
        lock.source_date_epoch,
        &contents,
    )?;
    if esp_report.free_bytes < esp::MIN_FREE_BYTES {
        return Err(MediaError::Layout(format!(
            "ESP has {} bytes free, need {}",
            esp_report.free_bytes,
            esp::MIN_FREE_BYTES
        )));
    }
    staged
        .file
        .sync_all()
        .map_err(|e| MediaError::io(staged.partial_path(), e))?;

    // Full verification of the staged bytes before they get a final name.
    let report = verify::verify_image(
        staged.partial_path(),
        &VerifyOptions {
            expect_fixture: Some(fixture),
            expect_lab: lab.is_some(),
            skip_verity: false,
        },
    )?;
    let raw_sha =
        sha256_file(&staged.file).map_err(|e| MediaError::io(staged.partial_path(), e))?;
    let raw_final = staged.commit()?;
    let mut outputs = vec![output_record(&raw_final, &raw_sha)?];
    write_small_output(
        &opts.out_dir.join(format!("{base}.raw.sha256")),
        metadata::sidecar(&raw_sha, &format!("{base}.raw")).as_bytes(),
    )?;

    let mut zst_final = None;
    if opts.compress {
        let zst_path = opts.out_dir.join(format!("{base}.raw.zst"));
        let zst_sha = compress(&raw_final, &zst_path, opts.zstd_level, &identities)?;
        write_small_output(
            &opts.out_dir.join(format!("{base}.raw.zst.sha256")),
            metadata::sidecar(&zst_sha, &format!("{base}.raw.zst")).as_bytes(),
        )?;
        outputs.push(output_record(&zst_path, &zst_sha)?);
        zst_final = Some(zst_path);
    }

    let manifest = ReleaseManifest {
        schema_version: sbm_types::RELEASE_MANIFEST_SCHEMA_VERSION_V1_1.to_string(),
        release_version: lock.release_version.clone(),
        channel: lock.channel,
        published_at_unix: lock.source_date_epoch,
        git_commit: opts.git_commit.to_ascii_lowercase(),
        minimum_protocol_major: sbm_protocol::PROTOCOL_V1.major,
        minimum_protocol_minor: sbm_protocol::PROTOCOL_V1.minor,
        artifacts: Vec::new(),
        media: outputs
            .iter()
            .map(|o| ReleaseMedia {
                filename: o.filename.clone(),
                size_bytes: o.size_bytes,
                sha256: o.sha256.clone(),
                architectures: ARCHES.to_vec(),
            })
            .collect(),
    };
    let manifest_path = opts.out_dir.join(if lab.is_some() {
        "release-manifest-lab.json"
    } else {
        "release-manifest.json"
    });
    write_small_output(&manifest_path, &metadata::to_json(&manifest)?)?;

    let receipt = BuildReceipt {
        schema: RECEIPT_SCHEMA.into(),
        release_version: lock.release_version.clone(),
        channel: channel_name(lock.channel),
        candidate: media.candidate.clone(),
        warning,
        source_date_epoch: lock.source_date_epoch,
        git_commit: opts.git_commit.to_ascii_lowercase(),
        sbm_common_revision: lock.sbm_common_revision.clone(),
        lock_sha256,
        tool: ToolRecord {
            name: "sbm-install".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            zstd_library: zstd_version(),
            zstd_level: opts.zstd_level,
        },
        components,
        disk_guid: disk_guid.to_string(),
        sector_size: SECTOR,
        partitions: partition_records,
        esp: EspRecord {
            fat_type: esp_report.fat_type.clone(),
            volume_id: esp_report.volume_id.clone(),
            volume_label: esp_report.volume_label.clone(),
            bytes: parts[0].size(),
            free_bytes: esp_report.free_bytes,
            files: esp_report
                .files
                .iter()
                .map(|f| FileRecord {
                    path: f.path.clone(),
                    size: f.size,
                    sha256: f.sha256.clone(),
                })
                .collect(),
        },
        verified: report.checks.clone(),
        outputs,
    };
    let receipt_path = opts.out_dir.join(if lab.is_some() {
        "build-receipt-lab.json"
    } else {
        "build-receipt.json"
    });
    write_small_output(&receipt_path, &metadata::to_json(&receipt)?)?;
    Ok(BuildResult {
        raw: raw_final,
        zst: zst_final,
        release_manifest: manifest_path,
        receipt_path,
        receipt,
    })
}

pub fn channel_name(channel: sbm_types::ReleaseChannel) -> String {
    serde_json::to_value(channel)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".into())
}

pub fn zstd_version() -> String {
    let n = zstd::zstd_safe::version_number();
    format!("{}.{}.{}", n / 10000, n / 100 % 100, n % 100)
}

/// Write `bytes` to a new staged output file (used by fixture tooling).
pub fn write_file(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let mut staged = create_staged_output(path, &[])?;
    staged
        .file
        .write_all(bytes)
        .map_err(|e| MediaError::io(path, e))?;
    staged.commit()
}
