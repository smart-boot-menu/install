//! End-to-end tests for read-only discovery, install/uninstall planning,
//! image-file-only execution, preservation, host-disk safeguards, fault
//! injection, rollback and restore.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use fatfs::{FatType, FileSystem, FsOptions};
use sbm_exec::{
    FaultInjection, FaultPoint, InstallExecOptions, LogEntry, TargetImage, UninstallExecOptions,
    execute_install, execute_uninstall, restore,
};
use sbm_media::assemble::{self, BuildOptions};
use sbm_media::esp::{self, EspContents};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::gpt::{self, GptPartition, Guid, types};
use sbm_media::io::{MIB, Slice, read_vec_at, sha256_file, sha256_range, write_at};
use sbm_media::pe::{self, MACHINE_AARCH64, MACHINE_X86_64};
use sbm_media::profile::{DistributionProfile, MediaTarget};
use sbm_plan::detect::Content;
use sbm_plan::esp_scan::{LoaderKind, SbmPresence};
use sbm_plan::{
    GateStatus, InstallOptions, MediaCheck, SecureBootInput, UninstallOptions, acks, discover,
    plan_install, plan_uninstall, verify_media,
};
use sbm_types::{CpuArch, PartitionProtectionClass};

const EPOCH: i64 = 1_795_651_200;
const NOW_MS: u64 = 1_795_651_200_000;
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn scratch_root() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sbm-exec-it");
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

fn scratch_dir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(scratch_root())
        .expect("scratch dir")
}

fn menu_efi(machine: u16) -> Vec<u8> {
    let sbat = format!(
        "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nSBM-EXEC-TEST-{machine:04x},1,test,menu,0.0.1,https://example.invalid\n"
    );
    pe::append_sections(
        &fixture::synthetic_efi_app(machine),
        &[(".sbat", sbat.as_bytes())],
        "menu",
    )
    .expect("menu")
}

struct SharedMedia {
    raw_path: PathBuf,
    sidecar_path: PathBuf,
    manifest_path: PathBuf,
}

fn shared_media() -> &'static SharedMedia {
    static MEDIA: OnceLock<SharedMedia> = OnceLock::new();
    MEDIA.get_or_init(|| {
        // Reuse a single deterministic, immutable fixture medium across runs
        // and across concurrent test processes (e.g. `cargo-nextest`). Build
        // into a private staging directory and atomically publish into place.
        let dir = scratch_root().join("shared-media-v2");
        let raw_path = dir.join("out/sbm-0.0.1-uefi-dualarch-fixture.raw");
        let sidecar_path = PathBuf::from(format!("{}.sha256", raw_path.display()));
        let manifest_path = dir.join("out/release-manifest.v1.json");
        let ready = || raw_path.is_file() && sidecar_path.is_file() && manifest_path.is_file();

        if !ready() {
            let lock_file = scratch_root().join("shared-media-v2.lock");
            let mut acquired = false;
            for _ in 0..600 {
                if ready() {
                    break;
                }
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_file)
                {
                    Ok(_) => {
                        acquired = true;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    Err(e) => panic!("create shared-media lock: {e}"),
                }
            }
            if acquired && !ready() {
                let stage = scratch_dir("shared-media-stage");
                let sdir = stage.path();
                let mut lock = format!(
                    "schema = \"sbm-install.media-lock.v1\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = {EPOCH}\nsbm_common_revision = \"b3c77141504be71bfad6602d8df628f84f704c7b\"\n"
                );
                for (arch, tag, mach) in [
                    (CpuArch::X86_64, "x86_64", MACHINE_X86_64),
                    (CpuArch::Aarch64, "aarch64", MACHINE_AARCH64),
                ] {
                    let menu_name = format!("menu-{tag}.efi");
                    let menu_path = sdir.join(&menu_name);
                    std::fs::write(&menu_path, menu_efi(mach)).expect("menu");
                    let menu_sha =
                        sha256_file(&File::open(&menu_path).expect("open")).expect("hash");
                    lock.push_str(&format!(
                        "\n[menu.{tag}]\npath = \"{menu_name}\"\nsha256 = \"{menu_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = false\n",
                        "1".repeat(40)
                    ));

                    let core_name = format!("core-{tag}.raw");
                    let core_path = sdir.join(&core_name);
                    fixture::build_core_fixture(
                        &CoreFixtureSpec {
                            arch,
                            base_efi: fixture::synthetic_efi_app(mach),
                            version: "0.0.1-fixture".into(),
                            source_date_epoch: EPOCH,
                            data_mib: 1,
                        },
                        &core_path,
                    )
                    .expect("core fixture");
                    let core_sha =
                        sha256_file(&File::open(&core_path).expect("open")).expect("hash");
                    lock.push_str(&format!(
                        "\n[core.{tag}]\npath = \"{core_name}\"\nsha256 = \"{core_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = true\n",
                        "1".repeat(40)
                    ));
                }
                let lock_path = sdir.join("media.lock.toml");
                std::fs::write(&lock_path, lock).expect("lock");
                let _built = assemble::build(&BuildOptions {
                    lock_path,
                    out_dir: sdir.join("out"),
                    git_commit: COMMIT.into(),
                    target: Some(MediaTarget::DualArch),
                    profile: DistributionProfile::OfflineFull,
                    esp_mib: None,
                    zstd_level: 3,
                    compress: false,
                    lab_one_shot: None,
                })
                .expect("build fixture medium");
                if dir.exists() {
                    let _ = std::fs::remove_dir_all(&dir);
                }
                let persisted = stage.keep();
                std::fs::rename(&persisted, &dir).expect("publish shared-media");
            }
            if acquired {
                let _ = std::fs::remove_file(&lock_file);
            }
        }
        assert!(ready(), "shared-media not ready at {}", dir.display());
        SharedMedia {
            raw_path,
            sidecar_path,
            manifest_path,
        }
    })
}

fn verified_media() -> sbm_plan::VerifiedMedia {
    let m = shared_media();
    verify_media(
        &m.raw_path,
        &MediaCheck {
            sidecar: Some(&m.sidecar_path),
            release_manifest: Some(&m.manifest_path),
        },
    )
    .expect("verify shared media")
}

/// Helper to create a synthetic GPT disk image file with FAT16 ESP(s) and
/// arbitrary additional partitions, plus optional unallocated tail space.
struct SyntheticPart {
    number: u32,
    type_guid: Guid,
    name: String,
    size_mib: u64,
    attributes: u64,
    init: PartInit,
}

enum PartInit {
    Fat16 {
        label: String,
        volume_id: u32,
        contents: EspContents,
    },
    RawPrefix {
        offset: usize,
        bytes: Vec<u8>,
    },
    Zeroed,
}

fn make_target(dir: &Path, name: &str, total_mib: u64, parts: Vec<SyntheticPart>) -> PathBuf {
    let path = dir.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .expect("create target");
    let total_sectors = total_mib * 2048;
    file.set_len(total_sectors * gpt::SECTOR).expect("set_len");

    let mut gpt_parts = Vec::new();
    let mut cursor_lba = 2048u64;
    for p in &parts {
        let sectors = p.size_mib * 2048;
        let first_lba = cursor_lba;
        let last_lba = first_lba + sectors - 1;
        cursor_lba = last_lba + 1;
        let unique_guid = Guid::derive(
            &format!("target-{name}-part-{}", p.number),
            &[p.name.as_bytes()],
        );
        gpt_parts.push(GptPartition {
            number: p.number,
            type_guid: p.type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes: p.attributes,
            name: p.name.clone(),
        });
    }
    let disk_guid = Guid::derive(&format!("target-disk-{name}"), &[&total_mib.to_le_bytes()]);
    gpt::write_gpt(&file, total_sectors, disk_guid, &gpt_parts).expect("write gpt");

    for (spec, gp) in parts.iter().zip(&gpt_parts) {
        match &spec.init {
            PartInit::Fat16 {
                label,
                volume_id,
                contents,
            } => {
                esp::format_with(
                    &file,
                    gp.offset(),
                    gp.size(),
                    FatType::Fat16,
                    4096,
                    *volume_id,
                    label,
                    EPOCH,
                    contents,
                )
                .expect("format fat16");
            }
            PartInit::RawPrefix { offset, bytes } => {
                write_at(&file, gp.offset() + *offset as u64, bytes).expect("write prefix");
            }
            PartInit::Zeroed => {}
        }
    }
    file.sync_all().expect("sync");
    path
}

fn bitlocker_boot_sector() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[3..11].copy_from_slice(b"-FVE-FS-");
    b[510] = 0x55;
    b[511] = 0xAA;
    b
}

fn make_windows_bitlocker_target(dir: &Path) -> PathBuf {
    let bootmgfw = fixture::synthetic_efi_app(MACHINE_X86_64);
    let mut esp = EspContents::default();
    esp.add_file("EFI/Microsoft/Boot/bootmgfw.efi", bootmgfw.clone());
    esp.add_file("EFI/Microsoft/Boot/BCD", b"windows-bcd-data".to_vec());
    esp.add_file("EFI/BOOT/BOOTX64.EFI", bootmgfw);
    make_target(
        dir,
        "windows-bitlocker.raw",
        48,
        vec![
            SyntheticPart {
                number: 1,
                type_guid: types::esp(),
                name: "EFI system partition".into(),
                size_mib: 16,
                attributes: 0,
                init: PartInit::Fat16 {
                    label: "SYSTEM".into(),
                    volume_id: 0x1122_3344,
                    contents: esp,
                },
            },
            SyntheticPart {
                number: 2,
                type_guid: types::microsoft_reserved(),
                name: "Microsoft reserved partition".into(),
                size_mib: 2,
                attributes: 0,
                init: PartInit::Zeroed,
            },
            SyntheticPart {
                number: 3,
                type_guid: types::microsoft_basic_data(),
                name: "Basic data partition".into(),
                size_mib: 8,
                attributes: 0,
                init: PartInit::RawPrefix {
                    offset: 0,
                    bytes: bitlocker_boot_sector(),
                },
            },
            SyntheticPart {
                number: 4,
                type_guid: types::windows_recovery(),
                name: "Windows recovery".into(),
                size_mib: 2,
                attributes: gpt::ATTR_REQUIRED,
                init: PartInit::RawPrefix {
                    offset: 3,
                    bytes: b"NTFS    ".to_vec(),
                },
            },
        ],
    )
}

fn make_linux_bls_target(dir: &Path) -> PathBuf {
    let efi = fixture::synthetic_efi_app(MACHINE_X86_64);
    let mut esp = EspContents::default();
    esp.add_file("EFI/systemd/systemd-bootx64.efi", efi.clone());
    esp.add_file("EFI/ubuntu/shimx64.efi", efi.clone());
    esp.add_file("EFI/ubuntu/grubx64.efi", efi);
    esp.add_file(
        "loader/entries/fedora.conf",
        b"title Fedora\nlinux /vmlinuz\n".to_vec(),
    );
    esp.add_file("loader/loader.conf", b"default fedora.conf\n".to_vec());
    make_target(
        dir,
        "linux-bls.raw",
        48,
        vec![
            SyntheticPart {
                number: 1,
                type_guid: types::esp(),
                name: "ESP".into(),
                size_mib: 16,
                attributes: 0,
                init: PartInit::Fat16 {
                    label: "ESP".into(),
                    volume_id: 0x5566_7788,
                    contents: esp,
                },
            },
            SyntheticPart {
                number: 2,
                type_guid: types::linux_luks(),
                name: "cryptroot".into(),
                size_mib: 8,
                attributes: 0,
                init: PartInit::RawPrefix {
                    offset: 0,
                    bytes: b"LUKS\xba\xbe\x00\x02".to_vec(),
                },
            },
            SyntheticPart {
                number: 3,
                type_guid: types::linux_generic(),
                name: "boot".into(),
                size_mib: 4,
                attributes: 0,
                init: PartInit::RawPrefix {
                    offset: 1024 + 56,
                    bytes: vec![0x53, 0xEF],
                },
            },
        ],
    )
}

fn has_gate(gates: &[sbm_plan::Gate], id: &str, status: GateStatus) -> bool {
    gates.iter().any(|g| g.id == id && g.status == status)
}

#[test]
fn windows_bitlocker_install_preserves_os_and_uninstall_restores() {
    let dir = scratch_dir("win-bl");
    let target = make_windows_bitlocker_target(dir.path());
    let before = discover(&target).expect("discover");
    assert_eq!(
        before.partitions[0].protection,
        PartitionProtectionClass::ProtectedEsp
    );
    assert_eq!(before.partitions[2].content, Content::Bitlocker);
    assert_eq!(
        before.partitions[2].protection,
        PartitionProtectionClass::ProtectedEncrypted
    );
    let esp_before = before.partitions[0].esp.as_ref().expect("esp");
    assert!(
        esp_before
            .loaders
            .iter()
            .any(|l| l.kind == LoaderKind::WindowsBootManager)
    );
    let fb_loader = esp_before
        .loaders
        .iter()
        .find(|l| l.kind == LoaderKind::RemovableFallback)
        .expect("fallback");
    assert_eq!(
        fb_loader.copy_of.as_deref(),
        Some("EFI/Microsoft/Boot/bootmgfw.efi")
    );

    let bitlocker_part = &before.gpt.partitions[2];
    let bl_sha_before = sha256_range(
        &File::open(&target).expect("open"),
        bitlocker_part.offset(),
        bitlocker_part.size(),
    )
    .expect("hash bl");

    let media = verified_media();
    let plan = plan_install(
        &before,
        &media,
        &InstallOptions {
            arch: None, // inferred as x86_64 from bootmgfw.efi
            esp: None,
            secure_boot: SecureBootInput::Disabled,
            write_fallback: true, // EFI/BOOT/BOOTX64.EFI exists -> must NOT overwrite!
            now_unix_ms: NOW_MS,
        },
    );
    assert!(!plan.blocked, "gates: {:?}", plan.gates);
    assert_eq!(plan.arch, Some(CpuArch::X86_64));
    assert!(has_gate(&plan.gates, "bitlocker", GateStatus::Warn));
    assert!(has_gate(
        &plan.gates,
        "windows-hibernation",
        GateStatus::Warn
    ));
    assert!(has_gate(&plan.gates, "fallback", GateStatus::Warn));
    assert!(plan.required_acks.contains(&acks::BITLOCKER.to_string()));
    assert!(plan.required_acks.contains(&acks::FIXTURE.to_string()));
    assert!(plan.boot_registration.fallback_path.is_none());
    assert!(!plan.boot_registration.boot_order_changed);
    assert_eq!(plan.boot_registration.firmware_boot_entry, "not-written");

    // Preflight rejects missing acks or wrong confirm without touching target.
    let target_sha_before = sha256_file(&File::open(&target).expect("open")).expect("hash");
    let err = execute_install(
        &plan,
        &shared_media().raw_path,
        &target,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &[acks::FIXTURE.to_string()], // missing BITLOCKER ack
            backup_dir: &dir.path().join("bak-fail"),
            log_path: &dir.path().join("fail.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect_err("missing ack must fail");
    assert!(err.to_string().contains(acks::BITLOCKER));
    assert_eq!(
        sha256_file(&File::open(&target).expect("open")).expect("hash"),
        target_sha_before
    );
    assert!(!dir.path().join("bak-fail").exists());

    // Execute with all required acks.
    let report = execute_install(
        &plan,
        &shared_media().raw_path,
        &target,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &dir.path().join("bak-install"),
            log_path: &dir.path().join("install.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect("install");
    assert_eq!(report.partitions_added, 2);
    assert_eq!(report.files_added, 5); // menu, uki, manifest, policy, receipt

    // BitLocker partition is byte-for-byte identical.
    let bl_sha_after = sha256_range(
        &File::open(&target).expect("open"),
        bitlocker_part.offset(),
        bitlocker_part.size(),
    )
    .expect("hash bl");
    assert_eq!(bl_sha_before, bl_sha_after);

    // Re-planning install onto already-installed target is blocked.
    let installed = discover(&target).expect("discover installed");
    let second = plan_install(
        &installed,
        &media,
        &InstallOptions {
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(second.blocked);
    assert!(has_gate(&second.gates, "sbm-existing", GateStatus::Block));

    // Uninstall round-trip restores exact original ESP file set and GPT table sha256.
    let uplan = plan_uninstall(
        &installed,
        &UninstallOptions {
            esp: None,
            now_unix_ms: NOW_MS,
        },
    );
    assert!(!uplan.blocked, "gates: {:?}", uplan.gates);
    assert!(uplan.storage.destructive);
    assert!(!uplan.storage.reversible);
    assert!(
        uplan
            .required_acks
            .contains(&acks::DELETE_PARTITIONS.to_string())
    );
    let ureport = execute_uninstall(
        &uplan,
        &target,
        &UninstallExecOptions {
            confirm: &uplan.plan_id,
            acks: &uplan.required_acks,
            backup_dir: &dir.path().join("bak-uninstall"),
            log_path: &dir.path().join("uninstall.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect("uninstall");
    assert_eq!(ureport.table_sha256_after, before.table.table_sha256);
    assert_eq!(ureport.esp_fingerprint_after, esp_before.fingerprint);
    let after_uninstall = discover(&target).expect("discover after uninstall");
    assert_eq!(
        after_uninstall.partitions[0]
            .esp
            .as_ref()
            .expect("esp")
            .files,
        esp_before.files
    );
}

#[test]
fn linux_bls_runtime_cleanup_and_unknown_or_modified_file_blocks_uninstall() {
    let dir = scratch_dir("linux-bls");
    let target = make_linux_bls_target(dir.path());
    let before = discover(&target).expect("discover");
    let esp_before = before.partitions[0].esp.as_ref().expect("esp");
    assert_eq!(esp_before.bls_entries, vec!["loader/entries/fedora.conf"]);
    assert_eq!(
        before.partitions[1].protection,
        PartitionProtectionClass::ProtectedEncrypted
    );

    let media = verified_media();
    let plan = plan_install(
        &before,
        &media,
        &InstallOptions {
            arch: None,
            esp: None,
            secure_boot: SecureBootInput::Disabled,
            write_fallback: true, // absent on this fixture -> written & tracked in receipt
            now_unix_ms: NOW_MS,
        },
    );
    assert!(!plan.blocked, "gates: {:?}", plan.gates);
    assert_eq!(
        plan.boot_registration.fallback_path.as_deref(),
        Some("EFI/BOOT/BOOTX64.EFI")
    );
    execute_install(
        &plan,
        &shared_media().raw_path,
        &target,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &dir.path().join("bak-install"),
            log_path: &dir.path().join("install.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect("install");

    // Simulate runtime state/handoff files AND an unknown user file under EFI/sbm.
    let esp_part = &before.gpt.partitions[0];
    let write_to_esp = |rel: &str, data: &[u8]| {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)
            .expect("open rw");
        let fs = FileSystem::new(
            Slice::writable(&f, esp_part.offset(), esp_part.size()),
            FsOptions::new()
                .update_accessed_date(false)
                .time_provider(esp::time_provider(EPOCH)),
        )
        .expect("mount");
        {
            let root = fs.root_dir();
            let mut file = root.create_file(rel).expect("create");
            file.truncate().expect("trunc");
            file.write_all(data).expect("write");
            file.flush().expect("flush");
        }
        fs.unmount().expect("unmount");
    };
    write_to_esp("EFI/sbm/state/attempts.json", b"{\"attempts\":1}");
    write_to_esp("EFI/sbm/handoff/last.json", b"{\"id\":\"abc\"}");
    write_to_esp("EFI/sbm/user-extra.txt", b"do not delete me");

    // Unknown file blocks uninstall.
    let with_unknown = discover(&target).expect("discover");
    let blocked_uplan = plan_uninstall(&with_unknown, &UninstallOptions::default());
    assert!(blocked_uplan.blocked);
    assert!(has_gate(
        &blocked_uplan.gates,
        "esp-unknown-file",
        GateStatus::Block
    ));

    // Remove the unknown file; now uninstall cleans runtime files AND fallback AND restores exact original ESP.
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)
            .expect("open rw");
        let fs = FileSystem::new(
            Slice::writable(&f, esp_part.offset(), esp_part.size()),
            FsOptions::new()
                .update_accessed_date(false)
                .time_provider(esp::time_provider(EPOCH)),
        )
        .expect("mount");
        fs.root_dir().remove("EFI/sbm/user-extra.txt").expect("rm");
        fs.unmount().expect("unmount");
    }

    // Also verify a modified receipt-tracked file blocks uninstall.
    let copy_for_mod = dir.path().join("linux-modified.raw");
    std::fs::copy(&target, &copy_for_mod).expect("copy");
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&copy_for_mod)
            .expect("open rw");
        let fs = FileSystem::new(
            Slice::writable(&f, esp_part.offset(), esp_part.size()),
            FsOptions::new()
                .update_accessed_date(false)
                .time_provider(esp::time_provider(EPOCH)),
        )
        .expect("mount");
        {
            let mut file = fs
                .root_dir()
                .create_file("EFI/BOOT/BOOTX64.EFI")
                .expect("open");
            file.truncate().expect("trunc");
            file.write_all(b"replaced-by-another-os").expect("write");
            file.flush().expect("flush");
        }
        fs.unmount().expect("unmount");
    }
    let mod_disk = discover(&copy_for_mod).expect("discover mod");
    let mod_uplan = plan_uninstall(&mod_disk, &UninstallOptions::default());
    assert!(mod_uplan.blocked);
    assert!(has_gate(
        &mod_uplan.gates,
        "esp-modified-file",
        GateStatus::Block
    ));

    // Clean uninstall on the intact target removes runtime files and restores exact pre-install state.
    let clean_disk = discover(&target).expect("discover clean");
    let uplan = plan_uninstall(
        &clean_disk,
        &UninstallOptions {
            esp: None,
            now_unix_ms: NOW_MS,
        },
    );
    assert!(!uplan.blocked, "gates: {:?}", uplan.gates);
    let ureport = execute_uninstall(
        &uplan,
        &target,
        &UninstallExecOptions {
            confirm: &uplan.plan_id,
            acks: &uplan.required_acks,
            backup_dir: &dir.path().join("bak-uninstall"),
            log_path: &dir.path().join("uninstall.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect("uninstall");
    assert_eq!(ureport.table_sha256_after, before.table.table_sha256);
    assert_eq!(ureport.esp_fingerprint_after, esp_before.fingerprint);
}

#[test]
fn apple_protected_layout_is_blocked_and_untouched() {
    let dir = scratch_dir("apple");
    let mut esp = EspContents::default();
    esp.add_file(
        "EFI/APPLE/EXTENSIONS/Firmware.efi",
        fixture::synthetic_efi_app(MACHINE_AARCH64),
    );
    let target = make_target(
        dir.path(),
        "apple.raw",
        48,
        vec![
            SyntheticPart {
                number: 1,
                type_guid: types::esp(),
                name: "EFI System Partition".into(),
                size_mib: 16,
                attributes: 0,
                init: PartInit::Fat16 {
                    label: "EFI".into(),
                    volume_id: 0xAABB_CCDD,
                    contents: esp,
                },
            },
            SyntheticPart {
                number: 2,
                type_guid: types::apple_apfs(),
                name: "Apple_APFS".into(),
                size_mib: 12,
                attributes: 0,
                init: PartInit::RawPrefix {
                    offset: 32,
                    bytes: b"NXSB".to_vec(),
                },
            },
        ],
    );
    let sha_before = sha256_file(&File::open(&target).expect("open")).expect("hash");
    let disk = discover(&target).expect("discover");
    assert_eq!(disk.partitions[1].content, Content::Apfs);
    assert_eq!(
        disk.partitions[1].protection,
        PartitionProtectionClass::ProtectedAppleSystem
    );

    let plan = plan_install(
        &disk,
        &verified_media(),
        &InstallOptions {
            arch: Some(CpuArch::Aarch64),
            secure_boot: SecureBootInput::Disabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(plan.blocked);
    assert!(has_gate(&plan.gates, "apple", GateStatus::Block));
    assert!(
        execute_install(
            &plan,
            &shared_media().raw_path,
            &target,
            &InstallExecOptions {
                confirm: &plan.plan_id,
                acks: &plan.required_acks,
                backup_dir: &dir.path().join("bak"),
                log_path: &dir.path().join("log.jsonl"),
                fault: FaultInjection::None,
                unix_time: Some(EPOCH),
            },
        )
        .is_err()
    );
    assert_eq!(
        sha256_file(&File::open(&target).expect("open")).expect("hash"),
        sha_before
    );
}

#[test]
fn multi_esp_requires_selection_and_preserves_other_esp() {
    let dir = scratch_dir("multi-esp");
    let mut esp1 = EspContents::default();
    esp1.add_file(
        "EFI/systemd/systemd-bootx64.efi",
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );
    let mut esp2 = EspContents::default();
    esp2.add_file(
        "EFI/Microsoft/Boot/bootmgfw.efi",
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );

    let target = make_target(
        dir.path(),
        "multi-esp.raw",
        56,
        vec![
            SyntheticPart {
                number: 1,
                type_guid: types::esp(),
                name: "ESP-1".into(),
                size_mib: 16,
                attributes: 0,
                init: PartInit::Fat16 {
                    label: "ESP1".into(),
                    volume_id: 0x0101_0101,
                    contents: esp1,
                },
            },
            SyntheticPart {
                number: 2,
                type_guid: types::esp(),
                name: "ESP-2".into(),
                size_mib: 16,
                attributes: 0,
                init: PartInit::Fat16 {
                    label: "ESP2".into(),
                    volume_id: 0x0202_0202,
                    contents: esp2,
                },
            },
        ],
    );
    let disk = discover(&target).expect("discover");
    let media = verified_media();

    let ambiguous = plan_install(
        &disk,
        &media,
        &InstallOptions {
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(ambiguous.blocked);
    assert!(has_gate(&ambiguous.gates, "esp-select", GateStatus::Block));

    let esp2_part = &disk.gpt.partitions[1];
    let esp2_sha_before = sha256_range(
        &File::open(&target).expect("open"),
        esp2_part.offset(),
        esp2_part.size(),
    )
    .expect("hash esp2");

    let chosen = plan_install(
        &disk,
        &media,
        &InstallOptions {
            esp: Some(disk.partitions[0].partuuid.clone()),
            secure_boot: SecureBootInput::Disabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(!chosen.blocked, "gates: {:?}", chosen.gates);
    assert!(has_gate(&chosen.gates, "multiple-esps", GateStatus::Warn));

    execute_install(
        &chosen,
        &shared_media().raw_path,
        &target,
        &InstallExecOptions {
            confirm: &chosen.plan_id,
            acks: &chosen.required_acks,
            backup_dir: &dir.path().join("bak"),
            log_path: &dir.path().join("log.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect("install");

    let esp2_sha_after = sha256_range(
        &File::open(&target).expect("open"),
        esp2_part.offset(),
        esp2_part.size(),
    )
    .expect("hash esp2");
    assert_eq!(esp2_sha_before, esp2_sha_after);
}

#[test]
fn small_esp_empty_gpt_foreign_sbm_and_secure_boot_gates() {
    let dir = scratch_dir("gates");
    let media = verified_media();

    // 1. Small ESP (filled almost full -> blocked by esp-space).
    let mut almost_full = EspContents::default();
    almost_full.add_file(
        "EFI/systemd/systemd-bootx64.efi",
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );
    almost_full.add_file("EFI/filler.bin", vec![0x42u8; 7 * MIB as usize]);
    let small_target = make_target(
        dir.path(),
        "small-esp.raw",
        32,
        vec![SyntheticPart {
            number: 1,
            type_guid: types::esp(),
            name: "ESP".into(),
            size_mib: 8,
            attributes: 0,
            init: PartInit::Fat16 {
                label: "SMALL".into(),
                volume_id: 0x3333_3333,
                contents: almost_full,
            },
        }],
    );
    let small_disk = discover(&small_target).expect("discover small");
    let small_plan = plan_install(
        &small_disk,
        &media,
        &InstallOptions {
            secure_boot: SecureBootInput::Disabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(small_plan.blocked);
    assert!(has_gate(&small_plan.gates, "esp-space", GateStatus::Block));

    // 2. Empty GPT (no ESP).
    let empty_target = make_target(dir.path(), "empty-gpt.raw", 16, vec![]);
    let empty_disk = discover(&empty_target).expect("discover empty");
    let empty_plan = plan_install(
        &empty_disk,
        &media,
        &InstallOptions {
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(empty_plan.blocked);
    assert!(has_gate(
        &empty_plan.gates,
        "esp-present",
        GateStatus::Block
    ));

    // 3. Foreign EFI/sbm directory without receipt -> blocks both install and uninstall.
    let mut foreign = EspContents::default();
    foreign.add_file(
        "EFI/sbm/custom.efi",
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );
    let foreign_target = make_target(
        dir.path(),
        "foreign-sbm.raw",
        32,
        vec![SyntheticPart {
            number: 1,
            type_guid: types::esp(),
            name: "ESP".into(),
            size_mib: 16,
            attributes: 0,
            init: PartInit::Fat16 {
                label: "ESP".into(),
                volume_id: 0x4444_4444,
                contents: foreign,
            },
        }],
    );
    let foreign_disk = discover(&foreign_target).expect("discover foreign");
    assert!(matches!(
        foreign_disk.partitions[0].esp.as_ref().expect("esp").sbm,
        SbmPresence::Foreign { .. }
    ));
    let fi = plan_install(
        &foreign_disk,
        &media,
        &InstallOptions {
            arch: Some(CpuArch::X86_64),
            ..Default::default()
        },
    );
    assert!(fi.blocked);
    assert!(has_gate(&fi.gates, "sbm-existing", GateStatus::Block));
    let fu = plan_uninstall(&foreign_disk, &UninstallOptions::default());
    assert!(fu.blocked);
    assert!(has_gate(&fu.gates, "sbm-installed", GateStatus::Block));

    // 4. Secure Boot enabled with unsigned binaries -> blocked.
    let linux = make_linux_bls_target(dir.path());
    let linux_disk = discover(&linux).expect("discover");
    let sb_plan = plan_install(
        &linux_disk,
        &media,
        &InstallOptions {
            secure_boot: SecureBootInput::Enabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(sb_plan.blocked);
    assert!(has_gate(&sb_plan.gates, "secure-boot", GateStatus::Block));

    // 5. Installing onto an SBM boot medium itself -> blocked.
    let med_disk = discover(&shared_media().raw_path).expect("discover medium");
    let med_plan = plan_install(
        &med_disk,
        &media,
        &InstallOptions {
            arch: Some(CpuArch::X86_64),
            ..Default::default()
        },
    );
    assert!(med_plan.blocked);
    assert!(has_gate(&med_plan.gates, "sbm-existing", GateStatus::Block));
}

#[test]
fn tampered_media_and_drifted_target_are_rejected() {
    let dir = scratch_dir("tamper-drift");
    let target = make_linux_bls_target(dir.path());
    let disk = discover(&target).expect("discover");
    let media = verified_media();
    let plan = plan_install(
        &disk,
        &media,
        &InstallOptions {
            secure_boot: SecureBootInput::Disabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(!plan.blocked);

    // 1. Tampered media rejected before writing.
    let bad_media = dir.path().join("tampered-media.raw");
    std::fs::copy(&shared_media().raw_path, &bad_media).expect("copy media");
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&bad_media)
            .expect("rw");
        let b = read_vec_at(&f, 4096, 1).expect("read")[0];
        write_at(&f, 4096, &[b ^ 0xff]).expect("flip");
    }
    assert!(verify_media(&bad_media, &MediaCheck::default()).is_err());
    let target_sha_before = sha256_file(&File::open(&target).expect("open")).expect("hash");
    let err = execute_install(
        &plan,
        &bad_media,
        &target,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &dir.path().join("bak-bad-media"),
            log_path: &dir.path().join("bad-media.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect_err("tampered media rejected");
    assert!(err.to_string().contains("sha256"));
    assert_eq!(
        sha256_file(&File::open(&target).expect("open")).expect("hash"),
        target_sha_before
    );

    // 2. Target ESP modified after planning -> rejected in preflight.
    let esp_part = &disk.gpt.partitions[0];
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)
            .expect("rw");
        let fs = FileSystem::new(
            Slice::writable(&f, esp_part.offset(), esp_part.size()),
            FsOptions::new()
                .update_accessed_date(false)
                .time_provider(esp::time_provider(EPOCH)),
        )
        .expect("mount");
        {
            let mut file = fs.root_dir().create_file("EFI/drift.txt").expect("create");
            file.write_all(b"drifted").expect("write");
            file.flush().expect("flush");
        }
        fs.unmount().expect("unmount");
    }
    let err = execute_install(
        &plan,
        &shared_media().raw_path,
        &target,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &dir.path().join("bak-drift"),
            log_path: &dir.path().join("drift.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect_err("drifted target rejected");
    assert!(err.to_string().contains("changed since planning"));
    assert!(!dir.path().join("bak-drift").exists());
}

#[test]
fn host_disk_and_symlink_safeguards() {
    let dir = scratch_dir("safeguards");
    let target = make_linux_bls_target(dir.path());

    for bad in [
        "/dev/disk0",
        "/dev/rdisk0",
        "/dev/sda",
        "/dev/nvme0n1",
        "/dev/null",
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\Harddisk0\Partition1",
    ] {
        let p = Path::new(bad);
        assert!(discover(p).is_err(), "discover accepted {bad}");
        assert!(
            TargetImage::open(p).is_err(),
            "TargetImage::open accepted {bad}"
        );
    }
    assert!(TargetImage::open(dir.path()).is_err());

    #[cfg(unix)]
    {
        let link = dir.path().join("target-link.raw");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        assert!(discover(&link).is_err());
        assert!(TargetImage::open(&link).is_err());

        let dev_link = dir.path().join("dev-null-link");
        std::os::unix::fs::symlink("/dev/null", &dev_link).expect("symlink");
        assert!(discover(&dev_link).is_err());
        assert!(TargetImage::open(&dev_link).is_err());
    }
}

#[test]
fn fault_injection_rolls_back_and_crash_restores_cleanly() {
    let dir = scratch_dir("faults");
    let base = make_windows_bitlocker_target(dir.path());
    let base_disk = discover(&base).expect("discover");
    let base_esp_fp = base_disk.partitions[0]
        .esp
        .as_ref()
        .expect("esp")
        .fingerprint
        .clone();
    let media = verified_media();
    let plan = plan_install(
        &base_disk,
        &media,
        &InstallOptions {
            secure_boot: SecureBootInput::Disabled,
            now_unix_ms: NOW_MS,
            ..Default::default()
        },
    );
    assert!(!plan.blocked);

    // Every FailAfter point must automatically roll back GPT + ESP to exact pre-install state.
    for (i, point) in [
        FaultPoint::AfterBackup,
        FaultPoint::AfterPartitionCopy,
        FaultPoint::AfterGptWrite,
        FaultPoint::AfterEspWriteFile(1),
        FaultPoint::BeforeReceipt,
        FaultPoint::AfterReceipt,
    ]
    .into_iter()
    .enumerate()
    {
        let target = dir.path().join(format!("fail-{i}.raw"));
        std::fs::copy(&base, &target).expect("copy");
        let bak = dir.path().join(format!("bak-fail-{i}"));
        let log = dir.path().join(format!("log-fail-{i}.jsonl"));
        let err = execute_install(
            &plan,
            &shared_media().raw_path,
            &target,
            &InstallExecOptions {
                confirm: &plan.plan_id,
                acks: &plan.required_acks,
                backup_dir: &bak,
                log_path: &log,
                fault: FaultInjection::FailAfter(point),
                unix_time: Some(EPOCH),
            },
        )
        .expect_err("fault should fail");
        assert!(err.to_string().contains("fault"), "{point}: {err}");

        let after = discover(&target).expect("discover after rollback");
        assert_eq!(
            after.table.table_sha256, base_disk.table.table_sha256,
            "{point}"
        );
        assert_eq!(
            after.partitions[0].esp.as_ref().expect("esp").fingerprint,
            base_esp_fp,
            "{point}"
        );
        // Verify JSONL log parses cleanly and records rollback ok.
        let lines: Vec<LogEntry> = std::fs::read_to_string(&log)
            .expect("log")
            .lines()
            .map(|l| serde_json::from_str(l).expect("parse log line"))
            .collect();
        assert!(
            lines
                .iter()
                .any(|e| e.step == "rollback" && e.status == "ok")
        );
    }

    // CrashAfter(BeforeReceipt): leaves interrupted state without receipt, then explicit restore fixes it.
    let crashed = dir.path().join("crashed.raw");
    std::fs::copy(&base, &crashed).expect("copy");
    let bak = dir.path().join("bak-crash");
    let log = dir.path().join("log-crash.jsonl");
    let err = execute_install(
        &plan,
        &shared_media().raw_path,
        &crashed,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &bak,
            log_path: &log,
            fault: FaultInjection::CrashAfter(FaultPoint::BeforeReceipt),
            unix_time: Some(EPOCH),
        },
    )
    .expect_err("crash injected");
    assert!(err.to_string().contains("crash-after"));

    // After simulated power loss before receipt, SBM presence is Foreign (no receipt) and GPT has new entries.
    let interrupted = discover(&crashed).expect("discover crashed");
    assert_ne!(interrupted.table.table_sha256, base_disk.table.table_sha256);
    assert!(matches!(
        interrupted.partitions[0].esp.as_ref().expect("esp").sbm,
        SbmPresence::Foreign { .. }
    ));

    // Non-empty backup directory is rejected by a second run.
    let err = execute_install(
        &plan,
        &shared_media().raw_path,
        &base,
        &InstallExecOptions {
            confirm: &plan.plan_id,
            acks: &plan.required_acks,
            backup_dir: &bak,
            log_path: &dir.path().join("reuse.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH),
        },
    )
    .expect_err("non-empty backup dir rejected");
    assert!(err.to_string().contains("not empty"));

    // Explicit restore returns crashed image to exact pre-install table & ESP.
    let r = restore(&crashed, &bak, None).expect("restore");
    assert_eq!(r.table_sha256, base_disk.table.table_sha256);
    let restored = discover(&crashed).expect("discover restored");
    assert_eq!(
        restored.partitions[0]
            .esp
            .as_ref()
            .expect("esp")
            .fingerprint,
        base_esp_fp
    );

    // Corrupted backup file is refused before touching target.
    let bad_bak = dir.path().join("bak-corrupt");
    std::fs::create_dir_all(&bad_bak).expect("mkdir");
    for entry in std::fs::read_dir(&bak).expect("readdir") {
        let e = entry.expect("entry");
        std::fs::copy(e.path(), bad_bak.join(e.file_name())).expect("cp");
    }
    {
        let p = bad_bak.join("gpt-primary.bin");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&p)
            .expect("rw");
        let b = read_vec_at(&f, 512, 1).expect("read")[0];
        write_at(&f, 512, &[b ^ 0xff]).expect("flip");
    }
    assert!(restore(&crashed, &bad_bak, None).is_err());
}

#[test]
fn single_arch_media_verification_and_tampered_manifest_rejection() {
    let dir = scratch_dir("single-arch-plan");
    let arch = CpuArch::Aarch64;
    let mach = MACHINE_AARCH64;
    let menu_path = dir.path().join("menu-aarch64.efi");
    std::fs::write(&menu_path, menu_efi(mach)).expect("menu");
    let menu_sha = sha256_file(&File::open(&menu_path).expect("open")).expect("hash");

    let core_path = dir.path().join("core-aarch64.raw");
    fixture::build_core_fixture(
        &CoreFixtureSpec {
            arch,
            base_efi: fixture::synthetic_efi_app(mach),
            version: "0.0.1-fixture".into(),
            source_date_epoch: EPOCH,
            data_mib: 1,
        },
        &core_path,
    )
    .expect("core fixture");
    let core_sha = sha256_file(&File::open(&core_path).expect("open")).expect("hash");

    let lock = format!(
        "schema = \"sbm-install.media-lock.v1\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = {EPOCH}\nsbm_common_revision = \"b3c77141504be71bfad6602d8df628f84f704c7b\"\n\n[menu.aarch64]\npath = \"menu-aarch64.efi\"\nsha256 = \"{menu_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{rev}\"\nversion = \"0.0.1\"\nfixture = false\n\n[core.aarch64]\npath = \"core-aarch64.raw\"\nsha256 = \"{core_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{rev}\"\nversion = \"0.0.1\"\nfixture = true\n",
        rev = "1".repeat(40)
    );
    let lock_path = dir.path().join("media.lock.toml");
    std::fs::write(&lock_path, lock).expect("lock");
    let built = assemble::build(&BuildOptions {
        lock_path,
        out_dir: dir.path().join("out"),
        git_commit: COMMIT.into(),
        target: Some(MediaTarget::Aarch64),
        profile: DistributionProfile::OfflineFull,
        esp_mib: None,
        zstd_level: 3,
        compress: false,
        lab_one_shot: None,
    })
    .expect("build aarch64 medium");

    let sidecar = PathBuf::from(format!("{}.sha256", built.raw.display()));
    let verified = verify_media(
        &built.raw,
        &MediaCheck {
            sidecar: Some(&sidecar),
            release_manifest: Some(&built.release_manifest),
        },
    )
    .expect("verify single-arch medium");
    assert!(verified.arch(CpuArch::Aarch64).is_some());
    assert!(verified.arch(CpuArch::X86_64).is_none());

    // Tampered release-manifest.v1.json (empty artifacts) must be refused.
    let bad_empty = dir.path().join("bad-empty.json");
    let mut val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&built.release_manifest).expect("read"))
            .expect("json");
    val["artifacts"] = serde_json::json!([]);
    std::fs::write(&bad_empty, serde_json::to_vec_pretty(&val).expect("ser")).expect("write");
    assert!(
        verify_media(
            &built.raw,
            &MediaCheck {
                sidecar: Some(&sidecar),
                release_manifest: Some(&bad_empty),
            },
        )
        .is_err(),
        "empty artifacts in release-manifest.v1.json must be rejected"
    );

    // Tampered artifact SHA-256 must be refused even when media SHA-256 matches.
    let bad_art = dir.path().join("bad-artifact-sha.json");
    let mut val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&built.release_manifest).expect("read"))
            .expect("json");
    val["artifacts"][0]["sha256"] = serde_json::json!("f".repeat(64));
    std::fs::write(&bad_art, serde_json::to_vec_pretty(&val).expect("ser")).expect("write");
    assert!(
        verify_media(
            &built.raw,
            &MediaCheck {
                sidecar: Some(&sidecar),
                release_manifest: Some(&bad_art),
            },
        )
        .is_err(),
        "tampered artifact digest in release-manifest.v1.json must be rejected"
    );
}
