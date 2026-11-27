//! End-to-end tests for Phase 4: development-signed TUF release publishing &
//! verification, Spec 07 compatibility checks, and A/B recovery slot update,
//! rollback, and full multi-slot uninstall on synthetic disk image files.

use std::fs::{self, File, OpenOptions};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use fatfs::{FatType, FileSystem, FsOptions};
use sbm_exec::{
    FaultInjection, InstallExecOptions, UninstallExecOptions, execute_install, execute_uninstall,
};
use sbm_media::assemble::{self, BuildOptions};
use sbm_media::esp::{self, EspContents};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::gpt::{self, GptPartition, Guid, types};
use sbm_media::io::{MIB, Slice, sha256_file};
use sbm_media::metadata::paths;
use sbm_media::pe::{self, MACHINE_AARCH64, MACHINE_X86_64};
use sbm_media::profile::{DistributionProfile, MediaTarget};
use sbm_plan::esp_scan::SbmPresence;
use sbm_plan::{
    InstallOptions, MediaCheck, SecureBootInput, UninstallOptions, discover, plan_install,
    plan_uninstall, verify_media,
};
use sbm_protocol::RecoveryManifest;
use sbm_release::{
    CompatRequest, DevTufPublishRequest, KeyScope, UpdateOptions, check_manifest_compat,
    execute_ab_rollback, execute_ab_update, plan_ab_update, publish_dev_tuf, verify_tuf_release,
};
use sbm_types::CpuArch;

const EPOCH_V1: i64 = 1_795_651_200;
const EPOCH_V2: i64 = 1_795_737_600;
const NOW_MS: u64 = 1_795_737_600_000;
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn scratch_root() -> PathBuf {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sbm-release-it");
    fs::create_dir_all(&root).expect("scratch root");
    root
}

fn scratch_dir(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(scratch_root())
        .expect("scratch dir")
}

fn menu_efi(machine: u16, ver: &str) -> Vec<u8> {
    let sbat = format!(
        "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nSBM-REL-{machine:04x},1,test,menu,{ver},https://example.invalid\n"
    );
    pe::append_sections(
        &fixture::synthetic_efi_app(machine),
        &[(".sbat", sbat.as_bytes())],
        "menu",
    )
    .expect("menu")
}

struct BuiltFixture {
    _dir: tempfile::TempDir,
    raw_path: PathBuf,
    manifest_path: PathBuf,
}

fn build_fixture_media(version: &str, epoch: i64, data_mib: u64) -> BuiltFixture {
    let dir = scratch_dir(&format!("media-{version}"));
    let mut lock = format!(
        "schema = \"sbm-install.media-lock.v1\"\nrelease_version = \"{version}\"\nchannel = \"beta\"\nsource_date_epoch = {epoch}\nsbm_common_revision = \"b3c77141504be71bfad6602d8df628f84f704c7b\"\n"
    );
    for (arch, tag, mach) in [
        (CpuArch::X86_64, "x86_64", MACHINE_X86_64),
        (CpuArch::Aarch64, "aarch64", MACHINE_AARCH64),
    ] {
        let menu_name = format!("menu-{tag}.efi");
        let menu_path = dir.path().join(&menu_name);
        fs::write(&menu_path, menu_efi(mach, version)).expect("menu");
        let menu_sha = sha256_file(&File::open(&menu_path).expect("open")).expect("hash");
        lock.push_str(&format!(
            "\n[menu.{tag}]\npath = \"{menu_name}\"\nsha256 = \"{menu_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"{version}\"\nfixture = false\n",
            "1".repeat(40)
        ));

        let core_name = format!("core-{tag}.raw");
        let core_path = dir.path().join(&core_name);
        fixture::build_core_fixture(
            &CoreFixtureSpec {
                arch,
                base_efi: fixture::synthetic_efi_app(mach),
                version: format!("{version}-fixture"),
                source_date_epoch: epoch,
                data_mib,
            },
            &core_path,
        )
        .expect("core fixture");
        let core_sha = sha256_file(&File::open(&core_path).expect("open")).expect("hash");
        lock.push_str(&format!(
            "\n[core.{tag}]\npath = \"{core_name}\"\nsha256 = \"{core_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"{version}\"\nfixture = true\n",
            "2".repeat(40)
        ));
    }
    let lock_path = dir.path().join("media.lock.toml");
    fs::write(&lock_path, lock).expect("lock");
    let built = assemble::build(&BuildOptions {
        lock_path,
        out_dir: dir.path().join("out"),
        git_commit: COMMIT.into(),
        target: Some(MediaTarget::X86_64),
        profile: DistributionProfile::OfflineFull,
        esp_mib: None,
        zstd_level: 3,
        compress: false,
        lab_one_shot: None,
    })
    .expect("build fixture medium");
    BuiltFixture {
        _dir: dir,
        raw_path: built.raw,
        manifest_path: built.release_manifest,
    }
}

fn create_linux_target(path: &Path) {
    let total_bytes = 256 * MIB;
    let total_sectors = total_bytes / gpt::SECTOR;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .expect("create target");
    file.set_len(total_bytes).expect("set_len");

    let esp_first = 2048u64;
    let esp_sectors = 128 * MIB / gpt::SECTOR;
    let esp_last = esp_first + esp_sectors - 1;
    let root_first = esp_last + 1;
    let root_sectors = 32 * MIB / gpt::SECTOR;
    let root_last = root_first + root_sectors - 1;
    // Leaves ~95 MiB unallocated tail for both slot-a and slot-b root+verity partitions.

    let esp_guid = Guid::from_text_order([0x11; 16]);
    let root_guid = Guid::from_text_order([0x22; 16]);
    let disk_guid = Guid::from_text_order([0x33; 16]);
    gpt::write_gpt(
        &file,
        total_sectors,
        disk_guid,
        &[
            GptPartition {
                number: 1,
                type_guid: types::esp(),
                unique_guid: esp_guid,
                first_lba: esp_first,
                last_lba: esp_last,
                attributes: 0,
                name: "EFI System".into(),
            },
            GptPartition {
                number: 2,
                type_guid: types::root_x86_64(),
                unique_guid: root_guid,
                first_lba: root_first,
                last_lba: root_last,
                attributes: 0,
                name: "Linux Root".into(),
            },
        ],
    )
    .expect("write gpt");

    let mut esp_contents = EspContents::default();
    esp_contents.files.insert(
        "EFI/BOOT/BOOTX64.EFI".into(),
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );
    esp_contents.files.insert(
        "EFI/systemd/systemd-bootx64.efi".into(),
        fixture::synthetic_efi_app(MACHINE_X86_64),
    );
    esp_contents.files.insert(
        "loader/loader.conf".into(),
        b"default linux.conf\ntimeout 3\n".to_vec(),
    );
    esp::format_with(
        &file,
        esp_first * gpt::SECTOR,
        esp_sectors * gpt::SECTOR,
        FatType::Fat32,
        4096,
        0x1122_3344,
        "LINESP",
        EPOCH_V1,
        &esp_contents,
    )
    .expect("format esp");
    file.sync_all().expect("sync");
}

#[test]
fn tuf_dev_publish_verify_tamper_and_anti_rollback() {
    let v1 = build_fixture_media("0.0.1", EPOCH_V1, 1);
    let v2 = build_fixture_media("0.0.2", EPOCH_V2, 2);
    let work = scratch_dir("tuf-work");
    let key_dir = work.path().join("dev-keys");
    let repo_v1 = work.path().join("repo-v1");
    let repo_v2 = work.path().join("repo-v2");

    // Key directory nested inside output directory must be refused.
    let bad = publish_dev_tuf(&DevTufPublishRequest {
        manifest_path: v1.manifest_path.clone(),
        extra_targets: vec![],
        key_dir: repo_v1.join("keys"),
        out_dir: repo_v1.clone(),
        version: NonZeroU64::new(1).expect("nz"),
    });
    assert!(bad.is_err(), "key_dir inside out_dir must fail");

    let published_v1 = publish_dev_tuf(&DevTufPublishRequest {
        manifest_path: v1.manifest_path.clone(),
        extra_targets: vec![],
        key_dir: key_dir.clone(),
        out_dir: repo_v1.clone(),
        version: NonZeroU64::new(1).expect("nz"),
    })
    .expect("publish v1");
    assert_eq!(published_v1.key_scope, KeyScope::Development);
    assert!(key_dir.join("KEY_SCOPE.txt").is_file());

    // Refused when allow_development_keys == false.
    let refused = verify_tuf_release(
        &published_v1.metadata_dir,
        &published_v1.targets_dir,
        &published_v1.trusted_root,
        &published_v1.manifest_target,
        KeyScope::Development,
        false,
        1,
    );
    assert!(refused.is_err(), "dev keys must fail without opt-in");

    // Accepted when explicitly opted in.
    let verified_v1 = verify_tuf_release(
        &published_v1.metadata_dir,
        &published_v1.targets_dir,
        &published_v1.trusted_root,
        &published_v1.manifest_target,
        KeyScope::Development,
        true,
        1,
    )
    .expect("verify v1");
    assert_eq!(verified_v1.manifest.release_version, "0.0.1");
    assert_eq!(verified_v1.targets_version, 1);

    let mut req = CompatRequest::for_arch(CpuArch::X86_64);
    assert!(
        !check_manifest_compat(&verified_v1.manifest, verified_v1.key_scope, &req).compatible,
        "compat check must also reject dev keys unless opted in"
    );
    req.allow_development_keys = true;
    let compat = check_manifest_compat(&verified_v1.manifest, verified_v1.key_scope, &req);
    assert!(compat.compatible, "errors: {:?}", compat.errors);

    // Publish version 2 using the same dev keys; anti-rollback rejects v1 when floor=2.
    let published_v2 = publish_dev_tuf(&DevTufPublishRequest {
        manifest_path: v2.manifest_path.clone(),
        extra_targets: vec![],
        key_dir: key_dir.clone(),
        out_dir: repo_v2.clone(),
        version: NonZeroU64::new(2).expect("nz"),
    })
    .expect("publish v2");
    let verified_v2 = verify_tuf_release(
        &published_v2.metadata_dir,
        &published_v2.targets_dir,
        &published_v2.trusted_root,
        &published_v2.manifest_target,
        KeyScope::Development,
        true,
        2,
    )
    .expect("verify v2");
    assert_eq!(verified_v2.manifest.release_version, "0.0.2");
    assert_eq!(verified_v2.targets_version, 2);

    let rollback_err = verify_tuf_release(
        &published_v1.metadata_dir,
        &published_v1.targets_dir,
        &published_v1.trusted_root,
        &published_v1.manifest_target,
        KeyScope::Development,
        true,
        2,
    );
    assert!(
        rollback_err.is_err(),
        "targets version 1 must be rejected against floor 2"
    );

    // Tamper with a target file on disk: tough must reject it.
    let mut tampered = false;
    for entry in fs::read_dir(&published_v2.targets_dir).expect("read targets") {
        let p = entry.expect("entry").path();
        if p.file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with("release-manifest.v1.json"))
        {
            let mut bytes = fs::read(&p).expect("read target");
            bytes[0] ^= 0xFF;
            fs::write(&p, bytes).expect("corrupt target");
            tampered = true;
        }
    }
    assert!(tampered, "expected a release-manifest.v1.json target file");
    let tamper_err = verify_tuf_release(
        &published_v2.metadata_dir,
        &published_v2.targets_dir,
        &published_v2.trusted_root,
        &published_v2.manifest_target,
        KeyScope::Development,
        true,
        2,
    );
    assert!(tamper_err.is_err(), "tampered target must be rejected");
}

#[test]
fn ab_update_rollback_and_full_uninstall() {
    let v1 = build_fixture_media("0.0.1", EPOCH_V1, 1);
    let v2 = build_fixture_media("0.0.2", EPOCH_V2, 2);
    let work = scratch_dir("ab-lifecycle");
    let target = work.path().join("target.raw");
    create_linux_target(&target);

    let before_disk = discover(&target).expect("discover before");
    let orig_table_sha = before_disk.table.table_sha256.clone();

    // 1. Initial install of 0.0.1 into slot-a.
    let m1 = verify_media(&v1.raw_path, &MediaCheck::default()).expect("verify v1");
    let install_plan = plan_install(
        &before_disk,
        &m1,
        &InstallOptions {
            arch: Some(CpuArch::X86_64),
            esp: None,
            secure_boot: SecureBootInput::Disabled,
            write_fallback: false,
            now_unix_ms: NOW_MS,
        },
    );
    assert!(!install_plan.blocked, "gates: {:?}", install_plan.gates);

    let inst_rep = execute_install(
        &install_plan,
        &v1.raw_path,
        &target,
        &InstallExecOptions {
            confirm: &install_plan.plan_id,
            acks: &install_plan.required_acks,
            backup_dir: &work.path().join("b-install"),
            log_path: &work.path().join("install.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH_V1),
        },
    )
    .expect("execute install");
    assert_eq!(inst_rep.partitions_added, 2);

    // 2. Plan & apply A/B update to 0.0.2 (slot-a -> slot-b).
    let m2 = verify_media(&v2.raw_path, &MediaCheck::default()).expect("verify v2");
    let upd_plan = plan_ab_update(
        &target,
        &m2,
        &UpdateOptions {
            esp: None,
            now_unix_ms: NOW_MS + 1000,
        },
    )
    .expect("plan ab update");
    assert!(!upd_plan.blocked, "update gates: {:?}", upd_plan.gates);
    assert_eq!(upd_plan.current_slot, "slot-a");
    assert_eq!(upd_plan.target_slot, "slot-b");
    assert_eq!(upd_plan.new_version, "0.0.2");

    let upd_rep = execute_ab_update(
        &upd_plan,
        &v2.raw_path,
        &target,
        &InstallExecOptions {
            confirm: &upd_plan.plan_id,
            acks: &upd_plan.required_acks,
            backup_dir: &work.path().join("b-update"),
            log_path: &work.path().join("update.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH_V2),
        },
    )
    .expect("execute ab update");
    assert_eq!(upd_rep.previous_slot, "slot-a");
    assert_eq!(upd_rep.active_slot, "slot-b");
    assert_eq!(upd_rep.new_version, "0.0.2");
    assert_eq!(upd_rep.partitions_added, 2);

    // Verify both slots exist in manifest.json and receipt tracks 4 partitions.
    let after_upd = discover(&target).expect("discover after update");
    assert_eq!(after_upd.partitions.len(), 6); // ESP + Linux + slot-a (2) + slot-b (2)
    let esp = after_upd.esps().next().expect("esp");
    let esp_info = esp.esp.as_ref().expect("esp info");
    match &esp_info.sbm {
        SbmPresence::Installed { receipt } => {
            assert_eq!(receipt.release_version, "0.0.2");
            assert_eq!(receipt.partitions.len(), 4);
        }
        other => panic!("expected Installed, got {other:?}"),
    }
    let f = File::open(&target).expect("open target");
    let manifest_bytes = esp::read_file(
        &f,
        esp.first_lba * gpt::SECTOR,
        esp.size_bytes,
        paths::RECOVERY_MANIFEST,
        1 << 20,
        "ESP",
    )
    .expect("read manifest")
    .expect("manifest present");
    let manifest: RecoveryManifest = serde_json::from_slice(&manifest_bytes).expect("parse");
    assert_eq!(manifest.active_slot, "slot-b");
    assert_eq!(manifest.slots.len(), 2);

    // 3. Roll back to slot-a, marking slot-b unhealthy.
    let rb = execute_ab_rollback(
        &target,
        "slot-a",
        true,
        None,
        &work.path().join("b-rollback"),
        &work.path().join("rollback.jsonl"),
        EPOCH_V2 + 60,
    )
    .expect("rollback to slot-a");
    assert_eq!(rb.previous_active_slot, "slot-b");
    assert_eq!(rb.active_slot, "slot-a");
    assert_eq!(rb.rolled_back_version, "0.0.1");
    assert!(rb.marked_previous_unhealthy);

    // Trying to roll back to unhealthy slot-b must fail closed.
    let bad_rb = execute_ab_rollback(
        &target,
        "slot-b",
        false,
        None,
        &work.path().join("b-rollback-bad"),
        &work.path().join("rollback-bad.jsonl"),
        EPOCH_V2 + 120,
    );
    assert!(bad_rb.is_err(), "rolling back to unhealthy slot must fail");

    // 4. Full uninstall removes BOTH slot-a and slot-b partitions and restores original GPT table!
    let pre_uninstall = discover(&target).expect("discover pre-uninstall");
    let un_plan = plan_uninstall(
        &pre_uninstall,
        &UninstallOptions {
            esp: None,
            now_unix_ms: NOW_MS + 5000,
        },
    );
    assert!(!un_plan.blocked, "uninstall gates: {:?}", un_plan.gates);
    assert_eq!(un_plan.removed_partitions.len(), 4);

    let un_rep = execute_uninstall(
        &un_plan,
        &target,
        &UninstallExecOptions {
            confirm: &un_plan.plan_id,
            acks: &un_plan.required_acks,
            backup_dir: &work.path().join("b-uninstall"),
            log_path: &work.path().join("uninstall.jsonl"),
            fault: FaultInjection::None,
            unix_time: Some(EPOCH_V2 + 180),
        },
    )
    .expect("execute uninstall");
    assert_eq!(un_rep.partitions_removed, 4);

    let final_disk = discover(&target).expect("discover final");
    assert_eq!(final_disk.table.table_sha256, orig_table_sha);
    assert_eq!(final_disk.partitions.len(), 2);
    let final_esp = final_disk
        .esps()
        .next()
        .expect("esp")
        .esp
        .as_ref()
        .expect("esp");
    assert_eq!(final_esp.sbm, SbmPresence::Absent);
    assert!(final_esp.file("EFI/systemd/systemd-bootx64.efi").is_some());
    assert!(final_esp.file("loader/loader.conf").is_some());

    // Sanity check FAT still mounts cleanly.
    let tf = OpenOptions::new().read(true).open(&target).expect("open");
    let fs = FileSystem::new(
        Slice::read_only(
            &tf,
            final_disk.esps().next().expect("esp").first_lba * gpt::SECTOR,
            final_disk.esps().next().expect("esp").size_bytes,
        ),
        FsOptions::new(),
    )
    .expect("mount fat");
    let _ = fs
        .root_dir()
        .open_file("loader/loader.conf")
        .expect("loader.conf");
    let _ = fs
        .root_dir()
        .open_file("EFI/BOOT/BOOTX64.EFI")
        .expect("bootx64");
}

#[test]
fn tuf_publish_rejects_incomplete_manifest_and_compat_enforces_arch_and_sbat() {
    let v1 = build_fixture_media("0.0.1", EPOCH_V1, 1);
    let work = scratch_dir("tuf-validation");
    let key_dir = work.path().join("dev-keys");

    // Incomplete manifest (empty artifacts) must be refused before signing.
    let bad_manifest = work.path().join("release-manifest.v1.json");
    let mut val: serde_json::Value =
        serde_json::from_slice(&fs::read(&v1.manifest_path).expect("read")).expect("json");
    val["artifacts"] = serde_json::json!([]);
    fs::write(&bad_manifest, serde_json::to_vec_pretty(&val).expect("ser")).expect("write");
    let err = publish_dev_tuf(&DevTufPublishRequest {
        manifest_path: bad_manifest,
        extra_targets: vec![],
        key_dir: key_dir.clone(),
        out_dir: work.path().join("repo-bad"),
        version: NonZeroU64::new(1).expect("nz"),
    })
    .expect_err("incomplete manifest must not be signed into TUF");
    assert!(err.to_string().contains("artifact"), "{err}");

    // Valid single-arch x86_64 manifest: compat accepts x86_64, rejects aarch64,
    // enforces min_sbat_generation, and never claims production Secure Boot.
    let manifest: sbm_types::ReleaseManifest =
        serde_json::from_slice(&fs::read(&v1.manifest_path).expect("read")).expect("parse");

    let mut ok_req = CompatRequest::for_arch(CpuArch::X86_64);
    ok_req.allow_development_keys = true;
    let ok = check_manifest_compat(&manifest, KeyScope::Development, &ok_req);
    assert!(ok.compatible, "errors: {:?}", ok.errors);
    assert!(!ok.secure_boot_production_claimed);
    assert_eq!(ok.matched_artifacts.len(), 2);

    // Fixture Core UKI lacks .sbat, so requesting min_sbat_generation = Some(1) must fail closed.
    let mut sbat_req = ok_req.clone();
    sbat_req.min_sbat_generation = Some(1);
    let missing_sbat = check_manifest_compat(&manifest, KeyScope::Development, &sbat_req);
    assert!(
        !missing_sbat.compatible,
        "missing sbat_generation must fail closed when a floor is set"
    );

    // When all EFI artifacts carry sbat_generation = 1 (as real 0.0.1 binaries do),
    // floor 1 passes and floor 2 fails.
    let mut with_sbat = manifest.clone();
    for art in &mut with_sbat.artifacts {
        art.sbat_generation = Some(1);
    }
    let sbat_ok = check_manifest_compat(&with_sbat, KeyScope::Development, &sbat_req);
    assert!(sbat_ok.compatible, "errors: {:?}", sbat_ok.errors);

    let mut high_sbat = ok_req.clone();
    high_sbat.min_sbat_generation = Some(2);
    let sbat_fail = check_manifest_compat(&with_sbat, KeyScope::Development, &high_sbat);
    assert!(!sbat_fail.compatible, "generation 1 must fail floor 2");

    let mut wrong_arch = CompatRequest::for_arch(CpuArch::Aarch64);
    wrong_arch.allow_development_keys = true;
    let arch_fail = check_manifest_compat(&manifest, KeyScope::Development, &wrong_arch);
    assert!(
        !arch_fail.compatible,
        "x86_64-only manifest must not satisfy aarch64 request"
    );
}
