//! End-to-end packer tests: build architecture-specific (`x86_64`, `aarch64`)
//! and optional experimental dual-architecture media from synthetic inputs,
//! prove reproducibility, complete release manifests, profile validation, and
//! prove that tampered inputs, tampered media, architecture mismatches and
//! device paths are refused.

mod common;

use std::fs::File;
use std::path::Path;

use common::*;
use sbm_media::MediaError;
use sbm_media::core_input::{root_type, verity_type};
use sbm_media::esp::{self, MIN_DUAL_ARCH_ESP_BYTES, MIN_SINGLE_ARCH_ESP_BYTES};
use sbm_media::gpt::{self, Guid};
use sbm_media::metadata::{RELEASE_MANIFEST_FILENAME, paths, validate_release_manifest};
use sbm_media::profile::{DistributionProfile, MediaTarget};
use sbm_media::verify::{VerifyOptions, verify_image};
use sbm_types::{ComponentKind, CpuArch, ReleaseManifest};

fn verify_opts(fixture: bool) -> VerifyOptions {
    VerifyOptions {
        expect_fixture: Some(fixture),
        expect_target: None,
        expect_lab: false,
        skip_verity: false,
    }
}

fn verify_opts_target(fixture: bool, target: MediaTarget) -> VerifyOptions {
    VerifyOptions {
        expect_fixture: Some(fixture),
        expect_target: Some(target),
        expect_lab: false,
        skip_verity: false,
    }
}

fn partition(path: &Path, type_guid: Guid) -> gpt::GptPartition {
    let file = File::open(path).expect("open");
    let size = file.metadata().expect("meta").len();
    let table = gpt::read_gpt_strict(&file, size, "test").expect("gpt");
    table
        .by_type(type_guid)
        .into_iter()
        .next()
        .expect("partition")
        .clone()
}

fn expect_err(world: &World, out: &str) -> MediaError {
    let err = world.build(out).expect_err("tampered input was accepted");
    let partial = std::fs::read_dir(world.path(out))
        .map(|rd| rd.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    assert_eq!(partial, 0, "a rejected build left files behind: {err}");
    err
}

#[test]
fn single_arch_x86_64_and_aarch64_build_verify_and_are_reproducible() {
    let world = World::new("single-arch");
    for (target, expected_arch, expected_boot, forbidden_boot) in [
        (
            MediaTarget::X86_64,
            CpuArch::X86_64,
            paths::BOOT_X64,
            paths::BOOT_AA64,
        ),
        (
            MediaTarget::Aarch64,
            CpuArch::Aarch64,
            paths::BOOT_AA64,
            paths::BOOT_X64,
        ),
    ] {
        let slug = target.slug();
        let mut a = world.options_for(&format!("{slug}-a"), Some(target));
        a.compress = true;
        let built_a = sbm_media::assemble::build(&a).expect("build a");
        let mut b = world.options_for(&format!("{slug}-b"), Some(target));
        b.compress = true;
        sbm_media::assemble::build(&b).expect("build b");

        // Canonical artifact naming.
        assert_eq!(
            built_a.raw.file_name().and_then(|n| n.to_str()),
            Some(format!("sbm-0.0.1-uefi-{slug}-fixture.raw").as_str())
        );
        assert_eq!(
            built_a
                .release_manifest
                .file_name()
                .and_then(|n| n.to_str()),
            Some(RELEASE_MANIFEST_FILENAME)
        );

        // Byte-for-byte determinism across all emitted files.
        let names: Vec<String> = std::fs::read_dir(&a.out_dir)
            .expect("out")
            .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
            .collect();
        assert!(names.len() >= 6, "{names:?}");
        for name in &names {
            assert_eq!(
                file_sha(&a.out_dir.join(name)),
                file_sha(&b.out_dir.join(name)),
                "{slug}: {name} differs between two builds"
            );
        }

        // Layout: 3 GPT partitions (ESP + native root + native verity), right-sized 256 MiB ESP.
        let report = verify_image(&built_a.raw, &verify_opts_target(true, target)).expect("verify");
        assert_eq!(report.target, slug);
        assert_eq!(report.profile, "offline-full");
        assert!(!report.experimental);
        assert_eq!(report.gpt.partitions.len(), 3);
        assert_eq!(report.arches.len(), 1);
        assert_eq!(report.arches[0].arch, slug);
        assert_eq!(report.gpt.partitions[0].size(), MIN_SINGLE_ARCH_ESP_BYTES);

        // Architecture isolation on the ESP: no foreign boot loader or UKI.
        let img = File::open(&built_a.raw).expect("open raw");
        let esp_part = &report.gpt.partitions[0];
        assert!(
            esp::read_file(
                &img,
                esp_part.offset(),
                esp_part.size(),
                expected_boot,
                8 * 1024 * 1024,
                "ESP"
            )
            .expect("read expected boot")
            .is_some()
        );
        assert!(
            esp::read_file(
                &img,
                esp_part.offset(),
                esp_part.size(),
                forbidden_boot,
                8 * 1024 * 1024,
                "ESP"
            )
            .expect("read forbidden boot")
            .is_none(),
            "{slug} ESP must not contain {forbidden_boot}"
        );

        // Wrong --arch target expectation must fail closed.
        let wrong_target = match target {
            MediaTarget::X86_64 => MediaTarget::Aarch64,
            _ => MediaTarget::X86_64,
        };
        assert!(
            verify_image(&built_a.raw, &verify_opts_target(true, wrong_target)).is_err(),
            "verifying {slug} image as {} must fail",
            wrong_target.slug()
        );
        assert!(
            verify_image(
                &built_a.raw,
                &verify_opts_target(true, MediaTarget::DualArch)
            )
            .is_err(),
            "verifying {slug} image as dualarch must fail"
        );

        // Complete release-manifest.v1.json with populated artifacts and single-arch media records.
        let manifest: ReleaseManifest = serde_json::from_slice(
            &std::fs::read(&built_a.release_manifest).expect("read manifest"),
        )
        .expect("parse ReleaseManifest");
        validate_release_manifest(&manifest).expect("manifest valid");
        assert_eq!(manifest.schema_version, "1.1");
        assert_eq!(manifest.media.len(), 2);
        assert_eq!(manifest.media[0].architectures, vec![expected_arch]);
        assert_eq!(manifest.media[0].sha256, file_sha(&built_a.raw));
        assert_eq!(
            manifest.media[1].sha256,
            file_sha(built_a.zst.as_ref().expect("zst"))
        );
        assert_eq!(manifest.artifacts.len(), 2);
        assert!(manifest.artifacts.iter().any(|a| {
            a.component == ComponentKind::SbmUefi
                && a.arch == expected_arch
                && a.sha256 == report.arches[0].menu_sha256
                && a.sbat_generation == Some(1)
        }));
        assert!(manifest.artifacts.iter().any(|a| {
            a.component == ComponentKind::SbmCoreUki
                && a.arch == expected_arch
                && a.sha256 == report.arches[0].uki_sha256
        }));

        // Build receipt metadata: toolchain, trust boundary, commands, no host path leaks.
        assert_eq!(built_a.receipt.target, slug);
        assert_eq!(built_a.receipt.profile, "offline-full");
        assert!(!built_a.receipt.experimental);
        assert!(!built_a.receipt.tool.rustc_version.is_empty());
        assert!(!built_a.receipt.tool.build_target.is_empty());
        assert!(
            !built_a
                .receipt
                .trust_boundary
                .as_ref()
                .expect("trust boundary")
                .secure_boot_production_claimed
        );
        assert!(
            built_a
                .receipt
                .commands
                .as_ref()
                .expect("commands")
                .verify
                .contains(RELEASE_MANIFEST_FILENAME)
        );
        let receipt_text = std::fs::read_to_string(&built_a.receipt_path).expect("receipt");
        assert!(
            !receipt_text.contains(world.dir.path().to_string_lossy().as_ref()),
            "receipt leaks host paths"
        );
    }
}

#[test]
fn single_arch_lockfile_resolves_default_and_rejects_missing_arch() {
    let world = World::new_single_arch("single-lock", CpuArch::Aarch64);

    // Omitting --arch resolves directly to the only architecture present in the lock.
    let built =
        sbm_media::assemble::build(&world.options_for("out-default", None)).expect("build default");
    assert_eq!(built.target, MediaTarget::Aarch64);
    let report =
        verify_image(&built.raw, &verify_opts_target(true, MediaTarget::Aarch64)).expect("verify");
    assert_eq!(report.arches.len(), 1);
    assert_eq!(report.arches[0].arch, "aarch64");

    // Requesting missing architecture or dualarch fails closed without partial files.
    let err_x86 = world
        .build_for("out-x86", MediaTarget::X86_64)
        .expect_err("x86_64 must fail on aarch64-only lock");
    assert!(err_x86.to_string().contains("x86_64"), "{err_x86}");
    let err_dual = world
        .build_for("out-dual", MediaTarget::DualArch)
        .expect_err("dualarch must fail on aarch64-only lock");
    assert!(err_dual.to_string().contains("x86_64"), "{err_dual}");
}

#[test]
fn deferred_adr012_profiles_fail_closed() {
    let world = World::new_single_arch("profiles", CpuArch::X86_64);
    for profile in [
        DistributionProfile::EfiOnly,
        DistributionProfile::NetOnDemand,
        DistributionProfile::CachedUsb,
        DistributionProfile::CachedSsd,
        DistributionProfile::RamOnly,
        DistributionProfile::ModularCustom,
    ] {
        let mut opts = world.options_for(
            &format!("out-{}", profile.as_str()),
            Some(MediaTarget::X86_64),
        );
        opts.profile = Some(profile);
        let err = sbm_media::assemble::build(&opts).expect_err("deferred profile must fail");
        assert!(
            err.to_string().contains("ADR-012") && err.to_string().contains("offline-full"),
            "{profile:?}: {err}"
        );
        assert!(!opts.out_dir.exists(), "deferred profile left output dir");
    }
}

#[test]
fn package_provenance_is_recorded_and_tampering_is_rejected() {
    let mut world = World::new_single_arch("pkg-prov", CpuArch::X86_64);
    std::fs::write(
        world.path("core-x86_64.manifest"),
        r#"{"config":{"distribution":"fedora","release":"43","architecture":"x86-64"},"packages":[{"name":"systemd"},{"name":"kernel"}]}"#,
    )
    .expect("manifest");
    std::fs::write(
        world.path("core-x86_64.licenses.tsv"),
        "systemd\t257\tx86_64\tLGPL-2.1\nkernel\t6.14\tx86_64\tGPL-2.0\n",
    )
    .expect("licenses");
    {
        let entry = world.entries.get_mut("core.x86_64").expect("core entry");
        entry.package_manifest = Some("core-x86_64.manifest".into());
        entry.package_licenses = Some("core-x86_64.licenses.tsv".into());
    }
    world.write_lock();

    let built = world
        .build_for("out-ok", MediaTarget::X86_64)
        .expect("build with provenance");
    let core_rec = built
        .receipt
        .components
        .iter()
        .find(|c| c.role == "core")
        .expect("core component");
    let prov = core_rec
        .package_provenance
        .as_ref()
        .expect("package provenance");
    assert_eq!(prov.distribution.as_deref(), Some("fedora"));
    assert_eq!(prov.release.as_deref(), Some("43"));
    assert_eq!(prov.package_count, Some(2));
    assert_eq!(prov.license_entry_count, Some(2));

    // Tampering with the pinned mkosi manifest must fail digest verification.
    flip_byte(&world.path("core-x86_64.manifest"), 10);
    let err = world
        .build_for("out-tampered", MediaTarget::X86_64)
        .expect_err("tampered package manifest must fail");
    assert!(matches!(err, MediaError::Digest { .. }), "{err}");
}

#[test]
fn builds_verifies_and_is_reproducible() {
    let world = World::new("repro");
    let mut a = world.options("out-a");
    a.compress = true;
    let built = sbm_media::assemble::build(&a).expect("build a");
    let mut b = world.options("out-b");
    b.compress = true;
    sbm_media::assemble::build(&b).expect("build b");

    let names: Vec<String> = std::fs::read_dir(&a.out_dir)
        .expect("out")
        .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
        .collect();
    assert!(names.len() >= 6, "{names:?}");
    for name in &names {
        assert_eq!(
            file_sha(&a.out_dir.join(name)),
            file_sha(&b.out_dir.join(name)),
            "{name} differs between two builds of the same lock"
        );
    }

    let report =
        verify_image(&built.raw, &verify_opts_target(true, MediaTarget::DualArch)).expect("verify");
    assert!(report.fixture);
    assert!(report.experimental);
    assert_eq!(report.target, "dualarch");
    assert_eq!(report.gpt.partitions.len(), 5);
    assert_eq!(report.gpt.partitions[0].size(), MIN_DUAL_ARCH_ESP_BYTES);
    assert_eq!(report.arches.len(), 2);
    assert!(report.arches.iter().all(|a| a.verity_recomputed));
    assert!(
        verify_image(&built.raw, &verify_opts(false)).is_err(),
        "fixture media must not verify as a release"
    );

    let manifest: ReleaseManifest =
        serde_json::from_slice(&std::fs::read(&built.release_manifest).expect("manifest"))
            .expect("json");
    validate_release_manifest(&manifest).expect("valid dualarch manifest");
    assert_eq!(manifest.schema_version, "1.1");
    assert_eq!(manifest.media.len(), 2);
    assert_eq!(manifest.media[0].sha256, file_sha(&built.raw));
    assert_eq!(
        manifest.media[1].sha256,
        file_sha(built.zst.as_ref().expect("zst"))
    );
    assert_eq!(
        manifest.media[0].architectures,
        vec![CpuArch::X86_64, CpuArch::Aarch64]
    );
    assert_eq!(manifest.artifacts.len(), 4);

    let receipt = std::fs::read_to_string(&built.receipt_path).expect("receipt");
    assert!(
        receipt.contains("FIXTURE"),
        "fixture receipts must carry the warning"
    );
    assert!(
        receipt.contains("EXPERIMENTAL"),
        "experimental dualarch receipts must carry the experimental warning"
    );
    assert!(
        !receipt.contains(world.dir.path().to_string_lossy().as_ref()),
        "receipt leaks host paths"
    );

    // The packer never modifies its inputs.
    for key in world.entries.keys() {
        let lock = std::fs::read_to_string(world.lock_path()).expect("lock");
        assert!(lock.contains(&file_sha(&world.input(key))), "{key} changed");
    }
}

#[test]
fn different_inputs_change_identity() {
    let world = World::new("identity");
    let first = world.build("one").expect("build");
    let disk_one = first.receipt.disk_guid.clone();
    std::fs::write(world.input("menu.x86_64"), {
        let mut m = menu_efi(machine(CpuArch::X86_64));
        let n = m.len();
        m[n - 1] ^= 1;
        m
    })
    .expect("menu");
    world.write_lock();
    let second = world.build("two").expect("build");
    assert_ne!(disk_one, second.receipt.disk_guid);
}

#[test]
fn menu_digest_mismatch_is_rejected() {
    let world = World::new("menu-digest");
    flip_byte(&world.input("menu.x86_64"), 0x500);
    let err = expect_err(&world, "out");
    assert!(matches!(err, MediaError::Digest { .. }), "{err}");
}

#[test]
fn wrong_architecture_menu_is_rejected() {
    let world = World::new("menu-arch");
    std::fs::copy(world.input("menu.aarch64"), world.input("menu.x86_64")).expect("copy");
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(err.to_string().contains("machine 0xaa64"), "{err}");
}

#[cfg(unix)]
#[test]
fn symlinked_inputs_are_rejected() {
    let world = World::new("symlink");
    let real = world.path("menu-real.efi");
    std::fs::rename(world.input("menu.x86_64"), &real).expect("rename");
    std::os::unix::fs::symlink(&real, world.input("menu.x86_64")).expect("symlink");
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(matches!(err, MediaError::UnsafePath { .. }), "{err}");

    // A symlink to a character device is refused the same way.
    std::fs::remove_file(world.input("menu.x86_64")).expect("rm");
    std::os::unix::fs::symlink("/dev/null", world.input("menu.x86_64")).expect("symlink");
    world.write_lock();
    let err = expect_err(&world, "out2");
    assert!(matches!(err, MediaError::UnsafePath { .. }), "{err}");
}

#[test]
fn fixture_core_needs_the_fixture_flag() {
    let mut world = World::new("fixture-flag");
    world.entries.get_mut("core.x86_64").expect("entry").fixture = false;
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(err.to_string().contains("must carry .sbat"), "{err}");
}

#[test]
fn foreign_architecture_core_is_rejected() {
    let mut world = World::new("core-arch");
    world.entries.get_mut("core.x86_64").expect("entry").file = "core-aarch64.raw".into();
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(
        err.to_string().contains("no native root partition"),
        "{err}"
    );
}

#[test]
fn tampered_root_data_is_rejected() {
    let world = World::new("root-data");
    let core = world.input("core.x86_64");
    let root = partition(&core, root_type(CpuArch::X86_64));
    flip_byte(&core, root.offset() + 3 * 4096 + 17);
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(matches!(err, MediaError::Verity { .. }), "{err}");
}

#[test]
fn tampered_hash_tree_is_rejected() {
    let world = World::new("hash-tree");
    let core = world.input("core.aarch64");
    let verity = partition(&core, verity_type(CpuArch::Aarch64));
    flip_byte(&core, verity.offset() + 4096 + 5);
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(matches!(err, MediaError::Verity { .. }), "{err}");
}

#[test]
fn partuuid_not_derived_from_roothash_is_rejected() {
    let world = World::new("partuuid");
    let core = world.input("core.x86_64");
    let file = open_rw(&core);
    let size = file.metadata().expect("meta").len();
    let mut table = gpt::read_gpt_strict(&file, size, "t").expect("gpt");
    for p in &mut table.partitions {
        if p.type_guid == root_type(CpuArch::X86_64) {
            p.unique_guid = Guid::derive("tampered", &[b"root"]);
        }
    }
    gpt::write_gpt(
        &file,
        table.total_sectors,
        table.disk_guid,
        &table.partitions,
    )
    .expect("write");
    drop(file);
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(err.to_string().contains("PARTUUID"), "{err}");
}

#[test]
fn diverging_uki_copies_are_rejected() {
    let world = World::new("uki-copies");
    let core = world.input("core.x86_64");
    let at = find(&core, b"sbm.fixture=1", 0).expect("cmdline");
    flip_byte(&core, at + 2);
    world.write_lock();
    let err = expect_err(&world, "out");
    assert!(err.to_string().contains("refusing to guess"), "{err}");
}

#[test]
fn outputs_never_overwrite_inputs() {
    let mut world = World::new("alias");
    let name = "sbm-0.0.1-uefi-dualarch-fixture.raw";
    std::fs::rename(world.input("core.x86_64"), world.path(name)).expect("rename");
    world.entries.get_mut("core.x86_64").expect("entry").file = name.into();
    world.write_lock();
    let before = file_sha(&world.path(name));
    let mut opts = world.options("unused");
    opts.out_dir = world.dir.path().to_path_buf();
    let err = sbm_media::assemble::build(&opts).expect_err("output replaced an input");
    assert!(matches!(err, MediaError::UnsafePath { .. }), "{err}");
    assert_eq!(before, file_sha(&world.path(name)));
}

#[test]
fn device_paths_are_never_opened() {
    let world = World::new("devices");
    for dev in [
        "/dev",
        "/dev/disk0",
        "/dev/rdisk4",
        "/dev/sda",
        r"\\.\PhysicalDrive0",
    ] {
        let mut opts = world.options("unused");
        opts.out_dir = dev.into();
        let err = sbm_media::assemble::build(&opts).expect_err(dev);
        assert!(matches!(err, MediaError::UnsafePath { .. }), "{dev}: {err}");

        let mut opts = world.options("unused");
        opts.lock_path = dev.into();
        assert!(sbm_media::assemble::build(&opts).is_err(), "{dev}");

        let err = verify_image(Path::new(dev), &verify_opts(true)).expect_err(dev);
        assert!(matches!(err, MediaError::UnsafePath { .. }), "{dev}: {err}");
        assert!(
            sbm_media::inspect::inspect_image(Path::new(dev)).is_err(),
            "{dev}"
        );
    }
    assert!(verify_image(Path::new("/dev/null"), &verify_opts(true)).is_err());
    assert!(!world.path("unused").exists());
}

#[test]
fn tampered_media_fails_verification() {
    let world = World::new("media-tamper");
    let built = world.build("out").expect("build");
    let scratch = world.path("copies");
    std::fs::create_dir_all(&scratch).expect("dir");
    verify_image(&built.raw, &verify_opts(true)).expect("pristine media verifies");

    // A byte of a menu binary inside the ESP.
    let esp_menu = copy_to(&built.raw, &scratch, "menu.raw");
    let at = find(&esp_menu, MENU_MARK.as_bytes(), 0).expect("menu in ESP");
    flip_byte(&esp_menu, at);
    let err = verify_image(&esp_menu, &verify_opts(true)).expect_err("ESP tamper");
    assert!(err.to_string().contains("differs from media.json"), "{err}");
    let quick = VerifyOptions {
        skip_verity: true,
        ..verify_opts(true)
    };
    assert!(
        verify_image(&esp_menu, &quick).is_err(),
        "quick verify must still check the ESP"
    );

    // A byte of the aarch64 root partition.
    let root = copy_to(&built.raw, &scratch, "root.raw");
    let part = partition(&root, root_type(CpuArch::Aarch64));
    flip_byte(&root, part.offset() + 4096 * 2 + 9);
    assert!(
        verify_image(&root, &verify_opts(true)).is_err(),
        "root tamper"
    );

    // The backup GPT header.
    let backup = copy_to(&built.raw, &scratch, "backup.raw");
    let len = std::fs::metadata(&backup).expect("meta").len();
    flip_byte(&backup, len - 512 + 24);
    assert!(
        verify_image(&backup, &verify_opts(true)).is_err(),
        "backup header tamper"
    );

    // Truncation.
    let short = copy_to(&built.raw, &scratch, "short.raw");
    open_rw(&short)
        .set_len(len - 1024 * 1024)
        .expect("truncate");
    assert!(
        verify_image(&short, &verify_opts(true)).is_err(),
        "truncated image"
    );

    // None of this touched the built image.
    verify_image(&built.raw, &verify_opts(true)).expect("original untouched");
}
