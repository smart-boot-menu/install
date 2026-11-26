//! End-to-end packer tests: build complete dual-architecture media from
//! synthetic inputs, prove reproducibility, and prove that tampered inputs,
//! tampered media and device paths are refused.

mod common;

use std::fs::File;
use std::path::Path;

use common::*;
use sbm_media::MediaError;
use sbm_media::core_input::{root_type, verity_type};
use sbm_media::gpt::{self, Guid};
use sbm_media::verify::{VerifyOptions, verify_image};
use sbm_types::CpuArch;

fn verify_opts(fixture: bool) -> VerifyOptions {
    VerifyOptions {
        expect_fixture: Some(fixture),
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

    let report = verify_image(&built.raw, &verify_opts(true)).expect("verify");
    assert!(report.fixture);
    assert_eq!(report.arches.len(), 2);
    assert!(report.arches.iter().all(|a| a.verity_recomputed));
    assert!(
        verify_image(&built.raw, &verify_opts(false)).is_err(),
        "fixture media must not verify as a release"
    );

    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&built.release_manifest).expect("manifest"))
            .expect("json");
    assert_eq!(manifest["schema_version"], "1.1");
    let media = manifest["media"].as_array().expect("media");
    assert_eq!(media.len(), 2);
    assert_eq!(media[0]["sha256"], file_sha(&built.raw));
    assert_eq!(
        media[1]["sha256"],
        file_sha(built.zst.as_ref().expect("zst"))
    );
    assert_eq!(
        media[0]["architectures"],
        serde_json::json!(["x86_64", "aarch64"])
    );

    let receipt = std::fs::read_to_string(&built.receipt_path).expect("receipt");
    assert!(
        receipt.contains("FIXTURE"),
        "fixture receipts must carry the warning"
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
