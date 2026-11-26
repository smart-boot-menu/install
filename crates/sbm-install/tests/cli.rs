//! CLI integration tests for `sbm-install disk|plan|exec`.

use std::fs::{File, OpenOptions};
use std::path::PathBuf;
use std::process::Command;

use sbm_media::assemble::{self, BuildOptions};
use sbm_media::esp::{self, EspContents};
use sbm_media::fixture::{self, CoreFixtureSpec};
use sbm_media::gpt::{self, GptPartition, Guid, types};
use sbm_media::io::sha256_file;
use sbm_media::pe::{self, MACHINE_AARCH64, MACHINE_X86_64};
use sbm_types::CpuArch;

const EPOCH: i64 = 1_795_651_200;
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_sbm-install")
}

fn scratch_dir(name: &str) -> tempfile::TempDir {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sbm-install-cli");
    std::fs::create_dir_all(&root).expect("scratch root");
    tempfile::Builder::new()
        .prefix(&format!("{name}-"))
        .tempdir_in(root)
        .expect("scratch dir")
}

fn menu_efi(machine: u16) -> Vec<u8> {
    let sbat = "sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nSBM-CLI-TEST,1,test,menu,0.0.1,https://example.invalid\n";
    pe::append_sections(
        &fixture::synthetic_efi_app(machine),
        &[(".sbat", sbat.as_bytes())],
        "menu",
    )
    .expect("menu")
}

#[test]
fn cli_inspect_plan_exec_install_uninstall_and_restore() {
    let dir = scratch_dir("cli-e2e");

    // Build a small dual-arch fixture medium.
    let mut lock = format!(
        "schema = \"sbm-install.media-lock.v1\"\nrelease_version = \"0.0.1\"\nchannel = \"beta\"\nsource_date_epoch = {EPOCH}\nsbm_common_revision = \"57e9b3d4858ed89247cffd6cfe79039d9c1526ef\"\n"
    );
    for (arch, tag, mach) in [
        (CpuArch::X86_64, "x86_64", MACHINE_X86_64),
        (CpuArch::Aarch64, "aarch64", MACHINE_AARCH64),
    ] {
        let menu_name = format!("menu-{tag}.efi");
        let menu_path = dir.path().join(&menu_name);
        std::fs::write(&menu_path, menu_efi(mach)).expect("menu");
        let menu_sha = sha256_file(&File::open(&menu_path).expect("open")).expect("hash");
        lock.push_str(&format!(
            "\n[menu.{tag}]\npath = \"{menu_name}\"\nsha256 = \"{menu_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = false\n",
            "1".repeat(40)
        ));
        let core_name = format!("core-{tag}.raw");
        let core_path = dir.path().join(&core_name);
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
        .expect("core");
        let core_sha = sha256_file(&File::open(&core_path).expect("open")).expect("hash");
        lock.push_str(&format!(
            "\n[core.{tag}]\npath = \"{core_name}\"\nsha256 = \"{core_sha}\"\nsource = \"smart-boot-menu/install-tests\"\nrevision = \"{}\"\nversion = \"0.0.1\"\nfixture = true\n",
            "1".repeat(40)
        ));
    }
    let lock_path = dir.path().join("media.lock.toml");
    std::fs::write(&lock_path, lock).expect("lock");
    let built = assemble::build(&BuildOptions {
        lock_path,
        out_dir: dir.path().join("out"),
        git_commit: COMMIT.into(),
        zstd_level: 3,
        compress: false,
        lab_one_shot: None,
    })
    .expect("build");

    // Build a synthetic Linux target image.
    let target = dir.path().join("target.raw");
    {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&target)
            .expect("create");
        let total_sectors = 40 * 2048u64;
        f.set_len(total_sectors * gpt::SECTOR).expect("len");
        let p1 = GptPartition {
            number: 1,
            type_guid: types::esp(),
            unique_guid: Guid::derive("cli-esp", &[]),
            first_lba: 2048,
            last_lba: 2048 + 16 * 2048 - 1,
            attributes: 0,
            name: "ESP".into(),
        };
        gpt::write_gpt(
            &f,
            total_sectors,
            Guid::derive("cli-disk", &[]),
            std::slice::from_ref(&p1),
        )
        .expect("gpt");
        let mut esp = EspContents::default();
        esp.add_file(
            "EFI/systemd/systemd-bootx64.efi",
            fixture::synthetic_efi_app(MACHINE_X86_64),
        );
        esp::format_with(
            &f,
            p1.offset(),
            p1.size(),
            fatfs::FatType::Fat16,
            4096,
            0x1234_5678,
            "ESP",
            EPOCH,
            &esp,
        )
        .expect("format");
        f.sync_all().expect("sync");
    }

    // 1. CLI refuses device paths.
    let out = Command::new(bin())
        .args(["disk", "inspect", "/dev/null"])
        .output()
        .expect("run");
    assert!(!out.status.success());

    // 2. disk inspect --json
    let out = Command::new(bin())
        .args(["disk", "inspect", target.to_str().expect("str"), "--json"])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let inspected: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    let orig_table_sha = inspected["table"]["table_sha256"]
        .as_str()
        .expect("sha")
        .to_string();

    // 3. plan install
    let install_plan_path = dir.path().join("install.plan.json");
    let out = Command::new(bin())
        .args([
            "plan",
            "install",
            "--target",
            target.to_str().expect("str"),
            "--media",
            built.raw.to_str().expect("str"),
            "--sidecar",
            &format!("{}.sha256", built.raw.display()),
            "--release-manifest",
            built.release_manifest.to_str().expect("str"),
            "--secure-boot",
            "disabled",
            "--now",
            "1795651200000",
            "--out",
            install_plan_path.to_str().expect("str"),
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let plan: sbm_plan::InstallPlan =
        serde_json::from_slice(&std::fs::read(&install_plan_path).expect("read")).expect("parse");
    assert!(!plan.blocked);

    // 4. exec install
    let install_bak = dir.path().join("bak-install");
    let install_log = dir.path().join("install.jsonl");
    let out = Command::new(bin())
        .args([
            "exec",
            "install",
            "--plan",
            install_plan_path.to_str().expect("str"),
            "--target",
            target.to_str().expect("str"),
            "--media",
            built.raw.to_str().expect("str"),
            "--confirm",
            &plan.plan_id,
            "--ack",
            sbm_plan::acks::FIXTURE,
            "--backup-dir",
            install_bak.to_str().expect("str"),
            "--log",
            install_log.to_str().expect("str"),
            "--json",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 5. plan uninstall & exec uninstall
    let uninstall_plan_path = dir.path().join("uninstall.plan.json");
    let out = Command::new(bin())
        .args([
            "plan",
            "uninstall",
            "--target",
            target.to_str().expect("str"),
            "--now",
            "1795651200000",
            "--out",
            uninstall_plan_path.to_str().expect("str"),
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let uplan: sbm_plan::UninstallPlan =
        serde_json::from_slice(&std::fs::read(&uninstall_plan_path).expect("read")).expect("parse");
    assert!(!uplan.blocked);

    let uninstall_bak = dir.path().join("bak-uninstall");
    let uninstall_log = dir.path().join("uninstall.jsonl");
    let out = Command::new(bin())
        .args([
            "exec",
            "uninstall",
            "--plan",
            uninstall_plan_path.to_str().expect("str"),
            "--target",
            target.to_str().expect("str"),
            "--confirm",
            &uplan.plan_id,
            "--ack",
            sbm_plan::acks::DELETE_PARTITIONS,
            "--backup-dir",
            uninstall_bak.to_str().expect("str"),
            "--log",
            uninstall_log.to_str().expect("str"),
            "--json",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let ureport: sbm_exec::UninstallReport = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(ureport.table_sha256_after, orig_table_sha);

    // 6. exec restore from the install backup also works cleanly.
    let out = Command::new(bin())
        .args([
            "exec",
            "restore",
            "--target",
            target.to_str().expect("str"),
            "--backup-dir",
            install_bak.to_str().expect("str"),
            "--json",
        ])
        .output()
        .expect("run");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
