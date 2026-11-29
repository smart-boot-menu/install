//! Install from a complete image staged by the operator in the live tmpfs.

use std::io::{Seek, SeekFrom};

use sbm_media::{esp, io as media_io, metadata::paths, safety::open_regular_input};
use sbm_plan::release::{MediaCheck, verify_media};

use super::*;

const IMAGE: &str = "/run/sbm/install-source/image.raw";
const SIDECAR: &str = "/run/sbm/install-source/image.raw.sha256";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Root {
    offset: u64,
    sha256: String,
}

impl Root {
    pub(super) fn open(&self, bytes: u64) -> Result<File> {
        let mut file = open_regular_input(Path::new(IMAGE))
            .context("The staged install image is unavailable; stage it again and preview")?
            .file;
        ensure!(
            media_io::sha256_range(&file, self.offset, bytes)? == self.sha256,
            "The staged Recovery Linux root changed; preview the install again"
        );
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(file)
    }
}

pub(super) fn available() -> Result<bool> {
    Ok(Path::new(IMAGE).try_exists()?)
}

/// Identify the staged image file without reading it, so replacing the image
/// invalidates files staged from the previous one.
pub(super) fn key() -> Result<String> {
    use std::os::unix::fs::MetadataExt;

    let meta = fs::metadata(IMAGE)?;
    let sidecar = fs::read(SIDECAR).map(|bytes| digest(&bytes)).ok();
    Ok(format!(
        "image {} {} {} {}.{} {}.{} {}",
        meta.dev(),
        meta.ino(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
        sidecar.unwrap_or_default()
    ))
}

pub(super) fn boot_files(stage: &Path, profile: Profile) -> Result<BootFiles> {
    let path = Path::new(IMAGE);
    progress("Verifying the staged install image");
    let input = open_regular_input(path)?;
    ensure!(input.size <= 1024 * MIB, "Install image exceeds 1 GiB");
    let verified = verify_media(
        path,
        &MediaCheck {
            sidecar: Some(Path::new(SIDECAR)),
            release_manifest: None,
        },
    )?;
    ensure!(
        !verified.fixture && verified.arches.len() == 1,
        "A verified single-architecture production image is required"
    );
    let payload = verified
        .arch(CpuArch::X86_64)
        .context("The image does not contain x86_64 Recovery Linux")?;
    let file = input.file;
    let table = gpt::read_gpt_strict(&file, input.size, IMAGE)?;
    let esp = table.partitions.first().context("Missing image ESP")?;
    let read = |name, limit| -> Result<Vec<u8>> {
        esp::read_file(
            &file,
            esp.offset(),
            esp.size(),
            name,
            limit,
            "install image ESP",
        )?
        .with_context(|| format!("Install image is missing {name}"))
    };

    let menu = read(&payload.menu.media_path, core_input::MENU_LIMIT)?;
    sync_write(&stage.join("menu.efi"), &menu)?;
    let mut result = BootFiles {
        release_version: verified.release_version.clone(),
        roothash: None,
        data_bytes: 0,
        root_filesystem: None,
        artifacts: vec![(MENU.into(), digest(&menu))],
        source_image: None,
        loader_scope: None,
    };
    if profile == Profile::Full {
        for (name, bytes) in [
            (SLOT, read(&payload.uki.media_path, 192 * MIB)?),
            (MANIFEST, read(paths::RECOVERY_MANIFEST, MIB)?),
        ] {
            sync_write(&stage.join(stage_name(name)?), &bytes)?;
            result.artifacts.push((name.into(), digest(&bytes)));
        }
        let find = |number| {
            table
                .partitions
                .iter()
                .find(|part| part.number == number)
                .context("Missing Recovery Linux image partition")
        };
        let tree = find(payload.verity.number)?;
        let staged = File::create_new(stage.join("verity.img"))?;
        staged.set_len(tree.size())?;
        media_io::copy_range(&file, tree.offset(), &staged, 0, tree.size())?;
        staged.sync_all()?;
        let root = find(payload.root.number)?;
        result.roothash = Some(payload.roothash.clone());
        result.data_bytes = root.size();
        result.root_filesystem = Some(
            sbm_media::erofs::inspect(&file, root.offset(), root.size(), IMAGE)?
                .filesystem
                .into(),
        );
        result.source_image = Some(Root {
            offset: root.offset(),
            sha256: payload.root.sha256.clone(),
        });
    }
    ensure!(
        media_io::sha256_file(&file)? == verified.sha256,
        "The staged image changed during preview"
    );
    Ok(result)
}
