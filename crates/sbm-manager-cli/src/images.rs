//! SBM image auto-discovery, `release-manifest.v1.json` metadata parsing, and SHA-256 verification.

use crate::model::{ImageInfo, VerifyResult};
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct ReleaseManifestLite {
    release_version: Option<String>,
    channel: Option<String>,
    git_commit: Option<String>,
    #[serde(default)]
    media: Vec<MediaEntryLite>,
}

#[derive(Debug, Deserialize)]
struct MediaEntryLite {
    filename: String,
    size_bytes: u64,
    sha256: String,
    #[serde(default)]
    architectures: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct BuildReceiptLite {
    profile: Option<String>,
    target: Option<String>,
}

/// Read a `<filename>.sha256` sidecar file and return the 64-char hex digest.
pub fn parse_sha256_sidecar(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let token = raw.split_whitespace().next()?;
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

fn infer_arch_from_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("x86_64") || lower.contains("amd64") {
        Some("x86_64".to_string())
    } else if lower.contains("aarch64") || lower.contains("arm64") {
        Some("aarch64".to_string())
    } else if lower.contains("dualarch") {
        Some("dualarch".to_string())
    } else {
        None
    }
}

/// Inspect a single `.raw.zst` or `.raw` image file and attach adjacent manifest/receipt metadata.
pub fn inspect_image(path: &Path) -> Result<ImageInfo> {
    let canonical = fs::canonicalize(path)
        .with_context(|| format!("image file not found: `{}`", path.display()))?;
    let meta = fs::metadata(&canonical)
        .with_context(|| format!("unable to stat `{}`", canonical.display()))?;
    if !meta.is_file() {
        bail!("`{}` is not a regular file", canonical.display());
    }

    let file_name = canonical
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| canonical.display().to_string());
    let compressed = file_name.ends_with(".zst");
    let raw_name = if compressed {
        file_name
            .strip_suffix(".zst")
            .unwrap_or(&file_name)
            .to_string()
    } else {
        file_name.clone()
    };

    let parent = canonical.parent();
    let mut version = None;
    let mut channel = None;
    let mut source_commit = None;
    let mut arch = infer_arch_from_name(&file_name);
    let mut profile = None;
    let mut expected_compressed_sha256 = None;
    let mut expected_raw_sha256 = None;
    let mut uncompressed_size_bytes = if compressed { None } else { Some(meta.len()) };
    let mut manifest_path = None;
    let mut manifest_verified = false;

    if let Some(dir) = parent {
        let candidate_manifest = dir.join("release-manifest.v1.json");
        if candidate_manifest.is_file()
            && let Ok(text) = fs::read_to_string(&candidate_manifest)
            && let Ok(manifest) = serde_json::from_str::<ReleaseManifestLite>(&text)
        {
            version = manifest.release_version;
            channel = manifest.channel;
            source_commit = manifest.git_commit;
            manifest_path = Some(candidate_manifest);

            for entry in &manifest.media {
                if entry.filename == file_name {
                    if compressed {
                        expected_compressed_sha256 = Some(entry.sha256.to_ascii_lowercase());
                    } else {
                        expected_raw_sha256 = Some(entry.sha256.to_ascii_lowercase());
                        uncompressed_size_bytes = Some(entry.size_bytes);
                    }
                    if entry.size_bytes == meta.len() {
                        manifest_verified = true;
                    }
                    if arch.is_none() && !entry.architectures.is_empty() {
                        arch = Some(entry.architectures.join("+"));
                    }
                } else if compressed && entry.filename == raw_name {
                    expected_raw_sha256 = Some(entry.sha256.to_ascii_lowercase());
                    uncompressed_size_bytes = Some(entry.size_bytes);
                }
            }
        }

        let candidate_receipt = dir.join("build-receipt.json");
        if candidate_receipt.is_file()
            && let Ok(text) = fs::read_to_string(&candidate_receipt)
            && let Ok(receipt) = serde_json::from_str::<BuildReceiptLite>(&text)
        {
            profile = receipt.profile;
            if arch.is_none() {
                arch = receipt.target;
            }
        }

        // Fall back to `<file>.sha256` sidecars if manifest wasn't present.
        let sidecar = dir.join(format!("{file_name}.sha256"));
        if let Some(digest) = parse_sha256_sidecar(&sidecar) {
            if compressed && expected_compressed_sha256.is_none() {
                expected_compressed_sha256 = Some(digest);
            } else if !compressed && expected_raw_sha256.is_none() {
                expected_raw_sha256 = Some(digest);
            }
        }
        if compressed && expected_raw_sha256.is_none() {
            let raw_sidecar = dir.join(format!("{raw_name}.sha256"));
            expected_raw_sha256 = parse_sha256_sidecar(&raw_sidecar);
        }
        if compressed && uncompressed_size_bytes.is_none() {
            let raw_sibling = dir.join(&raw_name);
            if let Ok(raw_meta) = fs::metadata(raw_sibling) {
                uncompressed_size_bytes = Some(raw_meta.len());
            }
        }
    }

    Ok(ImageInfo {
        path: canonical,
        file_name,
        compressed,
        file_size_bytes: meta.len(),
        uncompressed_size_bytes,
        arch,
        version,
        channel,
        profile,
        expected_compressed_sha256,
        expected_raw_sha256,
        manifest_path,
        manifest_verified,
        source_commit,
    })
}

fn push_media_dirs(build_dir: &Path, roots: &mut Vec<PathBuf>) {
    if !build_dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(build_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() && (name.starts_with("qual-") || name.starts_with("ota-media-")) {
            roots.push(path);
        }
    }
}

fn default_search_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(env_dir) = std::env::var("SBM_MANAGER_IMAGE_DIR")
        && !env_dir.trim().is_empty()
    {
        roots.push(PathBuf::from(env_dir));
    }
    if let Ok(cwd) = std::env::current_dir() {
        push_media_dirs(&cwd.join("build"), &mut roots);
        push_media_dirs(&cwd.join("install/build"), &mut roots);
    }
    if let Ok(exe) = std::env::current_exe() {
        // Handle `install/target/{debug,release}/sbm-manager-cli`
        if let Some(install_root) = exe.parent().and_then(Path::parent).and_then(Path::parent) {
            push_media_dirs(&install_root.join("build"), &mut roots);
        }
    }
    roots
}

fn dated_version_key(version: &str) -> Option<(&str, u64)> {
    let (date, suffix) = version.split_at_checked(8)?;
    let [y1, y2, b'.', m1, m2, b'.', d1, d2] = *date.as_bytes() else {
        return None;
    };
    if ![y1, y2, m1, m2, d1, d2].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let sequence = match suffix {
        " LTS" | "-LTS" => u64::MAX,
        _ => suffix.strip_prefix('#')?.parse().ok()?,
    };
    Some((date, sequence))
}

fn scan_dir_for_images(dir: &Path, depth: usize, found: &mut BTreeSet<PathBuf>) {
    if depth > 3 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            scan_dir_for_images(&path, depth + 1, found);
        } else if path.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if (name.ends_with(".raw.zst") || name.ends_with(".raw"))
                && let Ok(canon) = fs::canonicalize(&path)
            {
                found.insert(canon);
            }
        }
    }
}

/// Auto-discover SBM images across search directories.
///
/// When both `<name>.raw.zst` and `<name>.raw` exist in the same directory,
/// prefers the compressed `.raw.zst` release artifact (to keep the list clean),
/// unless `include_raw_duplicates` is true.
pub fn discover_images(extra_dirs: &[PathBuf], include_raw_duplicates: bool) -> Vec<ImageInfo> {
    let mut roots = extra_dirs.to_vec();
    if roots.is_empty() {
        roots = default_search_roots();
    }

    let mut candidate_paths = BTreeSet::new();
    for root in &roots {
        scan_dir_for_images(root, 0, &mut candidate_paths);
    }

    if !include_raw_duplicates {
        let zst_bases: BTreeSet<PathBuf> = candidate_paths
            .iter()
            .filter_map(|p| {
                let s = p.to_string_lossy();
                s.strip_suffix(".zst").map(PathBuf::from)
            })
            .collect();
        candidate_paths.retain(|p| !zst_bases.contains(p));
    }

    let mut images: Vec<ImageInfo> = candidate_paths
        .iter()
        .filter_map(|p| inspect_image(p).ok())
        .collect();

    // Sort verified-manifest images first, then `x86_64`, then `aarch64`,
    // then newer releases first with numeric build order within each date.
    images.sort_by(|a, b| {
        let rank = |arch: Option<&str>| match arch {
            Some("x86_64") => 0,
            Some("aarch64") => 1,
            _ => 2,
        };
        b.manifest_verified
            .cmp(&a.manifest_verified)
            .then_with(|| rank(a.arch.as_deref()).cmp(&rank(b.arch.as_deref())))
            .then_with(|| {
                b.version
                    .as_deref()
                    .and_then(dated_version_key)
                    .cmp(&a.version.as_deref().and_then(dated_version_key))
            })
            .then_with(|| b.version.cmp(&a.version))
            .then_with(|| a.file_name.cmp(&b.file_name))
    });

    images
}

/// Compute SHA-256 of an image file and compare it with adjacent manifest/sidecar metadata.
pub fn verify_image_file(path: &Path) -> Result<VerifyResult> {
    let info = inspect_image(path)?;
    let mut file =
        File::open(&info.path).with_context(|| format!("cannot open `{}`", info.path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    let sha256 = hex::encode(hasher.finalize());
    let expected = info.expected_file_sha256().map(str::to_string);
    let matched = expected
        .as_deref()
        .map(|exp| exp.eq_ignore_ascii_case(&sha256));

    Ok(VerifyResult {
        image_path: info.path,
        size_bytes: total,
        sha256,
        expected_sha256: expected,
        matched,
        manifest_path: info.manifest_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn discovers_ota_media_and_sorts_build_numbers_numerically() {
        let dir = TempDir::new().expect("tempdir");
        for (subdir, version) in [
            ("qual-0.0.1/x86_64", "0.0.1"),
            ("qual-26.11.28-9/x86_64", "26.11.28#9"),
            ("ota-media-20", "26.11.28#20"),
            ("ota-inputs-21", "26.11.28#21"),
        ] {
            let path = dir.path().join(subdir);
            fs::create_dir_all(&path).expect("create build directory");
            let filename = format!("sbm-{version}-uefi-x86_64.raw");
            fs::write(path.join(&filename), b"image").expect("write image");
            let manifest = serde_json::json!({
                "release_version": version,
                "media": [{
                    "filename": filename,
                    "size_bytes": 5,
                    "sha256": hex::encode(Sha256::digest(b"image")),
                }],
            });
            fs::write(path.join("release-manifest.v1.json"), manifest.to_string())
                .expect("write manifest");
        }

        let mut roots = Vec::new();
        push_media_dirs(dir.path(), &mut roots);
        let images = discover_images(&roots, false);
        let versions: Vec<_> = images.iter().filter_map(|i| i.version.as_deref()).collect();
        assert_eq!(versions, ["26.11.28#20", "26.11.28#9", "0.0.1"]);
    }

    #[test]
    fn discovers_image_with_manifest_and_verifies_sha256() {
        let dir = TempDir::new().expect("tempdir");
        let img_path = dir.path().join("sbm-0.0.1-uefi-x86_64.raw");
        let payload = b"smart-boot-menu-test-image-payload";
        fs::write(&img_path, payload).expect("write image");

        let digest = hex::encode(Sha256::digest(payload));
        let manifest = serde_json::json!({
            "schema_version": "1.1",
            "release_version": "0.0.1",
            "channel": "beta",
            "git_commit": "870069d",
            "media": [{
                "filename": "sbm-0.0.1-uefi-x86_64.raw",
                "size_bytes": payload.len(),
                "sha256": digest,
                "architectures": ["x86_64"]
            }]
        });
        let mut mf = File::create(dir.path().join("release-manifest.v1.json")).expect("manifest");
        mf.write_all(manifest.to_string().as_bytes())
            .expect("write manifest");

        let discovered = discover_images(&[dir.path().to_path_buf()], false);
        assert_eq!(discovered.len(), 1);
        assert!(discovered[0].manifest_verified);
        assert_eq!(discovered[0].arch.as_deref(), Some("x86_64"));
        assert_eq!(discovered[0].version.as_deref(), Some("0.0.1"));

        let verified = verify_image_file(&img_path).expect("verify");
        assert_eq!(verified.matched, Some(true));
        assert_eq!(verified.sha256, digest);
    }
}
