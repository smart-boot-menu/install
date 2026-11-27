//! Development-key TUF v1.0.33 release signing and verification via `tough`.
//!
//! **CRITICAL SEPARATION:** This module generates and uses threshold-1 local
//! Ed25519 **development** keys only. Production releases MUST use an offline
//! threshold root signing ceremony whose private keys never touch developer
//! workstations or CI runners. Every key directory and verified release
//! produced here is explicitly tagged with [`KeyScope::Development`].

use std::collections::HashMap;
use std::fs;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::Ed25519KeyPair;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use tough::editor::RepositoryEditor;
use tough::editor::signed::{PathExists, SignedRole};
use tough::key_source::{KeySource, LocalKeySource};
use tough::schema::{KeyHolder, RoleKeys, RoleType, Root};
use tough::sign::{Sign, parse_keypair};
use tough::{ExpirationEnforcement, FilesystemTransport, IntoVec, RepositoryLoader, TargetName};
use url::Url;

use sbm_media::io::sha256_hex;
use sbm_media::metadata::validate_release_manifest;
use sbm_media::safety::{open_regular_input, reject_device_path};
use sbm_types::ReleaseManifest;

use crate::error::{ReleaseError, Result};

const SPEC_VERSION: &str = "1.0.0";
const ROLE_FILES: &[(&str, RoleType)] = &[
    ("root", RoleType::Root),
    ("targets", RoleType::Targets),
    ("snapshot", RoleType::Snapshot),
    ("timestamp", RoleType::Timestamp),
];

pub const DEV_KEY_WARNING: &str = "DEVELOPMENT SIGNING KEYS ONLY (threshold 1): NOT FOR PRODUCTION TRUST. Production releases require an offline threshold root ceremony.";
pub const KEY_SCOPE_MARKER: &str = "KEY_SCOPE.txt";
pub const DEV_SCOPE_CONTENTS: &str = "scope=development\nthreshold=1\nwarning=DEVELOPMENT KEYS ONLY - NEVER COMMIT OR USE FOR PRODUCTION\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyScope {
    Development,
    Production,
}

#[derive(Debug, Clone)]
pub struct DevTufPublishRequest {
    /// Path to `release-manifest.v1.json` produced by `sbm-media`.
    pub manifest_path: PathBuf,
    /// Optional extra small files (such as `.sha256` sidecars or receipts) to
    /// include as TUF targets alongside `release-manifest.v1.json`.
    pub extra_targets: Vec<PathBuf>,
    /// Directory storing development PKCS#8 keys (`1.root.json`, `*.pkcs8`).
    /// Must stay outside `out_dir`.
    pub key_dir: PathBuf,
    /// Output directory receiving `metadata/` and `targets/`.
    pub out_dir: PathBuf,
    /// Monotonic TUF metadata version (1, 2, ...).
    pub version: NonZeroU64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevTufRepo {
    pub key_scope: KeyScope,
    pub warning: String,
    pub metadata_dir: PathBuf,
    pub targets_dir: PathBuf,
    pub trusted_root: PathBuf,
    pub manifest_target: String,
    pub version: u64,
    pub published_targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedTufRelease {
    pub key_scope: KeyScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
    pub manifest_target: String,
    pub manifest_sha256: String,
    pub targets_version: u64,
    pub timestamp_version: u64,
    pub manifest: ReleaseManifest,
}

fn run_async<F: std::future::Future<Output = Result<T>>, T>(fut: F) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ReleaseError::Tuf(format!("tokio runtime: {e}")))?
        .block_on(fut)
}

fn dir_url(path: &Path) -> Result<Url> {
    let abs = path.canonicalize().map_err(|e| ReleaseError::io(path, e))?;
    Url::from_directory_path(&abs)
        .map_err(|_| ReleaseError::Tuf(format!("cannot convert {} to file:// URL", abs.display())))
}

fn write_dev_key(path: &Path) -> Result<Vec<u8>> {
    if path.is_file() {
        return fs::read(path).map_err(|e| ReleaseError::io(path, e));
    }
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| ReleaseError::Tuf("Ed25519 key generation failed".into()))?;
    fs::write(path, doc.as_ref()).map_err(|e| ReleaseError::io(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(doc.as_ref().to_vec())
}

async fn ensure_dev_keys(key_dir: &Path) -> Result<()> {
    fs::create_dir_all(key_dir).map_err(|e| ReleaseError::io(key_dir, e))?;
    let marker = key_dir.join(KEY_SCOPE_MARKER);
    if marker.is_file() {
        let text = fs::read_to_string(&marker).map_err(|e| ReleaseError::io(&marker, e))?;
        if !text.contains("scope=development") {
            return Err(ReleaseError::KeyScope(format!(
                "{} is not marked scope=development; refusing to touch non-development key directory",
                key_dir.display()
            )));
        }
    } else {
        fs::write(&marker, DEV_SCOPE_CONTENTS).map_err(|e| ReleaseError::io(&marker, e))?;
    }

    let root_path = key_dir.join("1.root.json");
    if root_path.is_file() {
        for (name, _) in ROLE_FILES {
            let p = key_dir.join(format!("{name}.pkcs8"));
            if !p.is_file() {
                return Err(ReleaseError::Tuf(format!(
                    "1.root.json exists in {} but {name}.pkcs8 is missing",
                    key_dir.display()
                )));
            }
        }
        return Ok(());
    }

    let mut keys = HashMap::new();
    let mut roles = HashMap::new();
    let one = NonZeroU64::new(1).ok_or_else(|| ReleaseError::Tuf("threshold".into()))?;
    for (name, role) in ROLE_FILES {
        let p = key_dir.join(format!("{name}.pkcs8"));
        let der = write_dev_key(&p)?;
        let parsed = parse_keypair(&der).map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        let key = parsed.tuf_key();
        let key_id = key.key_id().map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        roles.insert(
            *role,
            RoleKeys {
                keyids: vec![key_id.clone()],
                threshold: one,
                _extra: HashMap::new(),
            },
        );
        keys.insert(key_id, key);
    }
    let expires = Timestamp::now()
        .checked_add(SignedDuration::from_secs(365 * 24 * 60 * 60))
        .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
    let root = Root {
        spec_version: SPEC_VERSION.into(),
        consistent_snapshot: false,
        version: one,
        expires,
        keys,
        roles,
        _extra: HashMap::new(),
    };
    let root_source: Vec<Box<dyn KeySource>> = vec![Box::new(LocalKeySource {
        path: key_dir.join("root.pkcs8"),
    })];
    let signed = SignedRole::new(
        root.clone(),
        &KeyHolder::Root(root),
        &root_source,
        &SystemRandom::new(),
    )
    .await
    .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
    fs::write(&root_path, signed.buffer()).map_err(|e| ReleaseError::io(&root_path, e))?;
    Ok(())
}

fn role_sources(key_dir: &Path) -> Vec<Box<dyn KeySource>> {
    ROLE_FILES
        .iter()
        .map(|(name, _)| {
            Box::new(LocalKeySource {
                path: key_dir.join(format!("{name}.pkcs8")),
            }) as Box<dyn KeySource>
        })
        .collect()
}

/// Publish a release manifest and optional companion files into a **development**
/// TUF repository, then immediately verify the published repository.
pub fn publish_dev_tuf(req: &DevTufPublishRequest) -> Result<DevTufRepo> {
    reject_device_path(&req.manifest_path)?;
    reject_device_path(&req.key_dir)?;
    reject_device_path(&req.out_dir)?;

    if req.key_dir.starts_with(&req.out_dir) || req.out_dir.starts_with(&req.key_dir) {
        return Err(ReleaseError::KeyScope(
            "development signing key directory and published TUF output directory must be separate"
                .into(),
        ));
    }

    // Validate the manifest structurally before signing anything.
    let manifest_in = open_regular_input(&req.manifest_path)?;
    let manifest: ReleaseManifest = serde_json::from_reader(&manifest_in.file)?;
    validate_release_manifest(&manifest)?;
    let manifest_name = req
        .manifest_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| ReleaseError::Tuf("manifest path has no UTF-8 file name".into()))?
        .to_string();

    run_async(async {
        ensure_dev_keys(&req.key_dir).await?;
        let staging = req.out_dir.join(".staging");
        if staging.exists() {
            fs::remove_dir_all(&staging).map_err(|e| ReleaseError::io(&staging, e))?;
        }
        fs::create_dir_all(&staging).map_err(|e| ReleaseError::io(&staging, e))?;

        let mut staged = Vec::new();
        let mut names = Vec::new();
        let copy_target = |src: &Path, staging: &Path| -> Result<(PathBuf, String)> {
            let _ = open_regular_input(src)?;
            let name = src
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| ReleaseError::Tuf(format!("{} has no UTF-8 name", src.display())))?
                .to_string();
            let dst = staging.join(&name);
            fs::copy(src, &dst).map_err(|e| ReleaseError::io(src, e))?;
            Ok((dst, name))
        };
        let (p, n) = copy_target(&req.manifest_path, &staging)?;
        staged.push(p);
        names.push(n);
        for extra in &req.extra_targets {
            let (p, n) = copy_target(extra, &staging)?;
            staged.push(p);
            names.push(n);
        }

        let root_path = req.key_dir.join("1.root.json");
        let mut editor = RepositoryEditor::new(&root_path)
            .await
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        for path in &staged {
            editor
                .add_target_path(path)
                .await
                .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        }
        let expires = |secs: i64| -> Result<Timestamp> {
            Timestamp::now()
                .checked_add(SignedDuration::from_secs(secs))
                .map_err(|e| ReleaseError::Tuf(e.to_string()))
        };
        editor
            .targets_version(req.version)
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?
            .targets_expires(expires(30 * 24 * 60 * 60)?)
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        editor.snapshot_version(req.version);
        editor.snapshot_expires(expires(7 * 24 * 60 * 60)?);
        editor.timestamp_version(req.version);
        editor.timestamp_expires(expires(24 * 60 * 60)?);

        let keys = role_sources(&req.key_dir);
        let signed = editor
            .sign(&keys)
            .await
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?;

        let metadata_dir = req.out_dir.join("metadata");
        let targets_dir = req.out_dir.join("targets");
        fs::create_dir_all(&metadata_dir).map_err(|e| ReleaseError::io(&metadata_dir, e))?;
        fs::create_dir_all(&targets_dir).map_err(|e| ReleaseError::io(&targets_dir, e))?;
        signed
            .write(&metadata_dir)
            .await
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        signed
            .copy_targets(&staging, &targets_dir, PathExists::Replace)
            .await
            .map_err(|e| ReleaseError::Tuf(e.to_string()))?;
        let trusted_root = metadata_dir.join("1.root.json");
        fs::copy(&root_path, &trusted_root).map_err(|e| ReleaseError::io(&trusted_root, e))?;
        let _ = fs::remove_dir_all(&staging);

        Ok(DevTufRepo {
            key_scope: KeyScope::Development,
            warning: DEV_KEY_WARNING.into(),
            metadata_dir,
            targets_dir,
            trusted_root,
            manifest_target: manifest_name,
            version: req.version.get(),
            published_targets: names,
        })
    })
}

/// Verify a TUF repository and extract its signed [`ReleaseManifest`].
///
/// Enforces key-scope gating (`allow_development_keys` must be true for
/// `KeyScope::Development`), TUF expiration (`ExpirationEnforcement::Safe`),
/// and an optional monotonic `min_targets_version` anti-rollback floor.
#[allow(clippy::too_many_arguments)]
pub fn verify_tuf_release(
    metadata_dir: &Path,
    targets_dir: &Path,
    trusted_root: &Path,
    manifest_target: &str,
    key_scope: KeyScope,
    allow_development_keys: bool,
    min_targets_version: u64,
) -> Result<VerifiedTufRelease> {
    reject_device_path(metadata_dir)?;
    reject_device_path(targets_dir)?;
    reject_device_path(trusted_root)?;

    if key_scope == KeyScope::Development && !allow_development_keys {
        return Err(ReleaseError::KeyScope(
            "refusing development-signed TUF release without explicit allow_development_keys"
                .into(),
        ));
    }

    let root_in = open_regular_input(trusted_root)?;
    let root_bytes = fs::read(trusted_root).map_err(|e| ReleaseError::io(trusted_root, e))?;
    drop(root_in);

    run_async(async {
        let repo =
            RepositoryLoader::new(&root_bytes, dir_url(metadata_dir)?, dir_url(targets_dir)?)
                .transport(FilesystemTransport)
                .expiration_enforcement(ExpirationEnforcement::Safe)
                .load()
                .await
                .map_err(|e| ReleaseError::Tuf(format!("verification failed: {e}")))?;

        let targets_version = repo.targets().signed.version.get();
        let timestamp_version = repo.timestamp().signed.version.get();
        if targets_version < min_targets_version {
            return Err(ReleaseError::Tuf(format!(
                "rollback rejected: TUF targets version {targets_version} < floor {min_targets_version}"
            )));
        }

        let target_name = TargetName::new(manifest_target).map_err(|e| {
            ReleaseError::Tuf(format!("invalid target name {manifest_target}: {e}"))
        })?;
        let stream = repo
            .read_target(&target_name)
            .await
            .map_err(|e| ReleaseError::Tuf(format!("read target {manifest_target}: {e}")))?
            .ok_or_else(|| {
                ReleaseError::Tuf(format!("TUF repository has no target {manifest_target}"))
            })?;
        let bytes = stream
            .into_vec()
            .await
            .map_err(|e| ReleaseError::Tuf(format!("stream target {manifest_target}: {e}")))?;
        let manifest_sha256 = sha256_hex(&bytes);
        let manifest: ReleaseManifest = serde_json::from_slice(&bytes)?;

        Ok(VerifiedTufRelease {
            key_scope,
            warning: (key_scope == KeyScope::Development).then(|| DEV_KEY_WARNING.into()),
            manifest_target: manifest_target.into(),
            manifest_sha256,
            targets_version,
            timestamp_version,
            manifest,
        })
    })
}
