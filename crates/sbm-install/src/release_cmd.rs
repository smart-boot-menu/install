//! `sbm-install release ...` and `sbm-install update ...`: Phase 4 signed
//! release packaging (development TUF keys strictly separated from production),
//! Spec 07 compatibility checking, and A/B recovery slot update/rollback on
//! ordinary disk image files.

use std::fs;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};

use sbm_exec::{FaultInjection, InstallExecOptions};
use sbm_media::lock::parse_arch;
use sbm_media::metadata::RELEASE_MANIFEST_FILENAME;
use sbm_media::safety::{open_regular_input, reject_device_path};
use sbm_plan::{MediaCheck, verify_media};
use sbm_release::{
    CompatRequest, DevTufPublishRequest, KeyScope, UpdateOptions, UpdatePlan,
    check_manifest_compat, execute_ab_rollback, execute_ab_update, plan_ab_update, publish_dev_tuf,
    verify_tuf_release,
};
use sbm_types::ReleaseChannel;

#[derive(Debug, Subcommand)]
pub enum ReleaseCmd {
    /// Sign a release manifest into a local DEVELOPMENT TUF repository (threshold 1).
    DevPublish(DevPublishArgs),
    /// Verify a TUF release repository and evaluate Spec 07 compatibility rules.
    Verify(ReleaseVerifyArgs),
}

#[derive(Debug, Subcommand)]
pub enum UpdateCmd {
    /// Plan an A/B recovery slot update against an ordinary disk image file.
    Plan(UpdatePlanArgs),
    /// Execute a previously generated A/B update plan on an ordinary disk image file.
    Apply(UpdateApplyArgs),
    /// Roll back `active_slot` to the other healthy, dm-verity-verified slot.
    Rollback(UpdateRollbackArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliKeyScope {
    Development,
    Production,
}

impl From<CliKeyScope> for KeyScope {
    fn from(value: CliKeyScope) -> Self {
        match value {
            CliKeyScope::Development => KeyScope::Development,
            CliKeyScope::Production => KeyScope::Production,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliChannel {
    Stable,
    Beta,
    Nightly,
}

impl From<CliChannel> for ReleaseChannel {
    fn from(value: CliChannel) -> Self {
        match value {
            CliChannel::Stable => ReleaseChannel::Stable,
            CliChannel::Beta => ReleaseChannel::Beta,
            CliChannel::Nightly => ReleaseChannel::Nightly,
        }
    }
}

#[derive(Debug, Args)]
pub struct DevPublishArgs {
    /// Path to `release-manifest.v1.json`.
    #[arg(long)]
    pub manifest: PathBuf,
    /// Optional extra target files (e.g. checksum sidecars or receipts).
    #[arg(long = "extra")]
    pub extras: Vec<PathBuf>,
    /// Directory storing development keys (must stay outside `--out` and gitignored).
    #[arg(long)]
    pub key_dir: PathBuf,
    /// Output directory receiving `metadata/` and `targets/`.
    #[arg(long)]
    pub out: PathBuf,
    /// Monotonic TUF metadata version (>= 1).
    #[arg(long, default_value_t = 1)]
    pub version: u64,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ReleaseVerifyArgs {
    #[arg(long)]
    pub metadata_dir: PathBuf,
    #[arg(long)]
    pub targets_dir: PathBuf,
    #[arg(long)]
    pub trusted_root: PathBuf,
    #[arg(long, default_value = RELEASE_MANIFEST_FILENAME)]
    pub manifest_target: String,
    #[arg(long, value_enum, default_value = "production")]
    pub key_scope: CliKeyScope,
    /// Explicitly allow development-signed TUF metadata (lab/testing only).
    #[arg(long)]
    pub allow_dev_keys: bool,
    /// Minimum acceptable TUF targets metadata version (anti-rollback floor).
    #[arg(long, default_value_t = 1)]
    pub min_targets_version: u64,
    /// Target architecture to check (`x86_64` or `aarch64`).
    #[arg(long)]
    pub arch: String,
    /// Allowed channels (repeatable; defaults to stable + beta).
    #[arg(long = "allow-channel", value_enum)]
    pub allow_channels: Vec<CliChannel>,
    /// Minimum SBAT generation required for EFI artifacts, if any.
    #[arg(long)]
    pub min_sbat_generation: Option<u32>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdatePlanArgs {
    #[arg(long)]
    pub target: PathBuf,
    #[arg(long)]
    pub media: PathBuf,
    /// Optional sha256sum sidecar file for the medium.
    #[arg(long)]
    pub sidecar: Option<PathBuf>,
    /// Optional ReleaseManifest 1.1 JSON (`release-manifest.v1.json`) listing the medium.
    #[arg(long)]
    pub release_manifest: Option<PathBuf>,
    #[arg(long)]
    pub esp: Option<String>,
    /// Optional output file for the serialized update plan JSON.
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateApplyArgs {
    #[arg(long)]
    pub plan: PathBuf,
    #[arg(long)]
    pub target: PathBuf,
    #[arg(long)]
    pub media: PathBuf,
    #[arg(long)]
    pub confirm: String,
    #[arg(long = "ack")]
    pub acks: Vec<String>,
    #[arg(long)]
    pub backup_dir: PathBuf,
    #[arg(long)]
    pub log: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct UpdateRollbackArgs {
    #[arg(long)]
    pub target: PathBuf,
    /// Target slot to activate (`slot-a` or `slot-b`).
    #[arg(long)]
    pub to_slot: String,
    #[arg(long)]
    pub esp: Option<String>,
    /// Mark the previously active slot unhealthy in `manifest.json`.
    #[arg(long)]
    pub mark_previous_unhealthy: bool,
    #[arg(long)]
    pub backup_dir: PathBuf,
    #[arg(long)]
    pub log: PathBuf,
    #[arg(long)]
    pub json: bool,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn run_release(cmd: ReleaseCmd) -> Result<()> {
    match cmd {
        ReleaseCmd::DevPublish(args) => {
            let version = NonZeroU64::new(args.version)
                .ok_or_else(|| anyhow::anyhow!("--version must be >= 1"))?;
            let repo = publish_dev_tuf(&DevTufPublishRequest {
                manifest_path: args.manifest,
                extra_targets: args.extras,
                key_dir: args.key_dir,
                out_dir: args.out,
                version,
            })?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&repo)?);
            } else {
                println!("key_scope:  {:?}", repo.key_scope);
                println!("warning:    {}", repo.warning);
                println!("version:    {}", repo.version);
                println!("metadata:   {}", repo.metadata_dir.display());
                println!("targets:    {}", repo.targets_dir.display());
                println!("root:       {}", repo.trusted_root.display());
                println!("manifest:   {}", repo.manifest_target);
            }
            Ok(())
        }
        ReleaseCmd::Verify(args) => {
            let arch = parse_arch(&args.arch)
                .ok_or_else(|| anyhow::anyhow!("unknown architecture {:?}", args.arch))?;
            let scope: KeyScope = args.key_scope.into();
            let verified = verify_tuf_release(
                &args.metadata_dir,
                &args.targets_dir,
                &args.trusted_root,
                &args.manifest_target,
                scope,
                args.allow_dev_keys,
                args.min_targets_version,
            )?;
            let mut req = CompatRequest::for_arch(arch);
            req.allow_development_keys = args.allow_dev_keys;
            req.min_sbat_generation = args.min_sbat_generation;
            if !args.allow_channels.is_empty() {
                req.allowed_channels = args.allow_channels.into_iter().map(Into::into).collect();
            }
            let compat = check_manifest_compat(&verified.manifest, verified.key_scope, &req);
            if args.json {
                let out = serde_json::json!({
                    "verified": verified,
                    "compatibility": compat,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "release:    {} ({:?})",
                    compat.release_version, compat.channel
                );
                println!("key_scope:  {:?}", verified.key_scope);
                if let Some(w) = &verified.warning {
                    println!("warning:    {w}");
                }
                println!(
                    "tuf vers:   targets={} timestamp={}",
                    verified.targets_version, verified.timestamp_version
                );
                println!("manifest:   {}", verified.manifest_sha256);
                println!("compatible: {}", compat.compatible);
                for c in &compat.checks {
                    println!("  [ok]    {c}");
                }
                for e in &compat.errors {
                    println!("  [error] {e}");
                }
            }
            if !compat.compatible {
                bail!(
                    "release {} failed compatibility checks",
                    compat.release_version
                );
            }
            Ok(())
        }
    }
}

pub fn run_update(cmd: UpdateCmd) -> Result<()> {
    match cmd {
        UpdateCmd::Plan(args) => {
            let media = verify_media(
                &args.media,
                &MediaCheck {
                    sidecar: args.sidecar.as_deref(),
                    release_manifest: args.release_manifest.as_deref(),
                },
            )?;
            let plan = plan_ab_update(
                &args.target,
                &media,
                &UpdateOptions {
                    esp: args.esp,
                    now_unix_ms: now_unix_ms(),
                },
            )?;
            let text = serde_json::to_string_pretty(&plan)?;
            if let Some(out) = &args.out {
                reject_device_path(out)?;
                if let Some(parent) = out.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out, format!("{text}\n"))?;
            }
            if args.json {
                println!("{text}");
            } else {
                println!("plan_id:  {}", plan.plan_id);
                println!(
                    "slots:    {} ({}) -> {} ({})",
                    plan.current_slot, plan.previous_version, plan.target_slot, plan.new_version
                );
                println!(
                    "status:   {}",
                    if plan.blocked { "BLOCKED" } else { "READY" }
                );
                for g in &plan.gates {
                    println!("  [{:?}] {}: {}", g.status, g.id, g.message);
                }
                if !plan.required_acks.is_empty() {
                    println!("acks:     {}", plan.required_acks.join(", "));
                }
                if let Some(out) = &args.out {
                    println!("written:  {}", out.display());
                }
            }
            if plan.blocked {
                bail!("update plan {} is blocked", plan.plan_id);
            }
            Ok(())
        }
        UpdateCmd::Apply(args) => {
            let input = open_regular_input(&args.plan)?;
            let plan: UpdatePlan = serde_json::from_reader(&input.file)?;
            let report = execute_ab_update(
                &plan,
                &args.media,
                &args.target,
                &InstallExecOptions {
                    confirm: &args.confirm,
                    acks: &args.acks,
                    backup_dir: &args.backup_dir,
                    log_path: &args.log,
                    fault: FaultInjection::None,
                    unix_time: None,
                },
            )?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("updated plan: {}", report.plan_id);
                println!(
                    "slots:        {} -> {}",
                    report.previous_slot, report.active_slot
                );
                println!("version:      {}", report.new_version);
                println!("partitions+:  {}", report.partitions_added);
                println!("verity root:  {}", report.roothash_verified);
            }
            Ok(())
        }
        UpdateCmd::Rollback(args) => {
            let report = execute_ab_rollback(
                &args.target,
                &args.to_slot,
                args.mark_previous_unhealthy,
                args.esp.as_deref(),
                &args.backup_dir,
                &args.log,
                now_unix_secs(),
            )?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "rolled back:  {} -> {} (version {})",
                    report.previous_active_slot, report.active_slot, report.rolled_back_version
                );
                println!("verity root:  {}", report.roothash_verified);
                println!(
                    "prev marked:  {}",
                    if report.marked_previous_unhealthy {
                        "unhealthy"
                    } else {
                        "unchanged"
                    }
                );
            }
            Ok(())
        }
    }
}
