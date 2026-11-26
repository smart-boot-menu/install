//! `sbm-install plan ...`: read-only install and uninstall planning.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};

use sbm_media::lock::parse_arch;
use sbm_media::metadata::to_json;
use sbm_media::safety::write_small_output;
use sbm_plan::{
    InstallOptions, MediaCheck, SecureBootInput, UninstallOptions, discover, plan_install,
    plan_uninstall, verify_media,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SecureBootArg {
    Disabled,
    Enabled,
    SetupMode,
    Unknown,
}

impl From<SecureBootArg> for SecureBootInput {
    fn from(v: SecureBootArg) -> Self {
        match v {
            SecureBootArg::Disabled => SecureBootInput::Disabled,
            SecureBootArg::Enabled => SecureBootInput::Enabled,
            SecureBootArg::SetupMode => SecureBootInput::SetupMode,
            SecureBootArg::Unknown => SecureBootInput::Unknown,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum PlanCmd {
    /// Plan adding Smart Boot Menu to an existing disk image (read-only on target & media).
    Install(PlanInstallArgs),
    /// Plan removing Smart Boot Menu from an existing disk image (read-only on target).
    Uninstall(PlanUninstallArgs),
}

#[derive(Debug, Args)]
pub struct PlanInstallArgs {
    #[arg(long)]
    pub target: PathBuf,
    #[arg(long)]
    pub media: PathBuf,
    /// Optional sha256sum sidecar file for the medium.
    #[arg(long)]
    pub sidecar: Option<PathBuf>,
    /// Optional ReleaseManifest 1.1 JSON listing the medium.
    #[arg(long)]
    pub release_manifest: Option<PathBuf>,
    /// Target architecture (`x86_64` or `aarch64`); inferred from existing loaders if omitted.
    #[arg(long)]
    pub arch: Option<String>,
    /// PARTUUID of the ESP to use when the disk has more than one.
    #[arg(long)]
    pub esp: Option<String>,
    /// Reported firmware Secure Boot state.
    #[arg(long, value_enum, default_value_t = SecureBootArg::Unknown)]
    pub secure_boot: SecureBootArg,
    /// Also place SBM at EFI/BOOT/BOOT<arch>.EFI if absent.
    #[arg(long)]
    pub write_fallback: bool,
    /// Explicit Unix timestamp in milliseconds for deterministic plan IDs.
    #[arg(long)]
    pub now: Option<u64>,
    /// Write the plan JSON to this file.
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PlanUninstallArgs {
    #[arg(long)]
    pub target: PathBuf,
    /// PARTUUID of the ESP to uninstall from when the disk has more than one.
    #[arg(long)]
    pub esp: Option<String>,
    /// Explicit Unix timestamp in milliseconds for deterministic plan IDs.
    #[arg(long)]
    pub now: Option<u64>,
    /// Write the plan JSON to this file.
    #[arg(long)]
    pub out: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

fn now_unix_ms(explicit: Option<u64>) -> u64 {
    explicit.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    })
}

pub fn run(cmd: PlanCmd) -> Result<()> {
    match cmd {
        PlanCmd::Install(args) => {
            let arch = match &args.arch {
                Some(s) => Some(
                    parse_arch(s)
                        .ok_or_else(|| anyhow::anyhow!("unsupported architecture {s:?}"))?,
                ),
                None => None,
            };
            let disk = discover(&args.target)?;
            let media = verify_media(
                &args.media,
                &MediaCheck {
                    sidecar: args.sidecar.as_deref(),
                    release_manifest: args.release_manifest.as_deref(),
                },
            )?;
            let plan = plan_install(
                &disk,
                &media,
                &InstallOptions {
                    arch,
                    esp: args.esp,
                    secure_boot: args.secure_boot.into(),
                    write_fallback: args.write_fallback,
                    now_unix_ms: now_unix_ms(args.now),
                },
            );
            if let Some(out) = &args.out {
                let bytes = to_json(&plan)?;
                write_small_output(out, &bytes)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("plan_id: {}", plan.plan_id);
                for line in &plan.storage.dry_run_summary {
                    println!("  {line}");
                }
                if let Some(out) = &args.out {
                    println!("wrote plan: {}", out.display());
                }
            }
            if plan.blocked {
                bail!("install plan {} is blocked", plan.plan_id);
            }
            Ok(())
        }
        PlanCmd::Uninstall(args) => {
            let disk = discover(&args.target)?;
            let plan = plan_uninstall(
                &disk,
                &UninstallOptions {
                    esp: args.esp,
                    now_unix_ms: now_unix_ms(args.now),
                },
            );
            if let Some(out) = &args.out {
                let bytes = to_json(&plan)?;
                write_small_output(out, &bytes)?;
            }
            if args.json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!("plan_id: {}", plan.plan_id);
                for line in &plan.storage.dry_run_summary {
                    println!("  {line}");
                }
                if let Some(out) = &args.out {
                    println!("wrote plan: {}", out.display());
                }
            }
            if plan.blocked {
                bail!("uninstall plan {} is blocked", plan.plan_id);
            }
            Ok(())
        }
    }
}
