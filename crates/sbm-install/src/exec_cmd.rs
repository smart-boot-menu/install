//! `sbm-install exec ...`: image-file-only plan execution and backup restore.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Args, Subcommand};

use sbm_exec::{
    FaultInjection, InstallExecOptions, OpLog, UninstallExecOptions, execute_install,
    execute_uninstall, restore,
};
use sbm_media::safety::open_regular_input;
use sbm_plan::{InstallPlan, UninstallPlan};

#[derive(Debug, Subcommand)]
pub enum ExecCmd {
    /// Execute a previously generated install plan against an ordinary image file.
    Install(ExecInstallArgs),
    /// Execute a previously generated uninstall plan against an ordinary image file.
    Uninstall(ExecUninstallArgs),
    /// Restore a target disk image from a verified backup directory.
    Restore(ExecRestoreArgs),
}

#[derive(Debug, Args)]
pub struct ExecInstallArgs {
    #[arg(long)]
    pub plan: PathBuf,
    #[arg(long)]
    pub target: PathBuf,
    #[arg(long)]
    pub media: PathBuf,
    /// Must match `plan_id` inside the plan file.
    #[arg(long)]
    pub confirm: String,
    /// Explicit acknowledgement(s) required by the plan's safety gates.
    #[arg(long = "ack")]
    pub acks: Vec<String>,
    /// Empty or new directory to hold the pre-write MBR/GPT/ESP backup.
    #[arg(long)]
    pub backup_dir: PathBuf,
    /// Path to the append-only JSONL operation log.
    #[arg(long)]
    pub log: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExecUninstallArgs {
    #[arg(long)]
    pub plan: PathBuf,
    #[arg(long)]
    pub target: PathBuf,
    /// Must match `plan_id` inside the plan file.
    #[arg(long)]
    pub confirm: String,
    /// Explicit acknowledgement(s) required by the plan's safety gates.
    #[arg(long = "ack")]
    pub acks: Vec<String>,
    /// Empty or new directory to hold the pre-write MBR/GPT/ESP backup.
    #[arg(long)]
    pub backup_dir: PathBuf,
    /// Path to the append-only JSONL operation log.
    #[arg(long)]
    pub log: PathBuf,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExecRestoreArgs {
    #[arg(long)]
    pub target: PathBuf,
    #[arg(long)]
    pub backup_dir: PathBuf,
    /// Optional JSONL operation log path.
    #[arg(long)]
    pub log: Option<PathBuf>,
    #[arg(long)]
    pub json: bool,
}

pub fn run(cmd: ExecCmd) -> Result<()> {
    match cmd {
        ExecCmd::Install(args) => {
            let input = open_regular_input(&args.plan)?;
            let plan: InstallPlan = serde_json::from_reader(&input.file)?;
            let report = execute_install(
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
                println!("installed plan: {}", report.plan_id);
                println!("target:         {}", report.target_stable_id);
                println!(
                    "table_sha:      {} -> {}",
                    &report.table_sha256_before[..16],
                    &report.table_sha256_after[..16]
                );
                println!("partitions+:    {}", report.partitions_added);
                println!("esp files+:     {}", report.files_added);
                println!("verity root:    {}", report.roothash_verified);
                println!("backup:         {}", args.backup_dir.display());
                println!("log:            {}", args.log.display());
            }
            Ok(())
        }
        ExecCmd::Uninstall(args) => {
            let input = open_regular_input(&args.plan)?;
            let plan: UninstallPlan = serde_json::from_reader(&input.file)?;
            let report = execute_uninstall(
                &plan,
                &args.target,
                &UninstallExecOptions {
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
                println!("uninstalled:    {}", report.plan_id);
                println!("target:         {}", report.target_stable_id);
                println!(
                    "table_sha:      {} -> {}",
                    &report.table_sha256_before[..16],
                    &report.table_sha256_after[..16]
                );
                println!("partitions-:    {}", report.partitions_removed);
                println!("esp files-:     {}", report.files_removed);
                println!("backup:         {}", args.backup_dir.display());
                println!("log:            {}", args.log.display());
            }
            Ok(())
        }
        ExecCmd::Restore(args) => {
            let mut log = match &args.log {
                Some(path) => Some(OpLog::open(path, "restore", "restore")?),
                None => None,
            };
            let report = restore(&args.target, &args.backup_dir, log.as_mut())?;
            if args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("restored plan:  {}", report.plan_id);
                println!("target:         {}", report.target_stable_id);
                println!("table_sha:      {}", report.table_sha256);
                println!("regions:        {}", report.regions_restored);
            }
            Ok(())
        }
    }
}
