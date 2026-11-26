//! `sbm-install`: build, verify and inspect Smart Boot Menu media, plan and
//! execute installs and A/B updates against ordinary disk image files, and
//! sign/verify development TUF release repositories.
//!
//! This milestone never touches a physical disk, firmware variables or the
//! host boot configuration. Every command that reads or writes bytes refuses
//! device nodes and raw-disk paths; the only writers (`exec`, `update apply`,
//! `update rollback`) target regular image files.

mod disk_cmd;
mod exec_cmd;
mod media_cmd;
mod plan_cmd;
mod release_cmd;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "sbm-install", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Build, verify and inspect boot media image files.
    #[command(subcommand)]
    Media(media_cmd::MediaCmd),
    /// Read-only discovery and ESP inspection of disk image files.
    #[command(subcommand)]
    Disk(disk_cmd::DiskCmd),
    /// Generate install and uninstall plans without writing to the target.
    #[command(subcommand)]
    Plan(plan_cmd::PlanCmd),
    /// Execute verified plans or restore backups on ordinary disk image files.
    #[command(subcommand)]
    Exec(exec_cmd::ExecCmd),
    /// Development-signed TUF release publishing and Spec 07 verification.
    #[command(subcommand)]
    Release(release_cmd::ReleaseCmd),
    /// Plan, apply and roll back A/B recovery slot updates on disk image files.
    #[command(subcommand)]
    Update(release_cmd::UpdateCmd),
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Media(cmd) => media_cmd::run(cmd),
        Command::Disk(cmd) => disk_cmd::run(cmd),
        Command::Plan(cmd) => plan_cmd::run(cmd),
        Command::Exec(cmd) => exec_cmd::run(cmd),
        Command::Release(cmd) => release_cmd::run_release(cmd),
        Command::Update(cmd) => release_cmd::run_update(cmd),
    }
}
