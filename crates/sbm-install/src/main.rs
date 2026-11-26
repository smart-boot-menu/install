//! `sbm-install`: build, verify and inspect Smart Boot Menu media, and plan
//! and execute installs against ordinary disk image files.
//!
//! This milestone never touches a physical disk, firmware variables or the
//! host boot configuration. Every command that reads or writes bytes refuses
//! device nodes and raw-disk paths; the only writer (`exec`) targets regular
//! image files.

mod disk_cmd;
mod exec_cmd;
mod media_cmd;
mod plan_cmd;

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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Media(cmd) => media_cmd::run(cmd),
        Command::Disk(cmd) => disk_cmd::run(cmd),
        Command::Plan(cmd) => plan_cmd::run(cmd),
        Command::Exec(cmd) => exec_cmd::run(cmd),
    }
}
