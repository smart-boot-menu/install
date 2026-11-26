//! `sbm-install`: build, verify and inspect Smart Boot Menu media, and plan
//! installs against disk image files.
//!
//! This milestone never touches a physical disk, firmware variables or the
//! host boot configuration. Every command that reads or writes bytes refuses
//! device nodes and raw-disk paths; the only writer (`exec`) targets regular
//! image files.

mod media_cmd;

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
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Media(cmd) => media_cmd::run(cmd),
    }
}
