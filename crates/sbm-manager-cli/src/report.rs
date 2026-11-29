//! Automatic diagnostic error report generator for SBM Manager CLI and UI.

use crate::bundle::BundleSelection;
use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Inputs captured into a saved diagnostic error report file.
#[derive(Debug, Clone)]
pub struct ErrorReportInput<'a> {
    pub error_message: &'a str,
    pub stage: Option<&'a str>,
    pub command_line: Option<&'a str>,
    pub image_path: Option<&'a Path>,
    pub target_disk: Option<&'a str>,
    pub bundle: Option<&'a BundleSelection>,
    pub logs: &'a [String],
    pub stderr: Option<&'a str>,
}

/// Default directory for user-accessible SBM Manager diagnostic reports.
pub fn default_report_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
            && home != "/var/root"
        {
            return PathBuf::from(home).join("Library/Logs/SBM-Manager");
        }
    }
    std::env::temp_dir().join("sbm-manager-reports")
}

/// Write a comprehensive, readable diagnostic error report to disk and return its path.
pub fn write_error_report(
    dir_override: Option<&Path>,
    input: &ErrorReportInput<'_>,
) -> Result<PathBuf> {
    let dir = dir_override
        .map(Path::to_path_buf)
        .unwrap_or_else(default_report_dir);
    fs::create_dir_all(&dir)
        .with_context(|| format!("cannot create error report directory `{}`", dir.display()))?;

    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let filename = format!("sbm-manager-error-{unix_secs}-{}.txt", std::process::id());
    let path = dir.join(filename);

    let mut out = String::new();
    out.push_str("=== Smart Boot Menu Manager — Error Report ===\n");
    out.push_str(&format!("Timestamp (Unix UTC): {unix_secs}\n"));
    out.push_str(&format!(
        "Tool Version:         sbm-manager {}\n",
        env!("CARGO_PKG_VERSION")
    ));
    out.push_str(&format!(
        "Host OS / Arch:       {} / {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    if let Some(stage) = input.stage {
        out.push_str(&format!("Failed Stage:         {stage}\n"));
    }
    if let Some(img) = input.image_path {
        out.push_str(&format!("Image Path:           {}\n", img.display()));
    }
    if let Some(disk) = input.target_disk {
        out.push_str(&format!("Target Disk:          {disk}\n"));
    }
    if let Some(cmd) = input.command_line {
        out.push_str(&format!("CLI Command:          {cmd}\n"));
    }
    out.push_str("\n--- Error ---\n");
    out.push_str(input.error_message);
    out.push('\n');

    if let Some(bundle) = input.bundle
        && let Ok(pretty) = serde_json::to_string_pretty(bundle)
    {
        out.push_str("\n--- Bundle Configuration ---\n");
        out.push_str(&pretty);
        out.push('\n');
    }

    if !input.logs.is_empty() {
        out.push_str("\n--- Event Log ---\n");
        for line in input.logs {
            out.push_str(line);
            out.push('\n');
        }
    }

    if let Some(stderr) = input.stderr
        && !stderr.trim().is_empty()
    {
        out.push_str("\n--- Subprocess Stderr ---\n");
        out.push_str(stderr.trim());
        out.push('\n');
    }

    let mut file = File::create(&path)
        .with_context(|| format!("cannot create report `{}`", path.display()))?;
    file.write_all(out.as_bytes())?;
    file.sync_all()?;

    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn writes_readable_error_report_file() {
        let dir = TempDir::new().expect("tempdir");
        let logs = vec![
            "Unmounted /dev/disk4".to_string(),
            "Flashing...".to_string(),
        ];
        let path = write_error_report(
            Some(dir.path()),
            &ErrorReportInput {
                error_message: "simulated write error",
                stage: Some("Flushing buffers"),
                command_line: Some("sbm-manager-cli flash --disk disk4"),
                image_path: Some(Path::new("/tmp/sbm.raw.zst")),
                target_disk: Some("disk4"),
                bundle: None,
                logs: &logs,
                stderr: None,
            },
        )
        .expect("report written");

        assert!(path.is_file());
        let text = fs::read_to_string(&path).expect("read report");
        assert!(text.contains("simulated write error"));
        assert!(text.contains("Flushing buffers"));
        assert!(text.contains("Unmounted /dev/disk4"));
    }
}
