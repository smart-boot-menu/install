//! Subprocess actuation bridge between `sbm-manager` (Iced UI) and `sbm-manager-cli`.
//!
//! Every real operation — disk discovery, image discovery, bundle catalog
//! inspection, and privileged USB flashing — executes the standalone
//! `sbm-manager-cli` binary.

use anyhow::{Context, Result, bail};
use sbm_manager_cli::bundle::{BundleCatalog, BundleSelection};
use sbm_manager_cli::disks::normalize_macos_disk_id;
use sbm_manager_cli::model::{DiskInfo, FlashEvent, ImageInfo};
use sbm_manager_cli::remote::{HostSshKeyInfo, PairedStickRecord, sticks_store_path};
use sbm_manager_cli::report::default_report_dir;
use sbm_manager_cli::wifi::DetectedWifi;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

/// Locate the sibling `sbm-manager-cli` binary next to `sbm-manager`, via env, or on `PATH`.
pub fn resolve_cli_binary() -> PathBuf {
    if let Ok(override_path) = std::env::var("SBM_MANAGER_CLI")
        && !override_path.trim().is_empty()
    {
        return PathBuf::from(override_path);
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(if cfg!(windows) {
            "sbm-manager-cli.exe"
        } else {
            "sbm-manager-cli"
        });
        if sibling.is_file() {
            return sibling;
        }
    }

    PathBuf::from("sbm-manager-cli")
}

/// Actuate `sbm-manager-cli list-disks --json`.
pub fn fetch_disks(cli: &Path) -> Result<Vec<DiskInfo>> {
    let out = Command::new(cli)
        .args(["list-disks", "--json"])
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("list-disks failed: {}", err.trim());
    }
    let list: Vec<DiskInfo> = serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli list-disks`")?;
    Ok(list)
}

/// Actuate `sbm-manager-cli list-images --json`.
pub fn fetch_images(cli: &Path) -> Result<Vec<ImageInfo>> {
    let out = Command::new(cli)
        .args(["list-images", "--json"])
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("list-images failed: {}", err.trim());
    }
    let list: Vec<ImageInfo> = serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli list-images`")?;
    Ok(list)
}

/// Actuate `sbm-manager-cli list-bundle-catalog --json`.
pub fn fetch_bundle_catalog(cli: &Path) -> Result<BundleCatalog> {
    let out = Command::new(cli)
        .args(["list-bundle-catalog", "--json"])
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("list-bundle-catalog failed: {}", err.trim());
    }
    let catalog: BundleCatalog = serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli list-bundle-catalog`")?;
    Ok(catalog)
}

/// Actuate `sbm-manager-cli inspect-image <path> --json`.
pub fn inspect_image(cli: &Path, image: &Path) -> Result<ImageInfo> {
    let out = Command::new(cli)
        .arg("inspect-image")
        .arg(image)
        .arg("--json")
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("inspect-image failed: {}", err.trim());
    }
    let info: ImageInfo = serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli inspect-image`")?;
    Ok(info)
}

/// Open the native macOS file picker to choose a custom `.raw.zst` or `.raw` image.
pub fn pick_custom_image_file() -> Result<Option<PathBuf>> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"POSIX path of (choose file with prompt "Select an SBM bootable image (.raw.zst or .raw)" of type {"zst", "raw", "img"})"#;
        let out = Command::new("osascript")
            .args(["-e", script])
            .output()
            .context("failed to open macOS file dialog")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("User canceled") || stderr.contains("-128") {
                return Ok(None);
            }
            bail!("file picker failed: {}", stderr.trim());
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        bail!(
            "native file picker is currently implemented on macOS; use `sbm-manager-cli` directly"
        )
    }
}

/// Actuate `sbm-manager-cli current-wifi [--with-password] --json`.
pub fn fetch_current_wifi(cli: &Path, with_password: bool) -> Result<DetectedWifi> {
    let mut cmd = Command::new(cli);
    cmd.arg("current-wifi").arg("--json");
    if with_password {
        cmd.arg("--with-password");
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("current-wifi failed: {}", err.trim());
    }
    serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli current-wifi`")
}

/// Actuate `sbm-manager-cli host-ssh-keys [--ensure] --json`.
pub fn fetch_host_ssh_keys(cli: &Path, ensure: bool) -> Result<HostSshKeyInfo> {
    let mut cmd = Command::new(cli);
    cmd.arg("host-ssh-keys").arg("--json");
    if ensure {
        cmd.arg("--ensure");
    }
    let out = cmd
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("host-ssh-keys failed: {}", err.trim());
    }
    serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli host-ssh-keys`")
}

/// Actuate `sbm-manager-cli list-sticks --json`.
pub fn fetch_paired_sticks(cli: &Path) -> Result<Vec<PairedStickRecord>> {
    let out = Command::new(cli)
        .args(["list-sticks", "--json"])
        .output()
        .with_context(|| format!("failed to launch `{}`", cli.display()))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("list-sticks failed: {}", err.trim());
    }
    serde_json::from_slice(&out.stdout)
        .context("failed to decode JSON from `sbm-manager-cli list-sticks`")
}

/// Actuate `sbm-manager-cli ota status --json` against a LAN SBM Core host.
pub fn run_ota_status(cli: &Path, host: &str, port: u16, token: &str) -> Result<String> {
    let mut cmd = Command::new(cli);
    cmd.args([
        "ota",
        "status",
        "--json",
        "--host",
        host,
        "--port",
        &port.to_string(),
    ]);
    if !token.trim().is_empty() {
        cmd.args(["--token", token.trim()]);
    }
    let out = cmd.output().context("failed to run ota status")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Actuate `sbm-manager-cli ota push-uefi` to update the UEFI menu over Wi-Fi LAN.
pub fn run_ota_push_uefi(
    cli: &Path,
    efi_path: &Path,
    host: &str,
    port: u16,
    token: &str,
    reboot: bool,
) -> Result<String> {
    let mut cmd = Command::new(cli);
    cmd.args(["ota", "push-uefi"]).arg(efi_path).args([
        "--json",
        "--host",
        host,
        "--port",
        &port.to_string(),
    ]);
    if !token.trim().is_empty() {
        cmd.args(["--token", token.trim()]);
    }
    if reboot {
        cmd.arg("--reboot");
    }
    let out = cmd.output().context("failed to run ota push-uefi")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Actuate `sbm-manager-cli ota reboot` over Wi-Fi LAN.
pub fn run_ota_reboot(cli: &Path, host: &str, port: u16, token: &str) -> Result<String> {
    let mut cmd = Command::new(cli);
    cmd.args([
        "ota",
        "reboot",
        "--json",
        "--host",
        host,
        "--port",
        &port.to_string(),
    ]);
    if !token.trim().is_empty() {
        cmd.args(["--token", token.trim()]);
    }
    let out = cmd.output().context("failed to run ota reboot")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Actuate `sbm-manager-cli remote diag --check <check> --json` over Wi-Fi LAN.
pub fn run_remote_diag(
    cli: &Path,
    check: &str,
    host: &str,
    port: u16,
    token: &str,
) -> Result<String> {
    let mut cmd = Command::new(cli);
    cmd.args([
        "remote",
        "diag",
        "--check",
        check,
        "--json",
        "--host",
        host,
        "--port",
        &port.to_string(),
    ]);
    if !token.trim().is_empty() {
        cmd.args(["--token", token.trim()]);
    }
    let out = cmd.output().context("failed to run remote diag")?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Open the native macOS file picker to choose a custom UEFI `.efi` binary.
pub fn pick_custom_efi_file() -> Result<Option<PathBuf>> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"POSIX path of (choose file with prompt "Select a UEFI .efi binary" of type {"efi"})"#;
        let out = Command::new("osascript")
            .args(["-e", script])
            .output()
            .context("failed to open macOS file dialog")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.contains("User canceled") || stderr.contains("-128") {
                return Ok(None);
            }
            bail!("file picker failed: {}", stderr.trim());
        }
        let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if chosen.is_empty() {
            Ok(None)
        } else {
            Ok(Some(PathBuf::from(chosen)))
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        bail!("native file picker is currently implemented on macOS")
    }
}

/// Reveal a saved file in Finder on macOS.
pub fn reveal_in_file_manager(path: &Path) {
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg("-R").arg(path).spawn();
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
    }
}

/// Request parameters for launching a real flash subprocess.
#[derive(Debug, Clone)]
pub struct FlashRequest {
    pub image_path: PathBuf,
    pub disk_id: String,
    pub disk_display_name: String,
    pub verify_readback: bool,
    pub eject_after: bool,
    pub bundle: BundleSelection,
    pub enroll_dev_key: bool,
    pub error_report_dir: PathBuf,
}

/// Build the standalone CLI argument list for flashing.
pub fn build_flash_args(
    req: &FlashRequest,
    events_file: Option<&Path>,
    include_internal_paths: bool,
) -> Result<Vec<String>> {
    let normalized_disk = normalize_macos_disk_id(&req.disk_id)?;
    let mut args = vec![
        "flash".to_string(),
        "--image".to_string(),
        req.image_path.display().to_string(),
        "--disk".to_string(),
        normalized_disk,
        "--yes-erase-target".to_string(),
        "--ui".to_string(),
        req.bundle.ui.clone(),
        "--profile".to_string(),
        req.bundle.profile.clone(),
        "--theme".to_string(),
        req.bundle.default_theme.clone(),
        "--cache-policy".to_string(),
        req.bundle.cache_policy.clone(),
        "--boot-mode".to_string(),
        req.bundle.boot_mode.clone(),
        "--cloud-timeout".to_string(),
        req.bundle.cloud_timeout_seconds.to_string(),
        "--local-timeout".to_string(),
        req.bundle.local_timeout_seconds.to_string(),
    ];

    for tool in &req.bundle.tools {
        args.push("--tool".to_string());
        args.push(tool.clone());
    }
    for logo in &req.bundle.logos {
        args.push("--logo".to_string());
        args.push(logo.clone());
    }
    if let Some(logos_root) = &req.bundle.logos_root
        && !req.bundle.logos.is_empty()
    {
        args.push("--logos-dir".to_string());
        args.push(logos_root.display().to_string());
    }

    if let Some(custom_efi) = &req.bundle.custom_ui_efi
        && !custom_efi.as_os_str().is_empty()
    {
        args.push("--custom-ui-efi".to_string());
        args.push(custom_efi.display().to_string());
    }
    if let Some(wifi) = &req.bundle.wifi
        && !wifi.ssid.trim().is_empty()
    {
        args.push("--wifi-ssid".to_string());
        args.push(wifi.ssid.trim().to_string());
        if !wifi.passphrase.is_empty() {
            args.push("--wifi-passphrase".to_string());
            if include_internal_paths {
                args.push(wifi.passphrase.clone());
            } else {
                args.push("<REDACTED>".to_string());
            }
        }
        if wifi.hidden {
            args.push("--wifi-hidden".to_string());
        }
    }
    if let Some(remote) = &req.bundle.remote {
        args.push("--enable-remote".to_string());
        args.push("--remote-hostname".to_string());
        args.push(remote.hostname.clone());
        args.push("--remote-api-port".to_string());
        args.push(remote.api_port.to_string());
        for key in &remote.ssh_authorized_keys {
            args.push("--remote-ssh-pubkey".to_string());
            args.push(key.clone());
        }
        if let Some(identity) = &remote.ssh_identity_file {
            args.push("--remote-ssh-identity-file".to_string());
            args.push(identity.display().to_string());
        }
        if !remote.ota_enabled {
            args.push("--no-ota".to_string());
        }
    }

    if !req.verify_readback {
        args.push("--no-verify".to_string());
    }
    if !req.eject_after {
        args.push("--no-eject".to_string());
    }
    if include_internal_paths {
        args.push("--error-report-dir".to_string());
        args.push(req.error_report_dir.display().to_string());
    }
    if let Some(path) = events_file {
        args.push("--events-file".to_string());
        args.push(path.display().to_string());
    }
    Ok(args)
}

/// Format a copyable standalone terminal command preview showing what the UI actuates.
pub fn format_standalone_command(cli: &Path, req: &FlashRequest) -> String {
    let Ok(args) = build_flash_args(req, None, false) else {
        return String::new();
    };
    let mut parts = vec!["sudo".to_string()];
    if req.bundle.remote.is_some()
        && let Ok(store) = sticks_store_path()
    {
        parts.push("env".to_string());
        parts.push(shell_quote(&format!(
            "SBM_MANAGER_STICKS_FILE={}",
            store.display()
        )));
    }
    parts.push(shell_quote(&cli.display().to_string()));
    parts.extend(args.iter().map(|a| shell_quote(a)));
    if req.enroll_dev_key {
        parts.push(format!(
            "--dev-trust-json \"$({} component trust-export)\"",
            shell_quote(&cli.display().to_string())
        ));
    }
    parts.join(" ")
}

/// Return the default user-owned diagnostic error report directory.
pub fn user_error_report_dir() -> PathBuf {
    default_report_dir()
}

fn shell_quote(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b':'))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Running elevated flash subprocess plus incremental NDJSON events-file tailer.
pub struct ActiveFlashJob {
    child: Child,
    events_path: PathBuf,
    read_offset: u64,
    partial_line: String,
    pub request: FlashRequest,
    pub standalone_command: String,
}

/// Outcome of polling an active flash job.
pub struct PollBatch {
    pub events: Vec<FlashEvent>,
    pub exited: Option<Result<(), String>>,
}

impl ActiveFlashJob {
    /// Spawn `sbm-manager-cli flash` elevated via macOS Administrator/Touch ID prompt,
    /// streaming NDJSON events live through a temp events file owned by the current user.
    pub fn spawn(cli: &Path, req: &FlashRequest) -> Result<Self> {
        let mut request = req.clone();
        let pairing_store = if let Some(remote) = request.bundle.remote.as_mut() {
            if remote.ssh_enabled && remote.ssh_authorized_keys.is_empty() {
                let keys = fetch_host_ssh_keys(cli, true)?;
                remote.ssh_authorized_keys = keys.public_keys;
                remote.ssh_identity_file = keys.recommended_identity_file;
            }
            let store = sticks_store_path()?;
            if let Some(parent) = store.parent() {
                fs::create_dir_all(parent)?;
            }
            Some(store)
        } else {
            None
        };
        let dev_trust = if req.enroll_dev_key {
            let out = Command::new(cli)
                .args(["component", "trust-export"])
                .output()?;
            if !out.status.success() {
                anyhow::bail!(
                    "Could not export developer trust: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            Some(String::from_utf8(out.stdout)?)
        } else {
            None
        };
        let req = &request;
        let normalized_disk = normalize_macos_disk_id(&req.disk_id)?;
        let _ = fs::create_dir_all(&req.error_report_dir);

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let events_path = std::env::temp_dir().join(format!(
            "sbm-manager-events-{}-{ts}.jsonl",
            std::process::id()
        ));
        // Pre-create as current user so root writes remain readable by the unprivileged UI.
        File::create(&events_path).with_context(|| {
            format!(
                "cannot create temporary events file `{}`",
                events_path.display()
            )
        })?;

        let standalone_command = format_standalone_command(cli, req);
        let mut args = build_flash_args(req, Some(&events_path), true)?;
        if let Some(trust) = dev_trust {
            args.extend(["--dev-trust-json".to_owned(), trust]);
        }

        #[cfg(target_os = "macos")]
        let child = {
            let mut cmd_parts = Vec::new();
            if let Some(store) = &pairing_store {
                cmd_parts.push(format!(
                    "SBM_MANAGER_STICKS_FILE={}",
                    shell_quote(&store.display().to_string())
                ));
            }
            cmd_parts.push(shell_quote(&cli.display().to_string()));
            cmd_parts.extend(args.iter().map(|a| shell_quote(a)));
            let shell_cmd = cmd_parts.join(" ");
            let prompt = format!(
                "SBM Manager needs administrator access to erase /dev/{normalized_disk} ({}) and write the verified Smart Boot Menu image.",
                req.disk_display_name
            );
            let script = format!(
                "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
                applescript_escape(&shell_cmd),
                applescript_escape(&prompt)
            );
            Command::new("osascript")
                .args(["-e", &script])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .context("failed to spawn macOS administrator elevation prompt (`osascript`)")?
        };

        #[cfg(not(target_os = "macos"))]
        let child = {
            let _ = normalized_disk;
            let mut command = Command::new(cli);
            if let Some(store) = &pairing_store {
                command.env("SBM_MANAGER_STICKS_FILE", store);
            }
            command
                .args(&args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("failed to spawn `{}`", cli.display()))?
        };

        Ok(Self {
            child,
            events_path,
            read_offset: 0,
            partial_line: String::new(),
            request: req.clone(),
            standalone_command,
        })
    }

    /// Read any newly flushed NDJSON lines and check whether the elevated child has exited.
    pub fn poll(&mut self) -> PollBatch {
        let mut events = self.drain_events();
        let exited = match self.child.try_wait() {
            Ok(Some(status)) => {
                // One final drain to capture any trailing `Done` or `Error` line.
                events.extend(self.drain_events());
                if status.success() {
                    Some(Ok(()))
                } else {
                    let mut err_text = String::new();
                    if let Some(mut stderr) = self.child.stderr.take() {
                        let _ = std::io::Read::read_to_string(&mut stderr, &mut err_text);
                    }
                    let trimmed = err_text.trim();
                    let msg = if trimmed.contains("User canceled") || trimmed.contains("-128") {
                        "Administrator authorization canceled — nothing was written to the USB drive."
                            .to_string()
                    } else if trimmed.is_empty() {
                        format!("sbm-manager-cli exited with status {status}")
                    } else {
                        trimmed.to_string()
                    };
                    Some(Err(msg))
                }
            }
            Ok(None) => None,
            Err(e) => Some(Err(format!("failed checking flash process status: {e}"))),
        };

        if exited.is_some() {
            let _ = fs::remove_file(&self.events_path);
        }

        PollBatch { events, exited }
    }

    fn drain_events(&mut self) -> Vec<FlashEvent> {
        let mut out = Vec::new();
        let Ok(mut file) = File::open(&self.events_path) else {
            return out;
        };
        if file.seek(SeekFrom::Start(self.read_offset)).is_err() {
            return out;
        }
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(n) => {
                    self.read_offset += n as u64;
                    if line.ends_with('\n') {
                        self.partial_line
                            .push_str(line.trim_end_matches(['\r', '\n']));
                        let full = std::mem::take(&mut self.partial_line);
                        if !full.trim().is_empty()
                            && let Ok(ev) = serde_json::from_str::<FlashEvent>(&full)
                        {
                            out.push(ev);
                        }
                    } else {
                        self.partial_line.push_str(&line);
                    }
                }
                Err(_) => break,
            }
        }
        out
    }
}

impl Drop for ActiveFlashJob {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.events_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_quoting_escapes_spaces_and_quotes_safely() {
        assert_eq!(shell_quote("/dev/disk4"), "/dev/disk4");
        assert_eq!(
            shell_quote("/tmp/my image.raw.zst"),
            "'/tmp/my image.raw.zst'"
        );
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn standalone_command_preview_includes_explicit_erase_and_bundle_flags() {
        let mut bundle = BundleSelection::default();
        bundle.logos.push("amd-ryzen-9-7000".to_string());
        let req = FlashRequest {
            image_path: PathBuf::from("/tmp/sbm.raw.zst"),
            disk_id: "disk4".to_string(),
            disk_display_name: "Samsung Flash Drive".to_string(),
            verify_readback: true,
            eject_after: true,
            bundle,
            enroll_dev_key: false,
            error_report_dir: PathBuf::from("/tmp/reports"),
        };
        let cmd = format_standalone_command(Path::new("sbm-manager-cli"), &req);
        assert!(cmd.contains("sbm-manager-cli flash"));
        assert!(cmd.contains("--disk disk4"));
        assert!(cmd.contains("--yes-erase-target"));
        assert!(cmd.contains("--profile offline-full"));
        assert!(cmd.contains("--logo amd-ryzen-9-7000"));
        assert!(!cmd.contains("--no-verify"));
    }
}
