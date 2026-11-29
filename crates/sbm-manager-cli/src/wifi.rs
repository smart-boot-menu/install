//! Host Wi-Fi detection and `EFI/SBM/wifi.json` provisioning helpers.
//!
//! On macOS, `ipconfig getsummary en0` redacts SSIDs on macOS Sequoia+, so we
//! resolve the Wi-Fi hardware device (`en0` or detected via
//! `networksetup -listallhardwareports`) and inspect
//! `networksetup -listpreferredwirelessnetworks <dev>` (most recently joined
//! network first). When `include_password` is true, we invoke the native macOS
//! Keychain tool (`security find-generic-password`) to retrieve the passphrase
//! with OS user consent.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::Command;

/// Wi-Fi network discovered on the host computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedWifi {
    pub interface: String,
    pub ssid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    pub preferred_ssids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Declarative Wi-Fi auto-connect specification written to `EFI/SBM/wifi.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiProvisionSpec {
    pub ssid: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub hidden: bool,
}

/// Detect the host's currently connected / most recent Wi-Fi network.
pub fn detect_current_wifi(include_password: bool) -> Result<DetectedWifi> {
    #[cfg(target_os = "macos")]
    {
        detect_current_wifi_macos(include_password)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = include_password;
        bail!(
            "automatic current Wi-Fi detection is currently implemented for macOS; enter SSID and passphrase manually"
        )
    }
}

#[cfg(target_os = "macos")]
fn detect_current_wifi_macos(include_password: bool) -> Result<DetectedWifi> {
    let iface = find_macos_wifi_interface().unwrap_or_else(|| "en0".to_string());
    let output = Command::new("/usr/sbin/networksetup")
        .args(["-listpreferredwirelessnetworks", &iface])
        .output()
        .with_context(|| format!("failed to run networksetup on `{iface}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("networksetup failed on `{iface}`: {}", stderr.trim());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let preferred = parse_preferred_networks(&stdout);
    let Some(ssid) = preferred.first().cloned() else {
        bail!("no saved Wi-Fi networks found on `{iface}`");
    };

    let mut note = None;
    let passphrase = if include_password {
        match lookup_macos_keychain_wifi_password(&ssid) {
            Ok(pw) => Some(pw),
            Err(err) => {
                note = Some(format!(
                    "Detected SSID `{ssid}`, but Keychain password lookup did not succeed ({err}). You can type the passphrase manually."
                ));
                None
            }
        }
    } else {
        None
    };

    Ok(DetectedWifi {
        interface: iface,
        ssid,
        passphrase,
        preferred_ssids: preferred.into_iter().take(12).collect(),
        note,
    })
}

#[cfg(target_os = "macos")]
fn find_macos_wifi_interface() -> Option<String> {
    let out = Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut is_wifi = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            let lower = port.trim().to_ascii_lowercase();
            is_wifi = lower.contains("wi-fi") || lower.contains("airport");
        } else if is_wifi && let Some(dev) = trimmed.strip_prefix("Device:") {
            let d = dev.trim();
            if !d.is_empty() {
                return Some(d.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn lookup_macos_keychain_wifi_password(ssid: &str) -> Result<String> {
    let out = Command::new("/usr/bin/security")
        .args([
            "find-generic-password",
            "-w",
            "-a",
            ssid,
            "-D",
            "AirPort network password",
        ])
        .output()
        .context("failed to invoke macOS security Keychain helper")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("{}", err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(['\r', '\n'])
        .to_string())
}

/// Parse `networksetup -listpreferredwirelessnetworks <iface>` output.
pub fn parse_preferred_networks(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Write `EFI/SBM/wifi.json` into the mounted ESP root directory.
pub fn write_wifi_config_to_esp(esp_root: &Path, spec: &WifiProvisionSpec) -> Result<String> {
    let ssid = spec.ssid.trim();
    if ssid.is_empty() {
        bail!("Wi-Fi SSID cannot be empty when Wi-Fi auto-connect is enabled");
    }
    if ssid.len() > 32 {
        bail!("Wi-Fi SSID `{ssid}` exceeds 32-byte IEEE 802.11 limit");
    }
    let sbm_dir = esp_root.join("EFI").join("SBM");
    fs::create_dir_all(&sbm_dir)?;
    let doc = serde_json::json!({
        "schema_version": "sbm.wifi.v1",
        "networks": [{
            "ssid": ssid,
            "passphrase": spec.passphrase,
            "hidden": spec.hidden,
            "autoconnect": true
        }]
    });
    let dest = sbm_dir.join("wifi.json");
    let mut f =
        fs::File::create(&dest).with_context(|| format!("cannot write `{}`", dest.display()))?;
    f.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())?;
    f.sync_all()?;
    Ok("EFI/SBM/wifi.json".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_macos_preferred_networks_order() {
        let sample = "Preferred networks on en0:\n\tExampleNetwork\n\tGuestNetwork\n";
        assert_eq!(
            parse_preferred_networks(sample),
            vec!["ExampleNetwork".to_string(), "GuestNetwork".to_string()]
        );
    }

    #[test]
    fn writes_wifi_json_schema_to_esp() {
        let tmp = TempDir::new().expect("tmp");
        let rel = write_wifi_config_to_esp(
            tmp.path(),
            &WifiProvisionSpec {
                ssid: "ExampleNetwork".to_string(),
                passphrase: "example-test-passphrase".to_string(),
                hidden: false,
            },
        )
        .expect("write wifi");
        assert_eq!(rel, "EFI/SBM/wifi.json");
        let text = fs::read_to_string(tmp.path().join(&rel)).expect("read");
        assert!(text.contains("sbm.wifi.v1"));
        assert!(text.contains("ExampleNetwork"));
    }
}
