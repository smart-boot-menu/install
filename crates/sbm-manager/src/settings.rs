//! Schema-resilient persistent settings for `SBM Manager`.
//!
//! Settings are stored in `~/Library/Application Support/SBM-Manager/settings.json`
//! (mode `0600` on Unix because optional Wi-Fi credentials may be remembered).
//!
//! When loading, every field is decoded and validated independently from a JSON
//! object map. If the schema evolves and one field becomes incompatible or has
//! an unrecognized value, **only that field** falls back to its default while
//! every other compatible user preference is preserved.

use sbm_manager_cli::bundle::BundleSelection;
use sbm_manager_cli::remote::{DEFAULT_REMOTE_API_PORT, DEFAULT_REMOTE_HOSTNAME};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Current persisted settings schema version.
pub const SETTINGS_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerSettings {
    pub schema_version: u32,
    pub dark_mode: bool,
    pub high_contrast: bool,
    pub color_tint: bool,
    pub selected_ui: String,
    pub custom_ui_efi: Option<PathBuf>,
    pub wifi_enabled: bool,
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_hidden: bool,
    pub remote_enabled: bool,
    pub remote_hostname: String,
    pub remote_ota_enabled: bool,
    pub selected_profile: String,
    pub selected_tools: BTreeSet<String>,
    pub selected_logos: BTreeSet<String>,
    pub bundle_default_theme: String,
    pub bundle_color_tint: bool,
    pub bundle_cache_policy: String,
    pub bundle_boot_mode: String,
    pub verify_readback: bool,
    pub eject_after: bool,
    pub ota_host: String,
    pub ota_port: String,
    pub ota_uefi_path: String,
    pub ota_reboot_after: bool,
}

impl ManagerSettings {
    pub fn defaults_with(default_ota_uefi_path: String) -> Self {
        let bundle = BundleSelection::default();
        Self {
            schema_version: SETTINGS_SCHEMA_VERSION,
            dark_mode: true,
            high_contrast: false,
            color_tint: false,
            selected_ui: bundle.ui,
            custom_ui_efi: None,
            wifi_enabled: false,
            wifi_ssid: String::new(),
            wifi_passphrase: String::new(),
            wifi_hidden: false,
            remote_enabled: false,
            remote_hostname: DEFAULT_REMOTE_HOSTNAME.to_string(),
            remote_ota_enabled: true,
            selected_profile: bundle.profile,
            selected_tools: bundle.tools.into_iter().collect(),
            selected_logos: BTreeSet::new(),
            bundle_default_theme: bundle.default_theme,
            bundle_color_tint: bundle.color_tint,
            bundle_cache_policy: bundle.cache_policy,
            bundle_boot_mode: bundle.boot_mode,
            verify_readback: true,
            eject_after: true,
            ota_host: format!("{DEFAULT_REMOTE_HOSTNAME}.local"),
            ota_port: DEFAULT_REMOTE_API_PORT.to_string(),
            ota_uefi_path: default_ota_uefi_path,
            ota_reboot_after: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSettings {
    pub settings: ManagerSettings,
    /// Names of fields that were present with an incompatible value/type and
    /// had to be reset individually to their default.
    pub reset_fields: Vec<&'static str>,
}

/// Platform config path (`~/Library/Application Support/SBM-Manager/settings.json` on macOS).
pub fn settings_file_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    #[cfg(target_os = "macos")]
    {
        Some(
            home.join("Library")
                .join("Application Support")
                .join("SBM-Manager")
                .join("settings.json"),
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        Some(
            home.join(".config")
                .join("sbm-manager")
                .join("settings.json"),
        )
    }
}

/// Load persisted settings from the default location, applying per-field
/// schema-resilient fallback on any incompatible field.
pub fn load_default(default_ota_uefi_path: String) -> LoadedSettings {
    let Some(path) = settings_file_path() else {
        return LoadedSettings {
            settings: ManagerSettings::defaults_with(default_ota_uefi_path),
            reset_fields: Vec::new(),
        };
    };
    load_from_path(&path, default_ota_uefi_path)
}

pub fn load_from_path(path: &Path, default_ota_uefi_path: String) -> LoadedSettings {
    let defaults = ManagerSettings::defaults_with(default_ota_uefi_path);
    let Ok(raw) = fs::read_to_string(path) else {
        return LoadedSettings {
            settings: defaults,
            reset_fields: Vec::new(),
        };
    };
    load_from_json(&raw, defaults)
}

pub fn load_from_json(raw: &str, defaults: ManagerSettings) -> LoadedSettings {
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw) else {
        return LoadedSettings {
            settings: defaults,
            reset_fields: Vec::new(),
        };
    };

    let mut reset_fields = Vec::new();
    let dark_mode = field(&map, "dark_mode", defaults.dark_mode, &mut reset_fields);
    let high_contrast = field(
        &map,
        "high_contrast",
        defaults.high_contrast,
        &mut reset_fields,
    );
    let color_tint = field(&map, "color_tint", defaults.color_tint, &mut reset_fields);
    let selected_ui = validated_string(
        &map,
        "selected_ui",
        defaults.selected_ui,
        |s| !s.trim().is_empty(),
        &mut reset_fields,
    );
    let custom_ui_efi = field(
        &map,
        "custom_ui_efi",
        defaults.custom_ui_efi,
        &mut reset_fields,
    );
    let wifi_enabled = field(
        &map,
        "wifi_enabled",
        defaults.wifi_enabled,
        &mut reset_fields,
    );
    let wifi_ssid = field(&map, "wifi_ssid", defaults.wifi_ssid, &mut reset_fields);
    let wifi_passphrase = field(
        &map,
        "wifi_passphrase",
        defaults.wifi_passphrase,
        &mut reset_fields,
    );
    let wifi_hidden = field(&map, "wifi_hidden", defaults.wifi_hidden, &mut reset_fields);
    let remote_enabled = field(
        &map,
        "remote_enabled",
        defaults.remote_enabled,
        &mut reset_fields,
    );
    let remote_hostname = validated_string(
        &map,
        "remote_hostname",
        defaults.remote_hostname,
        |s| !s.trim().is_empty(),
        &mut reset_fields,
    );
    let remote_ota_enabled = field(
        &map,
        "remote_ota_enabled",
        defaults.remote_ota_enabled,
        &mut reset_fields,
    );
    let selected_profile = validated_string(
        &map,
        "selected_profile",
        defaults.selected_profile,
        |s| {
            matches!(s, "offline-full" | "minimal" | "core-only" | "custom") || !s.trim().is_empty()
        },
        &mut reset_fields,
    );
    let selected_tools = field(
        &map,
        "selected_tools",
        defaults.selected_tools,
        &mut reset_fields,
    );
    let selected_logos = field(
        &map,
        "selected_logos",
        defaults.selected_logos,
        &mut reset_fields,
    );
    let bundle_default_theme = validated_string(
        &map,
        "bundle_default_theme",
        defaults.bundle_default_theme,
        |s| {
            matches!(
                s,
                "dark" | "light" | "high-contrast-dark" | "high-contrast-light" | "auto"
            )
        },
        &mut reset_fields,
    );
    let bundle_color_tint = field(
        &map,
        "bundle_color_tint",
        defaults.bundle_color_tint,
        &mut reset_fields,
    );
    let bundle_cache_policy = validated_string(
        &map,
        "bundle_cache_policy",
        defaults.bundle_cache_policy,
        |s| matches!(s, "usb-only" | "ram-only"),
        &mut reset_fields,
    );
    let bundle_boot_mode = validated_string(
        &map,
        "bundle_boot_mode",
        defaults.bundle_boot_mode,
        |s| matches!(s, "cloud" | "local"),
        &mut reset_fields,
    );
    let verify_readback = field(
        &map,
        "verify_readback",
        defaults.verify_readback,
        &mut reset_fields,
    );
    let eject_after = field(&map, "eject_after", defaults.eject_after, &mut reset_fields);
    let ota_host = validated_string(
        &map,
        "ota_host",
        defaults.ota_host,
        |s| !s.trim().is_empty(),
        &mut reset_fields,
    );
    let ota_port = validated_string(
        &map,
        "ota_port",
        defaults.ota_port,
        |s| s.trim().parse::<u16>().is_ok(),
        &mut reset_fields,
    );
    let ota_uefi_path = field(
        &map,
        "ota_uefi_path",
        defaults.ota_uefi_path,
        &mut reset_fields,
    );
    let ota_reboot_after = field(
        &map,
        "ota_reboot_after",
        defaults.ota_reboot_after,
        &mut reset_fields,
    );

    LoadedSettings {
        settings: ManagerSettings {
            schema_version: SETTINGS_SCHEMA_VERSION,
            dark_mode,
            high_contrast,
            color_tint,
            selected_ui,
            custom_ui_efi,
            wifi_enabled,
            wifi_ssid,
            wifi_passphrase,
            wifi_hidden,
            remote_enabled,
            remote_hostname,
            remote_ota_enabled,
            selected_profile,
            selected_tools,
            selected_logos,
            bundle_default_theme,
            bundle_color_tint,
            bundle_cache_policy,
            bundle_boot_mode,
            verify_readback,
            eject_after,
            ota_host,
            ota_port,
            ota_uefi_path,
            ota_reboot_after,
        },
        reset_fields,
    }
}

fn field<T: DeserializeOwned>(
    map: &Map<String, Value>,
    key: &'static str,
    default: T,
    reset_fields: &mut Vec<&'static str>,
) -> T {
    let Some(val) = map.get(key) else {
        return default;
    };
    match serde_json::from_value::<T>(val.clone()) {
        Ok(parsed) => parsed,
        Err(_) => {
            reset_fields.push(key);
            default
        }
    }
}

fn validated_string(
    map: &Map<String, Value>,
    key: &'static str,
    default: String,
    is_valid: impl Fn(&str) -> bool,
    reset_fields: &mut Vec<&'static str>,
) -> String {
    let Some(val) = map.get(key) else {
        return default;
    };
    match serde_json::from_value::<String>(val.clone()) {
        Ok(parsed) if is_valid(&parsed) => parsed,
        _ => {
            reset_fields.push(key);
            default
        }
    }
}

/// Atomically persist `settings` to the default settings file (`0600` on Unix).
pub fn save_default(settings: &ManagerSettings) {
    if let Some(path) = settings_file_path() {
        let _ = save_to_path(&path, settings);
    }
}

pub fn save_to_path(path: &Path, settings: &ManagerSettings) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, format!("{json}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incompatible_field_resets_only_that_field_and_preserves_rest() {
        let defaults = ManagerSettings::defaults_with("/tmp/sbm.efi".to_string());
        let raw = r#"{
            "schema_version": 99,
            "dark_mode": false,
            "wifi_enabled": true,
            "wifi_ssid": "ExampleNetwork",
            "remote_enabled": true,
            "remote_hostname": "lab-stick",
            "bundle_boot_mode": "invalid-legacy-mode",
            "ota_port": 7483,
            "verify_readback": false,
            "unknown_future_field": [1, 2, 3]
        }"#;
        let loaded = load_from_json(raw, defaults.clone());
        // Compatible fields are preserved even across schema_version mismatch:
        assert!(!loaded.settings.dark_mode);
        assert!(loaded.settings.wifi_enabled);
        assert_eq!(loaded.settings.wifi_ssid, "ExampleNetwork");
        assert!(loaded.settings.remote_enabled);
        assert_eq!(loaded.settings.remote_hostname, "lab-stick");
        assert!(!loaded.settings.verify_readback);
        // Only the two incompatible fields fell back to defaults:
        assert_eq!(loaded.settings.bundle_boot_mode, defaults.bundle_boot_mode);
        assert_eq!(loaded.settings.ota_port, defaults.ota_port);
        assert_eq!(loaded.reset_fields, vec!["bundle_boot_mode", "ota_port"]);
    }

    #[test]
    fn round_trip_save_and_load() {
        let dir =
            std::env::temp_dir().join(format!("sbm-manager-settings-test-{}", std::process::id()));
        let path = dir.join("settings.json");
        let mut s = ManagerSettings::defaults_with("/tmp/a.efi".to_string());
        s.wifi_enabled = true;
        s.wifi_ssid = "TestNet".to_string();
        s.bundle_boot_mode = "local".to_string();
        s.remote_enabled = true;
        save_to_path(&path, &s).expect("save settings");
        let loaded = load_from_path(&path, "/tmp/a.efi".to_string());
        assert_eq!(loaded.settings, s);
        assert!(loaded.reset_fields.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
