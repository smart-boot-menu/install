//! SBM Manager — native Rust/Iced desktop application that actuates `sbm-manager-cli`.
//!
//! Features:
//! - Three clean tabs: `Flash USB`, `Bundle & Modules`, and `CLI & Inspect`
//! - Interactive bundler for ADR-012 profiles, recovery tools/modules, real
//!   `hardware-logos` AVIF badges, default theme, and storage cache policy
//! - Selectable/copyable read-only text areas (`text_editor`) for errors, logs,
//!   SHA-256 receipts, CLI commands, and bundle JSON
//! - Automatic diagnostic error report generation with one-click Copy Path & Reveal

mod cli_bridge;
mod settings;
mod theme;
mod typography;

use cli_bridge::{
    ActiveFlashJob, FlashRequest, fetch_bundle_catalog, fetch_current_wifi, fetch_disks,
    fetch_host_ssh_keys, fetch_images, fetch_paired_sticks, format_standalone_command,
    inspect_image, pick_custom_efi_file, pick_custom_image_file, resolve_cli_binary,
    reveal_in_file_manager, run_ota_push_uefi, run_ota_reboot, run_ota_status, run_remote_diag,
    user_error_report_dir,
};
use iced::clipboard;
use iced::widget::{
    Column, Row, Space, button, checkbox, column, container, progress_bar, row, rule, scrollable,
    text_editor, text_input,
};
use iced::{Alignment, Color, Element, Fill, Subscription, Task, Theme, time};
use sbm_manager_cli::bundle::{BundleCatalog, BundleSelection};
use sbm_manager_cli::model::{
    DiskInfo, FlashEvent, FlashReceipt, FlashStage, ImageInfo, current_local_timestamp,
    format_bytes_binary, format_bytes_decimal, format_speed_mbps, short_sha256,
};
use sbm_manager_cli::remote::{
    DEFAULT_REMOTE_API_PORT, HostSshKeyInfo, PairedStickRecord, RemoteProvisionSpec,
    build_ssh_command,
};
use sbm_manager_cli::report::{ErrorReportInput, write_error_report};
use sbm_manager_cli::wifi::{DetectedWifi, WifiProvisionSpec};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;
use theme::Appearance;
use typography::{ATKINSON_MONO_REGULAR, TextRole, role_text};

pub fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title(App::title)
        .theme(App::theme)
        .subscription(App::subscription)
        .font(typography::ATKINSON_NEXT_REGULAR_BYTES)
        .font(typography::ATKINSON_NEXT_SEMIBOLD_BYTES)
        .font(typography::ATKINSON_MONO_REGULAR_BYTES)
        .default_font(typography::ATKINSON_NEXT_REGULAR)
        .window_size((1040.0, 780.0))
        .run()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Flash,
    Bundle,
    RemoteOta,
    CliInspect,
}

#[derive(Debug, Clone)]
enum Message {
    SwitchTab(Tab),
    RefreshAll,
    DisksLoaded(Result<Vec<DiskInfo>, String>),
    ImagesLoaded(Result<Vec<ImageInfo>, String>),
    CatalogLoaded(Result<Box<BundleCatalog>, String>),
    SelectImage(usize),
    SelectDisk(usize),
    PickCustomImage,
    CustomImagePicked(Result<Option<Box<ImageInfo>>, String>),
    SelectUiPreset(String),
    PickCustomUiEfi,
    CustomUiEfiPicked(Result<Option<PathBuf>, String>),
    ClearCustomUiEfi,
    ToggleWifiProvision(bool),
    UseCurrentWifi,
    CurrentWifiLoaded(Result<DetectedWifi, String>),
    WifiSsidChanged(String),
    WifiPassphraseChanged(String),
    ToggleShowWifiPassphrase,
    ToggleWifiHidden(bool),
    ToggleRemoteProvision(bool),
    ToggleDevKeyEnrollment(bool),
    RemoteHostnameChanged(String),
    ToggleRemoteOta(bool),
    EnsureHostSshKey,
    HostSshKeysLoaded(Result<HostSshKeyInfo, String>),
    PairedSticksLoaded(Result<Vec<PairedStickRecord>, String>),
    SelectPairedStick(usize),
    OtaHostChanged(String),
    OtaPortChanged(String),
    OtaTokenChanged(String),
    OtaUefiPathChanged(String),
    PickOtaUefiFile,
    OtaUefiFilePicked(Result<Option<PathBuf>, String>),
    ToggleOtaReboot(bool),
    RunOtaStatus,
    RunRemoteDiag(String),
    RunOtaPushUefi,
    RunOtaReboot,
    OtaCommandFinished(Result<String, String>),
    SelectProfile(String),
    ToggleTool(String, bool),
    ToggleLogo(String, bool),
    SelectAllLogos,
    ClearAllLogos,
    SelectDefaultTheme(String),
    SelectCachePolicy(String),
    SelectBootMode(String),
    ToggleVerify(bool),
    ToggleEject(bool),
    ToggleTheme,
    ToggleHighContrast,
    ToggleTint,
    ToggleBundleTint,
    RequestFlash,
    CancelConfirm,
    ConfirmFlash,
    PollFlash,
    ResetAfterFlash,
    CopyText { label: String, text: String },
    RevealPath(PathBuf),
    ReadOnlyEditorAction(EditorSlot, text_editor::Action),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditorSlot {
    CommandPreview,
    BundleJson,
    LiveLog,
    Receipt,
    FailureDetail,
    FailureReportPath,
    OtaOutput,
}

struct LiveProgress {
    stage: FlashStage,
    started_at: String,
    status_line: String,
    bytes_done: u64,
    total_bytes: Option<u64>,
    speed_bps: f64,
    eta_secs: Option<f64>,
    percent: f32,
    logs: Vec<String>,
    log_editor: text_editor::Content,
}

impl LiveProgress {
    fn new(message: String) -> Self {
        Self {
            stage: FlashStage::Preparing,
            started_at: current_local_timestamp(),
            status_line: message,
            bytes_done: 0,
            total_bytes: None,
            speed_bps: 0.0,
            eta_secs: None,
            percent: 0.0,
            logs: Vec::new(),
            log_editor: text_editor::Content::new(),
        }
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        self.log_editor = text_editor::Content::with_text(&self.logs.join("\n"));
    }
}

enum WorkflowState {
    Idle,
    Confirming,
    Flashing {
        job: ActiveFlashJob,
        progress: LiveProgress,
    },
    Completed {
        receipt: FlashReceipt,
        receipt_editor: text_editor::Content,
        receipt_text: String,
    },
    Failed {
        error: String,
        report_path: Option<PathBuf>,
        detail_text: String,
        detail_editor: text_editor::Content,
        report_path_editor: text_editor::Content,
    },
}

struct App {
    cli_path: PathBuf,
    tab: Tab,
    appearance: Appearance,
    images: Vec<ImageInfo>,
    selected_image: Option<usize>,
    disks: Vec<DiskInfo>,
    selected_disk: Option<usize>,
    catalog: Option<BundleCatalog>,
    selected_ui: String,
    custom_ui_efi: Option<PathBuf>,
    wifi_enabled: bool,
    wifi_ssid: String,
    wifi_passphrase: String,
    wifi_hidden: bool,
    show_wifi_passphrase: bool,
    loading_wifi: bool,
    remote_enabled: bool,
    enroll_dev_key: bool,
    remote_hostname: String,
    remote_ota_enabled: bool,
    host_ssh_keys: Option<HostSshKeyInfo>,
    paired_sticks: Vec<PairedStickRecord>,
    selected_stick: Option<usize>,
    ota_host: String,
    ota_port: String,
    ota_token: String,
    ota_uefi_path: String,
    ota_reboot_after: bool,
    ota_busy: bool,
    ota_output_text: String,
    ota_output_editor: text_editor::Content,
    selected_profile: String,
    selected_tools: BTreeSet<String>,
    selected_logos: BTreeSet<String>,
    bundle_default_theme: String,
    bundle_color_tint: bool,
    bundle_cache_policy: String,
    bundle_boot_mode: String,
    verify_readback: bool,
    eject_after: bool,
    loading_disks: bool,
    loading_images: bool,
    loading_catalog: bool,
    banner_notice: Option<(String, bool)>,
    settings_had_saved_file: bool,
    cmd_editor: text_editor::Content,
    bundle_json_editor: text_editor::Content,
    workflow: WorkflowState,
}

impl App {
    fn new() -> (Self, Task<Message>) {
        let cli_path = resolve_cli_binary();
        let settings_had_saved_file = settings::settings_file_path()
            .map(|p| p.is_file())
            .unwrap_or(false);
        let loaded = settings::load_default(default_local_uefi_efi_path());
        let saved = loaded.settings;
        let reset_notice = if loaded.reset_fields.is_empty() {
            None
        } else {
            Some((
                format!(
                    "Settings schema updated: reset incompatible field(s) [{}] to defaults (all other preferences preserved).",
                    loaded.reset_fields.join(", ")
                ),
                false,
            ))
        };
        let mut app = Self {
            cli_path: cli_path.clone(),
            tab: Tab::Flash,
            appearance: Appearance {
                dark: saved.dark_mode,
                high_contrast: saved.high_contrast,
                tinted: saved.color_tint,
            },
            images: Vec::new(),
            selected_image: None,
            disks: Vec::new(),
            selected_disk: None,
            catalog: None,
            selected_ui: saved.selected_ui,
            custom_ui_efi: saved.custom_ui_efi,
            wifi_enabled: saved.wifi_enabled,
            wifi_ssid: saved.wifi_ssid,
            wifi_passphrase: saved.wifi_passphrase,
            wifi_hidden: saved.wifi_hidden,
            show_wifi_passphrase: false,
            loading_wifi: false,
            remote_enabled: saved.remote_enabled,
            enroll_dev_key: false,
            remote_hostname: saved.remote_hostname,
            remote_ota_enabled: saved.remote_ota_enabled,
            host_ssh_keys: None,
            paired_sticks: Vec::new(),
            selected_stick: None,
            ota_host: saved.ota_host,
            ota_port: saved.ota_port,
            ota_token: String::new(),
            ota_uefi_path: saved.ota_uefi_path,
            ota_reboot_after: saved.ota_reboot_after,
            ota_busy: false,
            ota_output_text: String::new(),
            ota_output_editor: text_editor::Content::with_text(
                "Click Ping / Status, Run Boot Diagnostics, or Push UEFI Menu (OTA) once your recovery stick has booted on Wi-Fi.",
            ),
            selected_profile: saved.selected_profile,
            selected_tools: saved.selected_tools,
            selected_logos: saved.selected_logos,
            bundle_default_theme: saved.bundle_default_theme,
            bundle_color_tint: saved.bundle_color_tint,
            bundle_cache_policy: saved.bundle_cache_policy,
            bundle_boot_mode: saved.bundle_boot_mode,
            verify_readback: saved.verify_readback,
            eject_after: saved.eject_after,
            loading_disks: true,
            loading_images: true,
            loading_catalog: true,
            banner_notice: reset_notice,
            settings_had_saved_file,
            cmd_editor: text_editor::Content::new(),
            bundle_json_editor: text_editor::Content::new(),
            workflow: WorkflowState::Idle,
        };
        app.sync_preview_editors();
        let task = Task::batch([
            load_disks_task(cli_path.clone()),
            load_images_task(cli_path.clone()),
            load_catalog_task(cli_path.clone()),
            load_host_ssh_keys_task(cli_path.clone(), false),
            load_paired_sticks_task(cli_path),
        ]);
        (app, task)
    }

    fn title(&self) -> String {
        "SBM Manager — Smart Boot Menu".to_string()
    }

    fn theme(&self) -> Theme {
        self.appearance.theme()
    }

    fn subscription(&self) -> Subscription<Message> {
        if matches!(self.workflow, WorkflowState::Flashing { .. }) {
            time::every(Duration::from_millis(100)).map(|_| Message::PollFlash)
        } else {
            Subscription::none()
        }
    }

    fn current_image(&self) -> Option<&ImageInfo> {
        self.selected_image.and_then(|i| self.images.get(i))
    }

    fn current_disk(&self) -> Option<&DiskInfo> {
        self.selected_disk.and_then(|i| self.disks.get(i))
    }

    fn current_bundle_selection(&self) -> BundleSelection {
        let wifi = if self.wifi_enabled && !self.wifi_ssid.trim().is_empty() {
            Some(WifiProvisionSpec {
                ssid: self.wifi_ssid.trim().to_string(),
                passphrase: self.wifi_passphrase.clone(),
                hidden: self.wifi_hidden,
            })
        } else {
            None
        };
        let remote = if self.remote_enabled {
            let keys = self
                .host_ssh_keys
                .as_ref()
                .map(|k| k.public_keys.clone())
                .unwrap_or_default();
            let identity = self
                .host_ssh_keys
                .as_ref()
                .and_then(|k| k.recommended_identity_file.clone());
            Some(RemoteProvisionSpec {
                hostname: self.remote_hostname.clone(),
                api_port: DEFAULT_REMOTE_API_PORT,
                ssh_enabled: true,
                ssh_authorized_keys: keys,
                ota_enabled: self.remote_ota_enabled,
                ssh_identity_file: identity,
            })
        } else {
            None
        };
        BundleSelection {
            ui: self.selected_ui.clone(),
            custom_ui_efi: if self.selected_ui == "custom" {
                self.custom_ui_efi.clone()
            } else {
                None
            },
            profile: self.selected_profile.clone(),
            tools: self.selected_tools.iter().cloned().collect(),
            logos: self.selected_logos.iter().cloned().collect(),
            default_theme: self.bundle_default_theme.clone(),
            color_tint: self.bundle_color_tint,
            cache_policy: self.bundle_cache_policy.clone(),
            boot_mode: self.bundle_boot_mode.clone(),
            cloud_timeout_seconds: 10,
            local_timeout_seconds: 5,
            logos_root: self.catalog.as_ref().and_then(|c| c.logos_root.clone()),
            wifi,
            remote,
        }
    }

    fn selected_logos_total_bytes(&self) -> u64 {
        let Some(cat) = &self.catalog else {
            return 0;
        };
        cat.logos
            .iter()
            .filter(|l| self.selected_logos.contains(&l.id))
            .map(|l| l.bytes)
            .sum()
    }

    fn build_request(&self) -> Option<FlashRequest> {
        let img = self.current_image()?;
        let disk = self.current_disk()?;
        Some(FlashRequest {
            image_path: img.path.clone(),
            disk_id: disk.device_id.clone(),
            disk_display_name: disk.display_name.clone(),
            verify_readback: self.verify_readback,
            eject_after: self.eject_after,
            bundle: self.current_bundle_selection(),
            enroll_dev_key: self.enroll_dev_key,
            error_report_dir: user_error_report_dir(),
        })
    }

    fn sync_preview_editors(&mut self) {
        let cmd_text = self
            .build_request()
            .map(|req| format_standalone_command(&self.cli_path, &req))
            .unwrap_or_else(|| {
                "Select an SBM image and external USB drive to generate the standalone CLI command."
                    .to_string()
            });
        self.cmd_editor = text_editor::Content::with_text(&cmd_text);

        let bundle_json = serde_json::to_string_pretty(&self.current_bundle_selection())
            .unwrap_or_else(|_| "{}".to_string());
        self.bundle_json_editor = text_editor::Content::with_text(&bundle_json);
    }

    fn make_failed_state(
        &self,
        error: String,
        mut report_path: Option<PathBuf>,
        stage: Option<FlashStage>,
        logs: Vec<String>,
        cmd_line: Option<String>,
        req: Option<FlashRequest>,
    ) -> WorkflowState {
        if report_path.is_none() {
            let report_dir = req
                .as_ref()
                .map(|r| r.error_report_dir.clone())
                .unwrap_or_else(user_error_report_dir);
            let bundle = req
                .as_ref()
                .map(|r| r.bundle.clone())
                .unwrap_or_else(|| self.current_bundle_selection());
            report_path = write_error_report(
                Some(&report_dir),
                &ErrorReportInput {
                    error_message: &error,
                    stage: stage.map(|s| s.label()),
                    command_line: cmd_line.as_deref(),
                    image_path: req.as_ref().map(|r| r.image_path.as_path()),
                    target_disk: req.as_ref().map(|r| r.disk_id.as_str()),
                    bundle: Some(&bundle),
                    logs: &logs,
                    stderr: None,
                },
            )
            .ok();
        }

        let mut detail = format!("Error:\n{error}");
        if !logs.is_empty() {
            detail.push_str("\n\nEvent Log:\n");
            detail.push_str(&logs.join("\n"));
        }
        let report_path_str = report_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "(could not write report file)".to_string());

        WorkflowState::Failed {
            error,
            report_path,
            detail_editor: text_editor::Content::with_text(&detail),
            detail_text: detail,
            report_path_editor: text_editor::Content::with_text(&report_path_str),
        }
    }

    fn settings_snapshot(&self) -> settings::ManagerSettings {
        settings::ManagerSettings {
            schema_version: settings::SETTINGS_SCHEMA_VERSION,
            dark_mode: self.appearance.dark,
            high_contrast: self.appearance.high_contrast,
            color_tint: self.appearance.tinted,
            selected_ui: self.selected_ui.clone(),
            custom_ui_efi: self.custom_ui_efi.clone(),
            wifi_enabled: self.wifi_enabled,
            wifi_ssid: self.wifi_ssid.clone(),
            wifi_passphrase: self.wifi_passphrase.clone(),
            wifi_hidden: self.wifi_hidden,
            remote_enabled: self.remote_enabled,
            remote_hostname: self.remote_hostname.clone(),
            remote_ota_enabled: self.remote_ota_enabled,
            selected_profile: self.selected_profile.clone(),
            selected_tools: self.selected_tools.clone(),
            selected_logos: self.selected_logos.clone(),
            bundle_default_theme: self.bundle_default_theme.clone(),
            bundle_color_tint: self.bundle_color_tint,
            bundle_cache_policy: self.bundle_cache_policy.clone(),
            bundle_boot_mode: self.bundle_boot_mode.clone(),
            verify_readback: self.verify_readback,
            eject_after: self.eject_after,
            ota_host: self.ota_host.clone(),
            ota_port: self.ota_port.clone(),
            ota_uefi_path: self.ota_uefi_path.clone(),
            ota_reboot_after: self.ota_reboot_after,
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        let before_settings = self.settings_snapshot();
        let task = self.update_inner(message);
        let after_settings = self.settings_snapshot();
        if after_settings != before_settings {
            settings::save_default(&after_settings);
            self.settings_had_saved_file = true;
        }
        task
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::SwitchTab(tab) => {
                self.tab = tab;
                self.sync_preview_editors();
                Task::none()
            }
            Message::RefreshAll => {
                if matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    return Task::none();
                }
                self.loading_disks = true;
                self.loading_images = true;
                self.loading_catalog = true;
                self.banner_notice = None;
                Task::batch([
                    load_disks_task(self.cli_path.clone()),
                    load_images_task(self.cli_path.clone()),
                    load_catalog_task(self.cli_path.clone()),
                    load_host_ssh_keys_task(self.cli_path.clone(), false),
                    load_paired_sticks_task(self.cli_path.clone()),
                ])
            }
            Message::DisksLoaded(result) => {
                self.loading_disks = false;
                match result {
                    Ok(disks) => {
                        let prev_id = self.current_disk().map(|d| d.device_id.clone());
                        self.disks = disks;
                        self.selected_disk = prev_id
                            .and_then(|id| self.disks.iter().position(|d| d.device_id == id))
                            .or_else(|| (!self.disks.is_empty()).then_some(0));
                        self.sync_preview_editors();
                    }
                    Err(e) => {
                        self.banner_notice = Some((e, true));
                    }
                }
                Task::none()
            }
            Message::ImagesLoaded(result) => {
                self.loading_images = false;
                match result {
                    Ok(images) => {
                        let prev_paths: BTreeSet<PathBuf> =
                            self.images.iter().map(|img| img.path.clone()).collect();
                        let prev_path = self.current_image().map(|img| img.path.clone());
                        let new_top = images
                            .first()
                            .filter(|top| !prev_paths.is_empty() && !prev_paths.contains(&top.path))
                            .map(|top| top.file_name.clone());
                        self.images = images;
                        if let Some(label) = new_top {
                            self.selected_image = Some(0);
                            self.banner_notice = Some((
                                format!("Newer image discovered & selected: {label}"),
                                false,
                            ));
                        } else {
                            self.selected_image = prev_path
                                .and_then(|p| self.images.iter().position(|img| img.path == p))
                                .or_else(|| (!self.images.is_empty()).then_some(0));
                        }
                        self.sync_preview_editors();
                    }
                    Err(e) => {
                        self.banner_notice = Some((e, true));
                    }
                }
                Task::none()
            }
            Message::CatalogLoaded(result) => {
                self.loading_catalog = false;
                match result {
                    Ok(cat) => {
                        let first_load = self.catalog.is_none();
                        if first_load {
                            if !self.settings_had_saved_file {
                                self.selected_logos =
                                    cat.logos.iter().map(|l| l.id.clone()).collect();
                                self.selected_tools = cat
                                    .tools
                                    .iter()
                                    .filter(|t| t.default_selected || t.required)
                                    .map(|t| t.id.clone())
                                    .collect();
                            } else {
                                // Keep user's remembered selections, dropping only IDs that no
                                // longer exist in the catalog and ensuring required tools stay on.
                                let valid_logos: BTreeSet<&str> =
                                    cat.logos.iter().map(|l| l.id.as_str()).collect();
                                self.selected_logos
                                    .retain(|id| valid_logos.contains(id.as_str()));
                                let valid_tools: BTreeSet<&str> =
                                    cat.tools.iter().map(|t| t.id.as_str()).collect();
                                self.selected_tools
                                    .retain(|id| valid_tools.contains(id.as_str()));
                                for tool in &cat.tools {
                                    if tool.required {
                                        self.selected_tools.insert(tool.id.clone());
                                    }
                                }
                            }
                        }
                        self.catalog = Some(*cat);
                        self.sync_preview_editors();
                    }
                    Err(e) => {
                        self.banner_notice = Some((e, true));
                    }
                }
                Task::none()
            }
            Message::SelectImage(idx) => {
                if idx < self.images.len()
                    && !matches!(self.workflow, WorkflowState::Flashing { .. })
                {
                    self.selected_image = Some(idx);
                    if matches!(self.workflow, WorkflowState::Confirming) {
                        self.workflow = WorkflowState::Idle;
                    }
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::SelectDisk(idx) => {
                if idx < self.disks.len()
                    && !matches!(self.workflow, WorkflowState::Flashing { .. })
                {
                    self.selected_disk = Some(idx);
                    if matches!(self.workflow, WorkflowState::Confirming) {
                        self.workflow = WorkflowState::Idle;
                    }
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::PickCustomImage => {
                if matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    return Task::none();
                }
                let cli = self.cli_path.clone();
                Task::perform(
                    async move {
                        match pick_custom_image_file() {
                            Ok(Some(path)) => inspect_image(&cli, &path)
                                .map(|info| Some(Box::new(info)))
                                .map_err(|e| format!("{e:#}")),
                            Ok(None) => Ok(None),
                            Err(e) => Err(format!("{e:#}")),
                        }
                    },
                    Message::CustomImagePicked,
                )
            }
            Message::CustomImagePicked(result) => {
                match result {
                    Ok(Some(info)) => {
                        let info = *info;
                        self.banner_notice = None;
                        if let Some(pos) = self.images.iter().position(|x| x.path == info.path) {
                            self.selected_image = Some(pos);
                        } else {
                            self.images.insert(0, info);
                            self.selected_image = Some(0);
                        }
                        self.workflow = WorkflowState::Idle;
                        self.sync_preview_editors();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.banner_notice = Some((e, true));
                    }
                }
                Task::none()
            }
            Message::SelectUiPreset(ui_id) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.selected_ui = ui_id;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::PickCustomUiEfi => Task::perform(
                async move { pick_custom_efi_file().map_err(|e| format!("{e:#}")) },
                Message::CustomUiEfiPicked,
            ),
            Message::CustomUiEfiPicked(res) => {
                match res {
                    Ok(Some(path)) => {
                        self.selected_ui = "custom".to_string();
                        self.custom_ui_efi = Some(path.clone());
                        self.banner_notice = Some((
                            format!("Selected custom UEFI UI `{}`.", path.display()),
                            false,
                        ));
                        self.sync_preview_editors();
                    }
                    Ok(None) => {}
                    Err(err) => self.banner_notice = Some((err, true)),
                }
                Task::none()
            }
            Message::ClearCustomUiEfi => {
                self.custom_ui_efi = None;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleWifiProvision(v) => {
                self.wifi_enabled = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::UseCurrentWifi => {
                self.loading_wifi = true;
                self.wifi_enabled = true;
                let cli = self.cli_path.clone();
                Task::perform(
                    async move { fetch_current_wifi(&cli, true).map_err(|e| format!("{e:#}")) },
                    Message::CurrentWifiLoaded,
                )
            }
            Message::CurrentWifiLoaded(res) => {
                self.loading_wifi = false;
                match res {
                    Ok(info) => {
                        self.wifi_enabled = true;
                        self.wifi_ssid = info.ssid.clone();
                        if let Some(pw) = info.passphrase {
                            self.wifi_passphrase = pw;
                            self.banner_notice = Some((
                                format!(
                                    "Loaded current Wi-Fi `{}` + Keychain passphrase.",
                                    info.ssid
                                ),
                                false,
                            ));
                        } else if let Some(note) = info.note {
                            self.banner_notice = Some((note, true));
                        } else {
                            self.banner_notice =
                                Some((format!("Detected Wi-Fi SSID `{}`.", info.ssid), false));
                        }
                        self.sync_preview_editors();
                    }
                    Err(err) => {
                        self.banner_notice = Some((format!("Wi-Fi lookup failed: {err}"), true));
                    }
                }
                Task::none()
            }
            Message::WifiSsidChanged(v) => {
                self.wifi_ssid = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::WifiPassphraseChanged(v) => {
                self.wifi_passphrase = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleShowWifiPassphrase => {
                self.show_wifi_passphrase = !self.show_wifi_passphrase;
                Task::none()
            }
            Message::ToggleWifiHidden(v) => {
                self.wifi_hidden = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleRemoteProvision(v) => {
                self.remote_enabled = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleDevKeyEnrollment(v) => {
                self.enroll_dev_key = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::RemoteHostnameChanged(v) => {
                self.remote_hostname = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleRemoteOta(v) => {
                self.remote_ota_enabled = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::EnsureHostSshKey => load_host_ssh_keys_task(self.cli_path.clone(), true),
            Message::HostSshKeysLoaded(res) => {
                match res {
                    Ok(info) => {
                        let count = info.public_keys.len();
                        self.host_ssh_keys = Some(info);
                        if count > 0 && self.remote_enabled {
                            self.sync_preview_editors();
                        }
                    }
                    Err(err) => {
                        self.banner_notice = Some((format!("SSH key check failed: {err}"), true));
                    }
                }
                Task::none()
            }
            Message::PairedSticksLoaded(res) => {
                if let Ok(sticks) = res {
                    if let Some(first) = sticks.first()
                        && (self.ota_token.is_empty() || self.selected_stick.is_none())
                    {
                        self.selected_stick = Some(0);
                        self.ota_host = first.mdns_host.clone();
                        self.ota_port = first.api_port.to_string();
                        self.ota_token = first.auth_token.clone();
                    }
                    self.paired_sticks = sticks;
                }
                Task::none()
            }
            Message::SelectPairedStick(idx) => {
                if let Some(s) = self.paired_sticks.get(idx) {
                    self.selected_stick = Some(idx);
                    self.ota_host = s.mdns_host.clone();
                    self.ota_port = s.api_port.to_string();
                    self.ota_token = s.auth_token.clone();
                }
                Task::none()
            }
            Message::OtaHostChanged(v) => {
                self.ota_host = v;
                Task::none()
            }
            Message::OtaPortChanged(v) => {
                self.ota_port = v;
                Task::none()
            }
            Message::OtaTokenChanged(v) => {
                self.ota_token = v;
                Task::none()
            }
            Message::OtaUefiPathChanged(v) => {
                self.ota_uefi_path = v;
                Task::none()
            }
            Message::PickOtaUefiFile => Task::perform(
                async move { pick_custom_efi_file().map_err(|e| format!("{e:#}")) },
                Message::OtaUefiFilePicked,
            ),
            Message::OtaUefiFilePicked(res) => {
                if let Ok(Some(path)) = res {
                    self.ota_uefi_path = path.display().to_string();
                }
                Task::none()
            }
            Message::ToggleOtaReboot(v) => {
                self.ota_reboot_after = v;
                Task::none()
            }
            Message::RunOtaStatus => {
                self.ota_busy = true;
                let cli = self.cli_path.clone();
                let host = self.ota_host.trim().to_string();
                let port = self
                    .ota_port
                    .trim()
                    .parse()
                    .unwrap_or(DEFAULT_REMOTE_API_PORT);
                let token = self.ota_token.clone();
                Task::perform(
                    async move {
                        run_ota_status(&cli, &host, port, &token).map_err(|e| format!("{e:#}"))
                    },
                    Message::OtaCommandFinished,
                )
            }
            Message::RunRemoteDiag(check) => {
                self.ota_busy = true;
                let cli = self.cli_path.clone();
                let host = self.ota_host.trim().to_string();
                let port = self
                    .ota_port
                    .trim()
                    .parse()
                    .unwrap_or(DEFAULT_REMOTE_API_PORT);
                let token = self.ota_token.clone();
                Task::perform(
                    async move {
                        run_remote_diag(&cli, &check, &host, port, &token)
                            .map_err(|e| format!("{e:#}"))
                    },
                    Message::OtaCommandFinished,
                )
            }
            Message::RunOtaPushUefi => {
                self.ota_busy = true;
                let cli = self.cli_path.clone();
                let efi = PathBuf::from(self.ota_uefi_path.trim());
                let host = self.ota_host.trim().to_string();
                let port = self
                    .ota_port
                    .trim()
                    .parse()
                    .unwrap_or(DEFAULT_REMOTE_API_PORT);
                let token = self.ota_token.clone();
                let reboot = self.ota_reboot_after;
                Task::perform(
                    async move {
                        run_ota_push_uefi(&cli, &efi, &host, port, &token, reboot)
                            .map_err(|e| format!("{e:#}"))
                    },
                    Message::OtaCommandFinished,
                )
            }
            Message::RunOtaReboot => {
                self.ota_busy = true;
                let cli = self.cli_path.clone();
                let host = self.ota_host.trim().to_string();
                let port = self
                    .ota_port
                    .trim()
                    .parse()
                    .unwrap_or(DEFAULT_REMOTE_API_PORT);
                let token = self.ota_token.clone();
                Task::perform(
                    async move {
                        run_ota_reboot(&cli, &host, port, &token).map_err(|e| format!("{e:#}"))
                    },
                    Message::OtaCommandFinished,
                )
            }
            Message::OtaCommandFinished(res) => {
                self.ota_busy = false;
                match res {
                    Ok(out) => {
                        self.ota_output_text = out.clone();
                        self.ota_output_editor = text_editor::Content::with_text(&out);
                        self.banner_notice =
                            Some(("Remote / OTA command completed.".to_string(), false));
                    }
                    Err(err) => {
                        self.ota_output_text = format!("ERROR: {err}");
                        self.ota_output_editor =
                            text_editor::Content::with_text(&self.ota_output_text);
                        self.banner_notice = Some((err, true));
                    }
                }
                Task::none()
            }
            Message::SelectProfile(id) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.selected_profile = id;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::ToggleTool(id, checked) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    let is_required = self
                        .catalog
                        .as_ref()
                        .and_then(|c| c.tools.iter().find(|t| t.id == id))
                        .is_some_and(|t| t.required);
                    if checked || is_required {
                        self.selected_tools.insert(id);
                    } else {
                        self.selected_tools.remove(&id);
                    }
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::ToggleLogo(id, checked) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    if checked {
                        self.selected_logos.insert(id);
                    } else {
                        self.selected_logos.remove(&id);
                    }
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::SelectAllLogos => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. })
                    && let Some(cat) = &self.catalog
                {
                    self.selected_logos = cat.logos.iter().map(|l| l.id.clone()).collect();
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::ClearAllLogos => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.selected_logos.clear();
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::SelectDefaultTheme(theme_id) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.bundle_default_theme = theme_id;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::SelectCachePolicy(policy) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.bundle_cache_policy = policy;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::SelectBootMode(mode) => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.bundle_boot_mode = mode;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::ToggleVerify(v) => {
                self.verify_readback = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleEject(v) => {
                self.eject_after = v;
                self.sync_preview_editors();
                Task::none()
            }
            Message::ToggleTheme => {
                self.appearance.dark = !self.appearance.dark;
                Task::none()
            }
            Message::ToggleHighContrast => {
                self.appearance.high_contrast = !self.appearance.high_contrast;
                Task::none()
            }
            Message::ToggleTint => {
                self.appearance.tinted = !self.appearance.tinted;
                Task::none()
            }
            Message::ToggleBundleTint => {
                if !matches!(self.workflow, WorkflowState::Flashing { .. }) {
                    self.bundle_color_tint = !self.bundle_color_tint;
                    self.sync_preview_editors();
                }
                Task::none()
            }
            Message::RequestFlash => {
                if self.current_image().is_some() && self.current_disk().is_some() {
                    self.tab = Tab::Flash;
                    self.banner_notice = None;
                    self.workflow = WorkflowState::Confirming;
                }
                Task::none()
            }
            Message::CancelConfirm => {
                self.workflow = WorkflowState::Idle;
                Task::none()
            }
            Message::ConfirmFlash => {
                let Some(req) = self.build_request() else {
                    self.workflow = WorkflowState::Idle;
                    return Task::none();
                };
                match ActiveFlashJob::spawn(&self.cli_path, &req) {
                    Ok(job) => {
                        let mut progress = LiveProgress::new(
                            "Waiting for macOS administrator authorization...".to_string(),
                        );
                        progress.push_log(format!(
                            "Actuating `{}` for /dev/{}",
                            self.cli_path.display(),
                            req.disk_id
                        ));
                        self.workflow = WorkflowState::Flashing { job, progress };
                    }
                    Err(e) => {
                        let cmd = format_standalone_command(&self.cli_path, &req);
                        self.workflow = self.make_failed_state(
                            format!("{e:#}"),
                            None,
                            Some(FlashStage::Preparing),
                            Vec::new(),
                            Some(cmd),
                            Some(req),
                        );
                    }
                }
                Task::none()
            }
            Message::PollFlash => {
                let mut transition: Option<WorkflowState> = None;
                struct PendingFailure {
                    error: String,
                    report_path: Option<PathBuf>,
                    stage: FlashStage,
                    logs: Vec<String>,
                    cmd: String,
                    req: FlashRequest,
                }
                let mut pending_failure: Option<PendingFailure> = None;
                let mut should_refresh_disks = false;

                if let WorkflowState::Flashing { job, progress } = &mut self.workflow {
                    let batch = job.poll();
                    let mut final_receipt: Option<FlashReceipt> = None;
                    let mut final_error: Option<(String, Option<PathBuf>)> = None;

                    for ev in batch.events {
                        match ev {
                            FlashEvent::Stage { stage, message } => {
                                progress.stage = stage;
                                progress.status_line = message.clone();
                                progress.push_log(format!("[{}] {message}", stage.label()));
                                if matches!(stage, FlashStage::Verifying) {
                                    progress.percent = 0.0;
                                    progress.bytes_done = 0;
                                }
                            }
                            FlashEvent::Progress {
                                stage,
                                bytes_done,
                                total_bytes,
                                speed_bps,
                                eta_secs,
                                percent,
                                ..
                            } => {
                                progress.stage = stage;
                                progress.bytes_done = bytes_done;
                                progress.total_bytes = total_bytes;
                                progress.speed_bps = speed_bps;
                                progress.eta_secs = eta_secs;
                                if let Some(p) = percent {
                                    progress.percent = p;
                                }
                            }
                            FlashEvent::Log { message } => {
                                progress.push_log(message);
                            }
                            FlashEvent::Done { receipt } => {
                                progress.stage = FlashStage::Done;
                                progress.percent = 100.0;
                                final_receipt = Some(*receipt);
                            }
                            FlashEvent::Error {
                                message,
                                report_path,
                            } => {
                                progress.stage = FlashStage::Failed;
                                final_error = Some((message, report_path));
                            }
                        }
                    }

                    if let Some(receipt) = final_receipt {
                        let receipt_text = format_receipt_text(&receipt, &progress.logs);
                        let receipt_editor = text_editor::Content::with_text(&receipt_text);
                        transition = Some(WorkflowState::Completed {
                            receipt,
                            receipt_editor,
                            receipt_text,
                        });
                        should_refresh_disks = true;
                    } else if let Some((error, report_path)) = final_error {
                        pending_failure = Some(PendingFailure {
                            error,
                            report_path,
                            stage: progress.stage,
                            logs: progress.logs.clone(),
                            cmd: job.standalone_command.clone(),
                            req: job.request.clone(),
                        });
                        should_refresh_disks = true;
                    } else if let Some(exit_res) = batch.exited {
                        let err = match exit_res {
                            Ok(()) => "Flash process exited before emitting completion receipt."
                                .to_string(),
                            Err(msg) => msg,
                        };
                        pending_failure = Some(PendingFailure {
                            error: err,
                            report_path: None,
                            stage: progress.stage,
                            logs: progress.logs.clone(),
                            cmd: job.standalone_command.clone(),
                            req: job.request.clone(),
                        });
                        should_refresh_disks = true;
                    }
                }

                if let Some(pf) = pending_failure {
                    transition = Some(self.make_failed_state(
                        pf.error,
                        pf.report_path,
                        Some(pf.stage),
                        pf.logs,
                        Some(pf.cmd),
                        Some(pf.req),
                    ));
                }

                if let Some(next) = transition {
                    self.workflow = next;
                }
                if should_refresh_disks {
                    self.loading_disks = true;
                    Task::batch([
                        load_disks_task(self.cli_path.clone()),
                        load_paired_sticks_task(self.cli_path.clone()),
                    ])
                } else {
                    Task::none()
                }
            }
            Message::ResetAfterFlash => {
                self.workflow = WorkflowState::Idle;
                self.loading_disks = true;
                load_disks_task(self.cli_path.clone())
            }
            Message::CopyText { label, text } => {
                self.banner_notice = Some((format!("Copied {label} to clipboard."), false));
                clipboard::write(text)
            }
            Message::RevealPath(path) => {
                reveal_in_file_manager(&path);
                Task::none()
            }
            Message::ReadOnlyEditorAction(slot, action) => {
                if !action.is_edit() {
                    match slot {
                        EditorSlot::CommandPreview => self.cmd_editor.perform(action),
                        EditorSlot::BundleJson => self.bundle_json_editor.perform(action),
                        EditorSlot::LiveLog => {
                            if let WorkflowState::Flashing { progress, .. } = &mut self.workflow {
                                progress.log_editor.perform(action);
                            }
                        }
                        EditorSlot::Receipt => {
                            if let WorkflowState::Completed { receipt_editor, .. } =
                                &mut self.workflow
                            {
                                receipt_editor.perform(action);
                            }
                        }
                        EditorSlot::FailureDetail => {
                            if let WorkflowState::Failed { detail_editor, .. } = &mut self.workflow
                            {
                                detail_editor.perform(action);
                            }
                        }
                        EditorSlot::OtaOutput => self.ota_output_editor.perform(action),
                        EditorSlot::FailureReportPath => {
                            if let WorkflowState::Failed {
                                report_path_editor, ..
                            } = &mut self.workflow
                            {
                                report_path_editor.perform(action);
                            }
                        }
                    }
                }
                Task::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let pal = self.appearance.palette();
        let muted = self.appearance.muted_color();
        let busy = matches!(self.workflow, WorkflowState::Flashing { .. });

        let header = row![
            column![
                row![
                    role_text("SBM Manager", TextRole::Display),
                    container(
                        role_text(sbm_manager_cli::SBM_VERSION, TextRole::Technical)
                            .color(pal.primary)
                    )
                    .padding([2, 8])
                    .style(self.appearance.pill_style(pal.primary)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
                role_text(
                    "Modular Smart Boot Menu media creator — actuates standalone `sbm-manager-cli`",
                    TextRole::Caption
                )
                .color(muted),
            ]
            .spacing(3),
            Space::new().width(Fill),
            row![
                button(role_text(
                    if self.appearance.dark {
                        "Light"
                    } else {
                        "Dark"
                    },
                    TextRole::Caption
                ))
                .on_press(Message::ToggleTheme)
                .style(button::secondary),
                button(role_text("HC", TextRole::Caption))
                    .on_press(Message::ToggleHighContrast)
                    .style(button::secondary),
                button(role_text(
                    if self.appearance.tinted { "Mono" } else { "Color" },
                    TextRole::Caption
                ))
                .on_press(Message::ToggleTint)
                .style(button::secondary),
                button(role_text(
                    if self.loading_disks || self.loading_images || self.loading_catalog {
                        "Scanning..."
                    } else {
                        "Refresh"
                    },
                    TextRole::Caption
                ))
                .on_press_maybe((!busy).then_some(Message::RefreshAll))
                .style(button::secondary),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .align_y(Alignment::Center);

        let bundle_badge = format!(
            "Bundle & Modules ({} tools · {} logos)",
            self.selected_tools.len(),
            self.selected_logos.len()
        );
        let remote_badge = if self.paired_sticks.is_empty() {
            "Remote & OTA".to_string()
        } else {
            format!("Remote & OTA ({})", self.paired_sticks.len())
        };
        let tab_bar = row![
            self.tab_button("Flash USB", Tab::Flash, pal),
            self.tab_button(&bundle_badge, Tab::Bundle, pal),
            self.tab_button(&remote_badge, Tab::RemoteOta, pal),
            self.tab_button("CLI & Inspect", Tab::CliInspect, pal),
        ]
        .spacing(8);

        let mut content = Column::new().spacing(16);

        if let Some((msg, is_warning)) = &self.banner_notice {
            let accent = if *is_warning {
                pal.warning
            } else {
                pal.success
            };
            content = content.push(
                container(
                    row![
                        role_text(
                            if *is_warning { "Notice:" } else { "Info:" },
                            TextRole::Subheading
                        )
                        .color(accent),
                        role_text(msg, TextRole::Body).color(pal.text),
                    ]
                    .spacing(8),
                )
                .width(Fill)
                .padding(10)
                .style(self.appearance.card_style(Some(accent))),
            );
        }

        match self.tab {
            Tab::Flash => {
                content = content
                    .push(self.view_image_section(pal, muted, busy))
                    .push(self.view_bundle_summary_bar(pal, muted, busy))
                    .push(self.view_disk_section(pal, muted, busy))
                    .push(self.view_action_section(pal, muted));
            }
            Tab::Bundle => {
                content = content.push(self.view_bundle_studio(pal, muted, busy));
            }
            Tab::RemoteOta => {
                content = content.push(self.view_remote_ota_tab(pal, muted));
            }
            Tab::CliInspect => {
                content = content.push(self.view_cli_inspect_tab(pal, muted));
            }
        }

        let body = column![
            header,
            tab_bar,
            rule::horizontal(1),
            scrollable(content).height(Fill),
        ]
        .spacing(12)
        .padding(20)
        .height(Fill)
        .width(Fill);

        container(body).width(Fill).height(Fill).into()
    }

    fn tab_button<'a>(
        &self,
        label: &str,
        target: Tab,
        pal: iced::theme::Palette,
    ) -> Element<'a, Message> {
        let active = self.tab == target;
        button(
            role_text(label.to_string(), TextRole::Subheading).color(if active {
                pal.primary
            } else {
                pal.text
            }),
        )
        .padding([7, 14])
        .style(self.appearance.selectable_card_button(active))
        .on_press(Message::SwitchTab(target))
        .into()
    }

    fn view_bundle_summary_bar(
        &self,
        _pal: iced::theme::Palette,
        muted: Color,
        busy: bool,
    ) -> Element<'_, Message> {
        let logo_bytes = self.selected_logos_total_bytes();
        let summary = format!(
            "Profile: {}  ·  {} tool(s)  ·  {} hardware logo(s) ({})  ·  Theme: {}  ·  Cache: {}",
            self.selected_profile,
            self.selected_tools.len(),
            self.selected_logos.len(),
            format_bytes_binary(logo_bytes),
            self.bundle_default_theme,
            self.bundle_cache_policy
        );
        container(
            row![
                column![
                    role_text(
                        "2. Bundled Tools, Hardware Logos & Preferences",
                        TextRole::Heading
                    ),
                    role_text(summary, TextRole::Caption).color(muted),
                ]
                .spacing(3),
                Space::new().width(Fill),
                button(role_text("Customize Bundle ->", TextRole::Subheading))
                    .padding([8, 16])
                    .style(button::secondary)
                    .on_press_maybe((!busy).then_some(Message::SwitchTab(Tab::Bundle))),
            ]
            .align_y(Alignment::Center)
            .spacing(12),
        )
        .width(Fill)
        .padding(14)
        .style(self.appearance.card_style(None))
        .into()
    }

    fn view_bundle_studio(
        &self,
        pal: iced::theme::Palette,
        muted: Color,
        busy: bool,
    ) -> Element<'_, Message> {
        let Some(cat) = &self.catalog else {
            return container(
                role_text(
                    "Loading bundle catalog from `sbm-manager-cli`...",
                    TextRole::Body,
                )
                .color(muted),
            )
            .width(Fill)
            .padding(18)
            .style(self.appearance.card_style(None))
            .into();
        };

        let mut profiles_grid = Column::new().spacing(10);
        for chunk_start in (0..cat.profiles.len()).step_by(2) {
            let mut r = Row::new().spacing(10);
            for p in &cat.profiles[chunk_start..(chunk_start + 2).min(cat.profiles.len())] {
                let selected = self.selected_profile == p.id;
                let badge_color = if p.available_now { pal.success } else { muted };
                let badge_label = if p.available_now { "Active" } else { "Planned" };
                let card = column![
                    row![
                        role_text(&p.label, TextRole::Subheading),
                        Space::new().width(Fill),
                        container(role_text(badge_label, TextRole::Caption).color(badge_color))
                            .padding([2, 8])
                            .style(self.appearance.pill_style(badge_color)),
                    ]
                    .align_y(Alignment::Center),
                    role_text(&p.description, TextRole::Caption).color(muted),
                ]
                .spacing(5)
                .padding(2);

                let btn = button(card)
                    .width(Fill)
                    .padding(11)
                    .style(self.appearance.selectable_card_button(selected))
                    .on_press_maybe(
                        (!busy && p.available_now).then(|| Message::SelectProfile(p.id.clone())),
                    );
                r = r.push(btn);
            }
            if chunk_start + 1 >= cat.profiles.len() {
                r = r.push(Space::new().width(Fill));
            }
            profiles_grid = profiles_grid.push(r);
        }

        let mut base_tools_col = Column::new().spacing(8);
        let mut optional_tools_col = Column::new().spacing(8);
        for tool in &cat.tools {
            let checked = self.selected_tools.contains(&tool.id);
            let tool_id = tool.id.clone();
            let badge_color = if tool.required {
                pal.primary
            } else if tool.included_in_base_0_0_1 {
                pal.success
            } else {
                pal.warning
            };
            let badge_txt = if tool.required {
                format!("Required · ~{} MiB", tool.approx_size_mib)
            } else if tool.included_in_base_0_0_1 {
                format!("Included · ~{} MiB", tool.approx_size_mib)
            } else {
                format!("sysext · ~{} MiB", tool.approx_size_mib)
            };

            let item = container(
                row![
                    checkbox(checked).label(&tool.label).on_toggle_maybe(
                        (!busy && !tool.required)
                            .then_some(move |v| { Message::ToggleTool(tool_id.clone(), v) })
                    ),
                    Space::new().width(Fill),
                    container(role_text(badge_txt, TextRole::Caption).color(badge_color))
                        .padding([2, 8])
                        .style(self.appearance.pill_style(badge_color)),
                ]
                .align_y(Alignment::Center),
            )
            .width(Fill)
            .padding(10)
            .style(self.appearance.card_style(None));

            let wrapped = column![
                item,
                role_text(format!("    {}", tool.description), TextRole::Caption).color(muted),
            ]
            .spacing(3);

            if tool.included_in_base_0_0_1 {
                base_tools_col = base_tools_col.push(wrapped);
            } else {
                optional_tools_col = optional_tools_col.push(wrapped);
            }
        }

        let logos_header = row![
            column![
                role_text(
                    format!(
                        "Hardware Logos ({} selected · {} total)",
                        self.selected_logos.len(),
                        format_bytes_binary(self.selected_logos_total_bytes())
                    ),
                    TextRole::Heading
                ),
                role_text(
                    "Real AVIF 4:4:4 CPU/GPU badges verified by SHA-256 and written to `/EFI/SBM/logos/` on the USB ESP.",
                    TextRole::Caption
                )
                .color(muted),
            ]
            .spacing(3),
            Space::new().width(Fill),
            row![
                button(role_text("Select All", TextRole::Caption))
                    .on_press_maybe((!busy).then_some(Message::SelectAllLogos))
                    .style(button::secondary),
                button(role_text("Clear", TextRole::Caption))
                    .on_press_maybe((!busy).then_some(Message::ClearAllLogos))
                    .style(button::secondary),
            ]
            .spacing(8),
        ]
        .align_y(Alignment::Center);

        let logos_list: Element<'_, Message> = if cat.logos.is_empty() {
            container(
                role_text(
                    "No `hardware-logos/index.json` catalog discovered in workspace.",
                    TextRole::Body,
                )
                .color(muted),
            )
            .width(Fill)
            .padding(12)
            .style(self.appearance.card_style(None))
            .into()
        } else {
            let mut col = Column::new().spacing(8);
            for logo in &cat.logos {
                let checked = self.selected_logos.contains(&logo.id);
                let logo_id = logo.id.clone();
                let cat_color = if logo.category == "cpu" {
                    pal.primary
                } else {
                    pal.success
                };
                col = col.push(
                    container(
                        row![
                            checkbox(checked).label(&logo.label).on_toggle_maybe(
                                (!busy).then_some(move |v| {
                                    Message::ToggleLogo(logo_id.clone(), v)
                                })
                            ),
                            container(
                                role_text(logo.category.to_ascii_uppercase(), TextRole::Caption)
                                    .color(cat_color)
                            )
                            .padding([2, 7])
                            .style(self.appearance.pill_style(cat_color)),
                            Space::new().width(Fill),
                            role_text(
                                format!(
                                    "{}x{} · {} · {}",
                                    logo.width,
                                    logo.height,
                                    format_bytes_binary(logo.bytes),
                                    short_sha256(&logo.sha256)
                                ),
                                TextRole::Technical
                            )
                            .color(muted),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .width(Fill)
                    .padding(10)
                    .style(self.appearance.card_style(None)),
                );
            }
            col.into()
        };

        let mut theme_row = Row::new().spacing(8);
        for t in &cat.themes {
            let selected = self.bundle_default_theme == *t;
            theme_row = theme_row.push(
                button(role_text(t, TextRole::Caption))
                    .padding([6, 12])
                    .style(self.appearance.selectable_card_button(selected))
                    .on_press_maybe((!busy).then(|| Message::SelectDefaultTheme(t.clone()))),
            );
        }

        let mut cache_row = Row::new().spacing(8);
        for p in &cat.cache_policies {
            let selected = self.bundle_cache_policy == *p;
            let label = if p == "usb-only" {
                "USB Only (default)"
            } else {
                "RAM Only (never write to SSD)"
            };
            cache_row = cache_row.push(
                button(role_text(label, TextRole::Caption))
                    .padding([6, 12])
                    .style(self.appearance.selectable_card_button(selected))
                    .on_press_maybe((!busy).then(|| Message::SelectCachePolicy(p.clone()))),
            );
        }

        let mut ui_grid = Column::new().spacing(8);
        for pair in cat.ui_presets.chunks(2) {
            let mut r = Row::new().spacing(10);
            for preset in pair {
                let selected = self.selected_ui == preset.id;
                let id = preset.id.clone();
                let badge = if preset.is_custom {
                    "Developer"
                } else if preset.id == "hardware-compact" {
                    "Default"
                } else {
                    "Built-in"
                };
                let badge_color = if preset.id == "hardware-compact" {
                    pal.success
                } else {
                    pal.primary
                };
                let card = column![
                    row![
                        role_text(&preset.label, TextRole::Subheading),
                        Space::new().width(Fill),
                        container(role_text(badge, TextRole::Caption).color(badge_color))
                            .padding([2, 7])
                            .style(self.appearance.pill_style(badge_color)),
                    ]
                    .align_y(Alignment::Center),
                    role_text(&preset.description, TextRole::Caption).color(muted),
                ]
                .spacing(4);
                r = r.push(
                    button(card)
                        .width(Fill)
                        .padding(12)
                        .style(self.appearance.selectable_card_button(selected))
                        .on_press_maybe((!busy).then_some(Message::SelectUiPreset(id))),
                );
            }
            if pair.len() == 1 {
                r = r.push(Space::new().width(Fill));
            }
            ui_grid = ui_grid.push(r);
        }

        let custom_ui_row: Element<Message> = if self.selected_ui == "custom" {
            let path_label = self
                .custom_ui_efi
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "No custom .efi selected yet".to_string());
            container(
                row![
                    role_text(path_label, TextRole::Technical).color(pal.text),
                    Space::new().width(Fill),
                    button(role_text("Pick .efi...", TextRole::Caption))
                        .style(button::primary)
                        .on_press_maybe((!busy).then_some(Message::PickCustomUiEfi)),
                    button(role_text("Clear", TextRole::Caption))
                        .style(button::secondary)
                        .on_press_maybe(
                            (!busy && self.custom_ui_efi.is_some())
                                .then_some(Message::ClearCustomUiEfi)
                        ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .width(Fill)
            .padding(10)
            .style(self.appearance.card_style(Some(pal.primary)))
            .into()
        } else {
            Space::new().height(0).into()
        };

        let wifi_card = container(
            column![
                row![
                    checkbox(self.wifi_enabled)
                        .label("Auto-connect to Wi-Fi on Recovery Linux boot (writes EFI/SBM/wifi.json)")
                        .on_toggle_maybe((!busy).then_some(Message::ToggleWifiProvision)),
                    Space::new().width(Fill),
                    button(role_text(
                        if self.loading_wifi {
                            "Detecting..."
                        } else {
                            "Use Current Wi-Fi"
                        },
                        TextRole::Caption
                    ))
                    .style(button::primary)
                    .on_press_maybe(
                        (!busy && !self.loading_wifi).then_some(Message::UseCurrentWifi)
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text_input("Wi-Fi SSID (e.g. ExampleNetwork)", &self.wifi_ssid)
                        .on_input(Message::WifiSsidChanged)
                        .padding(8)
                        .width(Fill),
                    text_input(
                        "Wi-Fi Passphrase (leave empty for open)",
                        &self.wifi_passphrase
                    )
                    .secure(!self.show_wifi_passphrase)
                    .on_input(Message::WifiPassphraseChanged)
                    .padding(8)
                    .width(Fill),
                    button(role_text(
                        if self.show_wifi_passphrase {
                            "Hide"
                        } else {
                            "Show"
                        },
                        TextRole::Caption
                    ))
                    .style(button::secondary)
                    .on_press(Message::ToggleShowWifiPassphrase),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                checkbox(self.wifi_hidden)
                    .label("Hidden network (does not broadcast SSID)")
                    .on_toggle_maybe((!busy).then_some(Message::ToggleWifiHidden)),
            ]
            .spacing(8),
        )
        .width(Fill)
        .padding(12)
        .style(self.appearance.card_style(if self.wifi_enabled {
            Some(pal.primary)
        } else {
            None
        }));

        let ssh_summary = match &self.host_ssh_keys {
            Some(info) if !info.public_keys.is_empty() => format!(
                "{} host SSH key(s) ready ({})",
                info.public_keys.len(),
                info.key_paths
                    .first()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default()
            ),
            _ => "No ~/.ssh/*.pub key found yet — click Generate Ed25519 Key (or auto-created on flash).".to_string(),
        };

        let remote_card = container(
            column![
                row![
                    checkbox(self.remote_enabled)
                        .label("Enable headless SSH remote support & LAN OTA updates (writes EFI/SBM/remote.json)")
                        .on_toggle_maybe((!busy).then_some(Message::ToggleRemoteProvision)),
                    Space::new().width(Fill),
                    button(role_text("Generate Ed25519 Key", TextRole::Caption))
                        .style(button::secondary)
                        .on_press_maybe((!busy).then_some(Message::EnsureHostSshKey)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                role_text(
                    "Pubkey-only SSH + authenticated Browser Remote Screen & LAN OTA (:7483). Only the token SHA-256 is written to the USB; immediately revocable from Recovery Linux.",
                    TextRole::Caption
                )
                .color(muted),
                row![
                    role_text("mDNS Hostname:", TextRole::Caption).color(muted),
                    text_input("sbm-recovery", &self.remote_hostname)
                        .on_input(Message::RemoteHostnameChanged)
                        .padding(8)
                        .width(220),
                    role_text(".local", TextRole::Technical).color(pal.primary),
                    Space::new().width(16),
                    checkbox(self.remote_ota_enabled)
                        .label("Allow authenticated LAN OTA updates")
                        .on_toggle_maybe((!busy).then_some(Message::ToggleRemoteOta)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                role_text(ssh_summary, TextRole::Technical).color(muted),
                checkbox(self.enroll_dev_key)
                    .label("Enroll default developer signing key on this development USB")
                    .on_toggle_maybe((!busy).then_some(Message::ToggleDevKeyEnrollment)),
            ]
            .spacing(8),
        )
        .width(Fill)
        .padding(12)
        .style(self.appearance.card_style(if self.remote_enabled { Some(pal.success) } else { None }));

        column![
            row![
                role_text("UEFI Boot Menu UI (Pluggable Frontend)", TextRole::Heading),
                Space::new().width(Fill),
                button(role_text("Done — Back to Flash USB", TextRole::Subheading))
                    .padding([8, 16])
                    .style(button::primary)
                    .on_press(Message::SwitchTab(Tab::Flash)),
            ]
            .align_y(Alignment::Center),
            ui_grid,
            custom_ui_row,
            rule::horizontal(1),
            role_text(
                "Wi-Fi Auto-Connect & Headless SSH / LAN OTA",
                TextRole::Heading
            ),
            wifi_card,
            remote_card,
            rule::horizontal(1),
            role_text(
                "Installation & Execution Profile (ADR-012)",
                TextRole::Heading
            ),
            profiles_grid,
            rule::horizontal(1),
            role_text("Included Recovery Tools", TextRole::Heading),
            base_tools_col,
            role_text("Optional Modular Extensions", TextRole::Heading),
            optional_tools_col,
            rule::horizontal(1),
            logos_header,
            logos_list,
            rule::horizontal(1),
            role_text(
                "UEFI / Core Preferences & Storage Policy",
                TextRole::Heading
            ),
            row![
                column![
                    role_text("Default Boot Theme", TextRole::Subheading),
                    theme_row,
                    button(role_text(
                        if self.bundle_color_tint {
                            "Color tint on"
                        } else {
                            "Color tint off"
                        },
                        TextRole::Caption
                    ))
                    .padding([6, 12])
                    .style(self.appearance.selectable_card_button(self.bundle_color_tint))
                    .on_press_maybe((!busy).then_some(Message::ToggleBundleTint)),
                ]
                .spacing(6),
                Space::new().width(24),
                column![
                    role_text(
                        "Cache Policy (Internal SSD never auto-cached)",
                        TextRole::Subheading
                    ),
                    cache_row,
                ]
                .spacing(6),
                column![
                    role_text(
                        "Boot Behavior (Cloud Check vs Local Timer)",
                        TextRole::Subheading
                    ),
                    row![
                        button(role_text(
                            "Check Cloud (10s default -> fallback OS)",
                            TextRole::Caption
                        ))
                        .padding([6, 12])
                        .style(
                            self.appearance
                                .selectable_card_button(self.bundle_boot_mode == "cloud")
                        )
                        .on_press_maybe(
                            (!busy).then(|| Message::SelectBootMode("cloud".to_string()))
                        ),
                        button(role_text(
                            "Bypass Cloud (Local 5s timer)",
                            TextRole::Caption
                        ))
                        .padding([6, 12])
                        .style(
                            self.appearance
                                .selectable_card_button(self.bundle_boot_mode == "local")
                        )
                        .on_press_maybe(
                            (!busy).then(|| Message::SelectBootMode("local".to_string()))
                        ),
                    ]
                    .spacing(8),
                ]
                .spacing(6),
            ],
        ]
        .spacing(12)
        .into()
    }

    fn view_remote_ota_tab(&self, pal: iced::theme::Palette, muted: Color) -> Element<'_, Message> {
        let mut sticks_row = Row::new().spacing(8);
        for (i, st) in self.paired_sticks.iter().enumerate() {
            let selected = self.selected_stick == Some(i);
            sticks_row = sticks_row.push(
                button(role_text(
                    format!(
                        "{} ({})",
                        st.mdns_host,
                        st.wifi_ssid.as_deref().unwrap_or("LAN")
                    ),
                    TextRole::Caption,
                ))
                .padding([6, 12])
                .style(self.appearance.selectable_card_button(selected))
                .on_press(Message::SelectPairedStick(i)),
            );
        }

        let ssh_identity = self
            .selected_stick
            .and_then(|i| self.paired_sticks.get(i))
            .and_then(|s| s.ssh_identity_file.as_deref())
            .or_else(|| {
                self.host_ssh_keys
                    .as_ref()
                    .and_then(|k| k.recommended_identity_file.as_deref())
            });
        let ssh_cmd = build_ssh_command(self.ota_host.trim(), "sbm", ssh_identity);

        let target_card = container(
            column![
                role_text("Target Recovery Linux Host (SSH + Browser Remote Screen + LAN OTA)", TextRole::Heading),
                role_text(
                    "Flash once with Wi-Fi + Headless SSH/OTA enabled, then iterate on UEFI/Core over Wi-Fi without unplugging your USB.",
                    TextRole::Caption
                )
                .color(muted),
                sticks_row,
                row![
                    text_input("sbm-recovery.local or IP", &self.ota_host)
                        .on_input(Message::OtaHostChanged)
                        .padding(8)
                        .width(Fill),
                    text_input("7483", &self.ota_port)
                        .on_input(Message::OtaPortChanged)
                        .padding(8)
                        .width(90),
                    text_input("Bearer token (auto-filled for paired sticks)", &self.ota_token)
                        .secure(true)
                        .on_input(Message::OtaTokenChanged)
                        .padding(8)
                        .width(Fill),
                ]
                .spacing(8),
                row![
                    role_text(format!("SSH: {ssh_cmd}"), TextRole::Technical).color(pal.primary),
                    Space::new().width(Fill),
                    button(role_text("Copy SSH Command", TextRole::Caption))
                        .style(button::secondary)
                        .on_press(Message::CopyText {
                            label: "SSH command".to_string(),
                            text: ssh_cmd,
                        }),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    button(role_text(
                        if self.ota_busy { "Working..." } else { "Ping / Status" },
                        TextRole::Subheading
                    ))
                    .style(button::primary)
                    .on_press_maybe((!self.ota_busy).then_some(Message::RunOtaStatus)),
                    button(role_text("Run Boot Diagnostics (lsblk + efibootmgr)", TextRole::Caption))
                        .style(button::secondary)
                        .on_press_maybe(
                            (!self.ota_busy)
                                .then(|| Message::RunRemoteDiag("boot-audit".to_string()))
                        ),
                    button(role_text("Reboot Host", TextRole::Caption))
                        .style(button::danger)
                        .on_press_maybe((!self.ota_busy).then_some(Message::RunOtaReboot)),
                ]
                .spacing(8),
            ]
            .spacing(10),
        )
        .width(Fill)
        .padding(14)
        .style(self.appearance.card_style(Some(pal.primary)));

        let ota_card = container(
            column![
                role_text(
                    "Over-The-Air UEFI Update (esp32-bios-style SHA-256 + atomic swap)",
                    TextRole::Heading
                ),
                row![
                    text_input("Path to sbm-x86_64.efi", &self.ota_uefi_path)
                        .on_input(Message::OtaUefiPathChanged)
                        .padding(8)
                        .width(Fill),
                    button(role_text("Pick .efi...", TextRole::Caption))
                        .style(button::secondary)
                        .on_press_maybe((!self.ota_busy).then_some(Message::PickOtaUefiFile)),
                ]
                .spacing(8),
                row![
                    checkbox(self.ota_reboot_after)
                        .label("Reboot target automatically after verified OTA install")
                        .on_toggle(Message::ToggleOtaReboot),
                    Space::new().width(Fill),
                    button(role_text(
                        if self.ota_busy {
                            "Pushing OTA..."
                        } else {
                            "Push UEFI Menu (OTA)"
                        },
                        TextRole::Subheading
                    ))
                    .style(button::primary)
                    .on_press_maybe((!self.ota_busy).then_some(Message::RunOtaPushUefi)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10),
        )
        .width(Fill)
        .padding(14)
        .style(self.appearance.card_style(None));

        let output_card = container(
            column![
                row![
                    role_text(
                        "Live Remote / OTA Output (Selectable)",
                        TextRole::Subheading
                    ),
                    Space::new().width(Fill),
                    button(role_text("Copy Output", TextRole::Caption))
                        .style(button::secondary)
                        .on_press_maybe((!self.ota_output_text.is_empty()).then(|| {
                            Message::CopyText {
                                label: "Remote/OTA output".to_string(),
                                text: self.ota_output_text.clone(),
                            }
                        })),
                ]
                .align_y(Alignment::Center),
                text_editor(&self.ota_output_editor)
                    .font(ATKINSON_MONO_REGULAR)
                    .size(12.0)
                    .height(260)
                    .on_action(|a| Message::ReadOnlyEditorAction(EditorSlot::OtaOutput, a)),
            ]
            .spacing(8),
        )
        .width(Fill)
        .padding(14)
        .style(self.appearance.card_style(None));

        column![target_card, ota_card, output_card]
            .spacing(14)
            .into()
    }

    fn view_cli_inspect_tab(
        &self,
        _pal: iced::theme::Palette,
        muted: Color,
    ) -> Element<'_, Message> {
        let cmd_str = self
            .build_request()
            .map(|req| format_standalone_command(&self.cli_path, &req))
            .unwrap_or_default();
        let bundle_str = serde_json::to_string_pretty(&self.current_bundle_selection())
            .unwrap_or_else(|_| "{}".to_string());

        column![
            row![
                role_text(
                    "Standalone CLI Command (Actuated by SBM Manager)",
                    TextRole::Heading
                ),
                Space::new().width(Fill),
                button(role_text("Copy Command", TextRole::Caption))
                    .style(button::secondary)
                    .on_press_maybe((!cmd_str.is_empty()).then(|| Message::CopyText {
                        label: "CLI command".to_string(),
                        text: cmd_str,
                    })),
            ]
            .align_y(Alignment::Center),
            role_text(
                "You can highlight & copy any text below or run this exact command standalone in any terminal.",
                TextRole::Caption
            )
            .color(muted),
            text_editor(&self.cmd_editor)
                .font(ATKINSON_MONO_REGULAR)
                .size(12.5)
                .height(110)
                .on_action(|a| Message::ReadOnlyEditorAction(EditorSlot::CommandPreview, a)),
            rule::horizontal(1),
            row![
                role_text(
                    "ESP Bundle Manifest Preview (EFI/SBM/bundle.json)",
                    TextRole::Heading
                ),
                Space::new().width(Fill),
                button(role_text("Copy Bundle JSON", TextRole::Caption))
                    .style(button::secondary)
                    .on_press(Message::CopyText {
                        label: "bundle.json".to_string(),
                        text: bundle_str,
                    }),
            ]
            .align_y(Alignment::Center),
            text_editor(&self.bundle_json_editor)
                .font(ATKINSON_MONO_REGULAR)
                .size(12.5)
                .height(220)
                .on_action(|a| Message::ReadOnlyEditorAction(EditorSlot::BundleJson, a)),
        ]
        .spacing(10)
        .into()
    }

    fn view_image_section(
        &self,
        pal: iced::theme::Palette,
        muted: Color,
        busy: bool,
    ) -> Element<'_, Message> {
        let title_row = row![
            role_text("1. Choose SBM Image", TextRole::Heading),
            Space::new().width(Fill),
            button(role_text("Choose Custom Image...", TextRole::Caption))
                .on_press_maybe((!busy).then_some(Message::PickCustomImage))
                .style(button::secondary),
        ]
        .align_y(Alignment::Center);

        let cards: Element<'_, Message> = if self.images.is_empty() {
            container(
                role_text(
                    if self.loading_images {
                        "Scanning workspace for verified SBM images..."
                    } else {
                        "No local SBM images discovered automatically. Click 'Choose Custom Image...' to pick a .raw.zst or .raw file."
                    },
                    TextRole::Body,
                )
                .color(muted),
            )
            .width(Fill)
            .padding(16)
            .style(self.appearance.card_style(None))
            .into()
        } else {
            let mut grid = Column::new().spacing(10);
            for chunk_start in (0..self.images.len()).step_by(2) {
                let mut r = Row::new().spacing(12);
                for idx in chunk_start..(chunk_start + 2).min(self.images.len()) {
                    let img = &self.images[idx];
                    let selected = self.selected_image == Some(idx);
                    let size_line = match img.uncompressed_size_bytes {
                        Some(raw) if img.compressed => format!(
                            "{} compressed -> {} on USB",
                            format_bytes_binary(img.file_size_bytes),
                            format_bytes_binary(raw)
                        ),
                        _ => format_bytes_binary(img.file_size_bytes),
                    };
                    let badge = if img.manifest_verified {
                        container(
                            role_text("Verified Manifest", TextRole::Caption).color(pal.success),
                        )
                        .padding([2, 8])
                        .style(self.appearance.pill_style(pal.success))
                    } else {
                        container(role_text("Custom Image", TextRole::Caption).color(pal.warning))
                            .padding([2, 8])
                            .style(self.appearance.pill_style(pal.warning))
                    };
                    let sha_line = img
                        .expected_file_sha256()
                        .map(|s| format!("SHA-256 {}", short_sha256(s)))
                        .unwrap_or_else(|| "SHA-256 computed during flash".to_string());

                    let card_body = column![
                        row![
                            role_text(img.title(), TextRole::Subheading),
                            Space::new().width(Fill),
                            badge,
                        ]
                        .align_y(Alignment::Center),
                        role_text(&img.file_name, TextRole::Technical).color(muted),
                        role_text(size_line, TextRole::Caption).color(pal.text),
                        role_text(sha_line, TextRole::Technical).color(muted),
                    ]
                    .spacing(5)
                    .padding(4);

                    let card_btn = button(card_body)
                        .width(Fill)
                        .padding(12)
                        .style(self.appearance.selectable_card_button(selected))
                        .on_press_maybe((!busy).then_some(Message::SelectImage(idx)));
                    r = r.push(card_btn);
                }
                if chunk_start + 1 >= self.images.len() {
                    r = r.push(Space::new().width(Fill));
                }
                grid = grid.push(r);
            }
            grid.into()
        };

        column![title_row, cards].spacing(10).into()
    }

    fn view_disk_section(
        &self,
        pal: iced::theme::Palette,
        muted: Color,
        busy: bool,
    ) -> Element<'_, Message> {
        let title_row = row![
            role_text("3. Target External USB Drive", TextRole::Heading),
            Space::new().width(Fill),
            container(
                role_text("Internal SSDs strictly blocked", TextRole::Caption).color(pal.success)
            )
            .padding([2, 9])
            .style(self.appearance.pill_style(pal.success)),
        ]
        .align_y(Alignment::Center);

        let disk_list: Element<'_, Message> = if self.disks.is_empty() {
            container(
                column![
                    role_text(
                        if self.loading_disks {
                            "Scanning external physical USB drives..."
                        } else {
                            "No external removable USB drives detected."
                        },
                        TextRole::Subheading,
                    ),
                    role_text(
                        "Connect a USB flash drive and click Refresh. Internal NVMe drives and virtual disk images are never shown.",
                        TextRole::Caption,
                    )
                    .color(muted),
                ]
                .spacing(4),
            )
            .width(Fill)
            .padding(16)
            .style(self.appearance.card_style(None))
            .into()
        } else {
            let mut col = Column::new().spacing(10);
            for (idx, disk) in self.disks.iter().enumerate() {
                let selected = self.selected_disk == Some(idx);
                let top = row![
                    role_text(&disk.display_name, TextRole::Subheading),
                    container(role_text(&disk.device_node, TextRole::Technical).color(pal.primary))
                        .padding([2, 8])
                        .style(self.appearance.pill_style(pal.primary)),
                    Space::new().width(Fill),
                    role_text(format_bytes_decimal(disk.size_bytes), TextRole::Subheading),
                ]
                .spacing(8)
                .align_y(Alignment::Center);

                let details = row![
                    role_text(disk.connection_summary(), TextRole::Caption).color(
                        if disk.has_slow_usb_link() {
                            pal.warning
                        } else {
                            muted
                        }
                    ),
                    Space::new().width(Fill),
                    role_text(
                        format!("Current: {}", disk.current_contents_summary()),
                        TextRole::Caption
                    )
                    .color(pal.warning),
                ]
                .align_y(Alignment::Center);

                let btn = button(column![top, details].spacing(5).padding(4))
                    .width(Fill)
                    .padding(12)
                    .style(self.appearance.selectable_card_button(selected))
                    .on_press_maybe((!busy).then_some(Message::SelectDisk(idx)));
                col = col.push(btn);
            }
            col.into()
        };

        column![title_row, disk_list].spacing(10).into()
    }

    fn view_action_section(&self, pal: iced::theme::Palette, muted: Color) -> Element<'_, Message> {
        let busy = matches!(self.workflow, WorkflowState::Flashing { .. });

        let options_row = row![
            checkbox(self.verify_readback)
                .label("Verify SHA-256 read-back after writing")
                .on_toggle_maybe((!busy).then_some(Message::ToggleVerify)),
            checkbox(self.eject_after)
                .label("Safely eject USB when finished")
                .on_toggle_maybe((!busy).then_some(Message::ToggleEject)),
            Space::new().width(Fill),
            button(role_text("Inspect CLI Command ->", TextRole::Caption))
                .on_press(Message::SwitchTab(Tab::CliInspect))
                .style(button::secondary),
        ]
        .spacing(18)
        .align_y(Alignment::Center);

        let section = Column::new()
            .spacing(12)
            .push(role_text("4. Flash & Verify", TextRole::Heading))
            .push(options_row);

        let state_panel: Element<'_, Message> = match &self.workflow {
            WorkflowState::Idle => {
                let can_flash = self.current_image().is_some() && self.current_disk().is_some();
                let summary = match (self.current_image(), self.current_disk()) {
                    (Some(img), Some(disk)) => format!(
                        "Ready to stream {} + {} logo(s) to {} ({}, raw unbuffered I/O).",
                        img.title(),
                        self.selected_logos.len(),
                        disk.device_node,
                        format_bytes_decimal(disk.size_bytes)
                    ),
                    (None, _) => "Select an SBM image above to continue.".to_string(),
                    (_, None) => "Connect and select a target external USB drive above.".to_string(),
                };
                container(
                    row![
                        role_text(summary, TextRole::Body).color(muted),
                        Space::new().width(Fill),
                        button(role_text("Flash SBM to USB", TextRole::Subheading))
                            .padding([10, 22])
                            .style(button::primary)
                            .on_press_maybe(can_flash.then_some(Message::RequestFlash)),
                    ]
                    .align_y(Alignment::Center)
                    .spacing(12),
                )
                .width(Fill)
                .padding(16)
                .style(self.appearance.card_style(None))
                .into()
            }
            WorkflowState::Confirming => {
                let (img_label, disk_label, disk_contents, connection, slow_link) =
                    match (self.current_image(), self.current_disk()) {
                        (Some(img), Some(disk)) => (
                            format!("{} ({})", img.title(), img.file_name),
                            format!(
                                "{} — {} ({})",
                                disk.device_node,
                                disk.display_name,
                                format_bytes_decimal(disk.size_bytes)
                            ),
                            disk.current_contents_summary(),
                            disk.connection_summary(),
                            disk.has_slow_usb_link(),
                        ),
                        _ => (String::new(), String::new(), String::new(), String::new(), false),
                    };
                let connection_line = if slow_link {
                    format!("{connection} · Slow connection, expect longer flash times")
                } else {
                    connection
                };

                container(
                    column![
                        role_text(
                            "Confirm Permanent Erase of External USB Drive",
                            TextRole::Subheading
                        )
                        .color(pal.warning),
                        role_text(format!("Image:            {img_label}"), TextRole::Body),
                        role_text(
                            format!(
                                "Bundle:           profile={} · {} tool(s) · {} logo(s)",
                                self.selected_profile,
                                self.selected_tools.len(),
                                self.selected_logos.len()
                            ),
                            TextRole::Body
                        ),
                        role_text(format!("Target USB:       {disk_label}"), TextRole::Body),
                        role_text(connection_line, TextRole::Body)
                            .color(if slow_link { pal.warning } else { pal.text }),
                        role_text(
                            format!("Will be erased:   {disk_contents}"),
                            TextRole::Body
                        )
                        .color(pal.danger),
                        role_text(
                            "macOS will prompt for your password or Touch ID to authorize `sbm-manager-cli`.",
                            TextRole::Caption
                        )
                        .color(muted),
                        row![
                            Space::new().width(Fill),
                            button(role_text("Cancel", TextRole::Subheading))
                                .padding([9, 18])
                                .style(button::secondary)
                                .on_press(Message::CancelConfirm),
                            button(role_text("Confirm & Erase USB", TextRole::Subheading))
                                .padding([9, 20])
                                .style(button::danger)
                                .on_press(Message::ConfirmFlash),
                        ]
                        .spacing(10),
                    ]
                    .spacing(8),
                )
                .width(Fill)
                .padding(16)
                .style(self.appearance.card_style(Some(pal.warning)))
                .into()
            }
            WorkflowState::Flashing { progress, .. } => {
                let stage_pills = row![
                    self.stage_pill("Unmount", progress.stage, FlashStage::Unmounting, pal),
                    self.stage_pill("Flash", progress.stage, FlashStage::Flashing, pal),
                    self.stage_pill("Flush", progress.stage, FlashStage::Flushing, pal),
                    self.stage_pill("Verify", progress.stage, FlashStage::Verifying, pal),
                    self.stage_pill("Bundle", progress.stage, FlashStage::Bundling, pal),
                    self.stage_pill("Eject", progress.stage, FlashStage::Ejecting, pal),
                ]
                .spacing(6);

                let metrics = if progress.bytes_done > 0 {
                    let total_str = progress
                        .total_bytes
                        .map(format_bytes_binary)
                        .unwrap_or_else(|| "?".to_string());
                    let eta_str = progress
                        .eta_secs
                        .map(|s| format!(" · ETA {:.0}s", s.max(0.0)))
                        .unwrap_or_default();
                    format!(
                        "{:.1}%   {} / {}   {}{}",
                        progress.percent,
                        format_bytes_binary(progress.bytes_done),
                        total_str,
                        format_speed_mbps(progress.speed_bps),
                        eta_str
                    )
                } else {
                    "Initializing...".to_string()
                };

                container(
                    column![
                        row![
                            role_text(progress.stage.label(), TextRole::Subheading)
                                .color(pal.primary),
                            Space::new().width(Fill),
                            stage_pills,
                        ]
                        .align_y(Alignment::Center),
                        row![
                            role_text(&progress.status_line, TextRole::Body),
                            Space::new().width(Fill),
                            role_text(
                                format!("Started: {}", progress.started_at),
                                TextRole::Caption
                            )
                            .color(muted),
                        ]
                        .align_y(Alignment::Center),
                        progress_bar(0.0..=100.0, progress.percent),
                        role_text(metrics, TextRole::Technical).color(pal.text),
                        text_editor(&progress.log_editor)
                            .font(ATKINSON_MONO_REGULAR)
                            .size(12.0)
                            .height(110)
                            .on_action(|a| {
                                Message::ReadOnlyEditorAction(EditorSlot::LiveLog, a)
                            }),
                    ]
                    .spacing(10),
                )
                .width(Fill)
                .padding(16)
                .style(self.appearance.card_style(Some(pal.primary)))
                .into()
            }
            WorkflowState::Completed {
                receipt,
                receipt_editor,
                receipt_text,
            } => container(
                column![
                    row![
                        role_text(
                            "USB Ready — Smart Boot Menu Flashed & Verified",
                            TextRole::Heading
                        )
                        .color(pal.success),
                        Space::new().width(Fill),
                        container(
                            role_text(
                                if receipt.ejected {
                                    "Safely Ejected"
                                } else {
                                    "Still Attached"
                                },
                                TextRole::Caption
                            )
                            .color(pal.success)
                        )
                        .padding([3, 10])
                        .style(self.appearance.pill_style(pal.success)),
                    ]
                    .align_y(Alignment::Center),
                    role_text(
                        format!(
                            "Started: {}  ·  Finished: {}  ·  Elapsed: {:.1}s",
                            receipt.started_at.as_deref().unwrap_or("—"),
                            receipt.finished_at.as_deref().unwrap_or("—"),
                            receipt.elapsed_secs
                        ),
                        TextRole::Technical
                    )
                    .color(pal.text),
                    role_text(
                        "Select text below or click Copy Receipt. Plug the USB into your target PC and open its UEFI Boot Menu (F9 on HP).",
                        TextRole::Caption
                    )
                    .color(muted),
                    text_editor(receipt_editor)
                        .font(ATKINSON_MONO_REGULAR)
                        .size(12.0)
                        .height(175)
                        .on_action(|a| Message::ReadOnlyEditorAction(EditorSlot::Receipt, a)),
                    row![
                        button(role_text("Copy Receipt", TextRole::Caption))
                            .padding([8, 14])
                            .style(button::secondary)
                            .on_press(Message::CopyText {
                                label: "flash receipt".to_string(),
                                text: receipt_text.clone(),
                            }),
                        Space::new().width(Fill),
                        button(role_text("Flash Another USB", TextRole::Subheading))
                            .padding([8, 18])
                            .style(button::primary)
                            .on_press(Message::ResetAfterFlash),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                ]
                .spacing(10),
            )
            .width(Fill)
            .padding(16)
            .style(self.appearance.card_style(Some(pal.success)))
            .into(),
            WorkflowState::Failed {
                error,
                report_path,
                detail_text,
                detail_editor,
                report_path_editor,
            } => {
                let report_path_str = report_path.as_ref().map(|p| p.display().to_string());
                let mut actions = Row::new().spacing(8).align_y(Alignment::Center);
                actions = actions.push(
                    button(role_text("Copy Error", TextRole::Caption))
                        .padding([8, 14])
                        .style(button::secondary)
                        .on_press(Message::CopyText {
                            label: "error details".to_string(),
                            text: detail_text.clone(),
                        }),
                );
                if let Some(rp_str) = &report_path_str {
                    actions = actions.push(
                        button(role_text("Copy Report Path", TextRole::Caption))
                            .padding([8, 14])
                            .style(button::primary)
                            .on_press(Message::CopyText {
                                label: "error report path".to_string(),
                                text: rp_str.clone(),
                            }),
                    );
                }
                if let Some(rp) = report_path {
                    actions = actions.push(
                        button(role_text("Reveal in Finder", TextRole::Caption))
                            .padding([8, 14])
                            .style(button::secondary)
                            .on_press(Message::RevealPath(rp.clone())),
                    );
                }
                actions = actions.push(Space::new().width(Fill)).push(
                    button(role_text("Back to Ready", TextRole::Subheading))
                        .padding([8, 18])
                        .style(button::secondary)
                        .on_press(Message::ResetAfterFlash),
                );

                container(
                    column![
                        role_text("Flash Did Not Complete", TextRole::Heading).color(pal.danger),
                        role_text(error, TextRole::Body),
                        role_text(
                            "Error details & log (selectable — highlight and press Cmd+C):",
                            TextRole::Caption
                        )
                        .color(muted),
                        text_editor(detail_editor)
                            .font(ATKINSON_MONO_REGULAR)
                            .size(12.0)
                            .height(145)
                            .on_action(|a| {
                                Message::ReadOnlyEditorAction(EditorSlot::FailureDetail, a)
                            }),
                        role_text("Saved diagnostic error report file:", TextRole::Caption)
                            .color(muted),
                        text_editor(report_path_editor)
                            .font(ATKINSON_MONO_REGULAR)
                            .size(12.0)
                            .height(36)
                            .on_action(|a| {
                                Message::ReadOnlyEditorAction(EditorSlot::FailureReportPath, a)
                            }),
                        actions,
                    ]
                    .spacing(8),
                )
                .width(Fill)
                .padding(16)
                .style(self.appearance.card_style(Some(pal.danger)))
                .into()
            }
        };

        section.push(state_panel).into()
    }

    fn stage_pill<'a>(
        &self,
        label: &'static str,
        current: FlashStage,
        this_stage: FlashStage,
        pal: iced::theme::Palette,
    ) -> Element<'a, Message> {
        let rank = |s: FlashStage| match s {
            FlashStage::Preparing => 0,
            FlashStage::Unmounting => 1,
            FlashStage::Flashing => 2,
            FlashStage::Flushing => 3,
            FlashStage::Verifying => 4,
            FlashStage::Bundling => 5,
            FlashStage::Ejecting => 6,
            FlashStage::Done => 7,
            FlashStage::Failed => 8,
        };
        let color = if current == this_stage {
            pal.primary
        } else if rank(current) > rank(this_stage) && current != FlashStage::Failed {
            pal.success
        } else {
            self.appearance.muted_color()
        };
        container(role_text(label, TextRole::Caption).color(color))
            .padding([2, 8])
            .style(self.appearance.pill_style(color))
            .into()
    }
}

fn format_receipt_text(receipt: &FlashReceipt, logs: &[String]) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Target:            {} ({})\n",
        receipt.target_label, receipt.raw_node
    ));
    if let Some(st) = &receipt.started_at {
        s.push_str(&format!("Started:           {st}\n"));
    }
    if let Some(en) = &receipt.finished_at {
        s.push_str(&format!("Finished:          {en}\n"));
    }
    s.push_str(&format!(
        "Written:           {} in {:.1}s ({} avg write{})\n",
        format_bytes_binary(receipt.written_bytes),
        receipt.elapsed_secs,
        format_speed_mbps(receipt.avg_write_bps),
        receipt
            .avg_verify_bps
            .map(|b| format!(", {} avg verify", format_speed_mbps(b)))
            .unwrap_or_default()
    ));
    s.push_str(&format!(
        "Written SHA-256:   {}\n",
        receipt.written_raw_sha256
    ));
    if let Some(rb) = &receipt.readback_sha256 {
        s.push_str(&format!(
            "Read-back SHA-256: {} ({})\n",
            rb,
            if receipt.readback_verified {
                "BIT-EXACT MATCH"
            } else {
                "MISMATCH"
            }
        ));
    }
    if let Some(bundle) = &receipt.bundle_applied {
        s.push_str(&format!(
            "Bundle applied:    ui={} · profile={} · tools={} · logos=[{}] ({} QOI cached, {}) -> {}\n",
            bundle.ui,
            bundle.profile,
            bundle.tools_selected.len(),
            bundle.logos_bundled.join(", "),
            bundle.qoi_logos_cached,
            format_bytes_binary(bundle.logo_bytes_written),
            bundle.bundle_manifest_relpath
        ));
        if let Some(ssid) = &bundle.wifi_ssid {
            s.push_str(&format!("Wi-Fi provisioned: {ssid} -> EFI/SBM/wifi.json\n"));
        }
        if let Some(rem) = &bundle.remote {
            s.push_str(&format!(
                "Remote SSH + OTA:  {} (SSH keys={}, API/OTA=:{}) -> {}\n",
                rem.mdns_host, rem.ssh_key_count, rem.api_port, rem.config_relpath
            ));
        }
    }
    s.push_str(&format!(
        "Ejected:           {}\n",
        if receipt.ejected {
            "yes (safe to unplug)"
        } else {
            "no"
        }
    ));
    if !logs.is_empty() {
        s.push_str("\nLog:\n");
        s.push_str(&logs.join("\n"));
    }
    s
}

fn load_disks_task(cli: PathBuf) -> Task<Message> {
    Task::perform(
        async move { fetch_disks(&cli).map_err(|e| format!("{e:#}")) },
        Message::DisksLoaded,
    )
}

fn load_images_task(cli: PathBuf) -> Task<Message> {
    Task::perform(
        async move { fetch_images(&cli).map_err(|e| format!("{e:#}")) },
        Message::ImagesLoaded,
    )
}

fn load_catalog_task(cli: PathBuf) -> Task<Message> {
    Task::perform(
        async move {
            fetch_bundle_catalog(&cli)
                .map(Box::new)
                .map_err(|e| format!("{e:#}"))
        },
        Message::CatalogLoaded,
    )
}

fn default_local_uefi_efi_path() -> String {
    let candidates = [
        PathBuf::from("../sbm-uefi/artifacts/sbm-x86_64.efi"),
        PathBuf::from("sbm-uefi/artifacts/sbm-x86_64.efi"),
    ];
    for c in candidates {
        if c.is_file() {
            return std::fs::canonicalize(&c).unwrap_or(c).display().to_string();
        }
    }
    "sbm-uefi/artifacts/sbm-x86_64.efi".to_string()
}

fn load_host_ssh_keys_task(cli: PathBuf, ensure: bool) -> Task<Message> {
    Task::perform(
        async move { fetch_host_ssh_keys(&cli, ensure).map_err(|e| format!("{e:#}")) },
        Message::HostSshKeysLoaded,
    )
}

fn load_paired_sticks_task(cli: PathBuf) -> Task<Message> {
    Task::perform(
        async move { fetch_paired_sticks(&cli).map_err(|e| format!("{e:#}")) },
        Message::PairedSticksLoaded,
    )
}
