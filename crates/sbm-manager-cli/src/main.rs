//! Standalone CLI binary (`sbm-manager-cli`) for Smart Boot Menu Manager.
//!
//! Usable directly from any terminal or script, and actuated by the native
//! `sbm-manager` Iced desktop UI via `--json` / `--json-events` / `--events-file`.

use anyhow::Result;
use clap::{Parser, Subcommand};
use sbm_manager_cli::bundle::{self, BundleSelection};
use sbm_manager_cli::flash::{EventSink, FlashOptions, run_flash};
use sbm_manager_cli::model::{FlashEvent, format_bytes_binary, format_bytes_decimal, short_sha256};
use sbm_manager_cli::remote::{
    self, DEFAULT_REMOTE_API_PORT, DEFAULT_REMOTE_HOSTNAME, RemoteProvisionSpec,
};
use sbm_manager_cli::report::{ErrorReportInput, write_error_report};
use sbm_manager_cli::wifi::{self, WifiProvisionSpec};
use sbm_manager_cli::{disks, images};
use std::path::PathBuf;
use std::process::ExitCode;

mod component;

#[derive(Debug, Parser)]
#[command(
    name = "sbm-manager-cli",
    version = concat!(env!("SBM_VERSION"), " (", env!("SBM_SOURCE_VERSION"), ")"),
    about = "Smart Boot Menu Manager CLI — fast verified USB flashing, modular bundling, Wi-Fi/SSH provisioning & LAN OTA"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Sign, deploy, and manage verified boot and recovery components.
    Component(component::ComponentCli),
    /// List safe external physical removable USB drives eligible for flashing.
    ListDisks {
        /// Output machine-readable JSON array of DiskInfo objects.
        #[arg(long)]
        json: bool,
    },
    /// Discover verified local SBM bootable images (.raw.zst / .raw).
    ListImages {
        /// Additional directories to scan for SBM images.
        #[arg(long = "search-dir")]
        search_dirs: Vec<PathBuf>,
        /// Include `.raw` files even when a matching `.raw.zst` exists alongside them.
        #[arg(long)]
        include_raw_duplicates: bool,
        /// Output machine-readable JSON array of ImageInfo objects.
        #[arg(long)]
        json: bool,
    },
    /// List available UI presets, profiles, recovery tools, optional modules, and hardware logos.
    ListBundleCatalog {
        /// Explicit path to `hardware-logos` directory containing `index.json`.
        #[arg(long)]
        logos_dir: Option<PathBuf>,
        /// Output machine-readable JSON BundleCatalog object.
        #[arg(long)]
        json: bool,
    },
    /// Detect the host Mac's currently connected / most recent Wi-Fi network.
    CurrentWifi {
        /// Also look up the network passphrase via macOS Keychain (prompts OS authorization).
        #[arg(long)]
        with_password: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect (or generate) the operator's SSH public keys used for headless remote recovery.
    HostSshKeys {
        /// Automatically create `~/.ssh/sbm_remote_ed25519` if no SSH key exists yet.
        #[arg(long)]
        ensure: bool,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// List locally paired SBM recovery sticks (saved during remote-enabled flashes).
    ListSticks {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect a single image file and its adjacent manifest/receipt metadata.
    InspectImage {
        /// Path to `.raw.zst` or `.raw` image.
        image: PathBuf,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Compute SHA-256 of an image file and verify against its manifest or sidecar.
    VerifyImage {
        /// Path to `.raw.zst` or `.raw` image.
        image: PathBuf,
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
    },
    /// Stream a verified SBM image directly to an external removable USB drive.
    Flash {
        /// Path to `.raw.zst` or `.raw` SBM boot image.
        #[arg(long)]
        image: PathBuf,
        /// Target external removable whole disk (e.g. `disk4` or `/dev/disk4`).
        #[arg(long)]
        disk: Option<String>,
        /// Optional regular file target for safe non-destructive simulation/testing.
        #[arg(long)]
        target_file: Option<PathBuf>,
        /// Required explicit acknowledgement that all existing data on `--disk` will be erased.
        #[arg(long)]
        yes_erase_target: bool,
        /// Override expected SHA-256 of compressed `.raw.zst` source.
        #[arg(long)]
        expected_sha256: Option<String>,
        /// Override expected SHA-256 of decompressed raw disk image.
        #[arg(long)]
        expected_raw_sha256: Option<String>,
        /// Skip post-write read-back SHA-256 verification (not recommended).
        #[arg(long)]
        no_verify: bool,
        /// Keep USB drive attached after flashing instead of safely ejecting.
        #[arg(long)]
        no_eject: bool,
        /// UEFI Boot Menu UI preset (`hardware-compact`, `hardware-detailed`, `schematic`, `storage`, `classic`, `custom`).
        #[arg(long, default_value = "hardware-compact")]
        ui: String,
        /// Developer path to a custom UEFI UI `.efi` binary copied to `EFI/SBM/ui/custom.efi`.
        #[arg(long)]
        custom_ui_efi: Option<PathBuf>,
        /// Profile preset ID written into `EFI/SBM/bundle.json` (default: `offline-full`).
        #[arg(long, default_value = "offline-full")]
        profile: String,
        /// Selected recovery tool / module IDs (repeatable).
        #[arg(long = "tool")]
        tools: Vec<String>,
        /// Selected hardware logo IDs from `hardware-logos/index.json` (repeatable).
        #[arg(long = "logo")]
        logos: Vec<String>,
        /// Bundle every logo present in `hardware-logos/index.json`.
        #[arg(long)]
        all_logos: bool,
        /// Explicit path to `hardware-logos` directory containing `index.json`.
        #[arg(long)]
        logos_dir: Option<PathBuf>,
        /// Default UEFI / Core UI theme (`dark`, `light`, `high-contrast-dark`, `high-contrast-light`).
        #[arg(long, default_value = "dark")]
        theme: String,
        /// Opt-in color tint for the UEFI menu and Recovery Linux. Off keeps those UIs black and white.
        #[arg(long)]
        color_tint: bool,
        /// Storage cache policy (`usb-only` or `ram-only`).
        #[arg(long, default_value = "usb-only")]
        cache_policy: String,
        /// Default boot behavior: `cloud` (10s cloud check -> fallback OS) or `local` (bypass cloud).
        #[arg(long, default_value = "cloud")]
        boot_mode: String,
        /// Cloud check timeout in seconds before booting fallback OS (default `10`).
        #[arg(long, default_value_t = 10)]
        cloud_timeout: u16,
        /// Local autoboot timer in seconds when `--boot-mode local` (default `5`).
        #[arg(long, default_value_t = 5)]
        local_timeout: u16,
        /// Optional Wi-Fi SSID to auto-connect on boot (`EFI/SBM/wifi.json`).
        #[arg(long)]
        wifi_ssid: Option<String>,
        /// Passphrase for `--wifi-ssid` (omit for open networks).
        #[arg(long, default_value = "")]
        wifi_passphrase: String,
        /// Mark `--wifi-ssid` as a hidden SSID.
        #[arg(long)]
        wifi_hidden: bool,
        /// Enable opt-in headless SSH + authenticated LAN OTA provisioning (`EFI/SBM/remote.json`).
        #[arg(long)]
        enable_remote: bool,
        /// mDNS hostname for remote recovery (default: `sbm-recovery` -> `sbm-recovery.local`).
        #[arg(long, default_value = DEFAULT_REMOTE_HOSTNAME)]
        remote_hostname: String,
        /// LAN Control & OTA API port (default: `7483`).
        #[arg(long, default_value_t = DEFAULT_REMOTE_API_PORT)]
        remote_api_port: u16,
        /// Authorized SSH public key(s) for headless recovery (repeatable; auto-uses/generates `~/.ssh/sbm_remote_ed25519.pub` when omitted).
        #[arg(long = "remote-ssh-pubkey")]
        remote_ssh_pubkeys: Vec<String>,
        /// Client private-key path to record in the local pairing for SSH.
        #[arg(long)]
        remote_ssh_identity_file: Option<PathBuf>,
        /// Disable OTA push endpoints while still enabling headless SSH remote access.
        #[arg(long)]
        no_ota: bool,
        /// Public trust export from `component trust-export` for a development image.
        #[arg(long, conflicts_with = "no_bundle")]
        dev_trust_json: Option<String>,
        /// Skip writing `EFI/SBM/bundle.json` and hardware logos onto the ESP.
        #[arg(long)]
        no_bundle: bool,
        /// Directory for writing diagnostic error reports when flashing fails.
        #[arg(long)]
        error_report_dir: Option<PathBuf>,
        /// Emit line-delimited JSON progress events to stdout.
        #[arg(long)]
        json_events: bool,
        /// Mirror line-delimited JSON progress events to a file (used by `sbm-manager` UI).
        #[arg(long)]
        events_file: Option<PathBuf>,
    },
    /// Authenticated `esp32-bios`-style LAN OTA updates to a running Recovery Linux stick.
    Ota {
        #[command(subcommand)]
        action: OtaCommand,
    },
    /// Headless SSH & structured diagnostics/control for a running Recovery Linux stick.
    Remote {
        #[command(subcommand)]
        action: RemoteCommand,
    },
}

#[derive(Debug, Subcommand)]
enum OtaCommand {
    /// Query live status, LAN IPs, version, and disks of a paired Recovery Linux host.
    Status {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Push a new `sbm-x86_64.efi` / `sbm-aarch64.efi` over LAN with SHA-256 & PE verification.
    PushUefi {
        /// Path to local `.efi` binary (e.g. `sbm-uefi/artifacts/sbm-x86_64.efi`).
        efi: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        /// Automatically reboot the target machine into the updated UEFI boot menu.
        #[arg(long)]
        reboot: bool,
        #[arg(long)]
        json: bool,
    },
    /// Push updated `EFI/SBM/bundle.json`, custom UI `.efi`, or `.qoi` logo over LAN.
    PushBundle {
        /// Path to local JSON, `.efi`, or `.qoi` file.
        file: PathBuf,
        /// Target slot: `bundle` (default), `custom-ui`, or `logo`.
        #[arg(long, default_value = "bundle")]
        target: String,
        /// Filename when `--target logo` (e.g. `amd-ryzen-9-7000.qoi`).
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        reboot: bool,
        #[arg(long)]
        json: bool,
    },
    /// Stream a new `sbm-core` UKI over LAN to Slot A with SHA-256 verification and manifest update.
    PushCore {
        /// Path to local `sbm-core-x86_64.efi` UKI file.
        uki: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        reboot: bool,
        #[arg(long)]
        json: bool,
    },
    /// Verify and stage a complete uncompressed x86_64 Recovery Linux USB image.
    StageFull {
        image: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Trial boot, activate, or roll back a staged full update by its SHA-256.
    Full {
        #[arg(value_parser = ["trial", "activate", "rollback"])]
        operation: String,
        sha256: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        reboot: bool,
        #[arg(long)]
        bitlocker_key_ready: bool,
    },
    /// Cleanly reboot a paired Recovery Linux host over LAN.
    Reboot {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum RemoteCommand {
    /// Print (or launch) the exact headless SSH command for a paired Recovery Linux host.
    Ssh {
        #[arg(long)]
        host: Option<String>,
        #[arg(long, default_value = "sbm")]
        user: String,
        /// Print the command instead of executing `ssh` interactively.
        #[arg(long)]
        print_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Open the built-in Recovery Linux browser remote screen (`http://<host>:7483/screen`).
    Screen {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        /// Print the authenticated URL instead of launching the browser.
        #[arg(long)]
        print_only: bool,
        #[arg(long)]
        json: bool,
    },
    /// Save the current Recovery Linux screen to a PNG file over LAN.
    Screenshot {
        /// Destination PNG. An existing file will be preserved.
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
    },
    /// Run read-only boot/partition diagnostics (`boot-audit`, `lsblk`, `efibootmgr`, `blkid`) over LAN.
    Diag {
        #[arg(long, default_value = "boot-audit")]
        check: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Send a raw `ClientRequest` JSON command to `sbm-cored` over LAN.
    Ctl {
        /// JSON string representing an `sbm_runtime::ipc::ClientRequest`.
        request_json: String,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List discovered UEFI OS boot targets, current SBM boot policy, and `efibootmgr -v`.
    BootTargets {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remotely select which OS to boot next (one-shot) or permanently (`--default`), with optional `--reboot`.
    BootNext {
        /// SBM target ID from `remote boot-targets` (omit if using `--boot-num`).
        #[arg(long)]
        target: Option<String>,
        /// Optional 4-hex-digit UEFI firmware BootXXXX entry for `efibootmgr --bootnext`.
        #[arg(long)]
        boot_num: Option<String>,
        /// Persist as the default OS in `EFI/SBM/policy.json` instead of a one-shot boot.
        #[arg(long)]
        default: bool,
        /// Immediately reboot into the selected OS.
        #[arg(long)]
        reboot: bool,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<u16>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Component(args) => args.run(),
        Command::ListDisks { json } => {
            let list = disks::list_removable_disks()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No external removable physical USB drives detected.");
            } else {
                for d in &list {
                    println!(
                        "{:<8} {:<28} {:>9}  [{}]  current: {}",
                        d.device_id,
                        d.display_name,
                        format_bytes_decimal(d.size_bytes),
                        d.connection_summary(),
                        d.current_contents_summary()
                    );
                }
            }
            Ok(())
        }
        Command::ListImages {
            search_dirs,
            include_raw_duplicates,
            json,
        } => {
            let list = images::discover_images(&search_dirs, include_raw_duplicates);
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else if list.is_empty() {
                println!("No local SBM images found.");
            } else {
                for img in &list {
                    let badge = if img.manifest_verified {
                        "verified-manifest"
                    } else {
                        "unverified"
                    };
                    let sha = img
                        .expected_file_sha256()
                        .map(short_sha256)
                        .unwrap_or_else(|| "no-sha256".to_string());
                    println!(
                        "{:<18} {:>10}  [{badge}]  {sha}  {}",
                        img.title(),
                        format_bytes_binary(img.file_size_bytes),
                        img.path.display()
                    );
                }
            }
            Ok(())
        }
        Command::ListBundleCatalog { logos_dir, json } => {
            let catalog = bundle::discover_bundle_catalog(logos_dir.as_deref());
            if json {
                println!("{}", serde_json::to_string_pretty(&catalog)?);
            } else {
                println!("Boot Menu UI Presets:");
                for u in &catalog.ui_presets {
                    println!("  {:<20} {}", u.id, u.label);
                }
                println!("\nProfiles:");
                for p in &catalog.profiles {
                    let status = if p.available_now { "active" } else { "roadmap" };
                    println!("  {:<16} [{}]  {}", p.id, status, p.label);
                }
                println!("\nRecovery Tools & Modules:");
                for t in &catalog.tools {
                    println!("  {:<24} {:>4} MiB  {}", t.id, t.approx_size_mib, t.label);
                }
                println!("\nHardware Logos ({} discovered):", catalog.logos.len());
                for l in &catalog.logos {
                    println!(
                        "  {:<22} {:<4} {:>6} B  {}x{}  {}",
                        l.id, l.category, l.bytes, l.width, l.height, l.label
                    );
                }
            }
            Ok(())
        }
        Command::CurrentWifi {
            with_password,
            json,
        } => {
            let detected = wifi::detect_current_wifi(with_password)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detected)?);
            } else {
                println!("Interface: {}", detected.interface);
                println!("SSID:      {}", detected.ssid);
                if detected.passphrase.is_some() {
                    println!("Password:  (retrieved from macOS Keychain)");
                }
                if let Some(note) = &detected.note {
                    println!("Note:      {note}");
                }
            }
            Ok(())
        }
        Command::HostSshKeys { ensure, json } => {
            let info = if ensure {
                remote::ensure_host_ssh_key()?
            } else {
                remote::detect_host_ssh_keys()
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else if info.public_keys.is_empty() {
                println!(
                    "No SSH public keys found in ~/.ssh. Run with `--ensure` to create `~/.ssh/sbm_remote_ed25519`."
                );
            } else {
                for p in &info.key_paths {
                    println!("Key: {}", p.display());
                }
            }
            Ok(())
        }
        Command::ListSticks { json } => {
            let sticks = remote::load_paired_sticks()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&sticks)?);
            } else if sticks.is_empty() {
                println!("No paired SBM sticks recorded yet.");
            } else {
                for s in &sticks {
                    println!(
                        "{:<24} api={}:{}  ssh={}  wifi={}",
                        s.mdns_host,
                        s.mdns_host,
                        s.api_port,
                        remote::build_ssh_command(
                            &s.mdns_host,
                            &s.ssh_user,
                            s.ssh_identity_file.as_deref()
                        ),
                        s.wifi_ssid.as_deref().unwrap_or("-")
                    );
                }
            }
            Ok(())
        }
        Command::InspectImage { image, json } => {
            let info = images::inspect_image(&image)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&info)?);
            } else {
                println!("Image:     {}", info.title());
                println!("Path:      {}", info.path.display());
                println!("File size: {}", format_bytes_binary(info.file_size_bytes));
                if let Some(raw) = info.uncompressed_size_bytes {
                    println!("Extracted: {}", format_bytes_binary(raw));
                }
                if let Some(sha) = info.expected_file_sha256() {
                    println!("SHA-256:   {sha}");
                }
            }
            Ok(())
        }
        Command::VerifyImage { image, json } => {
            let result = images::verify_image_file(&image)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("Image:   {}", result.image_path.display());
                println!("Size:    {}", format_bytes_binary(result.size_bytes));
                println!("SHA-256: {}", result.sha256);
                match result.matched {
                    Some(true) => println!("Status:  MATCH (verified against manifest/sidecar)"),
                    Some(false) => println!(
                        "Status:  MISMATCH (expected {})",
                        result.expected_sha256.as_deref().unwrap_or("unknown")
                    ),
                    None => println!("Status:  computed (no manifest/sidecar expected digest)"),
                }
            }
            if result.matched == Some(false) {
                anyhow::bail!("image SHA-256 mismatch");
            }
            Ok(())
        }
        Command::Flash {
            image,
            disk,
            target_file,
            yes_erase_target,
            expected_sha256,
            expected_raw_sha256,
            no_verify,
            no_eject,
            ui,
            custom_ui_efi,
            profile,
            tools,
            mut logos,
            all_logos,
            logos_dir,
            theme,
            color_tint,
            cache_policy,
            boot_mode,
            cloud_timeout,
            local_timeout,
            wifi_ssid,
            wifi_passphrase,
            wifi_hidden,
            enable_remote,
            remote_hostname,
            remote_api_port,
            remote_ssh_pubkeys,
            remote_ssh_identity_file,
            no_ota,
            no_bundle,
            dev_trust_json,
            error_report_dir,
            json_events,
            events_file,
        } => {
            let bundle_selection = if no_bundle {
                None
            } else {
                if all_logos {
                    let catalog = bundle::discover_bundle_catalog(logos_dir.as_deref());
                    logos = catalog.logos.into_iter().map(|l| l.id).collect();
                }
                let final_tools = if tools.is_empty() {
                    BundleSelection::default().tools
                } else {
                    tools
                };
                let wifi = wifi_ssid
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .map(|ssid| WifiProvisionSpec {
                        ssid,
                        passphrase: wifi_passphrase,
                        hidden: wifi_hidden,
                    });
                let remote = if enable_remote {
                    let key_info = remote::detect_host_ssh_keys();
                    Some(RemoteProvisionSpec {
                        hostname: remote_hostname,
                        api_port: remote_api_port,
                        ssh_enabled: true,
                        ssh_authorized_keys: remote_ssh_pubkeys,
                        ota_enabled: !no_ota,
                        ssh_identity_file: remote_ssh_identity_file
                            .or(key_info.recommended_identity_file),
                    })
                } else {
                    None
                };
                Some(BundleSelection {
                    ui,
                    custom_ui_efi,
                    profile,
                    tools: final_tools,
                    logos,
                    default_theme: theme,
                    color_tint,
                    cache_policy,
                    boot_mode,
                    cloud_timeout_seconds: cloud_timeout,
                    local_timeout_seconds: local_timeout,
                    logos_root: logos_dir,
                    wifi,
                    remote,
                })
            };

            let dev_trust = dev_trust_json
                .as_deref()
                .map(|json| sbm_verify::parse_trust_keys(json.as_bytes(), sbm_types::KeyScope::Dev))
                .transpose()?;
            let mut sink = EventSink::new(json_events, events_file.as_deref())?;
            let result = run_flash(
                FlashOptions {
                    image_path: image.clone(),
                    disk_id: disk.clone(),
                    target_file,
                    yes_erase_target,
                    expected_compressed_sha256: expected_sha256,
                    expected_raw_sha256,
                    verify_readback: !no_verify,
                    eject_after: !no_eject,
                    bundle: bundle_selection.clone(),
                    dev_trust,
                    bundle_out_dir: None,
                },
                &mut sink,
            );
            if let Err(ref err) = result {
                let err_msg = format!("{err:#}");
                let cmd_line = std::env::args().collect::<Vec<_>>().join(" ");
                let report_path = write_error_report(
                    error_report_dir.as_deref(),
                    &ErrorReportInput {
                        error_message: &err_msg,
                        stage: sink.last_stage().map(|s| s.label()),
                        command_line: Some(&cmd_line),
                        image_path: Some(&image),
                        target_disk: disk.as_deref(),
                        bundle: bundle_selection.as_ref(),
                        logs: sink.recorded_logs(),
                        stderr: None,
                    },
                )
                .ok();
                sink.emit(&FlashEvent::Error {
                    message: err_msg,
                    report_path,
                });
            }
            result.map(|_| ())
        }
        Command::Ota { action } => run_ota(action),
        Command::Remote { action } => run_remote(action),
    }
}

fn run_ota(action: OtaCommand) -> Result<()> {
    match action {
        OtaCommand::Status {
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::ota_status(&h, p, &tok)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            } else {
                println!("Target: {h}:{p} (HTTP {})", res.status);
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            }
            Ok(())
        }
        OtaCommand::PushUefi {
            efi,
            host,
            port,
            token,
            reboot,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::ota_push_uefi(&h, p, &tok, &efi, reboot)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            } else {
                println!(
                    "OTA UEFI pushed to {h}:{p}: {}",
                    serde_json::to_string_pretty(&res.body)?
                );
            }
            Ok(())
        }
        OtaCommand::PushBundle {
            file,
            target,
            name,
            host,
            port,
            token,
            reboot,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res =
                remote::ota_push_bundle(&h, p, &tok, &target, &file, name.as_deref(), reboot)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            } else {
                println!(
                    "OTA bundle pushed to {h}:{p}: {}",
                    serde_json::to_string_pretty(&res.body)?
                );
            }
            Ok(())
        }
        OtaCommand::PushCore {
            uki,
            host,
            port,
            token,
            reboot,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::ota_push_core(&h, p, &tok, &uki, reboot)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            } else {
                println!(
                    "OTA Core UKI pushed to {h}:{p}: {}",
                    serde_json::to_string_pretty(&res.body)?
                );
            }
            Ok(())
        }
        OtaCommand::StageFull {
            image,
            host,
            port,
            token,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let result = remote::ota_stage_full(&h, p, &tok, &image)?;
            println!("{}", serde_json::to_string_pretty(&result.body)?);
            Ok(())
        }
        OtaCommand::Full {
            operation,
            sha256,
            host,
            port,
            token,
            reboot,
            bitlocker_key_ready,
        } => {
            anyhow::ensure!(
                !reboot || operation != "activate",
                "--reboot applies to trial and rollback"
            );
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let result = remote::ota_full_control(
                &h,
                p,
                &tok,
                &operation,
                &sha256,
                reboot,
                bitlocker_key_ready,
            )?;
            println!("{}", serde_json::to_string_pretty(&result.body)?);
            Ok(())
        }
        OtaCommand::Reboot {
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::ota_reboot(&h, p, &tok)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res.body)?);
            } else {
                println!("Reboot requested on {h}:{p}");
            }
            Ok(())
        }
    }
}

fn run_remote(action: RemoteCommand) -> Result<()> {
    match action {
        RemoteCommand::Ssh {
            host,
            user,
            print_only,
            json,
        } => {
            let (h, _p, _tok, identity) =
                remote::resolve_target_stick(host.as_deref(), None, None)?;
            let cmd_str = remote::build_ssh_command(&h, &user, identity.as_deref());
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "host": h,
                        "user": user,
                        "identity_file": identity,
                        "command": cmd_str,
                    }))?
                );
                return Ok(());
            }
            if print_only {
                println!("{cmd_str}");
                return Ok(());
            }
            let mut cmd = std::process::Command::new("/usr/bin/ssh");
            if let Some(id) = identity {
                cmd.arg("-i").arg(id);
            }
            cmd.args([
                "-o",
                "StrictHostKeyChecking=accept-new",
                &format!("{user}@{h}"),
            ]);
            let status = cmd.status()?;
            if !status.success() {
                anyhow::bail!("ssh exited with {status}");
            }
            Ok(())
        }
        RemoteCommand::Screen {
            host,
            port,
            token,
            print_only,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let url = format!("http://{h}:{p}/screen?token={tok}");
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "host": h,
                        "port": p,
                        "url": url,
                    }))?
                );
                return Ok(());
            }
            if print_only {
                println!("{url}");
                return Ok(());
            }
            #[cfg(target_os = "macos")]
            let opener = ("/usr/bin/open", vec![url.as_str()]);
            #[cfg(not(target_os = "macos"))]
            let opener = ("xdg-open", vec![url.as_str()]);
            let status = std::process::Command::new(opener.0)
                .args(opener.1)
                .status()?;
            if !status.success() {
                anyhow::bail!("browser opener `{}` exited with {status}", opener.0);
            }
            println!("Opened Recovery Linux remote screen: http://{h}:{p}/screen");
            Ok(())
        }
        RemoteCommand::Screenshot {
            out,
            host,
            port,
            token,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            remote::save_screenshot(&h, p, &tok, &out)?;
            println!("Saved Recovery Linux screenshot to {}", out.display());
            Ok(())
        }
        RemoteCommand::Diag {
            check,
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::remote_diag(&h, p, &tok, &check)?;
            let _ = json;
            println!("{}", serde_json::to_string_pretty(&res.body)?);
            Ok(())
        }
        RemoteCommand::Ctl {
            request_json,
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::remote_ctl(&h, p, &tok, &request_json)?;
            let _ = json;
            println!("{}", serde_json::to_string_pretty(&res.body)?);
            Ok(())
        }
        RemoteCommand::BootTargets {
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::remote_boot_targets(&h, p, &tok)?;
            let _ = json;
            println!("{}", serde_json::to_string_pretty(&res.body)?);
            Ok(())
        }
        RemoteCommand::BootNext {
            target,
            boot_num,
            default,
            reboot,
            host,
            port,
            token,
            json,
        } => {
            let (h, p, tok, _) =
                remote::resolve_target_stick(host.as_deref(), port, token.as_deref())?;
            let res = remote::remote_boot_next(
                &h,
                p,
                &tok,
                target.as_deref(),
                boot_num.as_deref(),
                default,
                reboot,
            )?;
            let _ = json;
            println!("{}", serde_json::to_string_pretty(&res.body)?);
            Ok(())
        }
    }
}
