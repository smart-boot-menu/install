//! Opt-in headless SSH remote provisioning, paired stick store, and
//! `esp32-bios`-inspired authenticated LAN Control / Diagnostics / OTA client.
//!
//! Security model:
//! - Remote access is strictly opt-in (headless SSH + authenticated `:7483`
//!   Control & OTA API; zero LAN remote GUI).
//! - The USB ESP (`EFI/SBM/remote.json`) stores ONLY the SHA-256 digest of the
//!   random 256-bit API/OTA bearer token plus authorized Ed25519 SSH public keys.
//! - The raw bearer token is stored only locally on the operator's host machine
//!   in `~/Library/Application Support/SBM-Manager/sticks.json` (mode `0600`).

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DEFAULT_REMOTE_HOSTNAME: &str = "sbm-recovery";
pub const DEFAULT_REMOTE_API_PORT: u16 = 7483;

/// Provisioning options written into `EFI/SBM/remote.json` during flash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteProvisionSpec {
    pub hostname: String,
    pub api_port: u16,
    pub ssh_enabled: bool,
    pub ssh_authorized_keys: Vec<String>,
    pub ota_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity_file: Option<PathBuf>,
}

impl Default for RemoteProvisionSpec {
    fn default() -> Self {
        Self {
            hostname: DEFAULT_REMOTE_HOSTNAME.to_string(),
            api_port: DEFAULT_REMOTE_API_PORT,
            ssh_enabled: true,
            ssh_authorized_keys: Vec::new(),
            ota_enabled: true,
            ssh_identity_file: None,
        }
    }
}

/// Summary returned after writing `EFI/SBM/remote.json` and saving local stick pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteProvisionSummary {
    pub hostname: String,
    pub mdns_host: String,
    pub api_port: u16,
    pub ssh_enabled: bool,
    pub ssh_key_count: usize,
    pub ota_enabled: bool,
    pub config_relpath: String,
    pub paired_store_path: Option<PathBuf>,
}

/// Local operator record of a paired SBM recovery USB stick.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedStickRecord {
    pub hostname: String,
    pub mdns_host: String,
    pub api_port: u16,
    pub auth_token: String,
    pub auth_token_sha256: String,
    pub ssh_user: String,
    #[serde(default)]
    pub ssh_host_key_persistent: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_identity_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wifi_ssid: Option<String>,
    pub created_unix: u64,
}

/// Discovered host SSH key information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSshKeyInfo {
    pub public_keys: Vec<String>,
    pub key_paths: Vec<PathBuf>,
    pub recommended_identity_file: Option<PathBuf>,
}

/// Default path for the operator's local paired sticks registry.
pub fn sticks_store_path() -> Result<PathBuf> {
    if let Ok(override_path) = std::env::var("SBM_MANAGER_STICKS_FILE")
        && !override_path.trim().is_empty()
    {
        return Ok(PathBuf::from(override_path));
    }
    let home = std::env::var("HOME").context("HOME environment variable is not set")?;
    #[cfg(target_os = "macos")]
    {
        Ok(PathBuf::from(home)
            .join("Library")
            .join("Application Support")
            .join("SBM-Manager")
            .join("sticks.json"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(PathBuf::from(home)
            .join(".config")
            .join("sbm-manager")
            .join("sticks.json"))
    }
}

/// Load all locally paired SBM sticks (most recently flashed first).
pub fn load_paired_sticks() -> Result<Vec<PairedStickRecord>> {
    let path = sticks_store_path()?;
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&path)
        .with_context(|| format!("cannot read paired sticks store `{}`", path.display()))?;
    let mut records: Vec<PairedStickRecord> = serde_json::from_str(&text).unwrap_or_default();
    records.sort_by_key(|a| std::cmp::Reverse(a.created_unix));
    Ok(records)
}

/// Save or update a paired stick entry in `sticks.json` (mode `0600`).
pub fn save_paired_stick(record: PairedStickRecord) -> Result<PathBuf> {
    let path = sticks_store_path()?;
    save_paired_stick_at(&path, record)?;
    Ok(path)
}

fn save_paired_stick_at(path: &Path, mut record: PairedStickRecord) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut records: Vec<PairedStickRecord> = if path.try_exists()? {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        Vec::new()
    };
    record.ssh_host_key_persistent |= records
        .iter()
        .any(|old| old.hostname == record.hostname && old.ssh_host_key_persistent);
    records.retain(|r| r.hostname != record.hostname);
    records.insert(0, record);
    let json = serde_json::to_string_pretty(&records)?;
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    temp.write_all(json.as_bytes())?;
    inherit_owner(temp.path(), path.parent().unwrap_or(Path::new(".")))?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    Ok(())
}

/// Inspect `~/.ssh/*.pub` on the host machine.
pub fn detect_host_ssh_keys() -> HostSshKeyInfo {
    let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
        return HostSshKeyInfo {
            public_keys: Vec::new(),
            key_paths: Vec::new(),
            recommended_identity_file: None,
        };
    };
    let ssh_dir = home.join(".ssh");
    let candidates = [
        "sbm_remote_ed25519.pub",
        "id_ed25519.pub",
        "id_ecdsa.pub",
        "id_rsa.pub",
    ];
    let mut public_keys = Vec::new();
    let mut key_paths = Vec::new();
    let mut recommended_identity_file = None;

    for name in candidates {
        let pub_path = ssh_dir.join(name);
        if let Ok(text) = fs::read_to_string(&pub_path) {
            let line = text.trim();
            if is_valid_ssh_pubkey(line) {
                if recommended_identity_file.is_none() {
                    let priv_path = pub_path.with_extension("");
                    if priv_path.is_file() {
                        recommended_identity_file = Some(priv_path);
                    }
                }
                public_keys.push(line.to_string());
                key_paths.push(pub_path);
            }
        }
    }

    HostSshKeyInfo {
        public_keys,
        key_paths,
        recommended_identity_file,
    }
}

/// Ensure at least one Ed25519 SSH keypair exists on this Mac, generating a
/// dedicated `~/.ssh/sbm_remote_ed25519` key if none is present.
pub fn ensure_host_ssh_key() -> Result<HostSshKeyInfo> {
    let existing = detect_host_ssh_keys();
    if !existing.public_keys.is_empty() {
        return Ok(existing);
    }
    let home = std::env::var("HOME").context("HOME is not set")?;
    let ssh_dir = PathBuf::from(home).join(".ssh");
    fs::create_dir_all(&ssh_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ssh_dir, fs::Permissions::from_mode(0o700));
    }
    let priv_path = ssh_dir.join("sbm_remote_ed25519");
    let status = Command::new("/usr/bin/ssh-keygen")
        .args(["-t", "ed25519", "-N", "", "-C", "sbm-manager-remote", "-f"])
        .arg(&priv_path)
        .status()
        .context("failed to run ssh-keygen to create dedicated SBM SSH key")?;
    if !status.success() {
        bail!("ssh-keygen exited with {status}");
    }
    // When invoked under privilege elevation (sudo / osascript), restore ownership
    // of the generated keypair to the owner of $HOME so non-root `ssh` can read it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(home_meta) = fs::metadata(ssh_dir.parent().unwrap_or(&ssh_dir)) {
            let owner = format!("{}:{}", home_meta.uid(), home_meta.gid());
            let pub_path = ssh_dir.join("sbm_remote_ed25519.pub");
            let _ = Command::new("/usr/sbin/chown")
                .arg(&owner)
                .arg(&priv_path)
                .arg(&pub_path)
                .status();
        }
    }
    let info = detect_host_ssh_keys();
    if info.public_keys.is_empty() {
        bail!("ssh-keygen succeeded but public key could not be read");
    }
    Ok(info)
}

pub fn sanitize_hostname(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(48)
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        DEFAULT_REMOTE_HOSTNAME.to_string()
    } else {
        trimmed
    }
}

fn is_valid_ssh_pubkey(line: &str) -> bool {
    !line.contains('\n')
        && !line.contains('\r')
        && (line.starts_with("ssh-ed25519 ")
            || line.starts_with("ssh-rsa ")
            || line.starts_with("ecdsa-sha2-")
            || line.starts_with("sk-ssh-ed25519@openssh.com "))
}

fn generate_random_token_hex() -> Result<String> {
    let mut f = File::open("/dev/urandom").context("cannot open /dev/urandom")?;
    let mut bytes = [0u8; 32];
    f.read_exact(&mut bytes)
        .context("cannot read 256-bit entropy from /dev/urandom")?;
    Ok(hex::encode(bytes))
}

/// Restore the same per-pairing host identity when the operator reflashes a stick.
pub(crate) fn persistent_host_key(spec: &RemoteProvisionSpec) -> Result<Option<Vec<u8>>> {
    persistent_host_key_at(&sticks_store_path()?, spec)
}

fn persistent_host_key_at(store: &Path, spec: &RemoteProvisionSpec) -> Result<Option<Vec<u8>>> {
    if !spec.ssh_enabled {
        return Ok(None);
    }
    let dir = store.with_file_name("ssh-host-keys");
    fs::create_dir_all(&dir)?;
    inherit_owner(&dir, dir.parent().unwrap_or(Path::new(".")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let hostname = sanitize_hostname(&spec.hostname);
    let key = dir.join(&hostname);
    if !key.try_exists()? {
        if store.try_exists()? {
            let records: Vec<PairedStickRecord> = serde_json::from_slice(&fs::read(store)?)?;
            anyhow::ensure!(
                !records
                    .iter()
                    .any(|record| record.hostname == hostname && record.ssh_host_key_persistent),
                "The saved SSH host identity for {hostname} is missing. Restore its backup before reflashing."
            );
        }
        let stage = tempfile::tempdir_in(&dir)?;
        let temp = stage.path().join("ed25519");
        let status = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&temp)
            .status()?;
        anyhow::ensure!(status.success(), "Could not generate SSH host identity");
        inherit_owner(&temp, &dir)?;
        File::open(&temp)?.sync_all()?;
        match fs::hard_link(&temp, &key) {
            Ok(()) => File::open(&dir)?.sync_all()?,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    anyhow::ensure!(
        key.symlink_metadata()?.is_file(),
        "Invalid saved SSH host identity"
    );
    let public = Command::new("/usr/bin/ssh-keygen")
        .args(["-y", "-P", "", "-f"])
        .arg(&key)
        .output()?;
    anyhow::ensure!(
        public.status.success() && public.stdout.starts_with(b"ssh-ed25519 "),
        "Cannot validate saved ED25519 SSH host identity"
    );
    Ok(Some(fs::read(key)?))
}

fn inherit_owner(path: &Path, parent: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = fs::metadata(parent)?;
        let file = fs::symlink_metadata(path)?;
        anyhow::ensure!(
            !file.is_symlink(),
            "Refusing to change ownership of a symlink"
        );
        if file.uid() != owner.uid() || file.gid() != owner.gid() {
            std::os::unix::fs::chown(path, Some(owner.uid()), Some(owner.gid()))?;
        }
    }
    Ok(())
}

/// Write `EFI/SBM/remote.json` to the mounted ESP root and persist the paired
/// bearer token locally in `sticks.json` (never writing the raw token to USB).
pub fn write_remote_config_to_esp(
    esp_root: &Path,
    spec: &RemoteProvisionSpec,
    wifi_ssid: Option<&str>,
) -> Result<RemoteProvisionSummary> {
    write_remote_config_at(esp_root, spec, wifi_ssid, &sticks_store_path()?)
}

fn write_remote_config_at(
    esp_root: &Path,
    spec: &RemoteProvisionSpec,
    wifi_ssid: Option<&str>,
    store: &Path,
) -> Result<RemoteProvisionSummary> {
    let hostname = sanitize_hostname(&spec.hostname);
    let mdns_host = format!("{hostname}.local");
    let api_port = if spec.api_port == 0 {
        DEFAULT_REMOTE_API_PORT
    } else {
        spec.api_port
    };

    let mut keys: Vec<String> = spec
        .ssh_authorized_keys
        .iter()
        .map(|k| k.trim().to_string())
        .filter(|k| is_valid_ssh_pubkey(k))
        .collect();
    let mut identity_file = spec.ssh_identity_file.clone();

    if spec.ssh_enabled && keys.is_empty() {
        let info = ensure_host_ssh_key()?;
        keys = info.public_keys;
        if identity_file.is_none() {
            identity_file = info.recommended_identity_file;
        }
    }

    let raw_token = generate_random_token_hex()?;
    let token_sha256 = hex::encode(Sha256::digest(raw_token.as_bytes()));

    let sbm_dir = esp_root.join("EFI").join("SBM");
    fs::create_dir_all(&sbm_dir)?;
    let ssh_enabled = spec.ssh_enabled && !keys.is_empty();
    if ssh_enabled && let Some(key) = persistent_host_key_at(store, spec)? {
        let mut file = fs::OpenOptions::new();
        file.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        let target = sbm_dir.join("ssh_host_ed25519_key");
        match file.open(&target) {
            Ok(mut dest) => {
                dest.write_all(&key)?;
                dest.sync_all()?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                anyhow::ensure!(
                    fs::read(&target)? == key,
                    "The USB has a different SSH host identity"
                );
            }
            Err(err) => return Err(err.into()),
        }
    }
    let doc = serde_json::json!({
        "schema_version": "sbm.remote.v1",
        "lan_enabled": true,
        "hostname": hostname,
        "api_port": api_port,
        "auth_token_sha256": token_sha256,
        "ssh_enabled": ssh_enabled,
        "ssh_host_key_persistent": ssh_enabled,
        "ssh_authorized_keys": keys,
        "ota_enabled": spec.ota_enabled,
    });
    let dest = sbm_dir.join("remote.json");
    let mut f =
        fs::File::create(&dest).with_context(|| format!("cannot write `{}`", dest.display()))?;
    f.write_all(serde_json::to_string_pretty(&doc)?.as_bytes())?;
    f.sync_all()?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    save_paired_stick_at(
        store,
        PairedStickRecord {
            hostname: hostname.clone(),
            mdns_host: mdns_host.clone(),
            api_port,
            auth_token: raw_token,
            auth_token_sha256: token_sha256,
            ssh_user: "sbm".to_string(),
            ssh_host_key_persistent: ssh_enabled,
            ssh_identity_file: identity_file,
            wifi_ssid: wifi_ssid.map(ToOwned::to_owned),
            created_unix: now,
        },
    )?;

    Ok(RemoteProvisionSummary {
        hostname,
        mdns_host,
        api_port,
        ssh_enabled: spec.ssh_enabled && !keys.is_empty(),
        ssh_key_count: keys.len(),
        ota_enabled: spec.ota_enabled,
        config_relpath: "EFI/SBM/remote.json".to_string(),
        paired_store_path: Some(store.to_owned()),
    })
}

/// Resolve host, port, token, and SSH identity from explicit CLI args or the
/// latest paired stick in `sticks.json`.
pub fn resolve_target_stick(
    host_override: Option<&str>,
    port_override: Option<u16>,
    token_override: Option<&str>,
) -> Result<(String, u16, String, Option<PathBuf>)> {
    let sticks = load_paired_sticks().unwrap_or_default();
    let matched = if let Some(h) = host_override {
        sticks
            .iter()
            .find(|s| s.mdns_host == h || s.hostname == h)
            .or_else(|| sticks.first())
    } else {
        sticks.first()
    };

    let host = host_override
        .map(ToOwned::to_owned)
        .or_else(|| matched.map(|s| s.mdns_host.clone()))
        .unwrap_or_else(|| format!("{DEFAULT_REMOTE_HOSTNAME}.local"));
    let port = port_override
        .or_else(|| matched.map(|s| s.api_port))
        .unwrap_or(DEFAULT_REMOTE_API_PORT);
    let token = token_override
        .map(ToOwned::to_owned)
        .or_else(|| matched.map(|s| s.auth_token.clone()))
        .unwrap_or_default();
    let identity = matched.and_then(|s| s.ssh_identity_file.clone());
    Ok((host, port, token, identity))
}

/// Build an exact SSH command line for connecting to a paired SBM host.
pub fn build_ssh_command(host: &str, user: &str, identity: Option<&Path>) -> String {
    match identity {
        Some(id) => format!(
            "ssh -i {} -o StrictHostKeyChecking=accept-new {}@{}",
            id.display(),
            user,
            host
        ),
        None => format!("ssh -o StrictHostKeyChecking=accept-new {}@{}", user, host),
    }
}

/// HTTP response from the SBM Core LAN Control/OTA server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanApiResponse {
    pub status: u16,
    pub body: serde_json::Value,
}

#[allow(clippy::too_many_arguments)]
fn send_http_bytes(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<LanApiResponse> {
    let stream = send_http_request(
        host,
        port,
        method,
        path,
        token,
        content_type,
        extra_headers,
        body,
    )?;
    read_http_response(stream)
}

#[allow(clippy::too_many_arguments)]
fn send_http_request(
    host: &str,
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<TcpStream> {
    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr)
        .with_context(|| format!("cannot connect to Recovery Linux LAN API at `{addr}`"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = token
        && !tok.is_empty()
    {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes())?;
    if !body.is_empty() {
        stream.write_all(body)?;
    }
    stream.flush()?;
    Ok(stream)
}

/// Stream a large file (such as a Core UKI) to the LAN OTA server with
/// constant memory usage and an `X-SBM-SHA256` integrity header.
fn stream_http_file(
    host: &str,
    port: u16,
    path: &str,
    token: &str,
    file_path: &Path,
) -> Result<LanApiResponse> {
    let mut hasher = Sha256::new();
    let mut f =
        File::open(file_path).with_context(|| format!("cannot open `{}`", file_path.display()))?;
    let mut len: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        len += n as u64;
    }
    let sha256 = hex::encode(hasher.finalize());

    let addr = format!("{host}:{port}");
    let mut stream = TcpStream::connect(&addr)
        .with_context(|| format!("cannot connect to Recovery Linux LAN API at `{addr}`"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(180)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(180)));

    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nAuthorization: Bearer {token}\r\nX-SBM-SHA256: {sha256}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(header.as_bytes())?;

    let mut f2 = File::open(file_path)?;
    loop {
        let n = f2.read(&mut buf)?;
        if n == 0 {
            break;
        }
        stream.write_all(&buf[..n])?;
    }
    stream.flush()?;
    read_http_response(stream)
}

fn read_http_status(reader: &mut impl BufRead) -> Result<u16> {
    let mut status_line = String::new();
    reader.read_line(&mut status_line)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    Ok(status)
}

fn parse_api_response(status: u16, raw_body: &[u8]) -> Result<LanApiResponse> {
    let body = serde_json::from_slice(raw_body).unwrap_or_else(
        |_| serde_json::json!({ "raw": String::from_utf8_lossy(raw_body).to_string() }),
    );
    if status >= 400 {
        let msg = body
            .get("error")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("request rejected");
        bail!("SBM LAN API HTTP {status}: {msg}");
    }
    Ok(LanApiResponse { status, body })
}

fn read_http_response(stream: TcpStream) -> Result<LanApiResponse> {
    let mut reader = BufReader::new(stream);
    let status = read_http_status(&mut reader)?;
    let mut raw_body = Vec::new();
    reader.read_to_end(&mut raw_body)?;
    parse_api_response(status, &raw_body)
}

pub fn save_screenshot(host: &str, port: u16, token: &str, out: &Path) -> Result<()> {
    const MAX_FRAME_BYTES: u64 = 64 * 1024 * 1024;
    ensure!(
        !token.is_empty(),
        "Pair this Recovery Linux host before capturing its screen"
    );
    let stream = send_http_request(
        host,
        port,
        "GET",
        "/v1/screen/frame",
        Some(token),
        "application/octet-stream",
        &[],
        &[],
    )?;
    stream.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut response = BufReader::new(stream);
    let status = read_http_status(&mut response)?;
    let mut frame = Vec::new();
    response.take(MAX_FRAME_BYTES + 1).read_to_end(&mut frame)?;
    ensure!(
        frame.len() as u64 <= MAX_FRAME_BYTES,
        "Screenshot exceeds the maximum frame size"
    );
    if status != 200 {
        parse_api_response(status, &frame)?;
        bail!("Unexpected HTTP {status} for the Recovery Linux screen");
    }
    let mut decoder = qoi::Decoder::new(&frame)?.with_channels(qoi::Channels::Rgb);
    let (width, height) = (decoder.header().width, decoder.header().height);
    ensure!(
        width <= 7680 && height <= 4320,
        "Unsupported screenshot dimensions"
    );
    let pixels = decoder.decode_to_vec()?;
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    let mut png = png::Encoder::new(file.as_file_mut(), width, height);
    png.set_color(png::ColorType::Rgb);
    let mut writer = png.write_header()?;
    writer.write_image_data(&pixels)?;
    writer.finish()?;
    file.persist_noclobber(out)
        .with_context(|| format!("Could not save `{}`", out.display()))?;
    Ok(())
}

pub fn component_request(
    host: &str,
    port: u16,
    token: &str,
    action: Option<&str>,
    content_type: &str,
    body: &[u8],
) -> Result<LanApiResponse> {
    ensure!(
        !token.is_empty(),
        "A paired stick or LAN bearer token is required"
    );
    let (method, path) = match action {
        Some(action) => ("POST", format!("/v1/components/{action}")),
        None => ("GET", "/v1/components".to_owned()),
    };
    send_http_bytes(
        host,
        port,
        method,
        &path,
        Some(token),
        content_type,
        &[],
        body,
    )
}

pub fn ota_status(host: &str, port: u16, token: &str) -> Result<LanApiResponse> {
    if token.is_empty() {
        send_http_bytes(
            host,
            port,
            "GET",
            "/v1/health",
            None,
            "application/json",
            &[],
            &[],
        )
    } else {
        send_http_bytes(
            host,
            port,
            "GET",
            "/v1/status",
            Some(token),
            "application/json",
            &[],
            &[],
        )
    }
}

pub fn ota_push_uefi(
    host: &str,
    port: u16,
    token: &str,
    efi_path: &Path,
    reboot: bool,
) -> Result<LanApiResponse> {
    let path = if reboot {
        "/v1/ota/uefi?reboot=1"
    } else {
        "/v1/ota/uefi"
    };
    stream_http_file(host, port, path, token, efi_path)
}

pub fn ota_push_bundle(
    host: &str,
    port: u16,
    token: &str,
    target: &str,
    file_path: &Path,
    name: Option<&str>,
    reboot: bool,
) -> Result<LanApiResponse> {
    let mut query = format!("target={target}");
    if let Some(n) = name {
        query.push_str(&format!("&name={n}"));
    }
    if reboot {
        query.push_str("&reboot=1");
    }
    stream_http_file(
        host,
        port,
        &format!("/v1/ota/bundle?{query}"),
        token,
        file_path,
    )
}

pub fn ota_push_core(
    host: &str,
    port: u16,
    token: &str,
    uki_path: &Path,
    reboot: bool,
) -> Result<LanApiResponse> {
    let path = if reboot {
        "/v1/ota/core?reboot=1"
    } else {
        "/v1/ota/core"
    };
    stream_http_file(host, port, path, token, uki_path)
}

pub fn ota_stage_full(host: &str, port: u16, token: &str, image: &Path) -> Result<LanApiResponse> {
    if image.extension().and_then(|part| part.to_str()) != Some("raw") {
        bail!("Full OTA requires an uncompressed .raw USB image");
    }
    stream_http_file(host, port, "/v1/ota/full", token, image)
}

pub fn ota_full_control(
    host: &str,
    port: u16,
    token: &str,
    operation: &str,
    sha256: &str,
    reboot: bool,
    bitlocker_key_ready: bool,
) -> Result<LanApiResponse> {
    let request = serde_json::to_vec(&serde_json::json!({
        "operation": operation,
        "sha256": sha256,
        "bitlocker_ack": bitlocker_key_ready,
    }))?;
    let endpoint = if reboot {
        "/v1/ota/full/control?reboot=1"
    } else {
        "/v1/ota/full/control"
    };
    send_http_bytes(
        host,
        port,
        "POST",
        endpoint,
        Some(token),
        "application/json",
        &[],
        &request,
    )
}

pub fn ota_reboot(host: &str, port: u16, token: &str) -> Result<LanApiResponse> {
    send_http_bytes(
        host,
        port,
        "POST",
        "/v1/reboot",
        Some(token),
        "application/json",
        &[],
        b"{}",
    )
}

pub fn remote_diag(host: &str, port: u16, token: &str, check: &str) -> Result<LanApiResponse> {
    let payload = serde_json::to_vec(&serde_json::json!({ "check": check }))?;
    send_http_bytes(
        host,
        port,
        "POST",
        "/v1/diag",
        Some(token),
        "application/json",
        &[],
        &payload,
    )
}

pub fn remote_ctl(host: &str, port: u16, token: &str, json_body: &str) -> Result<LanApiResponse> {
    let _: serde_json::Value =
        serde_json::from_str(json_body).context("request body must be valid JSON")?;
    send_http_bytes(
        host,
        port,
        "POST",
        "/v1/ctl",
        Some(token),
        "application/json",
        &[],
        json_body.as_bytes(),
    )
}

pub fn remote_boot_targets(host: &str, port: u16, token: &str) -> Result<LanApiResponse> {
    send_http_bytes(
        host,
        port,
        "GET",
        "/v1/boot/targets",
        Some(token),
        "application/json",
        &[],
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
pub fn remote_boot_next(
    host: &str,
    port: u16,
    token: &str,
    target_id: Option<&str>,
    boot_num: Option<&str>,
    set_default: bool,
    reboot: bool,
) -> Result<LanApiResponse> {
    let payload = serde_json::to_vec(&serde_json::json!({
        "target_id": target_id,
        "boot_num": boot_num,
        "mode": if set_default { "default" } else { "one_shot" },
        "reboot": reboot,
    }))?;
    send_http_bytes(
        host,
        port,
        "POST",
        "/v1/boot/next",
        Some(token),
        "application/json",
        &[],
        &payload,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn remote_json_stores_only_token_sha256_never_raw_token() {
        let tmp = TempDir::new().expect("tmp");
        let sticks_file = tmp.path().join("sticks.json");
        let summary = {
            // Write to ESP using explicit SSH key so no ~/.ssh lookup is needed.
            let spec = RemoteProvisionSpec {
                hostname: "HP-Dev01".to_string(),
                api_port: 7483,
                ssh_enabled: true,
                ssh_authorized_keys: vec![
                    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test@host".to_string(),
                ],
                ota_enabled: true,
                ssh_identity_file: None,
            };
            // Directly test hostname sanitization & schema
            assert_eq!(sanitize_hostname(&spec.hostname), "hp-dev01");
            assert!(!sticks_file.exists());
            write_remote_config_at(tmp.path(), &spec, Some("ExampleNetwork"), &sticks_file)
                .expect("write")
        };
        assert_eq!(summary.mdns_host, "hp-dev01.local");
        let esp_text = fs::read_to_string(tmp.path().join("EFI/SBM/remote.json")).expect("read");
        assert!(esp_text.contains("auth_token_sha256"));
        assert!(!esp_text.contains("\"auth_token\""));
        assert!(!esp_text.contains("vnc"));
    }

    #[test]
    fn a_reflash_reuses_the_paired_host_identity_and_requires_its_backup() {
        let tmp = TempDir::new().expect("tempdir");
        let store = tmp.path().join("sticks.json");
        let spec = RemoteProvisionSpec {
            ssh_authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey test".into()],
            ..Default::default()
        };
        let first = tmp.path().join("first-flash");
        let second = tmp.path().join("second-flash");
        for esp in [&first, &second] {
            write_remote_config_at(esp, &spec, None, &store).expect("provision");
        }
        let path = "EFI/SBM/ssh_host_ed25519_key";
        assert!(
            fs::read(first.join(path)).expect("first key")
                == fs::read(second.join(path)).expect("second key")
        );
        fs::remove_file(tmp.path().join("ssh-host-keys/sbm-recovery")).expect("remove backup");
        assert!(persistent_host_key_at(&store, &spec).is_err());
    }
}
