//! Self-Updater via GitHub Releases API (uses Windows built-in curl.exe with CREATE_NO_WINDOW).
//! - Checks `https://api.github.com/repos/<owner>/<repo>/releases/latest`
//! - Compares SemVer against `CARGO_PKG_VERSION`
//! - Downloads `HZip.exe`, verifies PE header (`MZ`), swaps running executable safely, and restarts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Default GitHub repository (`owner/repo`) for releases.
/// Can be overridden via `%APPDATA%\HZip\update_repo.txt` or `HZIP_UPDATE_REPO` env var.
pub const DEFAULT_GITHUB_REPO: &str = "by-jsk/HZip";

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub struct UpdateInfo {
    pub latest_version: String,
    pub is_newer: bool,
    pub release_notes: String,
    pub download_url: Option<String>,
    pub html_url: String,
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

pub fn get_update_repo() -> String {
    if let Ok(env_repo) = std::env::var("HZIP_UPDATE_REPO") {
        let trimmed = env_repo.trim();
        if !trimmed.is_empty() && trimmed.contains('/') {
            return trimmed.to_string();
        }
    }
    if let Some(cfg) = config_repo_path() {
        if let Ok(content) = fs::read_to_string(cfg) {
            let trimmed = content.trim();
            if !trimmed.is_empty() && trimmed.contains('/') {
                return trimmed.to_string();
            }
        }
    }
    DEFAULT_GITHUB_REPO.to_string()
}

pub fn set_update_repo(repo: &str) -> Result<(), String> {
    let trimmed = repo.trim().trim_matches('/');
    if !trimmed.contains('/') {
        return Err("레포지토리 형식은 '소유자/레포명' 이어야 합니다 (예: user/HZip)".to_string());
    }
    let cfg = config_repo_path().ok_or("설정 경로를 확인할 수 없습니다")?;
    if let Some(parent) = cfg.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(cfg, trimmed).map_err(|e| e.to_string())
}

fn config_repo_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("HZip").join("update_repo.txt"))
}

/// Remove leftover `HZip.exe.old` created during a previous self-update.
pub fn cleanup_old_binary() {
    if let Ok(exe) = std::env::current_exe() {
        let old = exe.with_extension("exe.old");
        if old.exists() {
            let _ = fs::remove_file(old);
        }
    }
}

fn parse_semver(s: &str) -> (u64, u64, u64) {
    let clean = s.trim().trim_start_matches(['v', 'V']);
    let mut parts = clean.split('.').map(|p| {
        p.chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u64>()
            .unwrap_or(0)
    });
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

pub fn check_for_updates(repo: &str) -> Result<UpdateInfo, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let output = hidden_cmd("curl.exe")
        .args([
            "-fsSL",
            "--max-time",
            "15",
            "-H",
            "User-Agent: HZip-Updater",
            "-H",
            "Accept: application/vnd.github+json",
            &url,
        ])
        .output()
        .map_err(|e| format!("curl 실행 실패: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "업데이트 정보를 가져오지 못했습니다 ({repo}). 릴리즈가 아직 없거나 네트워크 오류입니다. {}",
            stderr.trim()
        ));
    }

    let release: GhRelease = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("릴리즈 정보 파싱 실패: {e}"))?;

    let latest_clean = release.tag_name.trim().trim_start_matches(['v', 'V']).to_string();
    let is_newer = parse_semver(&latest_clean) > parse_semver(CURRENT_VERSION);

    let download_url = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("HZip.exe"))
        .or_else(|| release.assets.iter().find(|a| a.name.to_ascii_lowercase().ends_with(".exe")))
        .map(|a| a.browser_download_url.clone());

    Ok(UpdateInfo {
        latest_version: latest_clean,
        is_newer,
        release_notes: release.body.unwrap_or_default(),
        download_url,
        html_url: release.html_url,
    })
}

/// Download the new `HZip.exe`, verify PE header, atomically swap with current binary, and restart.
pub fn download_and_install_update(download_url: &str) -> Result<(), String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("현재 실행 파일 경로 확인 실패: {e}"))?;
    let new_exe = current_exe.with_extension("exe.new");
    let old_exe = current_exe.with_extension("exe.old");

    let _ = fs::remove_file(&new_exe);

    let status = hidden_cmd("curl.exe")
        .args([
            "-fSL",
            "--max-time",
            "120",
            "-H",
            "User-Agent: HZip-Updater",
            "-o",
            &new_exe.to_string_lossy(),
            download_url,
        ])
        .status()
        .map_err(|e| format!("다운로드 실행 실패: {e}"))?;

    if !status.success() {
        let _ = fs::remove_file(&new_exe);
        return Err("새 버전 다운로드에 실패했습니다.".to_string());
    }

    // Verify downloaded file is a valid Windows PE executable ("MZ" header & > 500 KB)
    let bytes = fs::read(&new_exe).map_err(|e| format!("다운로드 파일 검증 실패: {e}"))?;
    if bytes.len() < 500_000 || &bytes[0..2] != b"MZ" {
        let _ = fs::remove_file(&new_exe);
        return Err("다운로드된 파일이 올바른 Windows 실행 파일이 아닙니다.".to_string());
    }

    // Swap running exe: Windows allows renaming a running exe!
    let _ = fs::remove_file(&old_exe);
    fs::rename(&current_exe, &old_exe)
        .map_err(|e| format!("기존 파일 백업 실패: {e}"))?;

    if let Err(e) = fs::rename(&new_exe, &current_exe) {
        // Rollback
        let _ = fs::rename(&old_exe, &current_exe);
        return Err(format!("새 버전 교체 실패: {e}"));
    }

    // Launch the updated executable and exit current process
    Command::new(&current_exe)
        .spawn()
        .map_err(|e| format!("업데이트된 HZip 재실행 실패: {e}"))?;

    std::process::exit(0);
}
