//! Windows Explorer Shell Integration (HKCU\Software\Classes - No Admin UAC required)
//! - Registers `.hzip` file association (double-click opens HZip Preview/Extract)
//! - Adds right-click context menus:
//!     * Any file   -> "HZip으로 압축 (.hzip)"
//!     * Any folder -> "HZip으로 압축 (.hzip)"
//!     * .hzip file -> "HZip으로 여기에 풀기" & "HZip으로 미리보기"

#[cfg(windows)]
pub fn is_registered() -> bool {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    hkcu.open_subkey(r"Software\Classes\.hzip").is_ok()
}

#[cfg(not(windows))]
pub fn is_registered() -> bool {
    false
}

#[cfg(windows)]
pub fn register_shell_integration() -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let exe = std::env::current_exe()
        .map_err(|e| format!("실행 파일 경로 확인 실패: {e}"))?;
    let exe_str = exe.to_string_lossy().to_string();

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);

    // 1. `.hzip` extension -> HZip.Archive ProgID
    let (ext_key, _) = hkcu
        .create_subkey(r"Software\Classes\.hzip")
        .map_err(|e| format!("레지스트리 등록 실패 (.hzip): {e}"))?;
    ext_key.set_value("", &"HZip.Archive").map_err(|e| e.to_string())?;

    let (prog_key, _) = hkcu
        .create_subkey(r"Software\Classes\HZip.Archive")
        .map_err(|e| format!("레지스트리 등록 실패 (ProgID): {e}"))?;
    prog_key
        .set_value("", &"HZip 계층적 압축 파일")
        .map_err(|e| e.to_string())?;

    // Default icon
    let (icon_key, _) = hkcu
        .create_subkey(r"Software\Classes\HZip.Archive\DefaultIcon")
        .map_err(|e| e.to_string())?;
    icon_key
        .set_value("", &format!("\"{exe_str}\",0"))
        .map_err(|e| e.to_string())?;

    // Double-click (.hzip) -> Open Preview in HZip GUI
    let (open_cmd, _) = hkcu
        .create_subkey(r"Software\Classes\HZip.Archive\shell\open\command")
        .map_err(|e| e.to_string())?;
    open_cmd
        .set_value("", &format!("\"{exe_str}\" \"%1\""))
        .map_err(|e| e.to_string())?;

    // Right-click (.hzip) -> "HZip으로 여기에 풀기"
    let (ext_here, _) = hkcu
        .create_subkey(r"Software\Classes\HZip.Archive\shell\HZipExtractHere")
        .map_err(|e| e.to_string())?;
    ext_here
        .set_value("", &"HZip으로 여기에 풀기")
        .map_err(|e| e.to_string())?;
    ext_here
        .set_value("Icon", &format!("\"{exe_str}\",0"))
        .map_err(|e| e.to_string())?;
    let (ext_here_cmd, _) = hkcu
        .create_subkey(r"Software\Classes\HZip.Archive\shell\HZipExtractHere\command")
        .map_err(|e| e.to_string())?;
    ext_here_cmd
        .set_value("", &format!("\"{exe_str}\" --extract-here \"%1\""))
        .map_err(|e| e.to_string())?;

    // 2. Right-click on any file -> "HZip으로 압축 (.hzip)"
    let (file_menu, _) = hkcu
        .create_subkey(r"Software\Classes\*\shell\HZipCompress")
        .map_err(|e| e.to_string())?;
    file_menu
        .set_value("", &"HZip으로 압축 (.hzip)")
        .map_err(|e| e.to_string())?;
    file_menu
        .set_value("Icon", &format!("\"{exe_str}\",0"))
        .map_err(|e| e.to_string())?;
    let (file_cmd, _) = hkcu
        .create_subkey(r"Software\Classes\*\shell\HZipCompress\command")
        .map_err(|e| e.to_string())?;
    file_cmd
        .set_value("", &format!("\"{exe_str}\" --compress-here \"%1\""))
        .map_err(|e| e.to_string())?;

    // 3. Right-click on any folder -> "HZip으로 압축 (.hzip)"
    let (dir_menu, _) = hkcu
        .create_subkey(r"Software\Classes\Directory\shell\HZipCompress")
        .map_err(|e| e.to_string())?;
    dir_menu
        .set_value("", &"HZip으로 압축 (.hzip)")
        .map_err(|e| e.to_string())?;
    dir_menu
        .set_value("Icon", &format!("\"{exe_str}\",0"))
        .map_err(|e| e.to_string())?;
    let (dir_cmd, _) = hkcu
        .create_subkey(r"Software\Classes\Directory\shell\HZipCompress\command")
        .map_err(|e| e.to_string())?;
    dir_cmd
        .set_value("", &format!("\"{exe_str}\" --compress-here \"%1\""))
        .map_err(|e| e.to_string())?;

    notify_explorer_refresh();
    Ok(())
}

#[cfg(windows)]
pub fn unregister_shell_integration() -> Result<(), String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let keys = [
        r"Software\Classes\.hzip",
        r"Software\Classes\HZip.Archive",
        r"Software\Classes\*\shell\HZipCompress",
        r"Software\Classes\Directory\shell\HZipCompress",
    ];
    for k in keys {
        let _ = hkcu.delete_subkey_all(k);
    }
    notify_explorer_refresh();
    Ok(())
}

#[cfg(windows)]
fn notify_explorer_refresh() {
    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(wEventId: i32, uFlags: u32, dwItem1: *const std::ffi::c_void, dwItem2: *const std::ffi::c_void);
    }
    unsafe {
        // SHCNE_ASSOCCHANGED = 0x08000000, SHCNF_IDLIST = 0x0000
        SHChangeNotify(0x08000000, 0x0000, std::ptr::null(), std::ptr::null());
    }
}

#[cfg(not(windows))]
pub fn register_shell_integration() -> Result<(), String> {
    Err("Windows 전용 기능입니다.".to_string())
}

#[cfg(not(windows))]
pub fn unregister_shell_integration() -> Result<(), String> {
    Err("Windows 전용 기능입니다.".to_string())
}
