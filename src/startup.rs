use crate::{diag, store::Db, win, Res};
use std::ptr::{null, null_mut};
use windows_sys::Win32::{
    Foundation::*,
    System::{Registry::*, Threading::*},
    UI::Shell::ShellExecuteW,
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
fn exe() -> String {
    std::env::current_exe().unwrap().display().to_string()
}
pub fn enabled() -> bool {
    unsafe {
        let mut buf = [0u16; 2048];
        let mut len = 4096;
        RegGetValueW(
            HKEY_CURRENT_USER,
            wide(RUN).as_ptr(),
            wide("GoRe").as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        ) == 0
            && String::from_utf16_lossy(&buf)
                .trim_end_matches('\0')
                .eq_ignore_ascii_case(&format!("\"{}\" --login", exe()))
    }
}
pub fn login(on: bool) -> Res<()> {
    unsafe {
        let key = wide(RUN);
        let name = wide("GoRe");
        let cmd = wide(&format!("\"{}\" --login", exe()));
        let result = if on {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                name.as_ptr(),
                REG_SZ,
                cmd.as_ptr().cast(),
                (cmd.len() * 2) as u32,
            )
        } else {
            let mut h = null_mut();
            if RegOpenKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, KEY_SET_VALUE, &mut h) != 0 {
                return Err("Ошибка открытия автозагрузки".into());
            }
            let res = RegDeleteValueW(h, name.as_ptr());
            RegCloseKey(h);
            res
        };
        if result == 0 || (!on && result == ERROR_FILE_NOT_FOUND) {
            Ok(())
        } else {
            Err("Windows отклонила изменение автозапуска".into())
        }
    }
}
pub fn elevate(mode: &str) -> Res<()> {
    if !matches!(
        mode,
        "tun" | "warp" | "dns" | "dnsreset" | "admin" | "zap" | "startup"
    ) {
        return Err("Неверный режим".into());
    }
    let args = wide(&format!("--resume {mode} {}", std::process::id()));
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("runas").as_ptr(),
            wide(&exe()).as_ptr(),
            args.as_ptr(),
            null(),
            1,
        )
    };
    if result as isize <= 32 {
        return Err("Повышение прав отменено. Режим не изменён.".into());
    }
    Ok(())
}
pub fn resume() -> String {
    let args: Vec<_> = std::env::args().collect();
    if win::admin() && args.get(1).is_some_and(|s| s == "--resume") && args.len() == 4 {
        if let Ok(pid) = args[3].parse::<u32>() {
            unsafe {
                let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
                if !h.is_null() {
                    WaitForSingleObject(h, 8000);
                    CloseHandle(h);
                }
            }
        }
        return args[2].clone();
    }
    String::new()
}
pub fn boot() -> bool {
    let mode = resume();
    diag::log("launch", if win::admin() { "admin" } else { "user" });
    if let Ok(mut db) = Db::read() {
        if !win::admin()
            && (db.prefs.admin
                || db.prefs.zap
                || db.prefs.vpn && db.tun
                || db.prefs.warp && db.warp_tun)
            && !std::env::args().any(|a| a == "--normal")
        {
            if elevate("startup").is_ok() {
                return false;
            }
            diag::log("elevation", "declined");
        }
        if win::admin() && matches!(mode.as_str(), "tun" | "warp") {
            if mode == "tun" {
                db.tun = true
            } else {
                db.warp_tun = true
            }
            diag::result("restoreMode", &db.save());
        }
    }
    true
}
#[tauri::command]
pub fn processes() -> Res<Vec<String>> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return Err("Список процессов недоступен".into());
        }
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        let mut names = vec![];
        while ok != 0 {
            let name = String::from_utf16_lossy(&e.szExeFile)
                .trim_end_matches('\0')
                .to_string();
            if name.to_lowercase().ends_with(".exe") {
                names.push(name)
            }
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
        names.sort_by_key(|s| s.to_lowercase());
        names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        diag::log("processList", "ok");
        Ok(names)
    }
}
