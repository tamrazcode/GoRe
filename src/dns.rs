use crate::{diag, Res};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
};

/// DNS-сервер Manima из https://dns.manima.ru (обычный DNS, IPv4).
pub const SERVER: &str = "48.103.189.91";
const NO_WINDOW: u32 = 0x08000000;

#[derive(Serialize, Deserialize)]
struct Saved {
    name: String,
    v4: String,
    v6: String,
}

fn dir() -> PathBuf {
    crate::flow::path().with_file_name("dns")
}
fn journal() -> PathBuf {
    dir().join("restore.json")
}
fn restore_script() -> PathBuf {
    dir().join("restore.ps1")
}

fn run_ps(path: &Path) -> std::io::Result<()> {
    let out = Command::new("powershell.exe")
        .creation_flags(NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(path)
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    Ok(())
}

fn adapters() -> std::io::Result<Vec<(String, String)>> {
    let script = "$ErrorActionPreference='Stop'; Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { \"$($_.Name)|$($_.InterfaceGuid)\" }";
    let out = Command::new("powershell.exe")
        .creation_flags(NO_WINDOW)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other("Список сетевых адаптеров недоступен"));
    }
    let mut list = vec![];
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((name, guid)) = line.trim().split_once('|') {
            if !name.is_empty() && !guid.is_empty() {
                list.push((name.to_string(), guid.to_string()));
            }
        }
    }
    Ok(list)
}

/// Читает статический DNS из реестра. Пустая строка значит DHCP.
fn read_static(guid: &str, v6: bool) -> String {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let path = if v6 {
        format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\{guid}")
    } else {
        format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{guid}")
    };
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(path)
        .ok()
        .and_then(|k| k.get_value::<String, _>("NameServer").ok())
        .unwrap_or_default()
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn servers_expr(list: &str) -> String {
    let items: Vec<String> = list
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(quote)
        .collect();
    format!("@({})", items.join(","))
}

fn apply_script(saved: &[Saved]) -> String {
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    for a in saved {
        s.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses {} -ErrorAction Stop\n",
            quote(&a.name),
            servers_expr(SERVER)
        ));
    }
    s.push_str("Clear-DnsClientCache\n");
    s
}

fn restore_script_text(saved: &[Saved]) -> String {
    let mut s = String::from("$ErrorActionPreference='SilentlyContinue'\n");
    for a in saved {
        let both = format!("{} {}", a.v4, a.v6);
        if both.trim().is_empty() {
            s.push_str(&format!(
                "Set-DnsClientServerAddress -InterfaceAlias {} -ResetServerAddresses -ErrorAction SilentlyContinue\n",
                quote(&a.name)
            ));
        } else {
            s.push_str(&format!(
                "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses {} -ErrorAction SilentlyContinue\n",
                quote(&a.name),
                servers_expr(&both)
            ));
        }
    }
    s.push_str("Clear-DnsClientCache\n");
    s
}

fn setup() -> std::io::Result<()> {
    let dir = dir();
    fs::create_dir_all(&dir)?;
    let list = adapters()?;
    if list.is_empty() {
        return Err(std::io::Error::other("Нет активных сетевых адаптеров"));
    }
    let saved: Vec<Saved> = list
        .into_iter()
        .map(|(name, guid)| Saved {
            v4: read_static(&guid, false),
            v6: read_static(&guid, true),
            name,
        })
        .collect();
    fs::write(restore_script(), restore_script_text(&saved))?;
    let tmp = journal().with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec(&saved)?)?;
    fs::rename(&tmp, journal())?;
    let apply = dir.join("apply.ps1");
    fs::write(&apply, apply_script(&saved))?;
    let result = run_ps(&apply);
    let _ = fs::remove_file(&apply);
    if let Err(e) = result {
        let _ = fs::remove_file(journal());
        return Err(e);
    }
    Ok(())
}

/// Возвращает прежний DNS, если прошлый запуск GoRe не успел этого сделать.
pub fn recover_previous() {
    if restore_script().exists() {
        match run_ps(&restore_script()) {
            Ok(()) => diag::log("dnsRecovery", "restored"),
            Err(e) => diag::log("dnsRecovery", &format!("error {e}")),
        }
        let _ = fs::remove_file(restore_script());
        let _ = fs::remove_file(journal());
    }
}

pub fn watchdog(pid: u32) -> std::io::Result<()> {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    let parent = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
    if parent.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    struct Parent(windows_sys::Win32::Foundation::HANDLE);
    impl Drop for Parent {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
    let parent = Parent(parent);
    setup()?;
    diag::log("dns", "enabled");
    let result = (|| {
        writeln!(std::io::stdout(), "ready")?;
        std::io::stdout().flush()?;
        let (ready, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = std::io::stdin().read(&mut [0u8; 1]);
            let _ = ready.send(());
        });
        while unsafe { WaitForSingleObject(parent.0, 100) } == 258 {
            if !matches!(wait.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)) {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    let restored = run_ps(&restore_script());
    let _ = fs::remove_file(restore_script());
    let _ = fs::remove_file(journal());
    diag::log(
        "dns",
        if restored.is_ok() {
            "restored"
        } else {
            "restore failed"
        },
    );
    result.and(restored)
}

pub struct Guard(Child);
impl Guard {
    pub fn start() -> Res<Self> {
        let mut child = Command::new(std::env::current_exe().map_err(|_| "GoRe.exe недоступен")?)
            .arg("--dns-watch")
            .arg(std::process::id().to_string())
            .creation_flags(NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не удалось запустить смену DNS")?;
        let mut line = String::new();
        let ready = BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .is_ok()
            && line.trim() == "ready";
        let guard = Self(child);
        if ready {
            Ok(guard)
        } else {
            Err("Не удалось изменить DNS. Запустите GoRe от имени администратора.".into())
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}
