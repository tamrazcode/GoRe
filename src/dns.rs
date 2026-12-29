use crate::{diag, Res};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Mutex,
    time::Instant,
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

/// DNS-сервер Manima из https://dns.manima.ru (обычный DNS, IPv4).
pub const SERVER: &str = "48.103.189.91";
/// Шаблон DoH из панели сервиса.
pub const DOH: &str = "https://dns.manima.ru/dns-query";
const NO_WINDOW: u32 = 0x08000000;
static CACHE: Mutex<Option<(Instant, Vec<(String, String)>)>> = Mutex::new(None);

#[derive(Serialize, Deserialize)]
struct Saved {
    name: String,
    guid: String,
    v4: String,
    v6: String,
    doh: bool,
    doh_file: String,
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
    let script = "$ErrorActionPreference='Stop'; Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' } | Where-Object { Get-NetIPInterface -InterfaceIndex $_.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue } | ForEach-Object { \"$($_.Name)|$($_.InterfaceGuid)\" }";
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

fn cached_adapters() -> Vec<(String, String)> {
    let mut cache = CACHE.lock().unwrap();
    if let Some((at, list)) = cache.as_ref() {
        if at.elapsed() < std::time::Duration::from_secs(15) {
            return list.clone();
        }
    }
    let list = adapters().unwrap_or_default();
    *cache = Some((Instant::now(), list.clone()));
    list
}

/// Текущий IPv4 DNS и DHCP, если статический не задан.
fn effective_v4(guid: &str) -> String {
    let path = format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{guid}");
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) else {
        return String::new();
    };
    let static_dns: String = key.get_value("NameServer").unwrap_or_default();
    if !static_dns.trim().is_empty() {
        return static_dns;
    }
    key.get_value("DhcpNameServer").unwrap_or_default()
}

fn has_doh(guid: &str) -> bool {
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(
            "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings"
        ))
        .is_ok()
}

fn doh_matches(guid: &str) -> bool {
    let path = format!(
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings\\Doh\\{SERVER}"
    );
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) else {
        return false;
    };
    let template: String = key.get_value("DohTemplate").unwrap_or_default();
    let flags: u64 = key.get_value("DohFlags").unwrap_or(0);
    template == DOH && flags == 2
}

/// Подключён ли DNS Manima сейчас, независимо от того, кто его прописал:
/// DNS-сервер на всех активных адаптерах и DoH с шаблоном Manima, fallback выключен.
pub fn detected() -> bool {
    let list = cached_adapters();
    !list.is_empty()
        && list.iter().all(|(_, guid)| {
            effective_v4(guid)
                .split(|c: char| c == ',' || c.is_whitespace())
                .any(|s| s == SERVER)
                && doh_matches(guid)
        })
}

/// Читает статический DNS из реестра. Пустая строка значит DHCP.
fn read_static(guid: &str, v6: bool) -> String {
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

fn export_doh(guid: &str, file: &Path) -> std::io::Result<()> {
    let out = Command::new("reg.exe")
        .creation_flags(NO_WINDOW)
        .args([
            "export",
            &format!(
                "HKLM\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings"
            ),
            &file.display().to_string(),
            "/y",
        ])
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(std::io::Error::other("Не удалось сохранить настройки DoH"));
    }
    Ok(())
}

fn apply_script(saved: &[Saved]) -> String {
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    for a in saved {
        s.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses {} -ErrorAction Stop\n",
            quote(&a.name),
            servers_expr(SERVER)
        ));
        let key = format!(
            "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{}\\DohInterfaceSettings\\Doh\\{SERVER}",
            a.guid
        );
        s.push_str(&format!("$k = {}\n", quote(&key)));
        s.push_str("New-Item -Path $k -Force -ErrorAction Stop | Out-Null\n");
        s.push_str(&format!(
            "Set-ItemProperty -Path $k -Name DohTemplate -Value {} -Type String -ErrorAction Stop\n",
            quote(DOH)
        ));
        s.push_str("Set-ItemProperty -Path $k -Name DohFlags -Value 2 -Type QWord -ErrorAction Stop\n");
    }
    s.push_str("Clear-DnsClientCache\n");
    s
}

fn restore_script_text(saved: &[Saved]) -> String {
    let mut s = String::from("$ErrorActionPreference='SilentlyContinue'\n");
    for a in saved {
        let key = format!(
            "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{}\\DohInterfaceSettings",
            a.guid
        );
        s.push_str(&format!("$k = {}\n", quote(&key)));
        s.push_str("if (Test-Path $k) { Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }\n");
        if a.doh && !a.doh_file.is_empty() {
            let file = dir().join(&a.doh_file);
            s.push_str(&format!(
                "& reg.exe import {} | Out-Null\n",
                quote(&file.display().to_string())
            ));
        }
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

fn cleanup() {
    let _ = fs::remove_file(restore_script());
    let _ = fs::remove_file(journal());
    if let Ok(list) = fs::read_dir(dir()) {
        for entry in list.flatten() {
            if entry.file_name().to_string_lossy().starts_with("doh-") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

fn setup() -> std::io::Result<()> {
    let dir = dir();
    fs::create_dir_all(&dir)?;
    let list = adapters()?;
    if list.is_empty() {
        return Err(std::io::Error::other("Нет активных сетевых адаптеров"));
    }
    let mut saved = Vec::new();
    for (i, (name, guid)) in list.into_iter().enumerate() {
        let doh = has_doh(&guid);
        let doh_file = if doh {
            let file = dir.join(format!("doh-{i}.reg"));
            export_doh(&guid, &file)?;
            file.file_name().unwrap().to_string_lossy().to_string()
        } else {
            String::new()
        };
        saved.push(Saved {
            v4: read_static(&guid, false),
            v6: read_static(&guid, true),
            name,
            guid,
            doh,
            doh_file,
        });
    }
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
        cleanup();
    }
}

/// Сбрасывает DNS на DHCP и убирает DoH-запись Manima на активных адаптерах.
/// Нужен, если DNS прописали вручную или GoRe не вёл журнал.
pub fn clear() -> std::io::Result<()> {
    let list = adapters()?;
    if list.is_empty() {
        return Err(std::io::Error::other("Нет активных сетевых адаптеров"));
    }
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    for (name, guid) in list {
        s.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ResetServerAddresses -ErrorAction Stop\n",
            quote(&name)
        ));
        for family in ["Doh", "Doh6"] {
            let key = format!(
                "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings\\{family}\\{SERVER}"
            );
            s.push_str(&format!(
                "$k = {}; if (Test-Path $k) {{ Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }}\n",
                quote(&key)
            ));
        }
    }
    s.push_str("Clear-DnsClientCache\n");
    let file = tempfile::Builder::new()
        .prefix("gore-dns-")
        .suffix(".ps1")
        .tempfile()?;
    fs::write(file.path(), s)?;
    run_ps(file.path())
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
    cleanup();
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

#[test]
fn detects_manima_dns() {
    println!("DNS detected on this machine: {}", detected());
}
