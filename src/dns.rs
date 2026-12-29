use std::{
    fs,
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    sync::Mutex,
    time::Instant,
};
use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};

/// DNS-сервер Manima из https://dns.manima.ru (обычный DNS, IPv4).
pub const SERVER: &str = "48.103.189.91";
/// Шаблон DoH из панели сервиса.
pub const DOH: &str = "https://dns.manima.ru/dns-query";
/// Обычный Google DNS без DoH/DoT — для кнопки «Отменить».
pub const GOOGLE: [&str; 2] = ["8.8.8.8", "8.8.4.4"];
const NO_WINDOW: u32 = 0x08000000;
static CACHE: Mutex<Option<(Instant, Vec<(String, String)>)>> = Mutex::new(None);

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

fn run_script(script: String) -> std::io::Result<()> {
    let file = tempfile::Builder::new()
        .prefix("gore-dns-")
        .suffix(".ps1")
        .tempfile()?;
    fs::write(file.path(), script)?;
    run_ps(file.path())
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

/// Проверяет фактические настройки Windows: на всех активных адаптерах
/// стоит единственный DNS Manima и DoH с ручным шаблоном, fallback выключен.
pub fn detected() -> bool {
    let list = cached_adapters();
    !list.is_empty()
        && list.iter().all(|(_, guid)| {
            let dns = effective_v4(guid);
            let servers: Vec<&str> = dns
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .collect();
            servers == [SERVER] && doh_matches(guid)
        })
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn doh_key(guid: &str, family: &str, ip: &str) -> String {
    format!(
        "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings\\{family}\\{ip}"
    )
}

/// Прописывает DNS Manima и DoH навсегда: ничего не восстанавливается при выходе.
pub fn apply() -> std::io::Result<()> {
    let list = adapters()?;
    if list.is_empty() {
        return Err(std::io::Error::other("Нет активных сетевых адаптеров"));
    }
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    for (name, guid) in list {
        s.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses @({}) -ErrorAction Stop\n",
            quote(&name),
            quote(SERVER)
        ));
        for ip in [SERVER, GOOGLE[0], GOOGLE[1]] {
            for family in ["Doh", "Doh6"] {
                s.push_str(&format!(
                    "$k = {}; if (Test-Path $k) {{ Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }}\n",
                    quote(&doh_key(&guid, family, ip))
                ));
            }
        }
        let key = doh_key(&guid, "Doh", SERVER);
        s.push_str(&format!("$k = {}\n", quote(&key)));
        s.push_str("New-Item -Path $k -Force -ErrorAction Stop | Out-Null\n");
        s.push_str(&format!(
            "Set-ItemProperty -Path $k -Name DohTemplate -Value {} -Type String -ErrorAction Stop\n",
            quote(DOH)
        ));
        s.push_str("Set-ItemProperty -Path $k -Name DohFlags -Value 2 -Type QWord -ErrorAction Stop\n");
    }
    s.push_str("Clear-DnsClientCache\n");
    run_script(s)
}

/// Ставит обычный Google DNS 8.8.8.8 и 8.8.4.4 и убирает DoH.
pub fn google() -> std::io::Result<()> {
    let list = adapters()?;
    if list.is_empty() {
        return Err(std::io::Error::other("Нет активных сетевых адаптеров"));
    }
    let mut s = String::from("$ErrorActionPreference='Stop'\n");
    for (name, guid) in list {
        s.push_str(&format!(
            "Set-DnsClientServerAddress -InterfaceAlias {} -ServerAddresses @({},{}) -ErrorAction Stop\n",
            quote(&name),
            quote(GOOGLE[0]),
            quote(GOOGLE[1])
        ));
        for ip in [SERVER, GOOGLE[0], GOOGLE[1]] {
            for family in ["Doh", "Doh6"] {
                s.push_str(&format!(
                    "$k = {}; if (Test-Path $k) {{ Remove-Item -Path $k -Recurse -Force -ErrorAction SilentlyContinue }}\n",
                    quote(&doh_key(&guid, family, ip))
                ));
            }
        }
    }
    s.push_str("Clear-DnsClientCache\n");
    run_script(s)
}

#[test]
fn detects_manima_dns() {
    println!("DNS detected on this machine: {}", detected());
}
