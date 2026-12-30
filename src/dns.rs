use std::{
    io,
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    sync::{Mutex, OnceLock},
    time::Instant,
};
use windows_sys::core::GUID;
use windows_sys::Win32::{
    Foundation::NO_ERROR,
    NetworkManagement::{
        IpHelper::{
            DNS_DOH_SERVER_SETTINGS, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS3,
            DNS_SERVER_PROPERTY, DNS_SERVER_PROPERTY_TYPES, DnsServerDohProperty, FreeMibTable,
            GetIfTable2, GetIpInterfaceEntry, MIB_IF_TABLE2, MIB_IPINTERFACE_ROW,
            DNS_DOH_SERVER_SETTINGS_ENABLE, DNS_INTERFACE_SETTINGS_VERSION3,
            DNS_SERVER_PROPERTY_VERSION1, DNS_SETTING_DOH, DNS_SETTING_NAMESERVER,
        },
        Ndis::IfOperStatusUp,
    },
    Networking::WinSock::AF_INET,
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};
use winreg::{
    enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE},
    RegKey,
};

/// DNS-сервер Manima из https://dns.manima.ru (обычный DNS, IPv4).
pub const SERVER: &str = "48.103.189.91";
/// Шаблон DoH из панели сервиса.
pub const DOH: &str = "https://dns.manima.ru/dns-query";
/// Обычный Google DNS без DoH/DoT — для кнопки «Отменить».
pub const GOOGLE: [&str; 2] = ["8.8.8.8", "8.8.4.4"];
const NO_WINDOW: u32 = 0x08000000;
static CACHE: Mutex<Option<(Instant, Vec<(String, GUID, u32)>)>> = Mutex::new(None);
static BUILD: OnceLock<u32> = OnceLock::new();
type DnsApi = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

fn dns_api() -> Option<DnsApi> {
    static API: OnceLock<Option<DnsApi>> = OnceLock::new();
    *API.get_or_init(|| unsafe {
        let name: Vec<u16> = "iphlpapi.dll\0".encode_utf16().collect();
        let lib = LoadLibraryW(name.as_ptr());
        if lib.is_null() {
            return None;
        }
        let proc = GetProcAddress(lib, b"SetInterfaceDnsSettings\0".as_ptr())?;
        Some(std::mem::transmute(proc))
    })
}

fn windows_build() -> u32 {
    *BUILD.get_or_init(|| {
        RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
            .ok()
            .and_then(|key| key.get_value::<String, _>("CurrentBuildNumber").ok())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0)
    })
}

/// DoH в настройках интерфейса появился в Windows 11 (сборка 19645+).
/// В Windows 10 его нет: API с флагом DoH отвечает 87.
fn doh_supported_for(build: u32) -> bool {
    build >= 19645
}
pub fn doh_supported() -> bool {
    doh_supported_for(windows_build())
}

fn guid_string(g: &GUID) -> String {
    let d = g.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

/// Активные физические адаптеры с включённым IPv4. Без PowerShell и CIM.
fn adapters() -> io::Result<Vec<(String, GUID, u32)>> {
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        let code = GetIfTable2(&mut table);
        if code != NO_ERROR || table.is_null() {
            return Err(win_error("Список сетевых адаптеров недоступен", code));
        }
        let rows = std::slice::from_raw_parts(
            (*table).Table.as_ptr(),
            (*table).NumEntries as usize,
        );
        let mut list = Vec::new();
        for row in rows {
            // Только физические (HardwareInterface), поднятые интерфейсы.
            if row.OperStatus != IfOperStatusUp
                || (row.InterfaceAndOperStatusFlags._bitfield & 1) == 0
            {
                continue;
            }
            let mut ip: MIB_IPINTERFACE_ROW = std::mem::zeroed();
            ip.InterfaceLuid = row.InterfaceLuid;
            ip.InterfaceIndex = row.InterfaceIndex;
            ip.Family = AF_INET;
            if GetIpInterfaceEntry(&mut ip) != NO_ERROR {
                continue;
            }
            let len = row.Alias.iter().position(|&c| c == 0).unwrap_or(row.Alias.len());
            let name = String::from_utf16_lossy(&row.Alias[..len]);
            if !name.is_empty() {
                list.push((name, row.InterfaceGuid, row.InterfaceIndex));
            }
        }
        FreeMibTable(table as *const std::ffi::c_void);
        Ok(list)
    }
}

fn cached_adapters() -> Vec<(String, GUID, u32)> {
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

fn doh_path(guid: &str, family: &str, ip: &str) -> String {
    format!(
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings\\{family}\\{ip}"
    )
}

fn doh_matches(guid: &str) -> bool {
    let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(doh_path(guid, "Doh", SERVER)) else {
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
        && list.iter().all(|(_, guid, _)| {
            let raw = guid_string(guid);
            let dns = effective_v4(&raw);
            let servers: Vec<&str> = dns
                .split(|c: char| c == ',' || c.is_whitespace())
                .filter(|s| !s.is_empty())
                .collect();
            servers == [SERVER] && (!doh_supported() || doh_matches(&raw))
        })
}

enum Doh<'a> {
    /// Не трогать DoH.
    Off,
    /// Явно очистить DoH на интерфейсе.
    Clear,
    /// Ручной шаблон DoH, fallback выключен.
    Manual(&'a str),
}

/// Напрямую через Windows API (netioapi): без PowerShell и CIM.
fn set_interface(guid: &GUID, servers: &str, doh: Doh<'_>) -> u32 {
    let mut names: Vec<u16> = servers.encode_utf16().chain(Some(0)).collect();
    let mut template: Vec<u16> = match doh {
        Doh::Manual(t) => t.encode_utf16().chain(Some(0)).collect(),
        _ => vec![],
    };
    let mut doh_settings = DNS_DOH_SERVER_SETTINGS {
        Template: if template.is_empty() {
            std::ptr::null_mut()
        } else {
            template.as_mut_ptr()
        },
        Flags: DNS_DOH_SERVER_SETTINGS_ENABLE as u64,
    };
    let mut property = DNS_SERVER_PROPERTY {
        Version: DNS_SERVER_PROPERTY_VERSION1,
        ServerIndex: 0,
        Type: DnsServerDohProperty,
        Property: DNS_SERVER_PROPERTY_TYPES {
            DohSettings: &mut doh_settings,
        },
    };
    let mut settings = DNS_INTERFACE_SETTINGS3::default();
    settings.Version = DNS_INTERFACE_SETTINGS_VERSION3;
    settings.NameServer = names.as_mut_ptr();
    settings.Flags = DNS_SETTING_NAMESERVER as u64;
    match doh {
        Doh::Off => {}
        Doh::Clear => {
            settings.Flags |= DNS_SETTING_DOH as u64;
            settings.cServerProperties = 0;
            settings.ServerProperties = std::ptr::null_mut();
        }
        Doh::Manual(_) => {
            settings.Flags |= DNS_SETTING_DOH as u64;
            settings.cServerProperties = 1;
            settings.ServerProperties = &mut property;
        }
    }
    match dns_api() {
        Some(api) => unsafe {
            api(
                *guid,
                &settings as *const DNS_INTERFACE_SETTINGS3 as *const DNS_INTERFACE_SETTINGS,
            )
        },
        None => 120, // ERROR_CALL_NOT_IMPLEMENTED
    }
}

fn win_error(action: &str, code: u32) -> io::Error {
    let reason = io::Error::from_raw_os_error(code as i32);
    io::Error::other(format!("{action}: {reason} (код {code})"))
}

/// Удаляет настройки DoH у интерфейса. `keep_server` оставляет запись Manima.
fn clear_doh(guid: &str, keep_server: bool) -> io::Result<()> {
    let base = format!(
        "SYSTEM\\CurrentControlSet\\Services\\Dnscache\\InterfaceSpecificParameters\\{guid}\\DohInterfaceSettings"
    );
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for family in ["Doh", "Doh6"] {
        let Ok(parent) = hklm.open_subkey_with_flags(format!("{base}\\{family}"), KEY_READ | KEY_WRITE)
        else {
            continue;
        };
        let names: Vec<String> = parent.enum_keys().filter_map(|k| k.ok()).collect();
        for name in names {
            if keep_server && family == "Doh" && name == SERVER {
                continue;
            }
            parent.delete_subkey_all(&name)?;
        }
    }
    Ok(())
}

fn write_doh(guid: &str) -> io::Result<()> {
    let key = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(doh_path(guid, "Doh", SERVER))?.0;
    key.set_value("DohTemplate", &DOH)?;
    key.set_value("DohFlags", &2u64)?;
    Ok(())
}

fn flush_cache() {
    let _ = Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn netsh_dns(index: u32, servers: &[&str]) -> io::Result<()> {
    let name = format!("name={index}");
    let run = |args: &[String]| -> io::Result<()> {
        let out = Command::new("netsh")
            .args(args)
            .creation_flags(NO_WINDOW)
            .stdin(Stdio::null())
            .output()?;
        if out.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "netsh завершился с кодом {:?}",
                out.status.code()
            )))
        }
    };
    run(&[
        "interface".into(),
        "ipv4".into(),
        "set".into(),
        "dnsservers".into(),
        name.clone(),
        "static".into(),
        servers[0].into(),
        "primary".into(),
    ])?;
    for (i, server) in servers.iter().enumerate().skip(1) {
        run(&[
            "interface".into(),
            "ipv4".into(),
            "add".into(),
            "dnsservers".into(),
            name.clone(),
            (*server).into(),
            format!("index={}", i + 1),
        ])?;
    }
    Ok(())
}

/// Прописывает DNS Manima и DoH навсегда: ничего не восстанавливается при выходе.
pub fn apply() -> io::Result<()> {
    let list = adapters()?;
    if list.is_empty() {
        return Err(io::Error::other("Нет активных сетевых адаптеров"));
    }
    let doh = doh_supported();
    for (_, guid, index) in list {
        let raw = guid_string(&guid);
        let code = set_interface(
            &guid,
            SERVER,
            if doh { Doh::Manual(DOH) } else { Doh::Off },
        );
        if code != NO_ERROR {
            if doh || !matches!(code, 50 | 87 | 120) {
                return Err(win_error("Ошибка Windows", code));
            }
            // Старая Windows 10: структура V3 не поддерживается — ставим DNS через netsh.
            netsh_dns(index, &[SERVER]).map_err(|e| {
                io::Error::other(format!(
                    "Win32 API вернул {code}, запасной netsh тоже не сработал: {e}"
                ))
            })?;
            continue;
        }
        if doh {
            clear_doh(&raw, true)
                .map_err(|e| io::Error::other(format!("Не удалось обновить DoH: {e}")))?;
            write_doh(&raw)
                .map_err(|e| io::Error::other(format!("Не удалось сохранить DoH: {e}")))?;
        }
    }
    flush_cache();
    Ok(())
}

/// Ставит обычный Google DNS 8.8.8.8 и 8.8.4.4 и убирает DoH.
pub fn google() -> io::Result<()> {
    let list = adapters()?;
    if list.is_empty() {
        return Err(io::Error::other("Нет активных сетевых адаптеров"));
    }
    for (_, guid, index) in list {
        let raw = guid_string(&guid);
        let servers = GOOGLE.join(",");
        let mut code = set_interface(
            &guid,
            &servers,
            if doh_supported() { Doh::Clear } else { Doh::Off },
        );
        if code != NO_ERROR {
            code = set_interface(&guid, &servers, Doh::Off);
        }
        if code != NO_ERROR {
            if !matches!(code, 50 | 87 | 120) {
                return Err(win_error("Ошибка Windows", code));
            }
            netsh_dns(index, &GOOGLE).map_err(|e| {
                io::Error::other(format!(
                    "Win32 API вернул {code}, запасной netsh тоже не сработал: {e}"
                ))
            })?;
            continue;
        }
        clear_doh(&raw, false).map_err(|e| io::Error::other(format!("Не удалось убрать DoH: {e}")))?;
    }
    flush_cache();
    Ok(())
}

#[test]
fn formats_interface_guid() {
    let g = GUID {
        data1: 0xF9911D1B,
        data2: 0xD169,
        data3: 0x475A,
        data4: [0x9B, 0x02, 0x39, 0x1F, 0x0B, 0x5B, 0x96, 0x67],
    };
    assert_eq!(guid_string(&g), "{F9911D1B-D169-475A-9B02-391F0B5B9667}");
}

#[test]
fn lists_physical_adapters() {
    let list = adapters().unwrap();
    assert!(!list.is_empty(), "на машине должен быть активный физический адаптер");
    println!("Adapters: {:?}", list.iter().map(|(n, g, i)| format!("{n} {} #{i}", guid_string(g))).collect::<Vec<_>>());
}

#[test]
fn detects_manima_dns() {
    println!("DNS detected on this machine: {}", detected());
}

#[test]
fn reports_windows_doh_support() {
    println!(
        "Windows build: {}, DoH: {}",
        windows_build(),
        doh_supported()
    );
    assert!(!doh_supported_for(19045), "Windows 10 22H2");
    assert!(!doh_supported_for(19041), "Windows 10 2004");
    assert!(doh_supported_for(22000), "Windows 11 21H2");
    assert!(doh_supported_for(26300), "Windows 11 25H2");
}
