use crate::{flow, store::Db, win, Res};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    ptr::{null, null_mut},
    time::{SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{System::Registry::*, UI::Shell::ShellExecuteW};

const NO_WINDOW: u32 = 0x08000000;
const IPSET_STUB: &str = "203.0.113.113/32";
const IPSET_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/ipset-service.txt";
const HOSTS_URL: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/refs/heads/main/.service/hosts";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn ipset_status(dir: &Path) -> &'static str {
    let Ok(text) = fs::read_to_string(dir.join("lists").join("ipset-all.txt")) else {
        return "any";
    };
    if text.lines().count() == 0 {
        "any"
    } else if text.contains(IPSET_STUB) {
        "none"
    } else {
        "loaded"
    }
}

fn fake_info(dir: &Path) -> Value {
    let bin = dir.join("bin");
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(&bin) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".bin") && !lower.starts_with("active_") && entry.path().is_file() {
                files.push(name);
            }
        }
    }
    files.sort_by_key(|s| s.to_ascii_lowercase());
    let hash_of = |name: &str| {
        fs::read(bin.join(name))
            .ok()
            .map(|bytes| format!("{:x}", Sha256::digest(&bytes)))
    };
    let discord_hash = hash_of("ACTIVE_DISCORD_UDP.bin");
    let game_hash = hash_of("ACTIVE_GAME_UDP.bin");
    let mut discord = "(not found)".to_string();
    let mut game = "(not found)".to_string();
    for name in &files {
        let Some(hash) = hash_of(name) else {
            continue;
        };
        if discord_hash.as_deref() == Some(hash.as_str()) {
            discord = name.clone();
        }
        if game_hash.as_deref() == Some(hash.as_str()) {
            game = name.clone();
        }
    }
    json!({"discord":discord,"game":game,"files":files})
}

pub fn settings() -> Value {
    let dir = flow::path();
    let (mode, tcp, udp) = flow::game_filter_status(&dir);
    json!({
        "game": {"mode": mode, "tcp": tcp, "udp": udp},
        "ipset": ipset_status(&dir),
        "autoUpdate": dir.join("utils").join("check_updates.enabled").is_file(),
        "youtubeWs": flow::youtube_ws_status(&dir),
        "fakes": fake_info(&dir),
        "strategyInstalled": win::service_strategy(),
    })
}

fn io_err() -> String {
    "Не удалось изменить файлы Flowseal".into()
}

fn apply_running() -> Res<String> {
    let sc = win::service("").unwrap_or(0);
    if !(sc == 4 && win::service_ours()) {
        return Ok(String::new());
    }
    if !win::admin() {
        return Ok(
            " Настройка применится после перезапуска службы zapret от администратора.".into(),
        );
    }
    let mut d = Db::read()?;
    d.folder = flow::path().display().to_string();
    if d.strategy.is_empty() || !win::strategies(&d.folder).contains(&d.strategy) {
        return Ok(" Настройка применится после выбора и запуска стратегии.".into());
    }
    win::stop_wait()?;
    for _ in 0..50 {
        if !win::external() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if win::external() {
        return Err(
            "Настройка сохранена, но процесс winws2 ещё завершается. Перезапустите службу вручную."
                .into(),
        );
    }
    if let Err(e) = win::start_zap_service(&d, &d.strategy) {
        return Err(format!(
            "Настройка сохранена, но служба zapret не перезапустилась: {e}"
        ));
    }
    Ok(" Служба zapret перезапущена, настройка применена.".into())
}

fn toggle_ipset(dir: &Path) -> Res<&'static str> {
    let list = dir.join("lists").join("ipset-all.txt");
    let backup = dir.join("lists").join("ipset-all.txt.backup");
    match ipset_status(dir) {
        "loaded" => {
            if backup.exists() {
                fs::remove_file(&backup).map_err(|_| io_err())?;
            }
            fs::rename(&list, &backup).map_err(|_| io_err())?;
            fs::write(&list, format!("{IPSET_STUB}\r\n")).map_err(|_| io_err())?;
            Ok("none")
        }
        "none" => {
            fs::write(&list, "").map_err(|_| io_err())?;
            Ok("any")
        }
        _ => {
            if !backup.exists() {
                return Err(
                    "Нет резервной копии ipset-all.txt.backup. Сначала обновите список IPSet."
                        .into(),
                );
            }
            if list.exists() {
                fs::remove_file(&list).map_err(|_| io_err())?;
            }
            fs::rename(&backup, &list).map_err(|_| io_err())?;
            Ok("loaded")
        }
    }
}

async fn fetch_text(url: &str, max: usize) -> Res<String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(format!("GoRe/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| "Ошибка HTTPS")?;
    let mut response = client
        .get(url)
        .header("Cache-Control", "no-cache")
        .send()
        .await
        .map_err(|_| "Не удалось связаться с GitHub. Проверьте сеть.")?
        .error_for_status()
        .map_err(|_| "GitHub вернул ошибку")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "Загрузка прервана")?
    {
        if bytes.len() + chunk.len() > max {
            return Err("Ответ GitHub слишком большой".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| "Некорректный ответ GitHub".into())
}

async fn update_ipset(dir: &Path) -> Res<String> {
    let previous = ipset_status(dir);
    let text = fetch_text(IPSET_URL, 4 * 1024 * 1024).await?;
    if text.trim().is_empty() {
        return Err("Пустой список IPSet".into());
    }
    let list = dir.join("lists").join("ipset-all.txt");
    let tmp = dir.join("lists").join("ipset-all.tmp");
    fs::create_dir_all(dir.join("lists")).map_err(|_| io_err())?;
    fs::write(&tmp, text).map_err(|_| io_err())?;
    if list.exists() {
        fs::remove_file(&list).map_err(|_| io_err())?;
    }
    fs::rename(&tmp, &list).map_err(|_| io_err())?;
    let suffix = apply_running()?;
    if previous != "loaded" {
        Ok(format!(
            "Список IPSet обновлён. IPSet Filter переключён с {previous} на loaded.{suffix}"
        ))
    } else {
        Ok(format!("Список IPSet обновлён.{suffix}"))
    }
}

async fn update_hosts(dir: &Path) -> Res<String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let text = fetch_text(&format!("{HOSTS_URL}?t={ts}"), 2 * 1024 * 1024).await?;
    let temp = std::env::temp_dir().join("zapret_hosts.txt");
    fs::write(&temp, &text).map_err(|_| "Не удалось сохранить скачанный hosts")?;
    let sysroot = std::env::var_os("SystemRoot").ok_or("Нет системного каталога")?;
    let hosts = PathBuf::from(sysroot).join(r"System32\drivers\etc\hosts");
    let hosts_text = fs::read_to_string(&hosts).unwrap_or_default();
    let lines: Vec<&str> = text
        .lines()
        .map(|line| line.trim_end_matches('\r'))
        .filter(|line| !line.is_empty())
        .collect();
    let first = *lines.first().unwrap_or(&"");
    let last = *lines.last().unwrap_or(&first);
    let up_to_date = !first.is_empty() && hosts_text.contains(first) && hosts_text.contains(last);
    if up_to_date {
        let _ = fs::remove_file(&temp);
        return Ok("Файл hosts актуален.".into());
    }
    let _ = Command::new("notepad.exe").arg(&temp).spawn();
    let _ = Command::new("explorer.exe")
        .arg(format!("/select,{}", hosts.display()))
        .spawn();
    let _ = dir;
    Ok("Файл hosts требует обновления: открыты скачанный файл в Блокноте и папка системного hosts. Скопируйте содержимое вручную.".into())
}

fn replace_fake(dir: &Path, kind: &str, file: &str) -> Res<String> {
    if file.is_empty() || file.contains(['/', '\\']) || file.contains("..") {
        return Err("Неверный файл фейка".into());
    }
    let allowed = fake_info(dir);
    if !allowed["files"]
        .as_array()
        .is_some_and(|files| files.iter().any(|f| f.as_str() == Some(file)))
    {
        return Err("Файл фейка не найден".into());
    }
    let target = match kind {
        "1" | "discord" => "ACTIVE_DISCORD_UDP.bin",
        "2" | "game" => "ACTIVE_GAME_UDP.bin",
        _ => return Err("Неверный тип фейка".into()),
    };
    fs::copy(dir.join("bin").join(file), dir.join("bin").join(target))
        .map_err(|_| "Не удалось заменить активный фейк")?;
    let suffix = apply_running()?;
    Ok(format!(
        "Активный фейк {target} заменён файлом {file}.{suffix}"
    ))
}

fn toggle_check_updates(dir: &Path) -> Res<String> {
    let path = dir.join("utils").join("check_updates.enabled");
    if path.exists() {
        fs::remove_file(&path).map_err(|_| io_err())?;
        Ok("Auto-Update Check отключён.".into())
    } else {
        fs::create_dir_all(path.parent().unwrap()).map_err(|_| io_err())?;
        fs::write(&path, "ENABLED\r\n").map_err(|_| io_err())?;
        Ok("Auto-Update Check включён. GoRe будет проверять обновления Flowseal на вкладке Zapret.".into())
    }
}

fn reg_str(root: HKEY, sub: &str, name: &str) -> Option<String> {
    unsafe {
        let mut buffer = [0u16; 512];
        let mut len = (buffer.len() * 2) as u32;
        if RegGetValueW(
            root,
            wide(sub).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_SZ,
            null_mut(),
            buffer.as_mut_ptr().cast(),
            &mut len,
        ) != 0
        {
            return None;
        }
        let chars = (len as usize / 2).saturating_sub(1).min(buffer.len());
        Some(String::from_utf16_lossy(&buffer[..chars]))
    }
}

fn reg_dword(root: HKEY, sub: &str, name: &str) -> Option<u32> {
    unsafe {
        let mut value = 0u32;
        let mut len = 4u32;
        if RegGetValueW(
            root,
            wide(sub).as_ptr(),
            wide(name).as_ptr(),
            RRF_RT_REG_DWORD,
            null_mut(),
            (&mut value as *mut u32).cast(),
            &mut len,
        ) == 0
        {
            Some(value)
        } else {
            None
        }
    }
}

fn subkeys(root: HKEY, sub: &str) -> Vec<String> {
    let mut names = Vec::new();
    unsafe {
        let mut key: HKEY = null_mut();
        if RegOpenKeyExW(root, wide(sub).as_ptr(), 0, KEY_READ, &mut key) != 0 {
            return names;
        }
        let mut index = 0u32;
        loop {
            let mut buffer = [0u16; 256];
            let mut len = buffer.len() as u32;
            let err = RegEnumKeyExW(
                key,
                index,
                buffer.as_mut_ptr(),
                &mut len,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            );
            if err != 0 {
                break;
            }
            names.push(String::from_utf16_lossy(&buffer[..len as usize]));
            index += 1;
        }
        RegCloseKey(key);
    }
    names
}

fn run_hidden(program: &str, args: &[&str]) -> Option<String> {
    Command::new(program)
        .args(args)
        .creation_flags(NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

fn timestamps_enabled() -> Option<bool> {
    let out = run_hidden(
        "cmd.exe",
        &["/c", "chcp 65001>nul & netsh interface tcp show global"],
    )?;
    let line = out
        .lines()
        .find(|l| l.to_ascii_lowercase().contains("timestamps"))?;
    let line = line.to_ascii_lowercase();
    Some(
        line.contains("enabled")
            || (line.contains("включ") && !line.contains("выключ") && !line.contains("отключ")),
    )
}

fn add_line(lines: &mut Vec<Value>, level: &str, text: impl Into<String>) {
    lines.push(json!({"level": level, "text": text.into()}));
}

fn diagnostics(dir: &Path) -> (Vec<Value>, Vec<String>) {
    let mut lines = Vec::new();
    let services = win::service_names_lower();
    let procs = win::processes_lower();
    let state_word = |state: Option<u32>| match state {
        Some(1) => "остановлена",
        Some(2) => "запускается",
        Some(3) => "останавливается",
        Some(4) => "работает",
        _ => "не установлена",
    };
    add_line(
        &mut lines,
        "info",
        format!("Папка Zapret: {}", dir.display()),
    );
    add_line(
        &mut lines,
        "info",
        format!(
            "Служба zapret: {}",
            state_word(win::service_state_named("zapret"))
        ),
    );
    if win::service_state_named("BFE") == Some(4) {
        add_line(&mut lines, "ok", "Base Filtering Engine работает.");
    } else {
        add_line(
            &mut lines,
            "err",
            "Base Filtering Engine не запущена — она нужна для работы zapret.",
        );
    }
    let proxy_on = reg_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        "ProxyEnable",
    ) == Some(1);
    if proxy_on {
        let server = reg_str(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            "ProxyServer",
        )
        .unwrap_or_default();
        add_line(
            &mut lines,
            "warn",
            format!("Системный прокси включён: {server}. Убедитесь, что он корректен."),
        );
    } else {
        add_line(&mut lines, "ok", "Системный прокси не включён.");
    }
    match timestamps_enabled() {
        Some(true) => add_line(&mut lines, "ok", "TCP timestamps включены."),
        Some(false) => {
            let _ = run_hidden(
                "cmd.exe",
                &[
                    "/c",
                    "chcp 65001>nul & netsh interface tcp set global timestamps=enabled",
                ],
            );
            if timestamps_enabled() == Some(true) {
                add_line(
                    &mut lines,
                    "ok",
                    "TCP timestamps были отключены и успешно включены.",
                );
            } else {
                add_line(
                    &mut lines,
                    "err",
                    "Не удалось включить TCP timestamps. Запустите GoRe от администратора.",
                );
            }
        }
        None => add_line(
            &mut lines,
            "warn",
            "Не удалось определить состояние TCP timestamps.",
        ),
    }
    if procs.iter().any(|p| p == "adguardsvc.exe") {
        add_line(
            &mut lines,
            "err",
            "Найден AdguardSvc.exe — Adguard может мешать Discord.",
        );
    } else {
        add_line(&mut lines, "ok", "Adguard не найден.");
    }
    let killer: Vec<String> = services
        .iter()
        .filter(|s| s.contains("killer"))
        .cloned()
        .collect();
    if killer.is_empty() {
        add_line(&mut lines, "ok", "Службы Killer не найдены.");
    } else {
        add_line(
            &mut lines,
            "err",
            format!("Найдены службы Killer: {}", killer.join(", ")),
        );
    }
    let intel: Vec<String> = services
        .iter()
        .filter(|s| s.contains("intel") && s.contains("connectivity") && s.contains("network"))
        .cloned()
        .collect();
    if intel.is_empty() {
        add_line(
            &mut lines,
            "ok",
            "Intel Connectivity Network Service не найдена.",
        );
    } else {
        add_line(
            &mut lines,
            "err",
            format!(
                "Найдена служба Intel Connectivity Network: {}",
                intel.join(", ")
            ),
        );
    }
    let checkpoint: Vec<String> = services
        .iter()
        .filter(|s| s.contains("tracsrvwrapper") || s.contains("epwd"))
        .cloned()
        .collect();
    if checkpoint.is_empty() {
        add_line(&mut lines, "ok", "Службы Check Point не найдены.");
    } else {
        add_line(
            &mut lines,
            "err",
            format!("Найдены службы Check Point: {}", checkpoint.join(", ")),
        );
    }
    let smartbyte: Vec<String> = services
        .iter()
        .filter(|s| s.contains("smartbyte"))
        .cloned()
        .collect();
    if smartbyte.is_empty() {
        add_line(&mut lines, "ok", "SmartByte не найден.");
    } else {
        add_line(
            &mut lines,
            "err",
            format!("Найден SmartByte: {}", smartbyte.join(", ")),
        );
    }
    let path_text = dir.to_string_lossy();
    if path_text
        .chars()
        .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
    {
        add_line(
            &mut lines,
            "warn",
            "Путь Zapret содержит кириллицу — при проблемах перенесите GoRe/Flowseal в латинский путь.",
        );
    } else {
        add_line(&mut lines, "ok", "Путь Zapret без кириллицы.");
    }
    let onedrive = std::env::var("OneDrive").unwrap_or_default();
    if !onedrive.is_empty()
        && path_text
            .to_ascii_lowercase()
            .starts_with(&onedrive.to_ascii_lowercase())
    {
        add_line(
            &mut lines,
            "err",
            "Zapret установлен внутри папки OneDrive.",
        );
    } else {
        add_line(&mut lines, "ok", "Папка OneDrive не используется.");
    }
    let has_sys = fs::read_dir(dir.join("bin"))
        .map(|rd| {
            rd.flatten().any(|e| {
                e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x.eq_ignore_ascii_case("sys"))
            })
        })
        .unwrap_or(false);
    if has_sys {
        add_line(&mut lines, "ok", "WinDivert64.sys найден.");
    } else {
        add_line(&mut lines, "err", "WinDivert64.sys не найден в bin.");
    }
    let vpn: Vec<String> = services
        .iter()
        .filter(|s| s.contains("happservice") || (s.contains("vpn") && s.contains("service")))
        .cloned()
        .collect();
    if vpn.is_empty() {
        add_line(&mut lines, "ok", "Конфликтующие VPN-службы не найдены.");
    } else {
        add_line(
            &mut lines,
            "warn",
            format!(
                "Найдены VPN-службы (могут конфликтовать): {}",
                vpn.join(", ")
            ),
        );
    }
    let interfaces = subkeys(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters",
    );
    let doh = interfaces
        .iter()
        .filter(|iface| {
            reg_dword(
                HKEY_LOCAL_MACHINE,
                &format!(
                    r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{iface}"
                ),
                "DohFlags",
            )
            .is_some_and(|v| v > 0)
        })
        .count();
    if doh == 0 {
        add_line(
            &mut lines,
            "warn",
            "Шифрованный DNS (DoH) в Windows не настроен — при проблемах настройте DNS в браузере или Windows 11.",
        );
    } else {
        add_line(&mut lines, "ok", "Шифрованный DNS (DoH) настроен.");
    }
    let sysroot = std::env::var_os("SystemRoot").unwrap_or_default();
    let hosts = PathBuf::from(sysroot).join(r"System32\drivers\etc\hosts");
    if let Ok(hosts_text) = fs::read_to_string(&hosts) {
        let lower = hosts_text.to_ascii_lowercase();
        if lower.contains("youtube.com") || lower.contains("youtu.be") {
            add_line(
                &mut lines,
                "warn",
                "В hosts есть записи youtube.com или youtu.be — это может мешать YouTube.",
            );
        } else {
            add_line(&mut lines, "ok", "В hosts нет записей YouTube.");
        }
    }
    let winws_running = procs
        .iter()
        .any(|p| matches!(p.as_str(), "winws.exe" | "winws2.exe"));
    if !winws_running && win::service_state_named("WinDivert").is_some_and(|s| s > 1) {
        add_line(
            &mut lines,
            "warn",
            "winws2.exe не запущен, но служба WinDivert активна — пробую удалить.",
        );
        let ok = win::remove_service("WinDivert").is_ok()
            && win::remove_service("WinDivert14").is_ok()
            && win::service_state_named("WinDivert").is_none();
        if ok {
            add_line(&mut lines, "ok", "WinDivert успешно удалён.");
        } else {
            add_line(
                &mut lines,
                "err",
                "Не удалось удалить WinDivert. Проверьте конфликтующие программы вручную.",
            );
        }
    }
    let candidates = ["goodbyedpi", "discordfix_zapret", "winws1", "winws2"];
    let conflicts: Vec<String> = candidates
        .iter()
        .filter(|c| services.iter().any(|s| s == *c))
        .map(|s| s.to_string())
        .collect();
    if !conflicts.is_empty() {
        add_line(
            &mut lines,
            "err",
            format!("Найдены конфликтующие службы: {}", conflicts.join(", ")),
        );
    }
    (lines, conflicts)
}

fn clean_conflicts() -> Res<String> {
    let mut removed = Vec::new();
    for name in ["GoodbyeDPI", "discordfix_zapret", "winws1", "winws2"] {
        if win::service_state_named(name).is_some() {
            win::remove_service(name)?;
            removed.push(name.to_string());
        }
    }
    if !win::external() && !win::service_ours() {
        for name in ["WinDivert", "WinDivert14"] {
            if win::service_state_named(name).is_some() {
                let _ = win::remove_service(name);
            }
        }
    }
    if removed.is_empty() {
        Ok("Конфликтующие службы не найдены.".into())
    } else {
        Ok(format!(
            "Удалены конфликтующие службы: {}",
            removed.join(", ")
        ))
    }
}

fn clear_discord() -> String {
    let Ok(appdata) = std::env::var("APPDATA") else {
        return "Не удалось открыть папку APPDATA.".into();
    };
    let appdata = PathBuf::from(appdata);
    let entries = [
        ("Discord.exe", "Discord", "discord"),
        ("DiscordPTB.exe", "Discord PTB", "discordptb"),
        ("DiscordCanary.exe", "Discord Canary", "discordcanary"),
        (
            "DiscordDevelopment.exe",
            "Discord Development",
            "discorddevelopment",
        ),
    ];
    let mut report = Vec::new();
    let mut found = false;
    for (exe, label, folder) in entries {
        let dir = appdata.join(folder);
        if !dir.exists() {
            continue;
        }
        found = true;
        let exe_lower = exe.to_ascii_lowercase();
        if win::processes_lower().iter().any(|p| p == &exe_lower) {
            let _ = Command::new("taskkill.exe")
                .args(["/IM", exe, "/F"])
                .creation_flags(NO_WINDOW)
                .output();
            report.push(format!("{label}: процесс закрыт"));
        }
        for cache in ["Cache", "Code Cache", "GPUCache"] {
            let path = dir.join(cache);
            if path.exists() {
                match fs::remove_dir_all(&path) {
                    Ok(_) => report.push(format!("{label}: удалено {cache}")),
                    Err(e) => report.push(format!("{label}: не удалось удалить {cache} ({e})")),
                }
            } else {
                report.push(format!("{label}: {cache} не найдена"));
            }
        }
    }
    if !found {
        "Установки Discord не найдены.".into()
    } else {
        report.join("\n")
    }
}

fn service_status() -> Value {
    let state = win::service_state_named("zapret");
    let word = match state {
        Some(1) => "остановлена",
        Some(2) => "запускается",
        Some(3) => "останавливается",
        Some(4) => "работает",
        _ => "не установлена",
    };
    let binary = win::service_binary().unwrap_or_else(|| "—".into());
    let ours = win::service_owned();
    let strategy = win::service_strategy().unwrap_or_else(|| "—".into());
    let flow_version = flow::installed().unwrap_or_else(|| "не установлен".into());
    let db_strategy = Db::read()
        .ok()
        .map(|d| d.strategy)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "—".into());
    let running = win::external();
    let mut lines = Vec::new();
    add_line(
        &mut lines,
        if state == Some(4) { "ok" } else { "info" },
        format!("Служба zapret: {word}"),
    );
    add_line(&mut lines, "info", format!("Бинарник службы: {binary}"));
    add_line(
        &mut lines,
        if ours { "ok" } else { "warn" },
        format!(
            "Бинарник принадлежит GoRe: {}",
            if ours { "да" } else { "нет" }
        ),
    );
    add_line(
        &mut lines,
        "info",
        format!("Стратегия, записанная в службе: {strategy}"),
    );
    add_line(
        &mut lines,
        "info",
        format!("Выбранная стратегия GoRe: {db_strategy}"),
    );
    add_line(&mut lines, "info", format!("Flowseal: {flow_version}"));
    add_line(
        &mut lines,
        "info",
        format!("Папка Flowseal: {}", flow::path().display()),
    );
    for name in ["winws2.exe", "WinDivert64.sys", "WinDivert.dll"] {
        if !flow::path().join("bin").join(name).is_file() {
            add_line(
                &mut lines,
                "err",
                format!("Нет bin\\{name} — обновите Flowseal или проверьте антивирус."),
            );
        }
    }
    if let Some((pid, code)) = win::service_details() {
        if state == Some(4) && pid != 0 {
            add_line(&mut lines, "info", format!("PID службы: {pid}"));
        }
        if state != Some(4) && code != 0 {
            add_line(&mut lines, "warn", format!("Код выхода службы: {code}"));
        }
    }
    add_line(
        &mut lines,
        if running { "warn" } else { "ok" },
        format!(
            "Процессы winws/winws2: {}",
            if running {
                "запущены"
            } else {
                "не запущены"
            }
        ),
    );
    json!({"title":"Статус службы zapret","lines":lines})
}

fn reinstall_service(dir: &Path) -> Res<String> {
    if !win::admin() {
        return Err("Запустите GoRe от имени администратора".into());
    }
    if flow::installed().is_none() {
        return Err("Сначала установите Flowseal".into());
    }
    let mut d = Db::read()?;
    d.folder = dir.display().to_string();
    if d.strategy.is_empty() || !win::strategies(&d.folder).contains(&d.strategy) {
        return Err("Выберите стратегию".into());
    }
    win::stop_wait()?;
    win::start_zap_service(&d, &d.strategy)?;
    Ok(format!(
        "Служба zapret переустановлена со стратегией {}.",
        d.strategy
    ))
}

fn remove_zapret_service() -> Res<String> {
    if !win::admin() {
        return Err("Запустите GoRe от имени администратора".into());
    }
    win::stop_wait()?;
    win::remove_service("zapret")?;
    for image in ["winws.exe", "winws2.exe"] {
        let _ = Command::new("taskkill.exe")
            .args(["/IM", image, "/F"])
            .creation_flags(NO_WINDOW)
            .output();
    }
    let _ = win::remove_service("WinDivert");
    let _ = win::remove_service("WinDivert14");
    Ok("Служба zapret и связанные процессы удалены.".into())
}

fn run_tests(dir: &Path) -> Res<String> {
    let script = dir.join("utils").join("test zapret.ps1");
    if !script.is_file() {
        return Err("Не найден utils\\test zapret.ps1".into());
    }
    let sysroot = std::env::var("SystemRoot").map_err(|_| "Нет системного каталога")?;
    let ps = format!(r"{sysroot}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let params = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"",
        script.display()
    );
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("open").as_ptr(),
            wide(&ps).as_ptr(),
            wide(&params).as_ptr(),
            null(),
            1,
        )
    };
    if result as isize <= 32 {
        Err("Не удалось запустить окно тестов".into())
    } else {
        Ok("Тесты Flowseal запущены в окне PowerShell.".into())
    }
}

fn user_list(dir: &Path, kind: &str) -> Res<PathBuf> {
    let name = match kind {
        "domains" => "list-general-user.txt",
        "exclude" => "list-exclude-user.txt",
        "ip" => "ipset-exclude-user.txt",
        _ => return Err("Неизвестный список".into()),
    };
    let folder = dir.join("lists");
    if flow::installed().is_none() || !folder.is_dir() {
        return Err("Сначала установите Flowseal".into());
    }
    Ok(folder.join(name))
}

pub async fn run(action: &str, payload: Value) -> Res<Value> {
    let dir = flow::path();
    match action {
        "openFolder" => {
            if flow::installed().is_none() {
                return Err("Сначала установите Flowseal".into());
            }
            let windows = std::env::var_os("SystemRoot").ok_or("Недоступен системный каталог Windows")?;
            Command::new(PathBuf::from(windows).join("explorer.exe"))
                .arg(&dir)
                .spawn()
                .map_err(|_| "Не удалось открыть папку Zapret")?;
            Ok(json!({}))
        }
        "listRead" | "listSave" => {
            if flow::busy() {
                return Err("Дождитесь окончания операции Flowseal".into());
            }
            let path = user_list(&dir, payload["kind"].as_str().unwrap_or(""))?;
            if action == "listRead" {
                use std::io::Read;
                let mut text = String::new();
                match fs::File::open(&path) {
                    Ok(file) => {
                        file.take(262145)
                            .read_to_string(&mut text)
                            .map_err(|_| io_err())?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => return Err(io_err()),
                }
                if text.len() > 262144 {
                    return Err("Список больше 256 КиБ".into());
                }
                return Ok(json!({"text": text.trim_start_matches('﻿')}));
            }
            let text = payload["text"]
                .as_str()
                .ok_or("Передайте содержимое списка")?;
            if text.len() > 262144 || text.contains('\0') {
                return Err("Недопустимый размер или символы списка".into());
            }
            use std::io::Write;
            let mut file =
                tempfile::NamedTempFile::new_in(path.parent().unwrap()).map_err(|_| io_err())?;
            let placeholder = if payload["kind"] == "ip" {
                "203.0.113.113/32"
            } else {
                "domain.example.abc"
            };
            let text = if text
                .lines()
                .any(|line| !line.trim().is_empty() && !line.trim().starts_with('#'))
            {
                text
            } else {
                placeholder
            };
            writeln!(file, "{}", text.trim_end()).map_err(|_| io_err())?;
            file.persist(path).map_err(|_| io_err())?;
            Ok(
                json!({"message":"Список сохранён. Перезапустите стратегию, чтобы применить изменения.", "text": text.trim_end()}),
            )
        }
        "game" => {
            let mode = payload["mode"].as_str().unwrap_or("");
            let tcp = payload["tcp"].as_str().unwrap_or("");
            let udp = payload["udp"].as_str().unwrap_or("");
            flow::save_game_filter(&dir, mode, tcp, udp)?;
            let suffix = apply_running()?;
            Ok(json!({"message": format!("Настройки Game Filter сохранены.{suffix}")}))
        }
        "youtube" => {
            let mode = payload["mode"].as_str().unwrap_or("");
            flow::save_youtube_ws(&dir, mode)?;
            let suffix = apply_running()?;
            Ok(json!({"message": format!("Режим YouTube WS сохранён.{suffix}")}))
        }
        "ipsetToggle" => {
            let next = toggle_ipset(&dir)?;
            let suffix = apply_running()?;
            let label = match next {
                "none" => "none — фильтр отключён",
                "any" => "any — без списка",
                _ => "loaded — список загружен",
            };
            Ok(json!({"message": format!("IPSet Filter переключён: {label}.{suffix}")}))
        }
        "ipsetUpdate" => Ok(json!({"message": update_ipset(&dir).await?})),
        "checkUpdates" => Ok(json!({"message": toggle_check_updates(&dir)?})),
        "fakeReplace" => {
            let kind = payload["kind"].as_str().unwrap_or("");
            let file = payload["file"].as_str().unwrap_or("");
            Ok(json!({"message": replace_fake(&dir, kind, file)?}))
        }
        "hostsUpdate" => Ok(json!({"message": update_hosts(&dir).await?})),
        "diag" => {
            let (lines, conflicts) = diagnostics(&dir);
            let message = if conflicts.is_empty() {
                "Диагностика завершена."
            } else {
                "Диагностика завершена: найдены конфликтующие службы."
            };
            Ok(
                json!({"message": message, "dialog": {"title": "Диагностика Zapret", "lines": lines, "conflicts": conflicts}}),
            )
        }
        "cleanConflicts" => Ok(json!({"message": clean_conflicts()?})),
        "discordClear" => Ok(json!({"message": clear_discord()})),
        "serviceStatus" => Ok(json!({"dialog": service_status()})),
        "reinstallService" => Ok(json!({"message": reinstall_service(&dir)?})),
        "removeService" => Ok(json!({"message": remove_zapret_service()?})),
        "runTests" => Ok(json!({"message": run_tests(&dir)?})),
        _ => Err("Неизвестное действие Zapret".into()),
    }
}

#[tauri::command]
pub async fn zap(action: String, payload: Value) -> Res<Value> {
    let name = if action.chars().all(|c| c.is_ascii_alphabetic()) {
        format!("zap.{action}")
    } else {
        "zap.unknown".into()
    };
    crate::diag::log(&name, "start");
    let result = run(&action, payload).await;
    crate::diag::result(&name, &result);
    result
}
