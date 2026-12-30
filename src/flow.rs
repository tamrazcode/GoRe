use crate::{win, Res};
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Version(semver::Version, String);
impl Version {
    fn parse(raw: &str) -> Result<Self, ()> {
        let raw = raw.strip_prefix('v').unwrap_or(raw);
        if let Ok(v) = semver::Version::parse(raw) {
            return Ok(Self(v, String::new()));
        }
        let base = raw.trim_end_matches(|c: char| c.is_ascii_lowercase());
        let suffix = &raw[base.len()..];
        if suffix.len() != 1 {
            return Err(());
        }
        Ok(Self(
            semver::Version::parse(base).map_err(|_| ())?,
            suffix.into(),
        ))
    }
}
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}{}", self.0, self.1)
    }
}
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
const API: &str = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/latest";
const DOWNLOAD: &str = "https://github.com/Flowseal/zapret-discord-youtube/releases/download/";
const MARK: &str = ".gore-version";
static BUSY: AtomicBool = AtomicBool::new(false);
struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        BUSY.store(false, Ordering::Release)
    }
}
pub fn busy() -> bool {
    BUSY.load(Ordering::Acquire)
}
fn local_path() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|v| PathBuf::from(v).join("GoRe").join("zapret"))
}
fn public_path() -> PathBuf {
    PathBuf::from(std::env::var_os("PUBLIC").unwrap_or_else(|| "C:\\Users\\Public".into()))
        .join("GoRe")
        .join("zapret")
}
pub fn path() -> PathBuf {
    // Cygwin-бинарники Flowseal плохо переносят кириллицу в пути, поэтому
    // для профилей с не-ASCII %LOCALAPPDATA% используем общую ASCII-папку.
    if let Some(local) = local_path() {
        if local.to_string_lossy().is_ascii() {
            return local;
        }
    }
    public_path()
}
/// Старый путь с не-ASCII именем пользователя, если он отличается от нового.
pub fn legacy_path() -> Option<PathBuf> {
    let local = local_path()?;
    (local != path()).then_some(local)
}
fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), to)?;
        }
    }
    Ok(())
}
/// Один раз переносит старую установку Flowseal в ASCII-папку.
pub fn migrate_legacy() {
    let Some(old) = legacy_path() else { return };
    let new = path();
    if !old.is_dir() || new.exists() {
        return;
    }
    if fs::create_dir_all(new.parent().unwrap()).is_err() {
        return;
    }
    if fs::rename(&old, &new).is_err() {
        let _ = copy_dir(&old, &new);
    }
}
fn valid(p: &Path) -> bool {
    p.join("service.bat").is_file()
        && p.join("general.bat").is_file()
        && p.join("bin").join("winws2.exe").is_file()
}
fn version(p: &Path) -> Option<Version> {
    Version::parse(fs::read_to_string(p.join(MARK)).ok()?.trim()).ok()
}
fn local(p: &Path) -> Option<Version> {
    if valid(p) {
        version(p)
    } else {
        None
    }
}
pub fn installed() -> Option<String> {
    local(&path()).map(|v| v.to_string())
}
fn valid_port_range(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 256 {
        return false;
    }
    let digits = |s: &str| {
        !s.is_empty()
            && s.len() <= 5
            && !s.starts_with('0')
            && s.bytes().all(|b| b.is_ascii_digit())
    };
    raw.split(',').all(|part| {
        let mut it = part.split('-');
        let first = it.next().unwrap_or("");
        let second = it.next();
        if it.next().is_some() || !digits(first) {
            return false;
        }
        let Ok(start) = first.parse::<u32>() else {
            return false;
        };
        if start == 0 || start > 65535 {
            return false;
        }
        match second {
            None => true,
            Some(end) => {
                digits(end)
                    && end
                        .parse::<u32>()
                        .map(|end| end >= start && end <= 65535)
                        .unwrap_or(false)
            }
        }
    })
}
pub fn game_filter_status(dir: &Path) -> (String, String, String) {
    let Ok(text) = fs::read_to_string(dir.join("utils").join("game_filter.enabled")) else {
        return ("disabled".into(), "1024-65535".into(), "1024-65535".into());
    };
    let mut mode = String::new();
    let mut tcp_range = "1024-65535".to_string();
    let mut udp_range = "1024-65535".to_string();
    let mut tcp_candidate = String::new();
    let mut udp_candidate = String::new();
    for line in text.lines() {
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if key.eq_ignore_ascii_case("mode") {
            mode = value.to_string();
        } else if key.eq_ignore_ascii_case("all") {
            mode = "all".into();
        } else if key.eq_ignore_ascii_case("udp") {
            if value.is_empty() {
                mode = "udp".into();
            } else {
                udp_candidate = value.into();
            }
        } else if key.eq_ignore_ascii_case("tcp") {
            if value.is_empty() {
                mode = "tcp".into();
            } else {
                tcp_candidate = value.into();
            }
        }
    }
    if valid_port_range(&tcp_candidate) {
        tcp_range = tcp_candidate;
    }
    if valid_port_range(&udp_candidate) {
        udp_range = udp_candidate;
    }
    let mode = match mode.to_ascii_lowercase().as_str() {
        "all" => "all",
        "tcp" => "tcp",
        "udp" => "udp",
        _ => "disabled",
    };
    (mode.into(), tcp_range, udp_range)
}
pub fn save_game_filter(dir: &Path, mode: &str, tcp: &str, udp: &str) -> Res<()> {
    if !matches!(mode, "disabled" | "all" | "tcp" | "udp") {
        return Err("Неверный режим Game Filter".into());
    }
    let clean = |s: &str| s.chars().filter(|c| !c.is_whitespace()).collect::<String>();
    let (tcp, udp) = (clean(tcp), clean(udp));
    if !valid_port_range(&tcp) || !valid_port_range(&udp) {
        return Err("Неверные порты: пример 1024-65535 или 80,443,8000-9000".into());
    }
    let path = dir.join("utils").join("game_filter.enabled");
    fs::create_dir_all(path.parent().unwrap()).map_err(io)?;
    fs::write(&path, format!("mode={mode}\r\ntcp={tcp}\r\nudp={udp}\r\n")).map_err(io)
}
fn game_filter(dir: &Path) -> (String, String) {
    let none = || "12".to_string();
    let (mode, tcp_range, udp_range) = game_filter_status(dir);
    match mode.as_str() {
        "all" => (tcp_range, udp_range),
        "tcp" => (tcp_range, none()),
        "udp" => (none(), udp_range),
        _ => (none(), none()),
    }
}
pub fn youtube_ws_status(dir: &Path) -> String {
    match fs::read_to_string(dir.join("utils").join("youtube_ws.enabled")) {
        Ok(text) => {
            let mut found = String::new();
            for line in text.lines() {
                let line = line
                    .trim()
                    .trim_start_matches('\u{feff}')
                    .to_ascii_lowercase();
                if let Some(value) = line.strip_prefix("mode=") {
                    if !value.is_empty()
                        && value
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    {
                        found = value.to_string();
                    }
                }
            }
            if matches!(
                found.as_str(),
                "disabled" | "ws-fake" | "ws-disorder" | "ws-disorder2"
            ) {
                found
            } else {
                "disabled".into()
            }
        }
        Err(_) => "ws-disorder".into(),
    }
}
pub fn save_youtube_ws(dir: &Path, mode: &str) -> Res<()> {
    if !matches!(
        mode,
        "disabled" | "ws-fake" | "ws-disorder" | "ws-disorder2"
    ) {
        return Err("Неверный режим YouTube WS".into());
    }
    let path = dir.join("utils").join("youtube_ws.enabled");
    fs::create_dir_all(path.parent().unwrap()).map_err(io)?;
    fs::write(&path, format!("mode={mode}\r\n")).map_err(io)
}
fn youtube_ws(dir: &Path) -> (String, String) {
    let mode = youtube_ws_status(dir);
    let actions = match mode.as_str() {
        "ws-fake" => "--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero",
        "ws-disorder2" => "--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero",
        "ws-disorder" => "--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero",
        _ => return (String::new(), String::new()),
    };
    let mut options = String::from(
        "--wf-tcp-empty=1 --ipcache-hostname=1 --lua-init=@\"..\\lua\\wssize-compensate.lua\" --lua-init=@\"..\\lua\\wssize-retry.lua\"",
    );
    if mode == "ws-fake" {
        options.push_str(" --blob=gz:0x00000000");
    }
    let profile = format!(
        "--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all --in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate --in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello {actions} --new"
    );
    (options, profile)
}
pub fn service_command(dir: &Path, strategy: &str) -> Res<String> {
    let name = Path::new(strategy)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Неверное имя стратегии")?;
    if name != strategy
        || !win::strategies(&dir.display().to_string()).contains(&strategy.to_string())
    {
        return Err("Проверьте папку Flowseal".into());
    }
    let exe = dir.join("bin").join("winws2.exe");
    if !exe.is_file() {
        return Err("В папке Flowseal нет bin\\winws2.exe".into());
    }
    let text = fs::read(dir.join(strategy))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|_| "Не удалось прочитать стратегию Flowseal")?;
    let mut parts = Vec::new();
    let mut capture = false;
    let mut finished = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let current: &str;
        if !capture {
            let lead = line.trim_start();
            if !lead
                .get(..6)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("start "))
            {
                continue;
            }
            let lower = lead.to_ascii_lowercase();
            let Some(pos) = lower.find("winws2.exe") else {
                continue;
            };
            let tail = &lead[pos + "winws2.exe".len()..];
            current = tail.strip_prefix('"').unwrap_or(tail);
            capture = true;
        } else {
            current = line;
        }
        let end = current.trim_end();
        let (piece, more) = match end.strip_suffix('^') {
            Some(rest) => (rest, true),
            None => (end, false),
        };
        let piece = piece.trim();
        if !piece.is_empty() {
            parts.push(piece.to_string());
        }
        if !more {
            finished = true;
            break;
        }
    }
    if !capture || !finished {
        return Err("Не удалось разобрать стратегию Flowseal".into());
    }
    let (game_tcp, game_udp) = game_filter(dir);
    let (youtube_options, youtube_profile) = youtube_ws(dir);
    let args = parts
        .join(" ")
        .replace("%BIN%", ".\\")
        .replace("%LISTS%", "..\\lists\\")
        .replace("%LUA%", "..\\lua\\")
        .replace("%GameFilterTCP%", &game_tcp)
        .replace("%GameFilterUDP%", &game_udp)
        .replace("%YoutubeWSOptions%", &youtube_options)
        .replace("%YoutubeWSProfile%", &youtube_profile);
    if args.contains('%') {
        return Err("В стратегии остались неизвестные переменные".into());
    }
    Ok(format!("\"{}\" --chdir {}", exe.display(), args))
}
#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    digest: Option<String>,
    size: u64,
}
fn select(r: Release) -> Res<(Version, Asset)> {
    let tag = r.tag_name;
    let v = Version::parse(tag.trim_start_matches('v'))
        .map_err(|_| "Незнакомый формат версии Flowseal")?;
    let a = r
        .assets
        .into_iter()
        .find(|a| {
            a.name.starts_with("zapret-discord-youtube-")
                && a.name.ends_with(".zip")
                && a.browser_download_url == format!("{DOWNLOAD}{tag}/{}", a.name)
                && !a.name.contains(['/', '\\'])
        })
        .ok_or("В релизе Flowseal нет ZIP")?;
    if a.size > 32 * 1024 * 1024 || a.digest.is_none() {
        return Err("Нет контрольной суммы или слишком большой архив".into());
    }
    Ok((v, a))
}
async fn get(c: &reqwest::Client, url: &str, max: usize) -> Res<Vec<u8>> {
    let mut r = c
        .get(url)
        .send()
        .await
        .map_err(|_| "Не удалось связаться с GitHub. Повторите проверку позже.")?
        .error_for_status()
        .map_err(|e| {
            format!(
                "GitHub вернул ошибку {}. Повторите проверку позже.",
                e.status().unwrap()
            )
        })?;
    let mut data = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|_| "Загрузка прервана")? {
        if data.len() + chunk.len() > max {
            return Err("Ответ GitHub слишком большой".into());
        }
        data.extend_from_slice(&chunk)
    }
    Ok(data)
}
fn verify(a: &Asset, data: &[u8]) -> Res<()> {
    if a.size != data.len() as u64
        || a.digest.as_deref() != Some(&format!("sha256:{:x}", Sha256::digest(data)))
    {
        return Err("SHA-256 архива Flowseal не совпадает. Установка отменена.".into());
    }
    Ok(())
}
fn io(e: std::io::Error) -> String {
    format!("Ошибка файлов Zapret: {e}")
}
fn unpack(bytes: &[u8], tmp: &Path, v: &Version) -> Res<PathBuf> {
    let mut z = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| "Неверный ZIP")?;
    if z.len() > 4096 {
        return Err("Слишком много файлов".into());
    }
    let mut left = 128 * 1024 * 1024u64;
    for i in 0..z.len() {
        let entry = z.by_index(i).map_err(|_| "Повреждён ZIP")?;
        let rel = entry.enclosed_name().ok_or("Небезопасный путь в ZIP")?;
        if entry.is_symlink()
            || entry
                .name()
                .map_err(|_| "Неверное имя файла ZIP")?
                .contains(':')
            || rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            return Err("Небезопасная запись в ZIP".into());
        }
        let p = tmp.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(p).map_err(io)?;
            continue;
        }
        fs::create_dir_all(p.parent().ok_or("Неверный путь")?).map_err(io)?;
        let mut f = fs::File::create_new(p).map_err(io)?;
        let n = std::io::copy(&mut entry.take(left + 1), &mut f).map_err(io)?;
        left = left.checked_sub(n).ok_or("Превышен размер распаковки")?;
    }
    let root = if valid(tmp) {
        tmp.to_owned()
    } else {
        fs::read_dir(tmp)
            .map_err(io)?
            .flatten()
            .map(|e| e.path())
            .find(|d| valid(d))
            .ok_or("В архиве отсутствуют компоненты Flowseal")?
    };
    fs::write(root.join(MARK), v.to_string()).map_err(io)?;
    Ok(root)
}
fn swap(dest: &Path, stage: &Path) -> Res<()> {
    if !valid(stage) {
        return Err("Неполная сборка Flowseal".into());
    }
    let backup = dest.with_file_name("zapret.previous");
    let existing = dest.exists();
    if existing {
        if version(dest).is_none() || dest.is_symlink() {
            return Err("В папке Zapret уже есть сторонние файлы. Они сохранены.".into());
        }
        for name in [
            "lists/ipset-exclude-user.txt",
            "lists/list-general-user.txt",
            "lists/list-exclude-user.txt",
        ] {
            let src = dest.join(name);
            if src.is_file() && !src.is_symlink() {
                fs::create_dir_all(stage.join("lists")).map_err(io)?;
                fs::copy(src, stage.join(name)).map_err(io)?;
            }
        }
        if backup.exists() {
            if version(&backup).is_none() || backup.is_symlink() {
                return Err("Папка резервной копии занята".into());
            }
            fs::remove_dir_all(&backup).map_err(io)?;
        }
        fs::rename(dest, &backup).map_err(io)?;
    }
    if let Err(e) = fs::rename(stage, dest) {
        if existing {
            fs::rename(&backup, dest).map_err(|_| "Предыдущая копия осталась в zapret.previous")?
        }
        return Err(io(e));
    }
    Ok(())
}
fn apply(_app: &tauri::AppHandle, dest: &Path, stage: &Path, update: bool) -> Res<String> {
    if dest.exists() && (version(dest).is_none() || dest.is_symlink()) {
        return Err("Папка занята сторонней копией. Файлы сохранены.".into());
    }
    let mut stopped = false;
    if update {
        let sc = win::service("")?;
        if sc > 1 {
            crate::diag::log("flowService", "stopping");
            win::stop_wait()?;
            crate::diag::log("flowService", "stopped");
            stopped = true;
        }
        if stopped {
            for _ in 0..50 {
                if !win::external() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if win::external() {
                return Err("winws продолжает работать. Файлы не заменены.".into());
            }
        }
    }
    swap(dest, stage).map_err(|e| {
        if stopped {
            format!("{e} Zapret остановлен.")
        } else {
            e
        }
    })?;
    Ok(if stopped {
        "Обновлено. Zapret остановлен. Запустите нужную стратегию."
    } else {
        "Установлена собственная копия Flowseal."
    }
    .into())
}
#[tauri::command]
pub async fn flow(app: tauri::AppHandle, mode: String) -> Res<Value> {
    let name = match mode.as_str() {
        "first" => "flowFirst",
        "install" => "flowUpdate",
        _ => "flowCheck",
    };
    crate::diag::log(name, "start");
    let result = flow_inner(app, mode).await;
    crate::diag::result(name, &result);
    result
}
async fn flow_inner(app: tauri::AppHandle, mode: String) -> Res<Value> {
    if BUSY.swap(true, Ordering::AcqRel) {
        return Err("Проверка уже выполняется".into());
    }
    let _guard = Guard;
    let dest = path();
    let current = local(&dest);
    let client = reqwest::Client::builder()
        .user_agent("GoRe/0.2.13")
        .https_only(true)
        .timeout(Duration::from_secs(45))
        .build()
        .map_err(|_| "Ошибка HTTPS")?;
    let (v, a) = select(
        serde_json::from_slice(&get(&client, API, 1024 * 1024).await?)
            .map_err(|_| "Некорректный ответ GitHub")?,
    )?;
    let newer = current.as_ref().is_none_or(|old| v > *old);
    if !newer || mode == "check" || mode == "first" && dest.exists() {
        return Ok(json!({"latest":v.to_string(),"available":newer}));
    }
    if !matches!(mode.as_str(), "first" | "install") {
        return Err("Неизвестная команда".into());
    }
    let bytes = get(&client, &a.browser_download_url, a.size as usize).await?;
    verify(&a, &bytes)?;
    crate::diag::log("flowChecksum", "verified");
    let msg = tauri::async_runtime::spawn_blocking(move || {
        let parent = dest.parent().unwrap();
        fs::create_dir_all(parent).map_err(io)?;
        let tmp = tempfile::Builder::new()
            .prefix("flow-")
            .tempdir_in(parent)
            .map_err(io)?;
        let stage = unpack(&bytes, tmp.path(), &v)?;
        apply(&app, &dest, &stage, mode == "install" && dest.exists())
    })
    .await
    .map_err(|_| "Сбой установки Flowseal")??;
    Ok(json!({"message":msg,"available":false}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive() {
        let Some(file) = std::env::var_os("GORE_TEST_ZIP") else {
            return;
        };
        let data = fs::read(file).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let dest = temp.path().join("zapret");
        for v in [
            Version::parse("1.9.9d").unwrap(),
            Version::parse("2.0.0").unwrap(),
        ] {
            let tmp = tempfile::tempdir_in(temp.path()).unwrap();
            let stage = unpack(&data, tmp.path(), &v).unwrap();
            swap(&dest, &stage).unwrap();
            assert_eq!(local(&dest), Some(v));
            if !dest.join("lists/list-general-user.txt").exists() {
                fs::write(dest.join("lists/list-general-user.txt"), "saved").unwrap();
            }
        }
        assert!(valid(&temp.path().join("zapret.previous")));
        assert_eq!(
            fs::read_to_string(dest.join("lists/list-general-user.txt")).unwrap(),
            "saved"
        );
        assert!(swap(&dest, &temp.path().join("missing/absent")).is_err());
        assert!(valid(&dest));
    }
    #[test]
    fn service_strategy() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::write(dir.join("bin/winws2.exe"), b"").unwrap();
        let bat = r#"@echo off
start "zapret: %~n0" /min "%BIN%winws2.exe" --wf-tcp-out=80,%GameFilterTCP% --wf-udp-out=443,%GameFilterUDP% %YoutubeWSOptions% ^

--lua-init=@"%LUA%blobs.lua" ^
--hostlist="%LISTS%list.txt" --new ^
%YoutubeWSProfile% ^
--name=last
"#;
        fs::write(dir.join("general.bat"), bat).unwrap();
        let cmd = service_command(dir, "general.bat").unwrap();
        assert!(cmd.starts_with(&format!(
            "\"{}\"",
            dir.join("bin").join("winws2.exe").display()
        )));
        assert!(cmd.contains("--chdir"));
        assert!(cmd.contains("--wf-tcp-out=80,12 --wf-udp-out=443,12"));
        assert!(cmd.contains("--lua-init=@\"..\\lua\\blobs.lua\""));
        assert!(cmd.contains("--hostlist=\"..\\lists\\list.txt\""));
        assert!(cmd.contains("GooglevideoWS"));
        assert!(cmd.contains("--lua-init=@\"..\\lua\\wssize-compensate.lua\""));
        assert!(cmd.ends_with("--new --name=last"));
        assert!(!cmd.contains('%'));
        fs::create_dir_all(dir.join("utils")).unwrap();
        fs::write(dir.join("utils/youtube_ws.enabled"), "mode=disabled\n").unwrap();
        let disabled = service_command(dir, "general.bat").unwrap();
        assert!(!disabled.contains("GooglevideoWS"));
        assert!(!disabled.contains("--wf-tcp-empty=1"));
        fs::write(dir.join("utils/youtube_ws.enabled"), "mode=ws-fake\n").unwrap();
        let fake = service_command(dir, "general.bat").unwrap();
        assert!(fake.contains("--blob=gz:0x00000000"));
        assert!(fake.contains("--lua-desync=fake:blob=gz:"));
        fs::write(
            dir.join("utils/game_filter.enabled"),
            "mode=all\ntcp=1000-2000\nudp=3000-4000\n",
        )
        .unwrap();
        let ranged = service_command(dir, "general.bat").unwrap();
        assert!(ranged.contains("--wf-tcp-out=80,1000-2000 --wf-udp-out=443,3000-4000"));
        fs::write(
            dir.join("general (broken).bat"),
            "@echo off\nstart \"x\" winws.exe\n",
        )
        .unwrap();
        fs::write(dir.join("bin/winws.exe"), b"").unwrap();
        assert!(service_command(dir, "general (broken).bat").is_err());
        assert!(service_command(dir, "../general.bat").is_err());
    }
    #[test]
    fn service_settings_files() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        assert_eq!(
            game_filter_status(dir),
            ("disabled".into(), "1024-65535".into(), "1024-65535".into())
        );
        save_game_filter(dir, "all", "80, 443, 8000-9000", "443-500").unwrap();
        assert_eq!(
            game_filter_status(dir),
            ("all".into(), "80,443,8000-9000".into(), "443-500".into())
        );
        save_game_filter(dir, "tcp", "1024-65535", "12").unwrap();
        assert_eq!(game_filter(dir), ("1024-65535".into(), "12".into()));
        assert!(save_game_filter(dir, "bogus", "80", "80").is_err());
        assert!(save_game_filter(dir, "all", "0", "80").is_err());
        assert!(save_game_filter(dir, "all", "90-80", "80").is_err());
        assert_eq!(youtube_ws_status(dir), "ws-disorder");
        save_youtube_ws(dir, "ws-fake").unwrap();
        assert_eq!(youtube_ws_status(dir), "ws-fake");
        assert!(save_youtube_ws(dir, "bogus").is_err());
    }
    #[test]
    fn installed_strategies() {
        let Some(dir) = std::env::var_os("GORE_TEST_ZAPRET_DIR") else {
            return;
        };
        let dir = PathBuf::from(dir);
        let files = win::strategies(&dir.display().to_string());
        assert!(!files.is_empty());
        for file in files {
            let command = service_command(&dir, &file).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert!(command.contains("winws2.exe"), "{file}");
            assert!(command.contains("--chdir"), "{file}");
            assert!(!command.contains('%'), "{file}: {command}");
        }
    }
    #[test]
    fn versions() {
        let tags = ["1.9.9", "1.9.9b", "1.9.9d", "1.10.0", "2.0.0-rc3", "v2.0.0"];
        for pair in tags.windows(2) {
            assert!(Version::parse(pair[0]).unwrap() < Version::parse(pair[1]).unwrap());
        }
    }
    #[test]
    fn checksum() {
        let mut a = Asset {
            name: String::new(),
            browser_download_url: String::new(),
            size: 3,
            digest: Some(format!("sha256:{:x}", Sha256::digest(b"abc"))),
        };
        assert!(verify(&a, b"abc").is_ok());
        assert!(verify(&a, b"bad").is_err());
        a.digest = None;
        assert!(verify(&a, b"abc").is_err());
    }
}
