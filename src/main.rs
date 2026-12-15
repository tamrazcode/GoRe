#![windows_subsystem = "windows"]
mod links;
mod store;
mod win;
use serde_json::{json, Value};
use std::sync::Mutex;
use store::Db;
use tauri::{AppHandle, Manager};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
type Res<T> = Result<T, String>;
#[derive(Default)]
struct Session {
    vpn: Option<win::Job>,
    zap: Option<win::Job>,
    custom: bool,
}
static LOCK: Mutex<()> = Mutex::new(());
#[tauri::command]
async fn read() -> Res<Value> {
    let _guard = LOCK.lock().unwrap();
    let mut db = Db::read()?;
    if db.folder.is_empty() {
        db.folder = win::folder()
    }
    let files = win::strategies(&db.folder);
    if !files.contains(&db.strategy) {
        db.strategy = files.first().cloned().unwrap_or_default()
    }
    let mut v = db.view();
    v["files"] = json!(files);
    v["admin"] = json!(win::admin());
    Ok(v)
}
#[tauri::command]
fn status(s: tauri::State<Mutex<Session>>) -> Value {
    let mut a = s.lock().unwrap();
    if a.vpn.as_ref().is_some_and(|j| !j.active()) {
        a.vpn = None
    }
    if a.zap.as_ref().is_some_and(|j| !j.active()) {
        a.zap = None
    }
    let sc = win::service("").unwrap_or(0);
    json!({"vpn":a.vpn.is_some(),"custom":a.custom,"zap":a.zap.is_some(),"service":sc,"external":sc==0&&a.zap.is_none()&&win::external()})
}
#[tauri::command]
async fn change(app: AppHandle, op: String, arg: String, i: usize) -> Res<String> {
    let mut downloads = vec![];
    if op == "add" {
        let raw = arg.trim();
        if raw.starts_with("https://") {
            downloads.push((raw.to_string(), links::fetch(raw).await?))
        } else {
            downloads.push((String::new(), raw.to_string()))
        }
    }
    if op == "reload" {
        let src = {
            let _g = LOCK.lock().unwrap();
            Db::read()?.sources()
        };
        if src.is_empty() {
            return Err("Нет подписок".into());
        }
        for s in src {
            let body = links::fetch(&s).await?;
            downloads.push((s, body))
        }
    }
    let picked = match op.as_str() {
        "folder" => app.dialog().file().blocking_pick_folder(),
        "custom" => app
            .dialog()
            .file()
            .add_filter("JSON", &["json"])
            .blocking_pick_file(),
        "xray" => app
            .dialog()
            .file()
            .add_filter("Xray", &["exe"])
            .blocking_pick_file(),
        _ => None,
    }
    .and_then(|p| p.into_path().ok())
    .map(|p| p.display().to_string());
    let _g = LOCK.lock().unwrap();
    let state = app.state::<Mutex<Session>>();
    let mut run = state.lock().unwrap();
    if op == "off" {
        run.vpn = None;
        return Ok("Ядро остановлено".into());
    }
    if op == "zoff" {
        run.zap = None;
        return Ok("Стратегия остановлена".into());
    }
    let mut d = Db::read()?;
    if d.folder.is_empty() {
        d.folder = win::folder()
    }
    if run.vpn.is_some()
        && !matches!(
            op.as_str(),
            "strategy" | "folder" | "zon" | "start" | "stop" | "auto"
        )
    {
        return Err("Сначала отключите VPN".into());
    }
    let mut msg = String::new();
    match op.as_str() {
        "add" | "reload" => {
            let mut reports = vec![];
            for (s, b) in downloads {
                reports.push(d.merge(s, &b)?)
            }
            msg = reports.join(" · ")
        }
        "select" if i < d.items.len() => d.selected = i,
        "remove" | "group" => d.remove(i, op == "group")?,
        "tun" => d.tun = arg == "yes",
        "auto" => d.manual = arg != "yes",
        "folder" => {
            if let Some(p) = picked {
                if win::strategies(&p).is_empty() {
                    return Err("В папке нет general*.bat".into());
                }
                d.folder = p;
                d.strategy.clear()
            }
        }
        "custom" => {
            if let Some(p) = picked {
                d.custom = p
            }
        }
        "xray" => {
            if let Some(p) = picked {
                if !p.to_ascii_lowercase().ends_with("\\xray.exe") {
                    return Err("Выберите xray.exe".into());
                }
                d.xray = p
            }
        }
        "sing" => d.xray.clear(),
        "strategy" => d.strategy = arg,
        "on" | "json" => {
            run.custom = op == "json";
            run.vpn = Some(win::Job::vpn(&d, run.custom)?);
            return Ok("Ядро запущено. Доступность сервера не проверена.".into());
        }
        "zon" if run.zap.is_none() => {
            d.strategy = arg;
            run.zap = Some(win::Job::zap(&d)?);
            return Ok("Запуск стратегии".into());
        }
        "start" | "stop" if run.zap.is_none() => {
            if op == "start" && win::external() {
                return Err("Уже запущен winws".into());
            }
            win::service(&op)?;
            return Ok("Команда отправлена службе".into());
        }
        _ => return Err("Действие недоступно".into()),
    }
    d.save()?;
    Ok(msg)
}
#[tauri::command]
async fn update(app: AppHandle, install: bool) -> Res<String> {
    let updater = app
        .updater_builder()
        .timeout(std::time::Duration::from_secs(18))
        .build()
        .map_err(|_| "Ошибка конфигурации")?;
    let Some(u) = updater
        .check()
        .await
        .map_err(|_| "GitHub недоступен или манифест не опубликован")?
    else {
        return Ok(String::new());
    };
    if install {
        let data = u
            .download(|_, _| {}, || {})
            .await
            .map_err(|_| "Сбой загрузки или проверки подписи")?;
        let state = app.state::<Mutex<Session>>();
        let r = state.lock().unwrap();
        if r.vpn.is_some() || r.zap.is_some() {
            return Err("Остановите процессы GoRe перед установкой".into());
        }
        if win::admin() {
            return Err("Установите обновление в обычном режиме Windows".into());
        }
        u.install(data).map_err(|_| "Сбой установки")?;
    }
    Ok(u.version)
}
fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tauri::Builder::default()
        .manage(Mutex::new(Session::default()))
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.set_focus();
            }
        }))
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![read, status, change, update])
        .run(tauri::generate_context!())
        .expect("GoRe");
}
