#![windows_subsystem = "windows"]
mod clipboard;
mod diag;
mod flow;
mod links;
mod recovery;
mod qr;
mod probe;
mod system_proxy;
mod routes;
mod startup;
mod store;
mod tray;
mod warp;
mod win;
mod zap;
use serde_json::{json, Value};
use std::sync::Mutex;
use store::Db;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
type Res<T> = Result<T, String>;
#[derive(Default)]
struct Session {
    proxy: Option<system_proxy::Guard>,
    vpn: Option<win::Job>,
    custom: bool,
    warp: bool,
}
fn select_server(run: &mut Session, db: &mut Db, index: usize, save: impl FnOnce(&Db) -> Res<()>, start: impl Fn(&Db) -> Res<win::Job>) -> Res<String> {
    if index >= db.items.len() { return Err("Сервер больше не доступен".into()); }
    if run.vpn.is_none() {
        db.selected = index;
        save(db)?;
        return Ok(String::new());
    }
    if run.warp || run.custom { return Err("Сначала отключите текущий профиль".into()); }
    if db.selected == index { return Ok(String::new()); }
    let previous = db.selected;
    if let Some(job) = &run.vpn { job.stop_and_wait()?; }
    run.vpn = None;
    db.selected = index;
    let switched = start(db).and_then(|job| {save(db)?;Ok(job)});
    match switched {
        Ok(job) => {
            run.vpn = Some(job);
            Ok("Сервер переключён".into())
        }
        Err(error) => {
            db.selected = previous;
            match start(db) {
                Ok(job) => {
                    run.vpn = Some(job);
                    Err(format!("Переключение не удалось. Прежний сервер восстановлен. {error}"))
                }
                Err(_) => {
                    run.proxy = None;
                    Err(format!("Переключение не удалось. VPN отключён. {error}"))
                }
            }
        }
    }
}

#[test]
fn active_server_switch_and_failed_switch_restore() {
    let core=std::env::current_exe().unwrap().with_file_name("sing-box.exe");
    if !core.exists() { std::fs::copy("dist/sing-box.exe", &core).unwrap(); }
    let mut db=Db::default();
    db.merge(String::new(),"trojan://a@localhost:443#First
trojan://b@localhost:443#Second
trojan://c@localhost:443#Broken").unwrap();
    let start=|db:&Db|{
        if db.selected==2{return Err("broken test profile".into())}
        let (_,profile)=links::parse(&db.items[db.selected].link).unwrap();
        let (job,_,_)=win::Job::probe(profile,true)?;
        Ok(job)
    };
    let mut session=Session{vpn:Some(start(&db).unwrap()),..Default::default()};
    assert!(select_server(&mut session,&mut db,1,|db|{assert_eq!(db.selected,1);Ok(())},start).is_ok());
    assert_eq!(db.selected,1);
    assert!(session.vpn.as_ref().unwrap().active());
    let res=select_server(&mut session,&mut db,2,|_|panic!("Broken profile must not be saved"),start);
    assert!(res.unwrap_err().contains("Прежний сервер восстановлен"));
    assert_eq!(db.selected,1);
    assert!(session.vpn.as_ref().unwrap().active());
}

static LOCK: Mutex<()> = Mutex::new(());
#[tauri::command]
async fn read() -> Res<Value> {
    let _guard = LOCK.lock().unwrap();
    let mut db = Db::read().inspect_err(|_| diag::log("read", "storage error"))?;
    db.folder = flow::path().display().to_string();
    let installed = flow::installed();
    let files = if installed.is_some() {
        win::strategies(&db.folder)
    } else {
        vec![]
    };
    if !files.contains(&db.strategy) {
        db.strategy = files.first().cloned().unwrap_or_default()
    }
    let mut v = db.view();
    v["flowVersion"] = json!(installed);
    v["flowExists"] = json!(flow::path().exists());
    v["files"] = json!(files);
    v["zapSettings"] = zap::settings();
    v["login"] = json!(startup::enabled());
    v["resume"] = json!(if std::env::args().nth(1).as_deref() == Some("--resume") {
        std::env::args().nth(2).unwrap_or_default()
    } else {
        String::new()
    });
    v["admin"] = json!(win::admin());
    Ok(v)
}
#[tauri::command]
async fn status(s: tauri::State<'_, Mutex<Session>>) -> Res<Value> {
    let mut a = s.lock().unwrap();
    if a.vpn.as_ref().is_some_and(|j| !j.active()) {
        diag::log("vpn", "unexpected exit");
        a.proxy = None;
        a.vpn = None
    }
    let sc = win::service("").unwrap_or(0);
    let zap = sc == 4 && win::service_ours();
    Ok(
        json!({"vpn":a.vpn.is_some(),"custom":a.custom,"warp":a.warp&&a.vpn.is_some(),"zap":zap,"service":sc,"external":sc<=1&&win::external()}),
    )
}
#[tauri::command]
async fn change(app: AppHandle, op: String, arg: String, i: usize) -> Res<String> {
    let name = if op.chars().all(|c| c.is_ascii_alphabetic()) && op.len() < 26 {
        op.clone()
    } else {
        "unknown".into()
    };
    diag::log(&name, "start");
    let result = action(app, op, arg, i).await;
    diag::result(&name, &result);
    result
}
async fn action(app: AppHandle, op: String, arg: String, i: usize) -> Res<String> {
    if op == "resetSwitch" {
        let state = app.state::<Mutex<Session>>();
        if state.lock().unwrap().vpn.is_some() {
            return Err("Сначала отключите VPN".into());
        }
        return tauri::async_runtime::spawn_blocking(recovery::reset)
            .await
            .map_err(|_| "Ошибка проверки правил")?;
    }
    if op == "logs" {
        let dir = flow::path().with_file_name("logs");
        std::process::Command::new("explorer.exe")
            .arg(dir)
            .spawn()
            .map_err(|_| "Не удалось открыть журнал")?;
        return Ok(String::new());
    }
    if op == "login" {
        startup::login(arg == "yes")?;
        return Ok(String::new());
    }
    if op == "elevate" {
        if flow::busy() {
            return Err("Дождитесь проверки Zapret".into());
        }
        startup::elevate(&arg)?;
        diag::log("restart", "elevated");
        app.exit(0);
        return Ok(String::new());
    }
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
    if op == "terms" {
        let url: Vec<u16> = "https://www.cloudflare.com/application/terms/"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let result = unsafe {
            windows_sys::Win32::UI::Shell::ShellExecuteW(
                std::ptr::null_mut(),
                std::ptr::null(),
                url.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if result as isize <= 32 {
            return Err("Не удалось открыть браузер".into());
        }
        return Ok(String::new());
    }
    let generated = if op == "warpGenerate" {
        let options = warp::Options::from_arg(&arg)?;
        Some(
            tauri::async_runtime::spawn_blocking(move || warp::generate(options))
                .await
                .map_err(|_| "Ошибка генерации")??,
        )
    } else {
        None
    };
    let picked = match op.as_str() {
        "ruleFile" => app
            .dialog()
            .file()
            .add_filter("Программа", &["exe"])
            .blocking_pick_file(),
        "warpImport" => app
            .dialog()
            .file()
            .add_filter("AmneziaWG / WireGuard", &["conf"])
            .blocking_pick_file(),
        "warpExport" => app
            .dialog()
            .file()
            .set_file_name("GoRe-AWG.conf")
            .add_filter("AmneziaWG / WireGuard", &["conf"])
            .blocking_save_file(),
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
    if matches!(op.as_str(), "zon" | "zoff" | "stop" | "strategy") && flow::busy() {
        return Err("Дождитесь проверки Flowseal".into());
    }
    if op == "off" {
        run.proxy = None;
        run.vpn = None;
        return Ok("Отключено".into());
    }
    if op == "zoff" {
        win::stop_wait()?;
        return Ok("Стратегия остановлена".into());
    }
    let mut d = Db::read()?;
    d.folder = flow::path().display().to_string();
    if op == "select" { return select_server(&mut run, &mut d, i, Db::save, |db|win::Job::vpn(db,false,false)); }
    if run.vpn.is_some()
        && !matches!(
            op.as_str(),
            "strategy"
                | "zon"
                | "stop"
                | "pref"
                | "ruleFile"
                | "ruleAdd"
                | "ruleRemove"
                | "routeMode"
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
        "remove" | "group" => d.remove(i, op == "group")?,
        "tun" if arg == "yes" && !win::admin() => {
            return Err("Для TUN нужны права администратора".into())
        }
        "warpMode" if arg == "tun" && !win::admin() => {
            return Err("Для TUN нужны права администратора".into())
        }
        "pref" => match arg.as_str() {
            "start_hidden" => d.prefs.start_hidden = i != 0,
            "hide_on_close" => d.prefs.hide_on_close = i != 0,
            "admin" => d.prefs.admin = i != 0,
            "vpn" => {
                if i != 0 && d.items.is_empty() {
                    return Err("Сначала добавьте сервер VPN".into());
                }
                d.prefs.vpn = i != 0;
                if i != 0 {
                    d.prefs.warp = false
                }
            }
            "warp" => {
                if i != 0 && d.warp.is_empty() {
                    return Err("Сначала создайте профиль AWG 2.0".into());
                }
                d.prefs.warp = i != 0;
                if i != 0 {
                    d.prefs.vpn = false
                }
            }
            "zap" => d.prefs.zap = i != 0,
            "probe_through_tunnel" => d.prefs.probe_through_tunnel = i != 0,
            _ => return Err("Неизвестный параметр".into()),
        },
        "routeMode" if matches!(arg.as_str(), "off" | "include" | "exclude") => d.prefs.mode = arg,
        "ruleAdd" => {
            let kind = ["process_name", "domain_suffix", "ip_cidr", "process_path"]
                .get(i)
                .ok_or("Неверное правило")?;
            d.prefs.add(kind, &arg)?
        }
        "ruleRemove" if i < d.prefs.rules.len() => {
            d.prefs.rules.remove(i);
        }
        "ruleFile" => {
            if let Some(p) = picked {
                d.prefs.add("process_path", &p)?
            }
        }
        "tun" => {d.tun = arg == "yes";d.prefs.system_proxy=arg=="system";},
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

        "warpGenerate" => {
            d.warp = generated.ok_or("Подтвердите условия Cloudflare")?;
            msg = "Профиль AWG 2.0 создан".into()
        }
        "warpMode" => {d.warp_tun = arg == "tun";d.prefs.warp_system_proxy=arg=="system";},
        "warpImport" => {
            if let Some(p) = picked {
                d.warp = warp::read(std::path::Path::new(&p))?;
                msg = "Профиль импортирован".into()
            }
        }
        "warpAdd" => {
            d.warp = warp::normalize(&arg)?;
            msg = "Профиль импортирован".into()
        }
        "warpExport" if !d.warp.is_empty() => {
            if let Some(p) = picked {
                warp::export(std::path::Path::new(&p), &d.warp)?;
                msg = "Профиль сохранён".into()
            }
        }
        "warpDelete" => d.warp.clear(),
        "on" | "json" | "warpOn" => {
            run.warp = op == "warpOn";
            run.custom = op == "json";
            let job = win::Job::vpn(&d, run.custom, run.warp)?;
            let proxy = !run.custom && if run.warp {!d.warp_tun && d.prefs.warp_system_proxy} else {!d.tun && d.prefs.system_proxy};
            if proxy {run.proxy=Some(system_proxy::Guard::start()?);}
            run.vpn=Some(job);
            return Ok("Подключено. Доступность сервера не проверена.".into());
        }
        "zon" => {
            if flow::installed().is_none() {
                return Err("Сначала установите Flowseal".into());
            }
            d.strategy = arg.clone();
            win::start_zap_service(&d, &arg)?;
            msg = "Стратегия запущена через службу zapret".into();
        }
        "stop" => {
            win::stop_wait()?;
            return Ok("Служба zapret остановлена".into());
        }
        _ => return Err("Действие недоступно".into()),
    }
    if d.items.is_empty() {
        d.prefs.vpn = false
    }
    if d.warp.is_empty() {
        d.prefs.warp = false
    }
    if run.vpn.is_some() && op.starts_with("rule") || run.vpn.is_some() && op == "routeMode" {
        msg = "Правила применятся при следующем подключении".into()
    }
    d.save()?;
    tray::set_hide(d.prefs.hide_on_close);
    Ok(msg)
}
#[tauri::command]
async fn update(app: AppHandle, install: bool) -> Res<String> {
    let name = if install {
        "updateInstall"
    } else {
        "updateCheck"
    };
    diag::log(name, "start");
    let result = updater_inner(app, install).await;
    diag::result(name, &result);
    result
}
async fn available_update(app: &AppHandle) -> Res<Option<String>> {
    let updater = app
        .updater_builder()
        .timeout(std::time::Duration::from_secs(18))
        .build()
        .map_err(|_| "Ошибка конфигурации")?;
    let release = updater
        .check()
        .await
        .map_err(|_| "GitHub недоступен или манифест не опубликован")?;
    Ok(release.map(|u| u.version))
}
fn start_update_loop(app: AppHandle) {
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(300));
        if let Ok(Some(version)) = tauri::async_runtime::block_on(available_update(&app)) {
            let _ = app.emit("update-available", version);
        }
    });
}
async fn updater_inner(app: AppHandle, install: bool) -> Res<String> {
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
        if flow::busy() {
            return Err("Дождитесь проверки Flowseal перед установкой".into());
        }
        {
            let state = app.state::<Mutex<Session>>();
            let mut r = state.lock().unwrap();
            r.vpn = None;
        }
        u.install(data)
            .map_err(|_| "Не удалось запустить установщик обновления")?;
    }
    Ok(u.version)
}
#[tauri::command]
fn window_control(window: tauri::WebviewWindow, action: String) -> Result<bool, String> {
    let error = |e: tauri::Error| e.to_string();
    let result = match action.as_str() {
        "state" => return window.is_maximized().map_err(error),
        "minimize" => window.minimize(),
        "toggle" => {
            if window.is_maximized().map_err(error)? {
                window.unmaximize()
            } else {
                window.maximize()
            }
        }
        "drag" => window.start_dragging(),
        "close" => window.close(),
        _ => return Err("Unknown window action".into()),
    }
    .map_err(error);
    diag::result(&format!("window.{action}"), &result);
    result?;
    Ok(window.is_maximized().unwrap_or(false))
}
#[tauri::command]
async fn probe_server(index: usize) -> Res<probe::Measurement> {
    let (profile, through_tunnel) = {
        let _guard = LOCK.lock().unwrap();
        let db = Db::read()?;
        let entry = db.items.get(index).ok_or("Выберите сервер")?;
        (links::parse(&entry.link).ok_or("Профиль не поддерживается")?.1, db.prefs.probe_through_tunnel)
    };
    let result = probe::measure(profile, through_tunnel).await;
    diag::result("probeServer", &result);
    result
}
fn main() {
    if std::env::args().nth(1).as_deref()==Some("--proxy-watch"){
        if std::env::args().nth(2).and_then(|s|s.parse().ok()).map_or(true,|pid|system_proxy::watchdog(pid).is_err()){diag::log("systemProxy","watchdog error");std::process::exit(1);}
        return;
    }
    system_proxy::recover_previous();
    if !startup::boot() {
        return;
    }
    let _ = rustls::crypto::ring::default_provider().install_default();
    tauri::Builder::default()
        .manage(Mutex::new(Session::default()))
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            tray::show(app)
        }))
        .setup(|app| {
            start_update_loop(app.handle().clone());
            if tray::setup(app).is_err() {
                diag::log("tray", "unavailable");
                tray::show(app.handle());
            }
            Ok(())
        })
        .on_window_event(|w, e| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = e {
                tray::close(w, api)
            }
        })
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            qr::import_qr,
            probe_server,
            read,
            status,
            change,
            update,
            flow::flow,
            zap::zap,
            startup::processes,
            window_control,
            clipboard::clipboard_text,
            tray::tray_show,
            tray::tray_update,
            diag::ui_event
        ])
        .build(tauri::generate_context!())
        .expect("GoRe")
        .run(|app, e| {
            if matches!(e, tauri::RunEvent::Exit) {
                if let Some(state)=app.try_state::<Mutex<Session>>(){if let Ok(mut session)=state.lock(){session.proxy=None;}}
                diag::log("app", "exit")
            }
        });
}
