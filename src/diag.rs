use std::{fs, io::Write, sync::Mutex, time::SystemTime};
pub fn folder() -> std::path::PathBuf {
    crate::flow::path().with_file_name("logs")
}
static LOG: Mutex<()> = Mutex::new(());
pub fn log(event: &str, status: &str) {
    let Ok(_l) = LOG.lock() else { return };
    let root = folder();
    if fs::create_dir_all(&root).is_err() {
        return;
    }
    let file = root.join("GoRe.log");
    if file.metadata().is_ok_and(|m| m.len() > 1024 * 1024) {
        let _ = fs::rename(&file, root.join("previous.log"));
    }
    let timestamp = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(file) {
        let _ = writeln!(
            f,
            "{timestamp} {} {event} {status}",
            env!("CARGO_PKG_VERSION")
        );
    }
}
pub fn result<T>(name: &str, res: &crate::Res<T>) {
    if let Err(e) = res {
        let reason = if e.contains(['\\', '/', '@', '?', '\n', '\r']) || e.len() > 360 {
            "Ошибка операции"
        } else {
            e
        };
        log(name, &format!("error {reason}"))
    } else {
        log(name, "ok")
    }
}
#[tauri::command]
pub fn ui_event(event: String) {
    if matches!(
        event.as_str(),
        "home"
            | "servers"
            | "zapret"
            | "warp"
            | "routing"
            | "preferences"
            | "clipboard"
            | "clipboardError"
            | "uiError"
            | "cancel"
            | "ready"
            | "confirm"
    ) {
        log("ui", &event)
    }
}
