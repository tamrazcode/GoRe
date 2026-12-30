use crate::{links, store::Db, Res};
use std::{
    io::Write,
    mem::{size_of, zeroed},
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{
        JobObjects::*,
        Registry::{
            RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, RegSetKeyValueW, HKEY,
            HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, RRF_RT_REG_SZ,
        },
        Services::*,
        Threading::*,
    },
    UI::Shell::IsUserAnAdmin,
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
pub fn admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}
pub fn service(action: &str) -> Res<u32> {
    unsafe {
        let m = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if m.is_null() {
            return Err("Нет доступа к службам".into());
        }
        let s = OpenServiceW(
            m,
            wide("zapret").as_ptr(),
            SERVICE_QUERY_STATUS
                | match action {
                    "start" => SERVICE_START,
                    "stop" => SERVICE_STOP,
                    _ => 0,
                },
        );
        CloseServiceHandle(m);
        if s.is_null() {
            return if action == "" {
                Ok(0)
            } else {
                Err("Запустите GoRe от администратора".into())
            };
        }
        let mut info = zeroed();
        let ok = match action {
            "start" => StartServiceW(s, 0, null()),
            "stop" => ControlService(s, SERVICE_CONTROL_STOP, &mut info),
            _ => QueryServiceStatus(s, &mut info),
        };
        CloseServiceHandle(s);
        if ok == 0 {
            return Err("Не удалось выполнить команду службы".into());
        }
        Ok(info.dwCurrentState)
    }
}
pub fn stop_wait() -> Res<()> {
    match service("")? {
        0 | 1 => return Ok(()),
        3 => {}
        4 if admin() => {
            service("stop")?;
        }
        4 => unsafe {
            let sc = wide(&format!(
                r"{}\System32\sc.exe",
                std::env::var("SystemRoot").map_err(|_| "Нет системного каталога")?
            ));
            let ret = windows_sys::Win32::UI::Shell::ShellExecuteW(
                null_mut(),
                wide("runas").as_ptr(),
                sc.as_ptr(),
                wide("stop zapret").as_ptr(),
                null(),
                0,
            );
            if ret as isize <= 32 {
                return Err("Остановка службы отменена. Файлы не изменены.".into());
            }
        },
        _ => return Err("Служба меняет состояние. Повторите позже.".into()),
    }
    for _ in 0..100 {
        if service("")? <= 1 {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    Err("Служба zapret не остановилась. Обновление отменено.".into())
}
pub fn service_state_named(name: &str) -> Option<u32> {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let service = OpenServiceW(manager, wide(name).as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(manager);
            return None;
        }
        let mut info: SERVICE_STATUS = zeroed();
        let ok = QueryServiceStatus(service, &mut info);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            None
        } else {
            Some(info.dwCurrentState)
        }
    }
}
/// PID и код выхода службы zapret (для диагностики).
pub fn service_details() -> Option<(u32, u32)> {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let service = OpenServiceW(manager, wide("zapret").as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(manager);
            return None;
        }
        let mut info: SERVICE_STATUS_PROCESS = zeroed();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&mut info as *mut SERVICE_STATUS_PROCESS).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        );
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            return None;
        }
        let code = if info.dwWin32ExitCode != 0 {
            info.dwWin32ExitCode
        } else {
            info.dwServiceSpecificExitCode
        };
        Some((info.dwProcessId, code))
    }
}
pub fn service_strategy() -> Option<String> {
    unsafe {
        let key = wide(r"System\CurrentControlSet\Services\zapret");
        let value = wide("zapret-discord-youtube");
        let mut buffer = [0u16; 256];
        let mut len = (buffer.len() * 2) as u32;
        if RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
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
pub fn service_names_lower() -> Vec<String> {
    let mut names = Vec::new();
    unsafe {
        let mut key: HKEY = null_mut();
        let sub = wide(r"SYSTEM\CurrentControlSet\Services");
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.as_ptr(), 0, KEY_READ, &mut key) != 0 {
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
            names.push(String::from_utf16_lossy(&buffer[..len as usize]).to_ascii_lowercase());
            index += 1;
        }
        RegCloseKey(key);
    }
    names
}
pub fn processes_lower() -> Vec<String> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return vec![];
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        let mut names = vec![];
        while ok != 0 {
            names.push(
                String::from_utf16_lossy(&e.szExeFile)
                    .trim_end_matches('\0')
                    .to_ascii_lowercase(),
            );
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
        names
    }
}
pub fn remove_service(name: &str) -> Res<()> {
    let Some(state) = service_state_named(name) else {
        return Ok(());
    };
    if state > 1 {
        unsafe {
            let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
            if manager.is_null() {
                return Err(format!("Не удалось открыть службу {name}"));
            }
            let service = OpenServiceW(
                manager,
                wide(name).as_ptr(),
                SERVICE_STOP | SERVICE_QUERY_STATUS,
            );
            if !service.is_null() {
                let mut info: SERVICE_STATUS = zeroed();
                ControlService(service, SERVICE_CONTROL_STOP, &mut info);
                CloseServiceHandle(service);
            }
            CloseServiceHandle(manager);
        }
        for _ in 0..60 {
            match service_state_named(name) {
                None | Some(0) | Some(1) => break,
                _ => std::thread::sleep(std::time::Duration::from_millis(100)),
            }
        }
        if service_state_named(name).is_some_and(|s| s > 1) {
            return Err(format!("Служба {name} не остановилась"));
        }
    }
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(format!("Не удалось удалить службу {name}"));
        }
        let service = OpenServiceW(manager, wide(name).as_ptr(), 0x00010000);
        if service.is_null() {
            CloseServiceHandle(manager);
            return Ok(());
        }
        let ok = DeleteService(service);
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            Err(format!("Не удалось удалить службу {name}"))
        } else {
            Ok(())
        }
    }
}
pub fn service_binary_named(name: &str) -> Option<String> {
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return None;
        }
        let service = OpenServiceW(manager, wide(name).as_ptr(), SERVICE_QUERY_CONFIG);
        if service.is_null() {
            CloseServiceHandle(manager);
            return None;
        }
        let mut needed = 0u32;
        QueryServiceConfigW(service, null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseServiceHandle(service);
            CloseServiceHandle(manager);
            return None;
        }
        let size = (needed as usize + std::mem::size_of::<u64>() - 1) / std::mem::size_of::<u64>();
        let mut buffer = vec![0u64; size];
        let ok = QueryServiceConfigW(
            service,
            buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
            needed,
            &mut needed,
        );
        CloseServiceHandle(service);
        CloseServiceHandle(manager);
        if ok == 0 {
            return None;
        }
        let config = &*(buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW);
        if config.lpBinaryPathName.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *config.lpBinaryPathName.add(len) != 0 {
            len += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(
            config.lpBinaryPathName,
            len,
        )))
    }
}
pub fn service_binary() -> Option<String> {
    service_binary_named("zapret")
}
fn service_is_ours(binary: &str, dir: &Path) -> bool {
    let binary = binary.replace('/', "\\").to_ascii_lowercase();
    let binary = binary.trim_start_matches('"');
    let mut dir = dir
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    while dir.ends_with('\\') {
        dir.pop();
    }
    binary.starts_with(&format!("{}\\bin\\winws2.exe", dir))
}
pub fn service_owned() -> bool {
    let Some(binary) = service_binary() else {
        return false;
    };
    if service_is_ours(&binary, &crate::flow::path()) {
        return true;
    }
    crate::flow::legacy_path().is_some_and(|legacy| service_is_ours(&binary, &legacy))
}
pub fn service_ours() -> bool {
    service_owned()
}
fn install_service(command: &str, strategy: &str) -> Res<()> {
    unsafe {
        let manager = OpenSCManagerW(
            null(),
            null(),
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
        );
        if manager.is_null() {
            return Err("Запустите GoRe от имени администратора".into());
        }
        let name = wide("zapret");
        let display = wide("zapret");
        let binary = wide(command);
        let service = OpenServiceW(
            manager,
            name.as_ptr(),
            SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS,
        );
        let ok = if service.is_null() {
            let handle = CreateServiceW(
                manager,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                binary.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
            );
            if handle.is_null() {
                0
            } else {
                CloseServiceHandle(handle);
                1
            }
        } else {
            let result = ChangeServiceConfigW(
                service,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START,
                SERVICE_ERROR_NORMAL,
                binary.as_ptr(),
                null(),
                null_mut(),
                null(),
                null(),
                null(),
                display.as_ptr(),
            );
            CloseServiceHandle(service);
            result
        };
        if ok == 0 {
            CloseServiceHandle(manager);
            return Err("Не удалось установить службу zapret".into());
        }
        let service = OpenServiceW(manager, name.as_ptr(), SERVICE_CHANGE_CONFIG);
        if !service.is_null() {
            let description = wide("Zapret DPI bypass software");
            let info = SERVICE_DESCRIPTIONW {
                lpDescription: description.as_ptr() as *mut u16,
            };
            ChangeServiceConfig2W(
                service,
                SERVICE_CONFIG_DESCRIPTION,
                (&info as *const SERVICE_DESCRIPTIONW).cast(),
            );
            CloseServiceHandle(service);
        }
        CloseServiceHandle(manager);
        let key = wide(r"System\CurrentControlSet\Services\zapret");
        let value = wide("zapret-discord-youtube");
        let name_value = wide(strategy.strip_suffix(".bat").unwrap_or(strategy));
        RegSetKeyValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            REG_SZ,
            name_value.as_ptr().cast(),
            (name_value.len() * 2) as u32,
        );
    }
    Ok(())
}
fn start_service_wait() -> Res<()> {
    service("start")?;
    for _ in 0..60 {
        let state = service("")?;
        if state == 4 {
            return Ok(());
        }
        if state == 1 {
            let code = service_details().map(|(_, c)| c).unwrap_or(0);
            return Err(format!(
                "Служба zapret не запустилась (код {code}). Проверьте стратегию, антивирус и права."
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err("Служба zapret не запустилась вовремя".into())
}
pub fn start_zap_service(d: &Db, strategy: &str) -> Res<()> {
    if !admin() {
        return Err("Перезапустите GoRe от имени администратора".into());
    }
    let state = service("")?;
    if external() {
        return Err("Сначала остановите действующий Zapret".into());
    }
    if state > 1 {
        // Служба числится запущенной, но winws2 не работает: это зависшее
        // состояние. Свою службу останавливаем и переустанавливаем.
        if !service_ours() {
            return Err("Сначала остановите действующий Zapret".into());
        }
        stop_wait()?;
    }
    if !strategies(&d.folder).contains(&strategy.to_string())
        || !PathBuf::from(&d.folder).join("service.bat").is_file()
    {
        return Err("Проверьте папку Flowseal".into());
    }
    let command = crate::flow::service_command(Path::new(&d.folder), strategy)?;
    install_service(&command, strategy)?;
    start_service_wait()
}
pub fn strategies(dir: &str) -> Vec<String> {
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| {
            n.to_lowercase().starts_with("general")
                && n.to_lowercase().ends_with(".bat")
                && n.chars()
                    .all(|c| c.is_alphanumeric() || " ._()+-".contains(c))
        })
        .collect();
    files.sort_by_key(|s| (s.len(), s.clone()));
    files
}
pub struct Job(usize);
impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0 as _);
        }
    }
}
impl Job {
    fn new() -> Res<Self> {
        unsafe {
            let h = CreateJobObjectW(null(), null());
            if h.is_null() {
                return Err("Ошибка Job Object".into());
            }
            let job = Job(h as usize);
            let mut j: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            j.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                (&j as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) == 0
            {
                return Err("Ошибка контроля процесса".into());
            }
            Ok(job)
        }
    }
    pub fn stop_and_wait(&self) -> Res<()> {
        if self.active() && unsafe { TerminateJobObject(self.0 as _, 0) } == 0 {
            return Err("Не удалось остановить предыдущее подключение".into());
        }
        let start = std::time::Instant::now();
        while self.active() {
            if start.elapsed() >= std::time::Duration::from_secs(3) {
                return Err("Предыдущее подключение ещё завершает работу".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        Ok(())
    }
    pub fn active(&self) -> bool {
        unsafe {
            let mut j: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = zeroed();
            QueryInformationJobObject(
                self.0 as _,
                JobObjectBasicAccountingInformation,
                (&mut j as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            ) != 0
                && j.ActiveProcesses > 0
        }
    }
    fn spawn(
        job: &Job,
        mut cmd: Command,
        data: Option<&[u8]>,
        missing: &str,
    ) -> Res<std::process::Child> {
        if data.is_some() {
            cmd.stdin(Stdio::piped());
        }
        let mut child = cmd
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| missing.to_string())?;
        if unsafe { AssignProcessToJobObject(job.0 as _, child.as_raw_handle()) } == 0 {
            let _ = child.kill();
            return Err("Ошибка контроля VPN".into());
        }
        if let Some(data) = data {
            if let Some(mut pipe) = child.stdin.take() {
                pipe.write_all(data)
                    .map_err(|_| "Ошибка передачи профиля")?;
            }
        }
        Ok(child)
    }
    pub fn probe(out: serde_json::Value, test: bool) -> Res<(Self, u16, String)> {
        use serde_json::json;
        use windows_sys::Win32::Security::Cryptography::{
            BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        };
        let mut bytes = [0u8; 18];
        if unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        } != 0
        {
            return Err("Не удалось защитить локальный порт проверки".into());
        }
        let password: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let user = "gore-probe";
        let port = free_port()?;
        let folder = std::env::current_exe().map_err(|_| "Путь приложения недоступен")?;
        let job = Self::new()?;
        let mut child = if out["transport"]["type"] == "xhttp" {
            let mut cfg = links::xray_config(&out, port)?;
            // Xray's HTTP inbound supports explicit proxy authentication.
            cfg["inbounds"][0]["protocol"] = json!("http");
            cfg["inbounds"][0]["settings"] = json!({"accounts":[{"user":user,"pass":password}]});
            let file = tempfile::Builder::new()
                .prefix("gore-probe-")
                .suffix(".json")
                .tempfile()
                .map_err(|_| "Не удалось создать временную конфигурацию")?;
            std::fs::write(file.path(), cfg.to_string())
                .map_err(|_| "Не удалось сохранить конфигурацию Xray")?;
            let mut cmd = Command::new(folder.with_file_name("xray.exe"));
            cmd.args(["run", "-c"]).arg(file.path());
            let mut child = Self::spawn(&job, cmd, None, "Встроенный Xray недоступен")?;
            Self::await_probe_port(&mut child, port)?;
            child
        } else {
            let mut cfg = links::config(out, false);
            cfg["inbounds"][0]["listen_port"] = json!(port);
            cfg["inbounds"][0]["users"] = json!([{"username":user,"password":password}]);
            if !test {
                cfg["route"]["default_domain_resolver"] = json!("local");
                cfg["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
            }
            let mut cmd = Command::new(folder.with_file_name("sing-box.exe"));
            cmd.args(["run", "-c", "stdin"]);
            let mut child = Self::spawn(
                &job,
                cmd,
                Some(&serde_json::to_vec(&cfg).unwrap()),
                "Встроенный sing-box недоступен",
            )?;
            Self::await_probe_port(&mut child, port)?;
            child
        };
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok((job, port, password))
    }
    fn await_probe_port(child: &mut std::process::Child, port: u16) -> Res<()> {
        let start = std::time::Instant::now();
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        loop {
            if child
                .try_wait()
                .map_err(|_| "Не удалось проверить ядро")?
                .is_some()
            {
                return Err("Ядро не приняло профиль".into());
            }
            if std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_millis(50))
                .is_ok()
            {
                return Ok(());
            }
            if start.elapsed() >= std::time::Duration::from_secs(3) {
                return Err("Ядро не открыло порт проверки".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
    }
    pub fn vpn(d: &Db, custom: bool, warp: bool, port: u16) -> Res<Self> {
        let sb = std::env::current_exe()
            .unwrap()
            .with_file_name("sing-box.exe");
        let job = Self::new()?;
        let mut children = Vec::new();
        let mut files = Vec::new();
        if custom {
            let mut cmd = Command::new(&sb);
            if !d.xray.is_empty() {
                cmd = Command::new(&d.xray);
            }
            let path = PathBuf::from(&d.custom);
            if !path.is_file() {
                return Err("Выберите JSON".into());
            }
            cmd.current_dir(path.parent().unwrap())
                .args(["run", "-c", &d.custom]);
            children.push(Self::spawn(&job, cmd, None, "Не найдено ядро VPN")?);
        } else if warp {
            if d.warp_tun && !admin() {
                return Err("Для TUN запустите GoRe от имени администратора".into());
            }
            let mut c = crate::warp::config_port(&d.warp, d.warp_tun, port)?;
            if d.warp_tun {
                d.prefs.apply(&mut c)?
            }
            let data = serde_json::to_vec(&c).unwrap();
            let mut cmd = Command::new(&sb);
            cmd.args(["run", "-c", "stdin"]);
            children.push(Self::spawn(&job, cmd, Some(&data), "Не найдено ядро VPN")?);
        } else {
            if d.tun && !admin() {
                return Err("Для TUN запустите GoRe от имени администратора".into());
            }
            let item = d.items.get(d.selected).ok_or("Добавьте сервер")?;
            let (_, o) = links::parse(&item.link).ok_or("Формат не поддерживается")?;
            if o["transport"]["type"] == "xhttp" {
                let xray = std::env::current_exe().unwrap().with_file_name("xray.exe");
                let (config, front) = if d.tun {
                    let port = free_port()?;
                    let mut front = links::tun_front(port);
                    d.prefs.apply(&mut front)?;
                    (links::xray_config(&o, port)?, Some(front))
                } else {
                    (links::xray_config(&o, port)?, None)
                };
                let file = tempfile::Builder::new()
                    .prefix("gore-xray-")
                    .suffix(".json")
                    .tempfile()
                    .map_err(|_| "Нет временной папки")?;
                std::fs::write(file.path(), config.to_string())
                    .map_err(|_| "Ошибка подготовки Xray")?;
                let mut cmd = Command::new(&xray);
                cmd.args(["run", "-c"]).arg(file.path());
                children.push(Self::spawn(
                    &job,
                    cmd,
                    None,
                    "Не найден xray.exe. Переустановите GoRe.",
                )?);
                files.push(file);
                if let Some(front) = front {
                    let data = serde_json::to_vec(&front).unwrap();
                    let mut cmd = Command::new(&sb);
                    cmd.args(["run", "-c", "stdin"]);
                    children.push(Self::spawn(&job, cmd, Some(&data), "Не найдено ядро VPN")?);
                }
            } else {
                let mut c = links::config_port(o, d.tun, port);
                if d.tun {
                    d.prefs.apply(&mut c)?
                }
                let data = serde_json::to_vec(&c).unwrap();
                let mut cmd = Command::new(&sb);
                cmd.args(["run", "-c", "stdin"]);
                children.push(Self::spawn(&job, cmd, Some(&data), "Не найдено ядро VPN")?);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(if children.len() > 1 {
            700
        } else {
            450
        }));
        for child in &mut children {
            if child.try_wait().ok().flatten().is_some() {
                return Err(format!(
                    "Ядро не запустилось. Проверьте конфигурацию, права и порт {port}."
                ));
            }
        }
        if !job.active() {
            return Err(format!(
                "Ядро не запустилось. Проверьте конфигурацию, права и порт {port}."
            ));
        }
        drop(files);
        for mut child in children {
            std::thread::spawn(move || {
                if let Ok(code) = child.wait() {
                    crate::diag::log("coreExit", &code.to_string())
                }
            });
        }
        Ok(job)
    }
}
fn free_port() -> Res<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|_| "Нет свободного локального порта")?;
    listener
        .local_addr()
        .map(|a| a.port())
        .map_err(|_| "Нет свободного локального порта".into())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_path_owner() {
        assert!(service_is_ours(
            "\"C:\\Users\\A\\AppData\\Local\\GoRe\\zapret\\bin\\winws2.exe\" --chdir",
            Path::new(r"C:\Users\A\AppData\Local\GoRe\zapret")
        ));
        assert!(!service_is_ours(
            "\"C:\\Users\\A\\Desktop\\LAST ZAPRET\\bin\\winws2.exe\" --chdir",
            Path::new(r"C:\Users\A\AppData\Local\GoRe\zapret")
        ));
    }
}
pub fn external() -> bool {
    processes_lower()
        .iter()
        .any(|n| matches!(n.as_str(), "winws.exe" | "winws2.exe"))
}
