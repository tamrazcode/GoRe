use crate::{links, store::Db, Res};
use std::{
    io::Write,
    mem::{size_of, zeroed},
    os::windows::{io::AsRawHandle, process::CommandExt},
    path::PathBuf,
    process::{Command, Stdio},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    System::{JobObjects::*, Services::*, Threading::*},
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
    pub fn zap(d: &Db) -> Res<Self> {
        unsafe {
            if !admin() {
                return Err("Перезапустите GoRe от имени администратора".into());
            }
            if service("")? > 1 || external() {
                return Err("Сначала остановите действующий Zapret".into());
            }
            if !strategies(&d.folder).contains(&d.strategy)
                || !PathBuf::from(&d.folder).join("service.bat").is_file()
            {
                return Err("Проверьте папку Flowseal".into());
            }
            let job = Self::new()?;
            let mut si: STARTUPINFOW = zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            let mut pi = zeroed();
            let exe = wide(&format!(
                r"{}\System32\cmd.exe",
                std::env::var("SystemRoot").unwrap()
            ));
            let mut cmd = wide(&format!("cmd.exe /d /s /c \"\"{}\"\"", d.strategy));
            if CreateProcessW(
                exe.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_NO_WINDOW | CREATE_SUSPENDED,
                null(),
                wide(&d.folder).as_ptr(),
                &si,
                &mut pi,
            ) == 0
            {
                return Err("Не удалось запустить стратегию".into());
            }
            let ok = AssignProcessToJobObject(job.0 as _, pi.hProcess) != 0
                && ResumeThread(pi.hThread) != u32::MAX;
            if !ok {
                TerminateProcess(pi.hProcess, 1);
            }
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            if !ok {
                return Err("Windows не разрешила запуск".into());
            }
            Ok(job)
        }
    }
    pub fn vpn(d: &Db, custom: bool, warp: bool) -> Res<Self> {
        let sb = std::env::current_exe()
            .unwrap()
            .with_file_name("sing-box.exe");
        let mut cmd = Command::new(&sb);
        let mut data = vec![];
        if custom {
            let x = !d.xray.is_empty();
            if x {
                cmd = Command::new(&d.xray);
            }
            let path = PathBuf::from(&d.custom);
            if !path.is_file() {
                return Err("Выберите JSON".into());
            }
            cmd.current_dir(path.parent().unwrap())
                .args(["run", "-c", &d.custom]);
        } else if warp {
            if d.warp_tun && !admin() {
                return Err("Для TUN запустите GoRe от имени администратора".into());
            }
            let mut c = crate::warp::config(&d.warp, d.warp_tun)?;
            if d.warp_tun {
                d.prefs.apply(&mut c)?
            }
            data = serde_json::to_vec(&c).unwrap();
            cmd.args(["run", "-c", "stdin"]).stdin(Stdio::piped());
        } else {
            if d.tun && !admin() {
                return Err("Для TUN запустите GoRe от имени администратора".into());
            }
            let item = d.items.get(d.selected).ok_or("Добавьте сервер")?;
            let (_, o) = links::parse(&item.link).ok_or("Формат не поддерживается")?;
            let mut c = links::config(o, d.tun);
            if d.tun {
                d.prefs.apply(&mut c)?
            }
            data = serde_json::to_vec(&c).unwrap();
            cmd.args(["run", "-c", "stdin"]).stdin(Stdio::piped());
        }
        let job = Self::new()?;
        let mut child = cmd
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не найдено ядро VPN")?;
        if unsafe { AssignProcessToJobObject(job.0 as _, child.as_raw_handle()) } == 0 {
            let _ = child.kill();
            return Err("Ошибка контроля VPN".into());
        }
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(&data)
                .map_err(|_| "Ошибка передачи профиля")?;
        }
        std::thread::sleep(std::time::Duration::from_millis(450));
        std::thread::spawn(move || {
            if let Ok(code) = child.wait() {
                crate::diag::log("coreExit", &code.to_string())
            }
        });
        if !job.active() {
            return Err("Ядро не запустилось. Проверьте конфигурацию, права и порт 20808.".into());
        }
        Ok(job)
    }
}
pub fn external() -> bool {
    unsafe {
        use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if h == INVALID_HANDLE_VALUE {
            return true;
        }
        let mut e: PROCESSENTRY32W = zeroed();
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(h, &mut e);
        let mut found = false;
        while ok != 0 {
            let name = String::from_utf16_lossy(&e.szExeFile);
            if matches!(
                name.trim_end_matches('\0').to_lowercase().as_str(),
                "winws.exe" | "winws2.exe"
            ) {
                found = true;
                break;
            }
            ok = Process32NextW(h, &mut e);
        }
        CloseHandle(h);
        found
    }
}
