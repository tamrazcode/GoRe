use crate::{diag, Res};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use winreg::{enums::*, RegKey, RegValue};

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(handle: isize, option: u32, buffer: *mut u8, size: u32) -> i32;
}
fn notify() {
    unsafe {
        InternetSetOptionW(0, 39, std::ptr::null_mut(), 0);
        InternetSetOptionW(0, 37, std::ptr::null_mut(), 0);
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Value(u32, Vec<u8>);
#[derive(Serialize, Deserialize)]
struct Change {
    name: String,
    before: Option<Value>,
    applied: Option<Value>,
}
fn read(key: &RegKey, name: &str) -> std::io::Result<Option<Value>> {
    match key.get_raw_value(name) {
        Ok(v) => Ok(Some(Value(v.vtype as u32, v.bytes.into_owned()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn write(key: &RegKey, name: &str, value: &Option<Value>) -> std::io::Result<()> {
    match value {
        Some(Value(kind, bytes)) => {
            let vtype = match *kind {
                0 => REG_NONE,
                1 => REG_SZ,
                2 => REG_EXPAND_SZ,
                3 => REG_BINARY,
                4 => REG_DWORD,
                7 => REG_MULTI_SZ,
                11 => REG_QWORD,
                _ => return Err(std::io::Error::other("Unsupported registry value")),
            };
            key.set_raw_value(
                name,
                &RegValue {
                    vtype,
                    bytes: bytes.clone().into(),
                },
            )
        }
        None => match key.delete_value(name) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        },
    }
}
fn restore(key: &RegKey, changes: &[Change]) -> std::io::Result<()> {
    for change in changes.iter().rev() {
        if read(key, &change.name)? == change.applied {
            write(key, &change.name, &change.before)?;
        }
    }
    notify();
    Ok(())
}
fn paths() -> std::io::Result<(PathBuf, File)> {
    let dir = crate::flow::path().with_file_name("system-proxy");
    fs::create_dir_all(&dir)?;
    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(dir.join("lock"))?;
    Ok((dir.join("restore.json"), lease))
}
fn recover(key: &RegKey, journal: &std::path::Path) -> std::io::Result<()> {
    if journal.exists() {
        let changes: Vec<Change> = serde_json::from_slice(&fs::read(journal)?)?;
        restore(key, &changes)?;
        fs::remove_file(journal)?;
    }
    Ok(())
}
fn registry() -> std::io::Result<RegKey> {
    RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(KEY, KEY_READ | KEY_WRITE)
}
pub fn recover_previous() {
    if let Ok((journal, _lease)) = paths() {
        if let Err(e) = registry().and_then(|key| recover(&key, &journal)) {
            diag::log(
                "systemProxyRecovery",
                &format!("error {:?}", e.raw_os_error()),
            );
        }
    }
}
fn set_proxy(key: &RegKey, journal: &std::path::Path, port: u16) -> std::io::Result<Vec<Change>> {
    let address = format!("127.0.0.1:{port}")
        .encode_utf16()
        .chain(Some(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut changes = vec![];
    for (name, applied) in [
        ("AutoConfigURL", None),
        ("ProxyOverride", None),
        ("ProxyServer", Some(Value(1, address))),
        ("ProxyEnable", Some(Value(4, 1u32.to_le_bytes().to_vec()))),
    ] {
        let before = read(key, name)?;
        if before
            .as_ref()
            .is_some_and(|v| !matches!(v.0, 0 | 1 | 2 | 3 | 4 | 7 | 11))
        {
            return Err(std::io::Error::other("Unsupported registry value"));
        }
        changes.push(Change {
            name: name.into(),
            before,
            applied,
        });
    }
    let mut file = tempfile::NamedTempFile::new_in(journal.parent().unwrap())?;
    serde_json::to_writer(&mut file, &changes)?;
    file.as_file().sync_all()?;
    file.persist(journal)?;
    for change in &changes {
        write(key, &change.name, &change.applied)?;
    }
    notify();
    Ok(changes)
}
pub fn watchdog(pid: u32, port: u16) -> std::io::Result<()> {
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
    let (journal, _lease) = paths()?;
    let key = registry()?;
    recover(&key, &journal)?;
    if let Err(e) = set_proxy(&key, &journal, port) {
        let _ = recover(&key, &journal);
        return Err(e);
    }
    diag::log("systemProxy", "enabled");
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
    let restored = recover(&key, &journal);
    diag::log(
        "systemProxy",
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
    pub fn start(port: u16) -> Res<Self> {
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(&address, std::time::Duration::from_secs(1))
            .is_err()
        {
            return Err("Локальный прокси GoRe не отвечает".into());
        }
        let mut child = Command::new(std::env::current_exe().map_err(|_| "GoRe.exe недоступен")?)
            .arg("--proxy-watch")
            .arg(std::process::id().to_string())
            .arg(port.to_string())
            .creation_flags(0x08000000)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Не удалось запустить восстановление прокси")?;
        let mut line = String::new();
        let ready = BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .is_ok()
            && line.trim() == "ready";
        let guard = Self(child);
        if ready {
            Ok(guard)
        } else {
            Err("Windows не применила системный прокси".into())
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.wait();
    }
}
