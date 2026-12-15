use crate::{links, Res};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    os::windows::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

fn run(dir: &Path, args: &[&str]) -> Res<()> {
    let exe = std::env::current_exe().unwrap().with_file_name("wgcf.exe");
    let mut child = Command::new(exe)
        .args(args)
        .current_dir(dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Не найден wgcf.exe. Переустановите GoRe.")?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "Ошибка wgcf")? {
            return if status.success() {
                Ok(())
            } else {
                Err("wgcf не получил профиль Cloudflare. Проверьте сеть или импортируйте готовый .conf.".into())
            };
        }
        if start.elapsed() > Duration::from_secs(50) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("Cloudflare не ответил вовремя".into());
        }
        std::thread::sleep(Duration::from_millis(150))
    }
}
pub fn generate() -> Res<String> {
    let tmp = tempfile::Builder::new()
        .prefix("gore-wg-")
        .tempdir()
        .map_err(|_| "Нет временной папки")?;
    run(tmp.path(), &["register", "--accept-tos"])?;
    run(tmp.path(), &["generate"])?;
    read(&tmp.path().join("wgcf-profile.conf"))
}
pub fn read(p: &Path) -> Res<String> {
    if fs::metadata(p).map_err(|_| "Профиль недоступен")?.len() > 65536 {
        return Err("Слишком большой файл профиля".into());
    }
    let s = fs::read_to_string(p).map_err(|_| "Не удалось прочитать .conf")?;
    config(&s, false)?;
    Ok(s)
}
pub fn export(p: &Path, s: &str) -> Res<()> {
    let mut f = fs::File::create_new(p).map_err(|_| "Выберите новое имя файла .conf")?;
    f.write_all(s.as_bytes())
        .map_err(|_| "Не удалось сохранить профиль".into())
}
pub fn config(s: &str, tun: bool) -> Res<Value> {
    let err = "Ожидается профиль WireGuard с одним узлом WARP";
    let mut private = "";
    let mut public = "";
    let mut endpoint = "";
    let mut addresses = vec![];
    let mut peers = 0;
    for line in s.lines() {
        let l = line
            .trim_start_matches('\u{feff}')
            .split('#')
            .next()
            .unwrap()
            .trim();
        if l.eq_ignore_ascii_case("[Peer]") {
            peers += 1
        }
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "privatekey" => private = v,
            "publickey" => public = v,
            "endpoint" => endpoint = v,
            "address" => {
                for addr in v.split(',').map(str::trim) {
                    let ip = addr
                        .split('/')
                        .next()
                        .unwrap()
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| err)?;
                    addresses.push(format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 }));
                }
            }
            "presharedkey" | "jc" | "postup" | "postdown" | "preup" | "predown" => {
                return Err(
                    "Используйте обычный WARP WireGuard без скриптов и расширений AmneziaWG."
                        .into(),
                )
            }
            _ => {}
        }
    }
    if peers != 1
        || addresses.is_empty()
        || [private, public]
            .iter()
            .any(|k| STANDARD.decode(k).map_or(true, |v| v.len() != 32))
    {
        return Err(err.into());
    }
    let (host, port) = endpoint.rsplit_once(':').ok_or(err)?;
    let port = port.parse::<u16>().map_err(|_| err)?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty()
        || port == 0
        || url::Host::parse(host).is_err() && host.parse::<std::net::Ipv6Addr>().is_err()
    {
        return Err(err.into());
    }
    let mut c = links::config(Value::Null, tun);
    c.as_object_mut().unwrap().remove("outbounds");
    if !tun {
        c["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
        c["route"]["default_domain_resolver"] = json!("local");
    }
    c["endpoints"] = json!([{"type":"wireguard","tag":"vpn","system":false,"mtu":1280,"address":addresses,"private_key":private,"peers":[{"address":host,"port":port,"public_key":public,"allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":25}]}]);
    Ok(c)
}
#[test]
fn profiles() {
    let s=format!("[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700::2/128\n[Peer]\nPublicKey = {}\nEndpoint = engage.cloudflareclient.com:2408",STANDARD.encode([1;32]),STANDARD.encode([2;32]));
    assert!(config("invalid", true).is_err());
    assert!(config(&(s.clone() + "\n[Peer]"), true).is_err());
    for tun in [true, false] {
        let c = config(&s, tun).unwrap();
        let mut child = Command::new("dist/sing-box.exe")
            .creation_flags(0x08000000)
            .args(["check", "-c", "stdin"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(c.to_string().as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    }
}
