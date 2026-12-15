use crate::{win, Res};
use serde_json::Value;
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

const ENDPOINT: &str = "https://www.gstatic.com/generate_204";
static IN_PROGRESS: AtomicUsize = AtomicUsize::new(0);

struct Slot;
impl Slot {
    fn acquire() -> Res<Self> {
        IN_PROGRESS
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < 4).then_some(count + 1)
            })
            .map_err(|_| "Уже проверяются четыре сервера. Повторите чуть позже.")?;
        Ok(Self)
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        IN_PROGRESS.fetch_sub(1, Ordering::Release);
    }
}

#[derive(serde::Serialize)]
pub struct Measurement {
    ms: u64,
    method: &'static str,
}

fn use_tunnel(profile: &Value, through_tunnel: bool) -> bool {
    through_tunnel || matches!(profile["type"].as_str(), Some("hysteria2" | "tuic"))
}

pub async fn measure(profile: Value, through_tunnel: bool) -> Res<Measurement> {
    let slot = Slot::acquire()?;
    if use_tunnel(&profile, through_tunnel) {
        let _slot = slot;
        let ms = measure_at(profile, ENDPOINT, false).await?;
        return Ok(Measurement {
            ms,
            method: "tunnel",
        });
    }
    let host = profile["server"]
        .as_str()
        .ok_or("Не указан сервер")?
        .to_owned();
    let port = profile["server_port"]
        .as_u64()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|&port| port != 0)
        .ok_or("Некорректный порт")?;
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("gore-tcp-probe".into())
        .spawn(move || {
            let _slot = slot;
            let _ = send.send(tcp(&host, port));
        })
        .map_err(|_| "Не удалось запустить проверку")?;
    let ms =
        tauri::async_runtime::spawn_blocking(move || receive.recv_timeout(Duration::from_secs(7)))
            .await
            .map_err(|_| "Не удалось выполнить проверку")?
            .map_err(|_| "Время проверки TCP истекло")??;
    Ok(Measurement { ms, method: "tcp" })
}

fn tcp(host: &str, port: u16) -> Res<u64> {
    use std::net::{TcpStream, ToSocketAddrs};
    let addresses = (host, port)
        .to_socket_addrs()
        .map_err(|_| "Не удалось определить адрес сервера")?;
    for address in addresses.take(3) {
        let start = Instant::now();
        if TcpStream::connect_timeout(&address, Duration::from_secs(2)).is_ok() {
            return Ok(start.elapsed().as_millis() as u64);
        }
    }
    Err("Сервер не ответил по TCP".into())
}

async fn measure_at(profile: Value, endpoint: &str, test: bool) -> Res<u64> {
    let (job, port, password) =
        tauri::async_runtime::spawn_blocking(move || win::Job::probe(profile, test))
            .await
            .map_err(|_| "Не удалось запустить проверку")??;
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{port}"))
        .map_err(|_| "Не удалось настроить проверку")?
        .basic_auth("gore-probe", &password);
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .https_only(!test)
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|_| "Не удалось создать клиент проверки")?;
    let start = Instant::now();
    let response = client.get(endpoint).send().await.map_err(|error| {
        if error.is_timeout() {
            "Туннель не ответил за 12 секунд"
        } else {
            "Не удалось выполнить запрос через туннель"
        }
    })?;
    if response.status() != reqwest::StatusCode::NO_CONTENT || !job.active() {
        return Err("Туннель не вернул ожидаемый ответ 204".into());
    }
    Ok(start.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        io::{Read, Write},
        net::{TcpListener, UdpSocket},
        process::{Command, Stdio},
    };

    #[test]
    fn fast_mode_checks_tcp_and_keeps_quic_measurements() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let profile = json!({"type":"vless","server":"127.0.0.1","server_port":listener.local_addr().unwrap().port()});
        assert!(!use_tunnel(&profile, false));
        assert!(use_tunnel(&profile, true));
        for kind in ["hysteria2", "tuic"] {
            assert!(use_tunnel(&json!({"type":kind}), false));
        }
        let result = tauri::async_runtime::block_on(measure(profile, false)).unwrap();
        assert_eq!(result.method, "tcp");
        assert!(listener.accept().is_ok());
    }

    #[test]
    fn checks_real_quic_tunnels() {
        let core = std::fs::canonicalize("dist/sing-box.exe").unwrap();
        let executable = std::env::current_exe().unwrap();
        let beside_test = executable.with_file_name("sing-box.exe");
        // Production resolves the core next to the executable. Cargo runs the test in deps/.
        if !beside_test.exists() {
            std::fs::copy(&core, &beside_test).unwrap();
        }
        let pem = Command::new(&core)
            .args(["generate", "tls-keypair", "localhost"])
            .output()
            .unwrap();
        assert!(pem.status.success());
        let pem = String::from_utf8(pem.stdout).unwrap();
        let (key, cert) = pem.split_once("-----BEGIN CERTIFICATE-----").unwrap();
        let cert = format!("-----BEGIN CERTIFICATE-----{cert}");
        const UUID: &str = "11111111-1111-4111-8111-111111111111";
        for kind in ["hysteria2", "tuic"] {
            let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
            let port = udp.local_addr().unwrap().port();
            let mut user = json!({"password":"local-fixture"});
            if kind == "tuic" {
                user["uuid"] = json!(UUID);
            }
            let config = json!({"log":{"disabled":true},"inbounds":[{
                "type":kind,"listen":"127.0.0.1","listen_port":port,"users":[user],
                "tls":{"enabled":true,"certificate":cert.lines().collect::<Vec<_>>(),
                       "key":key.trim().lines().collect::<Vec<_>>()}
            }],"outbounds":[{"type":"direct"}]});
            drop(udp);
            let mut server = Command::new(&core)
                .args(["run", "-c", "stdin"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            server
                .stdin
                .take()
                .unwrap()
                .write_all(config.to_string().as_bytes())
                .unwrap();
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let url = format!("http://{}/generate_204", listener.local_addr().unwrap());
            let responder = std::thread::spawn(move || {
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(13) {
                    if let Ok((mut stream, _)) = listener.accept() {
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut buf = [0; 2048];
                        let count = stream.read(&mut buf).unwrap();
                        assert!(String::from_utf8_lossy(&buf[..count]).contains("/generate_204"));
                        stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .unwrap();
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                false
            });
            std::thread::sleep(Duration::from_millis(300));
            let mut profile = json!({"type":kind,"tag":"vpn","server":"127.0.0.1","server_port":port,
                "password":"local-fixture","tls":{"enabled":true,"server_name":"localhost","certificate":cert.lines().collect::<Vec<_>>()}});
            if kind == "tuic" {
                profile["uuid"] = json!(UUID);
            }
            if kind == "hysteria2" {
                profile["up_mbps"] = json!(10);
                profile["down_mbps"] = json!(10);
            }
            let _ = rustls::crypto::ring::default_provider().install_default();
            let result = tauri::async_runtime::block_on(measure_at(profile, &url, true));
            let _ = server.kill();
            let _ = server.wait();
            assert!(responder.join().unwrap(), "{kind}: {result:?}");
            assert!(result.is_ok(), "{kind}: {result:?}");
        }
    }
}
