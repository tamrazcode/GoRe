use crate::{links, Res};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Map, Value};
use std::{
    fs,
    io::Read,
    io::Write,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// Маска первого пакета (QUIC Initial), как в WARP-генераторе.
const DEFAULT_I1: &str = include_str!("warp_i1.txt");
/// Пара масок I1/I2 с SIP-запросом из того же генератора.
const SIP_MASK: &str = include_str!("warp_sip.txt");

#[derive(Clone)]
pub struct Options {
    pub mtu: u16,
    pub keepalive: u32,
    pub mask: String,
    pub country: String,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            mtu: 1280,
            keepalive: 25,
            mask: "quic".into(),
            country: "default".into(),
        }
    }
}

impl Options {
    /// Принимает JSON из интерфейса. Пустая строка и `accepted` дают параметры
    /// по умолчанию — так работают и старые вызовы.
    pub fn from_arg(arg: &str) -> Res<Self> {
        let arg = arg.trim();
        if arg.is_empty() || arg == "accepted" {
            return Ok(Self::default());
        }
        let v: Value = serde_json::from_str(arg).map_err(|_| "Некорректные параметры генерации")?;
        let mut o = Self::default();
        if let Some(mtu) = v["mtu"].as_u64() {
            if !(576..=9000).contains(&mtu) {
                return Err("MTU должен быть от 576 до 9000".into());
            }
            o.mtu = mtu as u16;
        }
        if let Some(k) = v["keepalive"].as_u64() {
            if k > 65535 {
                return Err("Keepalive должен быть от 0 до 65535".into());
            }
            o.keepalive = k as u32;
        }
        if let Some(m) = v["mask"].as_str() {
            if !matches!(m, "quic" | "sip" | "none") {
                return Err("Неизвестная маска I1".into());
            }
            o.mask = m.to_string();
        }
        if let Some(c) = v["country"].as_str() {
            if c != "default" && country_host(c).is_none() {
                return Err("Неизвестная страна сервера".into());
            }
            o.country = c.to_string();
        }
        Ok(o)
    }
}

fn temp_root() -> PathBuf {
    let system = std::env::temp_dir();
    if system.to_string_lossy().is_ascii() {
        return system;
    }
    let root = PathBuf::from(std::env::var_os("PUBLIC").unwrap_or_else(|| "C:\\Users\\Public".into()))
        .join("GoRe")
        .join("tmp");
    let _ = fs::create_dir_all(&root);
    root
}

/// При не-ASCII профиле запускаем wgcf из ASCII-папки, чтобы Windows и Go
/// не спотыкались о кириллицу в пути к exe.
fn wgcf_exe(dir: &Path) -> std::io::Result<PathBuf> {
    let source = std::env::current_exe()?.with_file_name("wgcf.exe");
    if source.to_string_lossy().is_ascii() {
        return Ok(source);
    }
    let target = dir.join("wgcf.exe");
    if !target.is_file() {
        fs::copy(&source, &target)?;
    }
    Ok(target)
}

fn run(dir: &Path, args: &[&str], proxy: Option<u16>) -> Res<()> {
    let exe = wgcf_exe(dir).map_err(|_| "Не найден wgcf.exe. Переустановите GoRe.")?;
    let mut cmd = Command::new(exe);
    cmd.args(args)
        .current_dir(dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(port) = proxy {
        let server = format!("http://127.0.0.1:{port}");
        cmd.env("HTTPS_PROXY", &server)
            .env("HTTP_PROXY", &server)
            .env("ALL_PROXY", &server)
            .env("NO_PROXY", "localhost,127.0.0.1");
    }
    let mut child = cmd
        .spawn()
        .map_err(|_| "Не найден wgcf.exe. Переустановите GoRe.")?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().map_err(|_| "Ошибка wgcf")? {
            let mut out = String::new();
            let mut err = String::new();
            if let Some(mut pipe) = child.stdout.take() {
                let _ = pipe.read_to_string(&mut out);
            }
            if let Some(mut pipe) = child.stderr.take() {
                let _ = pipe.read_to_string(&mut err);
            }
            return if status.success() {
                Ok(())
            } else {
                let detail = err
                    .lines()
                    .chain(out.lines())
                    .rev()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .unwrap_or("wgcf завершился с ошибкой");
                let detail: String = detail.chars().take(240).collect();
                Err(format!(
                    "wgcf не получил профиль Cloudflare: {detail}. Проверьте сеть или импортируйте готовый .conf."
                ))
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

fn uint(v: &str) -> Option<u64> {
    v.trim().parse::<u64>().ok()
}

/// Число или диапазон «min-max», как их пишет AmneziaWG.
fn ranged(v: &str) -> Option<Value> {
    let v = v.trim();
    if let Ok(n) = v.parse::<u64>() {
        return Some(json!(n));
    }
    let (a, b) = v.split_once('-')?;
    let a = a.trim().parse::<u64>().ok()?;
    let b = b.trim().parse::<u64>().ok()?;
    if a == 0 || a > b {
        return None;
    }
    Some(json!(format!("{a}-{b}")))
}

fn boolean(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" => Some(true),
        "off" | "false" | "no" | "0" => Some(false),
        _ => None,
    }
}

#[derive(Default)]
struct Profile {
    private: String,
    public: String,
    preshared: String,
    host: String,
    port: u16,
    addresses: Vec<String>,
    allowed: Vec<String>,
    mtu: u16,
    keepalive: Value,
    awg: Map<String, Value>,
}

fn invalid() -> String {
    "Ожидается профиль WireGuard или AmneziaWG с одним узлом WARP".into()
}

fn parse(s: &str) -> Res<Profile> {
    let err = invalid;
    let mut p = Profile {
        mtu: 1280,
        ..Default::default()
    };
    let mut endpoint = String::new();
    let mut peers = 0usize;
    for raw in s.lines() {
        let line = raw
            .trim_start_matches('\u{feff}')
            .split('#')
            .next()
            .unwrap()
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if line[1..line.len() - 1].trim().eq_ignore_ascii_case("peer") {
                peers += 1;
            }
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k.as_str() {
            "privatekey" => p.private = v.into(),
            "publickey" => p.public = v.into(),
            "presharedkey" => p.preshared = v.into(),
            "endpoint" => endpoint = v.into(),
            "address" => {
                for addr in v.split(',').map(str::trim).filter(|a| !a.is_empty()) {
                    let ip = addr
                        .split('/')
                        .next()
                        .unwrap()
                        .parse::<std::net::IpAddr>()
                        .map_err(|_| err())?;
                    let a = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
                    if !p.addresses.contains(&a) {
                        p.addresses.push(a);
                    }
                }
            }
            "allowedips" => {
                for a in v.split(',').map(str::trim).filter(|a| !a.is_empty()) {
                    if !p.allowed.iter().any(|x| x == a) {
                        p.allowed.push(a.to_string());
                    }
                }
            }
            "mtu" => {
                let m = v.parse::<u16>().map_err(|_| err())?;
                if !(576..=9000).contains(&m) {
                    return Err("Некорректный MTU в профиле".into());
                }
                p.mtu = m;
            }
            "persistentkeepalive" => {
                p.keepalive =
                    ranged(v).ok_or_else(|| "Некорректный PersistentKeepalive".to_string())?;
            }
            "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" => {
                let n = uint(v)
                    .filter(|n| *n <= u32::MAX as u64)
                    .ok_or_else(|| format!("Некорректное значение {k}"))?;
                p.awg.insert(k, json!(n));
            }
            "h1" | "h2" | "h3" | "h4" | "rekeyaftertime" | "rekeytimeout" | "rejectaftertime"
            | "keepalivetimeout" | "maxhandshakeattempts" => {
                let name = match k.as_str() {
                    "rekeyaftertime" => "rekey_after_time",
                    "rekeytimeout" => "rekey_timeout",
                    "rejectaftertime" => "reject_after_time",
                    "keepalivetimeout" => "keepalive_timeout",
                    "maxhandshakeattempts" => "max_handshake_attempts",
                    other => other,
                };
                let val = ranged(v).ok_or_else(|| format!("Некорректное значение {k}"))?;
                p.awg.insert(name.to_string(), val);
            }
            "contentpaddingaddition" => {
                p.awg.insert(
                    "content_padding_addition".into(),
                    ranged(v).ok_or("Некорректный ContentPaddingAddition")?,
                );
            }
            "randomtrailers" | "disablecookies" => {
                let name = if k == "randomtrailers" {
                    "random_trailers"
                } else {
                    "disable_cookies"
                };
                p.awg.insert(
                    name.into(),
                    json!(boolean(v).ok_or_else(|| format!("Некорректное значение {k}"))?),
                );
            }
            "headerprotectionkey" => {
                p.awg
                    .insert("header_protection_key".into(), json!(v));
            }
            "i1" | "i2" | "i3" | "i4" | "i5" => {
                p.awg.insert(k, json!(v));
            }
            _ => {}
        }
    }
    let (host, port) = endpoint.rsplit_once(':').ok_or_else(err)?;
    let port = port.parse::<u16>().map_err(|_| err())?;
    let host = host.trim_matches(['[', ']']);
    if host.is_empty()
        || port == 0
        || url::Host::parse(host).is_err() && host.parse::<std::net::Ipv6Addr>().is_err()
    {
        return Err(err());
    }
    p.host = host.to_string();
    p.port = port;
    if peers != 1 || p.addresses.is_empty() {
        return Err(err());
    }
    for k in [&p.private, &p.public] {
        if STANDARD.decode(k).map_or(true, |v| v.len() != 32) {
            return Err(err());
        }
    }
    if !p.preshared.is_empty() && STANDARD.decode(&p.preshared).map_or(true, |v| v.len() != 32) {
        return Err(err());
    }
    if p.allowed.is_empty() {
        p.allowed = vec!["0.0.0.0/0".into(), "::/0".into()];
    }
    if p.keepalive.is_null() {
        p.keepalive = json!(25);
    }
    Ok(p)
}

fn endpoint_text(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub fn read(p: &Path) -> Res<String> {
    if fs::metadata(p).map_err(|_| "Профиль недоступен")?.len() > 65536 {
        return Err("Слишком большой файл профиля".into());
    }
    let s = fs::read_to_string(p).map_err(|_| "Не удалось прочитать .conf")?;
    normalize(&s)
}

/// Проверяет текст .conf и возвращает его в пригодном для хранения виде.
pub fn normalize(s: &str) -> Res<String> {
    let mut s = s.trim().trim_start_matches('\u{feff}').to_string();
    if s.is_empty() {
        return Err("Вставьте содержимое .conf".into());
    }
    if s.len() > 65536 {
        return Err("Слишком большой файл профиля".into());
    }
    config(&s, false)?;
    if !s.ends_with('\n') {
        s.push('\n');
    }
    Ok(s)
}

pub fn export(p: &Path, s: &str) -> Res<()> {
    let mut f = fs::File::create_new(p).map_err(|_| "Выберите новое имя файла .conf")?;
    f.write_all(s.as_bytes())
        .map_err(|_| "Не удалось сохранить профиль".into())
}

pub fn config(s: &str, tun: bool) -> Res<Value> {
    config_port(s, tun, links::AWG_PORT)
}

pub fn config_port(s: &str, tun: bool, port: u16) -> Res<Value> {
    let p = parse(s)?;
    let mut c = links::config_port(Value::Null, tun, port);
    c.as_object_mut().unwrap().remove("outbounds");
    if !tun {
        c["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
        c["route"]["default_domain_resolver"] = json!("local");
    }
    let mut ep = json!({
        "type": "wireguard",
        "tag": "vpn",
        "system": false,
        "mtu": p.mtu,
        "address": p.addresses,
        "private_key": p.private
    });
    for (k, v) in p.awg {
        ep[k] = v;
    }
    let mut peer = json!({
        "address": p.host,
        "port": p.port,
        "public_key": p.public,
        "allowed_ips": p.allowed,
        "persistent_keepalive_interval": p.keepalive
    });
    if !p.preshared.is_empty() {
        peer["pre_shared_key"] = json!(p.preshared);
    }
    ep["peers"] = json!([peer]);
    c["endpoints"] = json!([ep]);
    Ok(c)
}

/// Краткие сведения о профиле для интерфейса, без ключей.
pub fn summary(s: &str) -> Value {
    let Ok(p) = parse(s) else {
        return json!({"kind": "", "endpoint": "", "mtu": 0});
    };
    let kind = if p.awg.contains_key("header_protection_key")
        || p.awg.contains_key("content_padding_addition")
        || p.awg.contains_key("random_trailers")
    {
        "AWG 3.x"
    } else if p.awg.is_empty() {
        "WireGuard"
    } else {
        "AWG 2.0"
    };
    json!({"kind": kind, "endpoint": endpoint_text(&p.host, p.port), "mtu": p.mtu})
}

fn next(seed: &mut u64, n: u64) -> u64 {
    let mut x = *seed;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *seed = x;
    x % n
}

const PORTS: &[u16] = &[
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946,
    955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281,
    7559, 8319, 8742, 8854, 8886,
];

fn pick_port(seed: &mut u64) -> u16 {
    PORTS[next(seed, PORTS.len() as u64) as usize]
}

/// Домены национальных серверов из warp-generation-config (llimonix).
fn country_host(country: &str) -> Option<&'static str> {
    match country {
        "fi" => Some("fi.llimonix.pw"),
        "nl" => Some("nl.llimonix.pw"),
        "pl" => Some("pl.llimonix.pw"),
        "lv" => Some("lv.llimonix.pw"),
        "de" => Some("de.llimonix.pw"),
        "ee" => Some("ee.llimonix.pw"),
        "ru" => Some("ru0.llimonix.pw"),
        "lte-fi" => Some("tel.fi.llimonix.pw"),
        "lte-pl" => Some("tel.pl.llimonix.pw"),
        "lte-de" => Some("tel.de.llimonix.pw"),
        _ => None,
    }
}

fn endpoint_for(country: &str, seed: &mut u64) -> (String, u16) {
    if let Some(host) = country_host(country) {
        return (host.to_string(), pick_port(seed));
    }
    pick_endpoint(seed)
}

fn pick_endpoint(seed: &mut u64) -> (String, u16) {
    const HOSTS: &[&str] = &[
        "engage.cloudflareclient.com",
        "162.159.192.",
        "162.159.195.",
        "188.114.96.",
        "188.114.97.",
        "188.114.98.",
        "188.114.99.",
        "8.6.112.",
        "8.34.70.",
        "8.34.146.",
        "8.35.211.",
        "8.39.125.",
        "8.39.204.",
        "8.39.214.",
        "8.47.69.",
    ];
    let h = HOSTS[next(seed, HOSTS.len() as u64) as usize];
    let host = if h.ends_with('.') {
        format!("{h}{}", next(seed, 10) + 1)
    } else {
        h.to_string()
    };
    let port = pick_port(seed);
    (host, port)
}

fn awg_conf(p: &Profile, mask: &str) -> String {
    let mut s = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}\nDNS = 1.1.1.1, 1.0.0.1\nMTU = {}\n\
         Jc = 6\nJmin = 10\nJmax = 50\nS1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n",
        p.private,
        p.addresses.join(", "),
        p.mtu,
    );
    match mask {
        "sip" => {
            s.push_str(SIP_MASK.trim_end());
            s.push('\n');
        }
        "none" => {}
        _ => {
            s.push_str("I1 = ");
            s.push_str(DEFAULT_I1.trim());
            s.push('\n');
        }
    }
    s.push_str(&format!(
        "\n[Peer]\nPublicKey = {}\nAllowedIPs = {}\nEndpoint = {}\n",
        p.public,
        p.allowed.join(", "),
        endpoint_text(&p.host, p.port),
    ));
    if let Some(k) = p.keepalive.as_u64() {
        if k > 0 {
            s.push_str(&format!("PersistentKeepalive = {k}\n"));
        }
    }
    s
}

pub fn generate(opts: Options) -> Res<String> {
    let tmp = tempfile::Builder::new()
        .prefix("gore-wg-")
        .tempdir_in(temp_root())
        .map_err(|_| "Нет временной папки")?;
    if let Err(first) = run(tmp.path(), &["register", "--accept-tos"], None) {
        // Короткий повтор: Cloudflare иногда отвечает 429/обрывом на первый запрос.
        std::thread::sleep(Duration::from_millis(1200));
        let _ = fs::remove_file(tmp.path().join("wgcf-account.toml"));
        run(tmp.path(), &["register", "--accept-tos"], None)
            .map_err(|second| format!("{first} Повторная попытка: {second}"))?;
    }
    run(tmp.path(), &["generate"], None)?;
    let raw = fs::read_to_string(tmp.path().join("wgcf-profile.conf"))
        .map_err(|_| "wgcf не сохранил профиль")?;
    let mut profile = parse(&raw)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let mut seed = nanos ^ ((std::process::id() as u64) << 32) ^ 0x5deece66d;
    let (host, port) = endpoint_for(&opts.country, &mut seed);
    profile.host = host;
    profile.port = port;
    profile.mtu = opts.mtu;
    profile.keepalive = json!(opts.keepalive);
    Ok(awg_conf(&profile, &opts.mask))
}

#[cfg(test)]
fn check_with_bundled(c: &Value, label: &str) {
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
    assert!(
        output.status.success(),
        "{label}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn profiles() {
    let s = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700::2/128\n\
         [Peer]\nPublicKey = {}\nEndpoint = engage.cloudflareclient.com:2408",
        STANDARD.encode([1; 32]),
        STANDARD.encode([2; 32])
    );
    assert!(config("invalid", true).is_err());
    assert!(config(&(s.clone() + "\n[Peer]"), true).is_err());
    for tun in [true, false] {
        let c = config(&s, tun).unwrap();
        check_with_bundled(&c, &format!("plain tun={tun}"));
    }
}

#[test]
fn awg2_profile() {
    let s = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700::2/128\nDNS = 1.1.1.1\n\
         MTU = 1280\nJc = 6\nJmin = 10\nJmax = 50\nS1 = 0\nS2 = 0\nS3 = 0\nS4 = 0\nH1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n\
         I1 = {}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = engage.cloudflareclient.com:2408\nPersistentKeepalive = 25",
        STANDARD.encode([1; 32]),
        DEFAULT_I1.trim(),
        STANDARD.encode([2; 32])
    );
    let info = summary(&s);
    assert_eq!(info["kind"], "AWG 2.0");
    assert_eq!(info["endpoint"], "engage.cloudflareclient.com:2408");
    let normalized = normalize(&s).unwrap();
    assert_eq!(summary(&normalized)["kind"], "AWG 2.0");
    for tun in [true, false] {
        let c = config(&s, tun).unwrap();
        let ep = &c["endpoints"][0];
        assert_eq!(ep["jc"], 6);
        assert_eq!(ep["jmin"], 10);
        assert_eq!(ep["jmax"], 50);
        assert_eq!(ep["s4"], 0);
        assert_eq!(ep["h1"], 1);
        assert_eq!(ep["i1"], DEFAULT_I1.trim());
        assert_eq!(ep["peers"][0]["persistent_keepalive_interval"], 25);
        check_with_bundled(&c, &format!("awg2 tun={tun}"));
    }
}

#[test]
fn awg_extension_fields() {
    let s = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32\nMTU = 1280\n\
         Jc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\nS3 = 30\nS4 = 40\n\
         H1 = 100-200\nH2 = 300\nH3 = 400-500\nH4 = 600\nI2 = <b 0x0102>\nI5 = <r 16>\n\
         [Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = [2606:4700::1]:2408\n\
         AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25",
        STANDARD.encode([1; 32]),
        STANDARD.encode([2; 32]),
        STANDARD.encode([3; 32])
    );
    let c = config(&s, false).unwrap();
    let ep = &c["endpoints"][0];
    assert_eq!(ep["h1"], "100-200");
    assert_eq!(ep["h2"], 300);
    assert_eq!(ep["h3"], "400-500");
    assert_eq!(ep["i2"], "<b 0x0102>");
    assert_eq!(ep["i5"], "<r 16>");
    assert_eq!(ep["peers"][0]["address"], "2606:4700::1");
    assert_eq!(ep["peers"][0]["pre_shared_key"], STANDARD.encode([3; 32]));
    assert_eq!(summary(&s)["endpoint"], "[2606:4700::1]:2408");
    check_with_bundled(&c, "awg extension fields");
    assert!(config(&s.replace("H1 = 100-200", "H1 = 200-100"), false).is_err());
    assert!(config(&s.replace("Jmin = 40", "Jmin = bad"), false).is_err());
    assert!(config(&s.replace("MTU = 1280", "MTU = 100"), false).is_err());
}

#[test]
fn generated_conf_roundtrip() {
    let raw = format!(
        "[Interface]\nPrivateKey = {}\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\n\
         DNS = 1.1.1.1, 1.0.0.1\nMTU = 1280\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\n\
         Endpoint = engage.cloudflareclient.com:2408",
        STANDARD.encode([1; 32]),
        STANDARD.encode([2; 32])
    );
    let mut p = parse(&raw).unwrap();
    let (host, port) = pick_endpoint(&mut 42);
    p.host = host;
    p.port = port;
    let text = awg_conf(&p, "quic");
    assert!(text.contains("Jc = 6"));
    assert!(text.contains("Jmin = 10"));
    assert!(text.contains("Jmax = 50"));
    assert!(text.contains("I1 = <b 0x"));
    assert!(text.contains("Endpoint = "));
    let c = config(&text, true).unwrap();
    assert_eq!(c["endpoints"][0]["i1"], DEFAULT_I1.trim());
    assert_eq!(c["endpoints"][0]["jc"], 6);
    assert_eq!(summary(&text)["kind"], "AWG 2.0");
    check_with_bundled(&config(&text, true).unwrap(), "generated");
    check_with_bundled(&config(&text, false).unwrap(), "generated proxy");

    let sip = awg_conf(&p, "sip");
    assert!(sip.contains("I1 = <b 0x494e"));
    assert!(sip.contains("I2 = <b 0x"));
    assert_eq!(summary(&sip)["kind"], "AWG 2.0");
    check_with_bundled(&config(&sip, false).unwrap(), "generated sip");

    let none = awg_conf(&p, "none");
    assert!(!none.contains("I1 ="));
    check_with_bundled(&config(&none, false).unwrap(), "generated no mask");

    let mut custom = p;
    custom.mtu = 1380;
    custom.keepalive = json!(40);
    let text = awg_conf(&custom, "quic");
    assert!(text.contains("MTU = 1380"));
    assert!(text.contains("PersistentKeepalive = 40"));
    let c = config(&text, true).unwrap();
    assert_eq!(c["endpoints"][0]["mtu"], 1380);
    assert_eq!(c["endpoints"][0]["peers"][0]["persistent_keepalive_interval"], 40);
    check_with_bundled(&c, "generated custom");
}

#[test]
fn generation_options() {
    let d = Options::from_arg("accepted").unwrap();
    assert_eq!((d.mtu, d.keepalive, d.mask.as_str()), (1280, 25, "quic"));
    assert_eq!(d.country.as_str(), "default");
    let o = Options::from_arg(r#"{"mtu":1380,"keepalive":40,"mask":"sip"}"#).unwrap();
    assert_eq!((o.mtu, o.keepalive, o.mask.as_str()), (1380, 40, "sip"));
    let c = Options::from_arg(r#"{"country":"lte-de"}"#).unwrap();
    assert_eq!(c.country.as_str(), "lte-de");
    assert!(Options::from_arg(r#"{"mtu":100}"#).is_err());
    assert!(Options::from_arg(r#"{"keepalive":99999}"#).is_err());
    assert!(Options::from_arg(r#"{"mask":"bad"}"#).is_err());
    assert!(Options::from_arg(r#"{"country":"mars"}"#).is_err());
    assert!(Options::from_arg("not json").is_err());
}

#[test]
fn country_endpoints() {
    for (country, host) in [
        ("fi", "fi.llimonix.pw"),
        ("nl", "nl.llimonix.pw"),
        ("pl", "pl.llimonix.pw"),
        ("lv", "lv.llimonix.pw"),
        ("de", "de.llimonix.pw"),
        ("ee", "ee.llimonix.pw"),
        ("ru", "ru0.llimonix.pw"),
        ("lte-fi", "tel.fi.llimonix.pw"),
        ("lte-pl", "tel.pl.llimonix.pw"),
        ("lte-de", "tel.de.llimonix.pw"),
    ] {
        let mut seed = 42;
        let (got, port) = endpoint_for(country, &mut seed);
        assert_eq!(got, host, "{country}");
        assert!(PORTS.contains(&port), "{country}: {port}");
    }
    let mut seed = 42;
    let (host, port) = endpoint_for("default", &mut seed);
    assert!(host == "engage.cloudflareclient.com" || host.matches('.').count() == 3);
    assert!(PORTS.contains(&port));
    assert!(country_host("mars").is_none());
}
