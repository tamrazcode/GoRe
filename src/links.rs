use crate::Res;
use base64::{engine::general_purpose::*, Engine};
use serde_json::{json, Value};
use url::Url;
fn decode(s: &str) -> Option<String> {
    let s = s.split_whitespace().collect::<String>();
    let s = s.trim_end_matches('=');
    String::from_utf8(
        STANDARD_NO_PAD
            .decode(s)
            .or_else(|_| URL_SAFE_NO_PAD.decode(s))
            .ok()?,
    )
    .ok()
}
fn un(s: &str) -> String {
    percent_encoding::percent_decode_str(s)
        .decode_utf8_lossy()
        .into_owned()
}
fn vmess(input: &str) -> Option<(String, Value)> {
    let v: Value = serde_json::from_str(&decode(input)?).ok()?;
    let field = |key: &str| v[key].as_str().unwrap_or("");
    let number = |key: &str| v[key].as_u64().or_else(|| field(key).parse().ok());
    let host = field("add");
    let port = u16::try_from(number("port")?)
        .ok()
        .filter(|port| *port > 0)?;
    let id = field("id");
    if host.is_empty() || id.is_empty() {
        return None;
    }
    let security = field("scy");
    let mut profile = json!({"tag":"vpn","type":"vmess","server":host,"server_port":port,"uuid":id,
        "security":if security.is_empty(){"auto"}else{security},"alter_id":number("aid").unwrap_or(0)});
    match field("net") {
        "" | "tcp" if matches!(field("type"), "" | "none") => {}
        "ws" => {
            profile["transport"] = json!({"type":"ws","path":field("path")});
            if !field("host").is_empty() {
                profile["transport"]["headers"] = json!({"Host":field("host")});
            }
        }
        "grpc" => profile["transport"] = json!({"type":"grpc","service_name":field("path")}),
        _ => return None,
    }
    match field("tls") {
        "" | "none" => {}
        "tls" => {
            profile["tls"] = json!({"enabled":true});
            if !field("sni").is_empty() {
                profile["tls"]["server_name"] = json!(field("sni"));
            }
        }
        _ => return None,
    }
    Some((
        if field("ps").is_empty() {
            host
        } else {
            field("ps")
        }
        .to_owned(),
        profile,
    ))
}

pub fn parse(input: &str) -> Option<(String, Value)> {
    if let Some(encoded) = input.trim().strip_prefix("vmess://") {
        return vmess(encoded);
    }
    let mut raw = input.trim().to_owned();
    if let Some(ss) = raw.strip_prefix("ss://") {
        let (body, tag) = ss.split_once('#').unwrap_or((ss, ""));
        if !body.contains('@') {
            let decoded = decode(body)?;
            let (creds, host) = decoded.rsplit_once('@')?;
            raw = format!("ss://{}@{}#{}", URL_SAFE_NO_PAD.encode(creds), host, tag);
        }
    }
    let u = Url::parse(&raw).ok()?;
    let q = |key: &str| {
        u.query_pairs()
            .find(|(k, _)| k == key)
            .map(|p| p.1.into_owned())
            .unwrap_or_default()
    };
    let host = u.host_str()?.trim_matches(['[', ']']);
    let label = u
        .fragment()
        .map(un)
        .filter(|x| !x.is_empty())
        .unwrap_or_else(|| host.to_string());
    let id = un(u.username());
    if id.is_empty() {
        return None;
    }
    let mut o = json!({"tag":"vpn","server":host,"server_port":u.port().unwrap_or(443)});
    let kind = match u.scheme() {
        "vless" => {
            o["uuid"] = json!(id);
            "vless"
        }
        "tuic" => {
            let password = un(u.password()?);
            if password.is_empty() {
                return None;
            }
            o["uuid"] = json!(id);
            o["password"] = json!(password);
            for key in ["congestion_control", "udp_relay_mode"] {
                let value = q(key);
                if !value.is_empty() {
                    o[key] = json!(value);
                }
            }
            "tuic"
        }
        "trojan" => {
            o["password"] = json!(id);
            "trojan"
        }
        "hy2" | "hysteria2" => {
            o["password"] = json!(id);
            if q("obfs") == "salamander" {
                o["obfs"] = json!({"type":"salamander","password":q("obfs-password")})
            }
            "hysteria2"
        }
        "ss" => {
            if !q("plugin").is_empty() {
                return None;
            }
            let creds = if let Some(p) = u.password() {
                format!("{}:{}", id, un(p))
            } else {
                decode(&id)?
            };
            let (m, p) = creds.split_once(':')?;
            o["method"] = json!(m);
            o["password"] = json!(p);
            "shadowsocks"
        }
        _ => return None,
    };
    o["type"] = json!(kind);
    let transport = q("type");
    match transport.as_str() {
        "" | "tcp" | "raw" => {}
        "ws" => {
            o["transport"] = json!({"type":"ws","path":q("path")});
            if !q("host").is_empty() {
                o["transport"]["headers"] = json!({"Host":q("host")})
            }
        }
        "grpc" => o["transport"] = json!({"type":"grpc","service_name":q("serviceName")}),
        "xhttp" | "splithttp" if kind == "vless" => {
            let path = {
                let p = q("path");
                if p.is_empty() {
                    "/".to_string()
                } else {
                    p
                }
            };
            let mode = {
                let m = q("mode");
                if m.is_empty() {
                    "auto".to_string()
                } else {
                    m
                }
            };
            if path.len() > 2048
                || path.chars().any(char::is_control)
                || !matches!(
                    mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one"
                )
            {
                return None;
            }
            let mut tr = json!({"type":"xhttp","path":path,"mode":mode});
            let host_header = q("host");
            if !host_header.is_empty() {
                if host_header.len() > 2048 || host_header.chars().any(char::is_control) {
                    return None;
                }
                tr["host"] = json!(host_header);
            }
            let extra = q("extra");
            if !extra.is_empty() {
                if extra.len() > 16384 {
                    return None;
                }
                let extra: Value = serde_json::from_str(&extra).ok()?;
                if !extra.is_object() {
                    return None;
                }
                tr["extra"] = extra;
            }
            let encryption = q("encryption");
            if !encryption.is_empty() {
                tr["encryption"] = json!(encryption);
            }
            o["transport"] = tr;
        }
        _ => return None,
    }
    if kind == "vless"
        && !matches!(transport.as_str(), "xhttp" | "splithttp")
        && !q("flow").is_empty()
    {
        o["flow"] = json!(q("flow"))
    }
    let sec = q("security");
    if !matches!(sec.as_str(), "" | "none" | "tls" | "reality") {
        return None;
    }
    if matches!(sec.as_str(), "tls" | "reality")
        || matches!(kind, "hysteria2" | "tuic")
        || kind == "trojan" && sec != "none"
    {
        let mut t = json!({"enabled":true});
        if !q("sni").is_empty() {
            t["server_name"] = json!(q("sni"))
        }
        if !q("alpn").is_empty() {
            t["alpn"] = json!(q("alpn").split(',').collect::<Vec<_>>())
        }
        if sec == "reality" || !q("fp").is_empty() {
            t["utls"] = json!({"enabled":true,"fingerprint":if q("fp").is_empty(){"chrome".into()}else{q("fp")}});
        }
        if sec == "reality" {
            if q("pbk").is_empty() {
                return None;
            }
            t["reality"] = json!({"enabled":true,"public_key":q("pbk"),"short_id":q("sid")})
        }
        o["tls"] = t;
    }
    Some((label, o))
}
pub fn lines(raw: &str) -> Vec<String> {
    let d = if raw.contains("://") {
        raw.to_string()
    } else {
        decode(raw).unwrap_or_default()
    };
    d.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .take(501)
        .map(str::to_string)
        .collect()
}
pub async fn fetch(s: &str) -> Res<String> {
    let url = Url::parse(s).map_err(|_| "Проверьте адрес подписки")?;
    if url.scheme() != "https" {
        return Err("Подписки принимаются только по HTTPS".into());
    }
    let mut response = reqwest::Client::builder()
        .https_only(true)
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("GoRe/0.2.0")
        .build()
        .map_err(|_| "Ошибка HTTPS")?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| "Не удалось загрузить подписку. Проверьте адрес и сеть.")?;
    let mut bytes = Vec::new();
    while let Some(c) = response.chunk().await.map_err(|_| "Ошибка загрузки")? {
        if bytes.len() + c.len() > 2097152 {
            return Err("Подписка больше 2 МБ".into());
        }
        bytes.extend_from_slice(&c);
    }
    String::from_utf8(bytes).map_err(|_| "Нужен текст или Base64".into())
}
pub const VPN_PORT: u16 = 20808;
pub const AWG_PORT: u16 = 20809;
pub fn config(out: Value, tun: bool) -> Value {
    config_port(out, tun, VPN_PORT)
}
pub fn config_port(out: Value, tun: bool, port: u16) -> Value {
    let mut c = json!({"log":{"level":"warn"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":port}],"outbounds":[out],"route":{"final":"vpn"}});
    if tun {
        c["inbounds"] = json!([{"type":"tun","address":["172.29.0.1/30"],"auto_route":true,"strict_route":true,"stack":"mixed"}]);
        c["dns"] = json!({"servers":[{"type":"local","tag":"local"},{"type":"https","tag":"remote","server":"1.1.1.1","detour":"vpn"}],"final":"remote"});
        c["route"] = json!({"auto_detect_interface":true,"default_domain_resolver":"local","rules":[{"port":53,"action":"hijack-dns"}],"final":"vpn"});
    }
    c
}
pub fn xray_config(out: &Value, port: u16) -> Res<Value> {
    let transport = out["transport"].as_object().ok_or("Нет XHTTP-транспорта")?;
    if transport.get("type").and_then(Value::as_str) != Some("xhttp") {
        return Err("Нет XHTTP-транспорта".into());
    }
    let host = out["server"].as_str().ok_or("Некорректный сервер XHTTP")?;
    let remote_port = out["server_port"]
        .as_u64()
        .filter(|&p| (1..=65535).contains(&p))
        .ok_or("Некорректный порт XHTTP")?;
    let id = out["uuid"].as_str().ok_or("Некорректный UUID")?;
    let mut user = json!({
        "id": id,
        "encryption": transport.get("encryption").and_then(Value::as_str).unwrap_or("none")
    });
    if let Some(flow) = out["flow"].as_str().filter(|f| !f.is_empty()) {
        user["flow"] = json!(flow);
    }
    let mut stream = json!({"network":"xhttp"});
    let tls = &out["tls"];
    if tls.is_object() {
        let fingerprint = tls["utls"]["fingerprint"]
            .as_str()
            .filter(|f| !f.is_empty())
            .unwrap_or("chrome");
        let sni = tls["server_name"].as_str().filter(|s| !s.is_empty());
        if tls["reality"].is_object() {
            stream["security"] = json!("reality");
            let mut reality = json!({
                "fingerprint": fingerprint,
                "publicKey": tls["reality"]["public_key"],
                "shortId": tls["reality"]["short_id"]
            });
            if let Some(sni) = sni {
                reality["serverName"] = json!(sni);
            }
            stream["realitySettings"] = reality;
        } else {
            stream["security"] = json!("tls");
            let mut settings = json!({"fingerprint": fingerprint});
            if let Some(sni) = sni {
                settings["serverName"] = json!(sni);
            }
            if let Some(alpn) = tls["alpn"].as_array() {
                settings["alpn"] = json!(alpn);
            }
            stream["tlsSettings"] = settings;
        }
    } else {
        stream["security"] = json!("none");
    }
    let mut xhttp = json!({
        "path": transport.get("path").cloned().unwrap_or_else(|| json!("/")),
        "mode": transport.get("mode").cloned().unwrap_or_else(|| json!("auto"))
    });
    if let Some(h) = transport.get("host") {
        xhttp["host"] = h.clone();
    }
    if let Some(e) = transport.get("extra") {
        xhttp["extra"] = e.clone();
    }
    stream["xhttpSettings"] = xhttp;
    Ok(json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "mixed", "settings": {"auth": "noauth", "udp": true}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": host, "port": remote_port, "users": [user]}]},
            "streamSettings": stream
        }]
    }))
}
pub fn tun_front(port: u16) -> Value {
    json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "tun", "address": ["172.29.0.1/30"], "auto_route": true, "strict_route": true, "stack": "mixed"}],
        "dns": {"servers": [{"type": "local", "tag": "local"}, {"type": "https", "tag": "remote", "server": "1.1.1.1", "detour": "vpn"}], "final": "remote"},
        "route": {"auto_detect_interface": true, "default_domain_resolver": "local", "rules": [{"port": 53, "action": "hijack-dns"}], "final": "vpn"},
        "outbounds": [{"type": "socks", "tag": "vpn", "server": "127.0.0.1", "server_port": port, "version": "5"}]
    })
}

#[test]
fn imports() {
    let x="vless://11111111-1111-4111-8111-111111111111@example.org:443?security=tls&type=ws&path=%2Fa#Example%20WS";
    let (name, o) = parse(x).unwrap();
    assert_eq!(name, "Example WS");
    assert_eq!(o["transport"]["path"], "/a");
    assert_eq!(lines(&STANDARD.encode(x)), vec![x]);
    assert!(parse("vless://x@y?type=kcp").is_none());
    assert_eq!(
        parse("ss://YWVzLTEyOC1nY206cGFzcw@example.org:80")
            .unwrap()
            .1["password"],
        "pass"
    );
    assert_eq!(
        parse("trojan://abc@example.org").unwrap().1["tls"]["enabled"],
        true
    );
    assert_eq!(
        parse("hy2://abc@example.org").unwrap().1["type"],
        "hysteria2"
    );
}
#[test]
fn xhttp_links() {
    let link = "vless://11111111-1111-4111-8111-111111111111@example.org:443?type=xhttp&security=reality&sni=www.example.com&fp=chrome&pbk=eGjsq-1bTItSi448hnpbXv6_8OamCZWoemCtrZMB3KU&sid=deadbeef&path=%2Fxh&host=cdn.example.org&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#NL%20XHTTP";
    let (label, o) = parse(link).unwrap();
    assert_eq!(label, "NL XHTTP");
    assert_eq!(o["type"], "vless");
    assert_eq!(o["transport"]["type"], "xhttp");
    assert_eq!(o["transport"]["path"], "/xh");
    assert_eq!(o["transport"]["host"], "cdn.example.org");
    assert_eq!(o["transport"]["mode"], "auto");
    assert_eq!(o["transport"]["extra"]["xPaddingBytes"], "100-1000");
    assert_eq!(o["tls"]["reality"]["short_id"], "deadbeef");
    let (_, alias) = parse(
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?type=splithttp&path=%2Fx#A",
    )
    .unwrap();
    assert_eq!(alias["transport"]["type"], "xhttp");
    assert_eq!(alias["transport"]["mode"], "auto");
    assert_eq!(alias["transport"]["path"], "/x");
    let (_, defaults) =
        parse("vless://11111111-1111-4111-8111-111111111111@example.org:443?type=xhttp#A").unwrap();
    assert_eq!(defaults["transport"]["path"], "/");
    assert_eq!(defaults["transport"]["mode"], "auto");
    assert!(parse("vless://x@y?type=xhttp&extra=notjson").is_none());
    assert!(parse("vless://x@y?type=xhttp&extra=%5B%5D").is_none());
    assert!(parse("vless://x@y?type=xhttp&mode=bogus").is_none());
    assert!(parse("trojan://x@y?type=xhttp").is_none());
    let c = xray_config(&o, 20808).unwrap();
    assert_eq!(c["inbounds"][0]["protocol"], "mixed");
    assert_eq!(c["inbounds"][0]["port"], 20808);
    assert_eq!(c["outbounds"][0]["protocol"], "vless");
    let s = &c["outbounds"][0]["streamSettings"];
    assert_eq!(s["network"], "xhttp");
    assert_eq!(s["security"], "reality");
    assert_eq!(
        s["realitySettings"]["publicKey"],
        "eGjsq-1bTItSi448hnpbXv6_8OamCZWoemCtrZMB3KU"
    );
    assert_eq!(s["xhttpSettings"]["path"], "/xh");
    assert_eq!(s["xhttpSettings"]["host"], "cdn.example.org");
    assert_eq!(s["xhttpSettings"]["extra"]["xPaddingBytes"], "100-1000");
    let users = &c["outbounds"][0]["settings"]["vnext"][0]["users"][0];
    assert_eq!(users["id"], "11111111-1111-4111-8111-111111111111");
    assert_eq!(users["encryption"], "none");
}

#[test]
fn validate_xhttp_configs_with_bundled_xray() {
    use std::{os::windows::process::CommandExt, process::Command};
    for sample in [
        "vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?type=xhttp&security=reality&sni=www.example.com&fp=chrome&pbk=eGjsq-1bTItSi448hnpbXv6_8OamCZWoemCtrZMB3KU&sid=07759ef874c6d4f8&path=%2Fxh&mode=auto#A",
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?type=xhttp&security=tls&sni=example.org&alpn=h2%2Chttp%2F1.1&path=%2Fx&host=cdn.example.org&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#B",
        "vless://11111111-1111-4111-8111-111111111111@10.0.0.10:80?type=splithttp&security=none&path=%2Fx#C",
    ] {
        let out = parse(sample).unwrap().1;
        let config = xray_config(&out, 20808).unwrap();
        let file = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        std::fs::write(file.path(), config.to_string()).unwrap();
        let result = Command::new("dist/xray.exe")
            .creation_flags(0x08000000)
            .args(["run", "-test", "-c"])
            .arg(file.path())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{sample} {}{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn validate_tun_front_with_bundled_core() {
    use crate::routes::Prefs;
    use std::{
        io::Write,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    let mut p = Prefs {
        mode: "include".into(),
        ..Default::default()
    };
    p.add("process_name", "firefox").unwrap();
    let mut c = tun_front(20809);
    assert_eq!(c["outbounds"][0]["type"], "socks");
    assert_eq!(c["outbounds"][0]["server_port"], 20809);
    p.apply(&mut c).unwrap();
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

#[test]
fn validate_generated_configs_with_bundled_core() {
    use std::{
        io::Write,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    let vmess = format!("vmess://{}", STANDARD.encode(r#"{"add":"example.org","port":"443","id":"11111111-1111-4111-8111-111111111111","net":"ws","type":"none","path":"/vm","tls":"tls"}"#));
    for sample in [
        vmess.as_str(),
        "tuic://11111111-1111-4111-8111-111111111111:secret@example.org:443?sni=example.org&congestion_control=bbr&udp_relay_mode=native",
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?security=tls&type=ws&path=%2Fa",
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=deadbeef&sni=example.org&flow=xtls-rprx-vision",
        "ss://YWVzLTEyOC1nY206cGFzcw@example.org:80",
        "trojan://abc@example.org",
        "hy2://abc@example.org",
    ] {
        for tun in [true,false] {
            let config=config(parse(sample).unwrap().1,tun);
            let mut child=Command::new("dist/sing-box.exe").creation_flags(0x08000000).args(["check","-c","stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(config.to_string().as_bytes()).unwrap();
            let result=child.wait_with_output().unwrap(); assert!(result.status.success(), "{sample} tun={tun} {result:?}");
        }
    }
}
