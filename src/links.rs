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
pub fn parse(input: &str) -> Option<(String, Value)> {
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
            if !q("flow").is_empty() {
                o["flow"] = json!(q("flow"))
            }
            "vless"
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
    match q("type").as_str() {
        "" | "tcp" | "raw" => {}
        "ws" => {
            o["transport"] = json!({"type":"ws","path":q("path")});
            if !q("host").is_empty() {
                o["transport"]["headers"] = json!({"Host":q("host")})
            }
        }
        "grpc" => o["transport"] = json!({"type":"grpc","service_name":q("serviceName")}),
        _ => return None,
    }
    let sec = q("security");
    if !matches!(sec.as_str(), "" | "none" | "tls" | "reality") {
        return None;
    }
    if matches!(sec.as_str(), "tls" | "reality")
        || kind == "hysteria2"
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
pub fn config(out: Value, tun: bool) -> Value {
    let mut c = json!({"log":{"level":"warn"},"inbounds":[{"type":"mixed","listen":"127.0.0.1","listen_port":20808}],"outbounds":[out],"route":{"final":"vpn"}});
    if tun {
        c["inbounds"] = json!([{"type":"tun","address":["172.29.0.1/30"],"auto_route":true,"strict_route":true,"stack":"mixed"}]);
        c["dns"] = json!({"servers":[{"type":"local","tag":"local"},{"type":"https","tag":"remote","server":"1.1.1.1","detour":"vpn"}],"final":"remote"});
        c["route"] = json!({"auto_detect_interface":true,"default_domain_resolver":"local","rules":[{"port":53,"action":"hijack-dns"}],"final":"vpn"});
    }
    c
}
#[test]
fn imports() {
    let x="vless://11111111-1111-4111-8111-111111111111@example.org:443?security=tls&type=ws&path=%2Fa#Example%20WS";
    let (name, o) = parse(x).unwrap();
    assert_eq!(name, "Example WS");
    assert_eq!(o["transport"]["path"], "/a");
    assert_eq!(lines(&STANDARD.encode(x)), vec![x]);
    assert!(parse("vless://x@y?type=xhttp").is_none());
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
fn validate_generated_configs_with_bundled_core() {
    use std::{
        io::Write,
        process::{Command, Stdio},
    };
    for sample in [
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?security=tls&type=ws&path=%2Fa",
        "vless://11111111-1111-4111-8111-111111111111@example.org:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=deadbeef&sni=example.org&flow=xtls-rprx-vision",
        "ss://YWVzLTEyOC1nY206cGFzcw@example.org:80",
        "trojan://abc@example.org",
        "hy2://abc@example.org",
    ] {
        for tun in [true,false] {
            let config=config(parse(sample).unwrap().1,tun);
            let mut child=Command::new("dist/sing-box.exe").args(["check","-c","stdin"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
            child.stdin.take().unwrap().write_all(config.to_string().as_bytes()).unwrap();
            let result=child.wait_with_output().unwrap(); assert!(result.status.success(), "{sample} tun={tun} {result:?}");
        }
    }
}
