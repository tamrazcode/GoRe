use crate::Res;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    pub admin: bool,pub start_hidden:bool,pub hide_on_close:bool,
    pub system_proxy:bool,
    pub warp_system_proxy:bool,
    pub probe_through_tunnel: bool,
    pub vpn: bool,
    pub zap: bool,
    pub warp: bool,
    pub sub_update_hours: u32,
    pub mode: String,
    pub rules: Vec<Rule>,
}
impl Default for Prefs{
fn default()->Self{Self{admin:false,start_hidden:false,hide_on_close:true,system_proxy:false,warp_system_proxy:false,probe_through_tunnel:false,vpn:false,zap:false,warp:false,sub_update_hours:0,mode:String::new(),rules:vec![]}}
}
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct Rule {
    kind: String,
    value: String,
}
impl Prefs {
    pub fn add(&mut self, kind: &str, input: &str) -> Res<()> {
        let mut v = input.trim().trim_matches('"').to_owned();
        if v.is_empty() || v.len() > 2048 || v.chars().any(|c| c.is_control()) {
            return Err("Проверьте значение".into());
        }
        match kind {
            "process_name" => {
                if v.contains(['/', '\\', ':', '*', '?']) {
                    return Err("Для пути выберите EXE через проводник".into());
                }
                if !v.to_ascii_lowercase().ends_with(".exe") {
                    v.push_str(".exe")
                }
            }
            "process_path" => {
                let p = std::path::Path::new(&v);
                if !p.is_absolute() || !v.to_lowercase().ends_with(".exe") {
                    return Err("Выберите исполняемый файл Windows".into());
                }
            }
            "domain_suffix" => {
                let name = v.trim_start_matches("*.");
                let link = if name.contains("://") {
                    name.to_owned()
                } else {
                    format!("https://{name}")
                };
                let url = url::Url::parse(&link).map_err(|_| "Проверьте домен")?;
                v = url
                    .domain()
                    .filter(|s| s.contains('.') && !s.contains('*'))
                    .ok_or("Введите домен, например example.org")?
                    .to_owned()
            }
            "ip_cidr" => {
                let (host, mask) = v
                    .split_once('/')
                    .map_or((v.as_str(), None), |(h, m)| (h, Some(m)));
                let ip = host
                    .parse::<std::net::IpAddr>()
                    .map_err(|_| "Проверьте IP-адрес")?;
                let max = if ip.is_ipv4() { 32 } else { 128 };
                let bits = if let Some(mask) = mask {
                    mask.parse::<u8>().map_err(|_| "Ошибка CIDR")?
                } else {
                    max
                };
                if bits > max {
                    return Err("Некорректная маска".into());
                }
                v = format!("{ip}/{bits}")
            }
            _ => return Err("Неизвестный тип правила".into()),
        }
        if self
            .rules
            .iter()
            .any(|r| r.kind == kind && r.value.eq_ignore_ascii_case(&v))
        {
            return Err("Это правило уже есть".into());
        }
        self.rules.push(Rule {
            kind: kind.into(),
            value: v,
        });
        Ok(())
    }
    pub fn apply(&self, c: &mut Value) -> Res<()> {
        if !matches!(self.mode.as_str(), "include" | "exclude") {
            return Ok(());
        }
        if self.rules.is_empty() && self.mode == "include" {
            return Err("Добавьте правило для режима «Только выбранные»".into());
        }
        if c.get("outbounds").is_none() {
            c["outbounds"] = json!([])
        }
        c["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"direct","tag":"direct"}));
        let (target, rest) = if self.mode == "include" {
            ("vpn", "direct")
        } else {
            ("direct", "vpn")
        };
        crate::diag::log(
            "split",
            &format!("{} rules={}", self.mode, self.rules.len()),
        );
        let mut rules = vec![
            json!({"action":"sniff","timeout":"300ms"}),
            json!({"port":53,"action":"hijack-dns"}),
        ];
        for key in ["process_name", "process_path", "domain_suffix", "ip_cidr"] {
            let values = self
                .rules
                .iter()
                .filter(|r| r.kind == key)
                .map(|r| r.value.as_str())
                .collect::<Vec<_>>();
            if !values.is_empty() {
                rules.push(json!({(key):values,"action":"route","outbound":target}));
            }
        }
        c["route"]["rules"] = json!(rules);
        c["route"]["final"] = json!(rest);
        c["route"]["find_process"] = json!(true);
        Ok(())
    }
}
#[test]
fn split_modes() {
    use std::{
        io::Write,
        os::windows::process::CommandExt,
        process::{Command, Stdio},
    };
    let mut p = Prefs {
        mode: "include".into(),
        ..Default::default()
    };
    assert!(p.apply(&mut json!({})).is_err());
    p.add("process_name", "firefox").unwrap();
    assert!(p.add("process_name", "Firefox.EXE").is_err());
    p.add("process_path", r"C:\Apps\sample.exe").unwrap();
    p.add("domain_suffix", "https://example.org/a").unwrap();
    p.add("ip_cidr", "192.0.2.0/24").unwrap();
    assert!(p.add("ip_cidr", "10.0.0.1/99").is_err());
    for mode in ["include", "exclude"] {
        p.mode = mode.into();
        let mut c = crate::links::config(
            crate::links::parse("trojan://abc@example.org").unwrap().1,
            true,
        );
        p.apply(&mut c).unwrap();
        assert_eq!(
            c["route"]["final"],
            if mode == "include" { "direct" } else { "vpn" }
        );
        assert_eq!(c["route"]["rules"][2]["process_name"][0], "firefox.exe");
        let mut ch = Command::new("dist/sing-box.exe")
            .creation_flags(0x08000000)
            .args(["check", "-c", "stdin"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        ch.stdin
            .take()
            .unwrap()
            .write_all(c.to_string().as_bytes())
            .unwrap();
        let out = ch.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }
}
