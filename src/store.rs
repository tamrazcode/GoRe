use crate::{links, Res};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    ptr::{null, null_mut},
};
use windows_sys::Win32::{Foundation::LocalFree, Security::Cryptography::*};
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Db {
    pub items: Vec<Entry>,
    pub selected: usize,
    pub tun: bool,
    pub folder: String,
    pub strategy: String,
    pub custom: String,
    pub xray: String,
    #[serde(default)]
    pub warp: String,
    #[serde(default)]
    pub warp_tun: bool,
    #[serde(default)]
    pub sub_updated_at: u64,
    #[serde(default)]
    pub prefs: crate::routes::Prefs,
}
#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub link: String,
    source: String,
}
fn crypt(data: &mut [u8], protect: bool) -> Res<Vec<u8>> {
    unsafe {
        let blob = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_mut_ptr(),
        };
        let mut out = std::mem::zeroed();
        let ok = if protect {
            CryptProtectData(&blob, null(), null(), null(), null(), 1, &mut out)
        } else {
            CryptUnprotectData(&blob, null_mut(), null(), null(), null(), 1, &mut out)
        };
        if ok == 0 {
            return Err("Windows не смогла открыть хранилище GoRe".into());
        }
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(bytes)
    }
}
fn path() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap())
        .join("GoRe")
        .join("profiles.dat")
}
pub const COUNTRY_CODES: &str = "ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bl bm bn bo bq br bs bt bv bw by bz ca cc cd cf cg ch ci ck cl cm cn co cp cr cu cv cw cx cy cz de dg dj dk dm do dz ec ee eg eh er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu ic id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pc pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug um un us uy uz va vc ve vg vi vn vu wf ws xk xx ye yt za zm zw";
fn supported_country(code: &str) -> bool {
    let code = code.to_ascii_lowercase();
    COUNTRY_CODES.split_whitespace().any(|c| c == code)
}
fn flag_result(label: &str, start: usize, end: usize, code: &str) -> Option<(String, String)> {
    let mut cleaned = format!("{}{}", &label[..start], &label[end..])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    cleaned = cleaned
        .trim_matches(|c: char| c.is_whitespace() || "|,;:-–—•".contains(c))
        .to_string();
    if cleaned.is_empty() {
        cleaned = label.trim().to_string();
    }
    Some((code.to_ascii_uppercase(), cleaned))
}
pub fn country_flag(label: &str) -> Option<(String, String)> {
    let chars: Vec<(usize, char)> = label.char_indices().collect();
    for i in 0..chars.len().saturating_sub(1) {
        let a = chars[i].1 as u32;
        let b = chars[i + 1].1 as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let code =
                String::from_utf8(vec![b'A' + (a - 0x1F1E6) as u8, b'A' + (b - 0x1F1E6) as u8])
                    .ok()?;
            if supported_country(&code) {
                return flag_result(
                    label,
                    chars[i].0,
                    chars[i + 1].0 + chars[i + 1].1.len_utf8(),
                    &code,
                );
            }
        }
    }
    for i in 0..chars.len() {
        let close = match chars[i].1 {
            '[' => ']',
            '(' => ')',
            _ => continue,
        };
        if let Some(j) = (i + 1..chars.len()).find(|&j| chars[j].1 == close) {
            let inner: String = chars[i + 1..j].iter().map(|c| c.1).collect();
            let token = inner.trim();
            if token.len() == 2
                && token.chars().all(|c| c.is_ascii_alphabetic())
                && supported_country(token)
            {
                return flag_result(label, chars[i].0, chars[j].0 + 1, token);
            }
        }
    }
    let delimiter = |c: char| c.is_whitespace() || "|,;:-–—•[]()/".contains(c);
    let mut i = 0;
    while i < label.len() {
        let ch = label[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            i += ch.len_utf8();
            continue;
        }
        let start = i;
        while i < label.len() && !label[i..].chars().next().unwrap().is_whitespace() {
            i += label[i..].chars().next().unwrap().len_utf8();
        }
        let word = &label[start..i];
        let mut a = 0;
        let mut b = word.len();
        while a < b {
            let c = word[a..].chars().next().unwrap();
            if delimiter(c) {
                a += c.len_utf8()
            } else {
                break;
            }
        }
        while b > a {
            let c = word[a..b].chars().next_back().unwrap();
            if delimiter(c) {
                b -= c.len_utf8()
            } else {
                break;
            }
        }
        let token = &word[a..b];
        if token.len() == 2
            && token.bytes().all(|c| c.is_ascii_uppercase())
            && !token.eq_ignore_ascii_case("ws")
            && supported_country(token)
        {
            return flag_result(label, start + a, start + b, token);
        }
    }
    None
}
impl Db {
    pub fn read() -> Res<Self> {
        let p = path();
        if !p.exists() {
            return Ok(Self::default());
        }
        let mut b = std::fs::read(p).map_err(|_| "Ошибка чтения профилей")?;
        serde_json::from_slice(&crypt(&mut b, false)?).map_err(|_| "Повреждено хранилище".into())
    }
    pub fn save(&self) -> Res<()> {
        let p = path();
        let tmp = p.with_extension("tmp");
        let bytes = crypt(&mut serde_json::to_vec(self).unwrap(), true)?;
        std::fs::create_dir_all(p.parent().unwrap())
            .and_then(|_| std::fs::write(&tmp, bytes))
            .and_then(|_| std::fs::rename(tmp, p))
            .map_err(|_| "Не удалось сохранить профили".into())
    }
    pub fn view(&self) -> Value {
        let mut groups: HashMap<String, usize> = HashMap::new();
        let rows=self.items.iter().map(|e|{
let (name,o)=links::parse(&e.link).unwrap_or_default();
let (flag,label)=match country_flag(&name){Some((f,s))=>(Some(f),s),None=>(None,name.clone())};
let group=if e.source.is_empty(){None}else{let next=groups.len();Some(*groups.entry(e.source.clone()).or_insert(next))};
json!({"label":label,"name":name,"flag":flag,"group":group,"kind":o["type"],"transport":o["transport"]["type"],"tls":if o["tls"]["reality"].is_object(){"Reality"}else if o["tls"].is_object(){"TLS"}else{""},"sub":url::Url::parse(&e.source).ok().and_then(|u|u.host_str().map(str::to_owned))})
}).collect::<Vec<_>>();
        json!({"rows":rows,"selected":self.selected,"tun":self.tun,"folder":self.folder,"strategy":self.strategy,"custom":self.custom,"xray":self.xray,"prefs":self.prefs,"hasWarp":!self.warp.is_empty(),"warpTun":self.warp_tun,"warpProfile":crate::warp::summary(&self.warp),"subUpdatedAt":self.sub_updated_at})
    }
    pub fn merge(&mut self, source: String, body: &str) -> Res<String> {
        let lines = links::lines(body);
        if lines.len() > 500 {
            return Err("Максимум 500 строк за один импорт".into());
        }
        let old = self.items.get(self.selected).map(|e| e.link.clone());
        let mut entries: Vec<Entry> = Vec::new();
        let mut skip = 0;
        for link in lines {
            if links::parse(&link).is_none() {
                skip += 1;
                continue;
            }
            if !entries.iter().any(|e| e.link == link) {
                entries.push(Entry {
                    link,
                    source: source.clone(),
                })
            }
        }
        if entries.is_empty() {
            return Err("Нет поддерживаемых ссылок. Нужны VLESS (включая XHTTP), Trojan, Shadowsocks или Hysteria2. Для других протоколов используйте свой профиль JSON.".into());
        }
        if !source.is_empty() {
            self.items.retain(|e| e.source != source)
        }
        let n = self.items.len();
        for e in entries {
            if !self
                .items
                .iter()
                .any(|x| x.link == e.link && x.source == source)
            {
                self.items.push(e)
            }
        }
        if self.items.len() > 1500 {
            return Err("Слишком много серверов".into());
        }
        self.selected = self
            .items
            .iter()
            .position(|e| Some(&e.link) == old.as_ref())
            .unwrap_or(n.min(self.items.len() - 1));
        Ok(format!(
            "Загружено {} • Пропущено несовместимых строк {}",
            self.items.len() - n,
            skip
        ))
    }
    pub fn sources(&self) -> Vec<String> {
        let mut a = vec![];
        for e in &self.items {
            if !e.source.is_empty() && !a.contains(&e.source) {
                a.push(e.source.clone())
            }
        }
        a
    }
    pub fn remove(&mut self, i: usize, group: bool) -> Res<()> {
        let src = self.items.get(i).ok_or("Сервер уже удалён")?.source.clone();
        let old = self.items.get(self.selected).map(|e| e.link.clone());
        if group && !src.is_empty() {
            self.items.retain(|e| e.source != src)
        } else {
            self.items.remove(i);
        }
        self.selected = self
            .items
            .iter()
            .position(|e| Some(&e.link) == old.as_ref())
            .unwrap_or(0);
        Ok(())
    }
}
#[test]
fn vault() {
    let mut data = b"test".to_vec();
    let mut enc = crypt(&mut data, true).unwrap();
    assert_ne!(data, enc);
    assert_eq!(crypt(&mut enc, false).unwrap(), data);
}
#[test]
fn subscription() {
    let mut d = Db::default();
    let s = "https://example.org/secret";
    d.merge(s.into(), "trojan://pass@a\ntrojan://pass@b")
        .unwrap();
    assert!(!d.view().to_string().contains("secret"));
    assert!(d.merge(s.into(), "bad").is_err());
    assert_eq!(d.items.len(), 2);
    d.merge(s.into(), "trojan://pass@b").unwrap();
    assert_eq!(d.items.len(), 1);
}
#[test]
fn flags() {
    assert_eq!(
        country_flag("🇳🇱 gore-ws"),
        Some(("NL".into(), "gore-ws".into()))
    );
    assert_eq!(
        country_flag("NL gore-reality"),
        Some(("NL".into(), "gore-reality".into()))
    );
    assert_eq!(
        country_flag("[DE] Berlin"),
        Some(("DE".into(), "Berlin".into()))
    );
    assert_eq!(
        country_flag("gore-ws (fr)"),
        Some(("FR".into(), "gore-ws".into()))
    );
    assert_eq!(
        country_flag("gore-ws | NL"),
        Some(("NL".into(), "gore-ws".into()))
    );
    assert_eq!(country_flag("gore-ws"), None);
    assert_eq!(country_flag("Fast WS node"), None);
    assert_eq!(country_flag("ZZ node"), None);
    for code in COUNTRY_CODES.split_whitespace() {
        assert!(
            std::path::Path::new(&format!("ui/flags/{code}.svg")).is_file(),
            "{code}"
        );
    }
}
#[test]
fn updates_always_enabled() {
    let old = r#"{"items":[],"selected":0,"tun":false,"folder":"","strategy":"","manual":true,"custom":"","xray":""}"#;
    let db: Db = serde_json::from_str(old).unwrap();
    assert!(db.view().get("auto").is_none());
}
#[test]
fn view_flags() {
    let mut d = Db::default();
    d.merge(String::new(), "trojan://pass@a#NL%20Node").unwrap();
    let v = d.view();
    let row = &v["rows"][0];
    assert_eq!(row["flag"], "NL");
    assert_eq!(row["label"], "Node");
    assert_eq!(row["name"], "NL Node");
}
#[test]
fn subscription_groups() {
    let mut d = Db::default();
    d.merge(
        "https://a.example/sub".into(),
        "trojan://pass@a#A\ntrojan://pass@b#B",
    )
    .unwrap();
    d.merge(String::new(), "trojan://pass@manual#Manual")
        .unwrap();
    d.merge("https://b.example/sub".into(), "trojan://pass@c#C")
        .unwrap();
    let v = d.view();
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["group"], 0);
    assert_eq!(rows[1]["group"], 0);
    assert!(rows[2]["group"].is_null());
    assert_eq!(rows[3]["group"], 1);
    assert_eq!(rows[0]["sub"], "a.example");
    assert!(rows[2]["sub"].is_null());
}
