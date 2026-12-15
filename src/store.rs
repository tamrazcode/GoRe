use crate::{links, Res};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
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
    pub manual: bool,
    pub custom: String,
    pub xray: String,
    #[serde(default)]
    pub warp: String,
    #[serde(default)]
    pub warp_tun: bool,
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
        let rows=self.items.iter().map(|e|{
let (label,o)=links::parse(&e.link).unwrap_or_default();
json!({"label":label,"kind":o["type"],"transport":o["transport"]["type"],"tls":if o["tls"]["reality"].is_object(){"Reality"}else if o["tls"].is_object(){"TLS"}else{""},"sub":url::Url::parse(&e.source).ok().and_then(|u|u.host_str().map(str::to_owned))})
}).collect::<Vec<_>>();
        json!({"rows":rows,"selected":self.selected,"tun":self.tun,"folder":self.folder,"strategy":self.strategy,"auto":!self.manual,"custom":self.custom,"xray":self.xray,"prefs":self.prefs,"hasWarp":!self.warp.is_empty(),"warpTun":self.warp_tun})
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
            return Err("Нет поддерживаемых ссылок. Нужны VLESS, Trojan, SS или Hysteria2. XHTTP пока доступен только через JSON Xray.".into());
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
