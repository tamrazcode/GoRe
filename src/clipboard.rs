use crate::{diag,Res};
use std::ffi::c_void;
type Handle=*mut c_void;
#[link(name="user32")]
extern "system"{
 fn OpenClipboard(owner:Handle)->i32;
 fn CloseClipboard()->i32;
 fn GetClipboardData(format:u32)->Handle;
 fn IsClipboardFormatAvailable(format:u32)->i32;
}
#[link(name="kernel32")]
extern "system"{
 fn GlobalLock(h:Handle)->Handle;
 fn GlobalUnlock(h:Handle)->i32;
 fn GlobalSize(h:Handle)->usize;
}
const CF_UNICODETEXT:u32=13;
struct Clipboard;
impl Drop for Clipboard{fn drop(&mut self){unsafe{CloseClipboard();}}}
struct Locked(Handle);
impl Drop for Locked{fn drop(&mut self){unsafe{GlobalUnlock(self.0);}}}
fn decode(data:&[u16])->Res<String>{
 let end=data.iter().position(|u|*u==0).unwrap_or(data.len());
 if end>65536{return Err("Слишком длинный текст. Вставьте до 65 536 символов.".into())}
 Ok(String::from_utf16_lossy(&data[..end]))
}
fn read_text()->Res<String>{
 // Only access the Unicode text format while the clipboard remains locked.
 unsafe{
 for attempt in 0..6{
 if OpenClipboard(std::ptr::null_mut())!=0{
 let _clip=Clipboard;
 if IsClipboardFormatAvailable(CF_UNICODETEXT)==0{return Err("В буфере обмена нет текста".into())}
 let h=GetClipboardData(CF_UNICODETEXT);
 if h.is_null(){return Err("Не удалось получить текст".into())}
 let len=GlobalSize(h)/2;
 let p=GlobalLock(h) as *const u16;
 if p.is_null(){return Err("Не удалось прочитать буфер обмена".into())}
 let _locked=Locked(h);
 return decode(std::slice::from_raw_parts(p,len.min(65537)))
 }
 if attempt<5{std::thread::sleep(std::time::Duration::from_millis(20))}
 }
 }
 Err("Буфер обмена занят другой программой. Нажмите «Вставить» ещё раз.".into())
}
#[tauri::command]
pub async fn clipboard_text(window:tauri::WebviewWindow)->Res<String>{
 if !window.is_visible().unwrap_or(false)||!window.is_focused().unwrap_or(false){return Err("Откройте окно GoRe для вставки".into())}
 let result=read_text();diag::log("paste",if result.is_ok(){"ok"}else{"unavailable"});result
}
#[test]
fn text_limits(){assert_eq!(decode(&"Тест\n🔒\0ignored".encode_utf16().collect::<Vec<_>>()).unwrap(),"Тест\n🔒");assert!(decode(&vec![65;65537]).is_err());}

