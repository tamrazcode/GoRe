use crate::{diag,store::Db,Res};
use std::sync::atomic::{AtomicBool,Ordering};
use tauri::{
 image::Image,menu::{Menu,MenuItem,PredefinedMenuItem,Submenu},
 tray::{MouseButton,MouseButtonState,TrayIconBuilder,TrayIconEvent},AppHandle,Manager,Wry,
};
static HIDE:AtomicBool=AtomicBool::new(true);
pub fn set_hide(hide:bool){HIDE.store(hide,Ordering::Release)}
pub fn show(app:&AppHandle){
 if let Some(w)=app.get_webview_window("main"){
 let _=w.show();let _=w.unminimize();let _=w.set_focus();
 diag::log("tray","show");
 }
}
pub fn close(w:&tauri::Window,api:&tauri::CloseRequestApi){
 if HIDE.load(Ordering::Acquire)&&w.app_handle().tray_by_id("gore").is_some()&&w.hide().is_ok(){
 api.prevent_close();diag::log("tray","hidden")
 }
}
fn item(app:&AppHandle,id:&str,label:&str,enabled:bool)->tauri::Result<MenuItem<Wry>>{
 MenuItem::with_id(app,id,label,enabled,None::<&str>)
}
fn title(name:&str)->String{
 name.chars().filter(|c|!c.is_control()).take(48).collect::<String>().replace('&',"&&")
}
fn tint_tray(rgba:&mut [u8],active:bool){
 if active{return}
 const BG:[f32;3]=[198.0,246.0,91.0];
 const FG:[f32;3]=[20.0,21.0,25.0];
 const OFF_BG:[f32;3]=[21.0,24.0,21.0];
 const OFF_FG:[f32;3]=[255.0,255.0,255.0];
 let d=[FG[0]-BG[0],FG[1]-BG[1],FG[2]-BG[2]];
 let len=d[0]*d[0]+d[1]*d[1]+d[2]*d[2];
 for p in rgba.chunks_exact_mut(4){
  if p[3]==0{continue}
  let v=[p[0] as f32,p[1] as f32,p[2] as f32];
  let t=(((v[0]-BG[0])*d[0]+(v[1]-BG[1])*d[1]+(v[2]-BG[2])*d[2])/len).clamp(0.0,1.0);
  for i in 0..3{p[i]=(OFF_BG[i]*(1.0-t)+OFF_FG[i]*t).round() as u8}
 }
}
fn icon(app:&AppHandle,active:bool)->Option<Image<'static>>{
 let base=app.default_window_icon()?;
 let mut pixels=base.rgba().to_vec();
 tint_tray(&mut pixels,active);
 Some(Image::new_owned(pixels,base.width(),base.height()))
}
fn dispatch(app:&AppHandle,id:&str){
 match id{
 "exit"=>{diag::log("tray","exit");app.exit(0);}
 "open"=>show(app),
 _=>{
 if !matches!(id,"vpn"|"warp"|"zap"|"settings"|"servers")&&id.strip_prefix("server:").and_then(|s|s.parse::<usize>().ok()).is_none(){return}
 diag::log("tray","command");
 if let Some(w)=app.get_webview_window("main"){
 let js=format!("window.trayAction ? window.trayAction({}) : window.__TAURI__.core.invoke('tray_show')",serde_json::to_string(id).unwrap());
 if w.eval(js).is_err(){show(app)}
 }
 }
 }
}
pub fn setup(app:&tauri::App)->tauri::Result<()>{
 let h=app.handle();
 let prefs=Db::read().ok().map(|d|d.prefs);
 let hidden=prefs.as_ref().is_some_and(|p|p.start_hidden)&&!std::env::args().any(|a|matches!(a.as_str(),"--normal"|"--show"|"--resume")) || prefs.as_ref().is_some_and(|p|p.start_hidden)&&std::env::args().nth(2).as_deref()==Some("startup");
 set_hide(prefs.as_ref().is_some_and(|p|p.hide_on_close));
 let menu=Menu::new(app)?;
 menu.append(&item(h,"open","Открыть GoRe",true)?)?;
 menu.append(&item(h,"exit","Выход",true)?)?;
 let mut builder=TrayIconBuilder::with_id("gore").tooltip("GoRe").menu(&menu).show_menu_on_left_click(false)
 .on_menu_event(|app,event|dispatch(app,event.id.as_ref()))
 .on_tray_icon_event(|tray,event|{
 if matches!(event,TrayIconEvent::Click{button:MouseButton::Left,button_state:MouseButtonState::Up,..}){show(tray.app_handle())}
 });
 if let Some(icon)=icon(h,false){builder=builder.icon(icon);}
 builder.build(app)?;
 diag::log("tray","ready");
 if !hidden{show(h)}
 Ok(())
}
#[tauri::command]
pub fn tray_show(app:AppHandle){show(&app)}
#[derive(serde::Deserialize)]
pub struct View{
 vpn:bool,warp:bool,zap:bool,service:bool,external:bool,
 #[serde(default)] zap_stale:bool,
 servers:Vec<String>,selected:usize,has_warp:bool,has_zap:bool
}
#[tauri::command]
pub fn tray_update(app:AppHandle,view:View)->Res<()>{
 let result=update(&app,view).map_err(|e|e.to_string());
 if result.is_err(){diag::log("tray","menu error")}
 result
}
fn update(app:&AppHandle,v:View)->tauri::Result<()>{
 let Some(tray)=app.tray_by_id("gore")else{return Ok(())};
 let zap=v.zap||v.external||(v.service&&!v.zap_stale);
 let state=if v.warp&&v.vpn{"VPN + AWG 2.0"}else if v.warp{"AWG 2.0"}else if v.vpn{"VPN"}else{""};
 let mut names=vec![];if !state.is_empty(){names.push(state)}if zap{names.push("Zapret")}
 let info=if names.is_empty(){"Нет активных процессов".to_string()}else{names.join(" + ")};
 let menu=Menu::new(app)?;
 menu.append(&item(app,"open","Открыть GoRe",true)?)?;
 menu.append(&PredefinedMenuItem::separator(app)?)?;
 let vpn=if v.vpn{"Отключить VPN"}else if v.servers.is_empty(){"Добавить сервер VPN…"}else{"Подключить VPN"};
 menu.append(&item(app,"vpn",vpn,true)?)?;
 if !v.servers.is_empty(){
 let current=v.servers.get(v.selected).map(|s|title(s)).unwrap_or_default();
 let sub=Submenu::with_id(app,"list",format!("Сервер: {current}"),!v.vpn)?;
 for (i,s) in v.servers.iter().enumerate().take(100){
 let text=format!("{}{}",if i==v.selected{"✓  "}else{"     "},title(s));
 sub.append(&item(app,&format!("server:{i}"),&text,true)?)?;
 }
 sub.append(&PredefinedMenuItem::separator(app)?)?;
 sub.append(&item(app,"servers","Все серверы…",true)?)?;
 menu.append(&sub)?;
 }
 menu.append(&item(app,"warp",if v.warp{"Отключить AWG 2.0"}else if v.has_warp{"Подключить AWG 2.0"}else{"Настроить AWG 2.0…"},true)?)?;
 let zap_label=if v.zap_stale{"Переустановить Zapret…"}else if v.zap{"Остановить Zapret"}else if v.service{"Остановить службу Zapret…"}else if v.external||!v.has_zap{"Открыть Zapret…"}else{"Запустить Zapret…"};
 menu.append(&item(app,"zap",zap_label,true)?)?;
 menu.append(&PredefinedMenuItem::separator(app)?)?;
 menu.append(&item(app,"settings","Настройки",true)?)?;
 menu.append(&item(app,"exit","Выход",true)?)?;
 tray.set_menu(Some(menu))?;
 tray.set_tooltip(Some(format!("GoRe · {info}")))?;
 tray.set_icon(icon(app,v.vpn||v.warp))?;
 Ok(())
}
#[test]
fn labels(){assert_eq!(title("A&B\nC"),"A&&BC");assert_eq!(title(&"я".repeat(90)).chars().count(),48);}
#[test]
fn tray_icon_colors(){
 let mut off=[198,246,91,255,20,21,25,255];
 tint_tray(&mut off,false);
 assert_eq!(&off[0..3],&[21,24,21]);
 assert_eq!(off[3],255);
 assert_eq!(&off[4..7],&[255,255,255]);
 let mut on=[198,246,91,255];
 tint_tray(&mut on,true);
 assert_eq!(&on[0..3],&[198,246,91]);
}
