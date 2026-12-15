'use strict';
let trayDirty=true,traySig='',trayBusy=false,trayQueued=false;
function trayView(){
 const s=live||{},rows=db.rows||[];
 return {
  vpn:!!s.vpn,warp:!!s.warp,custom:!!s.custom,zap:!!s.zap,
  service:s.service===4,external:!!s.external,
  servers:rows.map(x=>x.name||x.label),selected:db.selected,
  has_warp:!!db.hasWarp,has_zap:!!db.flowVersion
 };
}
function syncTray(){
 if(!db||!live||!db.rows)return;
 const view=trayView(),sig=JSON.stringify(view);
 if(!trayDirty&&sig===traySig)return;
 trayDirty=false;
 if(trayBusy){trayQueued=true;return}
 trayBusy=true;
 call('tray_update',{view}).then(()=>{
  traySig=sig;trayBusy=false;
  if(trayQueued){trayQueued=false;trayDirty=true;syncTray()}
 }).catch(()=>{traySig=sig;trayBusy=false});
}
function trayShow(){return call('tray_show').catch(()=>{})}
window.trayAction=async id=>{
 try{
  if(!db||!live){await trayShow();return}
  if(id==='settings'){page(5);await trayShow();return}
  if(id==='servers'){page(1);await trayShow();return}
  if(id.startsWith('server:')){
   const i=Number(id.slice(7));
   if(Number.isInteger(i)&&i>=0&&i<db.rows.length)await act('select','',i);
   return;
  }
  if(id==='vpn'){
   if(live.vpn)return act('off');
   if(!db.rows.length){page(1);await trayShow();$('input').focus();note('Вставьте ссылку, затем нажмите «Добавить»');return}
   if(db.tun&&!db.admin){page(0);await trayShow();wantTun(false);return}
   if(db.tun){page(0);await trayShow();ask('Включить TUN?','Изменятся маршруты и DNS Windows. Совместимость с Zapret пока не проверена.',()=>act('on'));return}
   await act('on');return;
  }
  if(id==='warp'){
   if(live.warp)return act('off');
   if(!db.hasWarp){page(3);await trayShow();return}
   if(db.warpTun&&!db.admin){page(3);await trayShow();wantTun(true);return}
   if(db.warpTun){page(3);await trayShow();ask('Запустить WARP?','Маршруты и DNS Windows изменятся на время работы туннеля.',()=>act('warpOn'));return}
   await act('warpOn');return;
  }
  if(id==='zap'){
   if(live.zap)return act('zoff');
   if(live.service>1){page(2);await trayShow();ask('Остановить службу zapret?','Для возврата к внешней службе её потребуется запустить вручную.',()=>act('stop'));return}
   if(live.external||!db.flowVersion||!db.strategy){page(2);await trayShow();if(live.external)note('Завершите сторонний winws перед запуском.');return}
   if(!db.admin){page(2);await trayShow();note('Для запуска стратегии откройте GoRe от имени администратора.');return}
   page(2);await trayShow();ask('Выполнить BAT от администратора?',db.folder+' / '+db.strategy,()=>act('zon',db.strategy));
  }
 }catch(e){await trayShow();note(e)}
};
