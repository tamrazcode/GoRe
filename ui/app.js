'use strict';
const $=id=>document.getElementById(id),call=window.__TAURI__.core.invoke;
let db,live={},busy=false,timer,checking=false,lastCheck=0;
function note(msg){if(!msg)return;clearTimeout(timer);$('notice').hidden=false;$('notice').textContent=String(msg);timer=setTimeout(()=>$('notice').hidden=true,5500)}
$('notice').onclick=()=>$('notice').hidden=true;
function ask(question,detail,action){
 const d=$('confirmDialog');$('question').textContent=question;$('detail').textContent=detail;
 $('accept').onclick=()=>{record('confirm');d.close();action()};$('cancel').onclick=()=>{record('cancel');d.close()};d.showModal();$('cancel').focus()
}
let flowBusy=false;
function record(event){call('ui_event',{event}).catch(()=>{})}
window.addEventListener('error',()=>record('uiError'));window.addEventListener('unhandledrejection',()=>record('uiError'));
function page(n){
 record(['home','servers','zapret','warp','routing','preferences','dns'][n]);
 $('warp').hidden=n!==3;$('routes').hidden=n!==4;$('dns').hidden=n!==6;
 if(n===2&&db)checkFlow("check");
 document.querySelectorAll('nav button').forEach(el=>{const selected=n===Number(el.dataset.page);el.classList.toggle('active',selected);if(selected)el.setAttribute('aria-current','page');else el.removeAttribute('aria-current')});
 $('probe').hidden=n!==1||!db?.rows.length;
 $('home').hidden=n>1;$('hero').hidden=n!==0;$('servers').hidden=n!==1;$('zap').hidden=n!==2;$('settings').hidden=n!==5;
}
document.querySelectorAll('nav button').forEach(el=>el.onclick=()=>page(Number(el.dataset.page)));
$('zbadge').onclick=()=>page(2);$('ver').onclick=()=>page(5);
function el(tag,txt,cls){const node=document.createElement(tag);node.textContent=txt;node.className=cls||'';return node}
function render(){
 trayDirty=true;
 renderExtra();
 $('probe').hidden=$('servers').hidden||!db.rows.length;
 const list=$('rows');list.replaceChildren();
 $('reload').hidden=!db.rows.some(x=>x.sub);
 $('count').textContent='Мои серверы'+(db.rows.length?'  ·  '+db.rows.length:'');
 if(!db.rows.length){
 const empty=el('div','','empty');empty.append(document.querySelector('[data-page="1"] svg').cloneNode(true),el('h3','Добавьте первый сервер'),el('p','VLESS, Trojan, Shadowsocks, Hysteria2 или HTTPS-подписка'));list.append(empty)
 }
 const groups=[],byGroup=new Map(),manual=[];
 db.rows.forEach((x,i)=>{
  if(x.group==null){manual.push([x,i]);return}
  let g=byGroup.get(x.group);
  if(!g){g={title:'Подписка'+(x.sub?' · '+x.sub:''),rows:[]};byGroup.set(x.group,g);groups.push(g)}
  g.rows.push([x,i]);
 });
 if(manual.length)groups.push({title:'Добавленные вручную',rows:manual});
 groups.forEach(g=>{
  const group=el('section','','subscriptionGroup');
  const card=el('div','','groupCard');
  const heading=el('div','','groupHeading');
  heading.append(el('h3',g.title,'groupTitle'));
  const targets=[];
  if(g.rows[0][0].group!=null){
   const check=el('button','','groupProbe');
   check.title='Проверить задержку серверов подписки';
   check.setAttribute('aria-label','Проверить задержку серверов подписки');
   const ns='http://www.w3.org/2000/svg',icon=document.createElementNS(ns,'svg'),path=document.createElementNS(ns,'path');
   icon.setAttribute('viewBox','0 0 24 24');icon.setAttribute('aria-hidden','true');
   path.setAttribute('d','M3 19v-3m5 3v-6m5 6v-9m5 9V6');
   icon.append(path);check.append(icon);heading.append(check);
   check.onclick=()=>probeSubscription(card,check,targets);
  }
  group.append(heading,card);
  g.rows.forEach(([x,i])=>{
   const row=el('div','','row'+(db.selected===i?' sel':''));
   const b=el('button','','server'),label=el('span',x.label);
   if(x.flag){const f=el('img','','flag');f.src='flags/'+x.flag.toLowerCase()+'.svg';f.alt=x.flag;f.title=x.flag;f.width=20;f.height=15;label.prepend(f,' ')}
   label.append(el('small',[x.kind.toUpperCase(),x.transport?.toUpperCase(),x.tls].filter(Boolean).join('  ·  ')));
   b.append(el('b',db.selected===i?'✓':x.kind.slice(0,2).toUpperCase()),label);
   b.onclick=()=>act('select','',i);b.title=x.name||x.label;row.append(b);
   if(x.group!=null){const result=el('span','','groupProbeResult');result.setAttribute('aria-live','polite');row.append(result);targets.push({index:i,result});}
   if(x.sub){const sub=el('button','Подписка','small');sub.title='Удалить подписку';sub.onclick=()=>ask('Удалить подписку?',x.sub+' и все её серверы будут удалены из GoRe.',()=>act('group','',i));row.append(sub)}
   const rm=el('button','×','small');rm.title='Удалить сервер';rm.onclick=()=>ask('Удалить сервер?',x.label,()=>act('remove','',i));row.append(rm);card.append(row);
  });
  list.append(group);
 });
 $('strategy').replaceChildren(...db.files.map(x=>new Option(x.slice(0,-4),x)));$('strategy').value=db.strategy;
 $('folder').textContent=db.folder;
 $('openZapFolder').disabled=!db.flowVersion;
 $('flowTitle').textContent=db.flowVersion?'Flowseal '+db.flowVersion:'Flowseal';
 if(!db.strategy)$('strategy').replaceChildren(new Option('Нет стратегий',''));
 $('profile').textContent=db.custom||'Для полной конфигурации sing-box или Xray. Используйте только доверенные файлы.';
 $('engine').textContent=db.xray?'Xray · Сменить':'sing-box · Сменить';
 $('rights').textContent=db.admin?'GoRe запущен с правами администратора.':'Для TUN и управления Zapret закройте GoRe и запустите от имени администратора.';
 $('tun').classList.toggle('active',!!db.tun);$('proxy').classList.toggle('active',!db.tun&&!db.prefs?.system_proxy);$('sysProxy').classList.toggle('active',!db.tun&&!!db.prefs?.system_proxy);
 paint()
}
function paint(){
 syncTray();
 paintWarp();paintDns();const s=live,selected=db.rows[db.selected],selectedName=selected?(selected.name||selected.label):'',service=s.service===4;
 const zapStale=!!s.zapStale,zapOk=!!s.zap&&!zapStale,foreign=service&&!s.zap&&!zapStale,zapActive=!!(zapOk||s.external||foreign);
 $('state').textContent=s.vpn?'Подключено':'Не подключено';
 $('desc').textContent=s.vpn&&s.custom?'Свой профиль JSON':s.vpn&&selected?selectedName+'  ·  '+(db.tun?'TUN  ·  системный туннель':db.prefs?.system_proxy?'Системный прокси Windows':'HTTP / SOCKS5  ·  127.0.0.1:20808'):s.warp?'VPN выключен · AWG 2.0 подключён отдельно':!selected?'Добавьте сервер или подписку ниже':'Нажмите для запуска  ·  '+(db.tun?'TUN  ·  системный туннель':db.prefs?.system_proxy?'Системный прокси Windows':'HTTP / SOCKS5  ·  127.0.0.1:20808');
 $('power').classList.toggle('on',!!s.vpn);$('power').setAttribute('aria-pressed',String(!!s.vpn));$('power').setAttribute('aria-label',s.vpn?'Отключить':'Подключить');$('power').title=s.vpn?'Отключить':'Подключить';
 $('zbadge').classList.toggle('ok',zapActive);$('zbadge').textContent='Zapret  ·  '+(zapActive?'активен':'выключен');
 $('conflict').hidden=!foreign;
 $('zs').textContent='Работает внешняя служба zapret';
 $('service').disabled=flowBusy;
 const external=foreign;
 $('startZ').classList.toggle('on',zapOk);
 $('startZ').setAttribute('aria-label',zapOk?'Остановить Zapret':zapStale?'Переустановить Zapret':'Запустить Zapret');$('startZ').title=zapOk?'Остановить Zapret':zapStale?'Переустановить Zapret':'Запустить Zapret';
 $('startZ').disabled=flowBusy||!db.strategy||!db.flowVersion||(!zapOk&&!zapStale&&(s.service>1||s.external||foreign));
 $('zapState').textContent=zapOk?'Zapret работает':zapStale?'Служба zapret зависла':external?'Служба zapret занята':s.external?'Внешний процесс winws':!db.flowVersion?'Flowseal ещё не установлен':!db.strategy?'Выберите стратегию':!db.admin?'Нужны права администратора':'Zapret выключен';
 $('zapDesc').textContent=zapOk?'Стратегия «'+(db.strategy||'').replace(/\.bat$/,'')+'» работает через службу zapret':zapStale?'Служба числится запущенной, но winws2 не работает. Нажмите кнопку, чтобы переустановить её':external?'В службе zapret запущена другая стратегия':s.external?'Остановите сторонний winws, чтобы запустить стратегию GoRe':!db.flowVersion?'Скачайте Flowseal, чтобы включить обход':!db.strategy?'Выберите стратегию в списке ниже':!db.admin?'Нажмите кнопку — GoRe перезапустится от администратора и запустит стратегию':'Нажмите кнопку, чтобы включить обход блокировок';
 $('strategy').disabled=flowBusy||!!s.zap||!db.strategy;
 $('hint').textContent=zapOk?'Стратегия работает через службу zapret.':zapStale?'Служба работает без процесса winws2. Кнопка запуска переустановит её.':s.external||external?'Завершите сторонний winws перед запуском.':!db.flowVersion?'Дождитесь установки Flowseal.':!db.strategy?'Выберите стратегию в списке ниже.':'GoRe установит выбранную стратегию службой zapret и запустит её.';
 $('custom').textContent=s.vpn?'Отключить VPN':'Запустить JSON';$('custom').disabled=!s.vpn&&!db.custom;
}
async function refresh(){db=await call('read');live=await call('status');render()}
async function zapAct(action,payload={}){
 if(busy){note('Дождитесь завершения операции');return}
 busy=true;
 try{
  const res=await call('zap',{action,payload});
  await refresh();
  if(res?.dialog)showZapDialog(res.dialog);
  if(res?.message)note(res.message);
 }catch(e){if(db)await refresh();note(String(e))}
 finally{busy=false}
}
function showZapDialog(d){
 const dialog=$('zapDialog');
 if(dialog.open)dialog.close();
 $('zapDialogTitle').textContent=d.title||'';
 const body=$('zapDialogBody');body.replaceChildren();
 (d.lines||[]).forEach(x=>body.append(el('div',typeof x==='string'?x:(x.text||''),'diagnosticLine '+(typeof x==='string'?'info':(x.level||'info')))));
 const extra=$('zapDialogExtra');
 if(d.conflicts&&d.conflicts.length){
  extra.hidden=false;extra.textContent='Удалить конфликтующие службы';
  extra.onclick=()=>{dialog.close();ask('Удалить конфликтующие службы?',d.conflicts.join(', '),()=>zapAct('cleanConflicts'))};
 }else extra.hidden=true;
 dialog.showModal();
}
async function act(op,arg='',i=0){
 if(busy){note('Дождитесь завершения операции');render();return}busy=true;if(op==='select'&&live.vpn&&!live.custom&&!live.warp&&db.selected!==i)$('state').textContent='Переключаем сервер…';$('add').textContent=['add','reload'].includes(op)?'Загрузка…':'＋ Добавить';
 try{const msg=await call('change',{op,arg,i});if(op==='add')$('input').value='';await refresh();note(msg);return true}
 catch(e){if(op==='select'){try{await refresh()}catch{if(db)render()}}else if(db)render();note(e);return false}finally{busy=false;$('add').textContent='＋ Добавить'}
}
$('paste').onclick=async e=>{
 if(!e.isTrusted)return;
 try{const text=(await call('clipboard_text')).trim();if(!text)return note('В буфере обмена нет текста');$('input').value=text;$('input').focus();$('input').setSelectionRange(text.length,text.length)}
 catch(err){$('input').focus();note(err)}
};
document.querySelector('form').onsubmit=e=>{e.preventDefault();const raw=$('input').value.trim();if(!raw){$('input').focus();return note('Введите ссылку или адрес подписки')}act('add',raw)};
$('input').onkeydown=e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();$('add').click()}};
$('reload').onclick=()=>act('reload');
$('tun').onclick=()=>wantTun(false);$('proxy').onclick=()=>act('tun','no');$('sysProxy').onclick=()=>act('tun','system');
$('power').onclick=()=>{if(live.vpn)return act('off');if(!db.rows.length){$('input').focus();return note('Вставьте ссылку, затем нажмите «Добавить»')}if(db.tun&&!db.admin)return wantTun(false);if(db.tun)ask('Включить TUN?','Изменятся маршруты и DNS Windows. Совместимость с Zapret пока не проверена.',()=>act('on'));else act('on')};
$('strategy').onchange=()=>act('strategy',$('strategy').value);
$('service').onclick=()=>ask('Остановить службу zapret?','Для возврата к внешней службе её потребуется запустить вручную.',()=>act('stop'));
$('openZapFolder').onclick=()=>zapAct('openFolder');
 $('startZ').onclick=()=>{
  if(live.zapStale){
   if(!db.admin)return ask('Перезапустить GoRe от администратора?','Чтобы переустановить службу zapret, нужны права администратора. После подтверждения Windows приложение перезапустится и переустановит службу.',()=>act('elevate','zap'));
   return ask('Переустановить службу zapret?','Служба числится запущенной, но процесс winws2 не работает. GoRe остановит её, переустановит и запустит заново со стратегией: '+db.strategy,()=>zapAct('reinstallService'));
  }
  if(live.zap)return act('zoff');
  if(!db.admin)return ask('Перезапустить GoRe от администратора?','Для запуска Zapret нужны права администратора. После подтверждения Windows приложение перезапустится и запустит выбранную стратегию: '+db.strategy,()=>act('elevate','zap'));
  const run=()=>act('zon',db.strategy);
  ask('Запустить стратегию Zapret?','GoRe пересоздаст службу zapret с выбранной стратегией: '+db.strategy+', запустит её и остановит по кнопке «Остановить».',run);
 };
$('engine').onclick=()=>act(db.xray?'sing':'xray');$('json').onclick=()=>act('custom');
$('custom').onclick=()=>live.vpn?act('off'):ask('Запустить доверенный профиль?',(db.xray||'sing-box')+' · '+db.custom,()=>act('json'));
function showUpdate(version){
 $('updates').textContent=version?'Доступна версия '+version:'Установлена последняя версия';
 $('updateBadge').hidden=$('install').hidden=!version;
 $('ver').hidden=!!version;
 $('newVersion').textContent=version||'';
 if(version)$('updateBadge').title='Обновить GoRe до '+version;
}
async function check(install=false){
 if(checking)return;
 checking=true;lastCheck=Date.now();
 const badge=$('updateBadge');
 badge.disabled=$('install').disabled=$('check').disabled=true;
 $('updates').textContent=install?'Загрузка и проверка подписи…':'Проверяем GitHub…';
 try{
  const version=await call('update',{install});
  showUpdate(version);
 }catch(e){$('updates').textContent=String(e);if(install)note(e)}
 finally{checking=false;badge.disabled=$('install').disabled=$('check').disabled=false}
}
function checkIfStale(){if(!checking&&Date.now()-lastCheck>60000)check()}
$('check').onclick=()=>check();
$('updateBadge').onclick=$('install').onclick=()=>ask('Обновить GoRe до '+$('newVersion').textContent+'?','GoRe проверит подпись, остановит VPN и стратегию Zapret, закроется, установит обновление и запустится снова.',()=>{note('Загрузка обновления…');check(true)});
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkIfStale()});
window.addEventListener('focus',checkIfStale);
if(window.__TAURI__?.event?.listen){
 window.__TAURI__.event.listen('update-available',e=>{if(!checking&&e.payload)showUpdate(e.payload)});
 window.__TAURI__.event.listen('update-progress',e=>{
  if(!checking||!e.payload)return;
  const p=e.payload;
  if(p.total)$('updates').textContent='Загрузка обновления… '+Math.min(100,Math.floor(p.downloaded/p.total*100))+'%';
  else $('updates').textContent='Загрузка обновления… '+(p.downloaded/1048576).toFixed(1)+' МБ';
 });
 window.__TAURI__.event.listen('subscriptions-updated',async e=>{try{await refresh();if(e.payload?.updated)note('Подписки обновлены: '+e.payload.updated)}catch{}});
}
async function checkFlow(mode){
 if(flowBusy)return;
 flowBusy=true;
 const info=$('flowInfo'),action=$('flowInstall');
 $('flowCheck').disabled=true;action.hidden=true;paint();
 info.textContent=mode==='check'?'Проверяем релизы Flowseal на GitHub…':'Загружаем и проверяем архив Flowseal…';
 try{
  const result=await call('flow',{mode});
  if(result.message){await refresh();note(result.message)}
  info.textContent=result.available?'Доступна версия '+result.latest:result.message||'Установлена последняя версия.';
  action.textContent=db.flowExists?(db.flowVersion?'Обновить':'Восстановить'):'Установить';
  action.hidden=!result.available;
 }catch(e){info.textContent=String(e);if(mode==='first')note('Не удалось установить Flowseal. Откройте Zapret для повтора.')}
 finally{flowBusy=false;$('flowCheck').disabled=false;paint()}
}
$('flowCheck').onclick=()=>checkFlow('check');
$('flowInstall').onclick=()=>db.flowExists?ask('Обновить Flowseal?','После проверки архива GoRe остановит свою стратегию и работающую службу zapret, в том числе внешнюю. После обновления запустите стратегию вручную.',()=>checkFlow('install')):checkFlow('first');
initializeExtras();page(0);refresh().then(()=>{if(db.flowExists&&!$('zap').hidden)checkFlow('check');check();boot();setInterval(async()=>{if(busy)return;try{const s=await call('status');if(live.vpn&&!s.vpn)note('Соединение остановлено');live=s;paint()}catch(e){note(e)}},2000)}).catch(note);

$('probe').onclick=async()=>{
 const button=$('probe');button.disabled=true;
 try{const result=await call('probe_server',{index:db.selected});note(probeLabel(result)+': '+result.ms+' мс')}
 catch(error){note(error)}finally{button.disabled=false}
};
let loadedZapList=null;
$('zapListKind').onchange=()=>{
 loadedZapList=null;$('zapListEditor').hidden=true;$('zapListText').value='';$('zapListStatus').textContent='';
};
$('zapListRead').onclick=async()=>{
 const kind=$('zapListKind').value;
 try{const result=await call('zap',{action:'listRead',payload:{kind}});if(kind!==$('zapListKind').value)return;
 loadedZapList=kind;$('zapListText').value=result.text;$('zapListEditor').hidden=false;$('zapListStatus').textContent='';$('zapListText').focus()}
 catch(error){$('zapListStatus').textContent=String(error)}
};
$('zapListSave').onclick=async()=>{
 if(!loadedZapList)return;
 const button=$('zapListSave');button.disabled=true;
 try{const result=await call('zap',{action:'listSave',payload:{kind:loadedZapList,text:$('zapListText').value}});$('zapListText').value=result.text;$('zapListStatus').textContent=result.message}
 catch(error){$('zapListStatus').textContent=String(error)}finally{button.disabled=false}
};

$('qrImport').onclick=async()=>{
 const button=$('qrImport');button.disabled=true;
 try{const text=await call('import_qr');if(text){$('input').value=text;$('input').focus();note('QR прочитан. Нажмите «Добавить» для импорта.');}}
 catch(error){note(error)}finally{button.disabled=false}
};

function probeLabel(result){return result.method==='tcp'?'Подключение по TCP':'HTTPS-запрос через туннель'}
async function probeSubscription(card,button,targets){
 button.disabled=true;
 let cursor=0;
 for(const {result} of targets){result.textContent='…';result.title='Ожидает проверки'}
 async function worker(){
  while(card.isConnected && cursor<targets.length){
   const {index,result}=targets[cursor++];
   try{
    const measurement=await call('probe_server',{index});
    result.textContent=measurement.ms+' мс';result.title=probeLabel(measurement);
   }catch(error){
    const reason=String(error);
    result.textContent='Нет ответа';result.title=reason;
   }
  }
 }
 try{await Promise.all(Array.from({length:Math.min(4,targets.length)},worker))}
 finally{button.disabled=false}
}
