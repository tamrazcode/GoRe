'use strict';
const prefsMap={probeTunnel:"probe_through_tunnel",startHidden:"start_hidden",hideOnClose:"hide_on_close",admin:'admin',vpn:'vpn',warpAuto:'warp',zapAuto:'zap'};
const labels={process_name:'Процесс',process_path:'Программа',domain_suffix:'Домен',ip_cidr:'Сеть'};
function renderZapSettings(){
 const z=db.zapSettings||{},g=z.game||{};
 $('gameMode').value=g.mode||'disabled';$('gameTcp').value=g.tcp||'1024-65535';$('gameUdp').value=g.udp||'1024-65535';
 $('youtubeWs').value=z.youtubeWs||'ws-disorder';
 $('checkUpdates').checked=!!z.autoUpdate;
 const gm=g.mode||'disabled';
 $('gameStatus').textContent=gm==='disabled'?'Отключён':'Включён: '+(gm==='all'?'TCP и UDP':gm.toUpperCase());
 $('youtubeStatus').textContent=z.youtubeWs||'ws-disorder';
 const ip=z.ipset||'any';
 $('ipsetStatus').textContent=({loaded:'loaded — список загружен',none:'none — отключён',any:'any — без списка'})[ip]||ip;
 $('ipsetToggle').textContent=ip==='loaded'?'Переключить в none':ip==='none'?'Переключить в any':'Переключить в loaded';
 $('checkUpdatesStatus').textContent=z.autoUpdate?'включён':'отключён';
 const f=z.fakes||{};
 $('fakeDiscord').textContent=f.discord||'(not found)';$('fakeGame').textContent=f.game||'(not found)';
 const sel=$('fakeFile'),cur=sel.value,files=f.files||[];
 const options=files.map(x=>new Option(x,x));
 if(!options.length)options.push(new Option('Нет .bin файлов',''));
 sel.replaceChildren(...options);
 if(files.includes(cur))sel.value=cur;else if(files.length)sel.value=files[0];else sel.value='';
 const flow=!!db.flowVersion,admin=!!db.admin;
 const ids=['gameMode','gameTcp','gameUdp','gameApply','youtubeWs','youtubeApply','ipsetToggle','ipsetUpdate','fakeType','fakeFile','checkUpdates','hostsUpdate','zapDiag','zapTests','discordClear'];
 for(const id of ids)$(id).disabled=!flow;
 $('fakeApply').disabled=!flow||!files.length;
 $('zapReinstall').disabled=!flow||!admin||!db.strategy;
 $('zapRemove').disabled=!flow||!admin;
 $('zapSettingsHint').textContent=flow?'Изменения применяются к службе zapret.':'Сначала установите Flowseal.';
 const svc=live?.service,active=live?.zap;
 $('zapServiceInfo').textContent=svc===4?(active?'Служба zapret работает с вашей стратегией.':'Служба zapret работает с внешней или другой стратегией.'):(svc===1||svc===2||svc===3)?(svc===1?'Служба zapret установлена и остановлена.':'Служба zapret меняет состояние.'):'Служба zapret не установлена.';
}
function renderExtra(){
 renderZapSettings();
 const p=db.prefs||{rules:[]};
 $('login').checked=!!db.login;for(const [id,key] of Object.entries(prefsMap))$(id).checked=!!p[key];
 $('restart').hidden=db.admin;
 for(const mode of ['off','include','exclude'])$(mode).classList.toggle('active',mode===(p.mode||'off'));
 $('routeInfo').textContent=({include:'Белый список. Только совпадения пойдут через туннель, остальные подключения напрямую.',exclude:'Чёрный список. Совпадения пойдут напрямую, остальные подключения через туннель.'})[p.mode]||'Весь трафик TUN идёт через туннель. Сохранённые правила не применяются.';
 $('rules').replaceChildren();$('ruleCount').textContent='Правила · '+p.rules.length;
 if(!p.rules.length)$('rules').append(el('p','Выберите запущенный процесс, файл программы или добавьте правило вручную.'));
 p.rules.forEach(({kind,value},i)=>{
  const row=el('div','','ruleRow'),detail=el('span',value),del=el('button','Удалить','small');
  detail.prepend(el('small',labels[kind]));del.onclick=()=>act('ruleRemove','',i);row.append(detail,del);$('rules').append(row)
 });
 $('warpTun').classList.toggle('active',!!db.warpTun);$('warpProxy').classList.toggle('active',!db.warpTun&&!p.warp_system_proxy);$('warpSysProxy').classList.toggle('active',!db.warpTun&&!!p.warp_system_proxy);
 $('export').hidden=$('forget').hidden=!db.hasWarp;$('generate').textContent=db.hasWarp?'Создать заново':'Создать профиль';
}
function initializeZapExtras(){
 $('zapDialogClose').onclick=()=>$('zapDialog').close();
 $('gameApply').onclick=()=>zapAct('game',{mode:$('gameMode').value,tcp:$('gameTcp').value,udp:$('gameUdp').value});
 $('youtubeApply').onclick=()=>zapAct('youtube',{mode:$('youtubeWs').value});
 $('ipsetToggle').onclick=()=>ask('Переключить IPSet Filter?','Файл списка ipset-all.txt будет переключён между режимами loaded / none / any.',()=>zapAct('ipsetToggle'));
 $('ipsetUpdate').onclick=()=>ask('Обновить список IPSet?','Список будет скачан из репозитория Flowseal; фильтр переключится в режим loaded.',()=>zapAct('ipsetUpdate'));
 $('checkUpdates').onchange=()=>zapAct('checkUpdates');
 $('fakeApply').onclick=()=>{
  if(!$('fakeFile').value)return note('Нет доступных .bin файлов');
  ask('Заменить активный фейк?','Файл '+$('fakeFile').value+' заменит выбранный активный фейк. При запущенной службе она перезапустится.',()=>zapAct('fakeReplace',{kind:$('fakeType').value,file:$('fakeFile').value}));
 };
 $('hostsUpdate').onclick=()=>zapAct('hostsUpdate');
 $('discordClear').onclick=()=>ask('Очистить кэш Discord?','Discord будет закрыт, а папки Cache, Code Cache и GPUCache удалены.',()=>zapAct('discordClear'));
 $('zapDiag').onclick=()=>zapAct('diag');
 $('zapTests').onclick=()=>ask('Запустить тесты Flowseal?','Откроется окно PowerShell с интерактивными тестами. Они могут временно останавливать службу zapret.',()=>zapAct('runTests'));
 $('zapReinstall').onclick=()=>ask('Переустановить службу zapret?','Служба будет пересоздана с выбранной стратегией: '+db.strategy,()=>zapAct('reinstallService'));
 $('zapRemove').onclick=()=>ask('Удалить службу zapret?','Служба zapret, процессы winws и WinDivert будут остановлены и удалены.',()=>zapAct('removeService'));
 $('zapServiceStatus').onclick=()=>zapAct('serviceStatus');
}
function paintWarp(){
 $('warpPower').disabled=!db.hasWarp||!!live.vpn&&!live.warp;
 $('warpPower').textContent=live.warp?'Отключить':'Подключить';
 $('warpState').textContent=live.warp?'Подключено':db.hasWarp?'Профиль готов':'Не подключено';
 $('warpDesc').textContent=live.vpn&&!live.warp?'Сначала отключите текущий VPN.':db.warpTun?'Туннель для Windows с правилами из раздела «Маршруты».':db.prefs?.warp_system_proxy?'Системный прокси Windows':'Локальный HTTP / SOCKS5 · 127.0.0.1:20808';
 for(const id of ['generate','import','export','forget','warpTun','warpProxy','warpSysProxy'])$(id).disabled=!!live.vpn||!!window.generating;
}
function wantTun(warp){
 if(live.vpn)return note('Сначала отключите VPN');
 if(db.admin)return warp?act('warpMode','tun'):act('tun','yes');
 ask('Перезапустить GoRe от администратора?','Для TUN нужны права администратора. После подтверждения Windows приложение перезапустится в режиме TUN. Текущие процессы GoRe остановятся.',()=>act('elevate',warp?'warp':'tun'))
}
async function autoZap(){
 if(db.prefs?.zap&&db.admin&&db.strategy&&!live.zap&&!live.external&&live.service<=1&&!busy)await act('zon',db.strategy)
}
async function boot(){
 record('ready');const first=!db.flowExists?checkFlow('first'):null;
 if(db.resume==='warp')page(3);
 if(db.resume==='admin')page(5);
 if(db.resume&&db.resume!=='startup')return;
 if(db.prefs?.vpn&&db.rows.length&&(!db.tun||db.admin))await act('on');
 else if(db.prefs?.warp&&db.hasWarp&&(!db.warpTun||db.admin))await act('warpOn');
 if(first)await first;if(db.flowExists&&db.zapSettings?.autoUpdate&&!flowBusy)checkFlow('check');if(db.flowExists&&!flowBusy)await autoZap()
}
function initializeExtras(){
 initializeZapExtras();
 $('login').onchange=()=>act('login',$('login').checked?'yes':'no');
 for(const [id,key] of Object.entries(prefsMap))$(id).onchange=()=>act('pref',key,+$(id).checked);
 $('restart').onclick=()=>ask('Перезапустить GoRe?','Текущие подключения GoRe остановятся. Windows запросит права администратора.',()=>act('elevate','admin'));
 $('resetSwitch').onclick=()=>ask('Сбросить Kill Switch?','Будут удалены только собственные правила блокировки GoRe. Правила других приложений останутся без изменений.',()=>act('resetSwitch'));
 $('logs').onclick=()=>act('logs');
 $('terms').onclick=()=>act('terms');
 $('warpTun').onclick=()=>wantTun(true);$('warpProxy').onclick=()=>act('warpMode','proxy');$('warpSysProxy').onclick=()=>act('warpMode','system');
 $('warpPower').onclick=()=>{
 if(live.warp)return act('off');
 if(db.warpTun&&!db.admin)return wantTun(true);
 if(db.warpTun)return ask('Запустить WARP?','Маршруты и DNS Windows изменятся на время работы туннеля.',()=>act('warpOn'));
 act('warpOn')};
 $('generate').onclick=()=>ask('Создать профиль WARP?','Продолжая, вы принимаете условия Cloudflare. wgcf зарегистрирует устройство в Cloudflare. После успешной генерации старый профиль будет заменён.',async()=>{
 window.generating=true;paintWarp();$('warpInfo').textContent='Регистрация в Cloudflare…';
 const ok=await act('warpGenerate','accepted');window.generating=false;paintWarp();$('warpInfo').textContent=ok?'Профиль готов к подключению.':'Профиль не изменён. Проверьте сеть или импортируйте .conf.'
 });
 $('import').onclick=()=>db.hasWarp?ask('Заменить профиль?','Текущий профиль будет заменён после проверки файла.',()=>act('warpImport')):act('warpImport');
 $('export').onclick=()=>ask('Сохранить профиль на диск?','Файл содержит приватный ключ в открытом виде. Храните его в безопасном месте.',()=>act('warpExport'));
 $('forget').onclick=()=>ask('Удалить профиль WARP?','Удаляется только локальный профиль GoRe.',()=>act('warpDelete'));
 for(const mode of ['off','include','exclude'])$(mode).onclick=()=>act('routeMode',mode);
 $('exe').onclick=()=>act('ruleFile');
 $('type').onchange=()=>{$('value').placeholder=['Например, firefox.exe','example.org','192.0.2.0/24','C:\\Apps\\app.exe'][$('type').selectedIndex]};
 $('rule').onclick=async()=>{if(await act('ruleAdd',$('value').value,$('type').selectedIndex))$('value').value=''};
 $('value').onkeydown=e=>{if(e.key==='Enter')$('rule').click()};
 $('closePicker').onclick=()=>$('picker').close();
 $('running').onclick=async()=>{
  try{
   const names=await call('processes');$('search').value='';
   const draw=()=>{const q=$('search').value.toLowerCase();$('matches').replaceChildren();
   for(const name of names.filter(n=>n.toLowerCase().includes(q))){
    const b=el('button',name);b.onclick=async()=>{if(await act('ruleAdd',name,0))$('picker').close();else b.textContent='Уже добавлено'};$('matches').append(b)
   }
   if(!$('matches').children.length)$('matches').append(el('p','Совпадений нет'))
   };$('search').oninput=draw;draw();$('picker').showModal();$('search').focus()
  }catch(e){note(e)}
 }
}
