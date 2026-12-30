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
 const svc=live?.service,stale=!!live?.zapStale,active=live?.zap&&!stale;
 $('zapServiceInfo').textContent=stale?'Служба zapret числится запущенной, но процесс winws2 не найден. Нажмите «Переустановить службу».':svc===4?(active?'Служба zapret работает с вашей стратегией.':'Служба zapret работает с внешней или другой стратегией.'):(svc===1||svc===2||svc===3)?(svc===1?'Служба zapret установлена и остановлена.':'Служба zapret меняет состояние.'):'Служба zapret не установлена.';
 $('zapServiceBadge').textContent=stale?'Зависла':svc===4?(active?'Работает':'Занята'):svc===1?'Остановлена':svc>1?'Меняется':'Не установлена';
}
function renderExtra(){
 renderZapSettings();
 const p=db.prefs||{rules:[]};
 $('login').checked=!!db.login;for(const [id,key] of Object.entries(prefsMap))$(id).checked=!!p[key];
 $('subAuto').value=String(p.sub_update_hours||0);
 $('restart').hidden=db.admin;
 for(const mode of ['off','include','exclude'])$(mode).classList.toggle('active',mode===(p.mode||'off'));
 $('routeInfo').textContent=({include:'Белый список. Только совпадения пойдут через туннель, остальные подключения напрямую.',exclude:'Чёрный список. Совпадения пойдут напрямую, остальные подключения через туннель.'})[p.mode]||'Весь трафик TUN идёт через туннель. Сохранённые правила не применяются.';
 $('rules').replaceChildren();$('ruleCount').textContent='Правила · '+p.rules.length;
 if(!p.rules.length)$('rules').append(el('p','Выберите запущенный процесс, файл программы или добавьте правило вручную.'));
 p.rules.forEach(({kind,value},i)=>{
  const row=el('div','','ruleRow'),detail=el('span',value),del=el('button','Удалить','small');
  detail.prepend(el('small',labels[kind]));del.onclick=()=>act('ruleRemove','',i);row.append(detail,del);$('rules').append(row)
 });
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
 const has=!!db.hasWarp,s=live||{},info=db.warpProfile||{},locked=!!s.warp||!!window.generating;
 $('warpRow').hidden=!has;$('warpEmpty').hidden=has;
 $('warpMeta').textContent=has?[info.kind||'AWG 2.0',info.endpoint,info.mtu?'MTU '+info.mtu:''].filter(Boolean).join('  ·  '):'';
 $('warpRow').title=info.endpoint||'';
 $('warpPower').disabled=!has||!!window.generating;
 $('warpPower').classList.toggle('on',!!s.warp);
 $('warpPower').setAttribute('aria-checked',String(!!s.warp));
 $('warpPower').setAttribute('aria-label',s.warp?'Отключить AWG 2.0':'Подключить AWG 2.0');
 $('warpPower').title=s.warp?'Отключить AWG 2.0':'Подключить AWG 2.0';
 $('warpState').textContent=s.warp?'Подключено':has?'Профиль готов':'Нет профиля';
 $('warpDesc').textContent=s.warp?'AWG 2.0 · '+(db.warpTun?'TUN':'127.0.0.1:20809'):has?(db.warpTun?'TUN · системный туннель':db.prefs?.warp_system_proxy?'Системный прокси Windows':'Локальный HTTP / SOCKS5 · 127.0.0.1:20809'):'Создайте профиль или импортируйте .conf';
 $('generate').textContent=has?'Создать заново':'Создать профиль AWG 2.0';
 for(const id of ['generate','import','warpPaste','warpAdd','warpInput','awgMtu','awgKeepalive','awgMask','awgCountry'])$(id).disabled=locked;
 for(const id of ['export','forget'])$(id).disabled=!has||locked;
 for(const id of ['warpTun','warpProxy','warpSysProxy'])$(id).disabled=locked;
 $('warpTun').classList.toggle('active',!!db.warpTun);$('warpProxy').classList.toggle('active',!db.warpTun&&!db.prefs?.warp_system_proxy);$('warpSysProxy').classList.toggle('active',!db.warpTun&&!!db.prefs?.warp_system_proxy);
}
function paintDns(){
 const s=live||{},on=!!s.dns,admin=!!db.admin,busy=!!window.dnsBusy,doh=s.dohSupported!==false;
 $('dnsPower').classList.toggle('on',on);
 $('dnsPower').disabled=on||busy;
 $('dnsPower').setAttribute('aria-label',on?'DNS Manima применён':'Применить DNS Manima');
 $('dnsPower').title=on?'DNS Manima применён':'Применить DNS Manima';
 $('dnsBtnLabel').textContent=on?'Применён':'Применить';
 $('dnsState').textContent=on?'DNS Manima применён':'DNS Manima не применён';
 $('dnsDesc').textContent=on?(doh?'DNS 48.103.189.91 и DoH настроены в Windows · отменить можно кнопкой ниже':'DNS 48.103.189.91 применён · DoH эта версия Windows не поддерживает'):(busy?'Применяем…':(admin?(doh?'Нажмите «Применить» — DNS и DoH пропишутся в Windows':'Нажмите «Применить» — DNS пропишется в Windows. DoH эта версия не поддерживает'):'Нужны права администратора — нажмите кнопку для перезапуска'));
 $('dnsDohValue').textContent=doh?'https://dns.manima.ru/dns-query':'не поддерживается этой версией Windows';
 $('dnsCardText').innerHTML=doh?'Кнопка «Применить» ставит единственный DNS-сервер <b>48.103.189.91</b> (дополнительный очищается), включает DNS over HTTPS с ручным шаблоном <b>https://dns.manima.ru/dns-query</b> и отключает возврат к обычному тексту. Настройки остаются в Windows и после выхода из GoRe. Кнопка «Отменить» возвращает обычный Google DNS <b>8.8.8.8</b> и <b>8.8.4.4</b> без DoH и DoT.':'Кнопка «Применить» ставит единственный DNS-сервер <b>48.103.189.91</b> (дополнительный очищается). Эта версия Windows не поддерживает DoH в системных настройках, поэтому DNS ставится без шифрования. Настройки остаются в Windows и после выхода из GoRe. Кнопка «Отменить» возвращает обычный Google DNS <b>8.8.8.8</b> и <b>8.8.4.4</b>.';
 $('dnsPill').textContent=on?'Применён':'Не применён';
 $('dnsReset').disabled=!on||busy;
}
function wantTun(warp){
 if(warp){
  if(live.warp)return note('Сначала отключите AWG 2.0');
  if(live.vpn&&db.tun&&!live.custom)return note('TUN уже занят VPN. Переключите VPN на локальный или системный прокси.');
 }else{
  if(live.vpn)return note('Сначала отключите VPN');
  if(live.warp&&db.warp_tun)return note('TUN уже занят AWG 2.0. Переключите AWG на прокси.');
 }
 if(db.admin)return warp?act('warpMode','tun'):act('tun','yes');
 ask('Перезапустить GoRe от администратора?','Для TUN нужны права администратора. После подтверждения Windows приложение перезапустится в режиме TUN. Текущие процессы GoRe остановятся.',()=>act('elevate',warp?'warp':'tun'))
}
async function autoZap(){
 if(db.prefs?.zap&&db.admin&&db.strategy&&!live.external&&(!live.zap||live.zapStale)&&(live.service<=1||live.zapStale)&&!busy)await act('zon',db.strategy)
}
async function boot(){
 record('ready');const first=!db.flowExists?checkFlow('first'):null;
 if(db.resume==='warp')page(3);
 if(db.resume==='zap'){page(2);if(db.admin&&db.flowExists&&db.strategy&&(!live.zap||live.zapStale)&&!live.external)await act('zon',db.strategy);return}
 if(db.resume==='dns'){page(6);await act('dnsApply');return}
 if(db.resume==='dnsreset'){page(6);await act('dnsReset');return}
 if(db.resume==='admin')page(5);
 if(db.resume&&db.resume!=='startup')return;
 if(db.prefs?.vpn&&db.rows.length&&(!db.tun||db.admin))await act('on');
 if(db.prefs?.warp&&db.hasWarp&&(!db.warpTun||db.admin))await act('warpOn');
 if(first)await first;if(db.flowExists&&db.zapSettings?.autoUpdate&&!flowBusy)checkFlow('check');if(db.flowExists&&!flowBusy)await autoZap()
}
function initializeExtras(){
 initializeZapExtras();
 $('login').onchange=()=>act('login',$('login').checked?'yes':'no');
 for(const [id,key] of Object.entries(prefsMap))$(id).onchange=()=>act('pref',key,+$(id).checked);
 $('subAuto').onchange=()=>act('pref','sub_update_hours',Number($('subAuto').value));
 $('restart').onclick=()=>ask('Перезапустить GoRe?','Текущие подключения GoRe остановятся. Windows запросит права администратора.',()=>act('elevate','admin'));
 $('resetSwitch').onclick=()=>ask('Сбросить Kill Switch?','Будут удалены только собственные правила блокировки GoRe. Правила других приложений останутся без изменений.',()=>act('resetSwitch'));
 $('logs').onclick=()=>act('logs');
 $('terms').onclick=()=>act('terms');
 $('warpTun').onclick=()=>wantTun(true);$('warpProxy').onclick=()=>act('warpMode','proxy');$('warpSysProxy').onclick=()=>act('warpMode','system');
 $('warpPower').onclick=()=>{
  if(live.warp)return act('warpOff');
  if(db.warpTun&&!db.admin)return wantTun(true);
  if(db.warpTun)return ask('Запустить AWG 2.0?','Маршруты и DNS Windows изменятся на время работы туннеля.',()=>act('warpOn'));
  act('warpOn')};
 $('generate').onclick=()=>{
  const mtu=Number($('awgMtu').value),keepalive=Number($('awgKeepalive').value),mask=$('awgMask').value,country=$('awgCountry').value;
  if(!Number.isInteger(mtu)||mtu<576||mtu>9000)return note('MTU должен быть от 576 до 9000');
  if(!Number.isInteger(keepalive)||keepalive<0||keepalive>65535)return note('Keepalive должен быть от 0 до 65535');
  const options=JSON.stringify({mtu,keepalive,mask,country});
  ask(db.hasWarp?'Создать профиль AWG 2.0 заново?':'Создать профиль AWG 2.0?','GoRe зарегистрирует бесплатный WARP в Cloudflare и соберёт конфиг AmneziaWG 2.0 с выбранными MTU, keepalive, страной и маской I1. Продолжая, вы принимаете условия Cloudflare.'+(db.hasWarp?' Старый профиль будет заменён.':''),async()=>{
   window.generating=true;paintWarp();$('warpInfo').textContent='Регистрация в Cloudflare…';
   const ok=await act('warpGenerate',options);window.generating=false;paintWarp();$('warpInfo').textContent=ok?'Профиль AWG 2.0 готов к подключению.':'Профиль не изменён. Проверьте сеть или вставьте готовый .conf.'
  });
 };
 $('import').onclick=()=>db.hasWarp?ask('Заменить профиль?','Текущий профиль будет заменён после проверки файла.',()=>act('warpImport')):act('warpImport');
 $('export').onclick=()=>ask('Сохранить профиль на диск?','Файл содержит приватный ключ в открытом виде. Храните его в безопасном месте.',()=>act('warpExport'));
 $('forget').onclick=()=>ask('Удалить профиль AWG 2.0?','Удаляется только локальный профиль GoRe.',()=>act('warpDelete'));
 $('warpPaste').onclick=async()=>{
  try{const text=(await call('clipboard_text')).trim();if(!text)return note('В буфере обмена нет текста');$('warpInput').value=text;$('warpInput').focus()}
  catch(err){$('warpInput').focus();note(err)}
 };
 $('warpForm').onsubmit=async e=>{
  e.preventDefault();const raw=$('warpInput').value.trim();
  if(!raw){$('warpInput').focus();return note('Вставьте содержимое .conf')}
  const apply=async()=>{if(await act('warpAdd',raw)){$('warpInput').value='';$('warpInfo').textContent=''}};
  if(db.hasWarp)return ask('Заменить профиль AWG 2.0?','Текущий профиль будет заменён после проверки нового .conf.',apply);
  apply();
 };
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
 $('dnsPower').onclick=async()=>{
  if(window.dnsBusy||live.dns)return;
  if(!db.admin)return ask('Перезапустить GoRe от администратора?','Для смены DNS нужны права администратора. После подтверждения Windows приложение перезапустится и применит DNS Manima.',()=>act('elevate','dns'));
  window.dnsBusy=true;paintDns();try{await act('dnsApply')}finally{window.dnsBusy=false;paintDns()}
 };
 $('dnsReset').onclick=()=>{
  if(!live.dns)return;
  const apply=()=>act('dnsReset');
  if(!db.admin)return ask('Перезапустить GoRe от администратора?','Чтобы вернуть Google DNS, нужны права администратора. После подтверждения Windows приложение перезапустится, пропишет 8.8.8.8 и 8.8.4.4 и отключит DoH.',()=>act('elevate','dnsreset'));
  ask('Вернуть обычный Google DNS?','Будут прописаны 8.8.8.8 и 8.8.4.4 без DoH и DoT. Настройки останутся в Windows.',apply);
 };
 $('dnsSite').onclick=()=>act('dnsSite');
}
