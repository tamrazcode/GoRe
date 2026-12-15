'use strict';
const $=id=>document.getElementById(id),call=window.__TAURI__.core.invoke;
let db,live={},busy=false,timer,checking=false;
function note(msg){if(!msg)return;clearTimeout(timer);$('notice').hidden=false;$('notice').textContent=String(msg);timer=setTimeout(()=>$('notice').hidden=true,5500)}
$('notice').onclick=()=>$('notice').hidden=true;
function ask(question,detail,action){
 const d=document.querySelector('dialog');$('question').textContent=question;$('detail').textContent=detail;
 $('accept').onclick=()=>{d.close();action()};$('cancel').onclick=()=>d.close();d.showModal();$('cancel').focus()
}
function page(n){
 document.querySelectorAll('nav button').forEach((el,k)=>el.classList.toggle('active',n===k));
 $('home').hidden=n>1;$('hero').hidden=n!==0;$('servers').hidden=n!==1;$('zap').hidden=n!==2;$('settings').hidden=n!==3;
}
document.querySelectorAll('nav button').forEach((el,k)=>el.onclick=()=>page(k));
$('zbadge').onclick=()=>page(2);$('ver').onclick=()=>page(3);
function el(tag,txt,cls){const node=document.createElement(tag);node.textContent=txt;node.className=cls||'';return node}
function render(){
 const list=$('rows');list.replaceChildren();
 $('reload').hidden=!db.rows.some(x=>x.sub);
 $('count').textContent='Мои серверы'+(db.rows.length?'  ·  '+db.rows.length:'');
 if(!db.rows.length){
 const empty=el('div','','empty');empty.append(el('b','[ + ]'),el('h3','Добавьте первый сервер'),el('p','VLESS, Trojan, Shadowsocks, Hysteria2 или HTTPS-подписка'));list.append(empty)
 }
 db.rows.forEach((x,i)=>{
 const row=el('div','','row'+(db.selected===i?' sel':''));
 const b=el('button','','server'),label=el('span',x.label);
 label.append(el('small',[x.kind.toUpperCase(),x.transport?.toUpperCase(),x.tls,x.sub].filter(Boolean).join('  ·  ')));
 b.append(el('b',db.selected===i?'[x]':'[ ]'),label);
 b.onclick=()=>act('select','',i);b.title=x.label;row.append(b);
 if(x.sub){const g=el('button','Подписка','small');g.title='Удалить подписку';g.onclick=()=>ask('Удалить подписку?',x.sub+' и все её серверы будут удалены из GoRe.',()=>act('group','',i));row.append(g)}
 const rm=el('button','[−]','small');rm.title='Удалить сервер';rm.onclick=()=>ask('Удалить сервер?',x.label,()=>act('remove','',i));row.append(rm);list.append(row)
 });
 $('strategy').replaceChildren(...db.files.map(x=>new Option(x.slice(0,-4),x)));$('strategy').value=db.strategy;
 $('folder').textContent=db.folder||'Выберите папку, где находятся general.bat и service.bat.';
 $('auto').checked=db.auto;$('profile').textContent=db.custom||'Для полной конфигурации sing-box или Xray. Используйте только доверенные файлы.';
 $('engine').textContent=db.xray?'Xray · Сменить':'sing-box · Сменить';
 $('rights').textContent=db.admin?'GoRe запущен с правами администратора.':'Для TUN и управления Zapret закройте GoRe и запустите от имени администратора.';
 $('tun').classList.toggle('active',!!db.tun);$('proxy').classList.toggle('active',!db.tun);
 paint()
}
function paint(){
 const s=live,selected=db.rows[db.selected],service=s.service===4;
 $('state').textContent=s.vpn?'Ядро запущено':selected?selected.label:'Нет подключения';
 $('desc').textContent=s.vpn&&s.custom?'Свой профиль JSON':!selected?'Добавьте сервер или подписку ниже':(s.vpn?selected.label+'  ·  ':'Нажмите для запуска  ·  ')+(db.tun?'TUN  ·  системный туннель':'HTTP / SOCKS5  ·  127.0.0.1:20808');
 $('power').classList.toggle('on',!!s.vpn);$('power').setAttribute('aria-label',s.vpn?'Отключить':'Подключить');
 $('zbadge').classList.toggle('ok',!!(service||s.zap||s.external));$('zbadge').textContent='Zapret  ·  '+(service||s.zap||s.external?'активен':'выключен');
 $('zs').textContent=service?'Служба работает':s.external?'Обнаружен winws':s.service===1?'Служба остановлена':s.service?'Служба меняет состояние':'Служба не найдена';
 $('service').hidden=!s.service;$('service').textContent=service?'Остановить службу':'Запустить службу';$('service').disabled=!!s.zap||![1,4].includes(s.service);
 $('startZ').textContent=s.zap?'Остановить стратегию':'Запустить стратегию';
 $('startZ').disabled=!s.zap&&(s.service>1||s.external||!db.strategy);
 $('strategy').disabled=$('browse').disabled=!!s.zap;
 $('hint').textContent=service?'Для ручного запуска сначала остановите службу. Её стратегия останется прежней.':s.zap?'Стратегия работает до закрытия GoRe.':'Запускайте только доверенные BAT-файлы. Служба Windows не меняется.';
 $('custom').textContent=s.vpn?'Отключить VPN':'Запустить JSON';$('custom').disabled=!s.vpn&&!db.custom;
}
async function refresh(){db=await call('read');live=await call('status');render()}
async function act(op,arg='',i=0){
 if(busy)return;busy=true;$('add').textContent=['add','reload'].includes(op)?'Загрузка…':'[+] Добавить';
 try{const msg=await call('change',{op,arg,i});if(op==='add')$('input').value='';await refresh();note(msg);return true}
 catch(e){note(e);if(db)render()}finally{busy=false;$('add').textContent='[+] Добавить'}
}
$('paste').onclick=async()=>{try{const text=await navigator.clipboard.readText();if(!text.trim())return note('Буфер обмена пуст');$('input').value=text.trim();$('input').focus()}catch{$('input').focus();note('Вставьте ссылку сочетанием Ctrl+V')}};
document.querySelector('form').onsubmit=e=>{e.preventDefault();const raw=$('input').value.trim();if(!raw){$('input').focus();return note('Введите ссылку или адрес подписки')}act('add',raw)};
$('input').onkeydown=e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();$('add').click()}};
$('reload').onclick=()=>act('reload');
$('tun').onclick=()=>act('tun','yes');$('proxy').onclick=()=>act('tun','no');
$('power').onclick=()=>{if(live.vpn)return act('off');if(!db.rows.length){$('input').focus();return note('Вставьте ссылку, затем нажмите «Добавить»')}if(db.tun)ask('Включить TUN?','Изменятся маршруты и DNS Windows. Совместимость с Zapret пока не проверена.',()=>act('on'));else act('on')};
$('auto').onchange=()=>act('auto',$('auto').checked?'yes':'no');
$('browse').onclick=()=>act('folder');$('strategy').onchange=()=>act('strategy',$('strategy').value);
$('service').onclick=()=>ask(live.service===4?'Остановить службу?':'Запустить службу?','Состояние службы сохранится после закрытия GoRe.',()=>act(live.service===4?'stop':'start'));
$('startZ').onclick=()=>live.zap?act('zoff'):ask('Выполнить BAT от администратора?',db.folder+' / '+db.strategy,()=>act('zon',db.strategy));
$('engine').onclick=()=>act(db.xray?'sing':'xray');$('json').onclick=()=>act('custom');
$('custom').onclick=()=>live.vpn?act('off'):ask('Запустить доверенный профиль?',(db.xray||'sing-box')+' · '+db.custom,()=>act('json'));
async function check(install=false){
 if(checking)return;checking=true;$('updates').textContent=install?'Загрузка и проверка подписи…':'Проверяем GitHub…';
 try{const version=await call('update',{install});$('updates').textContent=version?'Доступна версия '+version:'Установлена последняя версия';$('install').hidden=!version;$('ver').textContent=version?'↑  Обновить до '+version:'GoRe   v0.2.0'}
 catch(e){$('updates').textContent=String(e)}finally{checking=false}
}
$('check').onclick=()=>check();$('install').onclick=()=>ask('Установить обновление?','GoRe закроется и запустит установщик после проверки подписи.',()=>check(true));
page(0);refresh().then(()=>{if(db.auto)check();setInterval(async()=>{if(busy)return;try{const s=await call('status');if(live.vpn&&!s.vpn)note('Ядро завершило работу');live=s;paint()}catch(e){note(e)}},2000)}).catch(note);


