(()=>{
 const bar=document.getElementById('dragbar'),max=document.getElementById('maximize');
 const send=async action=>{
  try{
   const state=await window.__TAURI__.core.invoke('window_control',{action});
   if(typeof state!=='boolean')return;
   max.classList.toggle('restored',state);
   max.title=state?'Восстановить':'Развернуть';
   max.setAttribute('aria-label',max.title)
  }catch{if(action!=='close')note('Не удалось изменить состояние окна')}
 };
 document.getElementById('minimize').onclick=()=>send('minimize');
 document.getElementById('closeWindow').onclick=()=>send('close');
 max.onclick=()=>send('toggle');
 bar.ondblclick=e=>{if(e.button===0)send('toggle')};
 let origin=null;
 bar.onpointerdown=e=>{
  if(e.button!==0||!e.isPrimary)return;
  origin={x:e.screenX,y:e.screenY,id:e.pointerId};
  bar.setPointerCapture(e.pointerId)
 };
 bar.onpointermove=e=>{
  if(!origin||origin.id!==e.pointerId||!(e.buttons&1))return;
  if(Math.hypot(e.screenX-origin.x,e.screenY-origin.y)<3)return;
  origin=null;bar.releasePointerCapture(e.pointerId);send('drag')
 };
 bar.onpointerup=bar.onlostpointercapture=bar.onpointercancel=()=>{origin=null};
 let timer;
 window.addEventListener('resize',()=>{clearTimeout(timer);timer=setTimeout(()=>send('state'),65)});
 window.addEventListener('blur',()=>document.getElementById('titlebar').classList.add('inactive'));
 window.addEventListener('focus',()=>{document.getElementById('titlebar').classList.remove('inactive');send('state')});
 send('state')
})();
