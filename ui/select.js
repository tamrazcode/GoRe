'use strict';
(() => {
 const proto=HTMLSelectElement.prototype;
 const desc=Object.getOwnPropertyDescriptor(proto,'value');
 Object.defineProperty(proto,'value',{configurable:true,enumerable:desc.enumerable,get:desc.get,set(v){desc.set.call(this,v);if(this._goreSync)this._goreSync()}});
 let openBox=null,menuSeq=0;
 const closeOpen=()=>{if(openBox){openBox.classList.remove('open');openBox._menu.hidden=true;openBox._button.setAttribute('aria-expanded','false');openBox=null}};
 document.addEventListener('pointerdown',e=>{if(openBox&&!openBox.contains(e.target)&&!openBox._menu.contains(e.target))closeOpen()},true);
 window.addEventListener('resize',closeOpen);
 document.addEventListener('scroll',e=>{if(openBox&&!openBox._menu.contains(e.target))closeOpen()},true);
 function enhance(select){
  if(select._goreSelect)return;
  select._goreSelect=true;
  const box=document.createElement('div');box.className='selectBox';
  const button=document.createElement('button');button.type='button';button.className='selectButton';button.setAttribute('aria-haspopup','listbox');button.setAttribute('aria-expanded','false');
  const value=document.createElement('span');value.className='selectValue';
  button.append(value);
  button.insertAdjacentHTML('beforeend','<svg viewBox="0 0 16 16" aria-hidden="true"><path d="m4 6 4 4 4-4"/></svg>');
  const menu=document.createElement('div');menu.className='selectMenu';menu.setAttribute('role','listbox');menu.hidden=true;
  select.hidden=true;select.tabIndex=-1;select.parentNode.insertBefore(box,select);box.append(select,button);
  // Меню живёт в body: у секций есть анимация с transform, и fixed внутри неё
  // позиционируется относительно секции, а не окна.
  menu.id='select-menu-'+(++menuSeq);
  button.setAttribute('aria-controls',menu.id);
  document.body.append(menu);
  box._button=button;box._menu=menu;
  const sync=()=>{
   value.textContent=select.options[select.selectedIndex]?.textContent||'';
   button.disabled=select.disabled;box.classList.toggle('disabled',select.disabled);
   const selected=select.selectedIndex;
   menu.replaceChildren(...Array.from(select.options).map((opt,idx)=>{
    const item=document.createElement('button');item.type='button';item.className='selectOption'+(idx===selected?' selected':'');item.textContent=opt.textContent;item.setAttribute('role','option');item.setAttribute('aria-selected',String(idx===selected));item.disabled=opt.disabled;
    item.onclick=()=>{select.selectedIndex=idx;desc.set.call(select,opt.value);select.dispatchEvent(new Event('change',{bubbles:true}));sync();closeOpen();button.focus()};
    return item;
   }));
  };
  select._goreSync=sync;
  const open=()=>{
   if(select.disabled||!select.options.length)return;
   if(openBox===box){closeOpen();return}
   closeOpen();sync();
   box.classList.add('open');menu.hidden=false;button.setAttribute('aria-expanded','true');openBox=box;
   const r=button.getBoundingClientRect();
   menu.style.position='fixed';menu.style.left=Math.max(8,Math.min(r.left,innerWidth-r.width-8))+'px';menu.style.width=r.width+'px';menu.style.maxHeight='240px';
   const need=menu.scrollHeight+2;
   const below=innerHeight-r.bottom-8,above=r.top-8;
   if(below<Math.min(need,160)&&above>below){menu.style.top='auto';menu.style.bottom=(innerHeight-r.top+4)+'px'}else{menu.style.bottom='auto';menu.style.top=(r.bottom+4)+'px'}
  };
  button.onclick=open;
  button.onkeydown=e=>{if(['ArrowDown','ArrowUp','Enter',' '].includes(e.key)){e.preventDefault();open();menu.children[Math.max(0,select.selectedIndex)]?.focus()}};
  menu.onkeydown=e=>{
   const items=Array.from(menu.children),idx=items.indexOf(document.activeElement);
   if(e.key==='Escape'){e.preventDefault();closeOpen();button.focus()}
   else if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();items[(idx+(e.key==='ArrowDown'?1:-1)+items.length)%items.length]?.focus()}
   else if(e.key==='Enter'||e.key===' '){e.preventDefault();document.activeElement?.click()}
   else if(e.key==='Tab')closeOpen();
  };
  new MutationObserver(sync).observe(select,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled']});
  sync();
 }
 window.enhanceSelects=root=>{root.querySelectorAll('select').forEach(enhance)};
 window.enhanceSelects(document);
})();
