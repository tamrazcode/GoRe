// Render only when visible. The pulse follows process state, not measured traffic.
(()=>{
 const root=document.getElementById('signal'),button=document.getElementById('power');
 const canvas=root.querySelector('canvas'),ctx=canvas.getContext('2d');
 const reduce=matchMedia('(prefers-reduced-motion: reduce)');
 let frame=0,last=0;
 function draw(now){
   const w=root.clientWidth,h=root.clientHeight;
   const active=button.classList.contains('on');
   if(!w||!h||document.hidden)return;
   const moving=active&&!reduce.matches;
   if(moving)frame=requestAnimationFrame(draw);
   if(moving&&now-last<50)return;
   last=now;
   const dpr=Math.min(devicePixelRatio,2);
   if(canvas.width!==Math.round(w*dpr)||canvas.height!==Math.round(h*dpr)){
     canvas.width=Math.round(w*dpr);canvas.height=Math.round(h*dpr);
   }
   ctx.setTransform(dpr,0,0,dpr,w*dpr/2,h*dpr/2);ctx.clearRect(-w/2,-h/2,w,h);
   ctx.font='bold 11px Consolas, monospace';ctx.textAlign='center';ctx.textBaseline='middle';
   const radius=button.offsetWidth/2+19,t=moving?now*.003:0;
   for(let side of [-1,1]){
     for(let x=radius+10;x<w/2-3;x+=8){
       const u=(x-radius)/(w/2-radius),phase=u*12-t;
       const envelope=Math.sin(u*Math.PI)**.8;
       const height=envelope*(active? .36*h: .115*h);
       const peak=Math.sin(phase)*height*(.75+.25*Math.sin(t*.6+u*5));
       for(let j=-7;j<=7;j++){
         const y=j*10;
         const a=Math.abs(y-peak),b=Math.abs(y+peak*.65);
         let ch='',color='';
         if(a<5){ch=active?'#':'+';color=active?'#c6f65b':'#748565'}
         else if(b<5){ch='+';color=active?'#95bd51':'#505c47'}
         else if((y-peak)*(y+peak*.65)<0){ch=(j+Math.floor(x/8))%3?':':'.';color=active?'#628b36':'#414c3a'}
         else if(!j){ch='-';color=active?'#658541':'#424e3c'}
         else if(Math.abs(y)<height+7){ch='.';color=active?'#3d5429':'#30382e'}
         if(ch){ctx.fillStyle=color;ctx.fillText(ch,x*side,y)}
       }
     }
   }
   for(let i=0;i<48;i++){
     const a=i*Math.PI/24,k=(i-Math.floor(t*4)%16+16)%16;
     ctx.fillStyle=active?(k<3?'#d9ff8d':k<8?'#92bc44':'#4a672d'):'#505c47';
     ctx.fillText(active&&k<3?'#':i%4===0?'+':'.',Math.cos(a)*radius,Math.sin(a)*radius);
   }
 }
 function reset(){cancelAnimationFrame(frame);last=-100;draw(performance.now())}
 new MutationObserver(reset).observe(button,{attributes:true,attributeFilter:['class']});
 new ResizeObserver(reset).observe(root);document.addEventListener('visibilitychange',reset);
 reduce.addEventListener('change',reset);reset();
})();
