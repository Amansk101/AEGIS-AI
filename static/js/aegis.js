if(!document.body.classList.contains('aegis-print-view')){

const S=[...document.querySelectorAll('section[data-n]')];
function go(){if(!S.length)return;const n=decodeURIComponent(location.hash.slice(1));const c=S.find(s=>s.dataset.n===n)||S[0];
S.forEach(s=>s.hidden=s!==c);document.querySelectorAll('aside a[href^="#"]').forEach(a=>a.getAttribute('href')==='#'+c.dataset.n?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'));scrollTo(0,0)}
addEventListener('hashchange',go);go();
if(!document.querySelector('.aegis-landing-page')){
(function(){
const still=matchMedia('(prefers-reduced-motion: reduce)').matches;
const $=s=>[...document.querySelectorAll(s)];
/* panels */
const cards=$('.card,.aegis-card,.aegis-auth-card,.aegis-stat,.aegis-table-wrap,.aegis-callout,.aegis-empty,.aegis-risk-banner,.aegis-scanner-tile,.aegis-notification,.aegis-timeline-item,.alert,.modal-content,.panel,.tile').filter(c=>!c.matches('.card-body,.card-header,.card-footer,.card-title,.card-text,.aegis-card-title')&&!c.parentElement.closest('.ag-card')&&(c.classList.add('ag-card'),true));
if(still)return;
cards.forEach(c=>{
 if(c.querySelector('form,input,textarea,select,table')||c.offsetHeight>520)return;
 c.classList.add('ag-tilt');
 c.addEventListener('pointermove',e=>{if(e.pointerType!=='mouse')return;const r=c.getBoundingClientRect(),x=(e.clientX-r.left)/r.width,y=(e.clientY-r.top)/r.height;
  c.style.setProperty('--ry',(x-.5)*10+'deg');c.style.setProperty('--rx',(.5-y)*10+'deg');c.style.setProperty('--px',x*100+'%');c.style.setProperty('--py',y*100+'%')});
 c.addEventListener('pointerleave',()=>['--rx','--ry','--px','--py'].forEach(p=>c.style.removeProperty(p)));
});
/* reveal on scroll */
if('IntersectionObserver'in window){
 const io=new IntersectionObserver(list=>list.filter(e=>e.isIntersecting).forEach((e,i)=>{const el=e.target;io.unobserve(el);el.style.setProperty('--delay',i*.07+'s');el.classList.replace('ag-wait','ag-in');
  el.addEventListener('animationend',ev=>{if(ev.target===el)el.classList.remove('ag-in')})}),{threshold:.08});
 new Set([...cards,...$('main h1,main h2,main table,main form')]).forEach(el=>{if(el.parentElement.closest('.ag-card'))return;el.classList.add('ag-wait');io.observe(el)});
}
$('input[type=file]').forEach(f=>{['dragenter','dragover'].forEach(n=>f.addEventListener(n,()=>f.classList.add('ag-drag')));['dragleave','drop'].forEach(n=>f.addEventListener(n,()=>f.classList.remove('ag-drag')))});
/* 3D particle field and floor grid */
if(!document.querySelector('.aegis-landing-page')){
const cv=document.createElement('canvas');cv.id='ag-bg';cv.setAttribute('aria-hidden','true');document.body.prepend(cv);
const g=cv.getContext('2d'),N=innerWidth<700?45:110;
const P=Array.from({length:N},()=>({x:Math.random()*2-1,y:Math.random()*2-1,z:Math.random()}));
let W,H,mx=0,my=0,last=0;
function size(){W=cv.width=innerWidth;H=cv.height=innerHeight}size();addEventListener('resize',size);
addEventListener('pointermove',e=>{mx=e.clientX/W-.5;my=e.clientY/H-.5});
function draw(t){
 requestAnimationFrame(draw);if(t-last<32)return;last=t;
 g.clearRect(0,0,W,H);
 const hz=H*.62;g.lineWidth=1;g.strokeStyle='rgba(255,90,78,.13)';g.beginPath();
 for(let i=-10;i<=10;i++){g.moveTo(W/2-mx*40,hz);g.lineTo(W/2+i*W*.16,H)}
 for(let i=0;i<9;i++){const k=((i+(t/1600)%1)/9)**2.2,y=hz+(H-hz)*k;g.moveTo(0,y);g.lineTo(W,y)}
 g.stroke();
 P.forEach((p,i)=>{p.z-=.0022;if(p.z<.05)p.z=1;const s=.45/p.z,x=W/2+(p.x-mx*.3)*W*.45*s,y=H/2+(p.y-my*.3)*H*.45*s;
  g.fillStyle=i%3?'rgba(244,241,234,'+(1-p.z)*.6+')':'rgba(255,90,78,'+(1-p.z)+')';g.beginPath();g.arc(x,y,Math.min(3,s*1.2),0,7);g.fill()});
}
requestAnimationFrame(draw);
}
})();
}

const still2=matchMedia('(prefers-reduced-motion: reduce)').matches;
let tx=0,ty=0;const cvs=document.createElement('canvas');cvs.id='gl';
const stage=document.querySelector('.stage');
function place(){const host=document.querySelector('section:not([hidden]) .host');if(host)host.appendChild(cvs)}
addEventListener('hashchange',place);place();
addEventListener('pointermove',e=>{tx=e.clientX/innerWidth*2-1;ty=e.clientY/innerHeight*2-1});
/* 3D glass shield: raw WebGL, no library */
(function(){
const cv=document.getElementById('gl');if(!cv)return;const gl=cv.getContext('webgl',{premultipliedAlpha:true,antialias:false});
if(!gl)return;
const fs=`precision highp float;
uniform vec2 R;uniform float T;uniform vec2 M;
mat3 rot;
float sh0(vec2 p){float x=abs(p.x),y=p.y;float d=y>.15?x-.82:length(vec2(x+.52,y-.15))-1.34;
 vec2 q=vec2(d,y-.9);return length(max(q,0.))+min(max(q.x,q.y),0.);}
float sh(vec2 p){return sh0((p-vec2(0.,.0))*1.13)/1.13-.1;}
float map(vec3 p){float d=sh(p.xy);vec2 e=vec2(p.x/.95,(p.y+.05)/1.2);float k=clamp(1.-dot(e,e),0.,1.);float h=.1+.2*k;
 vec2 w=vec2(d+.07,abs(p.z)-h+.07);return length(max(w,0.))+min(max(w.x,w.y),0.)-.07;}
vec3 nor(vec3 p){vec2 e=vec2(.004,-.004);return normalize(e.xyy*map(p+e.xyy)+e.yyx*map(p+e.yyx)+e.yxy*map(p+e.yxy)+e.xxx*map(p+e.xxx));}
vec3 env(vec3 d){vec3 c=mix(vec3(.04,.055,.11),vec3(.14,.18,.3),d.y*.5+.5);
 vec3 co=vec3(1.,.353,.306),pe=vec3(.957,.945,.918);
 c+=co*1.5*pow(max(dot(d,normalize(vec3(-.8,-.45,.35))),0.),9.);
 c+=co*2.0*pow(max(dot(d,normalize(vec3(.95,.1,-.25))),0.),14.);
 c+=pe*1.3*pow(max(dot(d,normalize(vec3(-.45,.75,.5))),0.),38.);
 c+=pe*.55*smoothstep(.05,.0,abs(d.x-.62))*smoothstep(-.3,.4,d.y);
 c+=co*.8*smoothstep(.07,.0,abs(d.y+.6));
 c+=pe*.5*smoothstep(.09,.0,abs(d.x*.8+d.y-.25))*step(0.,d.z);
 c+=co*.7*smoothstep(.16,.0,abs(d.x*.7-d.y-.55));return c;}
float seg(vec2 p,vec2 a,vec2 b){vec2 pa=p-a,ba=b-a;return length(pa-ba*clamp(dot(pa,ba)/dot(ba,ba),0.,1.));}
float chk(vec2 p){return min(seg(p,vec2(-.34,.08),vec2(-.08,-.19)),seg(p,vec2(-.08,-.19),vec2(.38,.33)));}
void main(){
 vec2 uv=(gl_FragCoord.xy*2.-R)/R.y;
 float a=sin(T*.5)*.45+M.x*.45,b=sin(T*.37)*.08-M.y*.25;
 rot=mat3(cos(a),0.,sin(a),0.,1.,0.,-sin(a),0.,cos(a))*mat3(1.,0.,0.,0.,cos(b),-sin(b),0.,sin(b),cos(b));
 vec3 ro=vec3(0.,0.,4.2),rd=normalize(vec3(uv,-2.7));
 ro=ro*rot;rd=rd*rot;ro.y-=sin(T*.9)*.04;
 float t=2.6,near=9.;bool hit=false;
 for(int i=0;i<100;i++){float d=map(ro+rd*t);near=min(near,d);if(d<.0015){hit=true;break;}t+=d*.75;if(t>6.)break;}
 vec3 co=vec3(1.,.353,.306);vec4 o=vec4(0.);
 if(hit){
  vec3 p=ro+rd*t,n=nor(p);float f=.14+.86*pow(1.-max(dot(-rd,n),0.),3.);
  vec3 r=refract(rd,n,1./1.42),q=p-n*.006;float glow=0.;
  for(int i=0;i<48;i++){float d=-map(q);if(d<.0015)break;float s=max(d*.8,.012);q+=r*s;
   float k=chk(q.xy);glow+=s*(exp(-k*k*900.)*14.+exp(-k*14.)*1.2)*exp(-q.z*q.z*120.);}
  vec3 n2=-nor(q),out_=refract(r,n2,1.42);if(dot(out_,out_)<.01)out_=reflect(r,n2);
  vec3 c=env(rot*out_)*vec3(.95,.97,1.08);
  c=mix(c,env(rot*reflect(rd,n)),clamp(f,0.,1.));
  c+=co*glow*1.5;
  vec3 wn=rot*n,wv=rot*(-rd),L=normalize(vec3(-.55,.65,.7));
  c+=vec3(.957,.945,.918)*(pow(max(dot(wn,normalize(L+wv)),0.),60.)*.8+pow(max(dot(wn,normalize(L+wv)),0.),8.)*.12);
  c+=co*pow(max(dot(wn,normalize(normalize(vec3(.8,-.5,.35))+wv)),0.),10.)*.6;
  float rim=sh(p.xy);c+=co*.5*exp(-abs(rim+.11)*55.);
  float sc=p.y-(mod(T*.55,3.2)-1.6);c+=co*exp(-sc*sc*500.)*.55;
  o=vec4(c,1.);
 } else { float g=exp(-near*9.)*.45;o=vec4(co*g,g); }
 /* orbit ring */
 vec2 e=vec2(uv.x,(uv.y+.02-uv.x*.12)*3.6);float rr=abs(length(e)-1.08);
 float an=atan(e.y,e.x);float tail=pow(fract((an-T*.8)/6.2831),5.);
 float ring=exp(-rr*rr*1600.)*(.18+tail*1.1)*smoothstep(1.02,.82,abs(uv.x));
 if(!(hit&&e.y>0.)){o.rgb+=mix(vec3(.957,.945,.918),co,.6)*ring;o.a=clamp(o.a+ring,0.,1.);}
 gl_FragColor=vec4(min(o.rgb,vec3(o.a)),o.a);
}`;
function mk(type,src){const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s);
 if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))console.error(gl.getShaderInfoLog(s));return s}
const pr=gl.createProgram();
gl.attachShader(pr,mk(gl.VERTEX_SHADER,'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}'));
gl.attachShader(pr,mk(gl.FRAGMENT_SHADER,fs));gl.linkProgram(pr);
if(!gl.getProgramParameter(pr,gl.LINK_STATUS))return;
gl.useProgram(pr);
gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
const loc=gl.getAttribLocation(pr,'p');gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
const U=n=>gl.getUniformLocation(pr,n),uR=U('R'),uT=U('T'),uM=U('M');
stage.classList.add('live');
let mx=0,my=0,seen=true,q=Math.min((devicePixelRatio||1)*1.35,2),slow=0,last=0;
function draw(ms){
 const w=Math.round(cv.clientWidth*q),h=Math.round(cv.clientHeight*q);
 if(cv.width!==w||cv.height!==h){cv.width=w;cv.height=h;gl.viewport(0,0,w,h)}
 mx+=(tx-mx)*.05;my+=(ty-my)*.05;
 gl.uniform2f(uR,w,h);gl.uniform1f(uT,still2?.6:ms/1000);gl.uniform2f(uM,mx,my);gl.drawArrays(gl.TRIANGLES,0,3)}
function loop(ms){if(seen){draw(ms);
  if(last&&ms-last>34)slow++;else slow=Math.max(0,slow-1);
  if(slow>30&&q>.6){q*=.8;slow=0}}
 last=ms;requestAnimationFrame(loop)}
new IntersectionObserver(e=>seen=e[0].isIntersecting).observe(cv);
if(still2){draw(0);addEventListener('resize',()=>draw(0))}else requestAnimationFrame(loop);
})();

(function(){
const o=document.createElement('div');o.id='orbs';o.innerHTML=[[90,'78%','8%','9s'],[46,'22%','72%','7s'],[130,'62%','78%','12s'],[30,'45%','12%','6s']].map(([s,x,y,t])=>`<i style="--s:${s}px;--x:${x};--y:${y};--t:${t}"></i>`).join('');
const g=document.createElement('div');g.id='glow';document.body.prepend(o,g);
addEventListener('pointermove',e=>g.style.translate=e.clientX+'px '+e.clientY+'px');
if(matchMedia('(prefers-reduced-motion: reduce)').matches)return;
function count(){document.querySelectorAll('section:not([hidden]) b.big').forEach(el=>{const end=+(el.dataset.v??=el.textContent);if(!(end>4))return;const t0=performance.now();
 (function f(t){const k=Math.min(1,(t-t0)/1200);el.textContent=Math.round(end*(1-(1-k)**3));if(k<1)requestAnimationFrame(f)})(t0)})}
addEventListener('hashchange',count);count();
})();

}
