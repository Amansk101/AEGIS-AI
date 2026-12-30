/* 3D glass shield: raw WebGL, no library */
(function(){
"use strict";
const cv=document.getElementById('aegisShieldGL'),stage=document.querySelector('.aegis-shield-stage');
const still=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
if(!cv||!stage||!window.matchMedia('(min-width: 900px)').matches)return;
let gl=null;
try{gl=cv.getContext('webgl',{premultipliedAlpha:true,antialias:false,powerPreference:'low-power'});}catch(e){gl=null;}
if(!gl)return;
let tx=0,ty=0;
if(!still&&window.matchMedia('(hover: hover) and (pointer: fine)').matches){
 stage.addEventListener('pointermove',e=>{if(e.pointerType==='touch')return;const r=stage.getBoundingClientRect();tx=(e.clientX-r.left)/r.width*2-1;ty=(e.clientY-r.top)/r.height*2-1;},{passive:true});
 stage.addEventListener('pointerleave',()=>{tx=0;ty=0;},{passive:true});
}
cv.addEventListener('webglcontextlost',e=>{e.preventDefault();stage.classList.remove('is-webgl');},{passive:false});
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
 if(!gl.getShaderParameter(s,gl.COMPILE_STATUS)){gl.deleteShader(s);return null}return s}
const pr=gl.createProgram();
const vs=mk(gl.VERTEX_SHADER,'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}'),frag=mk(gl.FRAGMENT_SHADER,fs);
if(!pr||!vs||!frag){if(pr)gl.deleteProgram(pr);return;}
gl.attachShader(pr,vs);gl.attachShader(pr,frag);gl.linkProgram(pr);
if(!gl.getProgramParameter(pr,gl.LINK_STATUS)){gl.deleteProgram(pr);return;}
gl.useProgram(pr);
gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
const loc=gl.getAttribLocation(pr,'p');gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
const U=n=>gl.getUniformLocation(pr,n),uR=U('R'),uT=U('T'),uM=U('M');
stage.classList.add('is-webgl');
let mx=0,my=0,seen=false,q=Math.min(window.devicePixelRatio||1,1),slow=0,last=0,frame=null;
function draw(ms){
 if(gl.isContextLost())return;
 const w=Math.round(cv.clientWidth*q),h=Math.round(cv.clientHeight*q);
 if(!w||!h)return;
 if(cv.width!==w||cv.height!==h){cv.width=w;cv.height=h;gl.viewport(0,0,w,h)}
 mx+=(tx-mx)*.05;my+=(ty-my)*.05;
 gl.uniform2f(uR,w,h);gl.uniform1f(uT,still?.6:ms/1000);gl.uniform2f(uM,still?0:mx,still?0:my);gl.drawArrays(gl.TRIANGLES,0,3)}
function loop(ms){frame=null;if(last&&ms-last<32){frame=requestAnimationFrame(loop);return}if(seen&&!document.hidden){draw(ms);
  if(last&&ms-last>50)slow++;else slow=Math.max(0,slow-1);
  if(slow>30&&q>.55){q=Math.max(.55,q*.82);slow=0}
  if(!still)frame=requestAnimationFrame(loop)}
 last=ms}
function stop(){if(frame!==null){cancelAnimationFrame(frame);frame=null}}
function start(){if(!still&&frame===null&&!document.hidden)frame=requestAnimationFrame(loop);else if(still&&seen)draw(0)}
if('IntersectionObserver'in window){new IntersectionObserver(entries=>{seen=entries[0].isIntersecting;if(seen)start();else stop();},{threshold:.05}).observe(cv)}else{seen=true;start()}
document.addEventListener('visibilitychange',()=>{if(document.hidden)stop();else if(seen)start()});
window.addEventListener('resize',()=>{if(still&&seen)draw(0);});
})();
