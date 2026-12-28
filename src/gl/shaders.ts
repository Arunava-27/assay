export const POINTS_VS = `#version 300 es
precision highp float; precision highp int; precision highp sampler2D;
layout(location=0) in uint bm2; layout(location=1) in uint bm1; layout(location=2) in uint b0; layout(location=3) in uint b1; layout(location=4) in uint b2;
layout(location=5) in uint aSel; layout(location=6) in uvec2 aXY;
uniform mat4 uMvp; uniform vec4 uFrom, uTo; uniform float uFromE, uToE; /* the fifth lens, entropy */ uniform float uT, uBirth, uPx, uDim, uBoost, uFocusOn, uAdd, uDpr;
uniform int uN, uStride, uMode, uOp, uKey[32], uKeyLen, uPhase, uBgr;
uniform ivec2 uTreat; uniform vec2 uFocus; uniform float uPlay, uPlayLen;
uniform vec4 uMap; /* mw mh k */ uniform ivec4 uRows; /* width per gap lead */ uniform vec3 uRowsK; /* rw k sx */ uniform float uAspect;
uniform sampler2D uBlocks; /* r entropy, g kind */ uniform vec3 uKinds[7], uClass[5], uRampA[3], uRampB[3];
out vec3 vC; flat out float vRound;
const float CUBE=0.8; const float TRY=0.92;
uint treat(uint v,int at){
  if(uOp==0||at<uTreat.x||at>=uTreat.y) return v;
  uint k=uint(uKey[(at-uTreat.x)%uKeyLen]);
  if(uOp==1) return v^k;
  if(uOp==2) return (v+k)&255u;
  if(uOp==3){uint r=k&7u; return ((v<<r)|(v>>(8u-r)))&255u;}
  return v^255u;
}
float hash(uint x){x^=x>>16;x*=0x7feb352du;x^=x>>15;x*=0x846ca68bu;x^=x>>16;return float(x&0xffffffu)/16777216.0;}
vec3 ramp(vec3 r[3],float t){return t<0.5?mix(r[0],r[1],t*2.0):mix(r[1],r[2],t*2.0-1.0);}
int klass(uint v){return v==0u?0:v==255u?4:(v>=32u&&v<127u)||v==10u||v==13u||v==9u?1:v<32u||v==127u?2:3;}
void main(){
  int id=gl_VertexID, at=id*uStride; float f=(float(id)+0.5)/float(uN); uint uid=uint(id);
  uint v=treat(b0,at), v1=treat(b1,at+1), v2=treat(b2,at+2); float val=float(v)/255.0;
  vec3 pm=vec3((float(aXY.x)+0.5-uMap.x*0.5)*uMap.z,(uMap.y*0.5-float(aXY.y)-0.5)*uMap.z,0.0);
  int j=id+uRows.w, r=j/uRows.x, c=r/uRows.y;
  float cx=float(j%uRows.x)+0.5; if(uMode==4) cx=floor((cx-float(uPhase))/3.0)*3.0+1.5+float(uPhase);
  vec3 pr=vec3((float(c*(uRows.x+uRows.z))+cx-uRowsK.x*0.5)*uRowsK.y*uRowsK.z,(float(uRows.y)*0.5-float(r%uRows.y)-0.5)*uRowsK.y,0.0);
  vec3 h=vec3(hash(uid),hash(uid+71993u),hash(uid*3u+5u));
  vec3 pc=((vec3(float(v),float(v1),float(v2))+h)/128.0-1.0)*CUBE;
  vec3 pt=vec3((f*2.0-1.0)*uAspect,((float(v)+h.x)/128.0-1.0)*TRY,0.0);
  int blk=at/64; vec2 e=texelFetch(uBlocks,ivec2(blk&2047,blk>>11),0).rg;
  vec3 pe=vec3((f*2.0-1.0)*uAspect,(e.r*2.0-1.0)*TRY,0.0); /* layout.ts place("entropy") */
  float t=clamp(uT*1.55-f*0.4-h.y*0.15,0.0,1.0); t=t*t*t*(t*(t*6.0-15.0)+10.0);
  vec4 w=mix(uFrom,uTo,t); float we=mix(uFromE,uToE,t);
  vec3 p=pm*w.x+pc*w.y+pr*w.z+pt*w.w+pe*we;
  float arc=t*(1.0-t)*4.0; p.z+=arc*(h.z-0.35)*0.55; p.xy+=arc*(h.xy-0.5)*0.12;
  float born=clamp((uBirth*1.35-f)/0.35,0.0,1.0); born=1.0-pow(1.0-born,3.0);
  p+=(h-0.5)*vec3(0.5,0.5,1.6)*(1.0-born);
  gl_Position=uMvp*vec4(p,1.0);
  float cell=uMap.z*w.x+uRowsK.y*w.z+0.0042*(w.y+w.w+we);
  int kind=int(e.g*255.0+0.5);
  bool treated=uOp!=0&&at>=uTreat.x&&at<uTreat.y;
  vec3 col;
  if(uMode==1||(treated&&uMode==0)) { int k=klass(v); col=uClass[k]*(k==0?1.0:0.62+0.5*val); }
  else if(uMode==0) col=kind==0?uKinds[0]:uKinds[kind]*(0.26+0.86*pow(val,0.8));
  else if(uMode==2) col=ramp(uRampA,val);
  else if(uMode==3) col=ramp(uRampB,pow(e.r,1.6));
  else { int ch=(at+uRows.w*uStride-uPhase)%uRows.x; ch=((ch%3)+3)%3; vec3 px=ch==0?vec3(b0,b1,b2):ch==1?vec3(bm1,b0,b1):vec3(bm2,bm1,b0); col=(uBgr==1?px.bgr:px)/255.0; }
  float sel=aSel>0u?1.0:0.0;
  col*=mix(1.0,mix(0.13,mix(1.12,uBoost,uAdd),sel),uDim);
  float inF=step(uFocus.x,float(at))*step(float(at)+0.5,uFocus.y);
  col=mix(col,mix(col*0.22,col*1.15+0.03,inF),uFocusOn);
  float play=0.0; if(uPlay>=0.0&&float(at)<=uPlay) play=exp(-(uPlay-float(at))/uPlayLen);
  col=mix(col,vec3(1.0,0.97,0.9)*(1.0+uAdd*8.0),play*0.92);
  vC=col*born; vRound=w.y+w.w+we;
  gl_PointSize=max(max(1.0,mix(1.0,1.35,uAdd)*uDpr*uAdd),cell*uPx/gl_Position.w+0.6*(1.0-uAdd))*(1.0+play*1.5*uAdd);
  if(born<=0.0) gl_Position=vec4(2.0,2.0,2.0,1.0);
}`;
export const POINTS_FS = `#version 300 es
precision highp float; in vec3 vC; flat in float vRound; out vec4 o;
void main(){ o=vec4(vC,1.0); }`;
export const QUAD_VS = `#version 300 es
void main(){ vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2); gl_Position=vec4(p*2.0-1.0,0.0,1.0); }`;
export const QUAD_FS = `#version 300 es
precision highp float; uniform sampler2D uTex; uniform float uAdd, uGain; uniform vec2 uSize; uniform vec3 uBg; out vec4 o;
float n(vec2 p){return fract(sin(dot(p,vec2(12.9898,78.233)))*43758.5453);}
void main(){
  vec4 s=texelFetch(uTex,ivec2(gl_FragCoord.xy),0);
  vec2 q=(gl_FragCoord.xy/uSize-0.5)*vec2(uSize.x/uSize.y,1.0);
  vec3 bg=uBg*(1.32-0.75*smoothstep(0.0,0.95,length(q)));
  vec3 flatC=mix(bg,s.rgb/max(s.a,1e-4),min(s.a,1.0));
  /* Many bytes can share a point, so brightness follows the logarithm of how many. Hue is kept. */
  float L=max(s.r,max(s.g,s.b)); vec3 hue=s.rgb/max(L,1e-4);
  float b=log(1.0+L*uGain)/6.2; vec3 glow=mix(hue,vec3(1.0),smoothstep(0.75,1.5,b)*0.75)*min(b,1.0);
  vec3 c=mix(flatC,bg+glow,uAdd);
  o=vec4(c+(n(gl_FragCoord.xy)-0.5)/255.0,1.0);
}`;
export const LINE_VS = `#version 300 es
layout(location=0) in vec4 aP; uniform mat4 uMvp; uniform float uA, uX; out float vA;
void main(){ gl_Position=uMvp*vec4(aP.x*uX,aP.yz,1.0); vA=aP.w*uA; }`;
export const LINE_FS = `#version 300 es
precision mediump float; in float vA; out vec4 o; void main(){ o=vec4(vec3(0.91,0.89,0.84)*vA,vA); }`;
