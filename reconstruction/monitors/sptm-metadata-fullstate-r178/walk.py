"""86694 table walk with full register/stack state, no summary results."""
B=0xfffffff027000000;M=(1<<64)-1
def run(r):
 x=r.x;s=r.s
 r.prologue(0x86694,0xe0,[(0x80,28,27),(0x90,26,25),(0xa0,24,23),(0xb0,22,21),(0xc0,20,19),(0xd0,29,30)])
 x[20]=x[4];x[22]=x[3];x[24]=x[2];x[21]=x[1];x[19]=x[0]
 x[8]=r.read(0x866cc,x[0]+10,1);x[9]=B+0x5c758;x[26]=r.read(0x866d8,x[9]+x[8]*8);x[25]=r.read(0x866dc,x[26]+0x38,1)
 x[8]=r.read(0x866e4,B+0x594e0);x[8]=(x[0]-x[8])&M;x[10]=B+0x5b000;x[9]=r.read(0x866f0,x[10]+0xb40)
 x[8]=((x[8]<<10)&M)&0x3fffffffc000;x[23]=(x[8]+x[9])&M;x[28]=B+0xa53f8
 map_address(r,False)
 v=(x[25]&0xffffffff)&0xfc;s['nzcv']=(4 if not v else 0)
 if v:x[0]=0;finish(r);return
 r.write(0x867b4,x[29]-0x58,x[20]);x[27]=x[24]&0xffffffff
 index(r,False);first=True
 while True:
  r.cmp(x[25],x[27])
  if x[25]==x[27]:
   x[8]=r.read(0x867e4,x[29]-0x58)
   if x[8]:r.write(0x867ec,x[8],x[23])
   finish(r);return
  # Original x24 is decremented only once at 867f4, not each walk level.
  if first:
   x[24]=(x[24]-1)&0xffffffff;x[20]=B+0xa5000;first=False
  if x[22]:
   r.cmp(x[24]&0xffffffff,x[25]&0xffffffff,32)
   if (x[24]&0xffffffff)==(x[25]&0xffffffff):r.write(0x86808,x[22],x[0])
  x[9]=(~x[8])&0xffffffff;v=x[9]&3;s['nzcv']=4 if not v else 0
  if v:r.diagnostic(0x868fc);return
  x[23]=x[8]&0xfffffffff000;x[0]=x[23];x[30]=B+0x86824;r.resolver_8c08c()
  x[8]=r.read(0x86824,x[0]+2,1);x[9]=(x[8]-0x13)&0xffffffff;r.cmp(x[9],4,32)
  if x[9]>=4:r.cmp(x[8],9,32)
  else:s['nzcv']=4
  if not s['nzcv']&4:r.diagnostic(0x86984);return
  x[0]=x[23];x[30]=B+0x86840;r.resolver_8c08c();x[8]=r.read(0x86840,x[0]+4,1);x[9]=(x[25]+1)&0xffffffff;r.cmp(x[9],x[8],32)
  if x[9]!=x[8]:r.diagnostic(0x86978);return
  map_address(r,True);x[25]=(x[25]+1)&M;r.cmp(x[25],4)
  if x[25]==4:x[0]=0;finish(r);return
  index(r,True)
def index(r,later):
 x=r.x;pc=0x868b4 if later else 0x867bc
 x[8]=r.read(pc,x[26]);x[9]=0x38;x[8]=(x[8]+x[25]*x[9])&M
 x[8],x[9]=r.restore(pc+12,x[8]+16);x[9]&=x[21];x[8]=x[9]>>(x[8]&63)
 x[0]=(x[0]+(x[8]&0xffffffff)*8)&M;x[8]=r.read(pc+28,x[0])
def map_address(r,later):
 x=r.x;pc=0x86850 if later else 0x86708
 x[8]=r.m.acquire_read(B+pc,x[28],8)
 if x[8]&(1<<8):
  x[8]=r.read(0x86858 if later else 0x86714,B+0xa5a58,4)
  if x[8]:
   x[9]=B+0xa5a68
   while True:
    x[11]=r.read(0x86878 if later else 0x86734,x[9]-8);x[10]=(x[23]-x[11])&M;r.cmp(x[23],x[11])
    if x[23]>=x[11]:
     x[12]=r.read(0x86884 if later else 0x86740,x[9]+8,4);x[11]=(x[11]+(x[12]<<14))&M;r.cmp(x[11],x[23])
     if x[11]>x[23]:x[8]=r.read(0x86894 if later else 0x86750,x[9]);x[0]=(x[10]+x[8])&M;return
    x[9]=(x[9]+24)&M;x[8]=(x[8]-1)&M;r.cmp(x[8],0)
    if not x[8]:break
  x[0]=x[23];r.invoke(0x868a4 if later else 0x86768,B+0x8d558,0x868a8 if later else 0x8676c)
 else:
  x[8]=r.read(0x868e4 if later else 0x86798,B+0x5bb40);x[9]=r.read(0x868ec if later else 0x867a0,B+0x59220)
  x[8]=(x[23]-x[8])&M;x[0]=(x[8]+x[9])&M
def finish(r):
 x=r.x;s=r.s
 for j,(off,a,b) in enumerate(((0xd0,29,30),(0xc0,20,19),(0xb0,22,21),(0xa0,24,23),(0x90,26,25),(0x80,28,27))):x[a],x[b]=r.restore(0x86778+4*j,s['sp']+off)
 s['sp']+=0xe0;r.a.pac(B+0x86794,s,'RETAB');s['pc']=x[30]
