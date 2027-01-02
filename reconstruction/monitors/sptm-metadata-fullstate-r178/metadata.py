"""Actual SPTM 86990 local full-state body; required callees are full-state.

Not a completed provider: dependency adapters are still being restored. No
identity-return or summary result is accepted as their implementation.
"""
B=0xfffffff027000000;M=(1<<64)-1
def run(r):
 x=r.x;s=r.s
 def call(pc,target,cont):r.invoke(pc,B+target,cont)
 def diag(pc,msg,vals=(),target=0x94a84):r.diagnostic(pc)
 r.prologue(0x86990,0x60,[(0x20,24,23),(0x30,22,21),(0x40,20,19),(0x50,29,30)])
 x[23]=x[0];x[20]=B+0x5b000;x[8]=r.read(0x869b4,x[20]+0xb40);x[9]=r.read(0x869bc,B+0x5bb48)
 r.cmp(x[8],x[0]);r.cmp(x[9],x[0]) if x[8]<=x[0] else s.update(nzcv=0)
 if not s['nzcv']&2 or s['nzcv']&4:diag(0x86b78,0xc927)
 x[19]=x[3];v=x[3]&0x3c;s['nzcv']=(4 if not v else 0)
 if v:diag(0x86b90,0xc959)
 x[21]=x[2];x[22]=x[1]
 if x[19]&1:
  x[0]=x[23];x[30]=B+0x869ec;r.resolver_8c08c();x[8]=r.read(0x869ec,x[0],2)
  if not x[8]&1:diag(0x86bc0,0xc98f,target=0x94a44)
 x[8]=r.m.acquire_read(B+0x869fc,B+0xa53f8,8)
 if x[8]&(1<<8):
  x[8]=r.read(0x86a08,B+0xa5a58,4)
  if x[8]:
   x[9]=B+0xa5a68
   while True:
    x[10]=r.read(0x86a28,x[9]-8);r.cmp(x[10],x[23])
    if x[10]<=x[23]:
     x[11]=r.read(0x86a34,x[9]+8,4);x[11]=(x[10]+(x[11]<<14))&M;r.cmp(x[11],x[23])
     if x[11]>x[23]:
      x[8]=r.read(0x86a44,x[9]);x[9]=(x[23]-x[10])&M;x[20]=(x[9]+x[8])&M;break
    x[9]=(x[9]+24)&M;x[8]=(x[8]-1)&M;r.cmp(x[8],0)
    if not x[8]:x[0]=x[23];call(0x86a58,0x8d558,0x86a5c);x[20]=x[0];break
  else:x[0]=x[23];call(0x86a58,0x8d558,0x86a5c);x[20]=x[0]
 else:
  x[8]=r.read(0x86ba8,x[20]+0xb40);x[9]=r.read(0x86bb0,B+0x59220);x[8]=(x[23]-x[8])&M;x[20]=(x[8]+x[9])&M
 x[24]=B+0x5b000;x[0]=r.read(0x86a64,x[24]+0xb30);x[30]=B+0x86a6c;r.resolver_8c08c()
 x[1]=x[20];x[2]=3;x[3]=0;x[4]=0;call(0x86a7c,0x86694,0x86a80)
 x[9]=r.read(0x86a80,x[0]);x[8]=x[9]&3;x[10]=x[9]
 if x[19]&1:
  r.cmp(x[8],3);x[10]=255
  if x[8]!=3:r.cmp(x[22]&0xffffffff,x[10],32)
  else:s['nzcv']=4
  x[10]=x[23]&0xfffffffff000;x[11]=0x603;x[10]|=x[11]
  if s['nzcv']&4:x[10]=x[9]
  r.cmp(x[22]&0xffffffff,255,32)
  if (x[22]&0xffffffff)==255:x[10]=0
  else:
   r.cmp(x[22]&0xffffffff,16,32)
   if (x[22]&0xffffffff)>=16:diag(0x86c40,0xd416)
   x[11]=0xff9fffffffffff3f;x[10]&=x[11];x[11]=((x[22]&0xffffffff)<<4)&0xc0;x[12]=x[22]&3;x[11]|=x[12]<<53;x[10]|=x[11]
 if not ((x[19]&1) and (x[22]&0xffffffff)==255) and x[19]&2:
  x[11]=x[10]&3;r.cmp(x[11],3)
  if x[11]==3:
   r.cmp(x[21]&0xffffffff,8,32)
   if (x[21]&0xffffffff)>=8:diag(0x86bd8,0xc9e9)
   x[10]&=M^0x1c;x[11]=x[21]&0xffffffff;x[10]|=x[11]<<2
 r.write(0x86b08,x[0],x[10]);x[9]=(x[9]>>2)&7;x[9]=(x[9]-5)&M;x[21]=x[9]&(M^2)
 s['nzcv']=(8 if x[21]>>63 else 0)|(4 if not x[21] else 0)
 if not x[21]:
  x[9]=((x[10]>>2)&7);x[9]=(x[9]-5)&M;v=x[9]&(M^2);s['nzcv']=(8 if v>>63 else 0)|(4 if not v else 0)
  if v:x[19]&=0x7f;r.cmp(x[8],3);force=x[8]==3
  else:force=False
 else:force=False
 if x[19]&(1<<7) and not force:x[21]=5
 else:
  r.cmp(x[8],3)
  if x[8]==3:
   r.a.barrier(B+0x86b38,'DSB_ISHST',s);x[0]=r.read(0x86b3c,x[24]+0xb30);r.cmp(x[21],0);x[8]=5;x[3]=5 if x[21] else 1
   x[1]=x[20];x[2]=1;call(0x86b54,0x86c4c,0x86b58)
   r.a.barrier(B+(0x86b5c if x[21] else 0x86b70),'DSB_ISHNXS' if x[21] else 'DSB_ISH',s)
  else:r.a.barrier(B+0x86c08,'DMB_ISH',s)
  r.a.barrier(B+0x86c0c,'ISB',s);x[21]=0
 if x[19]&(1<<6):x[0]=x[20];x[1]=0x4000;call(0x86c20,0x6b924,0x86c24)
 x[0]=x[21]
 for pc,off,i,j in ((0x86c28,0x50,29,30),(0x86c2c,0x40,20,19),(0x86c30,0x30,22,21),(0x86c34,0x20,24,23)):
  x[i],x[j]=r.restore(pc,s['sp']+off)
 s['sp']+=0x60;r.a.pac(B+0x86c3c,s,'RETAB');s['pc']=x[30]
