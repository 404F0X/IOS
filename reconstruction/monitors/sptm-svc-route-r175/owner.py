"""8f7a8 local control flow, including cold diagnostics and cleanup.

Services receive the same complete state. Acquire/release/CAS are mandatory
authority interfaces; ordinary byte access never substitutes for them.
"""
from owner_diagnostics import diagnostic
M=(1<<64)-1;B=0xfffffff027000000
def run(r,Stop):
 x=r.x;s=r.s
 def fail(pc):diagnostic(r,pc);raise Stop(pc,'nonreturning diagnostic unexpectedly returned')
 def atomic(pc,op,a,n,expected,value,order):
  if not hasattr(r.m,'atomic'):
   r.trace.append(dict(kind='atomic-authority-required',pc=hex(B+pc),address=hex(a),width=n,expected=expected,desired=value,order=order))
   raise Stop(pc,'NEED_ATOMIC_AUTHORITY: '+op+'; no atomic effect performed')
  return r.m.atomic(B+pc,op,a,n,expected,value,order)
 def acquire(pc,a):
  if not hasattr(r.m,'acquire_read'):raise Stop(pc,'NEED_ACQUIRE_READ_AUTHORITY')
  return r.m.acquire_read(B+pc,a,8)
 def call(pc,target,cont,modifier=None):
  if modifier is not None:r.a.authenticate_call(B+pc,target,modifier,s)
  r.invoke(pc,target,cont)
 r.prologue(0x8f7a8,0xc0,[(0x70,26,25),(0x80,24,23),(0x90,22,21),(0xa0,20,19),(0xb0,29,30)])
 x[20]=x[0];x[25]=B+0x5b000;x[8]=r.read(0x8f7d0,x[25]+0xb40);x[9]=r.read(0x8f7d8,B+0x5bb48)
 t=x[0]&0x3fff;s['nzcv']=4 if not t else 0
 if t:fail(0x8fbf0)
 r.cmp(x[8],x[20]);r.cmp(x[9],x[20]) if x[8]<=x[20] else s.update(nzcv=0)
 if not s['nzcv']&2 or s['nzcv']&4:fail(0x8fbf0)
 x[21]=x[2];x[24]=x[2]&255;r.cmp(x[24],0x37)
 if x[24]>=0x37:fail(0x8fc40)
 x[22]=x[3];x[23]=x[1];x[0]=x[20];x[30]=B+0x8f810;r.resolver_8c08c()
 x[19]=x[0];x[8]=0;x[9]=1;s['pc']=B+0x8f81c
 x[8]=atomic(0x8f81c,'CASAH',x[0],2,x[8],x[9],'acquire');r.cmp(x[8],0)
 if x[8]:fail(0x8fc88)
 x[8]=r.read(0x8f828,x[19]+2,1);x[26]=B+0x5bb50
 if x[23]&0xffffffff:
  x[9]=(x[8]&0xffffffff)*0x38;x[10]=r.cpu(0x8f840);x[10]=r.read(0x8f844,x[10]+0x410,1)
  x[9]=r.read(0x8f848,x[26]+x[9],1);r.cmp(x[10],x[9])
  if x[10]!=x[9]:fail(0x8fd88)
  x[9]=r.read(0x8f854,x[19]+2,1);r.cmp(x[9],x[23]&0xffffffff)
  if x[9]!=(x[23]&0xffffffff):fail(0x8fae4)
 else:
  x[9]=x[8];r.cmp(x[9],x[23]&0xffffffff)
  if x[9]!=(x[23]&0xffffffff):fail(0x8fae4)
 x[9]=0x38;x[9]=x[26]+(x[8]&0xffffffff)*x[9];x[9]=r.read(0x8f868,x[9]+0x10);x[9]>>=x[24]&63
 if not x[9]&1:fail(0x8fce8)
 x[9]=0x38;x[23]=x[26]+(x[8]&0xffffffff)*x[9];x[8]=r.read(0x8f87c,x[23]+0x30)
 x[1]=x[21]&255;x[0]=x[19];x[17]=0xd507;call(0x8f88c,x[8],0x8f890,x[17])
 x[8]=r.read(0x8f890,x[23]+0x20,2)
 # Actual branch-specific reads/writes; preserved fields are explicitly read
 # and stored again, including the special final w8 rather than w9 transfer.
 readpc={4:0x8f918,5:0x8f8a4,6:0x8f8b0,7:0x8f8bc,8:0x8f8c8,9:0x8f8d4,10:0x8f8e0,11:0x8f8ec,12:0x8f8f8,13:0x8f904,14:0x8f910}
 zeropc={4:0x8f89c,5:0x8f928,6:0x8f934,7:0x8f940,8:0x8f94c,9:0x8f958,10:0x8f964,11:0x8f970,12:0x8f97c,13:0x8f988,14:0x8f994}
 for i in range(4,15):
  keep=bool(x[8]&(1<<i));reg=8 if i==14 else 9
  x[reg]=r.read(readpc[i],x[19]+i,1) if keep else 0
  r.write((readpc[i]+4 if keep and i!=14 else zeropc[i]),x[19]+i,x[reg],1)
 r.write(0x8f998,x[19]+15,0,1);x[8]=0x38;x[23]=x[26]+(x[24]&0xffffffff)*x[8]
 x[8]=r.read(0x8f9a4,x[23]+0x28);r.write(0x8f9a8,x[29]-0x48,0,2)
 x[1]=x[21]&255;x[3]=x[29]-0x48;x[0]=x[19];x[2]=x[22];x[17]=0xe833
 call(0x8f9c0,x[8],0x8f9c4,x[17]);x[1]=r.read(0x8f9c4,x[23]+7,1)
 x[2]=r.read(0x8f9c8,x[29]-0x48,1);x[8]=r.read(0x8f9cc,x[29]-0x47,1)
 x[9]=0x43;x[10]=3;r.cmp(x[8],0);x[3]=x[10] if x[8]==0 else x[9];x[0]=x[20]
 call(0x8f9e4,B+0x86990,0x8f9e8)
 x[23]=B+0x59000;x[8]=r.read(0x8f9ec,x[23]+0x330);x[22]=B+0xa53f8
 if x[8]:
  x[8]=acquire(0x8f9fc,x[22])
  if not x[8]&(1<<11):fail(0x8fd3c)
  x[8]=r.read(0x8fa08,B+0x59358,4);x[9]=0x28;x[10]=B+0x59360;x[8]=(x[8]*x[9]+x[10])&M
  x[8]=r.read(0x8fa1c,x[8]+8);x[0]=x[21]&255;x[1]=x[20];x[17]=0xf6bd;call(0x8fa2c,x[8],0x8fa30,x[17]);r.cmp(x[0]&0xffffffff,4)
  if (x[0]&0xffffffff)>=4:fail(0x8fd58)
  x[9]=B+0x59340;x[8]=r.read(0x8fa40,x[9]);r.cmp(x[8],x[20])
  if x[8]>x[20]:fail(0x8fd70)
  x[9]=r.read(0x8fa4c,x[9]+8);r.cmp(x[9],x[20])
  if x[9]<x[20]:fail(0x8fd70)
  x[9]=(x[20]-x[8])&M;x[8]=x[9]>>16;x[9]=(x[9]>>13)&6;x[10]=r.read(0x8fa68,x[23]+0x330);x[10]=r.read(0x8fa6c,x[10]+x[8],1)
  x[11]=(~(3<<(x[9]&31)))&0xffffffff;x[12]=((x[0]&0xffffffff)<<(x[9]&31))&0xffffffff
  changed=False
  while True:
   x[13]=((x[10]&255)>>(x[9]&31))&3;r.cmp(x[13],x[0]&0xffffffff)
   if x[13]==(x[0]&0xffffffff):break
   x[13]=((x[10]&x[11])|x[12])&0xffffffff;x[14]=r.read(0x8fa9c,x[23]+0x330)+x[8];x[15]=x[10]
   x[15]=atomic(0x8faa8,'CASB',x[14],1,x[15],x[13],'relaxed');r.cmp(x[15],x[10]&255);same=x[15]==(x[10]&255);x[10]=x[15]
   if same:changed=True;break
  if changed:
   x[8]=r.read(0x8fab8,x[23]+0x330)
   if not x[8]:fail(0x8fe00)
   r.a.barrier(B+0x8fac0,'DSB_OSHNXS',s)
   if x[20]:x[8]=(x[20]>>12)&0xfffffffffc;r.a.opaque(B+0x8fad0,0x00201328,s)
   else:r.a.opaque(B+0x8fb48,0x00201401,s)
   r.a.barrier(B+0x8fb4c,'DSB_OSHNXS',s)
 x[8]=0xfe0704;x[8]>>=x[24]&63
 if x[8]&1:
  x[8]=acquire(0x8fb60,x[22])
  if x[8]&(1<<8):
   x[8]=r.read(0x8fb6c,B+0xa5a58,4);x[9]=B+0xa5a68;found=False
   while x[8]:
    x[10]=r.read(0x8fb8c,x[9]-8);r.cmp(x[10],x[20])
    if x[10]<=x[20]:
     x[11]=r.read(0x8fb98,x[9]+8,4);x[11]=(x[10]+(x[11]<<14))&M;r.cmp(x[11],x[20])
     if x[11]>x[20]:
      x[8]=r.read(0x8fba8,x[9]);x[9]=(x[20]-x[10])&M;x[0]=(x[9]+x[8])&M;found=True;break
    x[9]+=24;x[8]=(x[8]-1)&M;r.cmp(x[8],0)
   if not found:x[0]=x[20];call(0x8fbbc,B+0x8d558,0x8fbc0)
  else:
   x[8]=r.read(0x8fe18,x[25]+0xb40);x[9]=r.read(0x8fe20,B+0x59220);x[8]=(x[20]-x[8])&M;x[0]=(x[8]+x[9])&M
  x[1]=0x4000;x[2]=M;call(0x8fbc8,B+0x6dcbc,0x8fbcc)
 r.write(0x8fbcc,x[19]+2,x[21],1)
 if not hasattr(r.m,'release_store'):raise Stop(0x8fbd0,'NEED_RELEASE_STORE_AUTHORITY: STLRH')
 r.m.release_store(B+0x8fbd0,x[19],2,0)
 for pc,off,i,j in ((0x8fbd4,0xb0,29,30),(0x8fbd8,0xa0,20,19),(0x8fbdc,0x90,22,21),(0x8fbe0,0x80,24,23),(0x8fbe4,0x70,26,25)):
  x[i],x[j]=r.restore(pc,s['sp']+off)
 s['sp']+=0xc0;r.a.pac(B+0x8fbec,s,'RETAB');s['pc']=x[30]
