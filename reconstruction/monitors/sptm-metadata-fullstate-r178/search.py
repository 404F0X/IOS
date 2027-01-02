"""6cf54 binary search and actual 8d520 sparse-range comparator."""
B=0xfffffff027000000;M=(1<<64)-1
def comparator(r):
 x=r.x;x[8]=r.read(0x8d524,x[1]+8,4);x[10]=r.read(0x8d528,x[1]+12,2);x[9]=r.read(0x8d52c,x[0]+8,4);x[10]=(x[8]+x[10])&0xffffffff;r.cmp(x[10],x[9],32)
 if x[10]<=x[9]:x[0]=1
 else:
  x[10]=r.read(0x8d53c,x[0]+12,2);x[9]=(x[9]+x[10])&0xffffffff;r.cmp(x[9],x[8],32);x[0]=0xffffffff if x[9]<=x[8] else 0
 r.s['pc']=x[30]
def run(r):
 x=r.x;s=r.s;r.a.pac(B+0x6cf54,s,'PACIBSP');s['sp']=(s['sp']-0x50)&M
 for j,(off,a,b) in enumerate(((0,26,25),(16,24,23),(32,22,21),(48,20,19),(64,29,30))):
  r.write(0x6cf58+4*j,s['sp']+off,x[a]);r.write(0x6cf58+4*j,s['sp']+off+8,x[b])
 x[29]=s['sp']+64
 if x[3]:
  x[20]=x[4];x[21]=x[3];x[22]=x[2];x[19]=x[1];x[23]=x[0];x[25]=(x[3]*x[2]+x[1])&M;x[26]=x[1]
  while x[22]:
   x[8]=x[22]>>1;x[24]=(x[8]*x[21]+x[26])&M
   if x[24]:bounds(r)
   x[0]=x[23];x[1]=x[24];x[17]=0xe4fe;r.need_arch('authenticate_call',0x6cfb8,x[20],x[17],s);r.invoke(0x6cfb8,x[20],0x6cfbc)
   if not x[0]&0xffffffff:
    if x[24]:bounds(r)
    break
   r.cmp(x[0]&0xffffffff,0,32);gt=not(s['nzcv']&4) and bool(s['nzcv']&8)==bool(s['nzcv']&1)
   x[8]=int(gt);x[9]=(x[24]+x[21])&M
   if gt:x[26]=x[9]
   x[8]=(x[22]-x[8])&M;x[22]=x[8]>>1
  else:x[24]=0
 else:x[24]=0
 x[0]=x[24]
 for j,(off,a,b) in enumerate(((64,29,30),(48,20,19),(32,22,21),(16,24,23),(0,26,25))):x[a],x[b]=r.restore(0x6cff8+4*j,s['sp']+off)
 s['sp']+=0x50;r.a.pac(B+0x6d00c,s,'RETAB');s['pc']=x[30]
def bounds(r):
 x=r.x;r.cmp(x[24],x[25])
 if x[24]<x[25]:r.cmp(x[24],x[19])
 else:r.s['nzcv']=0
 if not r.s['nzcv']&2:r.stop(0x6d010,'TARGET_BRK_5519')
