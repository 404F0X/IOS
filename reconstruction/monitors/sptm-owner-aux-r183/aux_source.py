"""6dcbc checked zeroing and its actual bzero closure; no host memset."""
B=0xfffffff027000000;M=(1<<64)-1
def run(r):
 x=r.x;s=r.s;r.cmp(x[1],x[2])
 if x[1]>x[2]:
  r.prologue(0x6dcd8,48,[(32,29,30)]);x[8]=B+0x54ae;x[9]=42;x[10]=B+0x54a2;x[11]=B+0x548e
  r.write(0x6dd04,s['sp']+16,x[8]);r.write(0x6dd04,s['sp']+24,x[9]);r.write(0x6dd08,s['sp'],x[11]);r.write(0x6dd08,s['sp']+8,x[10]);x[0]=B+0x544f
  r.invoke(0x6dd14,B+0x6c160,0x6dd18);r.stop(0x6dd18,'nonreturning bounds diagnostic returned; successor outside aux')
 x[16]=(x[30]^(x[30]<<1))&M
 if x[16]&(1<<62):r.stop(0x6dcd0,'TARGET_BRK_C471')
 zero(r)
def panic(r):
 x=r.x;s=r.s;r.prologue(0x6c160,32,[(16,29,30)]);x[8]=x[29]+16;r.write(0x6c174,s['sp']+8,x[8]);x[1]=x[29]+16
 r.invoke(0x6c17c,B+0x94a34,0x6c180);r.stop(0x6c180,'nonreturning diagnostic returned; successor outside aux')
def zero(r):
 x=r.x;s=r.s;r.need_arch('pac',0x6b9e0,s,'PACIBSP');x[2]=x[1];s['q'][0]=bytes(16);x[1]=0;x[3]=x[0];r.cmp(x[2],64)
 def pair(pc,address):
  r.m.write(B+pc,address,s['q'][0]);r.m.write(B+pc,address+16,s['q'][0])
 if x[2]>=64:
  r.cmp(x[2],32768);large=x[2]>=32768
  pc=0x6ba04 if large else 0x6bac0;pair(pc,x[0]);pair(pc+4,x[0]+32)
  x[3]=(x[0]+64)&M;x[3]&=M^63;x[2]=(x[2]+x[0])&M;x[4]=(x[3]+64)&M;r.cmp(x[2],x[4]);x[2]=(x[2]-x[4])&M
  if s['nzcv']&2 and not s['nzcv']&4:
   while True:
    if large:r.need_arch('opaque',0x6ba24,0xd50b7423,s)
    else:pair(0x6bae0,x[3]);pair(0x6bae4,x[3]+32)
    x[3]=(x[3]+64)&M;r.cmp(x[2],64);x[2]=(x[2]-64)&M
    if not (s['nzcv']&2 and not s['nzcv']&4):break
  x[3]=(x[3]+x[2])&M;pair(0x6ba38 if large else 0x6baf8,x[3]);pair(0x6ba3c if large else 0x6bafc,x[3]+32)
  retpc=0x6ba40 if large else 0x6bb00
 else:
  while True:
   r.cmp(x[2],8);x[2]=(x[2]-8)&M
   if not s['nzcv']&2:break
   r.write(0x6bb04,x[3],x[1]);x[3]=(x[3]+8)&M
  old=x[2];x[2]=(x[2]+8)&M;s['nzcv']=(8 if x[2]>>63 else 0)|(4 if not x[2] else 0)|(2 if old+8>M else 0)|(1 if (~(old^8)&(old^x[2]))&(1<<63) else 0)
  if x[2]:
   while True:
    r.write(0x6bb18,x[3],x[1],1);x[3]=(x[3]+1)&M;r.cmp(x[2],1);x[2]=(x[2]-1)&M
    if not x[2]:break
  retpc=0x6bb24
 r.need_arch('pac',retpc,s,'RETAB');s['pc']=x[30]
