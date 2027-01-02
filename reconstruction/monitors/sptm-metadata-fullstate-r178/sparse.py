"""8d558 sparse physical-to-virtual mapping search, complete local body."""
B=0xfffffff027000000;M=(1<<64)-1
def run(r):
 x=r.x;s=r.s;r.prologue(0x8d558,0x40,[(0x20,20,19),(0x30,29,30)])
 x[19]=x[0];x[8]=x[0]>>46
 if x[8]:r.diagnostic(0x8d644);return
 x[9]=B+0x59000;x[8]=r.read(0x8d57c,x[9]+0x4c8,4)
 if not x[8]:r.diagnostic(0x8d644);return
 x[8]=x[19]>>14;r.write(0x8d588,s['sp']+16,0);x[10]=1;r.write(0x8d590,s['sp']+24,x[8],4);r.write(0x8d590,s['sp']+28,x[10],4)
 x[10]=B+0xa53f8;x[10]=r.m.acquire_read(B+0x8d59c,x[10],8)
 if x[10]&(1<<11):
  x[1]=r.read(0x8d5a8,B+0x594d0);x[2]=r.read(0x8d5ac,x[9]+0x4c8,4);x[16]=B+0x8d520;x[17]=0xe4fe
  r.a.sign_pointer(B+0x8d5bc,16,17,s);x[4]=x[16];x[0]=s['sp']+16;x[3]=16
  r.invoke(0x8d5cc,B+0x6cf54,0x8d5d0)
 else:
  x[9]=r.read(0x8d60c,B+0xa7e38,4)
  if not x[9]:r.diagnostic(0x8d644);return
  x[0]=r.read(0x8d618,B+0x594d0);x[10]=(x[8]+1)&0xffffffff
  while True:
   x[11]=r.read(0x8d620,x[0]+8,4);x[12]=r.read(0x8d624,x[0]+12,2);x[12]=(x[11]+x[12])&0xffffffff;r.cmp(x[10],x[11],32)
   if x[10]>x[11]:r.cmp(x[12],x[8],32)
   else:s['nzcv']=0
   if s['nzcv']&2 and not s['nzcv']&4:break
   x[0]=(x[0]+16)&M;x[9]=(x[9]-1)&M;r.cmp(x[9],0)
   if not x[9]:r.diagnostic(0x8d644);return
 if not x[0]:r.diagnostic(0x8d644);return
 x[8]=r.read(0x8d5d4,x[0]+2,1);r.cmp(x[8],0x36,32)
 if x[8]==0x36:r.diagnostic(0x8d65c);return
 x[8]=r.read(0x8d5e4,B+0x594d8);x[10]=r.read(0x8d5e8,x[0]+4,4);x[9]=r.read(0x8d5e8,x[0]+8,4)
 x[8]=(x[8]+x[19])&M;x[8]=(x[8]-(x[9]<<14))&M;x[0]=(x[8]+(x[10]<<14))&M
 x[29],x[30]=r.restore(0x8d5f8,s['sp']+0x30);x[20],x[19]=r.restore(0x8d5fc,s['sp']+0x20);s['sp']+=0x40;r.a.pac(B+0x8d604,s,'RETAB');s['pc']=x[30]
