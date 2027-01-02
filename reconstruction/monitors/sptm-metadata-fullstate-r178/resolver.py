"""Complete 8c08c dense/sparse frame resolver, including 8c154 branch."""
B=0xfffffff027000000;M=(1<<64)-1
def run(r):
 x=r.x;s=r.s;r.prologue(0x8c08c,32,[(16,29,30)]);x[8]=x[0];x[9]=r.read(0x8c0a4,B+0x5bb40);x[10]=r.read(0x8c0ac,B+0x5bb48)
 r.cmp(x[9],x[0]);r.cmp(x[10],x[0]) if x[9]<=x[0] else s.update(nzcv=0)
 if s['nzcv']&2 and not s['nzcv']&4:
  x[8]=((x[8]-x[9])&M)>>14;x[9]=r.read(0x8c140,B+0x594e0);x[0]=(x[9]+(x[8]&0xffffffff)*16)&M
 else:
  x[0]=0;x[9]=x[8]>>46
  if not x[9]:
   x[9]=B+0x59000;x[10]=r.read(0x8c0cc,x[9]+0x4c8,4)
   if x[10]:
    x[8]>>=14;r.write(0x8c0d8,s['sp'],0);x[10]=1;r.write(0x8c0e0,s['sp']+8,x[8],4);r.write(0x8c0e0,s['sp']+12,x[10],4)
    x[10]=B+0xa53f8;x[10]=r.acquire_read(B+0x8c0ec,x[10],8)
    if x[10]&(1<<11):
     x[1]=r.read(0x8c0f8,B+0x594d0);x[2]=r.read(0x8c0fc,x[9]+0x4c8,4);x[16]=B+0x8d520;x[17]=0xe4fe
     r.need_arch('sign_pointer',0x8c10c,16,17,s);x[4]=x[16];x[0]=s['sp'];x[3]=16;r.invoke(0x8c11c,B+0x6cf54,0x8c120)
    else:
     x[9]=r.read(0x8c158,B+0xa7e38,4)
     if x[9]:
      x[10]=r.read(0x8c164,B+0x594d0);x[11]=(x[8]+1)&0xffffffff
      while True:
       x[12]=r.read(0x8c16c,x[10]+8,4);x[13]=r.read(0x8c170,x[10]+12,2);x[13]=(x[12]+x[13])&0xffffffff;r.cmp(x[13],x[8],32)
       if x[13]>x[8]:r.cmp(x[11],x[12],32)
       else:s['nzcv']=0
       if s['nzcv']&2 and not s['nzcv']&4:x[0]=x[10];break
       x[0]=0;x[10]+=16;x[9]=(x[9]-1)&M;r.cmp(x[9],0)
       if not x[9]:break
     else:x[0]=0
  x[8]=B+0x9c004;r.cmp(x[0],0)
  if not x[0]:x[0]=x[8]
 x[29],x[30]=r.restore(0x8c148,s['sp']+16);s['sp']+=32;r.a.pac(B+0x8c150,s,'RETAB');s['pc']=x[30]
