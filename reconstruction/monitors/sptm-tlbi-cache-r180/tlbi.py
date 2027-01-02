"""SPTM21G101 TLBI/cache local source; architecture effects are mandatory."""
B=0xfffffff027000000;M=(1<<64)-1
OPS={0x86da0:0xd5088269,0x86df0:0xd5088369,0x86e20:0xd5088229,0x86e50:0xd5088329,0x86e5c:0xd50882a9,0x86e68:0xd5089229,0x86e74:0xd50892a9,0x86e80:0xd50882e9,0x86e8c:0xd5089269,0x86e98:0xd50892e9,0x86ea4:0xd5089329,0x86eb0:0xd50893a9,0x86ebc:0xd5089369,0x86ec8:0xd50893e9,0x86ed4:0xd50883a9,0x86ee0:0xd50883e9}
def flags(r,value,bits=64):
 value&=(1<<bits)-1;r.s['nzcv']=(8 if value>>(bits-1) else 0)|(4 if not value else 0)
def cold(r,entry):
 x=r.x;s=r.s
 if entry==0x86ef8:
  x[8]=B+0xcaba;r.write(0x86f00,s['sp'],x[8]);r.write(0x86f00,s['sp']+8,x[20]);x[0]=B+0xcace;r.invoke(0x86f0c,B+0x94a84,0x86f10);entry=0x86f10
 if entry==0x86f10:
  x[8]=0x200000;r.write(0x86f14,s['sp']+16,x[8]);r.write(0x86f14,s['sp']+24,x[10]);x[8]=B+0xca76;x[9]=2;r.write(0x86f24,s['sp'],x[8]);r.write(0x86f24,s['sp']+8,x[9]);x[0]=B+0xca3b;r.invoke(0x86f30,B+0x94a84,0x86f34);entry=0x86f34
 if entry==0x86f34:
  x[9]=B+0xcaba;r.write(0x86f3c,s['sp']+8,x[8]);r.write(0x86f3c,s['sp']+16,x[22]);r.write(0x86f40,s['sp'],x[9]);x[0]=B+0xca8b;r.invoke(0x86f4c,B+0x94a44,0x86f50);entry=0x86f50
 if entry==0x86f50:
  x[8]=B+0xcaba;r.write(0x86f5c,s['sp'],x[8]);r.write(0x86f5c,s['sp']+8,x[19]);x[0]=B+0xcb00;r.invoke(0x86f68,B+0x94a44,0x86f6c);entry=0x86f6c
 if entry==0x86f6c:
  x[8]=B+0xcaba;r.write(0x86f78,s['sp'],x[8]);r.write(0x86f78,s['sp']+8,x[19]);x[0]=B+0xcb22;r.invoke(0x86f84,B+0x94a44,0x86f88)
 r.stop(0x86f88,'diagnostic returned into signed32 table DATA')
def run(r):
 x=r.x;s=r.s
 r.need_arch('pac',0x86c4c,s,'PACIBSP');s['sp']=(s['sp']-0x50)&M
 for pc,off,i,j in [(0x86c54,0x20,22,21),(0x86c58,0x30,20,19),(0x86c5c,0x40,29,30)]:r.write(pc,s['sp']+off,x[i]);r.write(pc,s['sp']+off+8,x[j])
 x[29]=s['sp']+0x40
 x[19]=x[3];x[21]=x[2];x[20]=x[1];x[22]=x[0];x[30]=B+0x86c78;r.resolver_8c08c()
 x[8]=r.read(0x86c78,x[0]+2,1);r.cmp(x[8],0x12,32)
 if x[8]!=0x12:
  r.cmp(x[8],0x11,32)
  if x[8]!=0x11:
   r.cmp(x[8],8,32)
   if x[8]!=8:return cold(r,0x86f34)
 if x[8] in (0x12,8):x[9]=0;x[8]=(x[19]|0x10000)&0xffffffff
 else:x[8]=r.read(0x86ca0,x[0]+4,2);x[9]=x[8]<<48;x[8]=x[19]
 x[10]=B+0x5c758;x[11]=r.read(0x86cb4,x[0]+10,1);x[11]=r.read(0x86cb8,x[10]+x[11]*8);x[10]=r.read(0x86cbc,x[11]+0x48);x[10]=(x[10]-1)&M;flags(r,x[10]&x[20])
 if x[10]&x[20]:return cold(r,0x86ef8)
 r.cmp(x[21]&0xffffffff,2,32)
 if (x[21]&0xffffffff)>=2:
  x[10]=x[21]&0xffffffff;x[12]=(x[10]-2)&M;x[13]=0x1fffff;r.cmp(x[12],x[13])
  if x[12]>=x[13]:return cold(r,0x86f10)
  x[11]=r.read(0x86ce8,x[11]+0x50);x[12]=x[11]>>1;x[13]=(x[10]-1)&M;x[13]=64-x[13].bit_length();x[14]=(0x3e-x[13])&0xffffffff;x[15]=0xcccccccd;x[14]=(x[14]*x[15])>>34;r.cmp(x[13]&0xffffffff,0x3f,32);x[13]=0 if x[13]==0x3f else x[14]
  x[14]=(x[13]+(x[13]<<2)+1)&0xffffffff;x[15]=1;x[15]=(x[15]<<(x[14]&31))&0xffffffff;x[10]=(x[10]+x[15]-1)&0xffffffff;x[15]=(-x[15])&0xffffffff;x[10]&=x[15];x[10]>>=x[14]&63;x[11]=x[20]>>(x[11]&63);x[11]&=0x1fffffffff;x[11]=(x[11]&~(((1<<18)-1)<<46))|((x[12]&((1<<18)-1))<<46);x[12]=0xffffff8000000000;x[10]=(x[12]+(x[10]<<39))&M;x[12]=0xfffec00000000000;x[10]|=x[13]<<44;x[11]=(x[11]+x[12])&M;x[10]|=x[11];x[9]|=x[10]
  r.cmp(x[8]&0xffffffff,5,32)
  if (x[8]&0xffffffff)<=5:table,base=0x86fb8,0x86e10;x[16]=x[8]&0xffffffff
  else:
   x[16]=(x[8]-0x10000)&0xffffffff;r.cmp(x[16],5,32)
   if x[16]>5:return cold(r,0x86f50)
   table,base=0x86fd0,0x86d90
 else:
  r.cmp(x[21]&0xffffffff,1,32)
  if (x[21]&0xffffffff)!=1:table=None
  else:
   x[10]=(x[20]>>12)&((1<<44)-1);x[9]|=x[10];r.cmp(x[8]&0xffffffff,5,32)
   if (x[8]&0xffffffff)<=5:table,base=0x86f88,0x86e40;x[16]=x[8]&0xffffffff
   else:
    x[16]=(x[8]-0x10000)&0xffffffff;r.cmp(x[16],5,32)
    if x[16]>5:return cold(r,0x86f6c)
    table,base=0x86fa0,0x86de0
 if table is not None:
  r.cmp(x[16],5);x[16]=x[16] if x[16]<=5 else 0;x[17]=B+table;v=r.read(base-4,x[17]+x[16]*4,4);x[16]=v if v<0x80000000 else v-(1<<32);x[16]&=M;x[17]=B+base;x[16]=(x[17]+x[16])&M
  pc=x[16]-B+4
  if pc not in OPS:r.stop(x[16]-B,'unexpected target jump table destination')
  r.need_arch('opaque',pc,OPS[pc],s)
 for pc,off,i,j in [(0x86ee4,0x40,29,30),(0x86ee8,0x30,20,19),(0x86eec,0x20,22,21)]:x[i],x[j]=r.restore(pc,s['sp']+off)
 s['sp']=(s['sp']+0x50)&M;r.need_arch('pac',0x86ef4,s,'RETAB');s['pc']=x[30]
def leaf(r):
 x=r.x;s=r.s;x[9]=127;x[2]=x[0]&x[9];x[0]&=M^x[9];x[1]=(x[1]+x[2]-1)&M;x[1]>>=7
 while True:
  r.need_arch('opaque',0x6b910,0xd50b7e20,s);x[0]=(x[0]+128)&M;r.cmp(x[1],1);x[1]=(x[1]-1)&M
  if s['nzcv']&8:break
 s['pc']=x[30]
def cache(r):
 x=r.x;s=r.s;r.need_arch('pac',0x6b924,s,'PACIBSP');s['sp']=(s['sp']-16)&M;r.write(0x6b928,s['sp'],x[29]);r.write(0x6b928,s['sp']+8,x[30]);x[29]=s['sp']
 for pc,op in [(0x6b930,'ISB')]:r.need_arch('barrier',pc,op,s)
 x[15]=r.need_arch('read',0x6b934,'s3_4_c15_c12_0');x[15]&=M^8;r.need_arch('write',0x6b93c,'s3_4_c15_c12_0',x[15]);r.need_arch('barrier',0x6b940,'ISB',s);r.need_arch('barrier',0x6b944,'DSB_SY',s)
 x[30]=B+0x6b94c;leaf(r)
 if s['pc']!=B+0x6b94c:r.stop(0x6b948,'leaf did not RET through actualLR')
 r.need_arch('barrier',0x6b94c,'DSB_SY',s);r.need_arch('barrier',0x6b950,'ISB',s);x[15]=r.need_arch('read',0x6b954,'s3_4_c15_c12_0');x[15]|=8;r.need_arch('write',0x6b95c,'s3_4_c15_c12_0',x[15]);r.need_arch('barrier',0x6b960,'ISB',s);s['sp']=x[29];x[29],x[30]=r.restore(0x6b968,s['sp']);s['sp']+=16;r.need_arch('pac',0x6b96c,s,'RETAB');s['pc']=x[30]
