"""Actual normal SVC local producer. Analysis projection, not hardware entry ABI."""
B=0xfffffff027000000;MASK=(1<<64)-1
def flags(a,b):
 r=(a-b)&MASK;return (8 if r>>63 else 0)|(4 if r==0 else 0)|(2 if a>=b else 0)|(1 if (a^b)&(a^r)&(1<<63) else 0)
def save_61904(m,arch,s):
 x=s['x'];q=s['q']
 def rd(pc,a,n=8):return int.from_bytes(m.read(B+pc,a,n),'little')
 def wr(pc,a,v,n=8):m.write(B+pc,a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
 def stop(pc,status):s['pc']=B+pc;return {'status':status,'pc':s['pc']}
 arch.write(B+0x61904,'pan',0)
 # STP is non-writeback scratch at current SP-16, not SP-=16.
 wr(0x61908,(s['sp']-16)&MASK,x[8]);wr(0x61908,(s['sp']-8)&MASK,x[9])
 x[8]=(arch.read(B+0x6190c,'s3_6_c15_c11_1')+0x410)&MASK
 x[8]=rd(0x61914,x[8]+0x18);s['nzcv']=flags(s['sp'],x[8])
 if s['sp']!=x[8]:return stop(0x6191c,'TARGET_SPIN')
 x[8]=(arch.read(B+0x61920,'s3_6_c15_c10_5')>>26)&63
 s['nzcv']=flags(x[8],0x15)
 if x[8]!=0x15:
  s['nzcv']=flags(x[8],0x16)
  return stop(0x61a24 if x[8]==0x16 else 0x61a58,'OTHER_EXCEPTION_LOCAL_PATH')
 x[8]=arch.read(B+0x6193c,'s3_6_c15_c10_5')&65535;s['nzcv']=flags(x[8],0)
 if x[8]:
  if x[8] in (0x25,0x26):
   which=x[8];s['nzcv']=flags(which,which)
   x[8]=arch.read(B+(0x61968 if which==0x25 else 0x61988),'s3_6_c15_c10_3')
   if which==0x25:x[9]=0x1c0;x[8]&=MASK^0x1c0
   else:x[8]|=0x1c0
   arch.write(B+(0x61974 if which==0x25 else 0x61990),'s3_6_c15_c10_3',x[8])
   return stop(0x61978 if which==0x25 else 0x61994,'ERET_PENDING')
  x[0]=0xdead;return stop(0x61960,'TARGET_WFE_LOOP')
 x[9]=(x[16]>>32)&255;x[10]=0xfd;s['nzcv']=flags(x[9],x[10])
 if x[9]==0xfd:return stop(0x61d94,'RESERVED_REQUEST_LOCAL_PATH')
 x[10]=0xfe;s['nzcv']=flags(x[9],x[10])
 if x[9]==0xfe:return stop(0x619c4,'RESERVED_REQUEST_LOCAL_PATH')
 x[10]=0xff;s['nzcv']=flags(x[9],x[10])
 if x[9]==0xff:return stop(0x61e14,'RESERVED_REQUEST_LOCAL_PATH')
 x[8]=(arch.read(B+0x61ce0,'s3_6_c15_c11_1')+0x410)&MASK
 x[9]=rd(0x61ce8,x[8]+0x18);s['sp']=x[9];x[9]=(x[8]+0x38)&MASK
 for j in range(8):wr(0x61cf4+(j//2)*4,x[9]+j*8,x[j])
 x[10]=rd(0x61d04,x[8]+0x30);s['nzcv']=flags(x[10],1)
 if 1<x[10]<(1<<63):return stop(0x61d0c,'TARGET_SPIN')
 x[9]=(x[8]+(0x130 if x[10]==1 else 0x78))&MASK
 for j in range(10):wr(0x61d28+(j//2)*4,x[9]+j*8,x[19+j])
 wr(0x61d3c,x[9]+0x90,x[29]);wr(0x61d3c,x[9]+0x98,x[30])
 for j in range(8):m.write(B+0x61d40+(j//2)*4,x[9]+0x50+j*8,bytes(q[8+j][:8]))
 x[10]=(x[10]+1)&MASK;wr(0x61d54,x[8]+0x30,x[10])
 for pc,reg,off in ((0x61d58,'s3_6_c15_c10_3',0xb0),(0x61d60,'sp_el0',0xa0),(0x61d68,'s3_6_c15_c10_6',0xa8)):
  x[10]=arch.read(B+pc,reg);wr(pc+4,x[9]+off,x[10])
 s['sp']=(s['sp']-16)&MASK;wr(0x61d70,s['sp'],x[29]);wr(0x61d70,s['sp']+8,x[30]);x[29]=s['sp']
 x[0]=2;x[1]=x[16];x[30]=B+0x61d88;s['pc']=B+0x8e918
 return {'status':'DISPATCH_READY','pc':s['pc'],'source_issued':False,'requires':'real vector/CPU/register/PA provenance and dispatcher PAC authority'}
def production_admission():raise RuntimeError('actual hardware exception delivery, CPU authority and issued state not established')
