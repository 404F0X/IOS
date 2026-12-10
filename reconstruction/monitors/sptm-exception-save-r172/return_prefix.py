"""Actual SPTM60b64 return prefix; no ERET or guessed exception frame."""
B=0xfffffff027000000;M=(1<<64)-1
def continue_6026c(memory,arch,state,event5_dispatch):
 x=state['x'];x[8]=(arch.read(B+0x6026c,'s3_6_c15_c11_1')+0x410)&M
 arch.write(B+0x60274,'spsel',1)
 def read(pc,a):return int.from_bytes(memory.read(B+pc,a,8),'little')
 x[9]=read(0x60278,x[8]+0x18);state['sp']=x[9]
 x[10]=(read(0x60280,x[8]+0x30)-1)&M;state['nzcv']=cmp1(x[10])
 if 1<x[10]<(1<<63):
  state['pc']=B+0x6028c;return {'status':'TARGET_SPIN','pc':state['pc']}
 x[9]=(x[8]+(0x130 if x[10]==1 else 0x78))&M
 x[29]=read(0x602a8,x[9]+0x90);x[30]=read(0x602a8,x[9]+0x98)
 memory.write(B+0x602ac,x[8]+8,bytes(8))
 x[0]=5;x[1]=0;x[30]=B+0x602c0;state['pc']=B+0x8e918
 # Required real local dispatcher/table/fixup/PAC contract, never a forced row.
 event5_dispatch(memory,arch,state)
 if state['pc']!=B+0x60b64:return {'status':'UNSUPPORTED_EVENT5_CONTINUATION','pc':state['pc']}
 return return_60b64(memory,arch,state)
def cmp1(n):
 r=(n-1)&M
 return (8 if r>>63 else 0)|(4 if not r else 0)|(2 if n>=1 else 0)|(1 if (n^(1))&(n^r)&(1<<63) else 0)
def return_60b64(memory,arch,state):
 x=state['x'];q=state['q']
 x[8]=arch.read(B+0x60b64,'s3_6_c15_c11_1');x[8]=(x[8]+0x410)&M
 def read(pc,a):return int.from_bytes(memory.read(B+pc,a,8),'little')
 x[9]=read(0x60b6c,x[8]+0x18);state['sp']=x[9];x[9]=(x[8]+0x38)&M
 for i in range(8):x[i]=read(0x60b78+(i//2)*4,x[9]+8*i)
 x[10]=(read(0x60b88,x[8]+0x30)-1)&M
 memory.write(B+0x60b90,x[8]+0x30,x[10].to_bytes(8,'little'))
 state['nzcv']=cmp1(x[10]);state['pc']=B+0x60b98
 if 1<x[10]<(1<<63):return {'status':'TARGET_SPIN','pc':state['pc']}
 x[9]=(x[8]+(0x130 if x[10]==1 else 0x78))&M
 for i in range(10):x[19+i]=read(0x60bb4+(i//2)*4,x[9]+8*i)
 x[29]=read(0x60bc8,x[9]+0x90);x[30]=read(0x60bc8,x[9]+0x98)
 for i in range(8):q[8+i]=memory.read(B+0x60bcc+(i//2)*4,x[9]+0x50+8*i,8)+bytes(8)
 x[10]=read(0x60bdc,x[9]+0xb0);arch.write(B+0x60be0,'s3_6_c15_c10_3',x[10])
 x[10]=read(0x60be4,x[9]+0xa0);x[11]=read(0x60be4,x[9]+0xa8)
 arch.write(B+0x60be8,'sp_el0',x[10]);arch.write(B+0x60bec,'s3_6_c15_c10_6',x[11])
 state['pc']=B+0x60bf0
 return {'status':'ERET_PENDING','pc':state['pc'],'saved_return_pc':x[11],'exception_frame_provenance':'REQUIRED_NOT_ESTABLISHED','hardware_return_executed':False}

