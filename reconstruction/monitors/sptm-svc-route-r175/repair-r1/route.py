"""Concrete normal local route; full state is shared, never result dictionaries.
Explicit target calls require a full-state implementation, not a host VA call.
"""
import pathlib,importlib.util,owner
D=pathlib.Path(__file__).resolve().parent.parent
def load(name,path):
 sp=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(sp);sp.loader.exec_module(mod);return mod
save=load('r175_save',D.parent/'sptm-exception-save-r172/save.py')
ret=load('r175_ret',D.parent/'sptm-exception-save-r172/return_prefix.py')
B=save.B;MASK=(1<<64)-1
class Stop(Exception):
 def __init__(self,pc,why):self.pc=B+pc;self.why=why
class Route:
 def __init__(self,memory,arch,state,target_calls=None):self.m=memory;self.a=arch;self.s=state;self.calls=target_calls;self.trace=[]
 @property
 def x(self):return self.s['x']
 def read(self,pc,a,n=8):return int.from_bytes(self.m.read(B+pc,a,n),'little')
 def write(self,pc,a,v,n=8):self.m.write(B+pc,a,(v&((1<<(n*8))-1)).to_bytes(n,'little'))
 def cpu(self,pc):return self.a.read(B+pc,'s3_6_c15_c11_1')
 def pair(self,pc,a,i):self.write(pc,a,self.x[i]);self.write(pc,a+8,self.x[i+1])
 def restore(self,pc,a):return self.read(pc,a),self.read(pc,a+8)
 def cmp(self,a,b,bits=64):
  mask=(1<<bits)-1;a&=mask;b&=mask;v=(a-b)&mask
  self.s['nzcv']=(8 if v>>(bits-1) else 0)|(4 if not v else 0)|(2 if a>=b else 0)|(1 if (a^b)&(a^v)&(1<<(bits-1)) else 0)
 def prologue(self,pc,size,pairs):
  self.a.pac(B+pc,self.s,'PACIBSP');self.s['sp']=(self.s['sp']-size)&MASK
  for j,(offset,i,k) in enumerate(pairs):
   p=pc+(4 if pc==0x602cc else 8)+4*j
   self.write(p,self.s['sp']+offset,self.x[i]);self.write(p,self.s['sp']+offset+8,self.x[k])
  self.x[29]=self.s['sp']+size-16
 def invoke(self,pc,target,continuation):
  self.trace.append(dict(kind='target-call',pc=hex(B+pc),target=hex(target),continuation=hex(B+continuation)))
  self.x[30]=B+continuation;self.s['pc']=target
  if target==B+0x8f7a8:self.owner_8f7a8()
  elif target in (B+0x8c07c,B+0x8c084):
   # Actual two-word BTI/RET leaves: return through current LR.
   self.s['pc']=self.x[30]
  elif self.calls is None:raise Stop(target-B,'NEED_FULL_STATE_SERVICE from '+hex(B+pc))
  else:self.calls.call(target,self.m,self.a,self.s)
  if self.s['pc']!=B+continuation:raise Stop(pc,'target full-state continuation not supplied')
 def dispatch(self):
  x=self.x;event=x[0];request=x[1]
  self.prologue(0x8e918,0xa0,[(0x60,24,23),(0x70,22,21),(0x80,20,19),(0x90,29,30)])
  x[19]=request;x[8]=self.a.read(B+0x8e938,'s3_6_c15_c8_0')
  cpu=self.cpu(0x8e940) if x[8] else self.a.read(B+0x8ea9c,'tpidr_el2');x[21]=cpu
  st=self.read(0x8e944,cpu+0x438,1);x[8]=st;self.cmp(st,17)
  if st>=17:raise Stop(0x8eaa4,'invalid state')
  self.cmp(event,12,32)
  if (event&0xffffffff)>=12:raise Stop(0x8eab4,'invalid event')
  row=B+0x59af8+st*0x180+(event&0xffffffff)*32;x[9]=row;x[10]=event&0xffffffff;x[11]=0x180
  nxt=self.read(0x8e970,row,1);x[22]=nxt;self.cmp(nxt,17)
  if nxt>=17:raise Stop(0x8eac4,'invalid next state')
  action=self.read(0x8e97c,row+8);x[23]=action
  if not action:raise Stop(0x8ead4,'null action')
  domain=self.read(0x8e984,row+16,1);flags=self.read(0x8e988,row+24);x[10]=domain;x[8]=flags
  self.write(0x8e98c,cpu+0x410,domain,1);x[24]=0
  if flags&1:
   x[9]=self.read(0x8e9a0,self.cpu(0x8e99c)+0x410,1)
   if request&0xfc000000000000:raise Stop(0x8eb08,'reserved request bits')
   if request&0xf000000000:raise Stop(0x8eb6c,'reserved interface bits')
   x[9]=self.cpu(0x8e9b4)
   x[9]=self.read(0x8e9b8,x[9]+0x410,1)
   group=(request>>48)&255;interface=(request>>32)&255
   x[10]=group;x[11]=(group-1)&0xffffffff;self.cmp(x[11],1,32)
   base=self.read(0x8e9d0,B+0x59af0) if group in (1,2) else B+0x594f0
   slot=(base+group*0x180+interface*24)&MASK
   if group in (1,2):x[13]=0x180
   else:x[13]=B+0x594f0
   x[10]=slot;x[11]=self.read(0x8ea08,slot+8);x[12]=x[11]>>(x[9]&63)
   if not x[12]&1:raise Stop(0x8ebd0,'denied permission')
   x[24]=self.read(0x8ea14,slot)
   if not x[24]:raise Stop(0x8ec20,'null common handler')
  if flags&2:
   x[8]=self.read(0x8ea20,cpu+0x440);self.cmp(x[8],1)
   if x[8]!=1:raise Stop(0x8eaf0,'classification nesting diagnostic local path not adapted')
   x[20]=self.read(0x8ea2c,cpu+0x448);x[0]=x[20]
   self.invoke(0x8ea34,B+0x8c1a8,0x8ea38);self.cmp(x[0]&0xffffffff,0x23)
   if (x[0]&0xffffffff)!=0x23:
    raise Stop(0x8ea40,'classification diagnostic local path not adapted')
   x[0]=x[20];self.invoke(0x8ec40,B+0x872b0,0x8ec44)
   self.write(0x8ec44,cpu+0x448,x[0])
  self.write(0x8ec48,cpu+0x438,nxt,1);x[8]=0xd7e1;x[0]=request;x[1]=x[24];x[30]=B+0x8ec60
  self.a.branch(B+0x8ec5c,action,0xd7e1,self.s)
  self.trace.append(dict(kind='dispatch',event=event,row=hex(row),flags=flags,domain=domain,action=hex(action),common=hex(x[24])))
  if action==B+0x6021c:return self.action_6021c()
  if action==B+0x60b64:
   self.s['pc']=action;return {'status':'RETURN_READY','pc':action}
  raise Stop(0x8ec5c,'local action not adapted: '+hex(action))
 def action_6021c(self):
  x=self.x;x[8]=(self.cpu(0x6021c)+0x410)&MASK;self.s['sp']=x[8]+0x1f0;x[9]=self.read(0x60228,x[8]+0x10)
  self.a.write(B+0x6022c,'spsel',0);self.s['sp']=x[9];x[10]=(self.read(0x60234,x[8]+0x30)-1)&MASK;self.cmp(x[10],1)
  if 1<x[10]<(1<<63):raise Stop(0x60240,'target spin')
  x[9]=x[8]+(0x130 if x[10]==1 else 0x78);x[29],x[30]=self.restore(0x6025c,x[9]+0x90)
  self.s['sp']-=16;self.pair(0x60260,self.s['sp'],29);x[29]=self.s['sp']
  common=x[1];x[30]=B+0x6026c
  if common!=B+0x8efc8:raise Stop(0x60268,'different common handler')
  self.common_8efc8()
  if self.s['pc']!=B+0x6026c:raise Stop(0x6034c,'bank did not naturally return to 6026c')
  return ret.continue_6026c(self.m,self.a,self.s,lambda m,a,s:self.dispatch())
 def common_8efc8(self):
  x=self.x;request=x[0];self.prologue(0x8efc8,0x60,[(0x50,29,30)])
  x[9]=self.cpu(0x8efd8)
  if request&0xe0:raise Stop(0x8f0d8,'reserved method bits')
  interface=(request>>32)&255;x[8]=interface;self.cmp(interface,7,32)
  if interface>7:raise Stop(0x8f164,'interface out of range')
  delta=self.read(0x8f004,B+0x8f1b8+interface*4,4);delta=delta-(1<<32) if delta>>31 else delta
  block=(B+0x8f008+delta)&MASK
  x[16]=block;x[17]=B+0x8f008
  tables={B+0x8f014:0x5b830,B+0x8f024:0x5ba30,B+0x8f034:0x58ab8,B+0x8f04c:0x58bb8,B+0x8f064:0x5b930,B+0x8f074:0x589b0,B+0x8f08c:0x58878,B+0x8f0a4:0x58000}
  if block not in tables:raise Stop(0x8f010,'unrecognized actual interface jump')
  modes={B+0x8f034:6,B+0x8f04c:6,B+0x8f074:2,B+0x8f08c:3,B+0x8f0a4:4}
  if block in modes:
   x[10]=modes[block];self.write(block-B+8,x[9]+0x418,x[10])
  x[9]=B+tables[block];x[9]=self.read(0x8f0bc,x[9]+(request&255)*8);target=x[9]
  if not target:raise Stop(0x8f110,'null method')
  x[0]=target;x[29],x[30]=self.restore(0x8f0c8,self.s['sp']+0x50);self.s['sp']+=0x60;self.a.pac(B+0x8f0d0,self.s,'AUTIBSP')
  self.bank_602cc(target)
 def bank_602cc(self,target):
  x=self.x;self.prologue(0x602cc,16,[(0,29,30)]);x[11]=target;x[8]=self.cpu(0x602dc)+0x410;x[9]=x[8]+0x38
  for j in range(8):x[j]=self.read(0x602e8+j//2*4,x[9]+j*8)
  x[9]=self.read(0x602f8,x[8]+0x30);self.cmp(x[9],1)
  x[8]=((self.read(0x60308,x[8]+0x78+0xb0)&0x3c0)|0x200) if x[9]==1 else 0x3c0
  self.a.write(B+0x6031c,'daif',x[8]);self.a.authenticate_call(B+0x60320,target,0,self.s)
  self.invoke(0x60320,target,0x60324)
  self.a.write(B+0x60324,'daifset',15);x[8]=self.cpu(0x60328)+0x448
  for j in range(8):self.write(0x60334+j//2*4,x[8]+j*8,x[j])
  self.s['sp']=x[29];x[29],x[30]=self.restore(0x60348,self.s['sp']);self.s['sp']+=16
  self.a.pac(B+0x6034c,self.s,'RETAB');self.s['pc']=x[30]
 def owner_8f7a8(self):
  return owner.run(self,Stop)
 def resolver_8c08c(self):
  x=self.x;self.prologue(0x8c08c,0x20,[(0x10,29,30)])
  x[8]=x[0];x[9]=self.read(0x8c0a4,B+0x5bb40);x[10]=self.read(0x8c0ac,B+0x5bb48)
  self.cmp(x[9],x[0])
  if x[9]<=x[0]:self.cmp(x[10],x[0])
  else:self.s['nzcv']=0
  if (self.s['nzcv']&2) and not (self.s['nzcv']&4):
   x[8]=((x[8]-x[9])&MASK)>>14;x[9]=self.read(0x8c140,B+0x594e0);x[0]=(x[9]+(x[8]&0xffffffff)*16)&MASK
  else:
   # This source-available sparse resolver is explicitly a local pending path,
   # not a privileged/hardware uncertainty and not a fabricated frame pointer.
   raise Stop(0x8c0bc,'sparse resolver local continuation NOT_IMPLEMENTED')
  x[29],x[30]=self.restore(0x8c148,self.s['sp']+0x10);self.s['sp']+=0x20
  self.a.pac(B+0x8c150,self.s,'RETAB');self.s['pc']=x[30]
 def run(self):
  try:
   result=save.save_61904(self.m,self.a,self.s)
   if result['status']!='DISPATCH_READY':return result
   return self.dispatch()
  except Stop as exc:self.s['pc']=exc.pc;return {'status':'UNSUPPORTED_OR_TARGET_STOP','pc':exc.pc,'reason':exc.why}
def production_admission():raise RuntimeError('real CPU/state/PA/PAC/exception provenance unavailable')
