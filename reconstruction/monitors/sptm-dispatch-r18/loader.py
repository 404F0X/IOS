"""SPTM file-chain decoding only; never manufactures runtime PAC signatures."""
from probe import b,segs,sections
import struct
base=min(s[1] for s in segs)
def region(va,n=8,executable=None):
 for s in segs:
  if s[1]<=va and va+n<=s[1]+s[4]:
   if executable is not None and bool(s[5]&4)!=executable:raise ValueError('segment permission')
   return s[3]+va-s[1]
 raise ValueError('file-backed bounds')
def chains():
 s=next(x for x in sections if x[0]=='__chain_starts');fmt,count=struct.unpack_from('<II',b,s[3])
 if fmt!=7 or 8+count*4>s[2] or s[4] not in (0,1,2):raise ValueError('unsupported starts')
 seen={};out={}
 for i in range(count):
  off=struct.unpack_from('<I',b,s[3]+8+i*4)[0]
  # reserved1=0 is the historical file-offset firmware section convention.
  if s[4] in (0,1):
   owners=[x for x in segs if x[3]<=off and off+8<=x[3]+x[4]]
   if len(owners)!=1:raise ValueError('start file bounds')
   t=owners[0];va=t[1]+off-t[3]
  else:va=base+off
  while True:
   if va%4 or va in seen:raise ValueError('alignment or cycle')
   seen[va]=True;p=region(va,8,False);raw=struct.unpack_from('<Q',b,p)[0]
   if raw>>62&1:raise ValueError('bind unsupported')
   auth=raw>>63;step=(raw>>51)&2047
   if auth:target=base+(raw&0xffffffff)
   else:
    if (raw>>43)&255:raise ValueError('high8 unsupported')
    target=base+(raw&((1<<43)-1))
   region(target,1)
   out[va]={'raw':hex(raw),'target':hex(target),'auth':auth,'diversity':(raw>>32)&65535 if auth else None,'addrDiv':(raw>>48)&1 if auth else None,'key':(raw>>49)&3 if auth else None}
   if not step:break
   va+=step*4
 return out
if __name__=='__main__':
 import json
 rows=chains();action=base+0x55b00
 assert rows[action]['target']=='0xfffffff02708ed10'
 print(json.dumps({'base':hex(base),'fixup_count':len(rows),'action_source':hex(action),'action':rows[action]},indent=2))
