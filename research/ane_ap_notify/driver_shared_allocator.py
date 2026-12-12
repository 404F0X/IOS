"""New DeviceMemoryManager release/typed producer ABIs; no native AP replay."""
from __future__ import annotations
import copy
import driver_handshake as original
B=original.B
WINDOWS=((0x8ea1cb4,0x8ea1d4c),(0x8ea1fe4,0x8ea2138),
 (0x8eb5554,0x8eb5570),(0x85eced0,0x85ecef4),
 (0x80271b4,0x802724c),(0x808d6a0,0x808d70c))
STRICT={B+0x8ea1e38,B+0x808c2dc}
def cases():
 def base(name,entry):
  return dict(name=name,entry=B+entry,registers=[0]*30+[original.RET],sp=original.STACK+0x400,
   blocks=[dict(address=original.STACK,data=bytes([0xcc])*0x2000)],
   device_writes=[],logging_sink=False,barrier_sink=False,
   provenance='new explicit function ABI raw list materials, not native AP driver/VM output; no allocation/free result supplied')
 def add(c,a,n,v):c['blocks'].append(dict(address=a,data=v.to_bytes(n,'little')))
 def chain(name,layout,offset,entry=0x8ea1fe4):
  c=base(name,entry);c['registers'][:2]=[0x200000,offset]
  # Only defined fields are materialized: no implicit C++ padding/init history.
  add(c,0x200000,8,0x210000 if layout else 0);add(c,0x200008,4,sum(n[1]for n in layout));add(c,0x20000c,4,0)
  at=0
  for i,(free,size)in enumerate(layout):
   p=0x210000+i*0x100
   for off,n,v in((0,8,p+0x100 if i+1<len(layout)else 0),(8,8,p-0x100 if i else 0),
    (0x10,1,free),(0x14,4,at),(0x18,4,size)):add(c,p+off,n,v)
   at+=size
  return c
 rows=[chain('release-isolated-after-search',[(0,0x180),(0,0x80),(0,0x200)],0x180),
  chain('release-unknown-offset',[(0,0x180),(1,0x80)],0x181),
  chain('release-empty-list',[],0),
  chain('merge-next-head-to-missing-typed-view',[(0,0x180),(1,0x80)],0),
  chain('merge-prev-tail-to-missing-typed-view',[(1,0x80),(0,0x180)],0x80),
  chain('merge-both-with-successor-to-missing-typed-view',[(1,0x80),(0,0x180),(1,0x200),(0,0x40)],0x80)]
 c=chain('merge-next-zero-zone-to-real-slab-lookup-bound-entry',[(0,0x180),(1,0x80)],0)
 add(c,B+0x7c2c930,8,0);add(c,B+0x7c2c95c,4,0x20);rows.append(c)
 c=chain('merge-prev-nonzero-zone-to-missing-zone-info',[(1,0x80),(0,0x180)],0x80)
 add(c,B+0x7c2c8f0,8,B+0xab610c0);rows.append(c)
 c=chain('debug-search-strict',[(0,0x180),(0,0x180)],0x180)
 next(r for r in c['blocks']if r['address']==0x20000c)['data']=(1).to_bytes(4,'little');rows.append(c)
 rows.append(chain('destroy-unlinks-before-typed-free',[(0,0x180),(1,0x80)],0,0x8ea1cb4))
 c=base('driver400-producer-missing-view-flags',0x8eb5554);c['registers'][19]=0x300000
 add(c,0x300400,8,0x1122334455667788);rows.append(c)
 c=copy.deepcopy(c);c['name']='driver400-producer-zero-zone-to-live-heap-hash'
 for off,n,v in((0x28,4,0x8064),(0,8,0),(0x2c,4,0x10)):add(c,B+0x7c2e030+off,n,v)
 rows.append(c)
 return rows
