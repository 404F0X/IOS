"""Explicit HV.start2327 data ABI consuming this recipient's late ADT.

The call connection from load_macos_sptm2252 through start2325 is unknown.
This component executes the final data publication without claiming that
iodev, RVBAR, mapping or TLB operations have executed.
"""
from __future__ import annotations
import copy,ctypes as C
import sptm_adt_source_check as ac

CONNECTION_GAP=[
 dict(source='HV.load_macos_sptm',lines=[2254,2257],operations=['conditional symbol offset','conditional secondary RVBAR writes']),
 dict(source='HV.start',lines=[2314,2325],operations=['iodev_set_usage','map_essential','pt_update including TLBI VMALLS12E1IS']),
]

class MissingInput(RuntimeError):pass

def load_library(path):
 lib=C.CDLL(str(path))
 lib.vm_sptm_adt_source_reference.argtypes=[C.POINTER(C.c_uint8),C.c_size_t,C.POINTER(ac.Edit),C.c_size_t,C.POINTER(ac.Layout),ac.Write,C.c_void_p,C.POINTER(ac.Result)]
 lib.vm_sptm_adt_source_reference.restype=C.c_int
 return lib

def prepare(c,late):
 if c.get('entry_ABI')!='HV.start:2327 final data block':raise MissingInput('explicit final-data entry ABI required')
 if late['status']!='BOOTARGS_PUBLISHED'or not late['final_bootargs_published']:raise MissingInput('own recipient successful late stage required')
 if late['top_of_kernel_data']!=late['allocation_end']:raise MissingInput('late writer allocation-end publication required')
 if not late['BootArgs_published']:raise MissingInput('late BootArgs publication required')
 if c['host_devtree_size']is not None and not 0<=c['host_devtree_size']<=0xffffffff:raise ValueError('explicit source host BootArgs devtree_size must be uint32')
 return c

class Effects:
 def __init__(self,c,late,write):
  prepare(c,late);self.c=c;self.late=late;self.write=write;self.events=[];self.attempts=[];self.published=[];self.built_size=None;self.line=2327
 def built(self,n):
  self.built_size=n;self.events.append(dict(kind='ADT-built',line=2327,length=n))
 def capacity(self):
  value=self.c['host_devtree_size'];self.events.append(dict(kind='host-BootArgs-capacity-read',line=2329,present=value is not None,value=value))
  if value is None:raise AttributeError('devtree_size')
  return value
 def publish(self,address,data):
  data=bytes(data);item=dict(line=2330,address=address,length=len(data),data=data.hex());self.attempts.append(item);self.events.append(dict(kind='ADT-write-attempt',**item))
  answer=self.write(address,data)
  if answer is False:raise RuntimeError('explicit final ADT publication rejected')
  self.published.append(item);self.events.append(dict(kind='ADT-published',line=2330,address=address,length=len(data)))
 def result(self,pending=None):
  return dict(status='PENDING'if pending else'ADT_PUBLISHED',pending=pending,
   built_size=self.built_size,events=copy.deepcopy(self.events),late_events=copy.deepcopy(self.late['events']),
   retained_tree_raw=self.late['tree_raw'],retained_private_BootArgs_raw=self.late['tba_raw'],
   BootArgs_published=copy.deepcopy(self.late['BootArgs_published']),ADT_write_attempts=copy.deepcopy(self.attempts),ADT_published=copy.deepcopy(self.published),
   top_of_kernel_data=self.late['top_of_kernel_data'],final_bootargs_published=True,final_DT_published=bool(self.published),
   entry_ABI=self.c['entry_ABI'],connection_gap=copy.deepcopy(CONNECTION_GAP),continuous_loader_complete=False,native_boot_admission=False)

def reference(c,late,*,write,lib):
 """Rebuild in existing independent C, publish into this recipient's backing.

 late must be computed from this runner's own raw predecessor; it is never an
 original-target snapshot. host_devtree_size is the original u.ba field,
 distinct from private tba. Events expose build/check/write retirement.
 """
 e=Effects(c,late,write);raw=bytes.fromhex(late['tree_raw']);array=(C.c_uint8*len(raw)).from_buffer_copy(raw)
 capacity=c['host_devtree_size'];layout=ac.Layout(late['context']['adt_base'],capacity or 0,1,capacity is not None);result=ac.Result();failed=[];observed=False
 def observe():
  nonlocal observed
  if observed:return
  if result.built:
   observed=True;e.built(result.serialized_size);e.line=2329;e.capacity()
 @ac.Write
 def publish(unused,address,data,n):
  try:
   observe();e.line=2330;e.publish(address,C.string_at(data,n));return 1
  except Exception as ex:failed.append(ex);return 0
 lib.vm_sptm_adt_source_reference(array,len(raw),None,0,C.byref(layout),publish,None,C.byref(result))
 pending=None
 try:
  observe()
  if failed:raise failed[0]
  if result.status==6:e.line=2329;raise AssertionError()
  if result.status:raise MissingInput('ADT C status '+str(result.status))
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 return e.result(pending),dict(C_result={key:getattr(result,key)for key,_ in ac.Result._fields_},target_state_imported=False)
