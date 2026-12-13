"""Own-recipient source publication and a strict BootArgs published-byte view."""
from __future__ import annotations
import copy
import sptm_loader_late_check as lc
import sptm_loader_final_adt as final
import sptm_loader_final_adt_check as fc
from sptm_loader_backing import Unbacked

def produce(raw_inputs,recipient_read,recipient_write,source_services):
 """Publish from raw inputs, returning the actually retired source writes.

 source_services['implementation'] selects unchanged-original AST or the
 independent tail/late algorithms plus existing C components. No source
 completed result or target CPU is accepted. Byte providers own their storage.
 """
 c=raw_inputs;kind=source_services['implementation'];records=[]
 blocks=[(v['address'],bytes.fromhex(v['data']))for v in c['tail_input']['raw_blob_blocks']+c['raw_lpol_blocks']]
 def read(a,n):
  for base,raw in blocks:
   if base<=a and a+n<=base+len(raw):return raw[a-base:a-base+n]
  return recipient_read(a,n)
 def write(a,data):
  data=bytes(data);answer=recipient_write(a,data)
  if answer is False:raise RuntimeError('recipient rejected source publication')
  records.append(dict(address=a,length=len(data),data=data.hex()))
 memory=type('RawRecipient',(),{})();memory.read=read;memory.write=write
 if kind=='original':
  allocation,_,_=lc.tc.original(c['tail_input'],read,write)
 else:allocation=lc.late.tail.run_tail(c['tail_input'],read,write)
 if allocation['status']!='ALLOCATION_STAGE_COMPLETE':return dict(status='PENDING',stage='tail',pending=allocation['pending'],writes=records,allocation=allocation)
 if kind=='original':late,_,_=lc.original(c,memory,allocation)
 else:
  oslog,bootargs=source_services['late_components']
  late=lc.late.run_late(c,allocation,read=read,write=write,random_bytes=lc.randomness(c),oslog=oslog,bootargs=bootargs)
 if late['status']!='BOOTARGS_PUBLISHED':return dict(status='PENDING',stage='late',pending=late['pending'],writes=records,allocation=allocation,late=late)
 final_input=dict(entry_ABI='HV.start:2327 final data block',host_devtree_size=source_services['host_devtree_size'])
 if kind=='original':published,_=fc.original(final_input,dict(result=late),memory)
 else:published,_=final.reference(final_input,late,write=write,lib=source_services['final_library'])
 mm=allocation['memory_map'];boot=late['BootArgs_published'];dt=published['ADT_published']
 return dict(status='PUBLISHED'if published['final_DT_published']else'PENDING',stage='final-ADT',pending=published['pending'],
  entryPA=late['context']['entry'],BootArgs_address=mm['BootArgs'][0],BootArgs_reservation=mm['BootArgs'][1],BootArgs_retired_length=sum(v['length']for v in boot),
  ADT_address=mm['DeviceTree'][0],ADT_retired_length=sum(v['length']for v in dt),top=late['top_of_kernel_data'],rows=copy.deepcopy(allocation['rows']),memory_map=copy.deepcopy(mm),
  events=dict(tail=allocation['events'],late=late['events'],final_ADT=published['events']),writes=copy.deepcopy(records),
  allocation=allocation,late=late,final_ADT=published,continuous_loader_complete=False,native_boot_admission=False)

class PublishedBootArgs:
 """Guard only this source's reserved BootArgs span, at byte granularity.

 Initial storage values, other overlays and allocation are not publication.
 The guard registry contains only the actual source BootArgs writer records.
 """
 def __init__(self,reader,producer):
  self.reader=reader;self.original_read=reader.read;self.base=producer['BootArgs_address'];self.size=producer['BootArgs_reservation'];self.bytes={}
  for event in producer['late']['BootArgs_published']:
   for j,value in enumerate(bytes.fromhex(event['data'])):self.bytes[event['address']+j]=value
 def read(self,address,n):
  for a in range(max(address,self.base),min(address+n,self.base+self.size)):
   if a not in self.bytes:raise Unbacked(a,n,'BootArgs byte not published by source writer')
  data=self.original_read(address,n)
  for j,value in enumerate(data):
   if address+j in self.bytes:assert value==self.bytes[address+j]
  return data
 def install(self):self.reader.read=self.read;return self
 def state(self):
  return dict(base=self.base,reserved_bytes=self.size,published_bytes=len(self.bytes),copy_required_bytes=0x488,
   unpublished_copy_range=[self.base+len(self.bytes),self.base+0x488],unpublished_reservation=[self.base+len(self.bytes),self.base+self.size],padding_inferred_published=False)
