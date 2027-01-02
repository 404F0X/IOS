"""CTRR software dispatch into the existing cold m1n1 source/host instance."""
from __future__ import annotations
import copy
from pathlib import Path
import sptm_boot_ctrr_relocated_check as ctrr
import sptm_main_entropy_tail_check as tail
from sptm_entry_sprr_source import PIN

POLICY=f'pinned-m1n1-{PIN}-same-cold-original-masked-handler'
NAMES=('CTRR_C_LWR_EL1','CTRR_C_UPR_EL1','CTRR_D_LWR_EL1','CTRR_D_UPR_EL1',
 'CTXR_A_LWR_EL1','CTXR_A_UPR_EL1','CTXR_B_LWR_EL1','CTXR_B_UPR_EL1',
 'CTXR_C_LWR_EL1','CTXR_C_UPR_EL1','CTXR_D_LWR_EL1','CTXR_D_UPR_EL1')
ENCODINGS=('s3_0_c11_c0_0','s3_0_c11_c0_1','s3_0_c11_c0_2','s3_0_c11_c0_3',
 's3_0_c11_c2_2','s3_0_c11_c2_3','s3_0_c11_c2_4','s3_0_c11_c2_5',
 's3_0_c11_c2_6','s3_0_c11_c2_7','s3_0_c11_c3_0','s3_0_c11_c3_1')

class ColdRangeDomain:
 """Borrow one live source handle; ownership remains with the cold producer.

 Known means the pinned source case ran in the declared software domain.
 Native protection enforcement is an unresolved property of that domain.
 """
 def __init__(self,c,words,decoded,domain,bridge):
  self.c=c;self.w=words;self.d=decoded;self.owner=domain
  self.source=domain.source;self.host=domain.host;self.handle=self.source.handle
  self.events=[];self.order=0;self.fetch=0;self.tlbi=[]
  assert c.get('ctrr_cold_source_policy')==POLICY
  assert self.handle and self.source.software_cold and not self.source.terminal
  prior=copy.deepcopy(self.source.state());self.source.enable_masked(Path(bridge))
  assert self.source.handle==self.handle and self.source.state()==prior
  self.initial=prior;self.initial_ranges=copy.deepcopy(self.source.range_state(self.host))

 def call(self,kind,pc,operand):
  assert self.owner.source is self.source and self.owner.host is self.host and self.source.handle==self.handle
  raw=self.w[pc];word=int.from_bytes(raw,'little');op,args=self.d[pc]
  known=False;value=None;reason=None;source_events=[];name=None
  if kind==13:
   b=tail.fixups.base(self.c);i=(pc-b-0x766c0)//8
   assert 0<=i<12 and pc==b+0x766c0+i*8 and op=='msr'and args.split(',')[0]==ENCODINGS[i]
   name=NAMES[i]
   write=self.source.call('guest_masked',self.host,register=name,value=operand,spsr=self.owner.pstate)
   source_events+=write['events']
   if write['completed']:
    read=self.source.call('guest_masked',self.host,register=name,is_read=True,spsr=self.owner.pstate)
    source_events+=read['events'];known=read['completed'];value=read['result']if known else None
    if not known:reason=read['pending']
   else:reason=write['pending']
  elif kind in(11,14):
   assert operand==word and op in('isb','dsb','tlbi')
   if self.c.get('ctrr_maintenance_domain')!=ctrr.MAINTENANCE:reason='explicit single-PE Normal-RAM empty-model-TLB maintenance domain missing'
   else:
    known=True
    if op=='isb':self.fetch+=1
    elif op=='dsb':self.order+=1
    else:self.tlbi.append(dict(pc=pc,entries_before=[],entries_after=[]))
  else:raise ValueError('unsupported cold CTRR architecture action '+str(kind))
  event=dict(kind=kind,pc=pc,word=word,operand=operand,known=known,value=value,source_register=name,source_model=POLICY,source_events=source_events,same_cold_source=True,order_epoch=self.order,fetch_epoch=self.fetch,native_protection_bank='unknown',hardware_enforcement='unknown')
  if reason:event['reason']=reason
  self.events.append(event);return known,0,event

 def state(self):
  assert self.source.handle==self.handle
  return copy.deepcopy(dict(source_pin=PIN,initial_source_cpu=self.initial,initial_ranges=self.initial_ranges,
   source_cpu=self.source.state(),range_state=self.source.range_state(self.host,include_aliases=True,include_el12=True),
   order_epoch=self.order,fetch_epoch=self.fetch,TLBI_requests=self.tlbi,same_cold_source_handle=True,
   native_protection_bank='unknown',hardware_enforcement='unknown'))

 def close(self):
  # The producer's owner closes this source after its complete continuation.
  assert self.source.handle==self.handle

def replay_original_cold(c,stages,out):
 """Rebuild only this original's source-call journal; guest instructions0.

 Values from a saved state are comparison outputs, never assigned as bank
 fields. The independent C execution instead runs all of its own producers.
 """
 mmu=tail.fixups.mmu;table,control,pauth,mmutarget=stages
 d=mmu.Domain(c,mmu.bind(c),[],continuation=True,parent=table)
 count=0
 try:
  for stage in (control,pauth):
   for ev in stage['architecture_events']:
    ok,value=d.call(ev['kind'],ev['pc'],ev['operand']);assert ok and value==ev['value'];count+=1
  d.flags(pauth['frame']['nzcv'])
  for ev in mmutarget['architecture_events']:
   ok,value=d.call(ev['kind'],ev['pc'],ev['operand']);assert ok and value==ev['value'];count+=1
  d.flags(mmutarget['frame']['nzcv'])
  current=d.state();expected=mmutarget['architecture']
  for k in ('community_SPRR','host_registers','host_events'):assert current[k]==expected[k],k
  tail.save(out/'original-cold-source-replay.json',dict(status='PASS',source_pin=PIN,source_calls_replayed=count,all_source_and_host_state_equal=True,source_state_fields_assigned=0,guest_words_reexecuted=0,source_handle_survives_to_CTRR=True))
  return d
 except BaseException:
  d.source.close();raise
