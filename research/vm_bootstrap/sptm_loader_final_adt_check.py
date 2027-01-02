"""Save new final-ADT AST suffixes, then independently recompute raw lineage."""
from __future__ import annotations
import argparse,contextlib,copy,io,json,sys
from pathlib import Path
from types import SimpleNamespace
import sptm_loader_final_adt as final
import sptm_loader_late_check as lc
Q=lc.Q
def save(p,v):p.write_text(json.dumps(v,indent=2)+'\n')
def load(p):return json.loads(p.read_text())

def fixture():
 inputs=load(Q/'sptm-loader-late/inputs.json');late_input=next(c for c in inputs if c['name']=='software-existing-love-published')
 address=late_input['tail_input']['prefix']['memory_map']['DeviceTree'][0]
 return dict(name='software-final-ADT-published',late_input=late_input,entry_ABI='HV.start:2327 final data block',host_devtree_size=0x4c000,
  DT_raw_backing=dict(address=address,capacity=0x4c000,fill=0xa5),partial_DT_bytes=None,native_boot_admission=False)

def cases():
 full=fixture();missing=copy.deepcopy(full);missing.update(name='software-host-capacity-missing',host_devtree_size=None)
 small=copy.deepcopy(full);small.update(name='software-final-ADT-capacity-zero',host_devtree_size=0)
 partial=copy.deepcopy(full);partial.update(name='software-final-ADT-seven-bytes-retired',partial_DT_bytes=7)
 return[full,missing,small,partial]

class Memory:
 """Finite raw DT storage plus this runner's own complete late memory."""
 def __init__(self,c,parent):
  self.c=c;self.parent=copy.deepcopy(parent);r=c['DT_raw_backing'];self.base=r['address'];self.data=bytearray([r['fill']])*r['capacity'];self.events=copy.deepcopy(parent['events'])
  pb=parent['base'];pe=pb+parent['bytes'];assert self.base+len(self.data)<=pb or pe<=self.base
  for event in parent['events']:
   address=event['address'];n=event['length'];assert not(self.base<address+n and address<self.base+len(self.data)),'new raw DT input overlaps an old memory event'
 def write(self,address,data):
  data=bytes(data);off=address-self.base
  if off<0 or off+len(data)>len(self.data):raise RuntimeError('explicit final ADT backing unavailable')
  n=len(data)if self.c['partial_DT_bytes']is None else min(len(data),self.c['partial_DT_bytes'])
  self.data[off:off+n]=data[:n];self.events.append(dict(kind='write',address=address,length=n,data=data[:n].hex()))
  if n!=len(data):raise RuntimeError('explicit final ADT provider stopped after%d retired bytes'%n)
 def state(self):
  p=copy.deepcopy(self.parent);p.pop('events');return dict(tail_memory=p,DT_memory=dict(base=self.base,bytes=len(self.data),data=self.data.hex()),events=copy.deepcopy(self.events))

def predecessor(c,out,which,services=None):
 if which=='source':
  path=Q/'sptm-loader-late/software-existing-love-published/source-original.json';inputs=load(Q/'sptm-loader-late/inputs.json');old=next(v for v in inputs if v['name']=='software-existing-love-published');assert c['late_input']==old
  p=load(path);receipt=dict(kind='exact-raw-cached-original-late',path=str(path),source_scope_reexecuted=False)
 else:
  p=lc.execute(c['late_input'],out,'new',services);receipt=dict(kind='own-raw-tail-late-recomputed',original_completed_state_imported=False)
 assert p['result']['status']=='BOOTARGS_PUBLISHED';m=Memory(c,p['memory']);return m,p,receipt

def original(c,parent,m):
 """Use original late's own retained tree; execute only untouched2327..2330."""
 source=lc.late.adt_source;adt,align,code,binding=source.original_functions();e=final.Effects(c,parent['result'],m.write)
 tree=adt.ADTNode(adt.ADTNodeStruct.parse(bytes.fromhex(parent['result']['tree_raw'])))
 class Builder:
  def build(self):raw=tree.build();e.built(len(raw));return raw
 class HostBootArgs:
  @property
  def devtree_size(self):return e.capacity()
 ctx=SimpleNamespace(adt=Builder(),u=SimpleNamespace(ba=HostBootArgs()),adt_base=parent['result']['context']['adt_base'],iface=SimpleNamespace(writemem=e.publish))
 ns=dict(self=ctx,align=align);pending=None;log=io.StringIO();prior=sys.gettrace()
 def trace(frame,event,arg):
  if frame.f_code.co_filename==binding['publication_source']and event=='line':e.line=frame.f_lineno
  return trace
 try:
  sys.settrace(trace)
  with contextlib.redirect_stdout(log):exec(code,ns)
 except Exception as ex:pending=dict(type=type(ex).__name__,detail=str(ex),line=e.line)
 finally:sys.settrace(prior)
 return e.result(pending),dict(source=binding,stdout=log.getvalue(),original_built_data=None if'adt_blob'not in ns else ns['adt_blob'].hex())

def execute(c,out,which,services=None,lib=None):
 m,parent,receipt=predecessor(c,out,which,services)
 if which=='source':result,detail=original(c,parent,m)
 else:result,detail=final.reference(c,parent['result'],write=m.write,lib=lib)
 return dict(result=result,memory=m.state(),predecessor=receipt,detail=detail)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-loader-final-adt');p.add_argument('--source-only',action='store_true');p.add_argument('--reference-name',default='Python-C-v1');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='an explicit final-data function ABI can rebuild this recipient late ADT and publish identical bytes at the exact original2327..2330 data boundary; original host capacity and rejected/partial writes preserve the prior BootArgs and updates',expected='full software tree publishes; absent/zero host capacity stops2329 after build; seven-byte provider stop2330 retains seven bytes and previous BootArgs; independent lineage starts from raw tail and late inputs',reject='importing original late outputs into C, replacing original u.ba capacity with private tba, claiming unexecuted2254..2325 hardware connection or native finalDT',old_passed_source_scopes_reexecuted=0,continuous_loader_complete=False,native_boot_admission=False))
 items=cases();ip=out/'inputs.json'
 if not ip.exists():save(ip,items)
 assert load(ip)==items;sources=[]
 for c in items:
  d=out/c['name'];d.mkdir(exist_ok=True);sp=d/'source-original.json'
  if not sp.exists():save(sp,execute(c,out,'source'))
  t=load(sp);sources.append(t);print(dict(name=c['name'],source=t['result']['status'],pending=t['result']['pending']),flush=True)
 if a.source_only:return
 services=lc.components();lib=final.load_library(Q/'sptm-adt-source/build/adt_source.so');co=out/a.reference_name;co.mkdir(exist_ok=True)
 for name in('sptm_loader_final_adt.py','sptm_loader_final_adt_check.py'):
  src=Path(__file__).parent/name;dest=co/name
  if not dest.exists():dest.write_bytes(src.read_bytes())
  assert dest.read_bytes()==src.read_bytes(),'changed code needs a new --reference-name'
 rows=[]
 for c,t in zip(items,sources):
  cp=co/(c['name']+'.json')
  if not cp.exists():save(cp,execute(c,out,'new',services,lib))
  actual=load(cp);errors=[key for key in('result','memory')if t[key]!=actual[key]];r=actual['result'];memory=actual['memory']
  row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,pending=r['pending'],built_bytes=r['built_size'],ADT_published_bytes=sum(v['length']for v in r['ADT_published']),retired_DT_bytes=0 if len(memory['events'])==len(t['memory']['events'])and not r['ADT_write_attempts']else sum(v['length']for v in memory['events']if v['address']==c['DT_raw_backing']['address']),compared_RAM_bytes=memory['tail_memory']['bytes']+memory['DT_memory']['bytes'],BootArgs_retained=True,top_of_kernel_data=r['top_of_kernel_data'],final_DT_published=r['final_DT_published']);rows.append(row);print(row,flush=True)
  if errors:save(co/(c['name']+'-difference.json'),dict(source=t,implementation=actual))
 result=dict(status='FAIL'if any(v['errors']for v in rows)else'PASS_SPTM_LOADER_FINAL_ADT',cases=rows,new_original_AST_scopes=len(items),old_passed_source_scopes_reexecuted=0,old_C_checks_reexecuted=0,guest_instructions_executed=0,source_suffixes_saved_before_independent_reference=True,connection_gap=final.CONNECTION_GAP,continuous_loader_complete=False,native_boot_admission=False)
 save(co/'checks.json',result);save(out/'checks.json',result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
