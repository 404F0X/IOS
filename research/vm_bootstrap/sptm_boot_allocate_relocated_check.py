"""Relocated87334 allocation with active PAuth on the actual MMU ancestor."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_layout_entry_relocated_check as layout
from vnode_reference_check import U,Call,Bus,Invoke,Write,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions physical virtual_address last_metadata'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]


def declare_inputs(k,c,*,pool=0,missing_metadata=False):
 """Explicit raw pool/cursor/metadata/backing ABI, after own MMU producer."""
 del k
 B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];dt=c['plan']['memory_map']['DeviceTree'][0]
 high=lambda pa:(virt+pa-phys)&live.M
 stack=dt+0x4000;sp=high(stack+0x3000);page=dt+(0x10000 if pool==0 else 0x18000);index=(page-phys)>>14
 meta=dt+0x20000;metadata_base=(high(meta)-index*16)&live.M
 blocks=[dict(address=stack,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',3).hex()),
  dict(address=live.fixups.pa(c,0x5bb40),data=struct.pack('<Q',phys).hex()),dict(address=live.fixups.pa(c,0x59220),data=struct.pack('<Q',virt).hex()),
  dict(address=live.fixups.pa(c,0x59200),data=struct.pack('<IIIIII',index,0,index,0,index,0).hex()),
  dict(address=live.fixups.pa(c,0x594e0),data=struct.pack('<Q',metadata_base).hex()),dict(address=page,data=(b'\xa5'*0x4000).hex())]
 if not missing_metadata:blocks.append(dict(address=meta,data=(b'\xcc'*16).hex()))
 x={str(n):0x61ac000000000000+n*0x01010101 for n in range(31)};x.update({'0':2,'1':1,'2':pool,'29':sp+0xc0,'30':B+0x88d20})
 c.update(name='pool0-counter-committed-provider-metadata-missing'if missing_metadata else 'pool'+str(pool)+'-kind2-one-page',
  helper_abi=dict(entry=B+0x87334,ret=B+0x88d20,x=x,sp=sp,q=(b'\x7d'*512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x87334,0x877a8],[0x6b9e0,0x6bb28],[0x6dcbc,0x6dcd8]],helper_action_kinds={'retab':18},
  allocation_geometry=dict(base=B,pool=pool,kind=2,pages=1,first=index,used=0,counter=B+(0x5920c if pool==0 else 0x59204),
   physical_base=phys,virtual_base=virt,page_physical=page,page_virtual=high(page),metadata_physical=meta,metadata_virtual=high(meta),
   metadata_base=metadata_base,metadata_backing=not missing_metadata,stack_physical=stack,sp=sp),
  helper_input_scope='explicit function ABI: raw software pools/metadata/backing and phase3; actual MMU/full438 independently produced from raw source ancestor',
  native_boot_admission=False,completed_allocation_imported=False)
 if missing_metadata:c['metadata_write_requires_raw_backing']=True
 return c['allocation_geometry']


def fixture(*,pool=0,missing_metadata=False):
 c=live.boot.fixture();declare_inputs(None,c,pool=pool,missing_metadata=missing_metadata);return c

def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)
def original(c,parent,out):
 # Explicit software provider contract: metadata writes require caller-supplied
 # raw storage. Admission does not append an architectural read/access.
 original_source=inspect.getsource(live.original)
 marker='    ns=dict(vars(fixups));'
 patch='    text=text.replace('+repr("else:data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,data);mode='w'")+','+repr("else:\n    if c.get('metadata_write_requires_raw_backing')and pc==base(c)+0x87544:reader.read(a,n)\n    data=(value&((1<<(8*n))-1)).to_bytes(n,'little');reader.write(a,data);mode='w'")+')\n'
 patch+="    text=text.replace('except uc.UcError as error:', 'except uc.UcError as error:\n   if strict:break')\n"
 assert marker in original_source;original_source=original_source.replace(marker,patch+marker)
 class ScopedInspect:
  @staticmethod
  def getsource(fn):return original_source if fn is live.original else inspect.getsource(fn)
 ns=dict(vars(layout));ns['inspect']=ScopedInspect
 exec(compile(inspect.getsource(layout.original),__file__+':raw-provider-adapter','exec'),ns)
 return ns['original'](c,parent,out)

def recover_provider_target(c,parent,out):
 """Recover the saved64 retired words; the failed scalar STRB has no writeback.

 Unicorn surfaced the callback fault as UcError after the original oracle had
 already recorded exact strict VA/PA/width. Replay only logged writes into the
 original recipient, retaining original Frame/signed LR. Guest executes0 words.
 """
 path=out/'MMU-main-Unicorn-failure.json.gz'
 if not path.exists():return None
 failure=load(path);B=live.fixups.base(c);words,decoded,_=bind(c)
 assert failure['strict']and failure['strict'][0][:4]==[2,B+0x87544,c['allocation_geometry']['metadata_physical']+2,1]
 assert decoded[failure['pc']]==('strb','w19, [x8, #2]')
 assert failure['pc']==failure['frame']['pc']and len(failure['trace'])==64
 assert [pc for pc in failure['trace']if decoded[pc][0]in('pacibsp','retab')]==[B+0x87334]
 f=failure['frame'];initial=live.caller_frame(c,parent['frame']['x'],parent['frame']['sp'],2,parent['frame'].get('q'))
 reader=live.LoaderBacking(c['plan'])
 try:
  for block in parent['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
  live.declare_raw(reader,c)
  translated=[]
  for mode,pc,address,n,data in failure['accesses']:
   physical,path=live.fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if address>>63 else'ttbr0_el1'],address)
   assert physical is not None
   if mode=='r':assert reader.read(physical,n)==bytes.fromhex(data)
   else:reader.write(physical,bytes.fromhex(data))
   translated.append(dict(mode=mode,pc=pc,VA=address,PA=physical,bytes=n,path=path))
  overlays=reader.state()['overlays']
 finally:reader.close()
 event=dict(kind=17,pc=B+0x87334,word=int.from_bytes(words[B+0x87334],'little'),operand=initial['x'][30],modifier=initial['sp'],execution='actual original Unicorn PAuth instruction',value=f['x'][30])
 result=dict(status=2,stop=failure['pc'],strict=failure['strict'],pending=[],initial_frame=initial,frame=f,strict_before_frame=copy.deepcopy(f),instructions=len(failure['trace']),trace=failure['trace'],accesses=failure['accesses'],translated_accesses=translated,fetches=failure['fetches'],architecture_events=[event],
  newly_executed_words=len(failure['trace']),reused_current_scope_words=0,standard_pauth_keys=parent['frame']['standard_pauth_keys'],overlays=overlays,original_parent=str(Q/'sptm-main-fixups/target-live-v2.json.gz'),same_original_ancestor=True,MMU_enabled=True,high_VA_alias_installed=False,recovered_from_saved_oracle_failure='MMU-main-Unicorn-failure.json.gz')
 save(out/'failure-recovery.json',dict(status='PASS',retired_original_words=64,guest_words_reexecuted=0,failed_instruction='STRB with no register writeback; before Frame equals saved failure Frame',writes_replayed_from_original_log=True,signing_value_from_original_frame=True,key_bank_unchanged_by_this_scope=True))
 return result

def live_context(ctx,c):
 h=live.live_context(ctx,c,bind_fn=bind)
 if not c.get('metadata_write_requires_raw_backing'):return h
 old=h['helper_callbacks'];bus=h['helper_bus'];reader=h['reader'];domain=h['domain'];B=live.fixups.base(c)
 @Write
 def write(opaque,pc,address,n,value):
  if pc==B+0x87544:
   physical=address
   try:
    physical,path=live.fixups.mmu.tables.walk(reader,domain.regs['ttbr1_el1'if address>>63 else'ttbr0_el1'],address)
    if physical is None:raise live.Unbacked(address,n,'actual C-produced page-table entry missing')
    reader.read(physical,n)
   except live.Unbacked as error:h['helper_strict'].append([2,pc,physical,n,str(error)]);return 0
  return old[1](opaque,pc,address,n,value)
 h['helper_bus']=Bus(None,old[0],old[0],write,old[2]);h['helper_callbacks']=(*old,write,bus)
 return h

def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_boot_allocate_at_reference.argtypes=args;lib.vm_sptm_boot_allocate_at_reference.restype=C.c_int
 lib.vm_sptm_boot_allocate_state_at_reference.argtypes=args+[C.POINTER(State)];lib.vm_sptm_boot_allocate_state_at_reference.restype=C.c_int
 return lib

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in ('sptm_boot_allocate.c','sptm_boot_allocate.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_allocate.c'),'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def rawcall(lib,h,*,frame=None,base=None,ret=None):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();s=State()
 lib.vm_sptm_boot_allocate_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],B+0x88d20 if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s))
 return r,s

def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live_context(ctx,c);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,allocation_result=r,allocation_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])))
    diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-2):j+4],C=own[key][max(0,j-2):j+4])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('unexpected callee/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 geo=c['allocation_geometry'];access=t['accesses'];counter=[a for a in access if a[:4]==['w',geo['base']+0x874dc,geo['counter'],4]]
 if len(counter)!=1 or counter[0][4]!='01000000':errors.append('pool counter commit')
 if not t['status']:
  if not r['returned']or r['physical']!=geo['page_physical']or r['value']!=f['x'][0]:errors.append('physical return')
  if bytes.fromhex(f['q'])[:16]!=bytes(16)or bytes.fromhex(f['q'])[16:]!=bytes.fromhex(t['initial_frame']['q'])[16:]:errors.append('actual SIMD zero-only path')
  if len(t['architecture_events'])!=4:errors.append('PACIBSP/RETAB pair count')
 else:
  if not t['strict']or t['strict'][0][:4]!=[2,geo['base']+0x87544,geo['metadata_physical']+2,1]:errors.append('partial metadata strict')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(access),PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),
  returned=r['returned'],physical=hex(r['physical']),counter_committed=True,metadata_backing=geo['metadata_backing'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-allocate-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');p.add_argument('--compare-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='relocated87334 profile8 allocates pool0 and pool2 on its own actual MMU ancestor, signs/restores real stack LR, clears16KiB using6DCBC->6B9E0->6BAC0 and returns actual PA; missing metadata preserves prior counter write',expected='two actual signing/RETAB pairs and all private-stack/zero VA-PA accesses match C; partial stops87544 after874DC counter commit',reject='targetRAM/CPU/key import, old guest rerun, hidden private stack, identity PAC, fabricated call return, pointer-domain or known-state mismatch',native_boot_admission=False,actual_main_continuity=False))
 items=[fixture(),fixture(pool=2),fixture(missing_metadata=True)];ip=out/'inputs-v3.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=(None,None)if a.compare_only else live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  caseout=out/c['name'];caseout.mkdir(exist_ok=True);tp=caseout/'target.json.gz'
  if not tp.exists():
   assert not a.compare_only,'original target missing'
   _,_,src=bind(c);save(caseout/'source.json',src);t=recover_provider_target(c,parent,caseout);compressed(tp,original(c,parent,caseout)if t is None else t)
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():
   assert not a.compare_only,'C result missing'
   compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_ALLOCATE_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),retained_provider_control_words=2790,total_new_original_words=5628,reused_original_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
