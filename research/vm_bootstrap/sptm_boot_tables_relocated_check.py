"""Actual-MMU relocated87DE4 reserve and8810C leaf commit, active PAuth."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_layout_entry_relocated_check as layout
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions root leaf_slot pte'.split()]+[(n,C.c_uint)for n in ('status','returned')]
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]

def fixture(*,missing_root=False):
 c=live.boot.fixture();declare_inputs(None,c,missing_root=missing_root);return c

def declare_inputs(k,c,*,missing_root=False):
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda pa:(virt+pa-phys)&live.M
 stack=dt+0x4000;sp=high(stack+0x3000);root=dt+0x10000;first=(root-phys)>>14;meta=dt+0x24000;metabase=(high(meta)-first*16)&live.M;va=virt+0x600000;leaf=dt+0x20000
 rawmeta=bytearray(16*6);rawmeta[4*16+2]=11
 blocks=[dict(address=stack,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0xa53f8),data=struct.pack('<Q',3).hex()),
  dict(address=live.fixups.pa(c,0x5bb30),data=struct.pack('<Q',root).hex()),dict(address=live.fixups.pa(c,0x5bb40),data=struct.pack('<QQ',phys,phys+c['fields']['mem_size']).hex()),
  dict(address=live.fixups.pa(c,0x59220),data=struct.pack('<Q',virt).hex()),dict(address=live.fixups.pa(c,0x59200),data=struct.pack('<IIIIII',first+2,0,first+1,0,first+3,0).hex()),
  dict(address=live.fixups.pa(c,0x594e0),data=struct.pack('<Q',metabase).hex()),dict(address=meta,data=rawmeta.hex()),dict(address=root+0x4000,data=(b'\xa5'*0x8000).hex())]
 if not missing_root:blocks.append(dict(address=root,data=bytes(0x4000).hex()))
 x={str(n):0x71ab000000000000+n*0x01010101 for n in range(31)};x.update({str(n):v for n,v in enumerate([va,2,0,9,3,0])});x.update({'29':sp+0xc0,'30':B+0x88f94})
 c.update(name='reserve-missing-root-PTE'if missing_root else'reserve-two-table-pages',helper_abi=dict(entry=B+0x87de4,ret=B+0x88f94,x=x,sp=sp,q=(b'\x7d'*512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x87de4,0x8829c],[0x87334,0x877a8],[0x87100,0x87334],[0x87a74,0x87b68],[0x8c08c,0x8c154],[0x6b9e0,0x6bb28],[0x6dcbc,0x6dcd8]],helper_action_kinds={'retab':18},
  table_geometry=dict(base=B,physical_base=phys,virtual_base=virt,root_physical=root,root_virtual=high(root),metadata_physical=meta,metadata_base=metabase,first_index=first,pool0_first=first+1,pool2_first=first+2,table0_physical=root+0x4000,table2_physical=root+0x8000,target_VA=va,leaf_physical=leaf,stack_physical=stack,sp=sp,root_backing=not missing_root),
  helper_input_scope='explicit raw function ABI and empty root/table inventory on independently source-produced actual-MMU/full438 ancestor; no prior LAB/root/PTE outputs imported',native_boot_admission=False)
 return c['table_geometry']

def commit_fixture(c):
 c=copy.deepcopy(c);B=live.fixups.base(c);g=c['table_geometry'];x={str(n):0x72ac000000000000+n*0x01010101 for n in range(31)};x.update({str(n):v for n,v in enumerate([g['target_VA'],g['leaf_physical'],1,16,0])});x.update({'29':g['sp']+0xd0,'30':B+0x89060})
 c.update(name='reserve-products-to-commit-unknown-DMB',helper_abi=dict(entry=B+0x8810c,ret=B+0x89060,x=x,sp=g['sp'],q=(b'\x6d'*512).hex(),nzcv=2),helper_blocks=[])
 return c

def bind(c):return live.bind(c)
def abi(c):return copy.deepcopy(c['helper_abi'])
def original(c,parent,out):
 source=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch="    text=text.replace(\"inst.mnemonic=='ldsetl'\",\"inst.mnemonic in('ldsetl','ldaddh')\")\n"
 patch+="    text=text.replace('except uc.UcError as error:', 'except uc.UcError as error:\\n   if strict:break')\n"
 patch+="    text=text.replace('  try:u.emu_start(pc,0,count=1)', \"  if op in('dmb','isb'):\\n   word=int.from_bytes(w[pc],'little');events.append(dict(kind=11,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);break\\n  try:u.emu_start(pc,0,count=1)\")\n"
 assert marker in source;source=source.replace(marker,patch+marker)
 class ScopedInspect:
  @staticmethod
  def getsource(fn):return source if fn is live.original else inspect.getsource(fn)
 ns=dict(vars(layout));ns['inspect']=ScopedInspect;exec(compile(inspect.getsource(layout.original),__file__+':actual-MMU-adapter','exec'),ns)
 return ns['original'](c,parent,out)

def recover_missing(c,parent,out):
 path=out/'MMU-main-Unicorn-failure.json.gz'
 if not path.exists():return None
 t=load(path);B=live.fixups.base(c);words,decoded,_=bind(c);f=t['frame']
 assert t['pc']==B+0x87ef4 and decoded[t['pc']]==('ldr','x19, [x23]')and len(t['trace'])==48
 assert [pc for pc in t['trace']if decoded[pc][0]in('pacibsp','retab')]==[B+0x87de4]
 reader=live.LoaderBacking(c['plan']);tr=[]
 try:
  for block in parent['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
  live.declare_raw(reader,c)
  for mode,pc,va,n,data in t['accesses']:
   pa,walk=live.fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'if va>>63 else'ttbr0_el1'],va);assert pa is not None
   if mode=='r':assert reader.read(pa,n)==bytes.fromhex(data)
   else:reader.write(pa,bytes.fromhex(data))
   tr.append(dict(mode=mode,pc=pc,VA=va,PA=pa,bytes=n,path=walk))
  physical,walk=live.fixups.mmu.tables.walk(reader,parent['architecture']['registers']['ttbr1_el1'],f['x'][23]);assert physical is not None
  try:reader.read(physical,8)
  except live.Unbacked as error:strict=[[1,t['pc'],physical,8,str(error)]]
  else:raise AssertionError('failed physical read must remain unknown')
  overlays=reader.state()['overlays']
 finally:reader.close()
 initial=live.caller_frame(c,parent['frame']['x'],parent['frame']['sp'],2,parent['frame'].get('q'))
 events=[dict(kind=17,pc=B+0x87de4,word=int.from_bytes(words[B+0x87de4],'little'),operand=initial['x'][30],modifier=initial['sp'],execution='actual original Unicorn PAuth instruction',value=f['x'][30])]
 result=dict(status=1,stop=t['pc'],strict=strict,pending=[],initial_frame=initial,frame=f,strict_before_frame=copy.deepcopy(f),instructions=len(t['trace']),trace=t['trace'],accesses=t['accesses'],translated_accesses=tr,fetches=t['fetches'],architecture_events=events,
  newly_executed_words=len(t['trace']),reused_current_scope_words=0,standard_pauth_keys=parent['frame']['standard_pauth_keys'],overlays=overlays,original_parent=str(Q/'sptm-main-fixups/target-live-v2.json.gz'),same_original_ancestor=True,MMU_enabled=True,high_VA_alias_installed=False,recovered_from_saved_oracle_failure=path.name)
 save(out/'failure-recovery.json',dict(status='PASS',retired_original_words=48,guest_words_reexecuted=0,failed_instruction='LDR X19,[X23], no writeback; actual Frame retained',strict_from_actual_failed_PA_and_own_reader=True,signing_value_from_original_frame=True))
 return result

def after(parent,t):
 parent=copy.deepcopy(parent);parent['overlays']=copy.deepcopy(t['overlays']);pstate=parent['frame']['PSTATE'];parent['frame'].update(t['frame']);parent['frame']['PSTATE']=(pstate&~(15<<28))|(t['frame']['nzcv']<<28);parent['frame']['standard_pauth_keys']=copy.deepcopy(t['standard_pauth_keys']);return parent

def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_boot_tables_at_reference.argtypes=args;lib.vm_sptm_boot_tables_at_reference.restype=C.c_int
 lib.vm_sptm_boot_tables_state_at_reference.argtypes=args+[C.POINTER(State)];lib.vm_sptm_boot_tables_state_at_reference.restype=C.c_int;return lib

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def extra_action(kind,pc,operand,out,h):
 if kind==11:h['helper_events'].append(dict(kind=11,pc=pc,operand=operand,known=False));h['helper_strict'].append([3,pc,operand,0]);return 0
 h['helper_strict'].append([3,pc,operand,0]);return 0

def rawcall(lib,h,*,frame=None,base=None,ret=None):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();s=State();ret=h['domain'].c['helper_abi']['ret']if ret is None else ret
 lib.vm_sptm_boot_tables_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

def run_stage(lib,ctx,c):
 h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h,ret=c['helper_abi']['ret']);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s);return h,r,s,data

def reference(lib,c,stages,out,*,with_commit=False,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h,r,s,data=run_stage(lib,ctx,c);result=dict(reserve=data)
  if with_commit:
   assert not r.status and r.returned;h,r,s,result['commit']=run_stage(lib,ctx,commit_fixture(c))
  if continuation is not None:result['continuation']=continuation(dict(h,tables_result=r,tables_state=s))
  return result
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 r=g['result'];s=g['final_state'];errors=list(g['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=g[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],g[key]))if a!=b),min(len(t[key]),len(g[key])))
    diff[key]=dict(index=j,counts=[len(t[key]),len(g[key])],target=t[key][max(0,j-2):j+4],C=g[key][max(0,j-2):j+4])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],g['strict']):errors.append('strict/status')
 if t['pending']or g['calls']:errors.append('unexpected callee/service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if not t['status']and(not r['returned']or r['value']!=f['x'][0]):errors.append('return')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),returned=r['returned'],mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row

def products(c,data):
 """Read only this recipient's saved final bytes, for a compact report."""
 g=c['table_geometry'];B=g['base'];reader=live.LoaderBacking(c['plan'])
 try:
  for block in data['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
  read=lambda pa,n=8:int.from_bytes(reader.read(pa,n),'little')
  table=g['root_physical'];rows=[]
  for level in (1,2,3):
   geometry=live.fixups.pa(c,0xfc80)+level*0x38;shift=read(geometry+0x10);mask=read(geometry+0x18);slot=table+((g['target_VA']&mask)>>(shift&63))*8;pte=read(slot)
   meta=g['metadata_physical']+((table-g['root_physical'])>>14)*16
   rows.append(dict(level=level,table_physical=table,slot_physical=slot,pte=pte,metadata=reader.read(meta,16).hex(),kind=read(meta+2,1),table_level=read(meta+4,1),child_reference_count=read(meta+6,2),parent_entry_count=read(meta+8,2)))
   table=pte&0xfffffffff000
  return dict(root_physical=g['root_physical'],rows=rows,pool0_used=read(live.fixups.pa(c,0x5920c),4),pool2_used=read(live.fixups.pa(c,0x59204),4),phase=read(live.fixups.pa(c,0xa53f8)))
 finally:reader.close()

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-tables-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'Q-to-G result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='explicit empty root and software pool inventory after independently recomputed actual-MMU/full438 ancestor produce L2/L3 tables through active-PAuth reserve; same recipient then publishes one metadata-selected leaf and stops before unknown DMB',expected='private-stack signedLR, allocator zero, real VA->PA/metadata frames and parent/child refcounts match; raw missing rootPTE stops87EF4; commit stops88208 after leaf/refcount writes',reject='target state into C, old guest rerun, implicit successful helper/hardware policy, private-stack exclusion, changed original input without new scope',native_boot_admission=False,barrier_policy='unknown'))
 items=[fixture(),fixture(missing_root=True)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items;stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  caseout=out/c['name'];caseout.mkdir(exist_ok=True);tp=caseout/'target.json.gz'
  if not tp.exists():
   _,_,source=bind(c);save(caseout/'source.json',source);t=recover_missing(c,parent,caseout);compressed(tp,original(c,parent,caseout)if t is None else t)
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 cc=commit_fixture(items[0]);co=out/cc['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
 if not tp.exists():
  compressed(co/'input.json.gz',cc);compressed(tp,original(cc,after(parent,targets[0]),co))
 ct=load(tp);print(dict(name=cc['name'],words=ct['instructions'],stop=hex(ct['stop']),strict=ct['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for i,(c,t)in enumerate(zip(items,targets)):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co,with_commit=i==0))
  own=load(cp)['continuation']['continuation'];rows.append(compare(c,t,own['reserve'],co))
  if i==0:rows.append(compare(cc,ct,own['commit'],co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_TABLES_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=32234,old_passed_guest_words_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,hardware_completion_supplied=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
