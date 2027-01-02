"""Same-recipient877A8 writer -> retired software-domain DSB ->86C4C issue."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_page_permissions_relocated_check as perms
import sptm_tlb_dispatch_relocated_check as tlb
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
live=perms.live;HERE=Path(__file__).resolve().parent;Q=live.Q;State=tlb.State
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions stage callee_joined'.split()]+[(n,C.c_uint)for n in ('status','returned')]+[('writer',perms.Result),('dispatch',tlb.Result)]
SOFTWARE_DSB=dict(processing_elements=1,memory='Normal RAM',writes_synchronous=True,DMA_or_async_observers=False,software_outstanding_transactions=0)

def declare_inputs(k,c):
 perms.declare_inputs(k,c,writer=True);B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 root=c['permissions_geometry']['tables'][0];meta=dt+0x2c000;index=(root-phys)>>14;metabase=(high(meta)-index*16)&live.M;raw=bytearray(b'\xcc'*16);raw[2]=8;raw[10]=0
 c['helper_blocks'] +=[dict(address=live.fixups.pa(c,0x5bb40),data=struct.pack('<QQ',phys,phys+c['fields']['mem_size']).hex()),dict(address=live.fixups.pa(c,0x594e0),data=struct.pack('<Q',metabase).hex()),dict(address=meta,data=raw.hex())]
 c['helper_ranges'] +=[[0x86c4c,0x86f88],[0x8c08c,0x8c154]]
 c.update(name='writer-dsb-to-real-tlbi-selector',permissions_tlb_known_mask=0x7fffffff&~(1<<4),software_dsb_domain=copy.deepcopy(SOFTWARE_DSB),joined_geometry=dict(root=root,metadata=meta,kind=8,granule_selector=0,caller_PC=B+0x8783c,dispatcher_return=B+0x87840),helper_input_scope='explicit877A8 raw VA/attribute/table/root-metadata ABI; original and C own actualMMU/full438 roots and keys',native_boot_admission=False,hardware_DSB_completion=False,TLB_issue_policy='unknown',TLB_completion_supplied=False,actual_main_continuity=False)
 return c['joined_geometry']
def fixture():
 c=live.boot.fixture();declare_inputs(None,c);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return tlb.bind(c)
def dsb_known(c,pc,word):return pc==live.fixups.base(c)+0x87824 and word==0xd5033a9f and c.get('software_dsb_domain')==SOFTWARE_DSB
def dsb_event(pc,word,known):return dict(kind=11,pc=pc,operand=word,word=word,known=known,domain='serial software DSB: single-PE synchronous Normal RAM, no DMA/async observers'if known else'unknown DSB domain',hardware_completion=False,software_outstanding_transactions=0 if known else None)

def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     rn=inst.reg_name(mem.index);index=before['x'][int(rn[1:])]
     if rn[0]=='w':index&=0xffffffff
     shift=inst.operands[-1].shift
     if shift.type:index=(index<<shift.value)&M
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('  try:u.emu_start(pc,0,count=1)', """  if op in('dsb','isb'):
   word=int.from_bytes(w[pc],'little');known=dsb_known(c,pc,word);events.append(dsb_event(pc,word,known))
   if not known:code(u,pc,4,None);strict.append([3,pc,word,0]);break
  if op in('tlbi','sys'):
   word=int.from_bytes(w[pc],'little');events.append(dict(kind=20,pc=pc,operand=u.reg_read(rid(9)),word=word,known=False));strict.append([3,pc,word,0]);break
  try:u.emu_start(pc,0,count=1)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);text=text.replace('declare_raw=declare_raw)', 'declare_raw=declare_raw,dsb_known=dsb_known,dsb_event=dsb_event)');ns=dict(vars(live),dsb_known=dsb_known,dsb_event=dsb_event);exec(compile(text,__file__+':actual-original','exec'),ns);return ns['original'](c,parent,out,bind_fn=bind)

def extra_action(kind,pc,operand,out,h):
 if kind==11:
  word=int.from_bytes(h['helper_words'][pc],'little');assert word==operand
  known=dsb_known(h['domain'].c,pc,word);h['helper_events'].append(dsb_event(pc,word,known))
  if not known:h['helper_strict'].append([3,pc,word,0])
  return known
 return tlb.extra_action(kind,pc,operand,out,h)

def bindlib(lib):
 lib.vm_sptm_permissions_tlb_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_permissions_tlb_state_at_reference.restype=C.c_int;return lib

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=('sptm_permissions_tlb.c','sptm_page_permissions.c','sptm_tlb_dispatch.c')
 for name in [*units,*[n[:-2]+'.h'for n in units]]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))

def rawcall(lib,h,*,state=None,base=None,entry=None,ret=None):
 f=h['helper_frame'];c=h['domain'].c;B=live.fixups.base(c)if base is None else base;r=Result();end=State()
 if state is None:state=State((U*31)(*f['x']),c['permissions_tlb_known_mask'],f['sp'],f['nzcv'],1,1)
 lib.vm_sptm_permissions_tlb_state_at_reference(C.byref(h['helper_bus']),B,f['pc']if entry is None else entry,C.byref(state),c['helper_abi']['ret']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(end));return r,end

def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,permissions_tlb_result=r,permissions_tlb_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)

def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key)
   if isinstance(t[key],list):
    j=next((j for j,(a,b)in enumerate(zip(t[key],own[key]))if a!=b),min(len(t[key]),len(own[key])));diff[key]=dict(index=j,counts=[len(t[key]),len(own[key])],target=t[key][max(0,j-1):j+3],C=own[key][max(0,j-1):j+3])
   else:diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 if t['pending']or own['calls']:errors.append('handled dispatcher call leaked as external service')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[j for j in range(31)if s['known_mask']>>j&1 and f['x'][j]!=s['x'][j]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if s['known_mask']>>4&1:errors.append('inherited unknown X4 promoted')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 B=live.fixups.base(c);dsb=[e for e in t['architecture_events']if e['kind']==11]
 if len(dsb)!=1 or not dsb[0]['known']or B+0x87824 not in t['trace']:errors.append('actual retired DSB with declared software domain')
 if B+0x8783c not in t['trace']or B+0x86c4c not in t['trace']:errors.append('actual dispatcher BL/entry')
 if r['stage']!=2 or r['callee_joined']!=1 or r['returned']or r['writer']['returned']or r['dispatch']['emitted']:errors.append('issue-only aggregation boundary')
 if r['stop']!=B+0x86ee0 or r['dispatch']['opcode']!=0xd50883e9:errors.append('actual VAALE1IS selector')
 row=dict(status='FAIL'if errors else'PASS_SPTM_PERMISSIONS_TLB',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18)for e in t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),opcode=hex(r['dispatch']['opcode']),operand=hex(r['dispatch']['operand']),DSB_domain=dsb,mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,hardware_completion=False,TLB_issued=False,actual_main_continuity=False)
 save(out/'difference.json',dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));save(out/'checks.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-permissions-tlb-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'G-backed result required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real877A8 PTE writer retires87824 DSB under explicitly declared serialized synchronous software memory domain, executes8783C BL86C4C on same recipient and strictly stops before selected TLBI issue',expected='kind8 root and fixed-up geometry choose86EE0 VAALE1IS; all RAM/private stacks/VA-PA/PAuth/knownCPU match; inherited unknown X4 retained',reject='successful86C4C service, missing source-defined DSB domain, native hardware completion/TLBI issue claim, fake87840 return, guest ancestor/old cases rerun',software_dsb_domain=SOFTWARE_DSB,native_boot_admission=False))
 c=fixture();unknown=copy.deepcopy(c);unknown.pop('software_dsb_domain');assert not dsb_known(unknown,live.fixups.base(c)+0x87824,0xd5033a9f)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c
 stages,parent=live.boot.replay_prefix(c,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,source=bind(c);save(out/'source.json',source);compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 result=compare(c,t,load(cp),co);save(out/'checks.json',result);print(result,flush=True)
 if result['errors']:raise SystemExit(1)
if __name__=='__main__':main()
