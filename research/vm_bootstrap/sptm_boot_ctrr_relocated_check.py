"""ActualMMU/profile8 CTRR gather and producer with explicit vendor policy."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_ctrr_check as linked
from secure_dt_check import encode_node
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
Result=linked.Result
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]
CTRRState=State
COMMUNITY=linked.COMMUNITY;MAINTENANCE=linked.MAINTENANCE


def declare_inputs(k,c,*,community=False):
 """Raw memory-map/range containment ABI; no completed CTRR fields or bank."""
 del k
 B=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];high=lambda a:(virt+a-phys)&live.M
 pairs=c['plan']['memory_map'];props={'name':b'memory-map\0'};props.update({n:struct.pack('<QQ',*v)for n,v in pairs.items()})
 node=encode_node(props);node_pa=dt+0x1000;wrapper_pa=dt+0x3000;stack_pa=dt+0x4000;sp=high(stack_pa+0x3000);a=linked.range_arguments(c['plan'])
 blocks=[dict(address=node_pa,data=node.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',high(node_pa),len(node)).hex()),dict(address=stack_pa,data=(b'\xcc'*0x4000).hex()),
  dict(address=live.fixups.pa(c,0x586f8),data=struct.pack('<Q',high(node_pa)).hex()),dict(address=live.fixups.pa(c,0x589a0),data=struct.pack('<Q',high(wrapper_pa)).hex()),
  dict(address=live.fixups.pa(c,0x58810),data='00'),dict(address=live.fixups.pa(c,0xa51b0),data='00'),dict(address=live.fixups.pa(c,0x58818),data=(b'\xa5'*96).hex()),
  dict(address=live.fixups.pa(c,0x59230),data=struct.pack('<QQQQ',a[2],a[0],a[3]+1,a[1]+1).hex())]
 x={str(n):0x61cc000000000000+n*0x01010101 for n in range(31)};x.update({'20':B+0x58000,'28':B+0xa53f8,'29':sp+0xc0,'30':B+0x74db0})
 c.update(name='community-maintenance'if community else'vendor-bank-unknown',helper_abi=dict(entry=B+0x74db0,ret=B+0x74efc,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x74db0,0x74efc],[0x76524,0x768b4],[0x726a0,0x72924],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c]],helper_action_kinds={'retab':18},
  community_model=COMMUNITY if community else None,maintenance_domain=copy.deepcopy(MAINTENANCE)if community else None,
  source_CPU_bank='fresh pinned sprr_init_cpu software shadow'if community else'unknown native protection-register bank',native_protection_bank='unknown',
  ctrr_geometry=dict(base=B,node=high(node_pa),wrapper=high(wrapper_pa),sp=sp,fp=sp+0xc0,source_pairs=copy.deepcopy(pairs)),
  helper_input_scope='explicit74DB0 main-block raw ADT and containment/compatibility inputs after each own actualMMU/full438 ancestor; no real main caller continuity',native_boot_admission=False)
 return c['ctrr_geometry']


def fixture(*,community=False):
 c=live.boot.fixture();declare_inputs(None,c,community=community);return c


def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)


def vendor_domain(c,w,d):
 """Reuse the confirmed CTRR software-shadow driver at the actual PCs."""
 ns=dict(vars(linked));B=live.fixups.base(c);ns['MSRS']=[B+0x766c0+i*8 for i in range(12)]
 exec(compile(inspect.getsource(linked.Domain),__file__+':pinned-vendor-policy','exec'),ns)
 return ns['Domain'](c,w,d)


def original(c,parent,out):
 # Reuse the actual-MMU/PAuth driver. Vendor words use the already confirmed
 # CTRR policy, never Unicorn acceptance as a protection-register semantic.
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index', 'assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     assert inst.mnemonic in('ldrb','strb')and inst.reg_name(mem.index).startswith('x')and not inst.operands[-1].ext and not inst.operands[-1].shift.type
     index=before['x'][int(inst.reg_name(mem.index)[1:])]
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace("initial=copy.deepcopy(resume['initial_frame'])if resume else frame();", "vendor=make_vendor(c,w,d)\n initial=copy.deepcopy(resume['initial_frame'])if resume else frame();")
    execute='  try:u.emu_start(pc,0,count=1)'
    assert execute in text
    text=text.replace(execute,"""  if op in('msr','isb','dsb','tlbi'):
   word=int.from_bytes(w[pc],'little');args=d[pc][1];source=args.split(',')[-1].strip()if op=='msr'else''
   operand=(0 if source=='xzr'else u.reg_read(rid(int(source[1:]))))if op=='msr'else word
   kind=13 if op=='msr'else 14 if op=='tlbi'else 11
   code(u,pc,4,None)
   known,_,vendor_event=vendor.call(kind,pc,operand);events.append(vendor_event)
   if not known:strict.append([3,pc,word,0]);break
   u.reg_write(A.UC_ARM64_REG_PC,pc+4);trace.append(pc);continue
"""+execute)
    text=text.replace("original_parent=str(Q/", "architecture_bank=vendor.state(),original_parent=str(Q/")
    text=text.replace('reader.close();return result','vendor.close();reader.close();return result')
    text=text.replace('strict.append([4,pc,pc,0]);break', "strict.append([4,pc,pc,0]);pending.append(dict(pc=main.oracle.original_callsite(trace,d,u.reg_read(rid(30))),target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]));break")
    text=text.replace('  trace.append(pc)', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],architecture_bank=vendor.state(),standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker)
 text=text.replace('declare_raw=declare_raw)', 'declare_raw=declare_raw,make_vendor=make_vendor)')
 ns=dict(vars(live),make_vendor=vendor_domain);exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind)


def bindlib(lib):
 args=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_boot_ctrr_at_reference.argtypes=args;lib.vm_sptm_boot_ctrr_at_reference.restype=C.c_int
 lib.vm_sptm_boot_ctrr_state_at_reference.argtypes=args+[C.POINTER(State)];lib.vm_sptm_boot_ctrr_state_at_reference.restype=C.c_int;return lib


def build(out):
 out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_ctrr.c','sptm_debug_header.c']
 for name in units+[n[:-2]+'.h'for n in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))


def extra_action(kind,pc,operand,out,h):
 assert kind in(11,13,14);vendor=h['ctrr_vendor_domain'];known,value,event=vendor.call(kind,pc,operand);out[0]=value;h['helper_events'].append(event)
 if not known:h['helper_strict'].append([3,pc,event['word'],0])
 return known


def rawcall(lib,h,*,frame=None,base=None):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c)if base is None else base;r=Result();s=State()
 lib.vm_sptm_boot_ctrr_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),f['sp'],B+0x74efc,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s


def output_known_mask(state,input_mask,*,gather=True):
 # Gather independently produces19,22..27. Producer restores its caller's
 # saved19..24, and preserves25..29; unknown inherited values stay unknown.
 produced=sum(1<<n for n in([19,22,23,24,25,26,27]if gather else[]))
 inherited=(0x3ff80000 if gather else 0x3ff80001)&~produced
 return state.known_mask&(~inherited|input_mask)


def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);v=vendor_domain(c,h['helper_words'],h['helper_decoded']);h['ctrr_vendor_domain']=v
  try:
   r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data.update(final_state=live.fixups.main.image.vr.pl.serial(s),architecture_bank=v.state())
   if continuation is not None:data['continuation']=continuation(dict(h,ctrr_result=r,ctrr_state=s))
   return data
  finally:v.close()
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)


def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys','architecture_bank'):
  if t[key]!=own[key]:errors.append(key);diff[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 calls=own['calls'];pending=t['pending']
 if len(calls)!=len(pending):errors.append('pending count')
 for a,b in zip(pending,calls):
  if any(a[k]!=b[k]for k in ('pc','target','return_pc'))or a['arguments'][0]!=b['arguments'][0]or b['defined_argument_mask']!=1:errors.append('pending ABI')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame'];wrong=[n for n in range(31)if s['known_mask']>>n&1 and s['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('known SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if r['fields_written']!=12 or r['argument_mask']!=0xfff:errors.append('twelve actual fields not produced')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=sum(e['kind']in(17,18,19)for e in t['architecture_events']),vendor_events=sum(e['kind']in(11,13,14)for e in t['architecture_events']),
  stop=hex(t['stop']),strict=t['strict'],fields_written=r['fields_written'],known_mask=hex(s['known_mask']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'],native_protection_bank='unknown')
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPRs=wrong,final_state=s,original_frame=f));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-ctrr-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'root-provided result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual74DB0 gather with source21 raw ranges calls active-PAuth76524 producer, publishes12 fields, then stops first unknown vendor766C0; separately pinned community shadow plus maintenance policy can execute its explicit model and actual authenticated return',expected='default strict3 retains all12 globals and signedLR private stack; positive reaches74EFC and restores actual gather callee state; full ordered VA/PA/RAM/PAuth/vendor events/keys and known state match independent C',reject='ancestor guest rerun, original outputs to C, guessed native bank or using Unicorn acceptance as vendor protection semantics, fake query service, unresolved action accepted, or mismatch',native_protection_bank='unknown',actual_main_continuity=False))
 items=[fixture(),fixture(community=True)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);ip=co/'input.json.gz';tp=co/'target.json.gz'
  if not ip.exists():compressed(ip,c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  t=load(tp);targets.append(t);print(dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_BOOT_CTRR_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
