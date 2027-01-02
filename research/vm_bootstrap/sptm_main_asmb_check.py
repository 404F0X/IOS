"""New optional-ASMB main block on the independently produced MMU/full438 Bus."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import secure_dt_check as adt
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q
class Result(C.Structure):
 _fields_=[('pending',Call),('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv pc value stop missing width reads writes actions node property property_size asmb_enabled'.split()]+[(n,C.c_uint)for n in 'status returned sp_known nzcv_known'.split()]


def declare_inputs(k,c,*,variant='missing-asmb'):
 """Explicit function ABI raw tree and local stack after each own ancestor.

 This helper fixture installs a software query environment. A main continuation
 calls the C function with its existing Bus and installs no helper blocks.
 """
 del k
 base=live.fixups.base(c);dt=c['plan']['memory_map']['DeviceTree'][0];virt=c['fields']['virt_base'];phys=c['fields']['phys_base'];high=lambda a:(virt+a-phys)&live.M
 props={'name':b'asmb\0'}
 if variant in ('present-zero','bad-size'):props['lp-sip2']=bytes(4 if variant=='present-zero'else 8)
 children=[]if variant=='missing-asmb'else[adt.encode_node(props)]
 tree=adt.encode_node({'name':b'device-tree\0'},[adt.encode_node({'name':b'chosen\0'},children)])
 node_pa=dt+0x1000;wrapper_pa=dt+0x2000;stack_pa=dt+0x4000;sp=high(stack_pa+0x3000)
 blocks=[dict(address=node_pa,data=tree.hex()),dict(address=wrapper_pa,data=struct.pack('<QQ',high(node_pa),len(tree)).hex()),dict(address=stack_pa,data=(b'\xcc'*0x4000).hex()),dict(address=live.fixups.pa(c,0x589a0),data=struct.pack('<Q',high(wrapper_pa)).hex())]
 for off,n in[(0xa51b0,1),(0x58221,2)]:blocks.append(dict(address=live.fixups.pa(c,off),data=(b'\xa5'*n).hex()))
 x={str(n):0x61ac000000000000+n*0x01010101 for n in range(31)};x.update({'29':sp+0x100,'30':base+0x736f4})
 c.update(name=variant,helper_abi=dict(entry=base+0x736f4,ret=base+0x73878,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),helper_blocks=blocks,
  helper_ranges=[[0x736f4,0x7378c],[0x73870,0x73878],[0x72440,0x72858],[0x6be10,0x6bef8],[0x6dc94,0x6dc9c]],helper_action_kinds={'retab':18},
  asmb_geometry=dict(base=base,tree_pa=node_pa,tree=high(node_pa),wrapper_pa=wrapper_pa,wrapper=high(wrapper_pa),stack_pa=stack_pa,sp=sp,frame_pointer=sp+0x100),
  helper_input_scope='explicit736F4 internal-block software function ABI after independently produced actualMMU/full438 ancestors; no continuous main caller or native finalDT claim',native_boot_admission=False)
 return c['asmb_geometry']


def fixture(variant='missing-asmb'):
 c=live.boot.fixture();declare_inputs(None,c,variant=variant);return c


def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)


def original(c,parent,out,*,resume=None):
 # Reuse the existing real-MMU driver; extend its trace annotation only for
 # the bound lookup/string byte accesses with a plain register index.
 # Actual CPU PA is checked against its own tables.
 text=inspect.getsource(live.original).replace('def original(c,parent,out,*,bind_fn=bind):','def original(c,parent,out,*,bind_fn=bind,resume=None):').replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)").replace('declare_raw=declare_raw)', 'declare_raw=declare_raw if resume is None else lambda reader,c:None)');marker='    ns=dict(vars(fixups));'
 patch='''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index', 'assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", """index=0
    if mem.index:
     assert inst.mnemonic in('ldrb','strb')and inst.reg_name(mem.index).startswith('x')and not inst.operands[-1].ext and not inst.operands[-1].shift.type
     index=before['x'][int(inst.reg_name(mem.index)[1:])]
    virtual=(start+index+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M""")
    text=text.replace('  trace.append(pc)', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind,resume=resume)


def bindlib(lib):
 lib.vm_sptm_main_asmb_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.vm_sptm_main_asmb_at_reference.restype=C.c_int;return lib


def build(out):
 out.mkdir(parents=True,exist_ok=True);names=['sptm_main_asmb.c','sptm_io_ranges.c','sptm_debug_header.c']
 for name in names+[n[:-2]+'.h'for n in names]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed source: use a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in names],'-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))


def rawcall(lib,h,*,frame=None,base=None):
 f=frame or h['helper_frame'];r=Result();base=live.fixups.base(h['domain'].c)if base is None else base
 lib.vm_sptm_main_asmb_at_reference(C.byref(h['helper_bus']),base,f['pc'],(U*31)(*f['x']),f['sp'],f['nzcv'],8,h['helper_invoke'],None,C.byref(r));return r


def output_known_mask(result,input_mask):
 # X20 is independently written even if its incoming value was unknown.
 preserved=0x3ff80000&~(1<<20)
 return result.known_mask&(~preserved|input_mask)


def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');parentlib=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind);r=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r))
  if continuation is not None:data['continuation']=continuation(dict(h,asmb_result=r))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],parentlib,continuation=run)


def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];errors=list(own['errors']);difference={}
 for key in ('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:errors.append(key);difference[key]='different'
 if(t['status'],t['stop'],t['strict'])!=(r['status'],r['stop'],own['strict']):errors.append('strict/status')
 f=t['strict_before_frame']if t['status']in(1,2)else t['frame']
 wrong=[n for n in range(31)if r['known_mask']>>n&1 and r['x'][n]!=f['x'][n]]
 if wrong:errors.append('known GPR '+str(wrong))
 if r['sp_known']and r['sp']!=f['sp']:errors.append('known SP')
 if r['nzcv_known']and r['nzcv']!=f['nzcv']:errors.append('known NZCV')
 if r['pc']!=f['pc']:errors.append('PC')
 if own['calls']or t['pending']:errors.append('unexpected service/callee')
 base=live.fixups.base(c)
 if any(base+0x7378c<=pc<base+0x73870 for pc in t['trace']):errors.append('unrelated fixup arm executed')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),
  stop=hex(t['stop']),strict=t['strict'],known_mask=hex(r['known_mask']),mutable_physical_bytes=sum(len(v['data'])//2 for v in t['overlays']),asmb_enabled=r['asmb_enabled'],MMU_enabled=t['MMU_enabled'],high_VA_alias_installed=t['high_VA_alias_installed'])
 save(out/(c['name']+'-difference.json'),dict(**row,difference=difference,wrong_GPRs=wrong,C_result=r,original_frame=f));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-main-asmb');p.add_argument('--reference-name',default='C-v2');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output.resolve();assert out.is_dir(),'root-provided result junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual736F4 optional ASMB block executes real72440/726A0 DT helpers under the own actualMMU+activePAuth domain and joins73878 without running the interleaved fixup arm',expected='missing-node/property clearA51B0; present4B zero payload still enables by pointer presence and publishes58221=7/58222=13; bad size stops74B78; ordered VA/PA, all physicalRAM, known registers/SP/NZCV and arch match independent C',reject='guest ancestor rerun, original targetRAM/Frame to C, highVA aliases, workspace fixture globals on continuousmain, fakehelper service, or unresolved branch treated as success',native_boot_admission=False,actual_main_caller_continuity=False))
 items=[fixture(v)for v in ('missing-asmb','missing-lp-sip2','present-zero','bad-size')];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,items)
 assert load(ip)==items
 stages,parent=live.boot.replay_prefix(items[0],out);targets=[]
 for c in items:
  co=out/c['name'];co.mkdir(exist_ok=True);ip=co/'input.json.gz';tp=co/'target.json.gz'
  if not ip.exists():compressed(ip,c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);failure=co/'harness-failure.json.gz';compressed(tp,original(c,parent,co,resume=load(failure)if failure.exists()else None))
  t=load(tp);targets.append(t);print(dict(name=c['name'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(items,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_MAIN_ASMB',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=24945+7289,old_passed_guest_scopes_reexecuted=0,C_independent_raw_ancestor=True,target_state_imported_into_C=False,successful_callee_services=0,actual_main_caller_continuity=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
 if result['status']=='FAIL':raise SystemExit(1)
if __name__=='__main__':main()
