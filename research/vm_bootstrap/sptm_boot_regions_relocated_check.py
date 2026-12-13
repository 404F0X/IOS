"""Real88618 merge, PACIA/AUTIBSP and strict qsort tail on own live MMU."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_regions_check as linked
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q;Result=linked.Result
class State(C.Structure):
 _fields_=[('x',U*31)]+[(n,U)for n in 'known_mask sp nzcv'.split()]+[(n,C.c_uint)for n in ('sp_known','nzcv_known')]


def declare_inputs(k,c,*,empty=False,pac_known=True):
 del k
 B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];dt=c['plan']['memory_map']['DeviceTree'][0];high=lambda a:(virt+a-phys)&live.M
 p=c['plan']['allocation_abi']['guest_base']+0x600000;v=high(p)
 rows=[]if empty else[(p,v,2),(p+0x8000,v+0x8000,3),(0,0,0),(p+0x100000,v+0x14000,1),(p+0x104000,v+0x50000,2)]
 desc=bytearray(b'\xa5'*(40*max(1,len(rows))));out=bytearray(b'\xa5'*(24*max(1,len(rows))))
 for i,(pa,va,pages)in enumerate(rows):
  struct.pack_into('<QQQQIB',desc,40*i,B+0x69e4,11,pa,va,pages,0x20)
  struct.pack_into('<I',out,24*i+20,0xb000+i)
 stack=dt+0x4000;sp=high(stack+0x3000)
 x={str(i):0x61ee000000000000+i*0x01010101 for i in range(31)};x.update({'29':sp+0xc0,'30':B+0x89098})
 c.update(name='count-zero-diagnostic'if empty else'merge-qsort-tail'if pac_known else'PACIA-domain-unknown',
  helper_abi=dict(entry=B+0x88618,ret=B+0x89098,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),
  helper_blocks=[dict(address=live.fixups.pa(c,0xa5410),data=struct.pack('<I',len(rows)).hex()),dict(address=live.fixups.pa(c,0xa5418),data=desc.hex()),dict(address=live.fixups.pa(c,0xa5a58),data=(b'\xcc'*4).hex()),dict(address=live.fixups.pa(c,0xa5a60),data=out.hex()),dict(address=stack,data=(b'\xcc'*0x4000).hex())],
  helper_ranges=[[0x88618,0x88750]],helper_action_kinds={'retab':18},region_PAuth_known=pac_known,
  region_geometry=dict(rows=[list(r)for r in rows],stack_PA=stack,sp=sp,output=B+0xa5a60,count=B+0xa5a58),
  helper_input_scope='explicit raw88618 ordinary function ABI on each independently produced actualMMU/full438 recipient; no completed regions/sort/phase inventory',native_boot_admission=False)
 return c['region_geometry']

def fixture(*,empty=False,pac_known=True):
 c=live.boot.fixture();declare_inputs(None,c,empty=empty,pac_known=pac_known);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):return live.bind(c)


def original(c,parent,out):
 text=inspect.getsource(live.original);marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('assert len(operands)==1;mem=operands[0];assert not mem.index','assert len(operands)==1;mem=operands[0]')
    text=text.replace("virtual=(start+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M", "virtual=(start+(before['x'][int(inst.reg_name(mem.index)[1:])]if mem.index else 0)+mem.disp+(0 if inst.mnemonic=='ldsetl'else beat))&M")
    text=text.replace('strict.append([4,pc,pc,0]);break',"strict.append([4,pc,pc,0]);pending.append(dict(pc=trace[-1],target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]));break")
    execute='  try:u.emu_start(pc,0,count=1)'
    assert execute in text
    text=text.replace(execute,"""  if op in('pacia','autibsp'):
   word=int.from_bytes(w[pc],'little');kind=21 if op=='pacia'else 22
   assert (op,d[pc][1],word)==(('pacia','x16, x17',0xdac10230)if kind==21 else('autibsp','',0xd50323ff))
   if not c['region_PAuth_known']:strict.append([3,pc,word,0]);break
   register=16 if kind==21 else 30;operand=u.reg_read(rid(register));modifier=u.reg_read(rid(17))if kind==21 else u.reg_read(A.UC_ARM64_REG_SP)
   u.emu_start(pc,0,count=1)
   events.append(dict(kind=kind,pc=pc,word=word,operand=operand,modifier=modifier,value=u.reg_read(rid(register)),execution='actual original Unicorn PAuth instruction'))
   trace.append(pc);continue
"""+execute)
    text=text.replace('  trace.append(pc)\n', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)
""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind)


def extra_action(kind,pc,operand,out,h):
 if kind not in(21,22):raise ValueError('unknown regions architecture action '+str(kind))
 c=h['domain'].c;word=int.from_bytes(h['helper_words'][pc],'little')
 if not c['region_PAuth_known']:h['helper_strict'].append([3,pc,word,0]);return False
 expected=('pacia','x16, x17')if kind==21 else('autibsp','');assert h['helper_decoded'][pc]==expected
 u=h['domain'].cpu;modifier=out[0];register=16 if kind==21 else 30;u.reg_write(live.fixups.rid(register),operand)
 if kind==21:u.reg_write(live.fixups.rid(17),modifier)
 else:u.reg_write(live.fixups.A.UC_ARM64_REG_SP,modifier)
 u.emu_start(pc,0,count=1);out[0]=u.reg_read(live.fixups.rid(register))
 h['helper_events'].append(dict(kind=kind,pc=pc,word=word,operand=operand,modifier=modifier,value=out[0],execution='actual original Unicorn PAuth instruction'));return True


def bindlib(lib):
 lib.vm_sptm_boot_regions_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(U),U,U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_boot_regions_state_at_reference.restype=C.c_int;return lib
def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);names=['sptm_boot_regions.c','sptm_boot_regions.h','sptm_io_sort.c','sptm_io_sort.h']
 for n in names:
  p=out/n
  if not p.exists():p.write_bytes((HERE/n).read_bytes())
  assert p.read_bytes()==(HERE/n).read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in names if n.endswith('.c')],'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,frame=None,input_known_mask=None):
 f=frame or h['helper_frame'];B=live.fixups.base(h['domain'].c);r=Result();s=State();mask=h['helper_defined_mask']if input_known_mask is None else input_known_mask
 lib.vm_sptm_boot_regions_state_at_reference(C.byref(h['helper_bus']),B,f['pc'],(U*31)(*f['x']),mask,f['sp'],h['domain'].c['helper_abi']['ret'],8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s
def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);r,s=rawcall(lib,h);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,regions_result=r,regions_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],ancestor,continuation=run)


def compare(c,t,g,out):
 own=g['continuation']['continuation'];r=own['result'];s=own['final_state'];errors=list(own['errors']);diff={}
 for key in('accesses','translated_accesses','architecture_events','overlays','standard_pauth_keys'):
  if t[key]!=own[key]:
   errors.append(key);a,b=t[key],own[key]
   if isinstance(a,list)and key!='overlays':
    j=next((i for i,(x,y)in enumerate(zip(a,b))if x!=y),min(len(a),len(b)));diff[key]=dict(index=j,original=a[max(0,j-2):j+4],C=b[max(0,j-2):j+4],counts=[len(a),len(b)])
   else:diff[key]='different'
 if(t['status'],t['stop'],[x[:4]for x in t['strict']])!=(r['status'],r['stop'],[x[:4]for x in own['strict']]):errors.append('strict')
 f=t['strict_before_frame']if t['status']in(1,2,3)else t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 q=bytearray.fromhex(t['initial_frame']['q']);loads=[a for a in own['accesses']if a[0]=='r'and a[1]==live.fixups.base(c)+0x8864c]
 if loads:q[:16]=b''.join(bytes.fromhex(a[4])for a in loads)
 if q.hex()!=f['q']:errors.append('SIMD Q0/preserved Q1..31')
 if own['calls']:errors.append('successful or unimplemented service')
 if t['pending']:
  p=t['pending'][0];q=r['pending']
  if any(p[k]!=q[k]for k in('pc','target','return_pc'))or any(p['arguments'][i]!=q['arguments'][i]for i in range(8)if q['defined_argument_mask']>>i&1):errors.append('pending')
 elif r['pending']['target']:errors.append('unexpected pending')
 if r['semantic_sort']:errors.append('profile8 semantic-sort escape')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],ordered_accesses=len(t['accesses']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),PAuth_events=len(t['architecture_events']),stop=hex(t['stop']),strict=t['strict'],rows=r['rows'],known_mask=hex(s['known_mask']),pending=r['pending'],semantic_sort=r['semantic_sort'],successful_callee_services=0)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,original_frame=f,final_state=s));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-boot-regions-relocated');p.add_argument('--reference-name',default='C-v2');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual88618 coalescing and private frame relocate to own actualMMU/profile8 with realPACIBSP/PACIAx16x17/AUTIBSP; qsort remains strict tailcall',expected='five raw rows coalesce to3; count0 real diagnostic; unknown PACIA stops88690 after count publication; allRAM/VA-PA/PAuth/knownGPR/SP/NZCV/SIMD exact',reject='old guest rerun, targetRAM/Frame/key input, semantic-sort profile8 success, ignored hardware action or guessed PAC',native_boot_admission=False))
 cases=[fixture(),fixture(empty=True),fixture(pac_known=False)];ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases)
 assert load(ip)==cases
 stages,parent=live.boot.replay_prefix(cases[0],out);targets=[]
 for c in cases:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not(co/'input.json.gz').exists():compressed(co/'input.json.gz',c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  targets.append(load(tp));print(dict(name=c['name'],words=targets[-1]['instructions'],stop=hex(targets[-1]['stop']),strict=targets[-1]['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);results=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  results.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in results)else'PASS_SPTM_BOOT_REGIONS_RELOCATED',cases=results,new_original_words=sum(r['new_original_words']for r in results),reused_original_ancestor_words=32234,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_imported_into_C=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert result['status']!='FAIL',result
if __name__=='__main__':main()
