"""Real sampled64-row qsort, preserving earlier raw recursive/continuation APIs."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_qsort_relocated_check as small
import sptm_qsort_median_relocated_check as median
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
live=small.live;HERE=small.HERE;Q=live.Q;State=small.State;Result=small.Result
OLD=Q/'sptm-qsort-relocated/eight-rows-med3-boundary'
SOURCE=Q/'sptm-qsort-large-relocated'
RANGES=small.RANGES+median.RANGES+[[0x6d0fc,0x6d1f4],[0x6d240,0x6d774],[0x6dc10,0x6dc20],[0x6dc24,0x6dc28]]

def fixture(*,recursive=False,sampled=False):
 if recursive or sampled:
  c=small.fixture(count=64 if sampled else 20);pages=[((37*i+11)%64)+1 for i in range(64)]if sampled else[5,18,2,15,9,20,1,12,4,17,7,14,3,19,6,11,8,16,10,13];c['name']='sixty-four-rows-sampled'if sampled else'twenty-rows-recursive';c['recursive_scope']=True
  if sampled:c['sampled_scope']=True
  raw=b''.join(struct.pack('<QQII',0x3004000000+i*0x100000,0xfffffe0014000000+i*0x100000,n,0xB000+i)for i,n in enumerate(pages));c['helper_blocks'][0]['data']=raw.hex();c['qsort_geometry']['raw_pages']=pages
  c['helper_input_scope']='explicit raw64-row qsort ABI: pages=((37*i+11)%64)+1, actualninther/recursion, ownPACIA comparator'if sampled else'explicit20-row raw qsort ABI; deterministic permutation requires real smaller-side recursion and larger-side tail dispatch; own PACIA signs comparator'
 else:c=load(OLD/'input.json.gz')
 c['helper_ranges']=copy.deepcopy(RANGES);return c

def bind(c):
 own=copy.deepcopy(c);own['helper_ranges']=own.get('helper_ranges',[])+copy.deepcopy(RANGES);w,d,receipt=live.bind(own);B=live.fixups.base(c)
 for off,(word,_)in small.WORDS.items():
  if B+off in w and any(lo<=off<hi for lo,hi in RANGES):assert int.from_bytes(w[B+off],'little')==word,hex(off)
 return w,d,receipt

def prepare(c,out):
 """Prove the saved original prefix from identical raw input, without guest."""
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 if c.get('recursive_scope'):
  stages,parent=live.boot.replay_prefix(c,out);return stages,parent,None
 oldc=load(OLD/'input.json.gz');own=copy.deepcopy(c);own['helper_ranges']=oldc['helper_ranges'];assert own==oldc
 stages,parent=live.boot.replay_prefix(c,out);t=load(SOURCE/'target.json.gz');B=live.fixups.base(c)
 assert t['status']==4 and t['stop']==B+0x6dc10 and t['instructions']==185
 f=parent['frame'];expected=live.caller_frame(c,f['x'],f['sp'],f['nzcv']>>28,f.get('q'))
 assert t['initial_frame']==expected,'changed raw CPU ABI'
 assert t['standard_pauth_keys']==f['standard_pauth_keys'],'changed own ancestor PAuth keys'
 w,_,_=bind(c);reader=live.LoaderBacking(c['plan']);reads=0
 try:
  for block in parent['overlays']:reader.write(block['address'],bytes.fromhex(block['data']))
  live.declare_raw(reader,c);regs=parent['architecture']['registers']
  def walk(a):return live.fixups.mmu.tables.walk(reader,regs['ttbr1_el1'if a>>63 else'ttbr0_el1'],a)
  for fetch in t['fetches'][:t['instructions']]:
   a=fetch['pc'];pa,path=walk(a);assert(pa,path)==(fetch['physical'],fetch['path']);assert reader.read(pa,4).hex()==fetch['word']==w[a].hex()
  assert len(t['accesses'])==len(t['translated_accesses'])
  for access,tr in zip(t['accesses'],t['translated_accesses']):
   mode,pc,a,n,data=access;pa,path=walk(a);assert tr==dict(mode=mode,pc=pc,VA=a,PA=pa,bytes=n,path=path);raw=bytes.fromhex(data)
   if mode=='r':assert reader.read(pa,n)==raw,('prefix changed read',hex(pc),hex(a));reads+=1
   else:reader.write(pa,raw)
  assert reader.state()['overlays']==t['overlays']
 finally:reader.close()
 save(out/'eight-row-prefix-read-proof.json',dict(status='PASS',source=str(SOURCE/'target.json.gz'),reused_original_words=t['instructions'],ordered_reads=reads,ordered_accesses=len(t['accesses']),same_raw_inputs=True,same_initial_CPU=True,same_standard_PAuth_keys=True,same_bound_instruction_words=True,same_VA_PA_paths=True,guest_words_reexecuted=0,target_RAM_or_Frame_into_C=False))
 return stages,parent,t

def original(c,parent,out,*,resume=None):
 """Resume this original only, or execute a new raw recursive function ABI."""
 text=inspect.getsource(small.run_original)
 text=text.replace("else:assert d[pc]==('blraa','x8, x17')and word==0xd73f0911","else:assert (d[pc],word)in((('blraa','x8, x17'),0xd73f0911),(('blraa','x22, x17'),0xd73f0ad1))")
 text=text.replace('register=16 if kind==21 else 8',"register=16 if kind==21 else int(d[pc][1].split(',')[0][1:])")
 ns=dict(vars(small),bind=bind);exec(compile(text,__file__+':actual-partition-original','exec'),ns)
 if resume is None and c.get('recursive_scope'):
  pp=Path(out)/'pointer-producer-target.json.gz'
  if not pp.exists():compressed(pp,ns['run_original'](c,parent,out,None))
  resume=load(pp);assert not resume['status']and resume['stop']==live.fixups.base(c)+0x88694
  resume=copy.deepcopy(resume);resume['frame']=small.join_frame(c,resume['frame']);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
  save(Path(out)/'function-abi-join.json',dict(join='own four-word PACIA producer -> rawqsort ABI',rows=c['qsort_geometry']['rows'],actual_same_main=False,target_RAM_or_Frame_into_C=False,raw_redeclarations=0))
 own=copy.deepcopy(c);own['helper_abi']['ret']=c['qsort_return_pc']
 return ns['run_original'](own,parent,out,load(SOURCE/'target.json.gz')if resume is None else resume)

def extra_action(kind,pc,operand,out,h):
 if kind==23 and h['helper_decoded'][pc]==('blraa','x22, x17'):return median.extra_action(kind,pc,operand,out,h)
 return small.extra_action(kind,pc,operand,out,h)

def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in('sptm_qsort_large.c','sptm_qsort_large.h','sptm_qsort_large_relocated_check.py','sptm_qsort.c','sptm_qsort.h','sptm_qsort_median.c','sptm_qsort_median.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC']+[str(HERE/n)for n in('sptm_qsort_large.c','sptm_qsort.c','sptm_qsort_median.c')]+['-o',str(so)]
  p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_qsort_large_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_qsort_large_state_at_reference.restype=C.c_int;return lib

def rawcall(lib,h,*,state=None,frame=None,base=None,entry=None,ret=None):
 c=h['domain'].c;B=live.fixups.base(c)if base is None else base
 if state is None:
  f=frame or h['helper_frame'];state=State();state.x[:]=f['x'];state.known_mask=h['helper_defined_mask'];state.sp=f['sp'];state.nzcv=f['nzcv'];state.sp_known=state.nzcv_known=1
 else:state=State.from_buffer_copy(state)
 r=Result();s=State();lib.vm_sptm_qsort_large_state_at_reference(C.byref(h['helper_bus']),B,B+0x6d014 if entry is None else entry,C.byref(state),c['qsort_return_pc']if ret is None else ret,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s

def reference(lib,c,stages,out,*,continuation=None):
 out=Path(out);mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);f=small.sign_comparator(c,h);r,s=rawcall(lib,h,frame=f);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,qsort_large_result=r,qsort_large_state=s))
  return data
 return live.fixups.reference(mainlib,c,stages[0],stages[2],ancestor,continuation=run)

def compare(c,t,g,out,prior):
 row=small.compare(c,t,g,out);r=g['continuation']['continuation']['result'];B=live.fixups.base(c)
 if not(t['status']==r['status']==0 and t['stop']==r['stop']==c['qsort_return_pc']and r['returned']and not r['pending']['target']):row['errors'].append('real qsort return')
 if prior is not None and(t['trace'][:prior['instructions']]!=prior['trace']or t['accesses'][:len(prior['accesses'])]!=prior['accesses']):row['errors'].append('changed saved prefix')
 recursive_calls={hex(off):t['trace'].count(B+off)for off in(0x6d6c8,0x6d6f8)}
 if c.get('recursive_scope')and not sum(recursive_calls.values()):row['errors'].append('raw pattern did not enter recursion')
 sampled_calls={hex(off):t['trace'].count(B+off)for off in(0x6d138,0x6d190,0x6d1dc)}
 if c.get('sampled_scope')and(not t['trace'].count(B+0x6d0fc)or not all(sampled_calls.values())):row['errors'].append('raw pattern did not enter all three ninther sample helpers')
 if c.get('sampled_scope'):
  trace=t['trace'];begin=trace.index(B+0x6d0fc)if B+0x6d0fc in trace else len(trace);end=next((i for i in range(begin,len(trace))if trace[i]==B+0x6d278),len(trace));calls=[pc-B for pc in trace[begin:end]if pc-B in(0x6d138,0x6d190,0x6d1dc,0x6d23c)]
  if calls!=[0x6d138,0x6d190,0x6d1dc,0x6d23c]:row['errors'].append('sampled prefix must call three medians then the shared fourth median')
  start=c['qsort_geometry']['array_PA'];initial=bytes.fromhex(next(b['data']for b in c['helper_blocks']if b['address']==start));raw=bytearray(initial)
  for block in t['overlays']:
   data=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+len(raw),block['address']+len(data))
   if hi>lo:raw[lo-start:hi-start]=data[lo-block['address']:hi-block['address']]
  complete_records=sorted(initial[i:i+24]for i in range(0,len(initial),24))==sorted(bytes(raw[i:i+24])for i in range(0,len(raw),24))
  if not complete_records:row['errors'].append('sampled sort changed complete raw24B records')
  row.update(sampled_prefix_call_order=[hex(pc)for pc in calls],final_median_calls=trace.count(B+0x6d23c),complete_raw_records_preserved=complete_records)
 row.update(status='FAIL'if row['errors']else'PASS',total_scope_original_words=t['instructions'],new_original_words=t['instructions']if prior is None else t['newly_executed_words'],reused_original_scope_words=prior['instructions']if prior else 0,recursive_calls=recursive_calls,sampled_median_calls=sampled_calls,partition_complete=not t['status'])
 if prior is not None:assert t['newly_executed_words']==t['instructions']-prior['instructions']
 save(out/'large-caller-check.json',row);return row

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--sampled',dest='scope',action='store_const',const='sampled');p.add_argument('--recursive',dest='scope',action='store_const',const='recursive');p.add_argument('--partition',dest='scope',action='store_const',const='partition');p.set_defaults(scope='sampled');p.add_argument('--output',type=Path);p.add_argument('--reference-name',default='C-v6');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output or Q/('sptm-qsort-'+a.scope+'-relocated');assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='raw64-row permutation executes6D0FC ninther, three actual6D934 sample calls plus finalmedian and recursion through RET89098'if a.scope=='sampled'else'rawrecursive or saved partition scope reaches actualqsort return',expected='all three sample calls and real recursion retire; actual rows sort descending and all VA-PA/access/PAuth/keys/physical RAM/known CPU match at89098; reuse ancestor only after its all-read proof',reject='semantic sort or ninther, target state or keys into C, old guest scope rerun, silently changed raw pattern, new outer frame at0FC, skipping callee/frame or fake return',native_boot_admission=False))
 c=fixture(recursive=a.scope=='recursive',sampled=a.scope=='sampled');ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,c)
 assert load(ip)==c;stages,parent,prior=prepare(c,out);tp=out/'target.json.gz'
 if not tp.exists():
  _,_,src=bind(c);save(out/'source.json',src);compressed(tp,original(c,parent,out))
 t=load(tp);print(dict(total_words=t['instructions'],new_words=t['newly_executed_words'],stop=hex(t['stop']),strict=t['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c,stages,co))
 row=compare(c,t,load(cp),co,prior);result=dict(status='FAIL'if row['errors']else'PASS_SPTM_QSORT_'+a.scope.upper(),case=row,new_original_words=row['new_original_words'],reused_original_scope_words=prior['instructions']if prior else 0,reused_original_ancestor_words=32234,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,successful_callee_services=0)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert not row['errors'],row
if __name__=='__main__':main()
