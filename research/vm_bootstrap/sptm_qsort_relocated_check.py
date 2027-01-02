"""PC-aware small qsort closure on independently produced live MMU/PAuth."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_memmove_relocated_check as live
import sptm_boot_regions_relocated_check as regions
from research.sptm_startup_memory.sort_words import WORDS
from vnode_reference_check import U,Call,Bus,Invoke,load,save,compressed
HERE=Path(__file__).resolve().parent;Q=live.Q;State=regions.State
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions comparisons swaps sort_calls'.split()]+[(n,C.c_uint)for n in ('status','returned')]
RANGES=[[0x88684,0x88694],[0x6d014,0x6d0fc],[0x6d1f4,0x6d240],[0x6d718,0x6d774],[0x6d778,0x6d92c],[0x6d930,0x6d934],[0x6db0c,0x6dbe8],[0x88750,0x88770]]


def declare_inputs(k,c,*,count=3,branch_known=True):
 del k
 B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];dt=c['plan']['memory_map']['DeviceTree'][0];high=lambda p:(p-phys+virt)&live.M
 pages=[2,1,5]if count==3 else list(range(count,0,-1));raw=b''.join(struct.pack('<QQII',0x3004000000+i*0x100000,0xfffffe0014000000+i*0x100000,n,0xB000+i)for i,n in enumerate(pages))or(b'\xa5'*24)
 array=high(dt+0x1000);stack=dt+0x4000;sp=high(stack+0x3000)
 x={str(i):0x61fa000000000000+i*0x01010101 for i in range(31)};x.update({'0':array,'1':count,'2':24,'29':sp+0xc0,'30':B+0x89098})
 c.update(name='three-rows'if count==3 and branch_known else'BLRAA-domain-unknown'if not branch_known else'zero-rows'if not count else'eight-rows-med3-boundary',
  helper_abi=dict(entry=B+0x88684,ret=B+0x88694,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),qsort_return_pc=B+0x89098,
  helper_blocks=[dict(address=dt+0x1000,data=raw.hex()),dict(address=stack,data=(b'\xcc'*0x4000).hex())],helper_ranges=copy.deepcopy(RANGES),helper_action_kinds={'retab':18},region_PAuth_known=True,qsort_BLRAA_known=branch_known,
  qsort_geometry=dict(array=array,array_PA=dt+0x1000,rows=count,row_bytes=24,raw_pages=pages,stack_PA=stack,sp=sp,comparator=B+0x88750,modifier=0xe4fe),
  helper_input_scope='raw ordinary qsort function ABI, raw unsorted24B rows; comparator signed by each own recipient real88684..88694 PACIA producer before software function dispatch',native_boot_admission=False)
 return c['qsort_geometry']
def fixture(*,count=3,branch_known=True):
 c=live.boot.fixture();declare_inputs(None,c,count=count,branch_known=branch_known);return c
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):
 own=copy.deepcopy(c);own['helper_ranges']=own.get('helper_ranges',[])+copy.deepcopy(RANGES);w,d,receipt=live.bind(own);B=live.fixups.base(c)
 for off,(word,_)in WORDS.items():
  if B+off in w and any(lo<=off<hi for lo,hi in RANGES):assert int.from_bytes(w[B+off],'little')==word,hex(off)
 return w,d,receipt


def join_frame(c,f):
 own=copy.deepcopy(f);own['pc']=live.fixups.base(c)+0x6d014;own['x'][3]=own['x'][16];own['x'][30]=c['qsort_return_pc'];return own
def run_original(c,parent,out,resume=None):
 if resume is not None:
  resume=copy.deepcopy(resume)
  if resume.get('status')in(0,4):resume['strict_before_frame']=copy.deepcopy(resume['frame'])
 text=inspect.getsource(live.original).replace('def original(c,parent,out,*,bind_fn=bind):','def original(c,parent,out,*,bind_fn=bind,resume=None):').replace("return ns['original'](c,parent,out)","return ns['original'](c,parent,out,resume=resume)")
 marker='    ns=dict(vars(fixups));'
 patch=r'''    text=text.replace('declare_raw(reader,c)','if resume is None:declare_raw(reader,c)')
    text=text.replace('strict.append([4,pc,pc,0]);break',"strict.append([4,pc,pc,0])\n   if d[trace[-1]][0]=='bl':pending.append(dict(pc=trace[-1],target=pc,return_pc=u.reg_read(rid(30)),arguments=[u.reg_read(rid(j))for j in range(8)]))\n   break")
    execute='  try:u.emu_start(pc,0,count=1)'
    assert execute in text
    text=text.replace(execute,"""  if op in('pacia','blraa'):
   word=int.from_bytes(w[pc],'little');kind=21 if op=='pacia'else 23
   if kind==21:assert d[pc]==('pacia','x16, x17')and word==0xdac10230
   else:assert d[pc]==('blraa','x8, x17')and word==0xd73f0911
   if kind==23 and not c.get('qsort_BLRAA_known',False):strict.append([3,pc,word,0]);break
   register=16 if kind==21 else 8;operand=u.reg_read(rid(register));modifier=u.reg_read(rid(17))
   u.emu_start(pc,0,count=1)
   event=dict(kind=kind,pc=pc,word=word,operand=operand,modifier=modifier,value=u.reg_read(rid(16))if kind==21 else u.reg_read(A.UC_ARM64_REG_PC),execution='actual original Unicorn PAuth instruction')
   if kind==23:event['return_pc']=u.reg_read(rid(30));assert event['return_pc']==pc+4
   events.append(event);trace.append(pc);continue
"""+execute)
    text=text.replace('  trace.append(pc)\n', """  except Exception as error:
   compressed(out/('harness-failure-'+hex(pc)+'.json.gz'),dict(error=repr(error),pc=pc,frame=frame(),strict_before_frame=before,initial_frame=initial,strict=strict,invalid=invalid,trace=trace,fetches=fetches,accesses=accesses,translated_accesses=translated,architecture_events=events,overlays=reader.state()['overlays'],standard_pauth_keys={name:u.cpr_read(*enc)for name,enc in mmu.prior.KEY_ENCODINGS.items()}))
   raise
  trace.append(pc)
""")
'''
 assert marker in text;text=text.replace(marker,patch+marker);ns=dict(vars(live));exec(compile(text,__file__+':actual-original','exec'),ns)
 return ns['original'](c,parent,out,bind_fn=bind,resume=resume)
def original(c,parent,out,*,resume=None):
 """A supplied original checkpoint resumes without declaration or re-signing."""
 out=Path(out)
 if resume is None:
  pp=out/'pointer-producer-target.json.gz'
  if not pp.exists():compressed(pp,run_original(c,parent,out))
  resume=load(pp);assert not resume['status']and resume['stop']==live.fixups.base(c)+0x88694
  resume=copy.deepcopy(resume);resume['frame']=join_frame(c,resume['frame']);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
  save(out/'function-abi-join.json',dict(source=str(pp),join='real PACIA pointer producer -> explicit raw qsort ABI',target_RAM_or_Frame_into_C=False,raw_memory_redeclarations=0,signed_comparator_source='this original recipient actualPACIA',actual_same_main=False))
 own=copy.deepcopy(c);own['helper_abi']['ret']=c.get('qsort_return_pc',c['helper_abi']['ret'])
 return run_original(own,parent,out,resume=resume)


def extra_action(kind,pc,operand,out,h):
 if kind!=23:return regions.extra_action(kind,pc,operand,out,h)
 word=int.from_bytes(h['helper_words'][pc],'little');assert h['helper_decoded'][pc]==('blraa','x8, x17')and word==0xd73f0911
 if not h['domain'].c.get('qsort_BLRAA_known',False):h['helper_strict'].append([3,pc,word,0]);return False
 u=h['domain'].cpu;modifier=out[0];u.reg_write(live.fixups.rid(8),operand);u.reg_write(live.fixups.rid(17),modifier);u.emu_start(pc,0,count=1);out[0]=u.reg_read(live.fixups.A.UC_ARM64_REG_PC);lr=u.reg_read(live.fixups.rid(30));assert lr==pc+4
 h['helper_events'].append(dict(kind=23,pc=pc,word=word,operand=operand,modifier=modifier,value=out[0],execution='actual original Unicorn PAuth instruction',return_pc=lr));return True
def sign_comparator(c,h):
 """Typed four-word producer; architecture Bus executes this own real PACIA."""
 f=copy.deepcopy(h['helper_frame']);B=live.fixups.base(c);f['x'][16]=B+0x88750;f['x'][17]=0xe4fe;out=U(0xe4fe)
 assert h['helper_bus'].action(None,21,B+0x88690,f['x'][16],C.byref(out));f['x'][16]=out.value;return join_frame(c,f)


def bindlib(lib):
 lib.vm_sptm_qsort_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_qsort_state_at_reference.restype=C.c_int;return lib
def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in('sptm_qsort.c','sptm_qsort.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires a new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_qsort.c'),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,state=None,frame=None,base=None,entry=None,ret=None):
 c=h['domain'].c;B=live.fixups.base(c)if base is None else base
 if state is None:
  f=frame or h['helper_frame'];state=State();state.x[:]=f['x'];state.known_mask=h['helper_defined_mask'];state.sp=f['sp'];state.nzcv=f['nzcv'];state.sp_known=state.nzcv_known=1
 else:state=State.from_buffer_copy(state)
 r=Result();s=State();target=B+0x6d014 if entry is None else entry;return_pc=c.get('qsort_return_pc',c['helper_abi']['ret'])if ret is None else ret
 lib.vm_sptm_qsort_state_at_reference(C.byref(h['helper_bus']),B,target,C.byref(state),return_pc,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s
def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);f=sign_comparator(c,h);r,s=rawcall(lib,h,frame=f);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,qsort_result=r,qsort_state=s))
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
 if(t['status'],t['stop'],[x[:4]for x in t['strict']])!=(r['status'],r['stop'],[x[:4]for x in own['strict']]):errors.append('strict/stop')
 f=t['strict_before_frame']if t['status']in(1,2,3)else t['frame'];wrong=[i for i in range(31)if s['known_mask']>>i&1 and s['x'][i]!=f['x'][i]]
 if wrong:errors.append('known GPR '+str(wrong))
 if s['sp_known']and s['sp']!=f['sp']:errors.append('SP')
 if s['nzcv_known']and s['nzcv']!=f['nzcv']:errors.append('NZCV')
 if f['q']!=t['initial_frame']['q']:errors.append('preserved SIMD')
 if own['calls']:errors.append('unexpected service')
 if t['pending']:
  p=t['pending'][0];q=r['pending']
  if any(p[k]!=q[k]for k in('pc','target','return_pc'))or any(p['arguments'][i]!=q['arguments'][i]for i in range(8)if q['defined_argument_mask']>>i&1):errors.append('pending')
 elif r['pending']['target']:errors.append('unexpected pending')
 if bool(r['returned'])!=(not t['status']):errors.append('return')
 signatures=[e for e in own['architecture_events']if e['kind']==21]
 if len(signatures)!=1 or signatures[0]['value']==signatures[0]['operand']:errors.append('actual signed comparator producer')
 if any(e['value']!=live.fixups.base(c)+0x88750 for e in own['architecture_events']if e['kind']==23):errors.append('authenticated comparator target')
 start=c['qsort_geometry']['array_PA'];n=c['qsort_geometry']['rows'];raw=bytearray.fromhex(next(b['data']for b in c['helper_blocks']if b['address']==start))
 for block in t['overlays']:
  data=bytes.fromhex(block['data']);lo=max(start,block['address']);hi=min(start+len(raw),block['address']+len(data))
  if hi>lo:raw[lo-start:hi-start]=data[lo-block['address']:hi-block['address']]
 order=[struct.unpack_from('<II',raw,24*i+16)for i in range(n)]
 if not t['status']and[pages for pages,_ in order]!=sorted(c['qsort_geometry']['raw_pages'],reverse=True):errors.append('descending row pages')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],pointer_producer_words=4,ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),comparisons=r['comparisons'],swaps=r['swaps'],sort_calls=r['sort_calls'],stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),returned=r['returned'],pending=r['pending'],successful_callee_services=0)
 row.update(final_pages_and_tags=order)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPR=wrong,original_frame=f,final_state=s));return row


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-qsort-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real small qsort scalar closure sorts three24B rows using actual own signed88750 comparator, real BLRAA/privatePAC frames/canary and original-PC swaps',expected='three rows 2,1,5 become5,2,1; zero returns without comparator; unknownBLRAA stops6D838; eight stops real6D934 med3 dependency; exactallRAM/VA-PA/PAuth/knownCPU',reject='semanticPC0sort, hostsignature or targetstate input, skippedcallee/stack, guessedhardware, oldguest rerun',native_boot_admission=False))
 cases=[fixture(),fixture(count=0),fixture(branch_known=False),fixture(count=8)];ip=out/'inputs.json.gz'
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
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_QSORT_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),old_guest_scopes_reexecuted=0,reused_original_ancestor_words=32234,target_RAM_or_Frame_into_C=False,semantic_sort=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert result['status']!='FAIL',result
if __name__=='__main__':main()
