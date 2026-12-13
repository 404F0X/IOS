"""Real6D934 median closure over raw range records and own signed comparator."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess
from pathlib import Path
import sptm_qsort_relocated_check as qsort
from vnode_reference_check import U,Bus,Invoke,load,save,compressed
live=qsort.live;HERE=qsort.HERE;Q=live.Q;State=qsort.State;Result=qsort.Result
RANGES=[[0x88684,0x88694],[0x6d934,0x6db08],[0x6dbec,0x6dc10],[0x88750,0x88770]]


def declare_inputs(k,c,*,name='median-B',pages=(1,3,5),expected=1,branch_known=True,bad_bounds=False):
 del k
 B=live.fixups.base(c);phys=c['fields']['phys_base'];virt=c['fields']['virt_base'];dt=c['plan']['memory_map']['DeviceTree'][0];high=lambda p:(p-phys+virt)&live.M
 array=high(dt+0x1000);records=high(dt+0x2000);output=high(dt+0x3000);stack=dt+0x4000;sp=high(stack+0x3000)
 rows=b''.join(struct.pack('<QQII',0x3004000000+i*0x100000,0xfffffe0014000000+i*0x100000,n,0xc000+i)for i,n in enumerate(pages))
 triples=[(array+(72 if bad_bounds and i==0 else 24*i),array+72,array)for i in range(3)]
 x={str(i):0x61fb000000000000+i*0x01010101 for i in range(31)};x.update({'0':records,'1':records+24,'2':records+48,'8':output,'29':sp+0xc0,'30':B+0x6d240})
 c.update(name=name,helper_abi=dict(entry=B+0x88684,ret=B+0x88694,x=x,sp=sp,q=bytes(512).hex(),nzcv=2),qsort_return_pc=B+0x6d240,region_PAuth_known=True,qsort_BLRAA_known=branch_known,
  helper_blocks=[dict(address=dt+0x1000,data=rows.hex()),dict(address=dt+0x2000,data=b''.join(struct.pack('<QQQ',*r)for r in triples).hex()),dict(address=dt+0x3000,data=(b'\xa5'*24).hex()),dict(address=stack,data=(b'\xcc'*0x4000).hex())],helper_ranges=copy.deepcopy(RANGES),helper_action_kinds={'retab':18},
  median_geometry=dict(array=array,array_PA=dt+0x1000,records=records,record_triples=[list(r)for r in triples],output=output,output_PA=dt+0x3000,pages=list(pages),expected_record=expected,stack_PA=stack,sp=sp),
  helper_input_scope='raw6D934 function ABI: three pointer/upper/lower records, original24B region rows and hiddenX8 raw output; real ownPACIA producer supplies signedX3',native_boot_admission=False)
 return c['median_geometry']
def fixture(**kw):
 c=live.boot.fixture();declare_inputs(None,c,**kw);return c
def cases():return[fixture(),fixture(name='median-C',pages=(5,1,3),expected=2),fixture(name='median-A',pages=(3,1,5),expected=0),fixture(name='all-equal-select-C',pages=(3,3,3),expected=2),fixture(name='BLRAA-domain-unknown',branch_known=False,expected=None),fixture(name='A-at-upper-BRK-boundary',bad_bounds=True,expected=None)]
def abi(c):return copy.deepcopy(c['helper_abi'])
def bind(c):
 own=copy.deepcopy(c);own['helper_ranges']=own.get('helper_ranges',[])+copy.deepcopy(RANGES);w,d,receipt=live.bind(own);B=live.fixups.base(c)
 for off,(word,_)in qsort.WORDS.items():
  if B+off in w and any(lo<=off<hi for lo,hi in RANGES):assert int.from_bytes(w[B+off],'little')==word,hex(off)
 return w,d,receipt


def join_frame(c,f):
 own=qsort.join_frame(c,f);own['pc']=live.fixups.base(c)+0x6d934;return own
def run_original(c,parent,out,resume=None):
 text=inspect.getsource(qsort.run_original)
 pairs=[("else:assert d[pc]==('blraa','x8, x17')and word==0xd73f0911","else:assert d[pc]==('blraa','x22, x17')and word==0xd73f0ad1"),('register=16 if kind==21 else 8','register=16 if kind==21 else 22')]
 for a,b in pairs:assert a in text;text=text.replace(a,b)
 ns=dict(vars(qsort),bind=bind);exec(compile(text,__file__+':actual-median-original','exec'),ns);return ns['run_original'](c,parent,out,resume)
def original(c,parent,out,*,resume=None):
 out=Path(out)
 if resume is None:
  pp=out/'pointer-producer-target.json.gz'
  if not pp.exists():compressed(pp,run_original(c,parent,out))
  resume=load(pp);assert not resume['status']and resume['stop']==live.fixups.base(c)+0x88694
  resume=copy.deepcopy(resume);resume['frame']=join_frame(c,resume['frame']);resume['strict_before_frame']=copy.deepcopy(resume['frame'])
  save(out/'function-abi-join.json',dict(join='own realPACIA producer -> explicit6D934 ABI',signed_comparator_from_target_to_C=False,raw_memory_redeclarations=0))
 own=copy.deepcopy(c);own['helper_abi']['ret']=c.get('qsort_return_pc',c['helper_abi']['ret']);return run_original(own,parent,out,resume)
def extra_action(kind,pc,operand,out,h):
 if kind!=23:return qsort.extra_action(kind,pc,operand,out,h)
 word=int.from_bytes(h['helper_words'][pc],'little');assert h['helper_decoded'][pc]==('blraa','x22, x17')and word==0xd73f0ad1
 if not h['domain'].c.get('qsort_BLRAA_known',False):h['helper_strict'].append([3,pc,word,0]);return False
 u=h['domain'].cpu;modifier=out[0];u.reg_write(live.fixups.rid(22),operand);u.reg_write(live.fixups.rid(17),modifier);u.emu_start(pc,0,count=1);out[0]=u.reg_read(live.fixups.A.UC_ARM64_REG_PC);lr=u.reg_read(live.fixups.rid(30));assert lr==pc+4
 h['helper_events'].append(dict(kind=23,pc=pc,word=word,operand=operand,modifier=modifier,value=out[0],execution='actual original Unicorn PAuth instruction',return_pc=lr));return True


def bindlib(lib):
 lib.vm_sptm_qsort_median_state_at_reference.argtypes=[C.POINTER(Bus),U,U,C.POINTER(State),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result),C.POINTER(State)];lib.vm_sptm_qsort_median_state_at_reference.restype=C.c_int;return lib
def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True)
 for name in('sptm_qsort_median.c','sptm_qsort_median.h','sptm_qsort.h'):
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C requires new reference-name'
 so=out/'reference.so'
 if not so.exists():
  cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_qsort_median.c'),'-o',str(so)];p=subprocess.run(cmd,capture_output=True,text=True);save(out/'build.json',dict(command=cmd,returncode=p.returncode,stdout=p.stdout,stderr=p.stderr));assert not p.returncode,p.stderr
 return bindlib(C.CDLL(str(so.resolve())))
def rawcall(lib,h,*,state=None,frame=None,base=None,entry=None,ret=None):
 c=h['domain'].c;B=live.fixups.base(c)if base is None else base
 if state is None:
  f=frame or h['helper_frame'];state=State();state.x[:]=f['x'];state.known_mask=h['helper_defined_mask'];state.sp=f['sp'];state.nzcv=f['nzcv'];state.sp_known=state.nzcv_known=1
 else:state=State.from_buffer_copy(state)
 r=Result();s=State();target=B+0x6d934 if entry is None else entry;return_pc=c.get('qsort_return_pc',c['helper_abi']['ret'])if ret is None else ret
 lib.vm_sptm_qsort_median_state_at_reference(C.byref(h['helper_bus']),B,target,C.byref(state),return_pc,8,h['helper_invoke'],None,C.byref(r),C.byref(s));return r,s
def reference(lib,c,stages,out,*,continuation=None):
 mainlib=live.fixups.build(out/'main');ancestor=live.fixups.mmu.build(out/'ancestor')
 def run(ctx):
  h=live.live_context(ctx,c,bind_fn=bind,extra_action=extra_action);f=qsort.sign_comparator(c,h);f['pc']=live.fixups.base(c)+0x6d934;r,s=rawcall(lib,h,frame=f);data=copy.deepcopy(live.finish(h,r));data['final_state']=live.fixups.main.image.vr.pl.serial(s)
  if continuation is not None:data['continuation']=continuation(dict(h,median_result=r,median_state=s))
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
 if f['q']!=t['initial_frame']['q']:errors.append('SIMD')
 if own['calls']or t['pending']or r['pending']['target']:errors.append('unexpected service/dependency')
 if bool(r['returned'])!=(not t['status']):errors.append('return')
 geom=c['median_geometry'];start=geom['output_PA'];raw=bytearray(b'\xa5'*24)
 for b in t['overlays']:
  data=bytes.fromhex(b['data']);lo=max(start,b['address']);hi=min(start+24,b['address']+len(data))
  if hi>lo:raw[lo-start:hi-start]=data[lo-b['address']:hi-b['address']]
 expected=geom['expected_record'];record=list(struct.unpack('<QQQ',raw))
 if not t['status']and record!=geom['record_triples'][expected]:errors.append('selected record')
 if t['status']and raw!=b'\xa5'*24:errors.append('partial-stop output modified')
 row=dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,new_original_words=t['instructions'],pointer_producer_words=4,ordered_accesses=len(t['accesses']),PAuth_events=len(t['architecture_events']),mutable_physical_bytes=sum(len(b['data'])//2 for b in t['overlays']),comparisons=r['comparisons'],swaps=r['swaps'],sort_calls=r['sort_calls'],stop=hex(t['stop']),strict=t['strict'],known_mask=hex(s['known_mask']),returned=r['returned'],selected_record=expected if not t['status']else None,output_record=record,successful_callee_services=0)
 save(out/(c['name']+'-difference.json'),dict(**row,difference=diff,wrong_GPR=wrong,original_frame=f,final_state=s));return row
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,default=Q/'sptm-qsort-median-relocated');p.add_argument('--reference-name',default='C-v1');p.add_argument('--targets-only',action='store_true');a=p.parse_args();out=a.output;assert out.is_dir(),'G-backed output junction required'
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real6D934 median branches select whole raw checked records using ownPACIA signed88750 comparator and actualBLRAAX22/X17',expected='differentA/B/C selections and equal tieC; unknownBLRAA exact6D9B4 and out-of-bounds actual6DB08BRK boundary; everyprivateRAM/VA-PA/PAuth/key/knownCPU matches',reject='hostmedian, signedpointer/targetstate transfer, semanticcomparison callback, missing privateframes, oldguest rerun or guessedhardware',native_boot_admission=False))
 inputs=cases();ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs)
 assert load(ip)==inputs
 stages,parent=live.boot.replay_prefix(inputs[0],out);targets=[]
 for c in inputs:
  co=out/c['name'];co.mkdir(exist_ok=True);tp=co/'target.json.gz'
  if not(co/'input.json.gz').exists():compressed(co/'input.json.gz',c)
  if not tp.exists():
   _,_,src=bind(c);save(co/'source.json',src);compressed(tp,original(c,parent,co))
  targets.append(load(tp));print(dict(name=c['name'],words=targets[-1]['instructions'],stop=hex(targets[-1]['stop']),strict=targets[-1]['strict']),flush=True)
 if a.targets_only:return
 co=out/a.reference_name;lib=build(co);rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c,stages,co))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='FAIL'if any(r['errors']for r in rows)else'PASS_SPTM_QSORT_MEDIAN_RELOCATED',cases=rows,new_original_words=sum(r['new_original_words']for r in rows),reused_original_ancestor_words=32234,old_guest_scopes_reexecuted=0,target_RAM_or_Frame_into_C=False,large_array_partitioning=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result,flush=True);assert result['status']!='FAIL',result
if __name__=='__main__':main()
