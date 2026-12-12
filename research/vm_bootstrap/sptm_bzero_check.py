"""Fresh raw SPTM bzero inputs, real words/DC ZVA, independent Bus C."""
from __future__ import annotations
import argparse,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import sptm_boot_allocate_check as allocate
from sptm_boot_allocate_check import image,vr
from pmap_boot_data_check import admit
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
B=image.B;ENTRY=B+0x6dcb4;LEAF=B+0x6b9e0;CHECKED=B+0x6dcbc
RETURN=0x110000;SP=0xc507f00;ARENA=0xc600000
CPU=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 im=image.files(k)['sptm'];w={};d={};cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM);ranges=[]
 for lo,hi in[(0x6b9e0,0x6bb28),(0x6dcb4,0x6dcd8)]:
  raw,proof=im.read(B+lo,hi-lo);ranges.append(dict(entry=B+lo,end=B+hi,source=proof))
  for pc in range(B+lo,B+hi,4):
   word=raw[pc-B-lo:pc-B-lo+4];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(image=str(im.path),ranges=ranges,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],
  algorithm_sources=['research/vm_bootstrap/sptm_boot_allocate.c:zero_page','research/vm_bootstrap/pmap_boot_data.c:zero'],
  target_ABI='6DCB4 tail-B6B9E0: x0=destination,x1=byte count;6DCBC additionally compares x1<=x2',native_boot_admission=False)

def declare_inputs(k,c):
 """No immutable/global inputs: raw destination and CPU policy belong to caller."""
 c.setdefault('blocks',[]);return c

def abi(c,*,dest=ARENA,length=40000,entry=ENTRY,bound=None,sp=None,return_pc=RETURN,frame=None):
 if frame is not None:return dict(entry=entry,registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28,stop_pc=return_pc)
 x=[dest,length,length if bound is None else bound]+[0]*27+[return_pc]
 return dict(entry=entry,registers=x,sp=c.get('sp',SP)if sp is None else sp,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=return_pc)

def fixture(k=None,*,dest=ARENA,length=40000,entry=ENTRY,bound=None,cpu=True):
 c=dict(name='workspace40000-known-software-CPU',blocks=[],private_ranges=[],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,successful_callee_services=0,old_LAB_state_imported=False,
  software_ABI='fresh finite destination A5 with16B guards, explicit inactive PA CPU and optional DCZID4/EL1 permission; no prior output/checkpoint',
  pointer_authentication='actual instructions on Unicorn MAX, SCTLR PA enables clear')
 c.update(abi(c,dest=dest,length=length,entry=entry,bound=bound));declare_inputs(k,c)
 admit(c,dest-16,b'\xa5'*(length+32))
 if cpu:c['cpu_profile']=dict(CPU)
 return c

def cases(k=None):
 rows=[]
 for n in(0,1,7,8,9,63,64,65,127,32767,32768,32769,40000):
  c=fixture(k,length=n,dest=ARENA+(3 if n in(65,32769)else 0),entry=LEAF if n<8 else ENTRY);c['name']=f'raw-{n}'+('-unaligned3'if n in(65,32769)else'');rows.append(c)
 c=fixture(k,cpu=False);c['name']='workspace40000-unknown-CPU';rows.append(c)
 c=fixture(k);c['name']='workspace40000-missing-DCZVA-backing';allocate.remove(c,ARENA+64+17,1);rows.append(c)
 c=fixture(k,length=7);c['name']='small7-missing-last-byte';allocate.remove(c,ARENA+6,1);rows.append(c)
 c=fixture(k,length=65,dest=ARENA+3);c['name']='vector65-missing-tail-byte';allocate.remove(c,ARENA+3+64,1);rows.append(c)
 c=fixture(k,length=63,entry=CHECKED,bound=64);c['name']='checked-veneer63-bound64';rows.append(c)
 c=fixture(k,length=65,entry=CHECKED,bound=64);c['name']='checked-veneer65-bound64-real-dependency';rows.append(c)
 return rows

def original(c,w,d):
 # Reuse the existing 50k-step strict raw oracle/DC ZVA hook. Only the
 # explicit stop boundary and actual inactive-PA execution are added here.
 text=inspect.getsource(allocate.original)
 marker=' ns=dict(vars(oracle));'
 assert marker in text
 patch=''' text=text.replace("if pc==c['registers'][30]:break", "if pc==c.get('stop_pc',c['registers'][30]):break")
 text=text.replace("elif op=='pacibsp':machine.reg_write(ar.UC_ARM64_REG_PC,pc+4)", "elif op=='pacibsp':machine.emu_start(pc,0,count=1)")
 text=text.replace("elif op=='retab':machine.reg_write(ar.UC_ARM64_REG_PC,machine.reg_read(ar.UC_ARM64_REG_LR))", "elif op=='retab':machine.emu_start(pc,0,count=1)")
 text=text.replace('initial=frame();before=initial;zva_seen=set()', "initial=frame();before=initial;zva_seen=set();assert c['software_profile']==7;assert not(machine.cpr_read(3,0,1,0,0)&((1<<31)|(1<<30)|(1<<27)|(1<<13)))")
'''
 text=text.replace(marker,patch+marker)
 ns=dict(vars(allocate));exec(compile(text,__file__+':reused-DCZVA-oracle','exec'),ns)
 t=ns['original'](c,w,d);t['opaque_return_PAC_ABI']=False;t['actual_inactive_PA_instructions']=True;return t

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  assert kind==10 and pc==B+0x6ba24;out[0]=0
  if 'cpu_profile'not in c:return 0
  assert c['cpu_profile']==CPU
  aligned=operand&~63
  if any(aligned+j not in cells for j in range(64)):out[0]=2;return 0
  events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
  for j in range(64):cells[aligned+j]=0;accesses.append(['w',pc,aligned+j,1,'00'])
  return 1
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_sptm_bzero_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c.get('stop_pc',c['registers'][30]),7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);r=g['result'];errors=[];diff={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+7],C=ga[max(0,j-2):j+7],counts=[len(ta),len(ga)]);errors.append('ordered accesses')
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if tm[a]!=gm[a]]
 if ram:errors.append('RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if t['pending']:
  p,q=r['pending'],t['pending'][-1]
  # The shared oracle's callsite helper recognizes B but not B.HI. Here
  # the saved trace identifies the actual external conditional branch.
  if t['trace'][-1]==B+0x6dcc4 and t['stop']==B+0x6dcd8:q=dict(q,pc=t['trace'][-1])
  if(p['pc'],p['target'],p['return_pc'])!=(q['pc'],q['target'],q['return_pc']):errors.append('pending')
  if any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if p['defined_argument_mask']&(1<<j)):errors.append('pending args')
 elif r['pending']['target']:errors.append('unexpected pending')
 if not t['status']and(not r['returned']or r['value']!=t['frame']['x'][0]):errors.append('return')
 save(path,dict(errors=errors,accesses=diff,RAM=ram[:24],strict=[t['strict'],g['strict']],C_result=r))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=len(tm),
  stop=hex(t['stop']),strict=t['strict'],dc_zva=len(t['architecture_events']),result=r)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-bzero'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='true SPTM bzero x0/dest x1/bytes reproduces small/vector/DCZVA public access order and complete RAM, preserving unknown CPU and missing backing at6BA24',expected='workspace40000 and threshold cases return; declared missing inputs stop at actual byte/write/CPU/dependency boundary',reject='any access/RAM/strict/architecture/return mismatch or implicit CPU success',old_scopes_reexecuted=0,successful_callee_services=0))
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],dc_zva=len(t['architecture_events']))for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'source.c').exists():(co/'source.c').write_bytes((HERE/'sptm_bzero.c').read_bytes())
 assert(co/'source.c').read_bytes()==(HERE/'sptm_bzero.c').read_bytes(),'use a new --reference-name for changed C'
 if not so.exists():
  build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_bzero.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_bzero_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co/(c['name']+'-difference.json')))
 failures=[r['name']for r in rows if r['errors']];result=dict(status='FAIL'if failures else'PASS_SPTM_BZERO',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,old_scopes_reexecuted=0,successful_callee_services=0)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],cases=len(rows),original_words=result['original_words'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
