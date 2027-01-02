"""Fresh software-Bus SPTM boot allocator: actual pools, kind stores and zeroing."""
from __future__ import annotations
import argparse,copy,ctypes as C,inspect,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import object_lock_check as oracle
import sptm_debug_header_check as image
from pmap_boot_data_check import admit
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
B=image.B;ENTRY=B+0x87334;RETURN=0x110000;SP=0xb107f00;PHYS=0x3000000000;ARENA=0xb400000;META=0xb300000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions physical virtual_address last_metadata'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 im=image.files(k)['sptm'];w={};d={};cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM);ranges=[]
 for lo,hi in [(0x87334,0x877a8),(0x6b9e0,0x6bb28),(0x6dcbc,0x6dcd8)]:
  raw,proof=im.read(B+lo,hi-lo);ranges.append(dict(entry=B+lo,end=B+hi,source=proof))
  for pc in range(B+lo,B+hi,4):
   word=raw[pc-B-lo:pc-B-lo+4];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str)
 return w,d,dict(image=str(im.path),ranges=ranges,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],algorithm='research/sptm_startup_memory/allocator.c',source_domain='existing SPTM payload; AP CPU/RAM is not imported',native_boot_admission=False)

def declare_inputs(k,c):
 """Only actual immutable panic format strings; allocator globals stay upstream."""
 im=image.files(k)['sptm'];c.setdefault('blocks',[]);c.setdefault('sptm_allocate_sources',[])
 raw,proof=im.read(B+0xcbf0,0x140);admit(c,B+0xcbf0,raw)
 c['sptm_allocate_sources'].append(dict(address=B+0xcbf0,bytes=len(raw),role='actual allocator diagnostic strings',source=proof));return c

def abi(c,*,kind=0,pages=1,pool=2,sp=None,return_pc=RETURN,frame=None):
 if frame is not None:return dict(entry=ENTRY,registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 x=[kind,pages,pool]+[0]*27+[return_pc]
 return dict(entry=ENTRY,registers=x,sp=c.get('sp',SP)if sp is None else sp,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def fixture(k=None,*,flags=0x100,kind=0,pages=1,pool=2,backing=True):
 c=dict(name='normal-MMU-permission-dependency',blocks=[],private_ranges=[[SP-0x4000,SP]],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,successful_callee_services=0,old_LAB_state_imported=False,
  software_ABI='raw pool cursors, dense metadata backing and PA/VA rows; no native inventory or completed allocation',
  sptm_allocate_geometry=dict(physical_base=PHYS,virtual_base=ARENA,metadata=META,pool2_first=128,pool2_used=0))
 c.update(abi(c,kind=kind,pages=pages,pool=pool));declare_inputs(k,c)
 for a,raw in [(SP-0x4000,b'\xcc'*0x4000),(B+0xa53f8,struct.pack('<Q',flags)),
  (B+0x59200,struct.pack('<IIIIII',128,0,4,0,8,0)),(B+0x59218,struct.pack('<QQ',ARENA+0x40000,ARENA)),
  (B+0x5bb40,struct.pack('<Q',PHYS)),(B+0x594e0,struct.pack('<Q',META)),(META,b'\xcc'*0x1000),
  (B+0xa5a58,struct.pack('<I',2)),(B+0xa5a60,struct.pack('<QQI4x',PHYS+0x100000000,ARENA+0x1000000,1)+struct.pack('<QQI4x',PHYS,ARENA,256)),
  (B+0x5bb57+kind*0x38,b'\x2d')]:admit(c,a,raw)
 if backing:
  for off in(0x10000,0x20000,0x200000):admit(c,ARENA+off,b'\xa5'*0x8000)
 return c

def cases(k=None):
 rows=[]
 def new(name,**kw):c=fixture(k,**kw);c['name']=name;rows.append(c);return c
 new('normal-MMU-permission-dependency')
 new('restricted-kind-real-unmap-dependency',kind=1)
 new('linear-two-pages-return-physical',flags=0,pages=2)
 new('linear-pool0-return-physical',flags=0,pool=0)
 new('linear-pool1-return-physical',flags=0,pool=1)
 new('missing-zero-backing-after-metadata',backing=False)
 c=new('missing-flags-global');remove(c,B+0xa53f8,8)
 c=new('missing-pool-used-global');remove(c,B+0x59204,4)
 c=new('missing-metadata-global');remove(c,B+0x594e0,8)
 c=new('missing-translation-count');remove(c,B+0xa5a58,4)
 c=new('row-miss-real-PA-fallback');put(c,B+0xa5a58,1,4)
 c=new('pool0-exhaustion-real-panic',pool=0);put(c,B+0xa5a60+24+8,B+0x60000,8)
 c=new('pool1-exhaustion-real-panic',pool=1);put(c,B+0x59218,ARENA+0x20000,8)
 new('invalid-pool-real-panic',pool=3)
 new('forbidden-allocation-phase-real-panic',flags=0x800)
 new('zero-pages-pool2-return-physical',pages=0)
 return rows

def remove(c,a,n):
 out=[]
 for block in c['blocks']:
  lo=block['address'];raw=bytes.fromhex(block['data']);hi=lo+len(raw)
  if lo<a:out.append(dict(address=lo,data=raw[:max(0,min(hi,a)-lo)].hex()))
  if hi>a+n:out.append(dict(address=max(lo,a+n),data=raw[max(0,a+n-lo):].hex()))
 c['blocks']=[b for b in out if b['data']]

def original(c,w,d):
 text=inspect.getsource(oracle.original).replace('for _ in range(500):','for _ in range(50000):')
 text=text.replace('initial=frame()','initial=frame();before=initial;zva_seen=set()').replace('op,args=decoded[pc];','before=frame();op,args=decoded[pc];').replace('initial_frame=initial,frame=frame(),','initial_frame=initial,frame=frame(),strict_before_frame=before,')
 marker="            data=(value&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])"
 assert marker in text
 text=text.replace(marker,"""            data=(value&((1<<(8*n))-1)).to_bytes(n,'little')
            if pc==B+0x6ba24:
                assert not any(data)
                for j,b in enumerate(data):
                    if address+j not in zva_seen:cells[address+j]=b;accesses.append(['w',pc,address+j,1,'00']);zva_seen.add(address+j)
            else:cells.update(enumerate(data,address));accesses.append(['w',pc,address,n,data.hex()])""")
 text=text.replace("        elif op=='paciza':","""        elif op=='dc':
            assert word==0xd50b7423 and pc==B+0x6ba24
            if 'cpu_profile'not in c:status=3;missing=word;break
            assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
            assert machine.cpr_read(3,3,0,0,7)==4 and machine.reg_read(ar.UC_ARM64_REG_PSTATE)>>2&3==1
            operand=machine.reg_read(GPR[3]);aligned=operand&~63;zva_seen.clear()
            if any(aligned+j not in cells for j in range(64)):status=2;missing=aligned;width=64;break
            events.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=64))
            try:machine.emu_start(pc,0,count=1)
            except Fault:break
"""+"        elif op=='paciza':")
 ns=dict(vars(oracle));ns['B']=B;exec(compile(text,__file__+':original-CPU','exec'),ns);return ns['original'](c,w,d)

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_boot_allocate_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,path):
 r=g['result'];escaped=[]
 if t['pending']and t['pending'][-1]['target']in(B+0x94a44,B+0x94a84):escaped=[[c['sp']-0x80,c['sp']-0x70]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors=[];difference={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));difference=dict(index=j,original=ta[max(0,j-2):j+7],C=ga[max(0,j-2):j+7],counts=[len(ta),len(ga)]);errors.append('ordered accesses')
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 p=r['pending']
 if t['pending']:
  q=t['pending'][-1]
  if(p['pc'],p['target'],p['return_pc'])!=(q['pc'],q['target'],q['return_pc']):errors.append('pending')
  if any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if p['defined_argument_mask']&(1<<j)):errors.append('pending args')
 elif p['target']:errors.append('unexpected pending')
 if not t['status']and(not r['returned']or r['value']!=t['frame']['x'][0]or r['physical']!=r['value']):errors.append('return')
 save(path,dict(errors=errors,accesses=difference,RAM=ram[:24],strict=[t['strict'],g['strict']],C_result=r,public_stack=escaped))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),public_stack=escaped,result=r)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-allocate'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual87334 consumes raw software pool/metadata/translation inputs and performs cursor/kind/zero stores before a physical return or real permission/unmap dependency',expected='linear bit8clear returns actual PA; bit8set zeroing precedes real877A8/8789C; missing globals/backing and exhausted pools retain precise strict/panic state',reject='any public access/zero range/RAM/arch/strict/pending/return mismatch or successful service/oldLAB state import',old_passed_scopes_reexecuted=0,native_boot_admission=False))
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'source.c').exists():(co/'source.c').write_bytes((HERE/'sptm_boot_allocate.c').read_bytes())
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'sptm_boot_allocate.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_allocate_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co/(c['name']+'-difference.json')))
 failures=[r['name']for r in rows if r['errors']];checks=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_ALLOCATE',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,successful_callee_services=0,old_LAB_state_imported=False,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks)
 if not failures:save(out/'checks.json',checks)
 print(dict(status=checks['status'],cases=len(rows),original_words=checks['original_words'],failures=failures));assert not failures,failures
if __name__=='__main__':main()
