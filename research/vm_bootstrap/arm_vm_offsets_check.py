"""21G93 arm_vm_init image offsets through the real pmap bootstrap call."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from arm_vm_layout_check import original
from early_map_zone_check import section
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
ENTRY=B+0x8150f60;PMAP=B+0x8141acc;CALL=B+0x8151294;AFTER=B+0x8151298
STRNCMP=B+0x7fc6950;NAME=B+0x70a221a;MASK=B+0x7fc6940
SP=0x9d07e00;RETURN=0x110000;ARGS=0x9c00000;DEBUG=0x9c01000;BOOT=0x9c03000
SPTM_IMAGE=0xfffffff027404000;TXM_IMAGE=0xfffffff017804000
OUTPUTS=[(0xabebb68,8),(0x79d89dc,4),(0xab9a148,8),(0xaba2ac0,8),(0x7ad5210,8),(0x7a92d38,8),(0x7a91c78,8),(0x7ad5218,8),(0x7ad5220,0x50)]
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions sane_size max_mem slid_base slid_top dynamic_memory_begin sptm_base sptm_top txm_base txm_top'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 w,d,r=vr.source(k,[STRNCMP]);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 for lo,hi in [(ENTRY,AFTER),(B+0x8151634,B+0x8151668)]:
  for pc in range(lo,hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 r.update(partial_arm_vm_init=[ENTRY,AFTER],aux_assertion=[B+0x8151634,B+0x8151668],pmap_call=dict(pc=CALL,target=PMAP,return_pc=AFTER),words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())],public_source='arm_init_sptm.c:1503..1515,1726..1777')
 return w,d,r

def declare_inputs(k,c):
 """Admit actual cold Aux, immutable bytes and raw write-only backing.

 Existing bytes are never overwritten. Upstream produced/runtime inputs,
 caller Frame and caller SP+38/+40 must be supplied by their producer.
 """
 cells=memory(c['blocks']);admissions=c.setdefault('offsets_admissions',[])
 def admit(a,data,role,proof,check):
  missing=[]
  for j,v in enumerate(data):
   addr=a+j
   if addr in cells:
    if check and cells[addr]!=v:raise ValueError(f'{role} conflict at {addr:#x}: existing {cells[addr]:02x}, target {v:02x}; change the earlier raw input, do not overwrite produced RAM')
   else:missing.append((addr,v));cells[addr]=v
  if missing:
   start=last=missing[0][0];part=bytearray([missing[0][1]])
   for addr,v in missing[1:]:
    if addr!=last+1:c['blocks'].append(dict(address=start,data=part.hex()));start=addr;part=bytearray()
    part.append(v);last=addr
   c['blocks'].append(dict(address=start,data=part.hex()))
  admissions.append(dict(address=hex(a),bytes=len(data),new_bytes=len(missing),role=role,source=proof,existing_bytes_overwritten=0))
 cold,proof=section(k,B+0x79d9050,16);assert cold==bytes(16)
 admit(B+0x79d9050,cold,'actual cold AuxKC mh/base declaration',proof,True)
 for a,n,role in [(NAME,16,'actual __TEXT comparison literal including vector window'),(MASK,16,'actual strncmp vector index literal')]:
  data,proof=section(k,a,n);assert not proof['zero_fill'];admit(a,data,role,proof,True)
 for off,n in OUTPUTS:admit(B+off,b'\xcc'*n,'raw output backing written before read by this fragment',None,False)
 return c

def abi(c,entry=ENTRY,frame=None):
 c=copy.deepcopy(c);c['entry']=entry;c.pop('stop_pc',None)
 if frame is not None:c.update(registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 return c

def image_header(path):
 raw=path.read_bytes();assert raw[:4]==bytes.fromhex('cffaedfe');size=32+struct.unpack_from('<I',raw,20)[0]
 assert size<=len(raw);return raw[:size],dict(path=str(path),file_offset=0,bytes=size,ncmds=struct.unpack_from('<I',raw,16)[0],source='existing firmware Mach-O payload; 21G93/21G101 whole-payload identity is an already confirmed project fact')

def fixture(k):
 sptm=Path('../recovered-artifacts/firmware/sptm.t8132.release.im4p.payload');txm=Path('../recovered-artifacts/firmware/txm.iphoneos.release.im4p.payload')
 sh,sp=image_header(sptm);th,tp=image_header(txm);debug=bytearray(sptm.read_bytes()[0x61000:0x61030]);assert debug[:8]==b'DEBG'+struct.pack('<I',2)
 struct.pack_into('<I',debug,8,3);struct.pack_into('<Q',debug,0x10,SPTM_IMAGE);struct.pack_into('<Q',debug,0x20,TXM_IMAGE)
 m=k.members['com.apple.kernel'];kernel=k.raw[m['header']:m['header']+32]
 x=[0x1122000000000000+j for j in range(31)];x[21]=m['va'];x[23]=B+0x79d9000;x[29]=SP+0x90;x[30]=RETURN
 c=dict(name='cold-Aux-real-image-headers',entry=ENTRY,registers=x,sp=SP,blocks=[],initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},profile=1,offsets_profile=7,unicorn_cpu_model=3,private_ranges=[[SP-0x100,SP]],
  provenance='independent raw caller ABI with actual immutable firmware headers at explicit software virtual placements; debug-header pointers and upstream globals are caller inputs, not native iBoot admission or restored physical inventory',
  image_sources=[sp,tp],native_boot_admission=False,successful_callee_services=0)
 for a,data in [(SP-0x100,b'\xcc'*0x200),(ARGS,b'\0'*0x68),(DEBUG,debug),(SPTM_IMAGE,sh),(TXM_IMAGE,th),(m['va'],kernel)]:c['blocks'].append(dict(address=a,data=bytes(data).hex()))
 raw=[(B+0x79d9050,0,8),(B+0x79d9058,0,8),(B+0x7ad5490,B+0x700c000,8),(B+0xab9bfb0,0x20000000,8),(B+0x79d90e8,0x3000100000,8),(B+0x7a93b30,0x3000000000,8),
  (B+0x79d9010,B+0x700c000,8),(B+0x79d9128,0x700000,8),(B+0x79d9130,0x200000,8),(B+0x79d9140,0x800000,8),(B+0x79d9148,B+0x7fc0000,8),
  (B+0x79d9248,B+0x8a00000,8),(B+0x79d9250,B+0x8b00000,8),(B+0x7ad54b0,ARGS,8)]
 for a,v,n in raw:c['blocks'].append(dict(address=a,data=v.to_bytes(n,'little').hex()))
 for a,v in [(ARGS+0x60,DEBUG),(SP+0x38,B+0x42001234),(SP+0x40,BOOT)]:put(c,a,v,8)
 declare_inputs(k,c);return c

def remove(c,a,n):
 blocks=[]
 for row in c['blocks']:
  start=row['address'];data=bytes.fromhex(row['data']);end=start+len(data)
  if end<=a or start>=a+n:blocks.append(row);continue
  if start<a:blocks.append(dict(address=start,data=data[:a-start].hex()))
  if end>a+n:blocks.append(dict(address=a+n,data=data[a+n-start:].hex()))
 c['blocks']=blocks

def cases(k):
 base=fixture(k);rows=[base]
 def new(name):c=copy.deepcopy(base);c['name']=name;rows.append(c);return c
 c=new('Aux-mh-present-base-zero');put(c,B+0x79d9050,SPTM_IMAGE,8)
 c=new('Aux-present-real-callee-boundary');put(c,B+0x79d9050,SPTM_IMAGE,8);put(c,B+0x79d9058,SPTM_IMAGE,8)
 c=new('explicit-nonfileset-header-flag');put(c,k.members['com.apple.kernel']['va']+24,0,4)
 for name,a,n in [('missing-Aux-mh-storage',B+0x79d9050,8),('missing-live-X23-segTEXTB',B+0x79d9010,8),('missing-SPTMArgs-publication',B+0x7ad54b0,8),('missing-debug-SPTM-image',DEBUG+0x10,8),('missing-debug-TXM-image',DEBUG+0x20,8),('missing-SPTM-first-command',SPTM_IMAGE+32,4),('missing-caller-dynamic-memory-input',SP+0x38,8),('missing-caller-BootArgs-carrier',SP+0x40,8)]:
  c=new(name);remove(c,a,n)
 c=new('SPTM-no-TEXT-command-strict-end');cells=memory(c['blocks']);at=SPTM_IMAGE+32
 for _ in range(int.from_bytes(bytes(cells[SPTM_IMAGE+16+j]for j in range(4)),'little')):
  last=at;cmd=int.from_bytes(bytes(cells[at+j]for j in range(4)),'little');size=int.from_bytes(bytes(cells[at+4+j]for j in range(4)),'little')
  if cmd==0x19 and bytes(cells[at+8+j]for j in range(16)).split(b'\0')[0]==b'__TEXT':put(c,at+8,int.from_bytes(b'__MISS\0','little'),7)
  at+=size
 # Force the final max-segment walk's command-size load to request a missing
 # byte, after the early __TEXT match has already succeeded.
 c=new('SPTM-max-walk-final-command-size-missing');remove(c,last+4,4)
 return rows

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):
  calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_arm_vm_offsets_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],c['offsets_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=[],blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--output',type=Path,default=Path('../../arm-vm-image-offsets'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='Original arm_vm_init suffix can compute VM bounds and both image offset structures from caller-produced globals, actual immutable firmware image headers and a raw software debug-header placement, then request the true pmap callee',
  expected='cold Aux branches preserve their actual reads/callee boundary; two Mach-O scans and ROUND_TWIG produce exact fields; all public ordered accesses, applicable RAM, architecture, strict and pending arguments agree',rejected_by='any disagreement or requirement to install a successful native Aux/pmap service or physical inventory',native_boot_admission=False,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(k))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'arm_vm_offsets.c').exists():(co/'arm_vm_offsets.c').write_bytes((HERE/'arm_vm_offsets.c').read_bytes())
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'arm_vm_offsets.c'),str(HERE/'macho_query.c'),'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_arm_vm_offsets_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[];failures=[]
 for c,t in zip(inputs,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  g=load(cp);r=g['result'];escaped=[]
  if t['pending']and t['pending'][-1]['target']==B+0x872d078:escaped=[[t['frame']['sp'],t['frame']['sp']+0x30]]
  private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
  def beats(accesses):return[[mode,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for mode,pc,a,n,data in accesses if not private(a)for j in range(0,n,8)]
  ga,ta=beats(g['accesses']),beats(t['accesses']);errors=[];difference={}
  if ga!=ta:
   j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)));difference=dict(index=j,C=ga[max(0,j-2):j+8],original=ta[max(0,j-2):j+8],counts=[len(ga),len(ta)]);errors.append('accesses')
  gm,tm=memory(g['blocks']),memory(t['blocks']);ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  if ram:errors.append('RAM')
  if(g['status'],r['stop'],g['strict'])!=(t['status'],t['stop'],t['strict']):errors.append('strict')
  if g['architecture_events']!=t['architecture_events']:errors.append('architecture')
  pending=r['pending']
  if t['pending']:
   q=t['pending'][-1]
   if(pending['pc'],pending['target'],pending['return_pc'])!=(q['pc'],q['target'],q['return_pc']):errors.append('pending')
   if any(pending['arguments'][j]!=q['arguments'][j]for j in range(8)if pending['defined_argument_mask']&(1<<j)):errors.append('pending arguments')
  elif pending['target']:errors.append('unexpected callee')
  save(co/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:24],C_result=r,original_strict=t['strict']))
  if errors:failures.append([c['name'],errors])
  rows.append(dict(name=c['name'],status='FAIL'if errors else'PASS',original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],public_accesses=len(ta),C_result=r))
 checks=dict(status='FAIL'if failures else'PASS_ARM_VM_IMAGE_OFFSETS',cases=len(rows),original_words=sum(t['instructions']for t in targets),rows=rows,failures=failures,native_boot_admission=False,successful_callee_services=0,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);print(checks);assert not failures,failures
 if not(out/'checks.json').exists():save(out/'checks.json',checks)

if __name__=='__main__':main()
