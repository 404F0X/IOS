"""New pre-MMU88770..88F14 ABI, original words versus existing data-only C."""
from __future__ import annotations
import argparse,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'));sys.path.insert(0,str(HERE.parents[1]))
import vnode_reference_check as vr
import sptm_debug_header_check as image
import sptm_boot_allocate_check as allocate
from arm_vm_layout_check import original
from pmap_boot_data_check import admit
from vnode_reference_check import U,load,save,compressed,memory,put
from research.sptm_startup_memory.boot_layout_words import WORDS as LAYOUT_WORDS
from research.sptm_startup_memory.unmap_words import WORDS as UNMAP_WORDS
from research.sptm.startup_words import WORDS as STARTUP_WORDS
B=image.B;ENTRY=B+0x88770;BOUNDARY=B+0x88f14;RETURN=0x110000
PHYS=0x3000000000;SIZE=0x400000;FIRST=PHYS+0x180000;SP=0xc107f00
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Service=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('service',Service)]
class Result(C.Structure):_fields_=[('physical',U),('stop_pc',U)]

def bind(k=None):
 im=image.files(k)['sptm'];w,d,receipt=allocate.bind(k);cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM)
 closures=[(LAYOUT_WORDS,0x88770,0x89d2c),(UNMAP_WORDS,0x87a74,0x87b68),(STARTUP_WORDS,0x8c08c,0x8c154)]
 bound=[]
 for words,lo,hi in closures:
  for off,(expected,text)in words.items():
   if not lo<=off<hi:continue
   raw,proof=im.read(B+off,4);assert int.from_bytes(raw,'little')==expected,hex(off)
   ins=next(cs.disasm(raw,B+off));w[B+off]=raw;d[B+off]=(ins.mnemonic,ins.op_str)
  bound.append(dict(start=B+lo,end=B+hi,file_backed=True,existing_word_inventory_checked=True))
 receipt.update(entry=ENTRY,boundary=BOUNDARY,additional_ranges=bound,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())]);return w,d,receipt

def abi(c):
 x=[0x33440000+j for j in range(31)];x[:4]=[B,PHYS,FIRST,SIZE];x[30]=RETURN
 return dict(entry=ENTRY,stop_pc=BOUNDARY,registers=x,sp=SP,initial_q=bytes(512).hex(),initial_nzcv=0x20000000)

def fixture(k=None):
 im=image.files(k)['sptm'];c=dict(name='software-pre-MMU-layout-to-root',blocks=[],private_ranges=[[SP-0x8000,SP]],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,old_LAB_state_imported=False,successful_callee_services=0,
  semantic_scope='existing boot_layout_prefix data algorithm only; ordered accesses and complete CPU are not C outputs',
  software_ABI=dict(virtBase=B,physBase=PHYS,first_available=FIRST,memSize=SIZE,entry_phase_flags=3,
   note='fresh component arguments, descriptor inventory, BootKC-rs workspace and raw backing; no earlier native loader handoff claimed'))
 c.update(abi(c));sources=c.setdefault('input_sources',[])
 def add(a,raw,role,proof=None):admit(c,a,raw);sources.append(dict(address=a,bytes=len(raw),role=role,source=proof))
 def source(a,n,role):raw,proof=im.read(a,n);add(a,raw,role,proof)
 # Entry phase bits0/1 are explicit function preconditions, not layout output.
 add(B+0xa53f8,struct.pack('<Q',3),'explicit software entry-phase flags bits0/1; MMU bit8 remains clear')
 # Raw output carriers are deliberately nonzero before their actual writers.
 for a,n in [(B+0x59200,0x78),(B+0x593e0,4),(B+0x594c8,0x20),(B+0x5bb30,0x20),
  (B+0xa5408,8),(B+0xa5e20,8),(B+0xa5e30,8),(B+0xa7e38,4),(B+0xa7e40,0x1fd0),
  (B+0x9c030,0x8e80),(B+0x20000,0x14000),(B+0x180000,0x2c000),(SP-0x8000,0x8000)]:
  add(a,b'\xa5'*n,'uninitialized software backing; globals/page bytes are written by the target/data C')
 # This read-before-write static starts at zero in the original BSS.
 a=B+0xa5e28
 for va,vs,off,fs,name in im.segments:
  if va<=a and a+8<=va+vs:
   raw=bytes(im.raw[off+a-va:off+a-va+min(8,max(0,va+fs-a))]).ljust(8,b'\0');assert not any(raw)
   add(a,raw,'actual cold isolated-group cursor',dict(file=str(im.path),segment=name,zerofill=a>=va+fs));break
 else:raise KeyError(hex(a))
 # Initial descriptor assigned-VA bytes are poison;88770 produces those fields.
 descriptors=[dict(name='PHYS_SLIDE',pointer=B+0x6a6a,kind=11,physical=PHYS,pages=64,flags=0),
  dict(name='BootKC-rs',pointer=B+0x677f,kind=2,physical=PHYS+0x100000,pages=16,flags=0),
  dict(name='AVAILABLE',pointer=B+0x6a60,kind=0,physical=FIRST,pages=(SIZE-(FIRST-PHYS))>>14,flags=0)]
 add(B+0xa5410,struct.pack('<I',len(descriptors)),'raw input descriptor count; producer883D4 is a separate upstream scope')
 table=bytearray(b'\xa5'*(40*len(descriptors)))
 for j,row in enumerate(descriptors):
  p=j*40;struct.pack_into('<Q',table,p,row['pointer']);table[p+8]=row['kind'];struct.pack_into('<Q',table,p+16,row['physical']);struct.pack_into('<I',table,p+32,row['pages']);table[p+36]=row['flags'];source(row['pointer'],16,'original immutable descriptor label')
 add(B+0xa5418,bytes(table),'explicit raw40-byte descriptor input inventory; no assigned VA outputs')
 # Only the two workspace inputs are supplied inside the raw output block.
 put(c,B+0x59250,B+0x104000,8);put(c,B+0x59218,B+0x140000,8)
 sources.append(dict(address=B+0x59250,bytes=8,role='explicit BootKC-rs workspace start+4000 input'))
 sources.append(dict(address=B+0x59218,bytes=8,role='explicit BootKC-rs workspace end input'))
 c['descriptors']=descriptors;return c

def products(c):
 cells=memory(c['blocks']);integer=lambda a,n=8:int.from_bytes(bytes(cells[a+j]for j in range(n)),'little')
 fields={hex(off):integer(B+off,n)for off,n in [(0xa53f8,8),(0xa5408,8),(0xa5e20,8),(0xa5e30,8),
  (0x59200,4),(0x59204,4),(0x59208,4),(0x5920c,4),(0x59210,4),(0x59214,4),(0x593e0,4),
  (0x594d0,8),(0x594d8,8),(0x594e0,8),(0x5bb30,8),(0x5bb38,8),(0x59258,8),(0x59260,8),(0x59268,8),(0x59270,8)]}
 root=fields['0x5bb30'];metadata=fields['0x594e0'];index=(root-PHYS)>>14
 return dict(globals=fields,root_pa=root,root_metadata_address=metadata+index*16,root_metadata=bytes(cells[metadata+index*16+j]for j in range(16)).hex(),descriptors=[dict(assigned_VA=integer(B+0xa5418+j*40+24),**row)for j,row in enumerate(c['descriptors'])])

def reference(lib,c):
 cells=memory(c['blocks']);strict=[];calls=[];reads=writes=0
 @Read
 def read(_,a,out,n):
  nonlocal reads
  if any(a+j not in cells for j in range(n)):strict.append(dict(kind='read',address=a,bytes=n));return -1
  C.memmove(out,bytes(cells[a+j]for j in range(n)),n);reads+=1;return 0
 @Write
 def write(_,a,source,n):
  nonlocal writes
  if any(a+j not in cells for j in range(n)):strict.append(dict(kind='write',address=a,bytes=n));return -1
  cells.update(enumerate(C.string_at(source,n),a));writes+=1;return 0
 @Service
 def service(_,pc,a0,a1,out):calls.append(dict(target=pc,arguments=[a0,a1]));return 1
 services=Services(None,read,write,service);r=Result();status=lib.sptm_boot_layout_prefix(C.byref(services),B,*c['registers'][:4],C.byref(r))
 return dict(status=status,stop=r.stop_pc,physical=r.physical,strict=strict,calls=calls,bulk_reads=reads,bulk_writes=writes,semantic_scope=c['semantic_scope'],
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-layout-reuse'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real pre-MMU88770 consumes explicit raw descriptor/workspace ABI and produces pool/metadata/root state before88F14, matching the existing independent boot_layout.c+allocator.c data algorithm',expected='root PA and metadata, pools and all applicable supplied RAM are produced independently from the same raw input; MMU bit8 stays clear',reject='any missing backing/dependency or applicable RAM/product difference; any imported oldLAB state or successful callee service',scope='88770 to88F14 only; data algorithm comparison, no C ordered-PC-access or completeCPU equivalence claim'))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'input.json.gz'
 if not ip.exists():compressed(ip,fixture(a.firmware))
 c=load(ip);tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,original(c,w,d))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';units=[HERE.parent/'sptm_startup_memory'/name for name in ('boot_layout.c','allocator.c')]
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in units],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(Services),U,U,U,U,U,C.POINTER(Result)]
 cp=co/'C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);tm,gm=memory(t['blocks']),memory(g['blocks']);private=lambda address:any(lo<=address<hi for lo,hi in c['private_ranges'])
 differences=[hex(address)for address in tm if not private(address)and tm[address]!=gm[address]];target_products=products(dict(c,blocks=t['blocks']));C_products=products(dict(c,blocks=g['blocks']))
 errors=[]
 if t['status']or t['stop']!=BOUNDARY:errors.append('original strict/dependency')
 if g['status']or g['stop']!=BOUNDARY or g['strict']or g['calls']:errors.append('C strict/dependency')
 if differences:errors.append('applicable RAM')
 if target_products!=C_products:errors.append('products')
 # Keep exact original execution evidence, without attributing this CPU/PC
 # interface to the deliberately reused data-only C API.
 evidence=dict(status='FAIL'if errors else'PASS_SPTM_BOOT_LAYOUT_DATA_REUSE',errors=errors,new_original_words=t['instructions'],original_stop=hex(t['stop']),original_strict=t['strict'],C_status=g['status'],C_stop=hex(g['stop']),C_strict=g['strict'],RAM_differences=differences[:40],applicable_RAM_bytes=sum(not private(address)for address in tm),private_ranges=c['private_ranges'],target_products=target_products,C_products=C_products,successful_callee_services=0,old_LAB_state_imported=False,old_passed_scopes_reexecuted=0,ordered_PC_access_equivalence_claimed=False,full_CPU_equivalence_claimed=False)
 save(co/'checks.json',evidence)
 if not errors:save(out/'checks.json',evidence)
 print(dict(status=evidence['status'],new_original_words=t['instructions'],errors=errors,root_PA=hex(target_products['root_pa'])));assert not errors,errors
if __name__=='__main__':main()
