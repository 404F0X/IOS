"""Fresh same-Bus88F14 mapping, real tables and region merge, explicit barriers."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import sptm_boot_layout_reuse_check as prefix
import sptm_boot_tables_check as tables
import sptm_boot_barriers as barriers
from pmap_boot_data_check import admit
from early_map_inventory_check import replay_read_proof
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory
from research.sptm_startup_memory.boot_layout_words import WORDS as LAYOUT_WORDS
HERE=Path(__file__).resolve().parent;B=prefix.B;ENTRY=B+0x88f14;BOUNDARY=B+0x890a4
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions reserve_calls commit_calls region_count comparisons phase_flags'.split()]+[('status',C.c_uint),('returned',C.c_uint),('semantic_sort',C.c_uint)]

def bind(k=None):
 import sptm_boot_regions_check as regions
 im=prefix.image.files(k)['sptm'];w,d,source=tables.bind(k);nw,nd,receipt=regions.bind(k);w.update(nw);d.update(nd);cs=prefix.vr.Cs(prefix.vr.CS_ARCH_ARM64,prefix.vr.CS_MODE_ARM)
 for off,(expected,text)in LAYOUT_WORDS.items():
  if 0x88f14<=off<0x890a4:
   raw,proof=im.read(B+off,4);assert int.from_bytes(raw,'little')==expected,hex(off);ins=next(cs.disasm(raw,B+off));w[B+off]=raw;d[B+off]=(ins.mnemonic,ins.op_str)
 source.update(mapping_range=[ENTRY,BOUNDARY],region_source=receipt,words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())]);return w,d,source

def declare_inputs(k,c):
 """Add immutable bytes and absent raw carriers; never install produced state."""
 import sptm_boot_regions_check as regions
 tables.permissions.declare_inputs(k,c);im=prefix.image.files(k)['sptm'];sources=c.setdefault('mapping_input_sources',[])
 # Descriptor kinds and the real prefix/reserve allocation kinds are consumed
 # by selector16. Root kind8 is inside the first physical descriptor too.
 for kind in sorted(set([0,2,8,9,11]+[row['kind']for row in c.get('descriptors',[])])):
  a=B+0x5bb57+kind*0x38;raw,proof=im.read(a,1);admit(c,a,raw);sources.append(dict(address=a,bytes=1,kind=kind,source=proof,role='actual immutable metadata-kind attribute'))
 a=B+0x1ac000;n=0x8000;admit(c,a,b'\xa5'*n,raw=True);sources.append(dict(address=a,bytes=n,role='explicit two next pool2 pages, raw absent backing; no PTE/root contents'))
 for a,n in [(B+0xa5a58,4),(B+0xa5a60,24*len(c.get('descriptors',[0]*3))+16)]:
  admit(c,a,b'\xa5'*n,raw=True);sources.append(dict(address=a,bytes=n,role='raw region count/rows output carrier and16B trailing storage; no completed row'))
 regions.declare_inputs(k,c)
 return c

def abi(c,*,frame=None):
 if frame is not None:
  assert frame['pc']==ENTRY
  return dict(entry=ENTRY,stop_pc=BOUNDARY,registers=list(frame['x']),sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 # Typed bridge from the reused data-only prefix: only these three live
 # registers are consumed before their real writers in the new block. The
 # prologue's private FP/stack convention is explicit, not copied target RAM.
 x=[0x55660000+j for j in range(31)];x[26]=B+0xa5418;x[27]=B+0xa5000;x[29]=c['sp']-0x10;x[30]=c['registers'][30]
 return dict(entry=ENTRY,stop_pc=BOUNDARY,registers=x,sp=c['sp']-0xb0,initial_q=c.get('initial_q',bytes(512).hex()),initial_nzcv=0x20000000)

def prepare(k=None,parent=Path('../../sptm-boot-layout-reuse'),out=None):
 """Reuse every old ordered read and CPU entry; execute no prefix words."""
 parent=Path(parent);raw=load(parent/'input.json.gz');old=load(parent/'target.json.gz');declare_inputs(k,raw)
 assert all(raw[key]==old['initial_frame'][{'registers':'x','initial_q':'q','sp':'sp'}[key]]for key in('registers','sp','initial_q'))
 assert raw['initial_nzcv']==old['initial_frame']['nzcv']<<28 and raw['entry']==old['initial_frame']['pc']
 raw['barrier_domain']=copy.deepcopy(barriers.PROFILE);post=copy.deepcopy(raw);proof=replay_read_proof(post,old['accesses']);post.update(name='prefix-own-root-to-mapping',**abi(post,frame=old['frame']))
 receipt=dict(original_words_reused=old['instructions'],original_words_reexecuted=0,CPU_entry_equal=True,all_ordered_reads_equal=True,ordered_accesses=len(proof),reads=sum(row[0]=='r'for row in proof),writes=sum(row[0]=='w'for row in proof),prefix_boundary=old['frame']['pc'],added_bytes='immutable kind/geometry plus absent raw pool/region carriers only')
 if out is not None:
  out=Path(out);out.mkdir(parents=True,exist_ok=True)
  if not(out/'raw-input.json.gz').exists():compressed(out/'raw-input.json.gz',raw)
  if not(out/'input.json.gz').exists():compressed(out/'input.json.gz',post)
  if not(out/'prefix-read-proof.json').exists():save(out/'prefix-read-proof.json',receipt)
 return raw,post,old

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[];domain=barriers.SerialDomain(c)
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  raw=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(raw,'little');accesses.append(['r',pc,a,n,raw.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  raw=(v&((1<<(8*n))-1)).to_bytes(n,'little');cells.update(enumerate(raw,a));accesses.append(['w',pc,a,n,raw.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  ev=domain.event(pc,word,accesses)if kind==11 else dict(kind=kind,pc=pc,operand=word,known=False);events.append(ev)
  if not ev['known']:strict.append([3,pc,word,0]);return 0
  out[0]=0;return 1
 @Invoke
 def invoke(_,p,out):calls.append(prefix.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action);r=Result();lib.vm_sptm_boot_mapping_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c.get('stop_pc',BOUNDARY),7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=prefix.vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def build(out):
 """Build the real mapping/table/region and reused prefix algorithms, -Werror."""
 out=Path(out);out.mkdir(parents=True,exist_ok=True);so=out/'reference.so'
 units=[HERE/n for n in('sptm_boot_mapping.c','sptm_boot_tables.c','sptm_boot_allocate.c','sptm_page_permissions.c','sptm_boot_regions.c','sptm_io_sort.c')]+[HERE.parent/'sptm_startup_memory'/n for n in('boot_layout.c','allocator.c')]
 proc=subprocess.run(['gcc','-std=c11','-O2','-fno-strict-aliasing','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(p)for p in units],'-o',str(so)],capture_output=True,text=True);(out/'build.log').write_text(proc.stdout+proc.stderr);assert not proc.returncode,proc.stderr
 lib=C.CDLL(str(so.resolve()));lib.sptm_boot_layout_prefix.argtypes=[C.POINTER(prefix.Services),U,U,U,U,U,C.POINTER(prefix.Result)];lib.vm_sptm_boot_mapping_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 return lib

def products(c):
 """Decode saved outputs for consumers; this function supplies no inputs."""
 cells=memory(c['blocks']);rd=lambda a,n=8:int.from_bytes(bytes(cells[a+j]for j in range(n)),'little')
 root=rd(B+0x5bb30);physical=rd(B+0x5bb40);virtual=rd(B+0x59220);meta=rd(B+0x594e0);count=rd(B+0xa5a58,4);rows=[]
 for i in range(count):
  a=B+0xa5a60+24*i;rows.append(dict(physical=rd(a),virtual=rd(a+8),pages=rd(a+16,4),padding=bytes(cells[a+20+j]for j in range(4)).hex()))
 paths=[]
 for label,va in [('first_descriptor',rd(B+0xa5430)),('protected_first',rd(B+0xa5e20))]:
  table=root;nodes=[]
  for level in range(1,4):
   geometry=B+0xfc80+level*0x38;slot=table-physical+virtual+((va&rd(geometry+0x18))>>(rd(geometry+0x10)&63))*8;pte=rd(slot);m=meta+((table-physical)>>14)*16
   nodes.append(dict(level=level,table_pa=table,slot=slot,pte=pte,metadata_address=m,metadata_halfword_8=rd(m+8,2),metadata_halfword_6=rd(m+6,2),kind=rd(m+2,1)))
   if level<3:table=pte&0xfffffffff000
  paths.append(dict(label=label,VA=va,nodes=nodes))
 return dict(root_pa=root,metadata=meta,phase_flags=rd(B+0xa53f8),pool_used={str(pool):rd(B+off,4)for pool,off in [(0,0x5920c),(1,0x59214),(2,0x59204)]},region_count=count,regions=rows,paths=paths)

def compare(c,t,g,out):
 r=g['result'];private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])
 semantic=lambda pc:pc==0 or B+0x6d014<=pc<B+0x6dc28 or B+0x88750<=pc<B+0x88770
 def beats(rows):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in rows if not private(a)and not semantic(pc)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);errors=[];difference={}
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public accesses');difference=dict(index=j,original=ta[max(0,j-2):j+10],C=ga[max(0,j-2):j+10],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if t['pending']or r['pending']['target']or g['calls']:errors.append('callee dependency')
 if not t['status']and(r['returned']or t['stop']!=BOUNDARY):errors.append('internal boundary')
 if r['comparisons']!=sum(pc==B+0x88750 for pc in t['trace']):errors.append('comparator count')
 save(out/'difference.json',dict(errors=errors,accesses=difference,RAM=ram[:40],original_strict=t['strict'],C_strict=g['strict'],C_result=r,original_events=t['architecture_events'],C_events=g['architecture_events']))
 return dict(status='FAIL'if errors else'PASS_SPTM_BOOT_MAPPING',errors=errors,new_original_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],result=r,barriers=t['architecture_events'],semantic_sort=bool(r['semantic_sort']),sort_PCs_excluded_from_ordered_comparison=True,void_region_return_register_not_compared=True,successful_callee_services=0,full_CPU_equivalence_claimed=False,hardware_completion_imported=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--parent',type=Path,default=Path('../../sptm-boot-layout-reuse'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-mapping'));p.add_argument('--prepare-only',action='store_true');p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='same-Bus prefix root/pools/metadata permit real88F14 descriptor/protected reserve loops, selector16 leaf commit,88618 merge and software phasebit8 publication',expected='2528 reserve calls,3 commits, real region rows and890A4 internal boundary; serialized Normal-RAM DMB/ISB events derive from this execution, with zero successful services',reject='any ordered public8B-beat/RAM/strict/architecture/boundary difference, imported target RAM intoC, old prefix reexecution or hidden hardware completion',prefix_semantics='existing data algorithm;40505 saved words reused by CPU-entry/all-read proof',sort_semantics='explicit pc0 qsort algorithm boundary; no instruction/CPU claim for sort'))
 raw,post,old=prepare(a.firmware,a.parent,out)
 if a.prepare_only:print(dict(prepared=True,reused_words=old['instructions'],entry=hex(post['entry']),boundary=hex(BOUNDARY)));return
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 tp=out/'target.json.gz'
 if not tp.exists():compressed(tp,barriers.original(post,w,d))
 t=load(tp)
 if a.targets_only:print(dict(words=t['instructions'],stop=hex(t['stop']),strict=t['strict']));return
 co=out/a.reference_name;co.mkdir(exist_ok=True)
 if not(co/'source.c').exists():(co/'source.c').write_bytes((HERE/'sptm_boot_mapping.c').read_bytes())
 lib=build(co);pp=co/'prefix-C-result.json.gz'
 if not pp.exists():compressed(pp,prefix.reference(lib,raw))
 own_prefix=load(pp);assert not own_prefix['status']and own_prefix['stop']==ENTRY and not own_prefix['strict']and not own_prefix['calls'];private=lambda a:any(lo<=a<hi for lo,hi in raw['private_ranges']);om,tm=memory(own_prefix['blocks']),memory(post['blocks']);assert all(private(a)or om[a]==v for a,v in tm.items())
 own=copy.deepcopy(raw);own['blocks']=own_prefix['blocks'];own.update(abi(raw));cp=co/'C-result.json.gz'
 if not cp.exists():compressed(cp,reference(lib,own))
 g=load(cp);checks=compare(post,t,g,co);checks.update(reused_original_words=old['instructions'],old_original_words_reexecuted=0,prefix_C_from_earliest_raw=True,prefix_public_RAM_equal=True)
 save(co/'checks.json',checks)
 if not checks['errors']:save(out/'checks.json',checks)
 print(dict(status=checks['status'],new_original_words=t['instructions'],reused_words=old['instructions'],errors=checks['errors'],stop=checks['stop'],result=checks['result']));assert not checks['errors'],checks['errors']
if __name__=='__main__':main()
