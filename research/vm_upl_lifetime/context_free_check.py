"""Resume the retained typed-free callee; new finite metadata inputs only."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess,sys,inspect,struct
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'ane_ap_notify'))
from driver_shared_resource import B,KC,original
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
from mmu_runtime_callbacks_check import load,save
from mmu_runtime_device_mapper_check import U,Read,Write,Action,Bus,compressed
from mmu_runtime_device_chain_check import plain
from mmu_runtime_environment_check import Call,Invoke
ENTRY=B+0x808d6a0;VIEW=B+0x7ad7d60;ZBASE=B+0xab60f40;SEC=B+0x79d69a8
META,STATS,STATS2,CACHE,SLOTS,SLOTS2,CPU,BUF=[B+x for x in(0x15900000,0x15910000,0x15910100,0x15920000,0x15930000,0x15930100,0x15940000,0x15950000)]
THREAD=B+0x15800000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions view pointer zone stats size metadata thread cache'.split()]+[
  ('status',C.c_uint),('returned',C.c_uint),('reached_boundary',C.c_uint)]
class Callee(C.Structure):
 _fields_=[(n,U)for n in'value stop missing width daif'.split()]+[('status',C.c_uint),('returned',C.c_uint)]
class Bridge(C.Structure):
 _fields_=[('bus',C.POINTER(Bus)),('next',Invoke),('opaque',C.c_void_p),('result',C.POINTER(Result))]+[(n,U)for n in'reads writes actions calls'.split()]
def memory(blocks):return{p['address']+j:v for p in blocks for j,v in enumerate(bytes.fromhex(p['data']))}
def put(c,a,n,v):
 p=next(p for p in c['blocks']if p['address']<=a and a+n<=p['address']+len(bytes.fromhex(p['data'])))
 d=bytearray.fromhex(p['data']);o=a-p['address'];d[o:o+n]=(v&((1<<(8*n))-1)).to_bytes(n,'little');p['data']=d.hex()
def add(c,a,n,value=0):c['blocks'].append(dict(address=a,data=value.to_bytes(n,'little').hex()))
def cases(parent):
 t=load(parent/'context-range-error-through-cleanup-target.json.gz');f=t['frame'];assert f['pc']==ENTRY
 base=dict(name='actual-cleanup-free-view-missing',entry=ENTRY,registers=list(f['x']),sp=f['sp'],
  initial_nzcv=f['nzcv']<<28,initial_q=f['q'],blocks=copy.deepcopy(t['blocks']),architecture={},
  boundaries=[f['x'][30],B+0x7fc0c48],opaque_return_pac=True,mode='bridge',call=t['pending'][-1],
  source=['actual retained cleanup callee Frame (not fetch-before-BL), allocator/view still absent',
   'existing explicit opaque PACIBSP/AUTIBSP/RETAB caller-return ABI'],new_inputs=[])
 rows=[base]
 def fresh(name,template=base):
  c=copy.deepcopy(template);c.update(name=name,mode='function');rows.append(c);return c
 c=fresh('explicit-null-pointer-returns-without-view');c['registers'][1]=0;c['new_inputs']=['separate NULL-pointer function ABI, not the allocated-context outcome']
 zone=ZBASE+100*0xc0
 c=fresh('explicit-view-zone-missing-security');add(c,VIEW,8,zone);c['new_inputs']=['explicit view primary zone field only, no live zone claim']
 c=fresh('explicit-security-missing-metadata-root',c);add(c,SEC+100*4,4,0x100);c['new_inputs'].append('explicit primary-zone security field')
 c=fresh('explicit-metadata-root-missing-slab-header',c);add(c,B+0x79d3b18,8,META);c['new_inputs'].append('explicit sparse slab metadata root, header absent')
 c=fresh('explicit-owner-mismatch-missing-signature-field',c);add(c,META+((c['registers'][1]>>14)&0xffffffff)*16,2,103)
 c['new_inputs'].append('explicit different-owner slab index103; signature view remains absent')
 c=fresh('explicit-invalid-primary-zone-real-panic',rows[2]);put(c,VIEW,8,ZBASE-8)
 def full(name,size=16,ptr=BUF,metaid=100,signature=None,security=0x100):
  c=fresh(name);c['registers'][1]=ptr;c['architecture']={'tpidr_el1':THREAD}
  c['new_inputs']=['new independent coherent finite element/zone/security/slab/cache/stats/CPU inventory ABI',
   'no native allocation history; existing parent bytes retained; no foreign RAM',
   'explicit software TPIDR from same postallocator thread profile, preemption depth3']
  if ptr==BUF:add(c,BUF,max(size,16),int.from_bytes(bytes([0xa5])*max(size,16),'little'))
  add(c,VIEW,0x40);put(c,VIEW,8,zone);put(c,VIEW+8,8,STATS);put(c,VIEW+0x30,8,ZBASE+metaid*0xc0);put(c,VIEW+0x38,8,ZBASE+4*0xc0)
  def zone_material(z,stats):
   add(c,z,0xc0);put(c,z,8,z);put(c,z+8,8,stats);put(c,z+0x30,4,1);put(c,z+0x34,2,size);put(c,z+0x36,2,0);put(c,z+0x40,8,CACHE)
  zone_material(zone,STATS)
  if metaid!=100:zone_material(ZBASE+metaid*0xc0,STATS2)
  add(c,SEC+100*4,4,security)
  if metaid!=100:add(c,SEC+metaid*4,4,((7 if signature=='equal'else 9)<<16)|0x100)
  if signature is not None:add(c,SEC+4*4,4,7<<16)
  add(c,B+0x79d3b18,8,META);add(c,META+((ptr>>14)&0xffffffff)*16,2,metaid)
  add(c,B+0x79d3ab0,8,ptr&~0x3fff);add(c,B+0x79d3ab8,8,(ptr&~0x3fff)+0x4000)
  add(c,STATS,16);put(c,STATS+8,8,0x1234567800000100);add(c,STATS2,16);put(c,STATS2+8,8,0xabcdef1200000200)
  add(c,CACHE,0x20);put(c,CACHE+8,8,SLOTS2);put(c,CACHE+0x10,8,SLOTS)
  add(c,SLOTS,0x40);add(c,SLOTS2,0x40);add(c,CPU,0x48);add(c,B+0x79d67b8,2,8)
  put(c,THREAD+0x1a0,8,CPU);put(c,THREAD+0x1a8,4,3)
  return c
 full('explicit-real-context-clear-stops-before-unknown-DC-ZVA',size=0x208,ptr=base['registers'][1])
 full('finite-direct-zone-small-element-released')
 full('finite-data-heap-zone-small-element-released',security=0x200)
 full('finite-signature-equivalent-zone-released',metaid=103,signature='equal')
 full('finite-shared-zone-fallback-released',metaid=103,signature='different')
 c=full('finite-magazine-swap-then-real-release');put(c,CACHE+6,2,8)
 c=full('finite-full-magazines-real-replenish-pending');put(c,CACHE+4,2,8);put(c,CACHE+6,2,8)
 c=full('finite-no-cache-real-item-release-pending');put(c,zone+0x40,8,0)
 c=full('finite-release-retains-native-TPIDR-missing');c['architecture']={}
 c=full('finite-preemption-zero-tests-AST-pending');put(c,THREAD+0x1a8,4,0);put(c,CPU+0x44,1,4)
 return rows
def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];errors=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if(kind,pc,word)!=(8,B+0x8088418,0xd538d088):errors.append([kind,pc,word]);return 0
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Invoke
 def invoke(_,ptr,out):
  q=ptr.contents;calls.append(plain(q));r=out.contents;r.status=4;r.stop=q.target;r.missing=q.target;r.returned=0
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result();bridge_info=None
 if c['mode']=='bridge':
  v=c['call'];call=Call();call.pc=v['pc'];call.target=v['target'];call.return_pc=v['return_pc'];call.defined_argument_mask=3
  for j,a in enumerate(v['arguments']):call.arguments[j]=a
  bridge=Bridge(C.pointer(bus),invoke,None,C.pointer(r),0,0,0,0);out=Callee()
  lib.upl_context_free_invoke(C.byref(bridge),C.byref(call),C.byref(out));status=out.status;bridge_info=dict(callee=plain(out),calls=bridge.calls,reads=bridge.reads,writes=bridge.writes,actions=bridge.actions)
 else:status=lib.upl_context_free_reference(C.byref(bus),c['entry'],(U*4)(*c['registers'][:4]),c['registers'][30],invoke,None,C.byref(r))
 return dict(status=status,result=plain(r),accesses=accesses,strict=strict,architecture_events=events,calls=calls,errors=errors,bridge=bridge_info,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--parent',type=Path,default=Path('../../upl-abort-context/cleanup'))
 p.add_argument('--output',type=Path,default=Path('../../upl-context-free'));p.add_argument('--targets-only',action='store_true')
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--reference-name',default='C');a=p.parse_args()
 a.output.mkdir(exist_ok=True,parents=True);k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 windows=[(0x808d6a0,0x808d800),(0x808838c,0x8088518),(0x7fc0c00,0x7fc0c80),(0x7fc0cfc,0x7fc0d28)]
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];words[pc]=raw;i=next(cs.disasm(raw,pc));decoded[pc]=(i.mnemonic,i.op_str)
 if not(a.output/'experiment.json').exists():
  save(a.output/'experiment.json',dict(hypothesis='actual retained free call is typed internal, native first view remains unknown; explicit finite metadata may route zeroing and real magazine release without success services',
   expected='new-original/C ordered nonprivate accesses, complete retained RAM/caller stack, real pending ABI match',old_prefix_replayed=0,foreign_RAM=0,
   origin='context_free.md before execution',native_inventory_or_CPU_added=False))
  save(a.output/'source.json',dict(kernel=str(a.kernel),parent=str(a.parent/'context-range-error-through-cleanup-target.json.gz'),
   entry_frame='parent.frame, actual callee, not strict_before_frame',typed_function=k.function(ENTRY,'com.apple.kernel'),
   family='kfree_type_impl_internal; KALLOC_TYPE_DEFINE dw_ctx_zone -> overloaded zfree',public_source='vm_pageout.c:5670,5706; zalloc.h zfree overload; zalloc.c:6048,6239,6348',
   reused_release_algorithm='research/vm_upl_lifetime/readable.c:53 small_zone_free_projection; PC-aware strict adapter, no old fixture import',
   windows=windows,words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
   DC_ZVA='explicit strict boundary7FC0C48; not executed or NOPed',private_scratch='incoming SP-40..SP only; caller saved stack remains compared'))
 if not(a.output/'inputs.json.gz').exists():compressed(a.output/'inputs.json.gz',cases(a.parent))
 inputs=load(a.output/'inputs.json.gz')
 for c in inputs:
  path=a.output/(c['name']+'-target.json.gz')
  if not path.exists():
   raw=dict(c,blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in c['blocks']]);compressed(path,original(raw,words,decoded))
 if a.targets_only:
  print([(c['name'],load(a.output/(c['name']+'-target.json.gz'))['instructions'],hex(load(a.output/(c['name']+'-target.json.gz'))['stop']))for c in inputs]);return
 out=a.output/a.reference_name;out.mkdir(exist_ok=True);so=out/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('context_free.c')),'-o',str(so)],capture_output=True,text=True)
 (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.upl_context_free_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.upl_context_free_invoke.argtypes=[C.c_void_p,C.POINTER(Call),C.POINTER(Callee)];rows=[]
 for c in inputs:
  path=out/(c['name']+'-C.json.gz')
  if not path.exists():compressed(path,reference(lib,c))
  g=load(path);t=load(a.output/(c['name']+'-target.json.gz'));r=g['result'];private=lambda a:c['sp']-0x40<=a<c['sp']
  actual=[z for z in g['accesses']if not private(z[2])];expected=[z for z in t['accesses']if not private(z[2])];diff={}
  if actual!=expected:
   j=next((j for j,(x,y)in enumerate(zip(actual,expected))if x!=y),min(len(actual),len(expected)))
   diff=dict(index=j,C=actual[max(0,j-2):j+4],original=expected[max(0,j-2):j+4],C_count=len(actual),original_count=len(expected))
  gm,tm=memory(g['blocks']),memory(t['blocks']);ramdiff=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
  save(out/(c['name']+'-comparison.json'),dict(access_difference=diff,RAM_difference=ramdiff[:16],C_result=r,original_stop=hex(t['stop'])))
  assert not g['errors'],g['errors'];assert not diff,(c['name'],diff);assert not ramdiff,(c['name'],'RAM',ramdiff[:16]);assert r['stop']==t['stop'],(c['name'],'stop',r,hex(t['stop']))
  if r['returned']:assert g['status']==0 and t['status']==4 and t['frame']['sp']==c['sp']
  else:
   observed=[g['status'],r['stop'],r['missing'],r['width']]
   assert observed==t['strict'][-1],(c['name'],'strict',observed,t['strict'])
  if r['pending']['target']:
   p=r['pending'];q=t['pending'][-1];original_callpc=q['pc']
   if original_callpc!=p['pc']:
    last=t['trace'][-1];word=int.from_bytes(words[last],'little');imm=word&0x3ffffff
    if imm&(1<<25):imm-=1<<26
    assert last==p['pc']and word&0xfc000000==0x14000000 and(last+imm*4)&((1<<64)-1)==p['target']
    original_callpc=last
    save(out/(c['name']+'-tailcall-receipt.json'),dict(retired_tailcall=hex(last),word=words[last].hex(),
     target=hex(p['target']),return_pc=hex(q['return_pc']),generic_fetch_report_pc=hex(q['pc']),
     reason='generic fetch hook labels LR-4 as callsite; actual last retired B is the tailcall',guest_reexecuted=False))
   assert(p['pc'],p['target'],p['return_pc'])==(original_callpc,q['target'],q['return_pc'])
   for j in range(8):
    if p['defined_argument_mask']&(1<<j):assert p['arguments'][j]==t['frame']['x'][j],(c['name'],'defined callee arg',j)
  assert g['architecture_events']==t['architecture_events']and not t['events']and not t['Device']
  if c['mode']=='bridge':assert g['bridge']['calls']==1 and g['bridge']['callee']['stop']==r['stop']
  rows.append(dict(name=c['name'],status='PASS',original_words=t['instructions'],retired_words=t['instructions']-(t['status']in(1,2,3)),
   nonprivate_reads=sum(z[0]=='r'for z in actual),nonprivate_writes=sum(z[0]=='w'for z in actual),RAM_bytes=sum(not private(a)for a in gm),
   stop=hex(r['stop']),missing=hex(r['missing']),zone=hex(r['zone']),stats=hex(r['stats']),size=r['size'],
   returned=bool(r['returned']),pending=hex(r['pending']['target']),reached_boundary=bool(r['reached_boundary']),bridge=c['mode']=='bridge'))
 checks=dict(status='PASS_UPL_CONTEXT_TYPED_FREE',cases=len(rows),new_original_words=sum(r['original_words']for r in rows),
  new_retired_words=sum(r['retired_words']for r in rows),rows=rows,old_abort_prefix_replayed=0,successful_free_services=0,
  native_slab_zone_CPU_provided=False,foreign_RAM_imported=0)
 save(a.output/'checks.json',checks);print(checks)
Zva=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,U,U,U)
class CPUProfile(C.Structure):
 _fields_=[('dczid_el0',U),('el1_allowed',C.c_uint),('zva',Zva),('opaque',C.c_void_p)]
class CleanupResult(C.Structure):
 _fields_=[('release',Result),('registers',U*31)]+[(n,U)for n in'valid_registers sp value stop missing width'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def zva_original(c,words,decoded,*,end=None):
 """Reuse the executor, execute real Unicorn DC, normalize its byte probes.

 The MMU ZVA component already defines atomic preflight followed by unique
 zero-byte writes per architectural block. This local adapter adds that same
 receipt contract; it does not replace DC or change the shared executor.
 """
 from mmu_runtime_zva import geometry
 text=inspect.getsource(original)
 text=text.replace('    def mapped(a,n):','    zva_seen=set()\n    profile=c[\'cpu_profile\'];block=geometry(profile)\n    assert machine.cpr_read(3,3,0,0,7)==profile[\'dczid_el0\']\n    assert machine.reg_read(ar.UC_ARM64_REG_PSTATE)>>2&3==1\n    def mapped(a,n):')
 marker="        elif op=='mrs':"
 assert marker in text
 text=text.replace(marker,"""        elif op=='dc':
            assert word==0xd50b7423
            operand=machine.reg_read(ar.UC_ARM64_REG_X3);aligned=operand&~(block-1)
            zva_seen.clear()
            if any(aligned+j not in memory for j in range(block)):halt(pc,2,aligned,block);return
            architecture.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=block))
            # No PC advance: Unicorn executes this actual DC ZVA instruction.
"""+marker)
 marker="        data=(value&((1<<(n*8))-1)).to_bytes(n,'little');memory.update((a+j,b)for j,b in enumerate(data));accesses.append(['w',pc,a,n,data.hex()])"
 assert marker in text
 text=text.replace(marker,"""        data=(value&((1<<(n*8))-1)).to_bytes(n,'little')
        if pc==B+0x7fc0c48:
            assert not any(data)
            for j,b in enumerate(data):
                if a+j not in zva_seen:
                    memory[a+j]=b;accesses.append(['w',pc,a+j,1,'00']);zva_seen.add(a+j)
        else:
            memory.update((a+j,b)for j,b in enumerate(data));accesses.append(['w',pc,a,n,data.hex()])""")
 ns=dict(original.__globals__);ns['geometry']=geometry
 if end is not None:ns['RETURN']=end
 exec(compile(text,__file__+':actual-DC-adapter','exec'),ns)
 raw=dict(c,blocks=[dict(address=p['address'],data=bytes.fromhex(p['data']))for p in c['blocks']])
 return ns['original'](raw,words,decoded)

def zva_reference(lib,c,*,component=None,tpidr_sites=(),formatter=None):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];errors=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  d=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(d,'little');accesses.append(['r',pc,a,n,d.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  d=v.to_bytes(n,'little');cells.update(enumerate(d,a));accesses.append(['w',pc,a,n,d.hex()]);return 1
 @Action
 def action(_,kind,pc,word,out):
  if formatter is not None and kind in (17,18,21,23):
   try:
    out[0]=formatter.call(kind,pc,word,out[0])
    events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]))
    return 1
   except Exception as error:
    errors.append([kind,pc,str(error)]);return 0
  if kind!=8 or ((pc,word)!=(B+0x8088418,0xd538d088) and (pc,word) not in tpidr_sites):
   errors.append([kind,pc,word]);return 0
  if'tpidr_el1'not in c['architecture']:strict.append([3,pc,word,0]);return 0
  out[0]=c['architecture']['tpidr_el1'];events.append(dict(kind=kind,pc=pc,operand=word,value=out[0]));return 1
 @Zva
 def zva(_,pc,word,operand,aligned,n):
  if any(aligned+j not in cells for j in range(n)):strict.append([2,pc,aligned,n]);return 0
  events.append(dict(kind='dc_zva',pc=pc,word=word,operand=operand,aligned=aligned,bytes=n))
  for j in range(n):
   assert write(None,pc,aligned+j,1,0)
  return 1
 @Invoke
 def invoke(_,ptr,out):
  q=ptr.contents;calls.append(plain(q));r=out.contents;r.status=4;r.stop=q.target;r.missing=q.target;r.returned=0;return 0
 bus=Bus(None,read,read,write,action);p=c['cpu_profile'];cpu=CPUProfile(p['dczid_el0'],p['zva_el1_allowed'],zva,None)
 if component is None:
  r=CleanupResult()
  lib.upl_context_free_cleanup_reference(C.byref(bus),(U*31)(*c['registers']),c['sp'],C.byref(cpu),invoke,None,C.byref(r))
 else:
  r=component(bus,cpu)
 return dict(result=plain(r),accesses=accesses,architecture_events=events,strict=strict,calls=calls,errors=errors,
  blocks=[dict(address=p['address'],data=bytes(cells[p['address']+j]for j in range(len(bytes.fromhex(p['data'])))).hex())for p in c['blocks']])

def zva_cleanup():
 p=argparse.ArgumentParser();p.add_argument('--zva-cleanup',action='store_true');p.add_argument('--output',type=Path,default=Path('../../upl-context-free'))
 p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));a=p.parse_args()
 out=a.output/'actual-context-ZVA-cleanup';out.mkdir(exist_ok=True,parents=True)
 k=KC(a.kernel);cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);words={};decoded={}
 windows=[(0x808d6a0,0x808d800),(0x808838c,0x8088518),(0x7fc0c00,0x7fc0c80),(0x7fc0cfc,0x7fc0d28),(0x8100588,0x81005ac)]
 for lo,hi in windows:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];words[pc]=raw;i=next(cs.disasm(raw,pc));decoded[pc]=(i.mnemonic,i.op_str)
 input_path=out/'input.json.gz'
 if not input_path.exists():
  old=next(c for c in load(a.output/'inputs.json.gz')if c['name']=='explicit-real-context-clear-stops-before-unknown-DC-ZVA');c=copy.deepcopy(old)
  from rebind_21g93 import commands
  table_address=B+0x7014838;table=None;table_section=None
  member=k.members['com.apple.kernel']
  for cmd,pos,length in commands(k.raw,member['header']):
   if cmd!=0x19:continue
   nsect=struct.unpack_from('<I',k.raw,pos+64)[0]
   for j in range(nsect):
    sec=struct.unpack_from('<16s16sQQIIIIIIII',k.raw,pos+72+j*80);start,size,file=sec[2:5]
    if start<=table_address and table_address+58<=start+size:
     offset=file+table_address-start;table=k.raw[offset:offset+58]
     table_section=dict(segment=sec[1].rstrip(b'\0').decode(),section=sec[0].rstrip(b'\0').decode(),file_offset=hex(offset))
  assert table is not None
  sizes=[int.from_bytes(table[j:j+2],'little')for j in range(0,58,2)]
  requested=0x208;rounded=next(s for s in sizes if s>=requested);assert rounded==0x240
  c['name']='actual520-context-rounded576-ZVA-free-and-caller-return'
  zone=ZBASE+100*0xc0;put(c,zone+0x34,2,rounded)
  add(c,c['registers'][1]+requested,rounded-requested,int.from_bytes(bytes([0x5a])*(rounded-requested),'little'))
  m=memory(c['blocks']);caller=int.from_bytes(bytes(m[c['sp']+0xc8+j]for j in range(8)),'little')
  c.update(boundaries=[caller],cpu_profile=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False,
   source='explicit EL1 function profile; same geometry/byte contract as mmu_runtime_zva.py'),unicorn_cpu_model=3)
  c['new_inputs']+=['explicit DCZID_EL0=4, permitted EL1 DC ZVA; actual Unicorn model3 verified against this profile',
   'replace prior synthetic520-byte zone size with target fixed-size class576; retain real520B context bytes plus56B explicit allocator padding',
   'finite zone selection/magazine inventory remains declared ABI, not native typed-zone startup history']
  save(out/'experiment.json',dict(hypothesis='actual520B context uses target next-fit576B class; original full clear/DC ZVA and real cache insertion can return through original saved caller epilogue',
   expected='ordered nonprivate accesses/full sameBus RAM/DC events/defined return registers agree; value5 and saved original caller return',
   old_scopes_replayed=0,changed_input='zone element size576 and CPU profile; original actual context/caller stack retained',successful_free_services=0))
  save(out/'source.json',dict(windows=windows,words=[[pc,w.hex(),*decoded[pc]]for pc,w in words.items()],
   target_size_table=dict(address=hex(table_address),section=table_section,bytes=table.hex(),sizes=sizes,requested=requested,selected=rounded,
    selector=['872E140 ADRP7014000','872E144 ADD838','872E148 LDRH table[index*2]'],
    policy_source='XNU kalloc.c:115..147 kt_zone_cfg;527..542 next-fit DLUT'),
   clear_source='mmu_runtime_zva.py geometry/Memory.zva; actual DC execution and per-instruction unique-byte receipt',
   parent_prefix_read_proof='saved actual pending808D6A0 Frame,520B context and original caller stack from cleanup target unchanged; only explicit zone/CPU input and new56B padding change; earlier abort/cleanup prefix0',
   native_unknown_preserved=str(a.output/'explicit-real-context-clear-stops-before-unknown-DC-ZVA-target.json.gz')))
  compressed(input_path,c)
 c=load(input_path)
 old=next(row for row in load(a.output/'inputs.json.gz')if row['name']=='explicit-real-context-clear-stops-before-unknown-DC-ZVA')
 om,nm=memory(old['blocks']),memory(c['blocks']);changed=[address for address in om if nm[address]!=om[address]]
 padding=sorted(set(nm)-set(om));ptr=c['registers'][1]
 assert set(changed)<={ZBASE+100*0xc0+0x34,ZBASE+100*0xc0+0x35}
 assert padding==list(range(ptr+0x208,ptr+0x240))
 assert c['registers']==old['registers']and c['sp']==old['sp']and c['initial_q']==old['initial_q']and c['initial_nzcv']==old['initial_nzcv']
 save(out/'prefix-read-proof.json',dict(parent_input=str(a.output/'inputs.json.gz'),unchanged_existing_bytes=len(om)-len(changed),
  changes=[hex(address)for address in changed],new_padding_bytes=len(padding),original_context_bytes_preserved=520,
  original_caller_stack_bytes_preserved=True,initial_Frame_preserved=True,old_guest_and_C_reexecuted=False))
 target_path=out/'target.json.gz'
 if not target_path.exists():compressed(target_path,zva_original(c,words,decoded))
 t=load(target_path)
 # Original target is immutable before compilation or execution of C.
 so=out/'reference.so';build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(Path(__file__).with_name('context_free.c')),'-o',str(so)],capture_output=True,text=True)
 (out/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.upl_context_free_cleanup_reference.argtypes=[C.POINTER(Bus),C.POINTER(U),U,C.POINTER(CPUProfile),Invoke,C.c_void_p,C.POINTER(CleanupResult)]
 cp=out/'C-target.json.gz'
 if not cp.exists():compressed(cp,zva_reference(lib,c))
 g=load(cp);r=g['result'];private=lambda a:c['sp']-0x40<=a<c['sp']
 ga=[z for z in g['accesses']if not private(z[2])];ta=[z for z in t['accesses']if not private(z[2])]
 gm,tm=memory(g['blocks']),memory(t['blocks']);diff={}
 if ga!=ta:
  j=next((j for j,(x,y)in enumerate(zip(ga,ta))if x!=y),min(len(ga),len(ta)))
  diff=dict(index=j,C=ga[max(0,j-2):j+5],original=ta[max(0,j-2):j+5],C_count=len(ga),original_count=len(ta))
 ram=[hex(a)for a in gm if not private(a)and gm[a]!=tm[a]]
 save(out/'comparison.json',dict(access_difference=diff,RAM_difference=ram[:32],C_result=r,original_frame=t['frame'],original_status=t['status']))
 assert not g['errors']and not g['calls'];assert not diff,diff;assert not ram,ram[:32]
 assert not r['status']and r['returned']and r['value']==5
 assert(r['stop'],r['sp'],r['value'])==(t['stop'],t['frame']['sp'],t['frame']['x'][0])
 for j in range(31):
  if r['valid_registers']>>j&1:assert r['registers'][j]==t['frame']['x'][j],('return register',j)
 assert g['architecture_events']==t['architecture_events']and not t['Device']and not t['events']
 ptr=c['registers'][1];assert all(tm[ptr+j]==0 for j in range(0x240))
 assert int.from_bytes(bytes(tm[SLOTS+j]for j in range(8)),'little')==ptr
 checks=dict(status='PASS_ACTUAL520_CONTEXT_ROUNDED576_ZVA_FREE_CALLER',new_original_words=t['instructions'],retired_words=t['instructions'],
  requested_context_bytes=520,zone_element_bytes=576,zeroed_bytes=576,zva_instructions=sum(e.get('kind')=='dc_zva'for e in g['architecture_events']),
  nonprivate_reads=sum(z[0]=='r'for z in ga),nonprivate_writes=sum(z[0]=='w'for z in ga),RAM_bytes=sum(not private(a)for a in gm),
  stop=hex(r['stop']),return_value=r['value'],return_sp=hex(r['sp']),returned_register_mask=hex(r['valid_registers']),
  magazine_count=int.from_bytes(bytes(tm[CACHE+6+j]for j in range(2)),'little'),original_prefix_replayed=0,old_scopes_replayed=0,
  successful_free_services=0,native_inventory=False,foreign_RAM=0,CPU_profile=c['cpu_profile'])
 save(out/'checks.json',checks);print(checks)

if __name__=='__main__':
 if'--zva-cleanup'in sys.argv:zva_cleanup()
 else:main()
