"""New APFS source-inode preparation scopes, reusing the proven constructor."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import apfs_fsnode_initialize_check as ctor
import vnode_pageout_bus_check as prior
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
HERE=Path(__file__).resolve().parent
ENTRY,POST=B+0xa709054,B+0xa7090b8
VOLUME,SOURCE,INODE,SCRATCH,THREAD,NAME,OUT,CREATED=[B+x for x in (0x17b00000,0x17b10000,0x17b20000,0x17b30000,0x17b40000,0x17b50000,0x17b60000,0x17b60010)]
FSP=ctor.SP-0x300;WSP=FSP-0x210;FP=FSP-0x10
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions node source_inode params vtype'.split()]+[(n,C.c_uint)for n in 'status returned prepared'.split()]

def context_pointer(k):
 from types import SimpleNamespace
 from vnode_ops_initialize_check import format8_members
 base=B+0x7004000
 slot=B+0x7f64f38
 fix=format8_members(SimpleNamespace(data=k.raw,read=lambda a,n:k.raw[a-base:a-base+n]))
 row=fix[slot]
 assert row['target']==B+0xab8d200
 return dict(address=slot,data=row['target'].to_bytes(8,'little').hex(),source=row)

def inputs(k,parent):
 old=next(c for c in load(parent/'inputs.json.gz')if c['name']=='postallocator-explicit-caller-groups-ordinary')
 c=copy.deepcopy(old);c['constructor_entry']=c['entry'];c['constructor_registers']=c['registers'];c['constructor_sp']=c['sp']
 for a,n,fill in [(VOLUME,0x22e8,0),(SOURCE,0x100,0),(INODE,0x1a8,0),(SCRATCH,0x400,0xcc),(THREAD,0x500,0),(NAME,0x40,0),(OUT,0x20,0)]:ctor.add(c,a,n,fill)
 for a,v,n in [(SOURCE+0xe0,INODE,8),(INODE+0x88,0x81a4,2),(INODE+0x7c,0xa5,4),(INODE+0x28,0x12345678,4),
  (INODE+0x68,0x3f008,8),(INODE+0x74,0x55aa,4),(INODE+0xaa,0x42,2),(THREAD+0x4a0,0xa1b2c3d4,4),
  (FSP,0,4),(FSP+8,0x543210,8),(FSP+0x10,CREATED,8),(WSP+0x80,NAME,8)]:put(c,a,v,n)
 put(c,NAME,int.from_bytes(b'sample\0','little'),7)
 c['architecture']={'tpidr_el1':THREAD};c['entry']=ENTRY;c['sp']=FSP
 c['registers']=[VOLUME,SOURCE,NAME,ctor.SP+0x28,OUT,0x12345,0,0]+[0]*22+[ctor.END]
 c.update(name='constructor-to-native-scratch-allocation',explicit_software_source_inode=True,
  escaped_ranges=[[ctor.SP+0x28,ctor.SP+0x30],[WSP+0x40,WSP+0x1b0]],
  provenance=c['provenance']+['new source vnode/inode, volume caches, software thread and C-string are explicit caller-owned INPUTS',
   'constructor replay is ordered-read-proof only; C reruns the producer on the recipient Bus',
   'no native allocator result and no existing vnode/fsnode final output admitted'])
 out=[copy.deepcopy(c)]
 c=copy.deepcopy(c);c['name']='post-scratch-source-inode-GOT-gap';c['entry']=POST;c['sp']=WSP
 x=[0]*31;x[0]=SCRATCH;x[19]=0x12345;x[20]=VOLUME;x[21]=0;x[22]=OUT;x[23]=0;x[25]=SOURCE
 x[26]=WSP+0xf0;x[27]=ctor.SP+0x28;x[28]=CREATED;x[29]=FP;x[30]=ctor.END;c['registers']=x
 c['provenance']+=['separate explicit raw post-scratch-allocation interior ABI A7090B8; native allocation stays unresolved',
  'X20/25/27/22/19/21/23/28/29/26 are documented caller carriers and raw scratch is CC-filled',
  'prologue argument slot SP+80 carries filename; pre-cleared stack backing belongs to this declared caller frame']
 out.append(copy.deepcopy(c))
 c=copy.deepcopy(c);c['name']='post-scratch-real-source-lock-and-metadata-allocation'
 from early_map_zone_check import section
 pointer=context_pointer(k);credential_global=pointer['source']['target']
 for a,n in [(B+0x7f64f38,8),(credential_global,8),(B+0x7fc6800,0x20)]:ctor.add(c,a,n)
 put(c,B+0x7f64f38,credential_global);put(c,credential_global,0x543210)
 table,source=section(k,B+0x7fc6800,0x20)
 for j in range(0,len(table),8):put(c,B+0x7fc6800+j,int.from_bytes(table[j:j+8],'little'))
 c['image_inputs']=[dict(pointer,address=hex(pointer['address'])),dict(address=hex(B+0x7fc6800),data=table.hex(),source=source)]
 c['provenance']+=['image GOT and strlen tables bind actual target bytes; the credential value is an explicitly declared software caller-global dependency',
  'credential-equal branch is a declared input; no policy predicate return is supplied']
 out.append(c)
 return out

def source(k):
 spans=[(0xa709054,0xa7092b4),(0x85ed4c4,0x85ed4f4),(0x85ed560,0x85ed578),(0xa738670,0xa738798),
  (0x815b5a0,0x815b5ac),(0x81d10b0,0x81d10bc),(0x802dc10,0x802dcbc),(0xa79e658,0xa79e6dc),(0x7fc68c0,0x7fc6924)]
 cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM);w={};d={};rows=[]
 for lo,hi in spans:
  for pc in range(B+lo,B+hi,4):
   raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str);rows.append([pc,raw.hex(),i.mnemonic,i.op_str])
 return w,d,dict(build='21G93',spans=spans,words=rows)

def target(c,parent,w,d):
 from early_map_inventory_check import replay_read_proof
 old=next(z for z in load(parent/'inputs.json.gz')if z['name']=='postallocator-explicit-caller-groups-ordinary')
 t=load(parent/(old['name']+'-target.json.gz'))
 assert(c['constructor_entry'],c['constructor_sp'],c['constructor_registers'],c['initial_q'],c['initial_nzcv'])==(old['entry'],old['sp'],old['registers'],old['initial_q'],old['initial_nzcv'])
 z=copy.deepcopy(c);replay_read_proof(z,t['accesses'])
 # Constructor makes no architecture reads, so an added disjoint software TPIDR is inert.
 body=prior.raw(z,w,d);body['accesses']=t['accesses']+body['accesses']
 body['constructor_reused_words']=t['instructions'];body['constructor_reused_by']='same initial CPU and ordered-read-proof on new caller Bus'
 return body

def allocator_tail(c,oldtarget,w,d):
 from early_map_inventory_check import replay_read_proof
 z=copy.deepcopy(c);replay_read_proof(z,oldtarget['accesses']);f=oldtarget['frame']
 z.update(entry=f['pc'],registers=f['x'],sp=f['sp'],initial_q=f['q'],initial_nzcv=f['nzcv']<<28)
 assert z['entry']==B+0x8026c54
 body=prior.raw(z,w,d);body['accesses']=oldtarget['accesses']+body['accesses']
 body['constructor_reused_words']=oldtarget['constructor_reused_words'];body['inherited_prepare_words']=oldtarget['instructions']
 body['original_prefix_reuse']='exact same-Bus initial CPU plus ordered-read-proof; resume actual8026C54 frame, no prefix guest rerun'
 return body

def reference(lib,c,*,component=None,profile=7):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  b=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(b,'little');accesses.append(['r',pc,a,n,b.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  b=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(b,a));accesses.append(['w',pc,a,n,b.hex()]);return 1
 @Action
 def action(_,kind,pc,w,out):
  register={0xd538d080:'tpidr_el1',0xd53be0c0:'cntvctss_el0',0xd53b4220:'daif'}.get(w&~31)
  if kind!=8 or register not in c['architecture']:strict.append([3,pc,w,0]);return 0
  out[0]=c['architecture'][register];events.append(dict(kind=kind,pc=pc,operand=w,value=out[0]));return 1
 @Invoke
 def invoke(_,p,out):
  call=p.contents;calls.append(prior.vr.pl.serial(call));out.contents.status=4;out.contents.stop=call.target;out.contents.missing=call.target
  strict.append([4,call.target,call.target,0]);return 0
 bus=Bus(None,read,read,write,action);prefix=ctor.Result()
 if c['entry'] in (ENTRY,POST) and not c.get('resume_initialized_node'):
  lib.apfs_fsnode_initialize_reference(C.byref(bus),c['constructor_entry'],(U*31)(*c['constructor_registers']),c['constructor_sp'],7,invoke,None,C.byref(prefix))
  assert prefix.reached_boundary and not prefix.status
 if component is None:
  r=Result();lib.apfs_vnode_prepare_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],profile,invoke,None,C.byref(r))
 else:
  r=component(bus)
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=prior.vr.pl.serial(r),constructor=prior.vr.pl.serial(prefix),accesses=accesses,strict=strict,architecture_events=events,Device=[],calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def compare(c,t,g,root):
 lo,hi=c['private_stack'];private=lambda a:lo<=a<hi and not any(x<=a<y for x,y in c['escaped_ranges'])
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);delta={}
 if ta!=ga:
  i=next((i for i,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));delta=dict(index=i,original=ta[max(0,i-2):i+6],C=ga[max(0,i-2):i+6],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(root/(c['name']+'-difference.json'),dict(accesses=delta,RAM=ram[:20],original_strict=t['strict'],C_strict=g['strict']))
 assert not delta,(c['name'],delta)
 assert not ram,(c['name'],ram[:8])
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict']),[t['strict'],g['strict']]
 assert g['architecture_events']==[{k:v for k,v in e.items()if k!='known'}for e in t['architecture_events']]
 assert not t['Device']and not g['Device']
 assert g['result']['params']==WSP+0xf0 and not g['result']['prepared']and not g['result']['returned']
 p=g['result']['pending']
 if p['target']:
  q=t['pending'][-1];assert(p['pc'],p['target'],p['return_pc'])==(q['pc'],q['target'],q['return_pc'])
  for j in range(8):
   if p['defined_argument_mask']&(1<<j):assert p['arguments'][j]==t['frame']['x'][j],(j,hex(p['arguments'][j]),hex(t['frame']['x'][j]))
 value=lambda a,n=8:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 if c['entry']==POST:
  assert value(ctor.NODE+0x88,2)==0x81a4 and value(ctor.NODE+0x70,4)==1
  assert value(ctor.NODE+8)==0x12345 and value(ctor.NODE+0x7c,4)==0x85
 if'lock-and'in c['name']:
  assert value(INODE+0xa8,4)==0x004a0000 and value(INODE+0xac,4)==0xa1b2c3d4
  assert value(ctor.NODE+0x68)==0x2b008 and value(ctor.NODE+0x74,4)==0x55aa
 return dict(name=c['name'],status='PASS_EXACT_BOUNDARY',new_original_words=t['instructions'],inherited_constructor_words=t['constructor_reused_words'],
  stop=hex(t['stop']),strict=t['strict'],ordered_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),
  produced_fsnode_mode=hex(value(ctor.NODE+0x88,2)),produced_flags=hex(value(ctor.NODE+0x98)),vnode_type_written=False,
  pending=dict(pc=hex(p['pc']),target=hex(p['target']),return_pc=hex(p['return_pc']))if p['target']else None)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../apfs-vnode-prepare'));p.add_argument('--parent',type=Path,default=Path('../../apfs-fsnode-initialize'))
 p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C-params');p.add_argument('--allocator-tail-only',action='store_true');a=p.parse_args()
 # The implemented library now includes the true allocator prefix. Its current
 # default comparison is the composed continuation, while the first three
 # shorter target receipts remain intact as historical predecessor evidence.
 if not a.targets_only:a.allocator_tail_only=True
 base=a.output;out=base/'allocator-tail'if a.allocator_tail_only else base;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(
  hypothesis='same-Bus existing kalloc implementation reaches the actual missing heap/variable-view header fields'if a.allocator_tail_only else'real source inode path consumes constructor output, writes ordinary-file fsnode metadata and reaches actual variable-key allocator insideA79E658',
  expected='native scratch path reads7AD5E74 at8026C78; metadata key path reads7F70F78 at8026C88, preserving real widths and prior writes'if a.allocator_tail_only else'native scratch allocation retains8026C54; explicit raw-scratch ABI first retains credential GOT gap, then real source lock/strlen reach85ED574 tail-B8026C54',
  rejection='any ordered public access/RAM/architecture/strict/callee ABI difference or fabricated successful service',
  old_guest_scopes_reexecuted=0,successful_callee_services=0,explicit_ABI='raw fsnode constructor plus caller source inode/volume/thread and separately raw0x400 scratch; no native source inode or allocator production'))
 k=KC(a.kernel);w,d,receipt=source(k)
 if a.allocator_tail_only:
  cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
  for lo,hi in [(0x8026c54,0x8026e40),(0x8088eb0,0x8089050)]:
   for pc in range(B+lo,B+hi,4):
    raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str);receipt['words'].append([pc,raw.hex(),i.mnemonic,i.op_str])
  receipt['allocator']='existing real iomalloc_allocator.c linked on this same Bus; no successful return service'
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,[c for c in load(base/'inputs.json.gz')if c['name']!='post-scratch-source-inode-GOT-gap']if a.allocator_tail_only else inputs(k,a.parent))
 cases=load(ip);targets=[]
 for c in cases:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,allocator_tail(c,load(base/(c['name']+'-target.json.gz')),w,d)if a.allocator_tail_only else target(c,a.parent,w,d))
  t=load(tp)
  if a.allocator_tail_only:
   # The saved continuation contains its new architecture events; the composed
   # comparison also includes the unchanged, read-proven predecessor events.
   t['architecture_events']=load(base/(c['name']+'-target.json.gz'))['architecture_events']+t['architecture_events']
  targets.append(t)
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(n+'.c'))for n in ['apfs_vnode_prepare','apfs_fsnode_initialize','object_lock','ubc_setsize']],str(HERE.parent/'typed_heap/iomalloc_allocator.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.apfs_vnode_prepare_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 lib.apfs_fsnode_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(ctor.Result)]
 rows=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='PASS_APFS_CONSTRUCTOR_TO_SOURCE_INODE_METADATA',new_original_words=sum(t['instructions']for t in targets),rows=rows,
  old_guest_scopes_reexecuted=0,successful_callee_services=0,full_native_allocator=False,vnode_initialize_reached=False)
 save(co/'checks.json',result);save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
