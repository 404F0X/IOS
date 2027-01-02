"""Actual APFS raw-fsnode initialization; native gaps and explicit component ABI."""
from __future__ import annotations
import argparse,copy,ctypes as C,subprocess
from pathlib import Path
import vnode_pageout_bus_check as prior
from vnode_pageout_bus_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from capstone import Cs,CS_ARCH_ARM64,CS_MODE_ARM
HERE=Path(__file__).resolve().parent
PRE,POST,END=B+0xa708e00,B+0xa708e0c,B+0xa708eec
STACK,SP,NODE,GROUP,ATTR=0x9600000,0x9603e00,B+0x17700000,B+0x17800000,B+0x17801000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions calls sp fsnode flags'.split()]+[(n,C.c_uint)for n in 'status returned reached_boundary'.split()]
def add(c,a,n,fill=0):
 cells=memory(c['blocks']);assert not any(a+j in cells for j in range(n))
 c['blocks'].append(dict(address=a,data=(bytes([fill])*n).hex()))
def inputs(k):
 base=dict(entry=PRE,name='native-zone-predecessor',registers=[0]*30+[END],sp=SP,
  initial_q=bytes(512).hex(),initial_nzcv=0x20000000,architecture={},profile=1,fsnode_profile=7,
  blocks=[],boundaries=[],method_return=END,unicorn_cpu_model=3,
  private_stack=[STACK,STACK+0x4000],escaped_ranges=[[SP+0x28,SP+0x30]],native_allocator=False,
  provenance=['new explicit interior ABI; no previous STAGED/runtime fsnode/PAC data imported',
   'PRE preserves actual missing AE14D20 native zone dependency; POST is a separate raw-storage caller ABI'])
 add(base,STACK,0x4000);add(base,NODE,0x1a8,0xcc);base['registers'][0]=NODE
 rows=[copy.deepcopy(base)]
 c=copy.deepcopy(base);c.update(entry=POST,name='postallocator-raw-native-accounting-gap');rows.append(c)
 c=copy.deepcopy(c);c['name']='postallocator-accounting-lockgroup-gap';add(c,B+0xae14de0,8)
 c['provenance']+=['explicit module accounting counter input=0; no native APFS module startup claim'];rows.append(c)
 for refs,attrs in [(False,0),(True,0x10000)]:
  z=copy.deepcopy(c);z['name']='postallocator-explicit-caller-groups-'+('references'if refs else 'ordinary')
  for a,n in [(B+0xae14ce0,0x18),(GROUP,0x40),(ATTR,4),(B+0x700da10,8)]:add(z,a,n)
  for a,v,n in [(B+0xae14ce0,ATTR,8),(B+0xae14ce8,GROUP,8),(B+0xae14cf0,GROUP,8),
    (GROUP,1 if refs else 0,4),(GROUP+4,0x80000000 if refs else 0,4),(ATTR,attrs,4)]:put(z,a,v,n)
  from early_map_zone_check import section
  data,proof=section(k,B+0x700da10,8);put(z,B+0x700da10,int.from_bytes(data,'little'))
  z['lock_constant']=dict(address=hex(B+0x700da10),data=data.hex(),source=proof)
  z['provenance']+=['required existing lock-group/attribute caller ABI supplied explicitly, not native group allocation',
    'group has reference1 when accounting enabled, zero existing mutex/rw counts; actual helpers increment counts',
    'raw fsnode CC and no vnode/type/mount/volume/source inode supplied']
  z['native_lock_group_producer']=False;rows.append(z)
 return rows

def source(k):
 w={};d={};rows=[];cs=Cs(CS_ARCH_ARM64,CS_MODE_ARM)
 spans=[(PRE,END),(B+0x808de20,B+0x808de34),(B+0x802d334,B+0x802d3b4),(B+0x802bbfc,B+0x802bc50)]
 for lo,hi in spans:
  for pc in range(lo,hi,4):
   word=k.word(pc)[0];i=next(cs.disasm(word,pc));w[pc]=word;d[pc]=(i.mnemonic,i.op_str);rows.append([pc,word.hex(),i.mnemonic,i.op_str])
 return w,d,dict(build='21G93',spans=spans,words=rows,constructor_boundary=hex(END),native_zone_global=hex(B+0xae14d20))

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];calls=[];events=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,v):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(v&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,w,out):strict.append([3,pc,w,0]);return 0
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(prior.vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target
  strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.apfs_fsnode_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['fsnode_profile'],invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,strict=strict,result=prior.vr.pl.serial(r),accesses=accesses,architecture_events=events,Device=[],calls=calls,
  blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def stock_node(c,storage=NODE):
    """Provide the view and one aligned free slot for the 0x1a8-byte object."""
    view,zone,stats,local,slots = [B+p for p in
        (0x17900000,0x17910000,0x17920000,0x17920100,0x17920200)]
    size = 0x1b0
    for address,width in [(B+0xae14d20,8),(view,16),(zone,0xc0),(stats,16),
                          (local,0x40),(slots,8),(storage,size)]:
        add(c,address,width)
    for address,width,v in [(B+0xae14d20,8,view),(view,8,zone),(view+8,8,stats),
                            (zone,8,zone),(zone+8,8,stats),(zone+0x34,2,size),
                            (zone+0x40,8,local),(local+4,2,1),(local+8,8,slots),(slots,8,storage)]:
        put(c,address,v,width)
    c['fsnode_inventory'] = dict(view=view,zone=zone,stats=stats,cache=local,slots=slots,
                                 slot_size=size,explicit=True)


def cached_reference(lib,c):
    import apfs_vnode_prepare_check as prepare
    import apfs_zone_cache_check as zone
    zone.configure(lib)

    def component(bus):
        child = zone.Result()

        @Invoke
        def service(_,call,out):
            request = call.contents
            if request.target!=zone.ENTRY or request.return_pc!=POST:
                return 0
            args = (U*4)(*request.arguments[:4])
            lib.iomalloc_zone_cache_reference(C.byref(bus),request.target,args,POST,
                                             Invoke(),None,C.byref(child))
            for key in ('value','stop','missing','width','status','returned'):
                setattr(out.contents,key,getattr(child,key))
            return int(child.returned)

        result = Result()
        lib.apfs_fsnode_initialize_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),
                                            c['sp'],c['fsnode_profile'],service,None,C.byref(result))
        result.reads += child.reads
        result.writes += child.writes
        result.actions += child.actions
        return result

    return prepare.reference(lib,c,component=component)


def compare(c,t,g,root):
 lo,hi=c['private_stack'];escaped=c['escaped_ranges']
 private=lambda a:lo<=a<hi and not any(x<=a<y for x,y in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[2*j:2*(j+min(8,n-j))]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses']);tm,gm=memory(t['blocks']),memory(g['blocks']);delta={}
 if ta!=ga:
  i=next((i for i,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)))
  delta=dict(index=i,original=ta[max(0,i-2):i+5],C=ga[max(0,i-2):i+5],counts=[len(ta),len(ga)])
 ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 save(root/(c['name']+'-difference.json'),dict(accesses=delta,RAM=ram[:20],original_strict=t['strict'],C_strict=g['strict']))
 assert not delta,delta
 assert not ram,ram[:8]
 assert(t['status'],t['stop'],t['strict'])==(g['status'],g['stop'],g['strict']),[t['strict'],g['strict']]
 assert not t['architecture_events']and not g['architecture_events']and not t['Device']and not g['Device']
 value=lambda a,n=8:int.from_bytes(bytes(gm[a+j]for j in range(n)),'little')
 if c['name'].startswith('postallocator-explicit'):
  assert value(NODE+0x98)==1<<44 and value(NODE,4)==0x1a80103
  assert value(GROUP+0x14,4)==3 and value(GROUP+0x10,4)==1
  assert value(B+0xae14de0)==0x1a8 and value(SP+0x28)==NODE
  assert value(NODE+0x20)==0 and value(NODE+0x88,2)==0
  assert value(GROUP,4)==(5 if c['name'].endswith('references')else 0)
 return dict(name=c['name'],status='PASS',words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],
  ordered_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),fsnode_flags=hex(value(NODE+0x98)),
  produced_VREG_type=False,native_allocator_completed=False)


def wrapper_pending(a):
 """New incomplete-zone caller ABI only; old scopes are not executed."""
 root=a.output/'wrapper-pending';root.mkdir(exist_ok=True)
 if not(root/'experiment.json').exists():save(root/'experiment.json',dict(
  hypothesis='808DE20 tail-B preserves APFS BL return while final callee metadata uses actual808DE30 PC',
  expected='actual wrapper reads explicit view zone/stats then stops before allocator inventory at8088EB0; C pending.pc808DE30 and return_pcA708E0C',
  old_scopes_reexecuted=0,successful_allocator_services=0,explicit_new_ABI='zone handle and view zone/stats pointers only, no zone inventory or successful return'))
 k=KC(a.kernel);w,d,receipt=source(k)
 if not(root/'source.json').exists():save(root/'source.json',receipt)
 ip=root/'input.json.gz'
 if not ip.exists():
  c=copy.deepcopy(load(a.output/'inputs.json.gz')[0]);c['name']='native-wrapper-explicit-incomplete-zone-view'
  view,zone,stats=B+0x17900000,B+0x17910000,B+0x17920000
  add(c,B+0xae14d20,8);add(c,view,16)
  put(c,B+0xae14d20,view);put(c,view,zone);put(c,view+8,stats)
  c['provenance']+=['new explicit zone handle/view caller ABI exposes wrapper tail-B; no actual zone/stat contents or allocator return supplied']
  compressed(ip,c)
 c=load(ip);tp=root/'target.json.gz'
 if not tp.exists():compressed(tp,prior.raw(c,w,d))
 t=load(tp)
 # Original words and the executed final branch identify the actual callsite;
 # the generic raw pending helper derives LR-4 and is retained unchanged.
 callpc,tail,ret=B+0xa708e08,B+0x808de30,B+0xa708e0c
 assert d[callpc]==('bl','#'+hex(B+0x808de20)) and d[tail]==('b','#'+hex(B+0x8088eb0))
 assert t['trace'][-1]==tail and t['strict']==[[4,B+0x8088eb0,B+0x8088eb0,0]]
 assert t['frame']['x'][30]==ret and t['frame']['pc']==B+0x8088eb0
 co=root/'C-corrected-tail-call';co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'apfs_fsnode_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.apfs_fsnode_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 cp=co/'C.json.gz'
 if not cp.exists():compressed(cp,reference(lib,c))
 g=load(cp);row=compare(c,t,g,co);pending=g['result']['pending']
 assert pending['pc']==tail and pending['target']==B+0x8088eb0 and pending['return_pc']==ret
 assert pending['defined_argument_mask']==7 and pending['arguments'][:3]==t['frame']['x'][:3]
 result=dict(status='PASS_WRAPPER_TAIL_CALL_AND_APFS_RETURN',**{k:v for k,v in row.items()if k!='status'},
  actual_call_pc=hex(tail),original_BL_pc=hex(callpc),callee=hex(pending['target']),return_pc=hex(ret),
  raw_runner_pending_retained=t['pending'],pending_PC_evidence='actual last executed B word808DE30; LR is unchanged through wrapper',old_scopes_reexecuted=0)
 save(root/'checks.json',result);print(result)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'))
 p.add_argument('--output',type=Path,default=Path('../../apfs-fsnode-initialize'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');p.add_argument('--wrapper-pending-only',action='store_true')
 a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if a.wrapper_pending_only:wrapper_pending(a);return
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='actual raw postallocator fsnode constructor produces zero/header/lock fields and pageout flags bit44, retaining native zone/accounting/lockgroup dependencies',
  expected='native stops AE14D20; raw postallocator stops accounting/lockgroup as absent; explicit existing-group caller ABI runs constructor toA708EEC with real counts3/1 and flagbit44',
  rejection='different ordered accesses, any applicable RAM divergence, lost strict/native boundary or fabricated allocator result',
  old_guest_scopes_reexecuted=0,successful_allocator_services=0,explicit_fixture_kind='fresh raw fsnode component ABI and separately labelled existing lock-group caller inputs'))
 k=KC(a.kernel);w,d,receipt=source(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,inputs(k))
 cases=load(ip);targets=[]
 for c in cases:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,prior.raw(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'],stop=hex(t['stop']))for c,t in zip(cases,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',str(HERE/'apfs_fsnode_initialize.c'),'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()));lib.apfs_fsnode_initialize_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 rows=[]
 for c,t in zip(cases,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 result=dict(status='PASS_ACTUAL_APFS_FSNODE_PRODUCER_COMPONENT',new_original_words=sum(t['instructions']for t in targets),rows=rows,native_vnode_or_inode_creation=False)
 save(out/'checks.json',result);print(result)
if __name__=='__main__':main()



