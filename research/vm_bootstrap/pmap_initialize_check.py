"""Real pmap entry, static compact IDs and same-Bus early data dependency."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'vm_upl_lifetime'))
import vnode_reference_check as vr
import secure_dt_check as dt
import pmap_boot_data_check as data
import bootkc_ranges_check as br
from vnode_reference_check import B,KC,U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from rebind_21g93 import commands
from early_map_zone_check import section
from early_map_inventory_check import replay_read_proof
ENTRY=B+0x8141acc;BOOTDATA=B+0x814ca24;GROUP=B+0xab81948;PMAP=B+0xab81820;TABLE=B+0xab2c338
HEADER=br.HEADER;FIXUP=br.FIXUP;FIXUP_END=br.FIXUP_END;BASES=0xa410000;ARGS=0xa420000;SP=0xa507f00;RETURN=0x110000
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions root_pa root_va attribute'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k):
 w,d,r=data.bind(k);entries=[ENTRY,B+0x802b5d0,B+0x7ffd9f0,B+0x8125fcc,B+0x7fc68c0,B+0x7fc0a50]
 nw,nd,receipt=vr.source(k,entries);w.update(nw);d.update(nd);cs=vr.Cs(vr.CS_ARCH_ARM64,vr.CS_MODE_ARM)
 for pc in range(FIXUP,FIXUP_END,4):
  raw=k.word(pc)[0];i=next(cs.disasm(raw,pc));w[pc]=raw;d[pc]=(i.mnemonic,i.op_str)
 r.update(entry=ENTRY,functions=receipt['functions'],fixup=[FIXUP,FIXUP_END],words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())]);return w,d,r

def declare_inputs(k,c):
 """Raw chain nodes, actual cold static ID inventory, constants and outputs.
 Existing bytes are preserved; incompatible cold/source bytes raise.
 """
 c.setdefault('blocks',[]);source=c.setdefault('pmap_initialize_sources',[])
 def add(a,raw,role,proof=None,storage=False):
  data.admit(c,a,raw,raw=storage);source.append(dict(address=hex(a),bytes=len(raw),role=role,source=proof,existing_bytes_overwritten=0))
 def sec(a,n,role):raw,proof=section(k,a,n);add(a,raw,role,proof);return raw
 maps=[]
 for cmd,p,n in commands(k.raw,0):
  if cmd==0x19:
   va,vs,off,fs=struct.unpack_from('<QQQQ',k.raw,p+24)
   if fs:maps.append((va,va+fs,off))
 def file(a,n,role):
  for lo,hi,off in maps:
   if lo<=a and a+n<=hi:pos=off+a-lo;raw=k.raw[pos:pos+n];add(a,raw,role,dict(path=k.path,file_offset=pos));return raw
  raise KeyError(('source not file backed',hex(a),n))
 def file_va(off,n):
  for lo,hi,p in maps:
   if p<=off and off+n<=p+hi-lo:return lo+off-p
  raise KeyError(('source descriptor has no VA',hex(off),n))
 descriptor=page=page_base=start=None
 for cmd,p,n in commands(k.raw,0):
  if cmd!=0x80000034:continue
  fix,size=struct.unpack_from('<II',k.raw,p+8);starts=fix+struct.unpack_from('<I',k.raw,fix+4)[0]
  for j in range(struct.unpack_from('<I',k.raw,starts)[0]):
   delta=struct.unpack_from('<I',k.raw,starts+4+j*4)[0]
   if not delta:continue
   pos=starts+delta;length,ps,pf,so,mv,pages=struct.unpack_from('<IHHQIH',k.raw,pos)
   if HEADER+so<=TABLE<HEADER+so+ps*pages:
    page=(TABLE-HEADER-so)//ps;page_base=HEADER+so+ps*page;descriptor=file_va(pos,length);start=struct.unpack_from('<H',k.raw,pos+22+page*2)[0];assert pf==8 and ps==0x4000 and start<0x8000
    file(descriptor,length,'actual chained starts descriptor for compact-ID table page');break
 assert descriptor is not None
 node=page_base+start;nodes=[];authenticated=0
 while True:
  raw=int.from_bytes(file(node,8,'unresolved format8 chain node'),'little');nodes.append(node);authenticated+=raw>>63
  step=((raw>>51)&0xfff)*4
  if not step:break
  node+=step;assert page_base<=node<page_base+0x4000
 file(B+0xa8c8610,16,'actual PAuth branch displacement table')
 sec(TABLE,0xf0,'actual static compact-ID descriptor; pointer fields still encoded')
 # Decode only source-address provenance for admission, never runtime RAM.
 arr=HEADER+(int.from_bytes(section(k,TABLE,8)[0],'little')&0x3fffffff)
 bitmap=HEADER+(int.from_bytes(section(k,TABLE+0x60,8)[0],'little')&0x3fffffff)
 sec(arr,1024*8,'static zero slab storage; target allocator will publish its own group')
 sec(bitmap,128,'actual initially-full static compact-ID bitmap')
 for a,n,role in[(B+0x79d1c48,4,'cold lock-group default flags'),(B+0x79d1cc0,4,'cold lock default flags'),(B+0x7a92e04,4,'cold startup phase'),(B+0x700ec50,16,'actual kernel-pmap virtual range literal'),(B+0x700da10,8,'actual lock state literal'),(B+0x7059030,32,'pmap group name and strlen vector window'),(B+0x7fc6800,48,'actual strlen vector lane/mask constants')]:sec(a,n,role)
 for a,n in[(GROUP,0x58),(PMAP,0xa0),(B+0x79d87b4,4)]:add(a,b'\xcc'*n,'raw output storage',storage=True)
 add(BASES,struct.pack('<QQQQ',HEADER,0,0,0),'explicit original fixup basePointers argument')
 c['pmap_initialize_geometry']=dict(descriptor=descriptor,page=page,page_base=page_base,first_offset=start,chain_nodes=len(nodes),authenticated_nodes=authenticated,base_pointers=BASES,array=arr,bitmap=bitmap)
 data.declare_inputs(k,c);return c

def abi(c,entry=ENTRY,*,sp=None,return_pc=RETURN,frame=None):
 c=copy.deepcopy(c);c.update(entry=entry,sp=c.get('sp',SP)if sp is None else sp);c.pop('stop_pc',None)
 if frame is not None:c.update(registers=frame['x'],sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28)
 else:c['registers']=[B+0x44000000]+[0]*29+[return_pc]
 return c

def fixup_abi(c):
 g=c['pmap_initialize_geometry'];a=abi(c,FIXUP,return_pc=FIXUP_END);x=a['registers'];x[0]=HEADER;x[1]=8;x[2]=g['descriptor'];x[3]=g['page'];x[12]=0xffff;x[13]=BASES;x[14]=1;x[15]=11;a['stop_pc']=FIXUP_END;return a

def fixture(k):
 tree=dt.encode_node({'name':b'device-tree\0'},[dt.encode_node({'name':b'defaults\0','pmap-pv-count':struct.pack('<I',256)})])
 c=dt.fixture(k,tree,tree_address=0xa400000,sp=SP);declare_inputs(k,c);c=abi(c);c.update(name='raw-pmap-initializer-input',software_profile=7,pmap_initialize_profile=7,native_boot_admission=False,old_LAB_state_imported=False)
 for a,v,n in[(B+0x79d9100,B+0x40048000,8),(B+0x79d90f8,0x3000048000,8),(B+0x7ad54b0,ARGS,8),(B+0xab9bfb0,0x2000000,8),(B+0x79d90e8,0x3000100000,8)]:data.admit(c,a,v.to_bytes(n,'little'))
 data.admit(c,ARGS,b'\0'*0x188);put(c,ARGS+0x68,0x800,4)
 return c

def cases(base,unfixed):
 out=[]
 def new(name,c=base):a=abi(c);a['name']=name;out.append(a);return a
 new('unresolved-static-compact-ID-pointers',unfixed)
 new('actual-fixup-static-ID-to-native-IO-dependency')
 c=new('missing-produced-root-VA');dt.remove(c,B+0x79d9100,8)
 c=new('missing-produced-mem-size');dt.remove(c,B+0xab9bfb0,8)
 c=new('runtime-lock-phase-missing-TPIDR');put(c,B+0x7a92e04,4,4)
 c=new('static-array-absent-needs-real-grow');put(c,TABLE,0,8)
 c=new('missing-static-bitmap-word');dt.remove(c,c['pmap_initialize_geometry']['bitmap'],8)
 return out

def reference(lib,c,entry=None):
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
 def action(_,kind,pc,word,out):
  events.append(dict(kind=kind,pc=pc,operand=word,known=False));strict.append([3,pc,word,0]);return 0
 @Invoke
 def invoke(_,p,out):calls.append(vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 if c['entry']==FIXUP:r=br.Result();lib.vm_bootkc_ranges_reference(C.byref(bus),FIXUP,(U*31)(*c['registers']),c['sp'],FIXUP_END,7,invoke,None,C.byref(r))
 elif c['entry']==dt.INIT:r=dt.Result();lib.vm_secure_dt_reference(C.byref(bus),dt.INIT,(U*31)(*c['registers']),c['sp'],dt.PUBLISHED,7,invoke,None,C.byref(r))
 else:r=Result();lib.vm_pmap_initialize_reference(C.byref(bus),ENTRY,(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=vr.pl.serial(r),accesses=accesses,strict=strict,calls=calls,architecture_events=events,blocks=[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']])

def independent(c,old,new):
 template=memory(old['blocks']);own=memory(new['blocks']);wanted=memory(c['blocks'])
 for a in list(own):
  if a not in wanted:del own[a]
 for a,v in wanted.items():
  if a not in template or template[a]!=v:own[a]=v
  else:assert a in own and own[a]==v,('producer mismatch',hex(a))
 assert own==wanted;c=copy.deepcopy(c);c['blocks']=[dict(address=b['address'],data=bytes(own[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in c['blocks']];return c

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--kernel',type=Path,default=Path('../recovered-artifacts/firmware/build-21G93/kernel/kernelcache.release.ipad16.payload'));p.add_argument('--output',type=Path,default=Path('../../pmap-initialize'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='Original pmap entry can consume actual same-Bus page-chain publication and allocate a static lock-group compact ID before initializing kernel_pmap and entering real pmap_data_bootstrap',expected='raw encoded pointers stay a strict dependency; actual page writer resolves them, ID0/bitmap/array/group/root/attr are produced by guest/C and earliest unknown native IO stays strict',rejected_by='any ordered-public-access/RAM/arch/strict/pending mismatch or host-installed decoded runtime pointer/successful group/ID result',native_boot_admission=False,old_LAB_state_imported=False,old_passed_scopes_reexecuted=0))
 k=KC(a.kernel);w,d,receipt=bind(k)
 if not(out/'source.json').exists():save(out/'source.json',receipt)
 bp=out/'base-input.json.gz'
 if not bp.exists():compressed(bp,fixture(k))
 base=load(bp);prefix=[];working=copy.deepcopy(base)
 for label,make in [('init',dt.init_abi),('fixup',fixup_abi)]:
  ip=out/(label+'-input.json.gz');tp=out/(label+'-target.json.gz')
  if not ip.exists():compressed(ip,make(working))
  if not tp.exists():compressed(tp,data.original(load(ip),w,d))
  t=load(tp);prefix.append((label,load(ip),t));working['blocks']=t['blocks']
  if label=='init':unfixed=copy.deepcopy(working)
 inputs_path=out/'inputs.json.gz'
 if not inputs_path.exists():compressed(inputs_path,cases(working,unfixed))
 inputs=load(inputs_path);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,data.original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=label,words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for label,c,t in prefix]+[dict(name=c['name'],words=t['instructions'],stop=hex(t['stop']),strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so'
 if not(co/'pmap_initialize.c').exists():(co/'pmap_initialize.c').write_bytes((HERE/'pmap_initialize.c').read_bytes())
 units=['pmap_initialize','pmap_boot_data','bootkc_ranges','secure_dt','arm_vm_handoff']
 build=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/(name+'.c'))for name in units],'-o',str(so)],capture_output=True,text=True);(co/'build.log').write_text(build.stdout+build.stderr);assert not build.returncode,build.stderr
 lib=C.CDLL(str(so.resolve()))
 for name,R in [('vm_pmap_initialize_reference',Result),('vm_bootkc_ranges_reference',br.Result),('vm_secure_dt_reference',dt.Result)]:getattr(lib,name).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(R)]
 records=[];own=None;own_unfixed=None
 for label,c,t in prefix:
  cc=c if own is None else independent(c,prefix[0][2],own)
  cp=co/(label+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,cc))
  own=load(cp);records.append((label,c,t,own))
  if label=='init':own_unfixed=own
 own_fixed=own
 for c,t in zip(inputs,targets):
  cc=independent(c,prefix[0][2]if c['name'].startswith('unresolved')else prefix[1][2],own_unfixed if c['name'].startswith('unresolved')else own_fixed)
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():compressed(cp,reference(lib,cc))
  records.append((c['name'],c,t,load(cp)))
 rows=[];failures=[]
 for name,c,t,g in records:
  r=g['result'];escaped=[[c['sp']-0x124,c['sp']-0x110]]if c['entry']==ENTRY and any(pc==B+0x814cc80 for m,pc,address,n,raw in t['accesses'])else[]
  private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
  def beats(accesses):return[[m,pc,a+j,min(8,n-j),raw[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,raw in accesses if not private(a)for j in range(0,n,8)]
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
   if any(pending['arguments'][j]!=q['arguments'][j]for j in range(8)if pending['defined_argument_mask']&(1<<j)):errors.append('pending args')
  elif pending['target']:errors.append('unexpected callee')
  if not t['status']and((c['entry']!=FIXUP and not r['returned'])or r['value']!=t['frame']['x'][0]):errors.append('return')
  save(co/(name+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:24],C_result=r,original_strict=t['strict'],public_stack=escaped))
  if errors:failures.append([name,errors])
  rows.append(dict(name=name,status='FAIL'if errors else'PASS',original_words=t['instructions'],stop=hex(t['stop']),strict=t['strict'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),public_stack=escaped,result=r))
 checks=dict(status='FAIL'if failures else'PASS_PMAP_INITIALIZE',cases=len(rows),original_words=sum(t['instructions']for name,c,t,g in records),rows=rows,failures=failures,successful_callee_services=0,host_decoded_runtime_pointers=0,old_LAB_state_imported=False,old_passed_scopes_reexecuted=0)
 save(co/'checks.json',checks);print(checks);assert not failures,failures
 if not(out/'checks.json').exists():save(out/'checks.json',checks)

if __name__=='__main__':main()
