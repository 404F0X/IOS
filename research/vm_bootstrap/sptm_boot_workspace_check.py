"""Actual BootKC-rs lookup, workspace clearing and pointer publication."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_debug_header_check as debug
import sptm_bzero_check as zero
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put
from zone_submap_producer_check import blocks
B=debug.B;ENTRY=B+0x73878;END=B+0x73914;RETURN=0x110000
PHYS=0x3000000000;START=B+0x100000;SPAN=0x40000
NODE=0x1bc0000;WRAPPER=0x1bd0000;STACK=0xb900000;SP=STACK+0x3e00
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in 'value stop missing width reads writes actions start end span'.split()]+[('status',C.c_uint),('returned',C.c_uint)]

def bind(k=None):
 w,d,src=debug.bind(k);zw,zd,zs=zero.bind(k);w.update(zw);d.update(zd);im=debug.files(k)['sptm']
 raw,proof=im.read(ENTRY,END-ENTRY)
 for i in debug.vr.Cs(debug.vr.CS_ARCH_ARM64,debug.vr.CS_MODE_ARM).disasm(raw,ENTRY):w[i.address]=bytes(i.bytes);d[i.address]=(i.mnemonic,i.op_str)
 return w,d,dict(query=src,bzero=zs,workspace=proof,words=[[pc,bytes(v).hex(),*d[pc]]for pc,v in sorted(w.items())])

def declare_inputs(k,c):
 im=debug.files(k)['sptm'];cells=memory(c['blocks']);c.setdefault('workspace_input_sources',[])
 for a,n in [(B+0x6770,0x40),(B+0x6be00,16),(B+0x9c000,4)]:
  raw,proof=im.read(a,n)
  for j,v in enumerate(raw):
   if a+j in cells:assert cells[a+j]==v
   else:cells[a+j]=v
  c['workspace_input_sources'].append(dict(address=a,bytes=n,source=proof))
 c['blocks']=blocks(cells);return c

def abi(c):
 x=[0x12340000+j for j in range(31)];x[30]=RETURN
 return dict(entry=ENTRY,registers=x,sp=SP,initial_q=bytes(512).hex(),initial_nzcv=0x20000000,stop_pc=END)

def fixture(k=None,*,cpu_known=True,missing_property=False):
 props={'name':b'memory-map\0'}
 if not missing_property:props['BootKC-rs']=struct.pack('<QQ',PHYS+0x100000,SPAN)
 node=debug.adt.encode_node(props)
 c=dict(blocks=[],private_ranges=[[STACK,STACK+0x4000]],architecture={},profile=1,software_profile=7,unicorn_cpu_model=3,
  native_boot_admission=False,successful_callee_services=0,old_LAB_state_imported=False,
  source_kind='explicit software memory-map/BootArgs function ABI; no native loader state or computed outputs installed')
 for a,raw in [(NODE,node),(WRAPPER,struct.pack('<QQ',NODE,len(node))),(STACK,b'\xcc'*0x4000),
   (B+0x586f8,struct.pack('<Q',NODE)),(B+0x589a0,struct.pack('<Q',WRAPPER)),
   (B+0x58260,struct.pack('<QQ',B,PHYS)),(START,b'\xa5'*SPAN)]:c['blocks'].append(dict(address=a,data=raw.hex()))
 for off in [0x59250,0x59218,0x5b820,0x594e8,0x59af0]:c['blocks'].append(dict(address=B+off,data=(b'\xcc'*8).hex()))
 if cpu_known:c['cpu_profile']=dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
 c.update(abi(c));declare_inputs(k,c);return c

def cases(k=None):
 a=fixture(k);a['name']='software-BootKC-rs-workspace'
 b=fixture(k,cpu_known=False);b['name']='unknown-DCZVA-after-range-publication'
 c=fixture(k,missing_property=True);c['name']='missing-BootKC-rs-required-query'
 return[a,b,c]

def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[]
 @Read
 def read(_,pc,a,n,out):
  if any(a+j not in cells for j in range(n)):strict.append([1,pc,a,n]);return 0
  data=bytes(cells[a+j]for j in range(n));out[0]=int.from_bytes(data,'little');accesses.append(['r',pc,a,n,data.hex()]);return 1
 @Write
 def write(_,pc,a,n,value):
  if any(a+j not in cells for j in range(n)):strict.append([2,pc,a,n]);return 0
  data=(value&((1<<(n*8))-1)).to_bytes(n,'little');cells.update(enumerate(data,a));accesses.append(['w',pc,a,n,data.hex()]);return 1
 @Action
 def action(_,kind,pc,operand,out):
  assert kind==10 and pc==B+0x6ba24
  if 'cpu_profile'not in c:strict.append([3,pc,0xd50b7423,0]);return 0
  assert c['cpu_profile']==dict(dczid_el0=4,zva_el1_allowed=True,native_observation=False)
  aligned=operand&~63
  if any(aligned+j not in cells for j in range(64)):out[0]=2;strict.append([2,pc,aligned,64]);return 0
  events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
  for j in range(64):cells[aligned+j]=0;accesses.append(['w',pc,aligned+j,1,'00'])
  return 1
 @Invoke
 def invoke(_,p,out):
  q=p.contents;calls.append(debug.vr.pl.serial(q));out.contents.status=4;out.contents.stop=q.target;out.contents.missing=q.target;strict.append([4,q.target,q.target,0]);return 0
 bus=Bus(None,read,read,write,action);r=Result()
 lib.vm_sptm_boot_workspace_reference(C.byref(bus),c['entry'],(U*31)(*c['registers']),c['sp'],c['registers'][30],7,invoke,None,C.byref(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,stop=r.stop,result=debug.vr.pl.serial(r),strict=strict,architecture_events=events,calls=calls,accesses=accesses,blocks=blocks(cells))

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));ap.add_argument('--output',type=Path,default=Path('../../sptm-boot-workspace'));ap.add_argument('--targets-only',action='store_true');ap.add_argument('--reference-name',default='C');a=ap.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real73878 twice queries BootKC-rs using72858, computes workspace from raw software BootArgs, actually clears it before publishing pointers',expected='ordered access/RAM/architecture/strict matches linked C query and bzero, no supplied producer outputs',reject='any mismatch',native_boot_admission=False))
 w,d,source=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',source)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(a.firmware))
 inputs=load(ip);targets=[]
 for c in inputs:
  tp=out/(c['name']+'-target.json.gz')
  if not tp.exists():compressed(tp,zero.original(c,w,d))
  targets.append(load(tp))
 if a.targets_only:print([dict(name=c['name'],words=t['instructions'],strict=t['strict'])for c,t in zip(inputs,targets)]);return
 co=out/a.reference_name;co.mkdir(exist_ok=True);so=co/'reference.so';root=Path(__file__).parent
 b=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(root/n)for n in ['sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c']],'-o',str(so)],capture_output=True,text=True)
 (co/'build.log').write_text(b.stdout+b.stderr);assert not b.returncode,b.stderr
 lib=C.CDLL(str(so.resolve()));lib.vm_sptm_boot_workspace_reference.argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(Result)]
 checks=[]
 for c,t in zip(inputs,targets):
  gp=co/(c['name']+'-C.json.gz')
  if not gp.exists():compressed(gp,reference(lib,c))
  g=load(gp);escaped=[]
  if t['pending'] and t['pending'][-1]['target']==B+0x94a44:escaped=[[t['frame']['sp'],t['frame']['sp']+24]]
  private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
  def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
  ta,ga=beats(t['accesses']),beats(g['accesses']);diff={}
  if ta!=ga:
   j=next((j for j,(x,y)in enumerate(zip(ta,ga))if x!=y),min(len(ta),len(ga)));diff=dict(index=j,original=ta[max(0,j-2):j+6],C=ga[max(0,j-2):j+6],counts=[len(ta),len(ga)])
  tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(p)for p in tm if not private(p)and tm[p]!=gm[p]]
  save(co/(c['name']+'-difference.json'),dict(accesses=diff,RAM=ram[:24],original_strict=t['strict'],C=g['result'],escaped=escaped))
  assert not diff and not ram,(c['name'],diff,ram[:24])
  assert(g['status'],g['stop'],g['strict'])==(t['status'],t['stop'],t['strict']),(c['name'],g['strict'],t['strict'])
  assert g['architecture_events']==t['architecture_events']
  assert len(g['calls'])==len(t['pending'])
  for ca,pt in zip(g['calls'],t['pending']):
   assert all(ca[n]==pt[n]for n in ['pc','target','return_pc'])
   assert all(ca['arguments'][j]==pt['arguments'][j]for j in range(8)if ca['defined_argument_mask']>>j&1)
  checks.append(dict(name=c['name'],status='PASS',original_words=t['instructions'],public_accesses=len(ta),RAM_bytes=sum(not private(p)for p in tm),strict=t['strict']))
 result=dict(status='PASS_BOOTKC_RS_WORKSPACE',cases=checks,new_original_words=sum(t['instructions']for t in targets),successful_callee_services=0,native_boot_admission=False)
 save(out/'checks.json',result);print(result)
if __name__=='__main__':main()
