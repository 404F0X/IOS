"""Original static pointer writers, real workspace producer,73914 validation."""
from __future__ import annotations
import argparse,copy,ctypes as C,struct,subprocess
from pathlib import Path
import sptm_boot_image_descriptors_check as image
import sptm_optional_blobs_check as optional
import sptm_boot_workspace_check as workspace
import sptm_bzero_check as zero
from secure_dt_check import encode_node
from research.sptm_startup_memory.boot_layout_words import WORDS as LAYOUT_WORDS
from research.sptm_startup_memory.boot_caller_words import WORDS as CALLER_WORDS
from vnode_reference_check import U,Call,Bus,Invoke,Read,Write,Action,load,save,compressed,memory,put

HERE=Path(__file__).resolve().parent;B=image.B;ENTRY=B+0x73914;BOUNDARY=B+0x73b4c
FIXUP=B+0x737dc;FIXUP_END=B+0x73830;TABLE=B+0x58710;META=B+0xfb24
class Result(C.Structure):
 _fields_=[('pending',Call)]+[(n,U)for n in'value stop missing width reads writes actions queries order_index checked skipped previous_name previous_end fixup_slot fixup_value'.split()]+[('status',C.c_uint),('returned',C.c_uint)]


def static_table(k=None):
 """Inventory original chained nodes; decoded pointers are never installed."""
 im=image.debug.files(k)['sptm'];meta,mp=im.read(META,12);fmt,count,head=struct.unpack('<III',meta)
 assert(fmt,count)==(7,1);a=B+0x4000+head;chain=[]
 while a:
  raw,proof=im.read(a,8);value=int.from_bytes(raw,'little');chain.append(dict(address=a,raw=raw.hex(),source=proof))
  step=((value>>51)&0x7ff)*4
  if not step:break
  a=(a+step)&((1<<64)-1);assert len(chain)<10000
 nodes={r['address']:r for r in chain};needed=[]
 for a in range(TABLE,TABLE+15*16,16):
  row=copy.deepcopy(nodes[a]);value=int.from_bytes(bytes.fromhex(row['raw']),'little');assert not(value>>62)
  target=(B+0x4000+(value&0x7ffffffffff)+((value<<13)&0xff00000000000000))&((1<<64)-1)
  text,proof=im.read(target,32);row.update(target=target,target_raw=text.hex(),target_source=proof);needed.append(row)
 return dict(format=fmt,metadata=meta.hex(),metadata_source=mp,link_base=B+0x4000,chain_nodes=len(chain),
  head=B+0x4000+head,last=chain[-1]['address'],nodes=needed,
  scope='fifteen original nonauthenticated format7 chain nodes; per-node737DC..73830 ABI, not the whole438-node native fixup loop')


def bind(k=None):
 w,d,ws=workspace.bind(k);im=image.debug.files(k)['sptm'];receipts=[]
 expected=dict(LAYOUT_WORDS);expected.update(CALLER_WORDS)
 for lo,hi in[(FIXUP,FIXUP_END),(ENTRY,BOUNDARY),(B+0x74aac,B+0x74afc)]:
  raw,proof=im.read(lo,hi-lo);receipts.append(dict(entry=lo,end=hi,source=proof))
  for i in image.debug.vr.Cs(image.debug.vr.CS_ARCH_ARM64,image.debug.vr.CS_MODE_ARM).disasm(raw,lo):
   data=raw[i.address-lo:i.address-lo+4];assert int.from_bytes(data,'little')==expected[i.address-B][0],hex(i.address)
   w[i.address]=data;d[i.address]=(i.mnemonic,i.op_str)
 return w,d,dict(workspace=ws,ranges=receipts,static_table=static_table(k),words=[[pc,raw.hex(),*d[pc]]for pc,raw in sorted(w.items())])


def declare_inputs(k,c):
 table=static_table(k);im=image.debug.files(k)['sptm']
 optional.add(c,META,bytes.fromhex(table['metadata']),'actual original format7/count/head metadata',table['metadata_source'])
 for row in table['nodes']:
  optional.add(c,row['address'],bytes.fromhex(row['raw']),'raw original chain node; actual737DC/7382C must produce its pointer',row['source'])
  optional.add(c,row['target'],bytes.fromhex(row['target_raw']),'actual pointed-to original query literal',row['target_source'])
 for a,n,role in[(TABLE+15*16,8,'actual unused final73A80 table load'),(B+0x6d50,0x210,'original range/order diagnostic and AuxKC literal windows'),(B+0xe890,0x40,'original exception-return label')]:
  raw,proof=im.read(a,n);optional.add(c,a,raw,role,proof)
 workspace.declare_inputs(k,c);c['static_table_inventory']=table;return table


def fixture(plan,k=None,*,aux_disabled=False,change=None):
 c=image.fixture(plan,k);props=image.queries.plan_properties(plan)
 if aux_disabled:
  props['AuxKC-ro']=props['AuxKC-rx']=struct.pack('<QQ',(1<<64)-1,(1<<64)-1)
 for name,pair in(change or{}).items():props[name]=struct.pack('<QQ',*pair)
 node=encode_node(props);c['blocks']=[b for b in c['blocks']if b['address']!=image.NODE]
 optional.add(c,image.NODE,node,'raw analysis ADT; extra AuxKC disabled pairs are explicit software controls, never source defaults')
 put(c,image.WRAPPER+8,len(node),8);c['serialized_node']=node.hex();c['image_descriptor_geometry']['node_size']=len(node)
 phys=plan['allocation_abi']['physical_base'];pa,span=plan['memory_map']['BootKC-rs'];start=(B+pa-phys)&((1<<64)-1)
 for a,data,role in[(B+0x58260,struct.pack('<QQ',B,phys),'explicit software BootArgs virt/phys function ABI'),
  (start,b'\xa5'*span,'raw software backing at the source BootKC-rs mapped VA; actual producer clears all bytes')]:optional.add(c,a,data,role)
 for off in(0x59250,0x59218,0x5b820,0x594e8,0x59af0):optional.add(c,B+off,b'\xcc'*8,'raw workspace publication storage, no completed pointer supplied')
 c.update(cpu_profile=copy.deepcopy(zero.CPU),aux_disabled_software_control=aux_disabled,raw_property_changes={n:list(pair)for n,pair in(change or{}).items()},
  software_ABI='original source-prefix analysis ADT, raw format7 table nodes, explicit virt/phys and Normal-RAM DCZID4 ABI; actual workspace C produces all five pointers',
  workspace_geometry=dict(start=start,span=span,physical=pa,physical_base=phys),entry=ENTRY,stop_pc=BOUNDARY)
 declare_inputs(k,c);return c


def cases(plan,k=None):
 a=fixture(plan,k);a['name']='source-prefix-missing-AuxKC'
 b=fixture(plan,k,aux_disabled=True);b['name']='software-AuxKC-disabled-complete-order'
 pa,n=plan['memory_map']['TXM-rx'];c=fixture(plan,k,aux_disabled=True,change={'TXM-rx':(pa+0x4000,n)});c['name']='software-nonadjacent-TXM-rx'
 _,n=plan['memory_map']['TXM-ro'];d=fixture(plan,k,aux_disabled=True,change={'TXM-ro':(0,n)});d['name']='software-invalid-zero-PA'
 pa,n=plan['memory_map']['BootKC-ro'];rs,rsn=plan['memory_map']['BootKC-rs']
 e=fixture(plan,k,aux_disabled=True,change={'BootKC-ro':(rs+rsn+0x4000,n)});e['name']='software-workspace-below-ro-bound'
 pa,n=plan['memory_map']['TrustCache'];allocated=(n+0x3fff)&~0x3fff
 f=fixture(plan,k,aux_disabled=True,change={'TrustCache':(pa,allocated)});f['name']='software-AuxKC-disabled-aligned-TC-diagnostic'
 return[a,b,c,d,e,f]


def abi(c,entry=ENTRY,*,slot=None,frame=None):
 if frame is not None:return dict(entry=entry,registers=list(frame['x']),sp=frame['sp'],initial_q=frame['q'],initial_nzcv=frame['nzcv']<<28,stop_pc=BOUNDARY)
 x=list(c['registers']);x[30]=image.RETURN
 if entry==FIXUP:
  assert slot is not None;x[10]=c['static_table_inventory']['format'];x[13]=B+0x4000;x[14]=slot;stop=FIXUP_END
 elif entry==workspace.ENTRY:stop=ENTRY
 else:
  x[21]=B+0x58260;x[22]=x[23]=x[24]=x[25]=B+0x59000;x[26]=B+0x5b000;stop=BOUNDARY
 return dict(entry=entry,registers=x,sp=c['sp'],initial_q=c['initial_q'],initial_nzcv=c['initial_nzcv'],stop_pc=stop)


def packed_blocks(cells,template):
 return[dict(address=b['address'],data=bytes(cells[b['address']+j]for j in range(len(bytes.fromhex(b['data'])))).hex())for b in template['blocks']]


def replay(c,t):
 """Exact ordered-read reuse, starting only from this recipient's own bytes."""
 cells=memory(c['blocks']);reads=0
 for mode,pc,a,n,data in t['accesses']:
  raw=bytes.fromhex(data);assert all(a+j in cells for j in range(n)),('missing reuse backing',hex(pc),hex(a))
  if mode=='r':assert bytes(cells[a+j]for j in range(n))==raw,('reuse input changed',hex(pc),hex(a));reads+=1
  else:cells.update(enumerate(raw,a))
 c['blocks']=packed_blocks(cells,c);return dict(passed=True,ordered_reads=reads,accesses=len(t['accesses']),guest_words_reexecuted=0)


def aggregate(stages):
 t=copy.deepcopy(stages[-1]);t.update(initial_frame=stages[0]['initial_frame'],instructions=sum(s['instructions']for s in stages))
 for name in('trace','accesses','architecture_events','pending'):t[name]=[row for s in stages for row in s[name]]
 return t


def fixups_original(c,w,d,out):
 target=out/'fixups-target.json.gz'
 if target.exists():return load(target)
 current=copy.deepcopy(c);stages=[];directory=out/'fixups';directory.mkdir(exist_ok=True)
 for i,row in enumerate(c['static_table_inventory']['nodes']):
  current.update(abi(c,FIXUP,slot=row['address']));ip=directory/(str(i)+'-input.json.gz');tp=directory/(str(i)+'-target.json.gz')
  if not ip.exists():compressed(ip,current)
  if not tp.exists():compressed(tp,zero.original(load(ip),w,d))
  t=load(tp);assert not t['status']and t['stop']==FIXUP_END
  current['blocks']=copy.deepcopy(t['blocks']);stages.append(t)
 result=aggregate(stages);result['per_node_function_ABIs']=True;compressed(target,result);return result


def prepare(inputs,w,d,out):
 fix=fixups_original(inputs[0],w,d,out);targets=[];ws_control=None;new_words=fix['instructions'];proofs=[]
 for i,c in enumerate(inputs):
  own=copy.deepcopy(c);proof=replay(own,fix);proof.update(name=c['name'],scope='actual static pointer writers');proofs.append(proof)
  wp=out/(c['name']+'-workspace-target.json.gz')
  if i<2:
   a=abi(c,workspace.ENTRY);own.update(a);ip=out/(c['name']+'-workspace-input.json.gz')
   if not ip.exists():compressed(ip,own)
   if not wp.exists():compressed(wp,zero.original(load(ip),w,d))
   ws=load(wp);assert not ws['status']and ws['stop']==ENTRY;new_words+=ws['instructions']
   own['blocks']=copy.deepcopy(ws['blocks'])
   if i==1:ws_control=ws
  else:
   ws=ws_control;assert ws is not None
   assert ws['initial_frame']['x']==abi(c,workspace.ENTRY)['registers']and ws['initial_frame']['sp']==c['sp']
   proof=replay(own,ws);proof.update(name=c['name'],scope='unchanged workspace producer, all ordered reads checked');proofs.append(proof)
  a=abi(c,frame=ws['frame']);own.update(a);ip=out/(c['name']+'-range-input.json.gz');tp=out/(c['name']+'-range-target.json.gz')
  if not ip.exists():compressed(ip,own)
  if not tp.exists():compressed(tp,zero.original(load(ip),w,d))
  rt=load(tp);new_words+=rt['instructions'];combined=aggregate([fix,ws,rt]);combined['range_instructions']=rt['instructions']
  combined['workspace_instructions']=ws['instructions'];combined['fixup_instructions']=fix['instructions']
  cp=out/(c['name']+'-target.json.gz')
  if not cp.exists():compressed(cp,combined)
  targets.append(load(cp))
 save(out/'ordered-prefix-reuse.json',dict(proofs=proofs,new_original_words=new_words,old_passed_scopes_reexecuted=0,
  note='fifteen scoped pointer writers executed once; two distinct raw-node-count workspace inputs executed once each; other controls reuse the second workspace only after full read proof'))
 return targets,new_words


def reference(lib,c):
 cells=memory(c['blocks']);accesses=[];strict=[];events=[];calls=[];results=[]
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
  assert kind==10 and pc==B+0x6ba24 and c['cpu_profile']==zero.CPU
  aligned=operand&~63;out[0]=0
  if any(aligned+j not in cells for j in range(64)):out[0]=2;strict.append([2,pc,aligned,64]);return 0
  events.append(dict(kind='dc_zva',pc=pc,word=0xd50b7423,operand=operand,aligned=aligned,bytes=64))
  for j in range(64):cells[aligned+j]=0;accesses.append(['w',pc,aligned+j,1,'00'])
  return 1
 @Invoke
 def invoke(_,p,out):
  calls.append(image.debug.vr.pl.serial(p.contents));out.contents.status=4;out.contents.stop=p.contents.target;out.contents.missing=p.contents.target;return 0
 bus=Bus(None,read,read,write,action)
 for row in c['static_table_inventory']['nodes']:
  a=abi(c,FIXUP,slot=row['address']);r=Result()
  lib.vm_sptm_boot_range_order_reference(C.byref(bus),FIXUP,(U*31)(*a['registers']),a['sp'],image.RETURN,7,invoke,None,C.byref(r));results.append(image.debug.vr.pl.serial(r));assert not r.status
 a=abi(c,workspace.ENTRY);ws=workspace.Result()
 lib.vm_sptm_boot_workspace_reference(C.byref(bus),workspace.ENTRY,(U*31)(*a['registers']),a['sp'],image.RETURN,7,invoke,None,C.byref(ws));results.append(image.debug.vr.pl.serial(ws));assert not ws.status
 a=abi(c);r=Result()
 lib.vm_sptm_boot_range_order_reference(C.byref(bus),ENTRY,(U*31)(*a['registers']),a['sp'],image.RETURN,7,invoke,None,C.byref(r));results.append(image.debug.vr.pl.serial(r))
 if r.status and not strict:strict.append([r.status,r.stop,r.missing,r.width])
 return dict(status=r.status,result=image.debug.vr.pl.serial(r),results=results,strict=strict,calls=calls,accesses=accesses,
  architecture_events=events,blocks=packed_blocks(cells,c))


def build(out):
 out=Path(out);out.mkdir(parents=True,exist_ok=True);units=['sptm_boot_range_order.c','sptm_boot_workspace.c','sptm_debug_header.c','sptm_bzero.c']
 for name in units+[name[:-2]+'.h'for name in units]:
  p=out/name
  if not p.exists():p.write_bytes((HERE/name).read_bytes())
  assert p.read_bytes()==(HERE/name).read_bytes(),'changed C/header requires new --reference-name'
 so=out/'reference.so'
 if not so.exists():
  p=subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',*[str(HERE/n)for n in units],'-o',str(so)],capture_output=True,text=True)
  (out/'build.log').write_text(p.stdout+p.stderr);assert not p.returncode,p.stderr
 lib=C.CDLL(str(so.resolve()))
 for fn,result in[('vm_sptm_boot_range_order_reference',Result),('vm_sptm_boot_workspace_reference',workspace.Result)]:getattr(lib,fn).argtypes=[C.POINTER(Bus),U,C.POINTER(U),U,U,C.c_uint,Invoke,C.c_void_p,C.POINTER(result)]
 return lib


def compare(c,t,g,out):
 r=g['result'];errors=[];difference={};escaped=[]
 if t['pending']:
  pc=t['pending'][-1]['pc'];n={B+0x73af4:48,B+0x73b24:32,B+0x74af8:16,B+0x72904:24,B+0x72920:24}.get(pc,0)
  if n:escaped=[[t['frame']['sp'],t['frame']['sp']+n]]
 private=lambda a:any(lo<=a<hi for lo,hi in c['private_ranges'])and not any(lo<=a<hi for lo,hi in escaped)
 def beats(rows):return[[m,pc,a+j,min(8,n-j),data[j*2:(j+min(8,n-j))*2]]for m,pc,a,n,data in rows if not private(a)for j in range(0,n,8)]
 ta,ga=beats(t['accesses']),beats(g['accesses'])
 if ta!=ga:
  j=next((j for j,(a,b)in enumerate(zip(ta,ga))if a!=b),min(len(ta),len(ga)));errors.append('ordered public access');difference=dict(index=j,original=ta[max(0,j-3):j+8],C=ga[max(0,j-3):j+8],counts=[len(ta),len(ga)])
 tm,gm=memory(t['blocks']),memory(g['blocks']);ram=[hex(a)for a in tm if not private(a)and tm[a]!=gm[a]]
 if ram:errors.append('applicable RAM')
 if(t['status'],t['stop'],t['strict'])!=(g['status'],r['stop'],g['strict']):errors.append('strict')
 if t['architecture_events']!=g['architecture_events']:errors.append('architecture')
 if len(t['pending'])!=len(g['calls']):errors.append('pending count')
 for p,q in zip(t['pending'],g['calls']):
  if any(p[n]!=q[n]for n in('pc','target','return_pc'))or any(p['arguments'][j]!=q['arguments'][j]for j in range(8)if q['defined_argument_mask']&(1<<j)):errors.append('pending arguments')
 if r['returned']:errors.append('internal boundary returned')
 if not t['status']and(r['value']!=t['frame']['x'][0]or r['stop']!=BOUNDARY):errors.append('boundary value')
 if c['name']=='source-prefix-missing-AuxKC'and(t['strict']!=[[1,B+0x73aa0,0,8]]or r['order_index']!=4):errors.append('actual missing AuxKC frontier')
 if c['name']=='software-AuxKC-disabled-complete-order':
  if(r['queries'],r['order_index'],r['checked'],r['skipped'],r['pending']['pc'])!=(9,6,4,2,B+0x73af4):errors.append('actual full-length TrustCache gap')
 if c['name']=='software-AuxKC-disabled-aligned-TC-diagnostic'and(r['queries'],r['order_index'],r['checked'],r['skipped'])!=(18,16,14,2):errors.append('full order counts')
 save(out/(c['name']+'-difference.json'),dict(errors=errors,accesses=difference,RAM=ram[:24],strict=[t['strict'],g['strict']],C_result=r,escaped_stack=escaped))
 return dict(name=c['name'],status='FAIL'if errors else'PASS',errors=errors,fixup_words=t['fixup_instructions'],workspace_words=t['workspace_instructions'],range_words=t['range_instructions'],composed_words=t['instructions'],public_accesses=len(ta),applicable_RAM_bytes=sum(not private(a)for a in tm),stop=hex(t['stop']),strict=t['strict'],result=r,escaped_stack=escaped)


def attempt_image_reuse(out,c,t,parent):
 assert not t['status']and t['stop']==BOUNDARY
 old=load(Path(parent)/'source-prefix-image-descriptors-target.json.gz');own=copy.deepcopy(c);own['blocks']=copy.deepcopy(t['blocks'])
 try:proof=replay(own,old)
 except AssertionError as e:
  save(out/'image-reuse-attempt-v2.json',dict(passed=False,reason=str(e),source_target=str(Path(parent)/'source-prefix-image-descriptors-target.json.gz'),
   source_prefix_case_blocked_at='73AA0 missing AuxKC-ro dereference',software_control='AuxKC-disabled properties change original query bounds/node-count reads',
   original_image_or_optional_reexecuted=False,completion='complete range/order control stops73B4C; no image target was transplanted'))
 else:save(out/'image-reuse-attempt-v2.json',dict(proof,passed=True))


def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--plan',type=Path,default=Path('../../sptm-loader-plan/large-prefix.json'));p.add_argument('--firmware',type=Path,default=Path('../recovered-artifacts/firmware'));p.add_argument('--image-parent',type=Path,default=Path('../../sptm-boot-image-descriptors'));p.add_argument('--output',type=Path,default=Path('../../sptm-boot-range-order'));p.add_argument('--targets-only',action='store_true');p.add_argument('--reference-name',default='C2');p.add_argument('--reuse-reference',default='C');a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=True)
 if not(out/'experiment.json').exists():save(out/'experiment.json',dict(hypothesis='real original format7 table-node writers plus existing source-prefix BootKC-rs workspace producer can feed73914 range and16-property-order validation without borrowed pointers or completed globals',expected='source21-field prefix reaches missing AuxKC-ro NULL read73AA0; software disabled AuxKC pairs expose real TrustCache allocation gap; only separate AuxKC-disabled plus allocation-length diagnostic completes16 checks; other controls reach exact panic',reject='any public ordered access/RAM/strict/architecture/pending difference, silently inserted AuxKC sentinel, completed workspace/table input or old scope rerun',native_boot_admission=False,source_plan=str(a.plan)))
 plan=load(a.plan);pp=out/'plan.json.gz'
 if not pp.exists():compressed(pp,plan)
 assert load(pp)==plan
 w,d,src=bind(a.firmware)
 if not(out/'source.json').exists():save(out/'source.json',src)
 ip=out/'inputs.json.gz'
 if not ip.exists():compressed(ip,cases(plan,a.firmware))
 inputs=load(ip);fresh=cases(plan,a.firmware)
 assert fresh[:len(inputs)]==inputs,'changed existing case requires a new output directory'
 if len(fresh)>len(inputs):
  ep=out/'experiment-v2.json'
  if not ep.exists():save(ep,dict(hypothesis='source full TrustCache length leaves a gap before BootKC-rx; a separate software length-equals-allocation control completes16 checks',observed_first_hypothesis='original and C both reach73AF4: expected_end3002067600 versus nextPA3002068000',expected='new diagnostic input reaches73B4C; source plan and existing five targets unchanged',reject='any comparison mismatch or diagnostic pair written back to source plan'))
  ip=out/'inputs-v2.json.gz'
  if not ip.exists():compressed(ip,fresh)
  inputs=load(ip);assert inputs==fresh
 targets,new_words=prepare(inputs,w,d,out)
 if a.targets_only:print(dict(new_original_words=new_words,stops=[(c['name'],hex(t['stop']),t['strict'])for c,t in zip(inputs,targets)]));return
 co=out/a.reference_name;lib=build(co);own=cases(plan,a.firmware);assert own==inputs;rows=[]
 for c,t in zip(own,targets):
  cp=co/(c['name']+'-C.json.gz')
  if not cp.exists():
   prior=out/a.reuse_reference/(c['name']+'-C.json.gz')if a.reuse_reference else None
   if prior is not None and prior.exists():
    for source in co.glob('*.c'):assert source.read_bytes()==(prior.parent/source.name).read_bytes()
    for source in co.glob('*.h'):assert source.read_bytes()==(prior.parent/source.name).read_bytes()
    compressed(cp,load(prior))
   else:compressed(cp,reference(lib,c))
  rows.append(compare(c,t,load(cp),co))
 attempt_image_reuse(out,inputs[-1],targets[-1],a.image_parent)
 failures=[r['name']for r in rows if r['errors']];result=dict(status='FAIL'if failures else'PASS_SPTM_BOOT_RANGE_ORDER',cases=rows,new_original_words=new_words,failures=failures,
  source_prefix_frontier=dict(pc=B+0x73aa0,address=0,width=8,property='AuxKC-ro'),software_disabled_AuxKC_is_source_default=False,
  image_optional_joined=False,old_passed_scopes_reexecuted=0,successful_callee_services=0,static_chain_nodes=src['static_table']['chain_nodes'],actual_table_node_writers=15)
 save(co/'checks.json',result)
 if not failures:save(out/'checks.json',result)
 print(dict(status=result['status'],new_original_words=new_words,cases=len(rows),failures=failures));assert not failures,failures
if __name__=='__main__':main()
