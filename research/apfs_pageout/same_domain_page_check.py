"""Use an actual AVAILABLE, unconsumed same-domain page through VM queries."""
import ast,pathlib,json,os
setup=pathlib.Path(__file__).with_name('vm_page_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
SPTM=0xfffffff027000000;PAGE=B+0x320000
producer=pathlib.Path('runs/sptm-shared-export/20261210T091840.862618Z')
source=(producer/'continued.ram.bin').read_bytes()
metadata_checkpoint=json.loads(pathlib.Path('runs/apfs-shared-metadata/shared-metadata-same-domain-state.json').read_text())

def source_value(address,n=8):return int.from_bytes(source[address-SPTM:address-SPTM+n],'little')
def available_inventory():
 base=source_value(SPTM+0x5bb40);dense=source_value(SPTM+0x594e0);rows=[]
 for i in range(source_value(SPTM+0xa5410,4)):
  r=SPTM+0xa5418+i*40;name=source_value(r);name=source[name-SPTM:name-SPTM+64].split(b'\0')[0].decode()
  rows.append(dict(index=i,name=name,kind=source_value(r+8,1),begin=source_value(r+16),pages=source_value(r+32,4),flags=source_value(r+36,1)))
 available=[r for r in rows if r['name']=='AVAILABLE' and r['kind']==0 and r['flags']==0];assert len(available)==1
 row=available[0];used=[]
 for start,count in ((0x59208,0x5920c),(0x59210,0x59214),(0x59200,0x59204)):
  a=source_value(SPTM+start,4);n=source_value(SPTM+count,4);used.append((base+(a<<14),base+((a+n)<<14)))
 reserved=[(r['begin'],r['begin']+(r['pages']<<14))for r in rows if r is not row]
 for j in range(row['pages']):
  pa=row['begin']+(j<<14);record=dense+((pa-base)>>14)*16
  if any(a<=pa<b for a,b in used+reserved):continue
  if source[record-SPTM:record-SPTM+16]!=bytes(16):continue
  return dict(physical=pa,ppnum=pa>>14,metadata=record,metadata_bytes=bytes(16).hex(),descriptor=row,pools=used,reserved=reserved)
 raise AssertionError('no unconsumed AVAILABLE kind0 frame')

inventory=available_inventory();PPNUM=inventory['ppnum']
def prepare():
 b,a,f=fixture()
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in checkpoint['memory'].items()}
 storage=ns['StrictImage'](raw,0x6fa010,{},a.pac);b.image.segments.extend(s for s in storage.segments if s not in b.image.segments)
 b.image.fixups=fixups;b.image.fixup_bytes={a+j:a for a in fixups for j in range(8)}
 b.image.overlay={int(k,16):v for k,v in checkpoint['image_overlay'].items()};b.uninitialized=set(checkpoint['uninitialized'])
 a.pac.tokens={(k,m,t):p for k,m,t,p in checkpoint['software_pac_tokens']};a.registers=dict(checkpoint['architecture_registers'])
 restore_frame(f,checkpoint['frame']);assert f.pc==B+0x810eba4
 b.declare(SPTM,source)
 # Restore only actual accepted libsptm_init stores, not guessed values or
 # the unrelated kernel fixture surrounding that same-domain ABI probe.
 for kind,pc,address,data in metadata_checkpoint['accesses']:
  if kind=='w' and B+0x87268b0<=pc<B+0x8726990:
   payload=bytes.fromhex(data);b.write_backing(address,payload);b.uninitialized.difference_update(range(address,address+len(payload)))
 b.declare(PAGE,bytes([0xa5])*56)
 b.write_backing(BOOTARGS+0x6c,b'wqsize=48 colors=1\0')
 assert val(b,B+0x7ad6468,1)==1 and val(b,B+0x7ad6480)==0x800000000
 assert val(b,B+0xab81af0)==0xc2030 and val(b,B+0xaba0fa4,4)==0
 f.pc=B+0x8735afc;f.sp=0x28f000
 return b,a,f

def reuse_produced():
 b,a,f=prepare();saved=json.loads((OUT/'same-domain-page-free-state.json').read_text())
 b.regions={int(k,16):bytearray.fromhex(v) for k,v in saved['memory'].items()};b.image.overlay={int(k,16):v for k,v in saved['image_overlay'].items()}
 a.pac.tokens={(k,m,t):p for k,m,t,p in saved['software_pac_tokens']};a.registers=dict(saved['architecture_registers'])
 for row in saved['accesses']:
  if row[0]=='w':b.uninitialized.difference_update(range(row[2],row[2]+len(bytes.fromhex(row[3]))))
 restore_frame(f,saved['frame']);return b,a,f

if __name__=='__main__':
 reuse=os.environ.get('SAME_DOMAIN_REUSE_PRODUCER')=='1';results=[]
 if reuse:
  n=reuse_produced();o=reuse_produced();pb,pa,pf=reuse_produced()
  for label in ('same-domain-real-color-queue-producer','same-domain-real-nonarray-page-init','same-domain-real-page-release','same-domain-real-color-limit'):
   row=json.loads((OUT/(label+'-boundary.json')).read_text());row['reused_successful_original_comparison']=True;results.append(row)
 else:
  n=prepare();o=prepare()
  results.append(compare('same-domain-real-color-queue-producer',n,o,B+0x8735b90))
  for b,a,f in (n,o):
   f.pc=B+0x810680c;f.x[11]=PAGE;f.x[12]=0xc2000;f.x[10]=0xc2030;f.x[8]=PPNUM
  results.append(compare('same-domain-real-nonarray-page-init',n,o,B+0x810683c))
  assert val(n[0],PAGE+48,4)==PPNUM
  for b,a,f in (n,o):f.pc=B+0x8106ccc;f.x[0]=PAGE;f.x[30]=RETURN
  results.append(compare('same-domain-real-page-release',n,o,RETURN))
  for b,a,f in (n,o):f.pc=B+0x8736080;f.sp=0x28f000;f.x[28]=B+0x7ad5000
  results.append(compare('same-domain-real-color-limit',n,o,B+0x8736110))
  pb,pa,pf=prepare()
 errors=[]
 Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U));Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
 class API(C.Structure):_fields_=[('read',Read),('write',Write)]
 @Read
 def rd(address,width,out):
  try:out[0]=val(pb,address,width);return 0
  except Exception as e:errors.append(repr(e));return 1
 @Write
 def wr(address,width,value):
  try:pb.write_backing(address,int(value).to_bytes(width,'little'));pb.uninitialized.difference_update(range(address,address+width));return 0
  except Exception as e:errors.append(repr(e));return 1
 api=API(rd,wr);lib=C.CDLL(str(OUT/'same_domain_page.so'));lib.same_domain_page_publish.argtypes=[C.POINTER(API),U,U]
 if not reuse:assert lib.same_domain_page_publish(C.byref(api),PAGE,PPNUM)==0,errors
 for address in pb.regions:
  if address in (0x280000,0x30000):continue
  assert pb.regions[address]==n[0].regions[address],('readable producer',hex(address))
 assert pb.image.overlay==n[0].image.overlay and pb.uninitialized==n[0].uninitialized
 if not reuse:dump('same-domain-page-free-state',*n)
 import same_domain_page_ordering as ordering
 ns['Original']=ordering.original_type(ns['Original'])
 ordered=[]
 for b,a,f in (n,o):
  restore_frame(f,checkpoint['frame']);ordered.append((b,ordering.architecture(a,b,ns['Arch']),f))
 n,o=ordered
 results.append(compare('same-domain-page-grab-to-ownership-query',n,o,B+0x8726e18))
 assert n[2].x[0]==inventory['physical'] and n[2].x[1]==0
 assert val(n[0],B+0xaba0fa4,4)==0 and val(n[0],PAGE+36,4)==0x40000
 # Separate independent C query over the real source row: inflight0 is
 # distinct from the ownership-sensitive last-mapping status4.
 output=0x310000;pb.declare(output,b'\xa5');first=U();last=U();lib.same_domain_dense_queries.argtypes=[C.POINTER(API),U,U,C.POINTER(U),C.POINTER(U)]
 assert lib.same_domain_dense_queries(C.byref(api),inventory['physical'],output,C.byref(first),C.byref(last))==0
 assert first.value==0 and last.value==4 and val(pb,output,1)==0
 results.append(compare('same-domain-real-available-kind-query-error',n,o,B+0x810c650))
 assert n[2].x[0]==last.value
 results.append(compare('same-domain-ownership-error-to-real-panic',n,o,B+0x872d078))
 assert n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized
 assert n[1].read_completion==o[1].read_completion and len(n[1].read_completion['barriers'])==1
 dump('same-domain-page-ownership-state',*n)
 path=OUT/'same-domain-page-ownership-state.json';saved=json.loads(path.read_text());saved['uninitialized']=sorted(n[0].uninitialized);saved['paused_wakeup_frame']=checkpoint['paused_wakeup_frame'];saved['retained_page_wait_frame']=checkpoint['frame'];saved['normal_memory_ordering']=dict(profile=n[1].profile,state=n[1].read_completion);path.write_text(json.dumps(saved,indent=2))
 report=dict(checks=results,old_checks_reexecuted=False,inventory=inventory,
  independent_readable_page_producer_and_ownership_query_equal=True,
  produced=dict(free_count_after_release=1,free_count_after_grab=0,free_descriptor=hex(PAGE),ppnum=hex(PPNUM),physical=hex(inventory['physical']),inflight_status=first.value,inflight=0,last_mapping_status=last.value,page_q_state=4),
  explicit_inputs=['finite56B non-array vm_page_with_ppnum storage atkernelVA320000 and one actual unconsumed AVAILABLE-kind0 LAB page selected from the same SPTM producer inventory','accepted actual libsptm_init write footprint restored with its original SPTM RAM; no replay of its old check','explicit caller Frame for the inlined vm_page_init writer and colors=1 boot argument','one serial PE, synchronous Normal-memory Bus reads, no asynchronous memory/device requests; DMB ISHLD validates completed reads before admitting later accesses'],
  ordering=n[1].read_completion,
  endpoint=hex(n[2].pc),boundary='sptm_check_inflight succeeds0/output0 for actual AVAILABLE page; sptm_frame_is_last_mapping returns4 because kind0 lacks XNU frame ownership; real grabber branches810c650->810cac0 and calls panic872d078. The actual AVAILABLE-to-XNU handoff/retype producer is absent. kmem/waitq return remains pending; no ready/query/kmem result injected.')
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
