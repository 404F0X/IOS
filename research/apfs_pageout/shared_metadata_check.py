"""A same-SPTM-domain producer-to-XNU-library ABI case.

The source checkpoint is produced by the actual constructor's shared-state
suffix. It is a separate local ABI experiment: the APFS low-PA allocation,
waiting Frame and paused wakeup checkpoint are not resumed or combined.
"""
import ast,pathlib,os
setup=pathlib.Path(__file__).with_name('vm_page_check.py');nodes=[]
for node in ast.parse(setup.read_text()).body:
 if isinstance(node,ast.If) and isinstance(node.test,ast.Compare):break
 nodes.append(node)
exec(compile(ast.Module(body=nodes,type_ignores=[]),str(setup)+':engine-only','exec'))
SPTM=0xfffffff027000000

def initialize_source(source):
 b,a,f=fixture()
 # The finite SPTM RAM is the new constructor's actual output, including
 # the same88770 physical inventory and its produced dense metadata.
 b.declare(SPTM,source)
 f.pc=B+0x87268b0;f.sp=0x28e000;f.x[0]=SPTM+0xa5018+0xd0;f.x[30]=RETURN
 assert val(b,B+0x7ad6468,1)==0
 return b,a,f

if __name__=='__main__':
 producer=pathlib.Path(os.environ['SHARED_METADATA_PRODUCER_ROOT'])
 # Producer-specific checkpoint interpretation stays explicit at the
 # command line: no newest-directory selection or reconstructed outputs.
 source=(producer/os.environ.get('SHARED_METADATA_RAM','continued.ram.bin')).read_bytes()
 n=initialize_source(source);o=initialize_source(source);results=[]
 root=val(n[0],SPTM+0xa5018+0x108)
 start=val(n[0],SPTM+0xa5018+0xe8);end=val(n[0],SPTM+0xa5018+0xf0)
 assert start==0x800000000 and start<=root<end and val(n[0],SPTM+0xa5018+0xd0,4)==3
 dense=val(n[0],SPTM+0xa5018+0x110);record=dense+((root-start)>>14)*16
 expected=int(val(n[0],record,2)!=0)
 results.append(compare('constructor-state-to-real-libsptm-init',n,o,RETURN))
 assert n[2].x[0]==0 and val(n[0],B+0x7ad6468,1)==1
 pb,pa,pf=initialize_source(source);errors=[]
 Read=C.CFUNCTYPE(C.c_int,U,C.c_uint,C.POINTER(U));Write=C.CFUNCTYPE(C.c_int,U,C.c_uint,U)
 class API(C.Structure):_fields_=[('read',Read),('write',Write)]
 @Read
 def rd(address,width,out):
  try:
   if any(v in pb.uninitialized for v in range(address,address+width)):return 1
   out[0]=val(pb,address,width);return 0
  except Exception as e:errors.append(repr(e));return 1
 @Write
 def wr(address,width,value):
  try:pb.write_backing(address,int(value).to_bytes(width,'little'));pb.uninitialized.difference_update(range(address,address+width));return 0
  except Exception as e:errors.append(repr(e));return 1
 api=API(rd,wr);lib=C.CDLL(str(OUT/'shared_metadata.so'));status=U(0xdeadbeef)
 lib.shared_metadata_init.argtypes=[C.POINTER(API),U,C.POINTER(U)]
 lib.shared_metadata_check_inflight.argtypes=[C.POINTER(API),U,U,C.POINTER(U)]
 assert lib.shared_metadata_init(C.byref(api),SPTM+0xa5018+0xd0,C.byref(status))==0 and status.value==0,errors
 assert pb.regions==n[0].regions and pb.image.overlay==n[0].image.overlay
 output=0x310000
 for b,a,f in (n,o,(pb,pa,pf)):
  b.declare(output,b'\xa5');f.pc=B+0x8726ff8;f.x[0]=root;f.x[1]=output;f.x[30]=RETURN
 results.append(compare('real-same-domain-root-frame-inflight-query',n,o,RETURN))
 assert n[2].x[0]==0 and val(n[0],output,1)==expected
 assert lib.shared_metadata_check_inflight(C.byref(api),root,output,C.byref(status))==0 and status.value==0,errors
 assert pb.regions==n[0].regions and pb.image.overlay==n[0].image.overlay
 assert not errors and n[1].registers==o[1].registers and n[0].uninitialized==o[0].uninitialized==pb.uninitialized
 dump('shared-metadata-same-domain-state',*n)
 report=dict(checks=results,old_checks_reexecuted=False,independent_readable_init_and_dense_query_persistent_state_equal=True,
  producer_root=str(producer),source_ram=os.environ.get('SHARED_METADATA_RAM','continued.ram.bin'),
  source_argument=hex(SPTM+0xa5018+0xd0),produced=dict(ready=1,physical_begin=hex(start),physical_end=hex(end),dense_metadata=hex(dense)),
  request=dict(physical=hex(root),record=hex(record),inflight=expected,status=0),
  explicit_inputs=['local direct invocation of actual XNU libsptm_init with the independently produced same-domain SPTMArgs+d0 subobject; full constructor prefix and cross-monitor handoff remain pending','read-only query request uses the actual exported root PA, with one byte of caller output storage310000 initializedA5'],
  retained_apfs_checkpoint='runs/apfs-vm-page/vm-page-consumer-state.json',
  boundary='same-domain ABI case only: physBase800000000 source producer and dense frame metadata remain separate from APFS PA48d4000; its waiting/page/wakeup Frames remain in the original checkpoint; complete SPTMArgs prefix and real XNU handoff still require CPU/loader production')
 (OUT/'checks.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
