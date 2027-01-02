"""Readable root allocator prefix, plus one new produced-head insmntque case.

Root constructor original-word outputs are loaded; they are not reexecuted.
"""
import subprocess
from root_alloc import *

U=C.c_uint64
Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Pointer=C.CFUNCTYPE(C.c_int,C.c_void_p,U,U,C.c_int,C.POINTER(U))
class Services(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write),('pointer',Pointer)]
class Result(C.Structure):_fields_=[('stop_pc',U),('mount',U),('label_zone',U),('label_flags',U)]
class AssocResult(C.Structure):_fields_=[('stop_pc',U),('mount',U),('queue',U)]

def flatten(rows,stack,size):
    return [(r[2]+i,v) for r in rows if r[0]=='w' and not stack<=r[2]<stack+size
            for i,v in enumerate(bytes.fromhex(r[3]))]

def readable_model(b,a,function,args,target,effects,stack,size,result):
    errors=[];writes=[]
    @Read
    def rd(_,address,dst,n):
        try:C.memmove(dst,b.read_backing(address,n),n);return 0
        except Exception as e:errors.append(str(e));return -1
    @Write
    def wr(_,address,src,n):
        try:
            value=C.string_at(src,n);b.write_backing(address,value);writes.extend((address+i,v) for i,v in enumerate(value));return 0
        except Exception as e:errors.append(str(e));return -1
    @Pointer
    def ptr(_,pointer,modifier,auth,out):
        try:out[0]=a.pac.auth(pointer,modifier,'da') if auth else a.pac.sign(pointer,modifier,'da');return 0
        except Exception as e:errors.append(str(e));return -1
    services=Services(None,rd,wr,ptr)
    rc=function(C.byref(services),*args,C.byref(result));assert not errors,errors
    assert writes==flatten(effects,stack,size),'ordered persistent write bytes'
    masks={r[2]+i for r in effects if r[0]=='w' and stack<=r[2]<stack+size for i in range(len(bytes.fromhex(r[3])))}
    for start,contents in b.regions.items():
        expected=bytes.fromhex(target['memory'][hex(start)])
        assert all(v==expected[i] or start+i in masks for i,v in enumerate(contents)),('persistent memory',hex(start))
    assert b.image.overlay=={int(k,16):v for k,v in target['image_overlay'].items()},'image overlay'
    return rc,dict(ordered_persistent_write_bytes_equal=True,all_persistent_regions_and_overlay_equal=True,
                  compiler_save_bytes_excluded=len(masks),pointer_service='retained explicit SoftwarePAC identity ABI')

HELPER_STACK=0x380000
def association_input():
    state=restore('post-allocation-production');b,a,f=state
    b.declare(HELPER_STACK,b'\xCC'*0x10000)
    f.pc=ENTRY;f.sp=HELPER_STACK+0xFF00;f.x[0]=VNODE;f.x[1]=MOUNT;f.x[30]=RETURN;f.error=f.detail=0
    return state

def exercise():
    native=json.loads((OUT/'checks.json').read_text())
    so=OUT/'root_alloc-readable.so'
    subprocess.run(['cc','-std=c11','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(so),
        str(ROOT/'research/vfs_mount/root_alloc.c'),str(ROOT/'research/vfs_mount/association.c')],check=True)
    lib=C.CDLL(str(so));lib.vfs_root_post_alloc.argtypes=[C.POINTER(Services)]+[U]*5+[C.POINTER(Result)]
    b,a,f=restore('post-allocation-input')
    target=json.loads((OUT/'post-allocation-production-state.json').read_text());effects=json.loads((OUT/'post-allocation-effects.json').read_text())
    result=Result();rc,readable=readable_model(b,a,lib.vfs_root_post_alloc,[B,THREAD,MOUNT,VFSTABLE,DEVNAME],target,effects,CALL_STACK,0x10000,result)
    assert rc==1 and result.stop_pc==B+0x8089564 and result.label_zone==result.label_flags==4
    assert fields(b,a)==native['fields']
    readable.update(result='PASS',stop_pc=hex(result.stop_pc),label_zone=4,label_flags=4,saved_target_case_reexecuted=False)
    (OUT/'readable-checks.json').write_text(json.dumps(readable,indent=2)+'\n')

    # A separate real helper invocation consumes these exact target-produced
    # queues while both original constructor Frames stay archived.
    n=association_input();o=association_input();dump('root-produced-head-association-input-state',*n)
    before_preemption=val(n[0],THREAD+0x1A8,4);first=len(n[0].log)
    row=compare('root-produced-head-insmntque',n,o,RETURN)
    assert n[2].pc==RETURN and val(n[0],MOUNT+0x40)==VNODE and val(n[0],VNODE+0x28)==MOUNT+0x40
    assert val(n[0],MOUNT+0x48)==VNODE+0x20 and val(n[0],MOUNT+0x10,4)==val(n[0],VNODE+0xB4,4)==1
    assert val(n[0],THREAD+0x1A8,4)==before_preemption==4
    assert n[1].pac.auth(val(n[0],VNODE+0xD8),(VNODE+0xD8)|(0xD6EF<<48),'da')==MOUNT
    dump('root-produced-head-association-state',*n)
    combined=OUT/'root-produced-head-association-state.json';saved=json.loads(combined.read_text())
    saved['pending_constructor']=dict(frame=target['frame'],error=native['post_allocation_error'],detail=native['post_allocation_detail'],
        source_checkpoint=str(OUT/'post-allocation-production-state.json'),true_entry_checkpoint=native['pending_constructor'])
    combined.write_text(json.dumps(saved,indent=2)+'\n')
    assoc_effects=n[0].log[first:]
    (OUT/'root-produced-head-association-effects.json').write_text(json.dumps(assoc_effects,indent=2)+'\n')
    lib.vfs_insmntque.argtypes=[C.POINTER(Services)]+[U]*4+[C.POINTER(AssocResult)]
    b,a,f=association_input();ar=AssocResult()
    rc,assoc_readable=readable_model(b,a,lib.vfs_insmntque,[B,THREAD,VNODE,MOUNT],saved,assoc_effects,HELPER_STACK,0x10000,ar)
    assert rc==0 and ar.mount==MOUNT and ar.queue==MOUNT+0x40
    report=dict(result='PASS',new_original_word_cases=1,check=row,readable=assoc_readable,
        same_mount=hex(MOUNT),queue_headers_produced_at=['81a2284/88','81a2290/94','81a229c/2a0'],
        mount_link_writer='81a0448',preemption_before=before_preemption,preemption_after=val(n[0],THREAD+0x1A8,4),
        actual_helper_preemption_writes=[int.from_bytes(bytes.fromhex(r[3]),'little') for r in assoc_effects if r[0]=='w' and r[2]==THREAD+0x1A8],
        vnode_hold=1,mount_reference=1,pending_constructor_pc=target['frame']['pc'],
        pending_constructor_preserved=True,root_constructor_cases_reexecuted=False,complete_mount_creation=False)
    (OUT/'association-checks.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(dict(root_readable=readable,association={k:report[k] for k in ('result','same_mount','pending_constructor_pc','actual_helper_preemption_writes')})))

if __name__=='__main__':exercise()
