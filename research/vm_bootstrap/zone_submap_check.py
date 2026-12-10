"""One new own-VFS-Bus case, raw words plus independent readable C."""
from zone_submap import *
import gc

Read=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
Write=C.CFUNCTYPE(C.c_int,C.c_void_p,U,C.c_void_p,U)
class API(C.Structure):_fields_=[('context',C.c_void_p),('read',Read),('write',Write)]
class Created(C.Structure):_fields_=[('map',U),('holes',U)]
class EnterResult(C.Structure):_fields_=[('error',U),('panic_pc',U),('end',U)]
class PmapResult(C.Structure):_fields_=[(name,U)for name in('root_pa','root_va','group','id','attr','fault')]
Sign=C.CFUNCTYPE(U,U,U)

def services(state):
    b,a,f=state;faults=[]
    @Read
    def rd(context,address,out,width):
        try:
            if any(v in b.uninitialized for v in range(address,address+width)):raise KeyError('undefined')
            C.memmove(out,b.read_backing(address,width),width);return 0
        except KeyError:faults.append((address,width));return 1
    @Write
    def wr(context,address,data,width):
        b.write_backing(address,C.string_at(data,width));b.uninitialized.difference_update(range(address,address+width));return 0
    return API(None,rd,wr),faults

def run_case():
    assert not(OUT/'checks.json').exists(),'this new case is already saved'
    lib=C.CDLL(str(OUT/'zone_submap_readable.so'));checks=[]
    report=dict(result='RUNNING',scope='NEW_RECONSTRUCTION; explicit component ABI prerequisites',
        input_checkpoint=str(INPUT),target=str(TARGET),checks=checks,
        old_checks_reexecuted=False,original_permanent_expander_resumed=False,
        original_wakeup_returned=False,zone_submap_published=False)
    def flush():
        report['new_original_instructions']=sum(r['original_instructions']for r in checks)
        (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')

    # The retained real caller was already inside zone_submap_init. The
    # owner registry is left unchanged; only its real global reload repeats.
    n,o,p=caller_entry(),caller_entry(),caller_entry()
    api,faults=services(p);parent=U();made=Created()
    lib.zone_submap_caller_reload.argtypes=[C.POINTER(API),U,C.POINTER(U)]
    assert lib.zone_submap_caller_reload(C.byref(api),B,C.byref(parent))==0
    checks.append(compare_vfs('retained-zone-submap-caller-real-child-constructor',n,o,B+0x80cdaf0))
    assert n[2].pc==B+0x80cdaf0 and not n[2].error,checks[-1]
    lib.early_vm_create_map.argtypes=[C.POINTER(API),U,U,U,C.POINTER(Created)]
    length=p[2].x[2]
    assert lib.early_vm_create_map(C.byref(api),B,THREAD,length,C.byref(made))==0 and not faults
    persistent_equal(p,n,[(0x390000,0x3a0000)])
    assert made.map==n[2].x[5] and parent.value==n[2].x[0]==0x17000
    checks[-1]['independent_readable_c_persistent_ram_equal']=True;flush()
    args=list(n[2].x);start=val(p[0],args[1]);result=EnterResult()
    lib.early_vm_enter_fixed_submap.argtypes=[C.POINTER(API)]+[U]*8+[C.POINTER(EnterResult)]
    assert lib.early_vm_enter_fixed_submap(C.byref(api),B,THREAD,args[0],args[5],start,args[2],args[4],args[22],C.byref(result))==0
    checks.append(compare_vfs('real-kmem-suballoc-nofail-finite-parent-panic',n,o,B+0x872d078))
    assert n[2].pc==result.panic_pc and n[2].x[24]==result.error==1 and not faults
    persistent_equal(p,n,[(0x390000,0x3a0000)])
    checks[-1]['independent_readable_c_persistent_ram_equal']=True
    report['consumer']=dict(checkpoint=checks[-1]['checkpoint'],map=hex(made.map),holes=hex(made.holes),
        parent='0x17000',parent_bounds=[hex(val(n[0],0x17000+x))for x in(0x20,0x28)],
        kern_return=1,panic_pc=hex(n[2].pc),state=invariants(n))
    flush();del n,o,p;gc.collect()

    # Separate producer ABI on precisely the original own-Bus bytes, not
    # a replacement of registers in the failed/holding consumer invocation.
    n,o,p=kernel_map_entry(),kernel_map_entry(),kernel_map_entry()
    api,faults=services(p);created=Created()
    @Sign
    def sign(pointer,modifier):return p[1].pac.sign(pointer,modifier,'da')
    @Sign
    def auth(token,modifier):return p[1].pac.auth(token,modifier,'da')
    lib.kernel_map_publish.argtypes=[C.POINTER(API),U,U,C.POINTER(Created),Sign]
    checks.append(compare_vfs('own-vfs-kmem-init-real-kernel-map-publication',n,o,B+0x8733f0c))
    assert n[2].pc==B+0x8733f0c and not n[2].error,checks[-1]
    assert lib.kernel_map_publish(C.byref(api),B,THREAD,C.byref(created),sign)==0 and not faults
    persistent_equal(p,n,[(INIT_STACK,INIT_STACK+0x10000)])
    checks[-1]['independent_readable_c_persistent_ram_equal']=True;flush()
    entry=U();fault=U()
    lib.kernel_first_region.argtypes=[C.POINTER(API),U,U,C.POINTER(U),C.POINTER(U),Sign]
    assert lib.kernel_first_region(C.byref(api),B,THREAD,C.byref(entry),C.byref(fault),auth)==1
    checks.append(compare_vfs('own-vfs-kmem-init-real-first-region-pmap-attribute-dependency',n,o,RETURN))
    assert n[2].pc==B+0x80d7b88 and n[2].error==1 and n[2].detail==fault.value==0x4c
    assert faults==[(0x4c,1)],faults
    persistent_equal(p,n,[(INIT_STACK,INIT_STACK+0x10000)])
    checks[-1]['independent_readable_c_persistent_ram_equal']=True
    report['kernel_map_producer']=dict(checkpoint=checks[-1]['checkpoint'],map=hex(created.map),
        holes=hex(created.holes),bounds=[hex(val(n[0],created.map+x))for x in(0x20,0x28)],
        first_entry=hex(entry.value),initializer_returned=False,
        pc=hex(n[2].pc),pmap_pt_attr=hex(val(n[0],B+0xab81840)),state=invariants(n))
    # Actual caller reloads this new global, in an expressly separate probe;
    # kmem_init remains paused at its resource read and has not returned.
    initializer_frame=regs(n[2])
    for state in(n,o):
        restore_frame(state[2],load_source()['paused_submap_constructor_frame']);state[2].pc=B+0x8732308
    checks.append(compare_vfs('own-vfs-real-caller-reloads-produced-kernel-map',n,o,B+0x8732310))
    assert n[2].x[0]==created.map
    report['kernel_map_producer'].update(caller_reloaded=hex(n[2].x[0]),
        caller_probe_checkpoint=save_vfs('kernel-map-caller-probe',n,
            suspended_kernel_map_initializer_frame=initializer_frame,
            suspended_kernel_map_initializer_stop=dict(pc=hex(B+0x80d7b88),error=1,detail='0x4c')))
    flush();del n,o,p;gc.collect()

    run_prerequisite(report)

def run_prerequisite(report):
    """May resume only this new phase, retaining completed earlier results."""
    assert not report.get('pmap_prerequisite'),'new prerequisite already saved'
    checks=report['checks'];lib=C.CDLL(str(OUT/'zone_submap_readable.so'))
    def flush():
        report['new_original_instructions']=sum(r['original_instructions']for r in checks)
        (OUT/'checks.json').write_text(json.dumps(report,indent=2)+'\n')
    # Proper prerequisite stage on another fork of the ORIGINAL same Bus.
    # SPTM Args/root come from its retained actual producer. No BootArgs
    # memory size or vstart is fabricated; vstart0 is a component ABI arg.
    n,o,p=pmap_entry(),pmap_entry(),pmap_entry()
    api,faults=services(p);result=PmapResult()
    checks.append(compare_vfs('own-vfs-actual-arm-init-args-copy',n,o,B+0x814f718));flush()
    for b,a,f in(n,o):f.pc=B+0x814ffc8
    checks.append(compare_vfs('own-vfs-actual-arm-vm-root-writer',n,o,B+0x814fff8));flush()
    for b,a,f in(n,o):
        f.pc=B+0x8141acc;f.sp=PMAP_STACK+0xf000;f.x[0]=0;f.x[30]=RETURN
    checks.append(compare_vfs('own-vfs-pmap-bootstrap-to-true-mem-size-resource',n,o,RETURN))
    lib.bootstrap_reference.argtypes=[C.POINTER(API),U,U,C.POINTER(PmapResult)]
    rc=lib.bootstrap_reference(C.byref(api),B,SPTM_ARGS,C.byref(result))
    assert rc==1 and faults==[(B+0xab9bfb0,8)],(rc,faults)
    assert n[2].pc==B+0x814ca60 and n[2].error==1 and n[2].detail==result.fault
    persistent_equal(p,n,[(PMAP_STACK,PMAP_STACK+0x10000)])
    checks[-1]['independent_readable_c_persistent_ram_equal']=True
    report.update(result='PASS',independent_c_all_three_forks_persistent_ram_equal=True,
        next_resource=dict(name='mem_size',address=hex(result.fault),width=8,pc=hex(n[2].pc),
            producer='arm_vm_init(memory_size, boot_args*) rounding/cap at814ff30',
            missing='native BootArgs physical-memory provenance; existing LAB domain is not target DRAM'),
        pmap_prerequisite=dict(checkpoint=checks[-1]['checkpoint'],root_pa=hex(result.root_pa),
            root_va=hex(result.root_va),pmap_pt_attr=hex(result.attr),compact_id=result.id,
            pmap_bootstrap_returned=False,kernel_map_initializer_not_resumed=True,state=invariants(n)))
    flush()
    print(json.dumps({k:report[k]for k in('result','new_original_instructions','consumer','kernel_map_producer','next_resource','pmap_prerequisite')},indent=2))

if __name__=='__main__':
    import os
    if os.environ.get('VFS_SUBMAP_PHASE')=='pmap':
        run_prerequisite(json.loads((OUT/'checks.json').read_text()))
    else:run_case()
