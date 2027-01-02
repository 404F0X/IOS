"""Host-only C/restore check of the newly selected real native context."""
import ctypes as C
import subprocess
from pathlib import Path
import bootstrap_scheduler as scheduler


if __name__=='__main__':
    root=Path('../../ane-bootstrap-scheduler');p=scheduler.pool
    saved,bus,arch,frame,engine=scheduler.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    assert(frame.pc,frame.error,frame.detail)==(0x92D60,2,0x92D60)
    assert arch.state()==saved['architecture']and engine.frame is frame
    assert check['new_original_instructions']==sum(r['instructions']for r in check['stages'])==892
    assert check['ancestor_guest_replay']==check['allocation_return_services']==check['free_return_services']==check['base_return_services']==0
    assert check['independent_C_full64_heads_and_node_enqueue']and check['independent_C_full64_heads_and_node_remove']
    assert check['ready_before']==check['ready_after_wait']==get(scheduler.COUNT,4)==2
    assert check['ready_after_enqueue']==3 and get(scheduler.THREAD+0x2A,1)==3
    assert get(scheduler.THREAD+0x48)==0 and get(0x50AC28,1)==0
    request=p.read(root/'scheduler-request-boundary.json.gz');waiting=scheduler.client.unpack(request['ram_overlay'])
    for address in(0x7D200000,0x7D500000):
        assert region(address,0x10000)==bytes(waiting[address+j]for j in range(0x10000))
    assert request['frame']['pc']=='0x9b760'and check['suspended_factory_frame']==request['frame']
    native=p.read(root/'native-incomplete-bootstrap-wait.json.gz')
    assert(native['frame']['pc'],native['error'],native['detail'])==('0x9ba6c',1,'0x0')
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(root/'selection-reference.so'),str(Path(scheduler.__file__).with_suffix('.c'))],check=True)
    model=C.CDLL(str((root/'selection-reference.so').resolve()))
    pick=model.bootstrap_scheduler_pick;pick.argtypes=[C.c_void_p,C.c_uint64];pick.restype=C.c_uint64
    chosen=pick(region(scheduler.HEADS,0x400),get(scheduler.MASK))
    assert chosen==get(0xD9E28)==int(check['selected_thread'],16)==0xD92C8
    context=get(chosen+0x48);gpr=(C.c_uint64*31)();simd=(C.c_ubyte*512)();system=(C.c_uint64*6)()
    decode=model.bootstrap_scheduler_context;decode.argtypes=[C.c_void_p,C.c_void_p,C.c_void_p,C.c_void_p]
    decode(region(context,0x348),gpr,simd,system)
    assert list(gpr)==list(frame.x)and bytes(simd)==bytes(frame.q)
    names=('sp_el0','elr_el1','spsr_el1','cpacr_el1','fpsr','fpcr')
    assert list(system)==[arch.native_registers[name]for name in names]
    assert arch.native_registers['tpidrro_el0']==context and arch.native_registers['contextidr_el1']==1
    pilot=p.read(root/'original-factory-semaphore-wait-with-produced-bootstrap-ready-node.json.gz')['check']['instructions']
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        main_branch_original_instructions=892,separate_uninterrupted_LAB_diagnostic_instructions=pilot,
        all_new_guest_executions=892+pilot,pc=hex(frame.pc),selected_thread=hex(chosen),context=hex(context),
        C_highest_ready_selection=True,C_all31_GPR32_SIMD6_system_registers=True,
        old_native_wait_Frame_preserved=True,config_and_suspended_factory_stacks_preserved=True,
        scheduler_request_actually_consumed=True,native_registers={k:hex(v)for k,v in arch.native_registers.items()},
        full_factory_returned=False,upstream_ABI='finite selector-service entry; native IRQ delivery and old bootstrap context save remain missing')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
