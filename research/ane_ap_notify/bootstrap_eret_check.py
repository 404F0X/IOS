"""New TASKTERMINATOR wait C model and complete host-only restore, guest0."""
import ctypes as C
import subprocess
from pathlib import Path
import bootstrap_eret as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-eret');p=branch.pool
    saved,bus,arch,frame,engine=branch.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    before=p.read(root/'native-eret-boundary.json.gz');old=branch.client.unpack(before['ram_overlay'])
    oldregion=lambda a,n:bytes(old[a+j]for j in range(n))
    oldget=lambda a,n=8:int.from_bytes(oldregion(a,n),'little')
    assert(frame.pc,frame.error,frame.detail)==(0x9B764,2,0x9B764)
    assert check['new_original_instructions']==sum(r['instructions']for r in check['stages'])==664
    assert check['new_architectural_ERET']==1 and check['independent_C_ERET']
    assert check['ancestor_guest_replay']==check['allocation_return_services']==check['free_return_services']==check['base_return_services']==0
    assert engine.frame is frame and arch.state()==saved['architecture']
    assert(arch.current_el,arch.spsel,arch.sp_el0)==(1,0,frame.sp)
    assert arch.vbar_el1 is arch.esr_el1 is arch.far_el1 is None
    assert before['architecture']['exception_profile']['current_el']==before['architecture']['exception_profile']['spsel']==1
    after=p.read(root/'actual-eret-to-constructor-produced-context.json.gz')
    assert(after['frame']['pc'],after['frame']['sp'])==('0x9c254','0x78138000')
    assert before['frame']['x']==after['frame']['x']and before['frame']['q']==after['frame']['q']
    assert before['ram_overlay']==after['ram_overlay']
    for address in(0x7D200000,0x7D500000):assert region(address,0x10000)==oldregion(address,0x10000)
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(root/'wait-reference.so'),str(Path(branch.__file__).with_suffix('.c'))],check=True)
    lib=C.CDLL(str((root/'wait-reference.so').resolve()))
    heads=(C.c_ubyte*0x400).from_buffer_copy(oldregion(branch.parent.HEADS,0x400))
    thread=0xD92C8;node=(C.c_ubyte*16).from_buffer_copy(oldregion(thread,16))
    mask=C.c_uint64(oldget(branch.parent.MASK));count=C.c_uint32(oldget(branch.parent.COUNT,4))
    remove=lib.bootstrap_scheduler_change
    remove.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint32,C.POINTER(C.c_uint64),C.POINTER(C.c_uint32),C.c_int]
    remove.restype=C.c_int
    assert remove(heads,node,thread,62,C.byref(mask),C.byref(count),0)
    assert bytes(heads)==region(branch.parent.HEADS,0x400)and bytes(node)==region(thread,16)
    assert(mask.value,count.value)==(get(branch.parent.MASK),get(branch.parent.COUNT,4))==(1<<13,1)
    assert get(0xD9E28)==thread and get(thread+0x2A,1)==3
    wait=get(thread+0x18);event=get(wait)
    assert event==0x50AA20 and get(event)==thread
    assert get(thread+0x50)==0x50AA08 and get(0x50AC32,2)==0
    assert get(0x50AC98,1)==get(0x50A9D0,1)==1
    assert get(0x7C300000+0x2A,1)==3
    native_svc=p.read(root/'native-SVC-boundary.json.gz')
    assert native_svc['frame']==saved['frame']and native_svc['architecture']==saved['architecture']
    assert check['remaining_dependency']=='missing VBAR_EL1'and not check['SVC_entered']
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        new_original_instructions=664,modelled_ERET=1,pc=hex(frame.pc),
        C_full64_ready_heads_and_node_remove=True,actual_TLS_key=0,TLS_value=hex(get(thread+0x50)),
        TASKTERMINATOR_wait_record=hex(wait),wait_event=hex(event),ready_count=1,ready_mask=hex(mask.value),
        current_el=arch.current_el,spsel=arch.spsel,sp_el0=hex(arch.sp_el0),
        unknown_registers=['VBAR_EL1','ESR_EL1','FAR_EL1','MDSCR_EL1'],
        native_ERET_and_SVC_Frames_preserved=True,config_and_suspended_factory_stacks_preserved=True,
        full_factory_returned=False,remaining_dependency='SVC0 requires native VBAR/exception initialization; no SVC entry performed')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
