"""Host-only full ready-list/context restore checks of the new SVC path."""
import ctypes as C
from pathlib import Path
import bootstrap_svc as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-svc');p=branch.pool
    saved,bus,arch,frame,engine=branch.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    assert(frame.pc,frame.error,frame.detail)==(0x92D60,2,0x92D60)
    assert arch.state()==saved['architecture']and engine.frame is frame
    assert check['new_original_instructions']==sum(r['instructions']for r in check['stages'])==758
    assert check['ancestor_guest_replay']==check['allocation_return_services']==check['free_return_services']==check['base_return_services']==0
    assert check['new_architectural_SVC']==1 and check['independent_C_full348B_saved_context']
    assert arch.vbar_el1==0x92800 and arch.far_el1 is None
    assert arch.esr_el1==0x56000000 and(arch.current_el,arch.spsel)==(1,1)
    assert any(op['pc']=='0x94a04'and op['a']=='0x92800'for op in arch.operations)
    before=p.read(root/'native-SVC-with-produced-VBAR.json.gz');old=branch.client.unpack(before['ram_overlay'])
    oldregion=lambda a,n:bytes(old[a+j]for j in range(n))
    delivered=p.read(root/'actual-SVC-delivery-to-native-vector.json.gz')
    assert before['frame']['x']==delivered['frame']['x']and before['frame']['q']==delivered['frame']['q']
    assert before['ram_overlay']==delivered['ram_overlay']and delivered['event']['far_el1']is None
    assert delivered['frame']['pc']=='0x92800'and delivered['event']['spsr_el1']=='0x80000084'
    for address in(0x7D200000,0x7D500000):assert region(address,0x10000)==oldregion(address,0x10000)
    model=C.CDLL(str((root/'reference.so').resolve()))
    table=get(0x50AE10);threads=(C.c_uint64*3)(*[get(table+i*8)for i in range(3)])
    nodes=b''.join(region(thread,16)for thread in threads)
    priorities=bytes(get(thread+0x28,1)for thread in threads)
    states=bytes(get(thread+0x2A,1)for thread in threads)
    assert states==bytes([3,3,0])
    heads=branch.parent.parent.HEADS;mask=branch.parent.parent.MASK;count=branch.parent.parent.COUNT
    assert region(heads,0x400)==oldregion(heads,0x400)
    assert all(region(thread,16)==oldregion(thread,16)for thread in threads)
    ready=model.bootstrap_svc_ready;ready.restype=C.c_int
    ready.argtypes=[C.c_void_p]*5+[C.c_uint,C.c_uint64,C.c_uint32]
    assert ready(region(heads,0x400),threads,nodes,priorities,states,3,get(mask),get(count,4))
    assert(get(mask),get(count,4))==(1<<13,1)
    pick=model.bootstrap_scheduler_pick;pick.argtypes=[C.c_void_p,C.c_uint64];pick.restype=C.c_uint64
    chosen=pick(region(heads,0x400),get(mask));assert chosen==get(0xD9E28)==0xD89D0
    context=get(chosen+0x48);gpr=(C.c_uint64*31)();q=(C.c_ubyte*512)();system=(C.c_uint64*6)()
    decode=model.bootstrap_scheduler_context;decode.argtypes=[C.c_void_p]*4
    decode(region(context,0x348),gpr,q,system)
    assert list(gpr)==list(frame.x)and bytes(q)==bytes(frame.q)
    names=('sp_el0','elr_el1','spsr_el1','cpacr_el1','fpsr','fpcr')
    assert list(system)==[arch.native_registers[name]for name in names]
    assert arch.tpidrro_el0==context and arch.native_registers['contextidr_el1']==2
    assert arch.elr_el1==0x9C254 and arch.spsr_el1==4
    native=p.read(root/'native-SVC-missing-VBAR-boundary.json.gz')
    assert native['frame']['pc']=='0x9b764'and native['architecture']['exception_profile']['vbar_el1']is None
    result=dict(status='PASS',guest_instructions_executed=0,restored_bytes=len(bus.bytes),
        new_original_instructions=758,modelled_SVC=1,pc=hex(frame.pc),
        native_VBAR_writer='949fc->94a04',vbar=hex(arch.vbar_el1),esr=hex(arch.esr_el1),FAR_preserved_unknown=True,
        C_complete64_heads_and3_nodes=True,C_full348B_saved_TASKTERMINATOR_context=True,
        C_all31_worker_GPR32_SIMD6_registers=True,selected_worker=hex(chosen),worker_context=hex(context),
        worker_entry_ELR=hex(arch.elr_el1),worker_SP_EL0=hex(arch.sp_el0),worker_SPSR=hex(arch.spsr_el1),
        full_factory_returned=False,config_and_suspended_factory_stacks_preserved=True,
        upstream_ABI='VBAR block initializer and earlier selector service; fullnative boot/IRQ/old bootstrap context save remain absent')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
