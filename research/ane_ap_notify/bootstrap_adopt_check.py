"""Check only saved adoption targets and independent C output; guest0."""
import ctypes as C
import subprocess
from pathlib import Path
import bootstrap_adopt as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-adopt');p=branch.pool
    saved,bus,arch,f,engine=branch.restore_checkpoint(
        Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),Path('../recovered-artifacts'),root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    thread,context=int(check['thread'],16),int(check['context'],16)
    assert check['factory_returned']and check['factory_return']==hex(thread)
    returned=p.read(root/'actual-System-Thread-factory-return.json.gz')
    assert(returned['frame']['pc'],returned['error'],returned['frame']['sp'])==('0x7c34',0,'0x7da0ff00')
    assert(f.pc,f.error,f.detail)==(0x7C40,1,0xC0)and f.x[19]==0
    assert get(0xD9E28)==thread and arch.native_registers['tpidrro_el0']==context
    assert get(0x50AE18,4)==8 and get(thread+0x10)==0
    table=get(0x50AE10);assert region(table,64)==thread.to_bytes(8,'little')+bytes(56)
    assert get(0x50AC28,1)==1 and get(thread+0x2A,1)==0
    assert check['explicit_profile']==dict(CurrentEL=4,SPSel=1)
    assert check['unchanged_parent_input_replay']==check['allocation_return_services']==check['free_return_services']==check['base_return_services']==0
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(root/'reference.so'),str(Path(__file__).with_name('bootstrap_adopt.c'))],check=True)
    lib=C.CDLL(str((root/'reference.so').resolve()))
    make=lib.bootstrap_adopt_complete_context;make.argtypes=[C.c_void_p,C.c_uint64]
    expected=(C.c_ubyte*0x348)();make(expected,0xEAA70)
    assert bytes(expected)==region(context,0x348)
    record=(C.c_ubyte*0xB0)();prefix=lib.bootstrap_context_record
    prefix.argtypes=[C.c_void_p]+[C.c_uint64]*6+[C.c_ubyte]
    prefix(record,thread,context,0xB46C0,0xDAA70,0x10000,get(thread+0xA8),1)
    heads=(C.c_ubyte*0x400)();node=(C.c_ubyte*16)();mask=C.c_uint64();count=C.c_uint32()
    ready=lib.bootstrap_adopt_ready;ready.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.POINTER(C.c_uint64),C.POINTER(C.c_uint32)]
    assert ready(heads,node,thread,C.byref(mask),C.byref(count))
    C.memmove(record,node,16)
    assert bytes(record)==region(thread,0xB0)
    assert bytes(heads)==region(0x50A5B8,0x400)
    assert(mask.value,count.value)==(get(0x50A5A8),get(0x50A5B0,4))==(2,1)
    visits={};writes=[]
    for stage in check['stages']:
        import gzip
        with gzip.open(root/(stage['name']+'-pcs.gz'),'rt')as trace:
            for line in trace:visits[int(line,16)]=visits.get(int(line,16),0)+1
        target=p.read(root/(stage['name']+'-target.json.gz'))
        writes.extend(a for a in target['accesses']if a[0]=='w')
    for pc in(0x9B3C8,0x9B468,0x9B46C,0x9B540,0x9B570,0x9B584,0x9B5A0):assert visits.get(pc)==1,(hex(pc),visits.get(pc))
    assert not visits.get(0x9C25C)and not visits.get(0x9B764)
    assert len([a for a in writes if a[1]==0x9B584 and a[2]==0xD9E28])==1
    native=p.read(root/'native-CurrentEL-boundary.json.gz')
    assert native['frame']['pc']=='0x9b3a0'and native['frame_error']==3
    native_sp=p.read(root/'native-SPSel-boundary.json.gz')
    assert native_sp['frame']['pc']=='0x94760'and native_sp['frame_error']==3
    assert native_sp['check']['explicit_profile']['SPSel']is None
    count_instructions=sum(s['instructions']for s in check['stages']);assert count_instructions==check['new_original_instructions']
    result=dict(status='PASS',guest_instructions_executed=0,new_original_instructions=count_instructions,
        restored_bytes=len(bus.bytes),System_Thread_factory_returned='7c34',return_value=hex(thread),
        actual_registry_capacity=8,actual_registry_ID=0,current=hex(get(0xD9E28)),TPIDRRO=hex(arch.native_registers['tpidrro_el0']),
        ready_count=1,ready_mask='0x2',C_complete348B_context=True,C_completeB0_record=True,C_complete64_heads=True,
        original_CurrentEL_and_SPSel_boundaries_preserved=True,constructor_dummy_entry_not_executed=True,
        running_factory_context_not_claimed=True,pending_PC=hex(f.pc),missing_configuration_receiver='X19=0; STR at7c40 toC0')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
