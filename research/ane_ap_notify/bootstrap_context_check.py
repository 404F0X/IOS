"""Check only cached first-context output and its saved historical Bus; guest0."""
import ctypes as C
import subprocess
from pathlib import Path
import bootstrap_context as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-context');p=branch.pool
    payload=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload');artifacts=Path('../recovered-artifacts')
    branch.preserve_before_selector(root,Path('../../ane-bootstrap-scheduler'))
    saved,bus,arch,f,engine=branch.restore_checkpoint(payload,artifacts,root)
    get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    check=saved['check'];record=int(check['actual_allocated_thread'],16);context=int(check['actual_context'],16)
    assert(f.pc,f.error,f.detail)==(0x9B3A0,3,0xD5384248)
    assert get(record+0x48)==context and(record,context)==(0xD9830,0xD94E0)
    assert get(0xD9E28)==4 and p.value(bus,branch.registry.THREAD+0x48)==0
    assert check['new_original_instructions']==sum(row['instructions']for row in check['stages'])==1404
    assert check['allocation_return_services']==check['base_return_services']==check['free_return_services']==check['unchanged_parent_input_replay']==0
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(root/'reference.so'),str(Path(__file__).with_suffix('.c')).replace('_check.c','.c')],check=True)
    model=C.CDLL(str((root/'reference.so').resolve()))
    prefix=model.bootstrap_context_prefix;prefix.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64]
    expected=(C.c_ubyte*0x348)();prefix(expected,0,1)
    assert bytes(expected)==region(context,0x348)
    make=model.bootstrap_context_record;make.argtypes=[C.c_void_p]+[C.c_uint64]*6+[C.c_ubyte]
    expected_record=(C.c_ubyte*0xB0)()
    make(expected_record,record,context,0xB46C0,0xDAA70,0x10000,get(record+0xA8),1)
    assert bytes(expected_record)==region(record,0xB0)
    assert region(0xDAA70,16)==bytes.fromhex('52544b535441434b')*2
    writes=[]
    for row in check['stages']:
        target=p.read(root/(row['name']+'-target.json.gz'))
        writes.extend(access for access in target['accesses']if access[0]=='w')
    publisher=[a for a in writes if a[1]==0x9B29C and a[2]==record+0x48]
    assert len(publisher)==1 and bytes.fromhex(publisher[0][4])==context.to_bytes(8,'little')
    assert not any(a[1]in(0x9B3BC,0x9B3C0,0x9B3C8,0x9B584)for a in writes)
    before=p.read(root/'ordered-factory-before-first-selector.json.gz');old=branch.client.unpack(before['ram_overlay'])
    assert before['frame']['pc']=='0x9b760'and bytes(old[branch.registry.THREAD+0x48+j]for j in range(8))==bytes(8)
    original=p.read(Path('../../ane-bootstrap-worker/checkpoint.json'))
    history,hbus,harch,hframe,hengine=branch.restore_checkpoint(payload,artifacts,root,history_state=True)
    assert history['frame']==original['frame']and hbus.bytes==branch.client.unpack(original['ram_overlay'])
    assert history['architecture']==original['architecture']and harch.state()==original['architecture']
    assert(hframe.pc,hframe.error)==(0x94878,0)
    assert history['check']['suspended_factory_frame']==original['check']['suspended_factory_frame']
    for address in(0x7D200000,0x7D500000):
        assert bytes(hbus.bytes[address+j]for j in range(0x10000))==bytes(old[address+j]for j in range(0x10000))
    result=dict(status='PASS',guest_instructions_executed=0,new_original_instructions=1404,
        restored_bytes=len(bus.bytes),historical_restored_bytes=len(hbus.bytes),
        native_thread=hex(record),native_context=hex(context),actual_thread_plus48_publisher='9b29c',
        C_complete348B_context_prefix=True,C_completeB0_record_prefix=True,
        original_factory_before_selector_preserved=True,original_worker_context_and_stacks_preserved=True,
        strict_CurrentEL_PC=hex(f.pc),native_context_current_publisher_not_executed=True,
        missing='native EL/SPSel/boot continuation and first bootstrap exception-save; old finite record remains unmodified')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
