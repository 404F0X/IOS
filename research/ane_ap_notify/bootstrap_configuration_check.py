"""Consume cached actual producer targets and compare whole new object RAM."""
import ctypes as C
import gzip
import subprocess
from pathlib import Path
import bootstrap_configuration as branch


if __name__=='__main__':
    root=Path('../../ane-bootstrap-configuration');p=branch.pool
    payload=Path('../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload');artifacts=Path('../recovered-artifacts')
    saved,bus,arch,f,engine=branch.restore_checkpoint(payload,artifacts,root)
    check=saved['check'];get=lambda a,n=8:p.value(bus,a,n)
    region=lambda a,n:bytes(bus.bytes[a+j]for j in range(n))
    assert(f.pc,f.error,f.detail)==(0x967E8,3,0xD5087808)
    assert f.x[8]==0x38000 and check['AT_PAR_supplied']is False
    cfg=int(check['configuration'],16);vm=get(0x508718)
    assert get(0x5085B8)==cfg==0xD9080 and vm==0xD8F70
    assert get(0xD9E28)==0xD9830 and arch.native_registers['tpidrro_el0']==0xD94E0
    assert get(0x50A548,4)==1
    before=p.read(root/'native-original-outer-missing-receiver.json.gz');old=branch.client.unpack(before['ram_overlay'])
    for a,n in((0x7DA00000,0x10000),(0xD9830,0xB0),(0xD94E0,0x348)):
        assert region(a,n)==bytes(old[a+j]for j in range(n))
    assert before['frame']['pc']=='0x7c40'and saved['retained_other_caller_frame']==before['frame']
    subprocess.run(['gcc','-shared','-fPIC','-O2','-Wall','-Wextra','-Werror','-o',str(root/'reference.so'),str(Path(__file__).with_name('bootstrap_configuration.c'))],check=True)
    model=C.CDLL(str((root/'reference.so').resolve()))
    # Independently model the true runtime fallback allocation from its new
    # call's exact incoming static heap, covering all4096 bytes plus free head.
    allocation=p.read(root/'configuration-allocation-source-940cc-50a408-target.json.gz')
    initial=branch.client.unpack(allocation['initial_ram']);after=branch.client.unpack(allocation['ram_overlay'])
    initial_region=bytes(initial[0xD8900+j]for j in range(0x1000))
    expected=(C.c_ubyte*0x1000).from_buffer_copy(initial_region)
    head=C.c_uint64(int.from_bytes(bytes(initial[0x50ADD0+j]for j in range(8)),'little'))
    allocate=model.method_heap_lifetime_allocate
    allocate.argtypes=[C.c_void_p,C.c_uint64,C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64];allocate.restype=C.c_uint64
    address=allocate(expected,0xD8900,0x1000,C.byref(head),0x2A8)
    assert address==cfg and bytes(expected)==bytes(after[0xD8900+j]for j in range(0x1000))
    assert head.value==int.from_bytes(bytes(after[0x50ADD0+j]for j in range(8)),'little')
    # The complete2a8 object seed is the completed real base constructor.
    base=p.read(root/'actual-config-post-base-before-field-initialization.json.gz');seed=branch.client.unpack(base['ram_overlay'])
    seed_object=bytes(seed[cfg+j]for j in range(0x2A8));result=(C.c_ubyte*0x2A8)()
    raw=payload.read_bytes();image=p.macho(raw)
    counts=p.read_va(raw,image['segments'],0xB02D0,16);owner=p.read_va(raw,image['segments'],0xB02E0,16)
    cookie=int.from_bytes(p.read_va(raw,image['segments'],0xD9CE8,8),'little')
    make=model.bootstrap_configuration_initial;make.argtypes=[C.c_void_p]*4+[C.c_uint64]
    make(result,seed_object,counts,owner,cookie)
    actual=region(cfg,0x2A8)
    assert bytes(result)==actual,[(hex(i),result[i],actual[i])for i in range(0x2A8)if result[i]!=actual[i]]
    query=model.bootstrap_configuration_query;query.argtypes=[C.c_uint64,C.c_uint];query.restype=C.c_uint64
    assert query(0x3B29C,14)==int(f.x[8])
    assert(get(0x508700),get(0x508708),get(0x508710))==(0x4000,0x3FFF,8)
    trace=[];writes=[]
    for stage in check['stages']:
        with gzip.open(root/(stage['name']+'-pcs.gz'),'rt')as stream:trace.extend(int(line,16)for line in stream)
        target=p.read(root/(stage['name']+'-target.json.gz'));writes.extend(a for a in target['accesses']if a[0]=='w')
    assert trace.count(0x4278)==trace.count(0x8770)==trace.count(0x7BC0)==trace.count(0x7BC4)==trace.count(0x1CC00)==1
    assert trace.index(0xBC78)<trace.index(0x32E50)and trace.count(0xBC78)==1
    assert trace.count(0x1CC24)==1 and not any(pc in trace for pc in(0x7BC8,0x1CC28,0x1CC40,0x1CC4C,0x1CC54))
    assert len([a for a in writes if a[1]==0x1CC00 and a[2]==0x5085B8])==1
    assert get(0x50A408)==0 # Actual operator new's runtime fallback; no heap replacement.
    assert check['new_original_instructions']==sum(row['instructions']for row in check['stages'])==2027
    assert check['unchanged_parent_input_replay']==check['allocation_return_services']==check['base_return_services']==0
    result=dict(status='PASS',guest_instructions_executed=0,new_original_instructions=2027,restored_bytes=len(bus.bytes),
        configuration=hex(cfg),VM=hex(vm),C_runtime_fallback_full4096B=True,C_complete680B_configuration=True,C_AT_query=True,
        same_adopted_current_and_context=True,original_outer_frame_and_stack_preserved=True,
        receiver_pointer_input=False,caller_arguments='target4284..4294 constants40/0/1/0/1',
        pending_PC=hex(f.pc),pending_word=hex(f.detail),AT_query_VA=hex(int(f.x[8])),
        missing='same firmware-domain EL1 translation forVA38000; full1cb34/7b84 outer constructor and first running bootstrap exception-save still pending')
    p.write(root/'restore-check.json',result);print(__import__('json').dumps(result))
