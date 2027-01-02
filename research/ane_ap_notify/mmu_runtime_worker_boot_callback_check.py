"""C-only comparison of the new saved same-reset 8830 -> A4084 scope."""
import argparse
import copy
import ctypes as C
import json
from pathlib import Path
import subprocess
import resource_pool as pool


class Result(C.Structure):
    _fields_=[(name,C.c_uint64) for name in ('value','stop','missing','width','nzcv')]+[
        ('status',C.c_uint),('returned',C.c_uint)]


def check(target,payload,output):
    output.mkdir(parents=True,exist_ok=True)
    assert not (output/'checks.json').exists(),'consume the saved comparison instead of replaying it'
    saved=pool.read(target)
    assert saved['target_saved_before_check'] and int(saved['initial_frame']['pc'],16)==0x8830
    pool.write(output/'experiment.json',dict(
        hypothesis='the real boot callback ignores state1->21 because CMP W2,8 branches directly to its RET',
        expected='return A4084, NZCV2, every other Frame field and all RAM/architecture/Device state unchanged',
        target=str(target),parent_guest_replay=0,guest=0,Unicorn=0,new_inputs=0,
        scope='one newly saved same-reset callback; no new8 success assumption'))
    pool.write(output/'input.json',dict(frame=saved['initial_frame'],target=str(target)))
    raw=payload.read_bytes();image=pool.macho(raw)
    from capstone import Cs,CS_ARCH_ARM64
    words=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]
        for i in Cs(CS_ARCH_ARM64,0).disasm(pool.read_va(raw,image['segments'],0x8830,0x44),0x8830)]
    pool.write(output/'source.json',dict(entry='0x8830',end='0x8874',words=words,
        actual_path=['0x8830','0x8834','0x8870'],actual_arguments=saved['initial_frame']['x'][:4],
        unsupported_branch=dict(new_state=8,call_pc='0x8840',target='0x95a3c')))
    library=output/'reference.so'
    subprocess.run(['cc','-shared','-fPIC','-std=c11','-Wall','-Wextra','-Werror',
        str(Path(__file__).with_name('mmu_runtime_worker_boot_callback.c')),'-o',str(library)],check=True)
    reference=C.CDLL(str(library.resolve())).runtime_worker_boot_callback_reference
    reference.argtypes=[C.c_uint64,C.POINTER(C.c_uint64),C.c_uint64,C.POINTER(Result)]
    reference.restype=C.c_int
    initial=saved['initial_frame'];out=Result()
    args=(C.c_uint64*4)(*(int(v,16) for v in initial['x'][:4]))
    status=reference(0x8830,args,int(initial['x'][30],16),C.byref(out))
    pool.write(output/'C-result.json',{name:getattr(out,name)for name,_ in Result._fields_})
    assert status==0 and out.returned==1 and out.value==int(initial['x'][0],16)
    expected=copy.deepcopy(initial);expected['pc']=hex(out.stop);expected['nzcv']=hex(out.nzcv)
    assert expected==saved['frame'] and saved['error']==0
    assert saved['initial_ram']==saved['ram_overlay']
    initial_arch={k:v for k,v in saved['initial_architecture'].items()
        if k not in ('fetches','walk_count','mmio_writes')}
    assert initial_arch==saved['architecture']
    assert saved['initial_architecture']['mmio_writes']==saved['mmio_writes']
    assert saved['initial_device_io']==saved['device_io']
    assert saved['accesses']==[
        ['r',0x8830,0x8830,4,'5f200071'],['r',0x8834,0x8834,4,'e1010054'],
        ['r',0x8870,0x8870,4,'c0035fd6']]
    report=dict(status='PASS_CACHED_SAME_RESET_BOOT_CALLBACK',new_cached_scope_instructions=3,
        full_Frame=True,full_RAM_bytes=sum(len(row['data'])//2 for row in saved['initial_ram']),
        architecture_unchanged=True,Device_unchanged=True,data_accesses=0,writes=0,
        expected_NZCV=hex(out.nzcv),returned_to=hex(out.stop),guest=0,Unicorn=0,
        old_callbacks_replayed=0,unsupported_new8='8840 -> 95a3c')
    pool.write(output/'checks.json',report);print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--target',type=Path,required=True)
    p.add_argument('--payload',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    check(**vars(p.parse_args()))
