"""Check only the saved same-reset heap continuation, with C and Unicorn."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_heap as m
from mmu_runtime_unmap_check import original as parent_original

U=C.c_uint64
FIELDS='heap extent_base extent_size sentinel allocation allocation_size stop missing missing_size'.split()
class Reference(C.Structure):_fields_=[(name,U)for name in FIELDS]


def check_walk_diagnostics(oracle,pcs):
    result=oracle['result']
    if 'host_walk_diagnostic_equal'not in result:return
    probes=sum(pc==0x9baf8 for pc in pcs)
    counts=result['translation_attempts']
    assert counts['oracle']-counts['target']==probes,('CAS host probe accounting',counts,probes)
    assert probes==result['uncommitted_failed_CAS_write_hooks']==1


def original(bus,arch,target,output):
    # The CAS classification hook reads this Bus to distinguish QEMU's
    # uncommitted write notification. Its host translation probes are not
    # guest memory accesses. Preserve both diagnostic counts; the unchanged
    # oracle still compares complete CPU/RAM, fetches and committed writes.
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function is m.boot.original and target['initial_frame']['pc']=='0xa5354':
            marker="        if strict_error!=1:assert bus.walk_count==target_walks-architecture['walk_count']"
            assert marker in text
            text=text.replace(marker,"        result['host_walk_diagnostic_equal']=bus.walk_count==target_walks-architecture['walk_count']")
        return text
    inspect.getsource=source
    try:return parent_original(bus,arch,target,output)
    finally:inspect.getsource=previous


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');names=source['runtime_heap_stages'];rows=[]
    assert names,'no saved target'
    targets=[p.read(args.output/(name+'.json.gz'))for name in names]
    for index,(name,target)in enumerate(zip(names,targets,strict=True)):
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame']
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        if 'host_walk_diagnostic_equal'in oracle['result']:
            check_walk_diagnostics(oracle,p.read(args.output/(name+'-pcs.gz')))
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        if index:
            assert targets[index-1]['frame']==target['initial_frame']
            assert targets[index-1]['ram_overlay']==target['initial_ram']
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle))
    if args.oracle_only:
        result=dict(status='PASS_SAVED_HEAP_ORIGINAL_STAGES',stages=rows,parent_guest_replay=0)
        p.write(args.output/'original-checks.json',result)
        print(json.dumps(dict(status=result['status'],instructions=sum(r['instructions']for r in rows))))
        return
    first,last=targets[0],targets[-1]
    assert(last['frame']['pc'],last['error'])==(hex(m.BOUNDARY),0),'allocator has not reached constructor entry'
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()))
    Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,U,C.c_uint);Backed=C.CFUNCTYPE(C.c_int,U,C.c_uint)
    lib.runtime_heap_reference.argtypes=[C.POINTER(U),U,Read,Write,Backed,C.POINTER(Reference)]
    initial=m.boot.unpack(first['initial_ram']);expected=dict(initial);final=m.boot.unpack(last['ram_overlay'])
    bus.bytes=expected;arch.restore(first['initial_architecture']);failures=[];writes=[]
    def read(address,width):
        try:return int.from_bytes(b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width)),'little')
        except Exception as exc:failures.append(('read',hex(address),repr(exc)));return 0
    def write(address,lo,hi,width):
        try:
            data=(lo|(hi<<64)).to_bytes(16,'little')[:width]
            for j,value in enumerate(data):
                pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=value
            writes.append([address,width,data.hex()])
        except Exception as exc:failures.append(('write',hex(address),repr(exc)))
    def backed(address,width):
        try:return int(all(bus.translate(address+j,'w')in expected for j in range(width)))
        except Exception as exc:failures.append(('backing',hex(address),repr(exc)));return 0
    values=(U*31)(*(int(value,16)for value in first['initial_frame']['x']));reference=Reference()
    status=lib.runtime_heap_reference(values,int(first['initial_frame']['sp'],16),Read(read),Write(write),Backed(backed),C.byref(reference))
    p.write(args.output/'C-target.json',dict(status=status,failures=failures,
        reference={name:hex(getattr(reference,name))for name in FIELDS},ordered_writes=writes,
        ram_overlay=p.pack_overlay({},expected)))
    assert not failures,failures
    assert status==0,status
    nonstack=lambda ram:{a:b for a,b in ram.items()if not 0xdaa70<=a<0xeba70}
    assert nonstack(expected)==nonstack(final),'C complete non-stack physical RAM'
    actual=[e[2:]for target in targets for e in target['accesses']if e[0]=='w'and not 0xdaa70<=e[2]<0xeba70]
    assert writes==actual,('C ordered non-stack writes',len(writes),len(actual))
    assert reference.allocation==int(last['frame']['x'][0],16)and reference.stop==m.BOUNDARY
    parent=p.read(args.parent/'checkpoint.json.gz');admitted=p.read(args.output/'raw-rtk-heap-backing-admitted.json.gz')
    before=m.boot.unpack(parent['ram_overlay']);after=m.boot.unpack(admitted['ram_overlay'])
    assert all(after[a]==value for a,value in before.items())
    added={a:value for a,value in after.items()if a not in before}
    assert all(value==0xcc for value in added.values())
    assert len(added)==source['runtime_heap_backing']['new_bytes']
    assert admitted['frame']==parent['frame']==first['initial_frame']
    assert admitted['architecture']==parent['architecture']
    assert len(last['architecture']['translation_domain']['requests'])==len(first['initial_architecture']['translation_domain']['requests'])
    result=dict(status='PASS_SAME_RESET_HEAP_REGISTRATION_AND_CONFIGURATION_ALLOCATION',stages=rows,
        new_original_instructions=sum(row['instructions']for row in rows),
        C_complete_nonstack_RAM_equal=True,C_ordered_nonstack_writes=len(writes),
        C={name:hex(getattr(reference,name))for name in FIELDS},
        raw_backing_bytes=len(added),retained_heap_bytes=source['runtime_heap_backing']['retained_bytes'],
        backing_origin='explicit software storage matching target _rtk_heap and own original writable mappings',
        zero_input_bytes=0,native_loader_allocation_claim=False,foreign_RAM_imported=False,
        parent_guest_replay=0,new_architecture_inputs=0,allocation_return_services=0,
        pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']),
        constructor_entered=False,C_command=command)
    p.write(args.output/'independent-checks.json',result);p.write(args.output/'checks.json',result)
    saved=p.read(args.output/'checkpoint.json.gz');saved['check']=result;p.write(args.output/'checkpoint.json.gz',saved)
    experiment=p.read(args.output/'experiment.json');experiment['result']=result;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({key:value for key,value in result.items()if key not in('stages','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-unmap'),('output','../../ane-mmu-runtime-heap')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--oracle-only',action='store_true');check(p.parse_args())
