"""Check only cached new mapping targets, never execute their parent prefix."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_map as m
import mmu_runtime_arena as oracle_code

U=C.c_uint64
FIELDS='context attrs slot before after block va pa length tlbi lock_before lock_after writes'.split()
class Reference(C.Structure):_fields_=[(name,U)for name in FIELDS]


def original(bus,arch,target,output):
    # The target's dispatch-miss beat was an ordinary4B read, not a bound
    # instruction fetch. Later code-gap extensions must not reclassify it.
    final_pc=int(target['frame']['pc'],16)
    unbound=bus.code.pop(final_pc,None)if target['error']==2 else None
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function is m.boot.original:
            text=text.replace("assert bus.fetches==target_fetches-architecture['fetches']",
                "assert bus.fetches==target_fetches-architecture['fetches'],('fetches',bus.fetches,target_fetches,architecture['fetches'])")
            text=text.replace("assert bus.walk_count==target_walks-architecture['walk_count']",
                "assert bus.walk_count==target_walks-architecture['walk_count'],('walks',bus.walk_count,target_walks,architecture['walk_count'])")
        return text
    inspect.getsource=source
    try:return oracle_code.original(bus,arch,target,output)
    finally:
        inspect.getsource=previous
        if unbound is not None:bus.code[final_pc]=unbound


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');stages=source['mapping_stages'];rows=[]
    targets=[p.read(args.output/(name+'.json.gz'))for name in stages]
    # All target production and code-gap resumes are complete before this check.
    for index,(name,target)in enumerate(zip(stages,targets,strict=True)):
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame']
        cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        if index:
            assert targets[index-1]['ram_overlay']==target['initial_ram']
            assert targets[index-1]['frame']==target['initial_frame']
            assert targets[index-1]['architecture']=={k:v for k,v in target['initial_architecture'].items()if k in ('values','events','inputs')}
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],Unicorn=oracle,
            comparisons='all GPR/SIMD/SP/PC/NZCV; full physical RAM; ordered bytes; system-register history'))
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(m.__file__).with_suffix('.c')),'-o',str(args.output/'reference.so')]
    build=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(build.stdout+build.stderr)
    assert build.returncode==0,build.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint)
    lib.runtime_map_first_block.argtypes=[C.POINTER(U),U,Read,C.POINTER(Reference)]
    initial=m.boot.unpack(targets[0]['initial_ram']);final=m.boot.unpack(targets[-1]['ram_overlay'])
    bus.bytes=dict(initial);arch.restore(targets[0]['initial_architecture']);reads=[];faults=[]
    def read(address,width):
        try:
            data=b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width))
            reads.append(dict(address=hex(address),width=width,value=data.hex()))
            return int.from_bytes(data,'little')
        except Exception as exc:faults.append(str(exc));return 0
    callback=Read(read);reference=Reference()
    arguments=(U*4)(*(int(v,16)for v in targets[0]['initial_frame']['x'][:4]))
    assert lib.runtime_map_first_block(arguments,arch.values['daif'],callback,C.byref(reference))==0
    assert not faults,faults
    expected=dict(initial)
    for address,value,width in((0x50a548,reference.lock_after,4),(reference.slot,reference.after,8)):
        for j,byte in enumerate(value.to_bytes(width,'little')):
            pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=byte
    # Independent C covers every non-stack RAM byte; real UC above additionally
    # checks every live stack write and the full CPU state at all code boundaries.
    stack_lo,stack_hi=0xdaa70,0xeba70
    assert {a:b for a,b in expected.items()if not stack_lo<=a<stack_hi}=={
        a:b for a,b in final.items()if not stack_lo<=a<stack_hi}
    actual=[event for target in targets for event in target['accesses']if event[0]=='w'and not stack_lo<=event[2]<stack_hi]
    assert actual==[['w',0x968d4,0x50a548,4,int(reference.lock_after).to_bytes(4,'little').hex()],
        ['w',0x9663c,reference.slot,8,int(reference.after).to_bytes(8,'little').hex()]]
    last=targets[-1]
    assert(last['error'],int(last['frame']['pc'],16),int(last['detail'],16))==(3,0x96640,0xd50883f6)
    assert int(last['frame']['x'][22],16)==reference.tlbi
    assert last['architecture']['values']['daif']==targets[0]['initial_architecture']['values']['daif']==0x2c0
    assert last['architecture']['inputs']==targets[0]['initial_architecture']['inputs']
    assert last['architecture']['values']['spsel']==0
    parentcheck=p.read(args.parent/'checks.json');parent_pass=parentcheck['status'].startswith('PASS')
    report=dict(status='PASS_RUNTIME_MAP_STRICT_TLBI_BOUNDARY'if parent_pass else'CHILD_CHECKS_PASS_PARENT_PENDING',
        new_original_instructions=sum(r['instructions']for r in rows),stages=rows,parent_guest_replay=0,
        parent_status=parentcheck['status'],new_RAM_inputs=0,new_architecture_inputs=0,maintenance_NOPs=0,
        C_full_nonstack_RAM_equal=True,C_read_inputs=reads,C_scope='95e20 retained input; full context selection/first block mapping and critical lock; UC full CPU/stack/RAM',
        model={name:hex(getattr(reference,name))for name in FIELDS},
        pending=dict(pc='0x96640',word='f68308d5',operation='TLBI VAALE1IS,X22',operand=hex(reference.tlbi),
            dependency='actual all-ASID last-level EL1 stage1 Inner Shareable invalidation semantics; no value supplied'),
        mapping=dict(type='L2 block',bytes=int(reference.block),VA=hex(reference.va),PA=hex(reference.pa),
            descriptor_virtual=hex(reference.slot),descriptor_physical=hex(bus.translate(reference.slot,'w')),
            old=hex(reference.before),new=hex(reference.after),complete_requested_range=False),
        lock_50a548=1,factory_or_configuration_not_entered=True,target_cached_before_check=True,C_command=command)
    p.write(args.output/'independent-checks.json',report);saved=p.read(args.output/'checkpoint.json.gz');saved['check']=report
    p.write(args.output/'checkpoint.json.gz',saved);p.write(args.output/'checks.json',report)
    experiment=p.read(args.output/'experiment.json');experiment['result']=report;p.write(args.output/'experiment.json',experiment)
    print(json.dumps({k:v for k,v in report.items()if k not in('stages','C_read_inputs','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-regions'),('output','../../ane-mmu-runtime-map')]:p.add_argument('--'+k,type=Path,default=Path(d))
    check(p.parse_args())
