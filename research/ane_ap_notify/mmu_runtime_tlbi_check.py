"""Check root-produced TLBI targets; no target or source artifact is changed."""
from __future__ import annotations
import argparse,ctypes as C,inspect,json,subprocess
from pathlib import Path
import mmu_runtime_tlbi as m
import mmu_runtime_arena as oracle_code

U=C.c_uint64
class Reference(C.Structure):
    _fields_=[(name,U)for name in('descriptor_writes','bytes_mapped','first_va','end_va','first_slot','last_slot')]
class Lifecycle(C.Structure):
    _fields_=[(name,U)for name in('requests','allocated','initialized','parent_slot','parent_descriptor','stop','vmalle')]


def original(bus,arch,target,output):
    """Original ordinary words plus the declared software TLBI architecture.

    UC supplies the real source register; no claim that UC exposes its TLB.
    Complete translation-domain state is checked before original restores it.
    """
    previous=inspect.getsource;pc=int(target['frame']['pc'],16)
    unbound=bus.code.pop(pc,None)if target['error']==2 else None
    def source(function):
        text=previous(function)
        if function is m.boot.original:
            marker="            banked=getattr(arch,'banked_sp',False)"
            assert marker in text
            text=text.replace(marker,"""            if mnemonic in ('tlbi','at') and operand.startswith('x'):
                value=machine.reg_read(getattr(A,'UC_ARM64_REG_X'+operand[1:]))
"""+marker)
            marker="        assert arch.values==target_arch['values']"
            assert marker in text
            text=text.replace(marker,marker+"\n        assert arch.domain.state()==target_arch['translation_domain'],('translation domain',arch.domain.state(),target_arch['translation_domain'])")
        return text
    inspect.getsource=source
    try:return oracle_code.original(bus,arch,target,output)
    finally:
        inspect.getsource=previous
        if unbound is not None:bus.code[pc]=unbound


def check(args):
    p=m.pool;source=p.read(args.output/'source.json');stages=source['TLBI_stages'];rows=[]
    assert stages,'root has not saved a target'
    targets=[p.read(args.output/(name+'.json.gz'))for name in stages]
    for name,target in zip(stages,targets,strict=True):
        saved,bus,arch,frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,name)
        assert saved['frame']==target['frame'];cache=args.output/(name+'-oracle.json')
        if cache.exists():oracle=p.read(cache)
        else:
            result,observed=original(bus,arch,target,args.output/(name+'-pcs.gz'))
            oracle=dict(result=result,observed=observed);p.write(cache,oracle)
        assert oracle['observed']==[dict(DCZID_EL0=4,EL=1,model=3)]
        rows.append(dict(stage=name,instructions=oracle['result']['instructions'],oracle=oracle,
            ordinary_words='original Unicorn; complete Frame/RAM/write sequence',
            architecture='explicit software TLBI/DSB/ISB callback; complete domain state compared'))
    if args.oracle_only:
        report=dict(status='PASS_SAVED_NEW_ORIGINAL_STAGES',stages=rows,parent_guest_replay=0)
        p.write(args.output/'original-checks.json',report)
        print(json.dumps(dict(status=report['status'],stages=len(rows),instructions=sum(r['instructions']for r in rows))))
        return
    command=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-shared','-fPIC',
        str(Path(__file__).with_suffix('').with_name('mmu_runtime_tlbi.c')),'-o',str(args.output/'reference.so')]
    built=subprocess.run(command,text=True,capture_output=True);(args.output/'build-reference.log').write_text(built.stdout+built.stderr)
    assert not built.returncode,built.stderr
    lib=C.CDLL(str((args.output/'reference.so').resolve()));Read=C.CFUNCTYPE(U,U,C.c_uint);Write=C.CFUNCTYPE(None,U,U,C.c_uint)
    lib.runtime_range_tail.argtypes=[C.POINTER(U),U,U,Read,Read,Write,C.POINTER(Reference),C.POINTER(Lifecycle)]
    first,last=targets[0],targets[-1];initial=m.boot.unpack(first['initial_ram']);final=m.boot.unpack(last['ram_overlay'])
    arch.restore(first['initial_architecture']);expected=dict(initial);bus.bytes=expected;writes=[];errors=[]
    def read(address,width):
        try:return int.from_bytes(b''.join(bus.physical(bus.translate(address+j,'r'),1)for j in range(width)),'little')
        except Exception as exc:errors.append(str(exc));return 0
    def write(address,value,width):
        try:
            writes.append(dict(address=address,value=value,width=width))
            for j,byte in enumerate(value.to_bytes(width,'little')):
                pa=bus.translate(address+j,'w');assert pa in expected;expected[pa]=byte
        except Exception as exc:errors.append(str(exc))
    def physical(address,width):
        try:return int.from_bytes(bus.physical(address,width),'little')
        except Exception as exc:errors.append(str(exc));return 0
    registers=(U*31)(*(int(v,16)for v in first['initial_frame']['x']));reference=Reference();lifecycle=Lifecycle()
    assert lib.runtime_range_tail(registers,arch.values['ttbr0_el1'],int(last['frame']['pc'],16),
        Read(read),Read(physical),Write(write),C.byref(reference),C.byref(lifecycle))==0
    assert not errors,errors
    assert reference.descriptor_writes==7 and reference.bytes_mapped==0x10000000
    stack_lo,stack_hi=0xdaa70,0xeba70
    assert {a:b for a,b in expected.items()if not stack_lo<=a<stack_hi}=={
        a:b for a,b in final.items()if not stack_lo<=a<stack_hi}
    actual=[e for target in targets for e in target['accesses']if e[0]=='w'and not stack_lo<=e[2]<stack_hi]
    assert [e[2:]for e in actual]==[[w['address'],w['width'],w['value'].to_bytes(w['width'],'little').hex()]for w in writes]
    initial_domain=first['initial_architecture']['translation_domain'];domain=last['architecture']['translation_domain']
    assert initial_domain['entries']==domain['entries']==[]and initial_domain['accesses']==domain['accesses']=={}
    assert initial_domain['profile']==domain['profile']==source['TLBI_profile']
    assert source['TLBI_profile']['cache_mode']=='uncached'and source['TLBI_profile']['members']==['pe0']
    assert len(domain['requests'])==lifecycle.requests and all(r['status']=='complete'for r in domain['requests'])
    assert [r['operand']for r in domain['requests'][:8]]==[(reference.first_va+j*0x2000000)>>12 for j in range(8)]
    assert all(r['removed']==[]and r['old_accesses']==[]for r in domain['requests'])
    # Exercise the established Native callback's exact exception contract on
    # this machine's real PXN L2 block, without executing any guest instruction.
    _,negative_bus,negative_arch,negative_frame,_=m.restore_checkpoint(args.payload,args.artifact_root,args.output,stages[-1])
    before=dict(frame=p.frame_json(negative_frame),ram=dict(negative_bus.bytes),architecture=negative_arch.state(),
        walk_count=negative_bus.walk_count,accesses=list(negative_bus.accesses))
    try:negative_bus.translate(0xf0000000,'x')
    except KeyError as exc:
        assert exc.args[0]==('architectural translation fault','permission',2,14,'0xf0000000'),exc.args
        negative=dict(status='PASS',exception=exc.args[0],guest_instructions=0)
    else:raise AssertionError('PXN L2 block incorrectly admitted executable access')
    assert before==dict(frame=p.frame_json(negative_frame),ram=dict(negative_bus.bytes),architecture=negative_arch.state(),
        walk_count=negative_bus.walk_count,accesses=list(negative_bus.accesses))
    report=dict(status='PASS_RUNTIME_TLBI_MAP_CONTINUATION',new_original_instructions=sum(r['instructions']for r in rows),
        stages=rows,parent_guest_replay=0,new_RAM_inputs=0,maintenance_NOPs=0,
        C_nonstack_writes=writes,C_full_nonstack_RAM_equal=True,
        C_scope='complete retained resource-list caller, remaining block/page mappings, both actual table-page allocations/full initialization/publication; UC full CPU/stack/RAM',
        C_lifecycle={name:hex(getattr(lifecycle,name))for name,_ in lifecycle._fields_},
        requested_range=dict(start=hex(reference.first_va),end=hex(reference.end_va),bytes=reference.bytes_mapped),
        domain_requests=len(domain['requests']),software_TLBI_domain=True,Unicorn_TLB_introspection_claim=False,
        PXN_L2_negative=negative,
        pending=dict(pc=last['frame']['pc'],error=last['error'],detail=last['detail']),
        target_files_modified=False,C_command=command)
    p.write(args.output/'independent-checks.json',report);p.write(args.output/'checks.json',report)
    print(json.dumps({k:v for k,v in report.items()if k not in('stages','C_nonstack_writes','C_command')},indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('output','../../ane-mmu-runtime-tlbi')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--oracle-only',action='store_true',help='cache just the new root-produced stages while later targets are still being generated')
    check(p.parse_args())
