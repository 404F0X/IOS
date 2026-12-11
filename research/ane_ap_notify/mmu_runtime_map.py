"""Continue retained reset machine's actual95e20 mapping entry, no new values."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_regions as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x95E20,0x95EB4),(0x96188,0x966CC),(0xA561C,0xA565C),
       (0xA565C,0xA5674),(0xA56D0,0xA56D8),(0xA5704,0xA570C),
       (0xA5168,0xA519C),(0x968A4,0x96900),(0x94660,0x94754))


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    """Restore only this physical machine; execute zero guest instructions."""
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not args.resume:
        assert not(args.output/'actual-runtime-map.json.gz').exists(),'saved target exists; use checker'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='real95e20 and descendants consume retained reset context/page inventory to produce runtime mapping on the same physical Bus',
            expected='actual table/allocator writes and return, or strict first unknown CPU/maintenance/backing input',
            parent=str(args.parent),parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,
            AT_PAR='not installed without caller-provided explicit profile',maintenance='strict inherited semantics; no NOP'))
    # Build before dlopen/restore, including same-directory code-gap resumes.
    binding,directory=build(args);code,words,raw,image=binding
    parent,bus,arch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    if not args.resume:assert(frame.pc,frame.error,frame.detail)==(0x95E20,2,0x95E20)
    else:assert frame.error==2,'resume only a retained unbound-code Frame'
    assert all(code[a]==word for a,word in bus.code.items())
    newer=prior.Architecture(words);newer.restore(arch.state());arch=newer
    arch.bus=bus;bus.arch=arch;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    source=pool.read((args.output if args.resume else args.parent)/'source.json')
    stages=source.get('mapping_stages',[])
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        mapping_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],new_RAM_inputs=0,new_architecture_inputs=0,
        unchanged_parent_guest_replay=0,mapping_stages=stages)
    name='actual-runtime-map'if not args.resume else'actual-runtime-map-code-'+hex(int(frame.pc))[2:]
    assert name not in stages,'completed mapping target must not replay'
    stages.append(name);pool.write(args.output/'source.json',source)
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run()
    snapshot=prior.prior.prior.snapshot
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
        result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/(name+'.json.gz'),target)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,maintenance_NOPs=0,
        parent_status=pool.read(args.parent/'checks.json')['status'])
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report))
    pool.write(args.output/'checks.json',report);print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-regions'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-map')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--resume',action='store_true',help='continue only saved unbound-code Frame, no previous stage replay')
    run(p.parse_args())
