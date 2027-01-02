"""Continue the retained runtime's original unmap wrapper, on its own Bus."""
from __future__ import annotations
import argparse,ast,inspect,json,types
from pathlib import Path
import mmu_runtime_tlbi as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x95eb4,0x95f20),(0xa5038,0xa5044),(0x95024,0x95068),(0x93510,0x93528),
       (0x950cc,0x951c0),(0xa510c,0xa5118),(0xa5144,0xa5150),
       (0x4278,0x42a0),(0x8734,0x87b4),(0x940b4,0x94138),(0x9f2ac,0x9f438),(0x9f4a0,0x9f4e8),
       (0x99f98,0x9a17c))
snapshot=prior.prior.prior.prior.prior.snapshot


def build(args):
    # Reuse the existing configuration builder's CCMN emitter verbatim.
    import config_native_chain as config
    tree=ast.parse(inspect.getsource(config.build))
    emitter=next(n.value.value for n in ast.walk(tree)if isinstance(n,ast.Assign)and
        any(isinstance(t,ast.Name)and t.id=='extra'for t in n.targets))
    ccmn=emitter.split("            elif instruction.mnemonic == 'at'")[0]
    previous=inspect.getsource
    def source(function):
        text=previous(function)
        if function is pool.build_map:
            marker='    bound={int(w[0],16)';assert marker in text
            replacement=ccmn+"            elif instruction.mnemonic == 'prfm':"
            text=text.replace(marker,"    source=source.replace(\"elif instruction.mnemonic == 'prfm':\","+repr(replacement)+")\n"+marker,1)
        return text
    inspect.getsource=source
    try:return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)
    finally:inspect.getsource=previous


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not args.resume:
        assert not(args.output/'checkpoint.json.gz').exists(),'saved target exists; use checker'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='original95eb4 unmap wrapper consumes its retained caller arguments and own context/page tables, then resumes runtime initialization',
            expected='actual unmapping/allocator/caller state or first new strict input; inherited explicit architecture profiles only',
            parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0))
    binding,directory=build(args);code,words,raw,image=binding
    parent,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    assert frame.error==2,'only bind an actual missing-code boundary'
    if not args.resume:assert(frame.pc,frame.detail)==(0x95eb4,0x95eb4)
    assert all(code[a]==word for a,word in bus.code.items())
    arch=prior.Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    source=pool.read((args.output if args.resume else args.parent)/'source.json');stages=source.get('unmap_stages',[])
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),unmap_stages=stages,
        unmap_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],new_RAM_inputs=0,new_architecture_inputs=0,
        parent_guest_replay=0)
    pool.write(args.output/'source.json',source)
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    name='actual-runtime-unmap'if not args.resume else'actual-runtime-unmap-code-'+hex(int(frame.pc))[2:]
    assert name not in stages,'completed stage must not replay'
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run()
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
        result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/(name+'.json.gz'),target);stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_status=pool.read(args.parent/'checks.json')['status'],parent_guest_replay=0,new_RAM_inputs=0,new_architecture_inputs=0,
        new_words=len(set(code)-{int(r[0],16)for r in pool.read(args.parent/'source.json')['words']}),stages=stages)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-tlbi'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-unmap')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--resume',action='store_true');run(p.parse_args())
