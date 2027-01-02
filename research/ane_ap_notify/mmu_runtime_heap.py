"""Continue the same reset through its declared heap and first allocation."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_unmap as prior

boot,pool=prior.boot,prior.pool
snapshot=prior.snapshot
EXTRA=((0x99f98,0x9a4bc),(0xa50a0,0xa50ac),(0xa5680,0xa568c),(0xa5354,0xa5360),
       (0xa51e4,0xa51ec),(0x7b84,0x7bd8),
       (0x1cb34,0x1cc28))
BOUNDARY=0x7b84


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def admit_heap(args,bus,arch,frame,raw,image,source):
    assert(frame.pc,frame.error,frame.detail)==(0x936a8,1,0xd98e0)
    section=next(s for s in pool.image_sections(raw)if s['name']=='_rtk_heap')
    start,size=int(section['address'],16),int(section['size'],16)
    assert(start,size,section['segment'],section['fileoff'])==(0xd8900,0x1000,'__DATA',0xdc900)
    number=lambda value:int(value,0)if isinstance(value,str)else value
    segment=next(s for s in image['segments']if s['name']==section['segment'])
    assert number(segment['initprot'])&2
    assert number(segment['vmaddr'])<=start<start+size<=number(segment['vmaddr'])+number(segment['vmsize'])
    assert start<=frame.x[3]<start+size and frame.x[1]==0
    old=dict(bus.bytes);added={};translations=[]
    for va in range(start,start+size):
        pa=bus.translate(va,'w')
        if pa not in bus.bytes:added[pa]=0xcc
        if va in(start,start+size-1):translations.append(dict(virtual=hex(va),physical=hex(pa)))
    assert added and bus.translate(frame.detail,'w')in added
    bus.bytes.update(added)
    assert all(bus.bytes[a]==value for a,value in old.items())
    admission=dict(role='EXPLICIT_LOADER_RAW_WRITABLE_BACKING_COMPONENT',
        source='same target Mach-O _rtk_heap declaration and own writable page-table walks',
        section=section,segment=segment,virtual=hex(start),size=size,poison='cc',
        new_bytes=len(added),retained_bytes=size-len(added),
        added_physical_extents=pool.pack_overlay({},added),endpoint_translations=translations,
        zero_input_bytes=0,native_device_allocation=False,
        original_writer='936a8 STR X1,[X3],#8; real99f98 extent registration')
    source['runtime_heap_backing']=admission
    pool.write(args.output/'raw-rtk-heap-backing-admitted.json.gz',snapshot(bus,arch,frame,admission=admission))


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    if not args.resume:
        assert args.raw_rtk_heap,'explicit --raw-rtk-heap component backing required'
        assert not(args.output/'checkpoint.json.gz').exists(),'saved target exists; consume saved result'
        pool.write(args.output/'experiment.json',dict(
            hypothesis='the target-declared writable _rtk_heap backing lets original sentinel initialization, extent registration and first configuration allocation complete on the same reset Bus',
            expected='original allocator returns an owned configuration allocation to7b84 or a new strict dependency',
            input='explicit poisoned loader storage, not native memory observation',
            parent_guest_replay=0,foreign_RAM_imported=False,allocation_return_services=0))
    binding,directory=build(args);code,words,raw,image=binding
    parent,bus,oldarch,frame,_=restore_checkpoint(args.payload,args.artifact_root,args.output if args.resume else args.parent)
    assert all(code[a]==word for a,word in bus.code.items())
    source=pool.read((args.output if args.resume else args.parent)/'source.json')
    if args.resume:assert frame.error==2,'only actual missing-code boundaries may resume'
    else:
        checked=pool.read(args.parent/'checks.json');assert checked['status'].startswith('PASS'),checked['status']
        admit_heap(args,bus,oldarch,frame,raw,image,source)
    arch=prior.prior.Architecture(words);arch.restore(oldarch.state());arch.bus=bus;bus.arch=arch;bus.code=code
    stages=source.get('runtime_heap_stages',[])
    source.update(words=words,same_machine_parent=str(args.parent.resolve()),runtime_heap_stages=stages,
        runtime_heap_added_windows=[[hex(a),hex(b)]for a,b in EXTRA],parent_guest_replay=0,
        foreign_RAM_imported=False,new_architecture_inputs=0,allocation_return_services=0)
    pool.write(args.output/'source.json',source)
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    name='actual-runtime-heap'if not args.resume else'actual-runtime-heap-code-'+hex(frame.pc)[2:]
    assert name not in stages,'completed stage must not replay'
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
    before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    bus.accesses=[];frame.error=frame.detail=0;outcome=engine.run(BOUNDARY)
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
        result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/(name+'.json.gz'),target);stages.append(name);pool.write(args.output/'source.json',source)
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        parent_guest_replay=0,new_architecture_inputs=0,allocation_return_services=0,
        raw_backing_new_bytes=source['runtime_heap_backing']['new_bytes'],stages=stages)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-unmap'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-heap')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--raw-rtk-heap',action='store_true');p.add_argument('--resume',action='store_true');run(p.parse_args())
