"""Explicit cold file-image guard input, then original runtime DATA copy."""
from __future__ import annotations
import argparse,json,types
from pathlib import Path
import mmu_runtime_arena as prior

boot,pool=prior.boot,prior.pool
EXTRA=((0x94ac0,0x94ac4),)


def build(args):
    return types.FunctionType(prior.build.__code__,dict(vars(prior),EXTRA=prior.EXTRA+EXTRA))(args)


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    return prior.restore_checkpoint(payload,artifact_root,directory,stage)


def run(args):
    if not args.cold_file_image:raise ValueError('explicit --cold-file-image input required')
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'actual-cold-cache-guard-return.json.gz').exists(),'saved target exists; use cached checks/restore'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='unwritten, unrelocated same-image __data guard cold initial value permits real guard return; original95a0 memcpy produces DATA before first CLIDR read',
        input='explicit cold-file-image, not runtime observation',expected='original guard and copy complete; CLIDR remains missing',
        parent_guest_replay=0,automatic_unknown_DATA_admission=False))
    parent,bus,arch,frame,_=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x95978,1,0xd9d70)
    binding,directory=build(args);code,words,raw,image=binding
    assert all(code[a]==w for a,w in bus.code.items())
    assert code[0x94ac0]==bytes.fromhex('3a0039d5')
    arch=prior.prior.Architecture(words);arch.restore(parent['architecture']);bus.arch=arch;arch.bus=bus;bus.code=code
    abi=pool.load_abi(args.artifact_root);engine=abi.Native(bus,arch,frame,directory/'map.so')
    sections=pool.image_sections(raw);data=next(s for s in sections if s['name']=='__data' and s['segment']=='__DATA')
    assert(int(data['address'],16),int(data['size'],16),data['fileoff'])==(0xd9900,0xf60,0xdd900)
    file_bytes=pool.read_va(raw,image['segments'],0xd9d70,4);assert file_bytes==bytes(4)
    supplied=[];retained=[]
    for j,value in enumerate(file_bytes):
        pa=bus.translate(0xd9d70+j,'w')
        if pa in bus.bytes:retained.append(dict(physical=hex(pa),value=bus.bytes[pa]))
        else:bus.bytes[pa]=value;supplied.append(dict(virtual=hex(0xd9d70+j),physical=hex(pa),value=value))
    source=pool.read(args.parent/'source.json');source.update(words=words,same_machine_parent=str(args.parent.resolve()),
        native_unknown_checkpoint=str((args.parent/'checkpoint.json.gz').resolve()),data_section=data,
        added_code_windows=[[hex(a),hex(b)]for a,b in EXTRA],
        cold_file_image=dict(explicit_cli='--cold-file-image',runtime_observation=False,virtual='0xd9d70',file_offset='0xddd70',
            file_bytes=file_bytes.hex(),supplied=supplied,retained=retained,
            source='same target __data initial bytes; known no dyld fixup command and __data relocation count0',
            later_runtime_writer='94ad0 ADR X19,d9d70;94af8 STR D0,[X19], after94ac0 CLIDR'),
        DATA_copy=dict(caller='94ab8 BL95a0',entry='95a0',source='0xa8000',destination='0xd9900',size='0xf60',
            implementation='95bc tail936d0 memcpy',backing_is_explicit_raw_software_ABI=True))
    pool.write(args.output/'source.json',source)
    snapshot=prior.prior.prior.snapshot
    def stage(name,boundary=None):
        initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before=arch.state()
        before.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
        bus.accesses=[];frame.error=frame.detail=0
        result=engine.run(boundary)
        target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before,
            result=result,accesses=list(bus.accesses))
        pool.write(args.output/(name+'.json.gz'),target)
        pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,last_stage=name))
    stage('actual-cold-cache-guard-return',0x95a0)
    assert not frame.error and frame.pc==0x95a0
    stage('actual-DATA-copy-first-store-missing')
    assert(frame.pc,frame.error,frame.detail)==(0x93720,1,0xd9900)
    assert(frame.x[0],frame.x[2])==(0xd9900,0xf40)
    # Preserve the produced source/cursor registers and strict copy Frame.
    start,size=int(data['address'],16),int(data['size'],16);admitted=[]
    for va in range(start,start+size):
        pa=bus.translate(va,'w')
        if pa not in bus.bytes:bus.bytes[pa]=0xcc;admitted.append(pa)
    source['DATA_raw_backing']=dict(virtual=hex(start),size=size,poison='cc',new_bytes=len(admitted),retained_bytes=size-len(admitted),
        physical_extents=pool.pack_overlay({},dict.fromkeys(admitted,0xcc)),native_device_allocation=False,zero_input_bytes=0)
    pool.write(args.output/'source.json',source)
    pool.write(args.output/'raw-DATA-backing-admitted.json.gz',snapshot(bus,arch,frame,admission=source['DATA_raw_backing']))
    stage('actual-DATA-copy-CLIDR-target')
    report=dict(status='TARGET_STORED',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        cold_file_image=True,cold_image_bytes_supplied=len(supplied),raw_DATA_bytes_admitted=len(admitted),parent_guest_replay=0)
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-arena'),('base-map','../../ane-target-task/dma-map'),('output','../../ane-mmu-runtime-data')]:p.add_argument('--'+k,type=Path,default=Path(d))
    p.add_argument('--cold-file-image',action='store_true',required=True,help='explicit same-image cold initial values; never a device runtime observation')
    run(p.parse_args())
