"""Resume the pending runtime memset with declared poisoned zerofill backing."""
from __future__ import annotations
import argparse,json
from pathlib import Path
import mmu_runtime_cpu as prior

boot,pool=prior.boot,prior.pool


def restore_checkpoint(payload,artifact_root,directory,stage=None):
    """Restore this same physical machine, including its first strict stop."""
    source=pool.read(directory/'source.json')
    saved=pool.read(directory/('checkpoint.json.gz'if stage is None else stage+'.json.gz'))
    arch=prior.prior.Architecture(source['words']);arch.restore(saved['architecture'])
    bus=prior.prior.Memory(payload.read_bytes(),int(source['code_base'],16),int(source['data_delta'],16),arch)
    bus.code={int(a,16):bytes.fromhex(w)for a,w,_,_ in source['words']}
    bus.bytes=boot.unpack(saved['ram_overlay']);bus.initialized_data=tuple(map(tuple,source['file_data_ranges']))
    bus.mmio_input=saved['mmio_input'];bus.mmio_writes=saved['mmio_writes'];bus.fetches=saved['fetches'];bus.walk_count=saved['walk_count']
    abi=pool.load_abi(artifact_root);f=pool.restore_frame(abi,saved['frame'],saved['error'],int(saved['detail'],16))
    return saved,bus,arch,f,abi.Native(bus,arch,f,Path(source['map_library']))


def snapshot(bus,arch,frame,**extra):
    return dict(frame=pool.frame_json(frame),error=int(frame.error),detail=hex(frame.detail),ram_overlay=pool.pack_overlay({},bus.bytes),
        architecture=arch.state(),mmio_input=bus.mmio_input,mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count,
        file_data_ranges=bus.initialized_data,**extra)


def run(args):
    args.output.mkdir(parents=True,exist_ok=True)
    assert not(args.output/'actual-BSS-clear-target.json.gz').exists(),'new target input already stored; run saved checker or restore'
    pool.write(args.output/'experiment.json',dict(
        hypothesis='original pending memset clears only Mach-O declared zerofill after physical raw backing admission; subsequent runtime reaches its next genuine loader/CPU/MMIO dependency',
        expected='complete BSS is produced by target zero stores from CC-poisoned raw bytes; no default file globals or next missing arena admitted',
        parent_guest_replay=0,CPU_inputs='retained explicit non-native MIDR610f0300/MPIDR10000',checker='read target cache; never reexecute parent prefix'))
    parent,bus,arch,frame,engine=prior.restore_checkpoint(args.payload,args.artifact_root,args.parent)
    assert(frame.pc,frame.error,frame.detail)==(0x93560,1,0x4b8180)
    assert(arch.inputs['midr_el1'],arch.inputs['mpidr_el1'])==(0x610f0300,0x10000)
    assert(frame.x[26],frame.x[25])==(0x4b8180,0x53f50)
    raw=args.payload.read_bytes();image=pool.macho(raw);sections=pool.image_sections(raw)
    assert image['uuid']==boot.UUID
    zero=next(s for s in sections if s['name']=='__zerofill')
    start,size=int(frame.x[26]),int(frame.x[25]);end=start+size
    assert(int(zero['address'],16),int(zero['size'],16),int(zero['flags'],16)&255)==(start,size,1)
    segment=next(s for s in image['segments']if s['name']==zero['segment'])
    number=lambda x:int(x,0)if isinstance(x,str)else x
    assert number(segment['initprot'])&2 and number(segment['vmaddr'])<=start<end<=number(segment['vmaddr'])+number(segment['vmsize'])
    extents=[];va=start
    while va<end:
        length=min(end-va,0x4000-(va&0x3fff));pa=bus.translate(va,'w')
        assert bus.translate(va+length-1,'w')==pa+length-1
        assert not any(pa+j in bus.bytes for j in range(length))
        extents.append(dict(virtual=hex(va),physical=hex(pa),size=length))
        va+=length
    source=pool.read(args.parent/'source.json')
    source.update(same_machine_parent=str(args.parent.resolve()),map_library=str((args.parent/'map-0/map.so').resolve()),
        entry='exact pending93560; parent prefix replay0',zerofill=zero,zerofill_segment=segment,
        backing_admission=dict(role='EXPLICIT_LOADER_RAW_WRITABLE_BACKING_COMPONENT',poison='cc',zero_bytes_supplied=0,
            extents=extents,source='exact target X26/X25, Mach-O S_ZEROFILL, same-machine writable table walk',native_device_allocation=False))
    pool.write(args.output/'source.json',source)
    for row in extents:bus.put(int(row['physical'],16),b'\xcc'*row['size'])
    initial=pool.frame_json(frame);ram=pool.pack_overlay({},bus.bytes);before_arch=arch.state()
    before_arch.update(mmio_writes=list(bus.mmio_writes),fetches=bus.fetches,walk_count=bus.walk_count)
    pool.write(args.output/'raw-BSS-backing-admitted.json.gz',snapshot(bus,arch,frame,admission=source['backing_admission']))
    bus.accesses=[];frame.error=frame.detail=0
    outcome=engine.run(0x95000)
    target=snapshot(bus,arch,frame,initial_frame=initial,initial_ram=ram,initial_architecture=before_arch,
        result=outcome,accesses=list(bus.accesses))
    pool.write(args.output/'actual-BSS-clear-target.json.gz',target)
    report=dict(status='TARGET_STORED_FIRST_STRICT_BOUNDARY',pending=dict(pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail)),
        BSS_virtual=hex(start),BSS_bytes=size,admitted_poison_bytes=size,zero_input_bytes=0,
        parent_guest_replay=0,classification_guest_replay=0,physical_layout=dict(code_base=source['code_base'],data_delta=source['data_delta']))
    pool.write(args.output/'checkpoint.json.gz',snapshot(bus,arch,frame,check=report));pool.write(args.output/'checks.json',report)
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k,d in [('payload','../recovered-artifacts/firmware/h16_ane_fw_leto_j7x.im4p.payload'),('artifact-root','../recovered-artifacts'),
        ('parent','../../ane-mmu-runtime-cpu'),('output','../../ane-mmu-runtime-bss')]:p.add_argument('--'+k,type=Path,default=Path(d))
    run(p.parse_args())
