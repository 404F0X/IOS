"""Continue an AP DMA-map producer on the existing ANE Bus, with opaque external ABIs."""
import argparse,ctypes as C,json
from pathlib import Path
from initializer_registry_seed import prepare_seed
from initializer_got_runtime import run_maps,worker
from initializer_registry_thread import frame_json
from initializer_registry_thread_discover import B

STORAGE,STACK=0x6E000000,0x6E010000
MEMORY_DESCRIPTOR,MAPPER=0x6F000000,0x6F001000
ENTRY=B+0x8EA7B0C
COLD_TRACE_FIELDS=(B+0xAB34E2C,B+0xABA4430)

def prepare(kernel,payload,artifact_root,source_checkpoint,output):
    saved,bus,abi,arch,maps,fx=prepare_seed(kernel,payload,artifact_root,source_checkpoint,
        Path('runs/ane-initializer-registry-permanent/map'),Path('runs/ane-initializer-registry/map'),
        Path('runs/apfs-map-entry-zone'),Path('runs/apfs-zone-early-random'),Path('runs/ane-initializer-registry-seed/map'),
        None,Path('runs/ane-initializer-registry-seed/allocator-map'))
    receipt=json.loads((output/'map/source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    # The own image, not any other component's RAM, validates every new word.
    raw=kernel.read_bytes()
    from initializer_got import macho,RejectImagePAC
    from initializer_registry_discover import original
    outer=macho(raw);images={e['id']:macho(raw,e['file_offset']) for e in outer['entries']
        if e['id'] in ('com.apple.kernel','com.apple.driver.AppleH16ANEInterface','com.apple.iokit.IOSurface')}
    for pc,word in code.items():
        parsed=next(p for p in images.values() if any(s['va']<=pc<pc+4<=s['va']+s['file_size'] for s in p['segments']))
        assert original(raw,parsed,pc,4)==word
    for f in receipt['functions']:
        for p,w,m,op in f['words']:
            pc=int(p,16);word=int.from_bytes(bytes.fromhex(w),'little')
            if m in ('pacibsp','autibsp','retab','pacia','autia','pacda','autda','blraa','braa'):arch.sites[pc]=(word,m)
            if m=='mrs' and 'tpidr_el1' in op:arch.provider.read_sites[pc]=word
    bus.code.update(code);maps.insert(0,(output/'map',code))
    previous=bus.read;bus.program_cold_reads=[]
    def read(address,width):
        if address in COLD_TRACE_FIELDS and width==4 and not all(address+k in bus.bytes for k in range(width)):
            value=bus.views[1][1].read(address,width);assert value==b'\0'*4
            bus.program_cold_reads.append(dict(pc=hex(bus.pc),address=hex(address),data=value.hex(),
                source='own kernel cold initial trace controls; no tracing configuration producer in this lifecycle'))
            bus.accesses.append(('r',bus.pc,address,width,value.hex()));return value
        return previous(address,width)
    bus.read=read
    return saved,bus,abi,arch,maps,fx

def inputs(saved,bus,abi):
    # Actual8f042cc..2e8 ABI: output pointers are descriptor+30 and +10;
    # X5=1. Neither opaque service pointer provides memory or a return value.
    driver=int(saved['initializer']['consumer_frame']['x'][19],16)
    assert driver==0x290000
    additions=[]
    for a,value,why in ((STORAGE,b'\xCC'*0x1000,'explicit writable descriptor/output storage'),
                        (STACK,b'\xCC'*0x8000,'independent LAB AP stack')):
        assert all(a+k not in bus.bytes for k in range(len(value)))
        bus.put(a,value);additions.append(dict(address=hex(a),data=value.hex(),source=why))
    f=abi.Frame();f.x[:]=[0x100+n for n in range(31)];C.memset(C.addressof(f.q),0xA5,C.sizeof(f.q))
    f.pc,f.sp=ENTRY,STACK+0x7F00;f.x[30]=0x7FFF0000
    descriptor=STORAGE+0x100
    f.x[0],f.x[1],f.x[2],f.x[3],f.x[4],f.x[5]=driver,MEMORY_DESCRIPTOR,descriptor+0x30,descriptor+0x10,MAPPER,1
    return f,dict(explicit_storage=additions,initial_frame=frame_json(f),driver=hex(driver),descriptor=hex(descriptor),
        memory_descriptor=dict(address=hex(MEMORY_DESCRIPTOR),state='opaque external IOMemoryDescriptor ABI; backing absent'),
        mapper=dict(address=hex(MAPPER),state='opaque external IOMapper ABI; device map absent'),
        entry_ABI='actual8f042cc..8f042e8 argument relation; enclosing IOSurface import/factory has not returned')

def run(kernel,payload,artifact_root,source_checkpoint,output):
    saved,bus,abi,arch,maps,fx=prepare(kernel,payload,artifact_root,source_checkpoint,output)
    f,meta=inputs(saved,bus,abi);begin=len(arch.events)
    result=run_maps(bus,arch,f,abi,maps)
    meta.update(source_checkpoint=str(source_checkpoint),paused_allocator_frame=saved['frame'],result=result,
        final_frame=frame_json(f),cold_trace_reads=bus.program_cold_reads)
    state=worker.checkpoint(f,arch.provider,bus)
    state['architecture']=dict(arch.report(),ap_thread=dict(registers={k:hex(v) for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    state['initializer']=dict(saved['initializer'],program_surface=meta)
    output.mkdir(parents=True,exist_ok=True)
    (output/'checkpoint.json').write_text(json.dumps(state,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,events=bus.events,
        pauth=arch.events[begin:],cold_trace_reads=bus.program_cold_reads),indent=2)+'\n')
    report=dict(entry=hex(ENTRY),pc=hex(f.pc),error=int(f.error),detail=hex(f.detail),result=result,
        actual_thread=hex(arch.provider.registers['tpidr_el1']),new_target_words=1128,
        physical_backing_supplied=False,program_bytes_supplied=False,AFPP_loaded=bool(bus.bytes[0x220245]),
        controller_done=bus.bytes[0x220244],
        enclosing_surface_import_returned=False,old_allocator_resumed=False)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','output'):p.add_argument('--'+n,required=True,type=Path)
    run(**vars(p.parse_args()))
