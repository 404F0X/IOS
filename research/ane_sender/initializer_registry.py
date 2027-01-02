"""Actual IODeviceTreeAlloc -> makePlane -> OSSymbol pool with strict AP thread ABI."""
import argparse
import ctypes as C
import json
from pathlib import Path
from initializer_registry_discover import SLOT
from initializer_got_runtime import prepare,run_maps,load_frame,worker
from initializer_check import InitializerArchitecture


class RegistryArchitecture(InitializerArchitecture):
    def operation(self,pc,word,a,b):
        self.requests.append(dict(pc=hex(pc),word=hex(word),a=hex(a),b=hex(b)))
        if word&0xFFFFFFE0==0xD538D080:
            raise KeyError(('NEED_AP_TPIDR_EL1_THREAD_CONTEXT',hex(pc)))
        raise KeyError(('NEED_EXPLICIT_REGISTRY_ARCHITECTURE_OPERATION',hex(pc),hex(word)))


def prepare_registry(kernel,payload,artifact_root,source_checkpoint,map_directory):
    saved,bus,abi,arch,maps,fixups=prepare(kernel,payload,artifact_root,source_checkpoint,map_directory)
    arch.provider=RegistryArchitecture()
    # The R181 map is not a transitive copy of R77. Reuse the actual existing
    # string/allocator implementation rather than treating a direct call as IO.
    path=artifact_root/'reconstruction/firmware-runtime/apfs-vnode-pagein-r77'
    receipt=json.loads((path/'source-receipt.json').read_text())
    code={int(w[0],16):bytes.fromhex(w[1]) for f in receipt['functions'] for w in f['words']}
    for a,b in code.items():
        if a in bus.code:assert bus.code[a]==b
    bus.code.update(code);maps.append((path,code))
    selected={0xFFFFFE00085EF82C,0xFFFFFE00085FDD6C,0xFFFFFE00085C191C,
              0xFFFFFE00085C0828,0xFFFFFE0008125FCC,0xFFFFFE0007FC68C0,
              0xFFFFFE0007FC6820,0xFFFFFE0007FC0A50}
    for path,code in maps:
        receipt=json.loads((path/'source-receipt.json').read_text())
        for f in receipt['functions']:
            if int(f['entry'],16) not in selected:continue
            for a,b,m,op in f['words']:
                if m in ('pacibsp','retab','pacia','blraa'):
                    arch.format_sites[int(a,16)]=(int.from_bytes(bytes.fromhex(b),'little'),m)
    original_read=bus.read
    def read(address,width):
        bus.failed_beat=(address,width)
        return original_read(address,width)
    bus.read=read
    return saved,bus,abi,arch,maps,fixups


def resume(kernel,payload,artifact_root,source_checkpoint,map_directory,output):
    saved,bus,abi,arch,maps,fixups=prepare_registry(kernel,payload,artifact_root,source_checkpoint,map_directory)
    assert all(SLOT+k not in bus.bytes for k in range(8))
    if 'registry_producer' in saved['initializer']:
        frame=load_frame(abi,saved)
        producer=saved['initializer']['registry_producer']
        initial=producer['initial_frame'];consumer=saved['initializer']['consumer_frame']
        inputs=producer['explicit_inputs']
    else:
        assert saved['frame']['pc']=='0xfffffe0008eb1388'
        stack,size,top=0x7E0000,0x8000,0x7E7F00
        assert all(stack+k not in bus.bytes for k in range(size))
        bus.put(stack,b'\xCC'*size)
        frame=abi.Frame();frame.x[:]=[0x100+n for n in range(31)]
        C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q))
        frame.pc,frame.sp=0xFFFFFE00085EF82C,top
        # Existing startup case explicitly has no DT. The first plane/symbol
        # creation runs before IODeviceTreeAlloc dereferences this argument.
        frame.x[0]=0;frame.x[30]=0x7FFF0000
        initial=dict(x=[hex(v) for v in frame.x],pc=hex(frame.pc),sp=hex(frame.sp),nzcv=hex(frame.nzcv),q=bytes(frame.q).hex())
        consumer=saved['frame']
        inputs=dict(dtTop='0: inherited explicitly absent-DT startup case, not dereferenced before boundary',
            stack=dict(address=hex(stack),size=size,initial='CC'),caller_return='0x7fff0000 explicit LAB return ABI')
    result=run_maps(bus,arch,frame,abi,maps)
    published=any(r[0]=='w' and r[1]==0xFFFFFE00085EF894 and r[2]==SLOT for r in bus.accesses)
    assert not published and all(SLOT+k not in bus.bytes for k in range(8))
    output.mkdir(parents=True,exist_ok=True)
    cp=worker.checkpoint(frame,arch.provider,bus)
    cp['architecture']=dict(arch.report(),pending_operations=arch.provider.requests)
    cp['initializer']=dict(saved['initializer'],source_checkpoint=str(source_checkpoint),
        registry_producer=dict(entry=initial['pc'],initial_frame=initial,native_stop=result,
            explicit_inputs=inputs,gIODTPlane_published=published,consumer_resumed=False),consumer_frame=consumer)
    (output/'checkpoint.json').write_text(json.dumps(cp,indent=2)+'\n')
    (output/'trace.json').write_text(json.dumps(dict(accesses=bus.accesses,loader_reads=bus.loader_reads,
        pauth=arch.events,pending_operations=arch.provider.requests,result=result),indent=2)+'\n')
    report=dict(entry=initial['pc'],final_pc=hex(frame.pc),error=int(frame.error),detail=hex(frame.detail),
        pending=arch.provider.requests,gIODTPlane_published=False,consumer_resumed=False,consumer_pc=consumer['pc'],
        x0=hex(frame.x[0]),x1=hex(frame.x[1]),x2=hex(frame.x[2]),sp=hex(frame.sp),
        source='IODeviceTreeAlloc -> makePlane(IODeviceTree) -> OSSymbol::withCString -> symbol-pool lookup',
        first_real_boundary='AP TPIDR_EL1/current-thread state' if arch.provider.requests else None)
    (output/'result.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('kernel','payload','artifact-root','source-checkpoint','map-directory','output'):
        p.add_argument('--'+n,required=True,type=Path)
    resume(**vars(p.parse_args()))
