"""Real post-allocation constructor and a separate static-metaclass lifecycle.

The post-allocation ABI owns 0xd8 bytes of uninitialized object storage.
The independent MetaClass constructor owns only its actual cold static BSS.
Neither lifecycle supplies missing runtime metaclass/allocator globals.
"""
import ctypes as C
import gzip
import json
from initializer_registry_vm import prepare as prepare_vm
from initializer_got import loader, RejectImagePAC
from initializer_got_runtime import run_maps, worker
from initializer_registry_thread import frame_json

B=0xFFFFFE0000000000
OBJECT,OBJECT_SIZE=0x6F010000,0xD8
STACK,STACK_SIZE,RETURN=0x6F020000,0x10000,0x7FFF4000
CTOR,META_CTOR,META=B+0x88B0980,B+0x88B08BC,B+0xAC85C48
SUPER_REF,SUPER=B+0x7B3AD30,B+0xABA4188


def prepare(kernel,payload,artifact_root,source_checkpoint,map_directory,branch):
    saved,bus,abi,arch,maps,image=prepare_vm(kernel,payload,artifact_root,source_checkpoint,[map_directory])
    raw,outer,ap,ap_image,fixups=loader(kernel,artifact_root)
    image=type(ap_image)(raw,0,fixups,RejectImagePAC())
    r=fixups[SUPER_REF]
    assert (r['target'],r['auth'],r['key'],r['addrdiv'],r['diversity'])==(SUPER,0,0,0,0)
    old_read=bus.read
    bus.construct_image_reads=[]
    def read(address,width):
        if (address,width)==(SUPER_REF,8):
            value=image.read(address,width)
            bus.accesses.append(('r',bus.pc,address,width,value.hex()))
            bus.construct_image_reads.append(dict(pc=hex(bus.pc),address=hex(address),data=value.hex(),
                source='actual unauthenticated AppleARMPlatform const format8 rebase'))
            return value
        return old_read(address,width)
    bus.read=read
    assert all(STACK+n not in bus.bytes for n in range(STACK_SIZE))
    bus.put(STACK,b'\xCC'*STACK_SIZE)
    inputs=[dict(address=hex(STACK),size=STACK_SIZE,initial='CC',purpose='separate component stack')]
    frame=abi.Frame()
    frame.x[:]=[0x100+n for n in range(31)]
    C.memset(C.addressof(frame.q),0xA5,C.sizeof(frame.q))
    frame.sp,frame.x[30]=STACK+STACK_SIZE-0x100,RETURN
    if branch=='post-allocation':
        assert all(OBJECT+n not in bus.bytes for n in range(OBJECT_SIZE))
        assert all(META+0x24+n not in bus.bytes for n in range(4))
        bus.put(OBJECT,b'\xCC'*OBJECT_SIZE)
        inputs.append(dict(address=hex(OBJECT),size=OBJECT_SIZE,initial='CC',
            purpose='explicit successful allocator return storage ABI; allocator history remains paused'))
        frame.pc,frame.x[0]=CTOR,OBJECT
    elif branch=='static-metaclass':
        assert all(META+n not in bus.bytes for n in range(0x28))
        cold=image.read(META,0x28)
        assert cold==bytes(0x28)
        bus.put(META,cold)
        inputs.append(dict(address=hex(META),size=0x28,initial=cold.hex(),
            purpose='actual static OSMetaClass BSS before its own explicit construction lifecycle'))
        frame.pc,frame.x[0]=META_CTOR,META
    else:raise ValueError(branch)
    bus.construct_inputs=inputs
    return saved,bus,abi,arch,maps,frame


def execute(kernel,payload,artifact_root,source_checkpoint,map_directory,branch,output):
    saved,bus,abi,arch,maps,frame=prepare(kernel,payload,artifact_root,source_checkpoint,map_directory,branch)
    initial=frame_json(frame)
    result=run_maps(bus,arch,frame,abi,maps,boundary=RETURN)
    if branch=='post-allocation':
        assert frame.error==1 and frame.pc==B+0x857EE38
        assert bus.failed_beat==(META+0x24,4)
        assert int.from_bytes(bytes(bus.bytes[OBJECT+8+n]for n in range(4)),'little')==1
    else:
        assert frame.error==1 and frame.pc==B+0x857D8BC
        assert bus.failed_beat==(B+0x7AE47C8,4)
        assert int.from_bytes(bytes(bus.bytes[META+0x10+n]for n in range(8)),'little')==SUPER
        assert bytes(bus.bytes[META+0x20+n]for n in range(8))==bytes.fromhex('d800000000000000')
    cp=worker.checkpoint(frame,arch.provider,bus)
    cp['architecture']=dict(arch.report(),ap_thread=dict(
        registers={k:hex(v)for k,v in arch.provider.registers.items()},
        requests=arch.provider.requests,publications=arch.provider.publications))
    cp['initializer']=dict(saved['initializer'],provider_construct=dict(branch=branch,
        paused_vm_frame=saved['frame'],
        paused_allocator_frame=saved['initializer']['registry_vm']['paused_allocator_frame'],
        stages=[dict(initial_frame=initial,final_frame=frame_json(frame),result=result)],
        inputs=bus.construct_inputs,complete_constructor_returned=False,
        full_initializer_resumed=False,source_checkpoint=str(source_checkpoint)))
    output.mkdir(parents=True,exist_ok=True)
    with gzip.open(output/'checkpoint.json.gz','wt')as f:json.dump(cp,f,separators=(',',':'))
    with gzip.open(output/'effects.json.gz','wt')as f:
        json.dump(dict(accesses=bus.accesses,events=bus.events,image_reads=bus.construct_image_reads,
            failed_beat=[hex(bus.failed_beat[0]),bus.failed_beat[1]]),f,separators=(',',':'))
    return cp,bus
